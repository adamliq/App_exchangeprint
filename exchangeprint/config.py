"""Settings, and the address, domain and network helpers every module shares.

The numbers are exchangeprint's own tunable defaults. Microsoft publishes no thresholds for
these behaviours.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import asdict, dataclass, field, fields
from functools import lru_cache
from typing import Iterable

from . import lexicons

CACHE = 1 << 17
SUBJECT_MODES = ("redacted", "none")


@dataclass
class Config:
    # --- who is who
    own_domains: list[str] = field(default_factory=list)        # accepted domains; subdomains too
    partner_domains: list[str] = field(default_factory=list)    # extra look-alike targets
    protected_domains: list[str] = field(default_factory=list)
    vips: list[str] = field(default_factory=list)               # local parts: jane.doe
    known_senders: list[str] = field(default_factory=list)      # address, domain or CIDR
    threat_senders: list[str] = field(default_factory=list)     # address, domain or CIDR
    subject_mode: str = "redacted"
    # --- sessions
    idle_gap: int = 7200
    max_session: int = 86400
    min_events_rcp: int = 10
    # --- history
    min_history: int = 3
    warmup_days: float = 2.0
    profile_set_cap: int = 512
    profile_ttl_days: int = 30
    # --- pace and structure
    burst_window: int = 600
    burst_messages: int = 30
    fanout_external: int = 50
    fanout_inbound: int = 20
    volume_factor: float = 5
    volume_min: int = 50
    beacon_min: int = 6
    beacon_cv: float = 0.10
    failure_min: int = 10
    failure_share: float = 0.3
    harvest_recipients: int = 20
    harvest_share: float = 0.5
    bomb_messages: int = 100
    bomb_domains: int = 30
    bomb_window: int = 3600
    forward_min: int = 5
    forward_window: int = 600
    large_send_bytes: int = 26214400
    distributed_domains: int = 6
    distributed_window: int = 86400
    after_block_window: int = 86400
    reply_window: int = 259200
    varied_wordings: int = 6            # different wordings of one lure
    varied_share: float = 0.6           # ... and this share of the messages
    varied_recipients: int = 6
    adapt_blocked: int = 3              # mailboxes with a blocked copy, and rows delivered after the change
    # --- detection
    outlier_threshold: float = 0.70
    cluster_threshold: float = 0.97
    cluster_max_nn: float = 0.98
    cluster_min_entities: int = 3
    stop_df: float = 0.5
    stop_min_sessions: int = 200
    tune_max_queries: int = 5000
    pattern_flag_score: float = 0.8
    chain_window: int = 604800
    campaign_ttl_days: int = 90

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        """Unknown keys are ignored; a value of the wrong type or sign, or a list entry that
        cannot be read, raises ValueError naming the key."""
        if not isinstance(d, dict):
            raise ValueError("config: expected a JSON object")
        cfg = cls()
        for f in fields(cls):
            if f.name in d:
                setattr(cfg, f.name, _checked(f.name, d[f.name], getattr(cfg, f.name), f.type))
        if cfg.subject_mode not in SUBJECT_MODES:
            raise ValueError(f"config: subject_mode must be one of {', '.join(SUBJECT_MODES)}")
        for key in ("known_senders", "threat_senders"):
            try:
                SenderMatcher(getattr(cfg, key))
            except ValueError as e:
                raise ValueError(f"config: {key}: {e}") from None
        return cfg


def _checked(key: str, v, default, kind: str):
    if kind == "list[str]":
        if not isinstance(v, (list, tuple)) or not all(isinstance(x, str) for x in v):
            raise ValueError(f"config: {key} must be a list of strings")
        items = [x.strip().lower() for x in v if x.strip()]
        return [x.lstrip("@").removeprefix("*.") for x in items] if key.endswith("_domains") else items
    if kind == "str":
        if not isinstance(v, str):
            raise ValueError(f"config: {key} must be a string")
        return v
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < 1e15:
        raise ValueError(f"config: {key} must be a number, 0 or more")
    if kind == "int":
        if v != int(v):
            raise ValueError(f"config: {key} must be a whole number")
        return int(v)
    return v


# ------------------------------------------------------------------------------- addresses

_SPACE = re.compile(f"[\\u0000-\\u0020\\u007f-\\u00a0\\u2028\\u2029{lexicons.INVISIBLE}]+")


def norm_addr(s: str) -> str:
    """'<Alice@Contoso.COM>' -> 'alice@contoso.com' (NFKC, lower case, no blanks or invisible
    characters, at most 320 characters)."""
    s = _SPACE.sub("", unicodedata.normalize("NFKC", s)).lower()
    s = s.strip("<>").removeprefix("smtp:")
    return s[:320].rstrip(".")


def claimed(address: str) -> str:
    """The original sender that a rewritten (SRS) sender names, '' for any other address. Only the
    forwarding domain vouches for it."""
    if address[:4] != SRS:
        return ""
    dom, _, user = local_of(address)[4:].partition("=")
    return f"{user}@{dom}" if user else ""


def domain_of(address: str) -> str:
    """The part after the last '@' ('' when there is none)."""
    i = address.rfind("@")
    return address[i + 1:] if i >= 0 else ""


def local_of(address: str) -> str:
    i = address.rfind("@")
    return address[:i] if i >= 0 else address


_VERP_RCPT = re.compile(r"[^=+]+=[a-z0-9.-]+\.[a-z]{2,}$")      # ...+bob=contoso.com
_HEX_RUN = re.compile(r"[0-9a-f]{5,}")
_DIGIT_RUN = re.compile(r"[0-9]{3,}")
_HAS_DIGIT = re.compile(r"[0-9]")
SRS = "srs="                # how parser.read_sender starts a rewritten (forwarded) sender


@lru_cache(maxsize=CACHE)
def sender_key(address: str) -> str:
    """The address with per-message parts of its local part (VERP recipients, hex runs of 5+
    with a digit, runs of 3+ digits) replaced by '#', so one mailing system is one sender.
    Freemail addresses are people: they are kept as they are. A rewritten sender
    ('srs=<domain>=<user>@<forwarder>') keeps its parts; its user is folded in the same way."""
    local, domain = local_of(address), domain_of(address)
    if domain in _FREEMAIL:
        return address
    if local[:4] == SRS and "=" in local[4:]:
        claimed, user = local[4:].split("=", 1)
        return f"{SRS}{claimed}={local_of(sender_key(f'{user}@{claimed}'))}@{domain}"
    local = _VERP_RCPT.sub("#", local)
    local = _HEX_RUN.sub(lambda m: "#" if _HAS_DIGIT.search(m.group()) else m.group(), local)
    local = _DIGIT_RUN.sub("#", local)
    return f"{local}@{domain}" if domain else local


_SUFFIXES = frozenset(lexicons.TWO_LEVEL_SUFFIXES)
_FREEMAIL = frozenset(lexicons.FREEMAIL)


@lru_cache(maxsize=CACHE)
def registrable(domain: str) -> str:
    """'mail.shop.example.co.uk' -> 'example.co.uk'. A name with fewer labels, or an address
    literal, is returned as it is."""
    labels = domain.split(".")
    if len(labels) < 3 or domain[:1] == "[":
        return domain
    n = 2
    while n < len(labels) and ".".join(labels[-n:]) in _SUFFIXES:
        n += 1
    return ".".join(labels[-n:])


def is_freemail(domain: str) -> bool:
    return domain in _FREEMAIL


def in_domains(domain: str, domains) -> bool:
    """`domain` is one of `domains` (a set) or below one of them."""
    while domain:
        if domain in domains:
            return True
        i = domain.find(".")
        if i < 0:
            return False
        domain = domain[i + 1:]
    return False


# -------------------------------------------------------------------------------- networks

_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_V4 = re.compile(rf"(?:{_OCTET}\.){{3}}{_OCTET}")
_V4_PORT = re.compile(r"([0-9.]+):[0-9]+")
_BRACKETS = re.compile(r"\[([^][]*)\](:[0-9]+)?")
_LENGTH = re.compile(r"[0-9]{1,3}")


@lru_cache(maxsize=CACHE)
def norm_ip(s: str) -> str:
    """Canonical text of an address ('' when it is not one). A port, brackets and the
    IPv4-in-IPv6 form are removed."""
    s = s.strip()
    if s[:1] == "[":
        s = s[1:s.find("]")] if "]" in s else s[1:]
    m = _V4_PORT.fullmatch(s)
    if m:
        s = m.group(1)
    if _V4.fullmatch(s):
        return s
    if ":" not in s or "%" in s:
        return ""
    try:
        a = ipaddress.IPv6Address(s)
    except ValueError:
        return ""
    return str(a.ipv4_mapped or a)


def norm_net(s: str) -> str:
    """An entry of a list as ipaddress.ip_network reads it: an address in any form that norm_ip takes,
    or a network whose address stands in brackets or in the IPv4-in-IPv6 form. Any other text is
    returned as it is, for ip_network to refuse, so that no part of an entry is dropped."""
    addr, slash, size = s.partition("/")
    bare = _BRACKETS.fullmatch(addr)
    if bare is None and "[" in addr or slash and (bare and bare[2] or _V4_PORT.fullmatch(bare[1] if bare else addr)):
        return s                                    # text after the bracket, or a port and a length
    ip = norm_ip(addr)
    if not slash or not ip:
        return ip or s
    if ":" in addr and ":" not in ip:               # ::ffff:203.0.113.0/120 is 203.0.113.0/24
        size = str(int(size) - 96) if _LENGTH.fullmatch(size) else "-"
    return f"{ip}/{size}"


def subnet_of(ip: str) -> str:
    """'198.51.100.23' -> '198.51.100.0/24'; IPv6 -> /64. `ip` is a norm_ip result."""
    if ":" not in ip:
        return ip[:ip.rfind(".")] + ".0/24" if ip else ""
    return _subnet6(ip)


@lru_cache(maxsize=CACHE)
def _subnet6(ip: str) -> str:
    return str(ipaddress.ip_network(ip + "/64", strict=False))


class CidrSet:
    """Address membership in a list of CIDRs (or single addresses)."""

    def __init__(self, cidrs: Iterable[str]) -> None:
        self.nets: list[tuple[int, int, int]] = []       # (version, network, mask)
        for c in cidrs:
            n = ipaddress.ip_network(c, strict=False)
            self.nets.append((n.version, int(n.network_address), int(n.netmask)))

    def __contains__(self, ip: str) -> bool:
        if not ip or not self.nets:
            return False
        a = ipaddress.ip_address(ip)
        n = int(a)
        return any(v == a.version and n & mask == net for v, net, mask in self.nets)


_MICROSOFT = CidrSet(lexicons.MICROSOFT_RANGES)
_PRIVATE = CidrSet(lexicons.PRIVATE_RANGES)


@lru_cache(maxsize=CACHE)
def ip_class(ip: str) -> str:
    """none | private | microsoft | public. Only `public` addresses say anything about who
    sent the mail."""
    if not ip:
        return "none"
    if ip in _PRIVATE:
        return "private"
    return "microsoft" if ip in _MICROSOFT else "public"


# ----------------------------------------------------------------------- sender lists

class SenderMatcher:
    """A list of addresses, domains (subdomains included), IP addresses and CIDRs. An IP address may
    have a port, brackets or the IPv4-in-IPv6 form, as message rows may (`norm_net`)."""

    def __init__(self, entries: Iterable[str]) -> None:
        self.addresses: set[str] = set()
        self.domains: set[str] = set()
        cidrs: list[str] = []
        for raw in entries:
            e = raw.strip().lower()
            if "@" in e[1:]:
                self.addresses.add(norm_addr(e))
            elif e[:1] == "[" or ":" in e or re.fullmatch(r"[0-9./]+", e):
                e = norm_net(e)
                try:
                    ipaddress.ip_network(e, strict=False)
                except ValueError:
                    raise ValueError(f"not an address or CIDR: {raw!r}") from None
                cidrs.append(e)
            elif e:
                self.domains.add(e.lstrip("@").removeprefix("*."))
        self.cidrs = CidrSet(cidrs)

    def __bool__(self) -> bool:
        return bool(self.addresses or self.domains or self.cidrs.nets)

    def match(self, address: str, domain: str, ips: Iterable[str] = ()) -> str:
        """'address', 'domain', 'network' or ''."""
        if address and address in self.addresses:
            return "address"
        if self.domains and in_domains(domain, self.domains):
            return "domain"
        if self.cidrs.nets and any(ip in self.cidrs for ip in ips):
            return "network"
        return ""


# ------------------------------------------------------------------------ look-alike names

def puny_decode(label: str) -> str:
    """RFC 3492: 'xn--...' -> its Unicode form; anything malformed is returned unchanged.
    Written out because the browser has no punycode decoder either."""
    if label[:4] != "xn--":
        return label
    body = label[4:]
    i = body.rfind("-")
    out = list(body[:i]) if i > 0 else []
    pos = i + 1 if i > 0 else 0
    n, at, bias = 128, 0, 72
    while pos < len(body):
        old, w, k = at, 1, 36
        while True:
            if pos >= len(body):
                return label
            c = body[pos]
            pos += 1
            if "a" <= c <= "z":
                digit = ord(c) - 97
            elif "0" <= c <= "9":
                digit = ord(c) - 22
            else:
                return label
            at += digit * w
            t = 1 if k <= bias else 26 if k >= bias + 26 else k - bias
            if digit < t:
                break
            w *= 36 - t
            k += 36
        size = len(out) + 1
        delta = (at - old) // (700 if old == 0 else 2)
        delta += delta // size
        k = 0
        while delta > 455:
            delta //= 35
            k += 36
        bias = k + 36 * delta // (delta + 38)
        n += at // size
        at %= size
        if n > 0x10FFFF or 0xD800 <= n <= 0xDFFF:
            return label
        out.insert(at, chr(n))
        at += 1
    return "".join(out)


_MARKS = re.compile(r"[\u0300-\u036f]")


@lru_cache(maxsize=CACHE)
def skeleton(label: str) -> str:
    """What a domain label looks like: punycode decoded, accents dropped, look-alike letters
    and digits folded ('c0ntos\u043e' -> 'contoso', 'rn' -> 'm')."""
    s = _MARKS.sub("", unicodedata.normalize("NFD", puny_decode(label).lower()))
    s = "".join(lexicons.CONFUSABLES.get(c, c) for c in s)
    for a, b in lexicons.CONFUSABLE_PAIRS:
        s = s.replace(a, b)
    return s


def edit_distance(a: str, b: str, limit: int) -> int:
    """Optimal string alignment distance (insert, delete, replace, swap neighbours), or
    limit + 1 when it is larger than `limit`."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            d = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                d = min(d, prev2[j - 2] + 1)
            cur.append(d)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return min(prev[-1], limit + 1)


def name_of(reg: str) -> str:
    """The first label of a registrable domain: 'contoso.co.uk' -> 'contoso'."""
    return reg.split(".", 1)[0]


# ----------------------------------------------------------------------------- context

_BRAND_SKELETONS = tuple((b, skeleton(b), lexicons.BRANDS[b]) for b in sorted(lexicons.BRANDS))
_OFFICIAL = frozenset(d for doms in lexicons.BRANDS.values() for d in doms)
_WORD = re.compile(r"[-_]+")
PARTNER_NAME, PARTNER_NEAR = 4, 7       # shortest names of correspondents compared: equal, one edit


def is_official(domain: str) -> bool:
    """A well-known service or company of the brand list sends from here."""
    return registrable(domain) in _OFFICIAL


def _holds(skel: str, target: str) -> bool:
    """The words of `target` stand in `skel` one after the other: 'contoso-login', 'contoso'."""
    return "-" + "-".join(_WORD.split(target)) + "-" in "-" + "-".join(_WORD.split(skel)) + "-"


def _shorter(s: str) -> set[str]:
    """`s` and every string made by dropping one character of it. Two strings one edit apart
    share a member."""
    return {s} | {s[:i] + s[i + 1:] for i in range(len(s))}


class Context:
    """A Config and the own domains with the look-ups derived from them. One per run.
    `partners`: registrable domains the organisation exchanges mail with (from the baseline)."""

    def __init__(self, cfg: Config, own: Iterable[str], partners: Iterable[str] = ()) -> None:
        self.cfg = cfg
        self.target = None              # target.Target: only the mail of these source addresses is here
        self.cold = False               # no baseline: nothing is compared with the past
        self.own = frozenset(own)
        self.known = SenderMatcher(cfg.known_senders)
        self.threat = SenderMatcher(cfg.threat_senders)
        trusted = {registrable(d) for d in (*self.own, *cfg.partner_domains, *cfg.protected_domains)}
        self.trusted = frozenset(trusted)
        self.targets = tuple((t, name_of(t), skeleton(name_of(t))) for t in sorted(trusted)
                             if not is_freemail(t))
        self.vips = {_plain(local_of(v)): local_of(v) for v in sorted(cfg.vips)}
        self.partners = {}                              # skeleton of a name -> domains
        self.near_partners: dict[str, list[str]] = {}   # shortened skeleton -> skeletons
        for d in sorted(set(partners) - self.trusted):
            skel = skeleton(name_of(d))
            if len(skel) < PARTNER_NAME or is_freemail(d):
                continue
            if skel not in self.partners and len(skel) >= PARTNER_NEAR:
                for s in _shorter(skel):
                    self.near_partners.setdefault(s, []).append(skel)
            self.partners.setdefault(skel, []).append(d)
        self._look: dict[str, tuple[str, str] | None] = {}
        self._brand: dict[str, str] = {}

    def is_own(self, domain: str) -> bool:
        return in_domains(domain, self.own)

    def lookalike(self, domain: str) -> tuple[str, str] | None:
        """(imitated domain, how) for an external domain that looks like an own, partner or
        protected one; how = same-name | confusable | near | embedded."""
        if domain not in self._look:
            self._look[domain] = self._lookalike(domain)
        return self._look[domain]

    def _lookalike(self, domain: str) -> tuple[str, str] | None:
        reg = registrable(domain)
        if not reg or reg in self.trusted or is_freemail(reg) or self.is_own(domain):
            return None
        name = name_of(reg)
        skel = skeleton(name)
        for t, tname, tskel in self.targets:
            if len(tskel) >= 4 and skel == tskel:
                return t, ("same-name" if name == tname else "confusable")
        for t, _, tskel in self.targets:
            limit = 2 if len(tskel) >= 9 else 1 if len(tskel) >= 5 else 0
            if limit and edit_distance(skel, tskel, limit) <= limit:
                return t, "near"
        above = domain.split(".")[:-1 - reg.count(".")]     # the labels below the registered name
        above = [] if reg in _OFFICIAL else [skeleton(x) for x in above]
        for t, _, tskel in self.targets:
            if len(tskel) >= 4 and any(_holds(s, tskel) for s in (skel, *above)):
                return t, "embedded"
            if len(tskel) >= 6 and (skel.startswith(tskel) or skel.endswith(tskel)):
                return t, "embedded"
            if domain.startswith(t + ".") or "." + t + "." in domain:
                return t, "embedded"        # contoso.com.sign-in.example
        return None

    def partner_lookalike(self, domain: str) -> tuple[str, str] | None:
        """(imitated domain, how) for a domain whose name looks like that of a correspondent; how =
        same-name | confusable | near. For senders without history only: companies own many names."""
        reg = registrable(domain)
        if not reg or reg in self.trusted or is_freemail(reg):
            return None
        name = name_of(reg)
        skel = skeleton(name)
        same = self.partners.get(skel, ())
        if reg in same:
            return None
        if same:
            t = next((d for d in same if name_of(d) == name), None)
            return (t, "same-name") if t else (same[0], "confusable")
        close = {k for s in _shorter(skel) for k in self.near_partners.get(s, ())}
        close = sorted(k for k in close if edit_distance(skel, k, 1) <= 1)
        return (self.partners[close[0]][0], "near") if close else None

    def brand(self, domain: str) -> str:
        """The well-known brand named in a domain that is not that brand's, or ''."""
        if domain not in self._brand:
            self._brand[domain] = self._brand_in(domain)
        return self._brand[domain]

    def _brand_in(self, domain: str) -> str:
        reg = registrable(domain)
        if not reg or reg in self.trusted or is_freemail(reg) or self.is_own(domain):
            return ""
        labels = domain.split(".")
        names = labels[:len(labels) - reg.count(".")]       # without the public suffix
        skels = [skeleton(x) for x in names]
        words = {w for s in skels for w in _WORD.split(s)}
        for brand, skel, official in _BRAND_SKELETONS:
            if reg in official:
                return ""
            if skel in words or len(skel) >= 6 and any(s.startswith(skel) or s.endswith(skel)
                                                       for s in skels):
                return brand
        return ""

    def vip(self, address: str) -> str:
        """The VIP whose local part an external address uses, or ''."""
        return self.vips.get(_plain(local_of(address)), "") if self.vips else ""


_VIP_DROP = re.compile(r"[._-]|[0-9]+$")


def _plain(local: str) -> str:
    """'jane.doe', 'jane_doe7' -> 'janedoe'."""
    return _VIP_DROP.sub("", local.lower())
