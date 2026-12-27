"""Targeted runs: the mail of one source address or range (DESIGN.md section 16).

`parse_targets` is the one grammar of both engines; only the normalised CIDR texts it gives ever
reach a search. The match is on FromIP, the last host that handed a message over, never on ToIP.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Mapping, Sequence

from .config import _BRACKETS, _V4_PORT, CidrSet, norm_ip

TARGET_VERSION = 1
MAX_TARGETS = 16
MAX_ITEM = 60
MIN_PREFIX = {4: 16, 6: 48}
SUBNET = {4: 24, 6: 64}             # the networks of net: sessions
_BITS = {4: 32, 6: 128}
MESSAGES = {
    "empty": "no address given",
    "too_long": f"longer than {MAX_ITEM} characters",
    "chars": "only an address or a range such as 203.0.113.7, 203.0.113.0/24 or 2001:db8::/64",
    "address": "not an IPv4 or IPv6 address",
    "prefix": "the length after the slash must be 0 to 32 (IPv4) or 0 to 128 (IPv6)",
    "too_broad": "too broad: at least /16 (IPv4) or /48 (IPv6)",
    "too_many": f"more than {MAX_TARGETS} addresses or ranges",
    "mapped": "a range of IPv4-mapped addresses (::ffff:a.b.c.d): give the IPv4 range itself",
}

# What a targeted run leaves out, shows in part, or may show as worse than it is (section 16.3).
NOT_EVALUATED = ("clusters", "population", "networks", "mailbox_floods", "mailbox_activity", "replies",
                 "forwarding", "thread_hijack", "learn")
PARTIAL = ("sender_sessions", "campaigns", "kill_chain", "distributed", "after_block",
           "wording_groups", "allowlist")
CAN_OVERSTATE = ("sender_sessions", "first_contact", "own_domain_spoof", "varied_wording")
WITHOUT_BASELINE = ("outlier", "new_sender", "source_network", "subjects", "recipients", "usual_hours", "usual_volume",
                    "own_domain_spoof", "thread_claim", "varied_wording", "internal_spread", "correspondent_lookalike",
                    "archetypes", "campaign_history")
# signals that a run without a baseline never gives: they compare with the past, or with mail that is not here
PAST_SIGNALS = ("new_sender", "new_domain", "novel_source_net", "novel_template", "novel_recipients", "unusual_hour",
                "volume_spike", "thread_claim", "internal_spread", "own_domain_spoof", "external_forwarding",
                "reply_to_suspect", "inbound_flood")
# kill-chain stages that come from what own mailboxes send
UNSEEN_STAGES = ("engagement", "account_misuse", "internal_spread", "exfil_or_fraud")

# ASCII only, so that both engines split and trim alike
_WS = " \t\n\r\f\v"
_SPLIT = re.compile(r"[ \t\n\r\f\v,]+")
_CHARS = re.compile(r"[0-9A-Fa-f.:/\[\]]*")
_LENGTH = re.compile(r"[0-9]{1,3}")


class TargetError(ValueError):
    """Bad items; `errors` is [{item, code}] in the order given."""

    def __init__(self, errors: Sequence[Mapping]) -> None:
        self.errors = [dict(e) for e in errors]
        super().__init__("invalid target: " + "; ".join(
            (f"{e['item']}: " if e["item"] else "") + MESSAGES[e["code"]] for e in self.errors))


class NoTargetMail(ValueError):
    """The input holds no usable mail of the target; `target` is the report's target block, `unusable`
    the number of its rows that were there and could not be used."""

    def __init__(self, target: Mapping, unusable: int = 0) -> None:
        self.target, self.unusable = dict(target), unusable
        super().__init__(_nothing(target, unusable))


def _nothing(t: Mapping, unusable: int) -> str:
    got, w = t["input"], t["window"]
    where = "in the window" if w else "in the input"
    if w or got["window"]:
        where += " {start} to {end}".format(**(w or got["window"]))
    who = f"with this source address ({', '.join(t['cidrs'])})"
    if unusable:
        out = (f"{unusable} message trace row{'s' * (unusable > 1)} {who} {where}, but none could be used: no readable "
               "time or no recipient. ")
    else:
        out = f"no message trace rows {who} {where}. "
    if got["no_ip"] is None:
        out += "Mail that the trace records without a source address cannot be found this way; how much of it there is is not known"
    else:
        out += f"{got['no_ip']} rows there have no source address, so they could not be matched"
    if got["unreadable"]:
        out += f"; {got['unreadable']} records could not be read"
    return out


def split_items(text: str) -> list[str]:
    """The items of a text, separated by commas and blanks."""
    return [x for x in _SPLIT.split(text) if x]


def _parse_one(item: str):
    """(network, None) or (None, error code)."""
    if len(item) > MAX_ITEM:
        return None, "too_long"
    if not _CHARS.fullmatch(item):
        return None, "chars"
    if item.count("/") > 1:
        return None, "prefix"
    addr, slash, size = item.partition("/")
    bare = _BRACKETS.fullmatch(addr)
    inner = bare[1] if bare else addr
    port = bool(bare and bare[2] or _V4_PORT.fullmatch(inner))
    written = 6 if ":" in inner and not _V4_PORT.fullmatch(inner) else 4
    if slash and not (_LENGTH.fullmatch(size) and int(size) <= _BITS[written]):
        return None, "prefix"
    ip = "" if "[" in inner or "]" in inner or slash and port else norm_ip(inner)
    if not ip:
        return None, "address"
    version = 6 if ":" in ip else 4
    bits = int(size) if slash else _BITS[version]
    if slash and version != written:                        # ::ffff:203.0.113.0/120 is 203.0.113.0/24
        bits -= 96
        if bits < 0:
            return None, "mapped"
    if bits < MIN_PREFIX[version]:
        return None, "too_broad"
    return ipaddress.ip_network(f"{ip}/{bits}", strict=False), None


def parse_targets(items: Iterable[str]) -> tuple[list[str], list[str], list[dict]]:
    """(cidrs, query, errors) of a list of addresses and ranges (section 16.1)."""
    query: list[str] = []
    errors: list[dict] = []
    nets: dict[str, object] = {}
    for item in (x.strip(_WS) for x in items):
        if not item:
            continue
        query.append(item)
        net, code = _parse_one(item)
        if code is None and str(net) not in nets:
            if len(nets) < MAX_TARGETS:
                nets[str(net)] = net
            elif all(e["code"] != "too_many" for e in errors):
                code = "too_many"
        if code:
            errors.append({"item": item, "code": code})
    if not query:
        errors.append({"item": "", "code": "empty"})
    order = sorted(nets.values(), key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    return [str(n) for n in order], query, errors


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Target:
    """What a targeted run is about. `window`: (from, to) in epoch seconds, or None for all of the
    input. `prefiltered`: the rows come from a search that already filtered, so what it left out is
    not known."""

    def __init__(self, cidrs: Sequence[str], query: Sequence[str], window=None, prefiltered: bool = False) -> None:
        self.cidrs, self.query = list(cidrs), list(query)
        self.window = (float(window[0]), float(window[1])) if window else None
        self.prefiltered = prefiltered
        self._set = CidrSet(self.cidrs)
        self._nets = [ipaddress.ip_network(c) for c in self.cidrs]
        self._seen: dict[str, bool] = {}

    @classmethod
    def parse(cls, items: str | Iterable[str], window=None, prefiltered: bool = False) -> "Target":
        """TargetError for any bad item."""
        cidrs, query, errors = parse_targets(split_items(items) if isinstance(items, str) else items)
        if errors:
            raise TargetError(errors)
        return cls(cidrs, query, window, prefiltered)

    def contains(self, ip: str) -> bool:
        """`ip` is a norm_ip result."""
        if ip not in self._seen:
            self._seen[ip] = ip in self._set
        return self._seen[ip]

    def in_window(self, ts: float | None) -> bool:
        return self.window is None or ts is None or self.window[0] <= ts < self.window[1]

    def keep(self, row) -> bool:
        return self.contains(row.ip) and self.in_window(row.ts)

    def without_rows(self, ips: Iterable[str]) -> list[str]:
        """The addresses and ranges of the target that none of these addresses belongs to."""
        ips = set(ips)
        return [c for c, one in ((c, CidrSet([c])) for c in self.cidrs) if not any(ip in one for ip in ips)]

    def covers_net(self, key: str) -> bool:
        """All of the network (a subnet_of result) belongs to the target."""
        net = ipaddress.ip_network(key)
        return any(net.version == c.version and net.subnet_of(c) for c in self._nets)

    @property
    def all_nets(self) -> bool:
        """Every /24 and /64 of the target is there as a whole."""
        return all(c.prefixlen <= SUBNET[c.version] for c in self._nets)

    def keep_entity(self, entity: str) -> bool:
        """The sessions a targeted run judges: senders, sender domains and whole networks."""
        return entity[:4] in ("snd:", "dom:") or entity[:4] == "net:" and self.covers_net(entity[4:])

    # ----------------------------------------------------------------------------- report
    def report(self, stats: Mapping[str, int], rows: int = 0, messages: int = 0, sessions: Sequence = (),
               against: Mapping | None = None, own_source: str = "", ips: Iterable[str] = ()) -> dict:
        """report["target"]. `ips`: the source addresses of the rows. `against`: the rows before, within and
        after the baseline; None without one."""
        cold = against is None
        known = not self.prefiltered and "target_records" in stats
        got = {k: stats["target_" + k] if known else None
               for k in ("records", "messages", "no_ip", "outside")}
        span = None if not known or "target_from" not in stats else {
            "start": _iso(stats["target_from"]), "end": _iso(stats["target_to"])}
        return {
            "version": TARGET_VERSION, "query": list(self.query), "cidrs": list(self.cidrs),
            "window": {"start": _iso(self.window[0]), "end": _iso(self.window[1])} if self.window else None,
            "rows": rows, "messages": messages, "sessions": len(sessions),
            "without_rows": self.without_rows(ips),
            "input": {"filtered_by": "splunk" if self.prefiltered else "engine", "window": span, **got,
                      "unreadable": sum(stats.get(k, 0) for k in UNREADABLE) if known else None},
            "networks": sorted({x.entity for x in sessions if x.kind == "net"}),
            "not_evaluated": [x for x in NOT_EVALUATED if x != "networks" or not self.all_nets],
            "partial": [*PARTIAL, *(["own_domains"] if cold and own_source == "inferred" else [])],
            "can_overstate": [*CAN_OVERSTATE, *(["unknown_history"] if cold else [])],
            "baseline": "none" if cold else "used", "without_baseline": list(WITHOUT_BASELINE) if cold else [],
            "against_baseline": None if cold else dict(against)}


UNREADABLE = ("bad_json", "bad_record", "truncated")        # records that could be anybody's


def own_stats(stats: Mapping[str, int]) -> dict[str, int]:
    """The parser's counters without what is not about the target."""
    out = {k: n for k, n in stats.items() if not k.startswith("target_")}
    if "records" in out:
        out["records"] -= out.get("bad_record", 0)
    return {k: 0 if k in UNREADABLE else n for k, n in out.items()}


def unusable(stats: Mapping[str, int]) -> int:
    """How many records of the target the parser read and dropped, when it kept none; 0 if it did not know the target."""
    return own_stats(stats).get("records", 0) if "target_records" in stats else 0


class Sieve:
    """Takes the target's records out of an input, and counts the others."""

    def __init__(self, target: Target) -> None:
        self.target = target
        self.records = self.no_ip = self.outside = 0
        self.keys: set[str] = set()
        self.times: list[float] = []

    def takes(self, ts: float | None, ip: str, key) -> bool:
        """Is a record of this time and address the target's? `key()` gives its message key."""
        t = self.target
        if ts is not None:
            self.times.append(ts)
        if not t.in_window(ts):
            self.outside += 1
            return False
        if t.contains(ip):
            return True
        self.records += 1
        self.no_ip += not ip
        if ts is not None:
            self.keys.add(key())
        return False

    def count(self, rows, stats) -> None:
        """Add to `stats` what was left out; `rows` are those kept."""
        for k, n in (("records", self.records), ("no_ip", self.no_ip), ("outside", self.outside),
                     ("messages", len(self.keys.difference(r.key for r in rows)))):
            stats["target_" + k] = n
        from .parser import in_time
        times = in_time(sorted(self.times), lambda t: t)
        if times:
            stats["target_from"], stats["target_to"] = times[0], times[-1]
