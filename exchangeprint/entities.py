"""The Threat senders tables (addresses, domains, source networks), the Threat IPs table (source
addresses) and the Mailboxes table of a report (DESIGN.md sections 9 and 9.1).

Built from the messages, so every sender counts, and joined with the finished anomalies. Counts
of `messages` are messages (one to own and external recipients counts once); `delivered`, `blocked`, `failed` and `other` are recipient rows.
Delivered mail may be in Junk.
"""
from __future__ import annotations

from collections import Counter
from typing import Callable, Mapping, Sequence

from .allowlist import rollup_keys
from .analyst import VERDICTS
from .campaigns import MISUSE, STAGES, misuse_of
from .config import claimed, domain_of, is_freemail
from .fingerprint import foreign_nets, novel_nets
from .parser import BLOCKED, OK, STRUCTURAL

ROWS_MAX = 500                   # quiet rows listed beside every flagged one
SAMPLES = 10
SUBJECTS = 5
IPS_MAX = 16
SHARED_DOMAINS = 5               # sender domains outside findings that make an address a shared one
HOSTS = ("public", "microsoft")  # classes of addresses that name a host on the internet
MISUSE_KINDS = MISUSE | {"internal_spread", "external_forwarding", "large_external_send",
                         "reply_to_suspect", "novel_recipients"}


class Buckets:
    """The time buckets of a report: hours when the window touches at most two UTC days, else
    days."""

    def __init__(self, start: float, end: float) -> None:
        self.unit = "hour" if end // 86400 - start // 86400 <= 1 else "day"
        self.size = 3600 if self.unit == "hour" else 86400
        self.t0 = int(start // self.size) * self.size
        self.n = int((end - self.t0) // self.size) + 1

    def of(self, ts: float) -> int:
        return min(self.n - 1, max(0, int((ts - self.t0) // self.size)))

    def zeros(self) -> list[int]:
        return [0] * self.n


def _top(c: Counter, n: int) -> list[str]:
    """The n most frequent keys, ties by name."""
    return [k for k, _ in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:n]]


class _Sender:
    __slots__ = ("key", "own", "first", "last", "messages", "rcpts", "delivered", "blocked", "failed",
                 "other", "bytes", "lures", "subjects", "doms", "nets", "ips", "series")

    def __init__(self, key: str, own: bool, ts: float, b: Buckets) -> None:
        self.key, self.own, self.first, self.last = key, own, ts, ts
        self.messages = self.delivered = self.blocked = self.failed = self.other = self.bytes = 0
        self.rcpts: set[str] = set()
        self.lures, self.subjects, self.doms = Counter(), Counter(), Counter()
        self.nets, self.ips = Counter(), Counter()
        self.series = b.zeros()

    def add(self, m, b: Buckets) -> None:
        self.first, self.last = min(self.first, m.ts), max(self.last, m.ts)
        self.delivered += m.n_ok
        self.blocked += m.n_blocked
        self.failed += m.n_failed
        self.other += m.n_other
        self.rcpts.update(r[0] for r in m.rcpts)
        if m.again:
            return
        self.messages += 1
        self.bytes += m.size
        self.lures.update(m.lures)
        if m.subject:
            self.subjects[m.subject] += 1
        if m.sreg:
            self.doms[m.sreg] += 1
        if m.ipc == "public":
            self.nets[m.net] += 1
            self.ips[m.ip] += 1
        self.series[b.of(m.ts)] += 1


def _finding_index(anomalies: Sequence[Mapping]) -> dict[tuple[str, str], list[Mapping]]:
    out: dict[tuple[str, str], list[Mapping]] = {}
    for a in anomalies:
        for k in rollup_keys(a):
            out.setdefault(k, []).append(a)
    return out


def _rollup(found: Sequence[Mapping]) -> dict:
    """What the findings of a row add up to."""
    return {
        "anomalies": len(found), "types": sorted({t for a in found for t in a["types"]}),
        "patterns": sorted({a["matched_patterns"][0]["id"] for a in found if a["matched_patterns"]}),
        "campaigns": sorted({a["campaign"] for a in found if a["campaign"]}),
        "mitre": sorted({t for a in found for t in a["analysis"]["attack_techniques"]}),
        "max_risk": max((a["analysis"]["risk_score"] for a in found), default=None),
        "verdict": max((a["analysis"]["verdict"] for a in found), key=VERDICTS.index, default=None)}


def _sender_row(kind: str, s: _Sender, found: Sequence[Mapping], new: bool | None) -> dict:
    return {
        "key": s.key, "kind": kind, "own": s.own, "first_seen": s.first, "last_seen": s.last,
        "messages": s.messages, "recipients": len(s.rcpts), "delivered": s.delivered,
        "blocked": s.blocked, "failed": s.failed, "other": s.other, "bytes": s.bytes,
        "lures": dict(sorted(s.lures.items())), "subjects": _top(s.subjects, SUBJECTS),
        "sender_domains": _top(s.doms, SAMPLES), "networks": _top(s.nets, SAMPLES),
        "source_ips": _top(s.ips, IPS_MAX), "n_ips": len(s.ips),
        "no_ip": s.messages - sum(s.ips.values()), "new": new,
        "delivered_after_block": sum(a["marks"].get("after_block", {}).get("delivered", 0)
                                     for a in found if a["kind"] == found[0]["kind"]),
        **_rollup(found), "series": s.series}


def _cut(rows: list, flagged: Callable, busy: Callable) -> list:
    """Every flagged row and the ROWS_MAX busiest others."""
    rest = sorted((r for r in rows if not flagged(r)), key=busy)[:ROWS_MAX]
    return [r for r in rows if flagged(r)] + rest


def sender_tables(messages: Sequence, anomalies: Sequence[Mapping], profiles,
                  b: Buckets, target=None, cold: bool = False) -> tuple[dict[str, list], dict[str, int]]:
    """({senders, domains, networks}, their full sizes), unsorted (allowlist.apply sorts). Own
    mailboxes are listed as senders only; networks are those of inbound mail, in a targeted run only
    those that belong to the target as a whole. `new` is None without a baseline."""
    tables: dict[str, dict[str, _Sender]] = {"senders": {}, "domains": {}, "networks": {}}

    def add(table: str, key: str, own: bool, m) -> None:
        s = tables[table].get(key)
        if s is None:
            s = tables[table][key] = _Sender(key, own, m.ts, b)
        s.add(m, b)

    whole = target.covers_net if target else lambda net: True
    for m in messages:
        add("senders", m.sender_key or "<>", m.own, m)
        if not m.own and m.sreg:
            add("domains", m.sreg, False, m)
        if m.direction == "inbound" and m.ipc == "public" and m.sender and whole(m.net):
            add("networks", m.net, False, m)
    found = _finding_index(anomalies)
    is_new = {
        "senders": lambda k: not profiles.history("snd:" + k),
        "domains": lambda k: not profiles.popularity("sdoms", k),
        "networks": lambda k: not profiles.popularity("nets", k)}
    kinds = {"senders": "address", "domains": "domain", "networks": "network"}
    out, total = {}, {}
    for t, rows in tables.items():
        total[t] = len(rows)
        kept = _cut(list(rows.values()), lambda s, t=t: (t, s.key) in found,
                    lambda s: (-s.messages, s.key))
        out[t] = [_sender_row(kinds[t], s, found.get((t, s.key), ()), None if cold else is_new[t](s.key))
                  for s in kept]
    if target and not total["networks"] and not target.all_nets:
        total["networks"] = None                    # not evaluated, which is not "none"
    return out, total


# --------------------------------------------------------------------------- source addresses

class _Source(_Sender):
    """Everything that came from one address."""
    __slots__ = ("net", "microsoft", "senders", "boxes", "own_n", "bounces", "freemail", "outside", "bad", "bad_senders",
                 "first_block", "after", "bad_ok", "bad_first", "bad_block", "bad_buckets", "listed", "found", "beside")

    def __init__(self, m, b: Buckets) -> None:
        super().__init__(m.ip, False, m.ts, b)
        self.net, self.microsoft = m.net, m.ipc == "microsoft"
        self.senders, self.boxes, self.bad_senders = Counter(), Counter(), Counter()
        self.own_n = self.bounces = self.freemail = self.bad = self.bad_ok = self.after = 0
        self.outside: set[str] = set()              # sender domains with mail that no finding judges
        self.first_block = self.bad_first = self.bad_block = None
        self.bad_buckets: set[int] = set()
        self.listed = ""                            # what is on the threat list: address | sender
        self.found: list[Mapping] = []              # the findings credited to it
        self.beside: list[Mapping] = []             # the others whose sessions hold mail from it

    @property
    def shared(self) -> str | None:
        """Why this address certainly or evidently serves many senders, or None."""
        return "microsoft" if self.microsoft else "domains" if len(self.outside) >= SHARED_DOMAINS else None

    def see(self, m, bad: bool, judged: bool, b: Buckets) -> None:
        """One message, or half of one, in time order; `bad`: it belongs to a credited finding;
        `judged`: to one with a reason beyond an IP entry of the threat list."""
        self.add(m, b)
        if m.direction in ("inbound", "internal"):
            self.boxes.update(r[0] for r in m.rcpts if r[1] in OK)
        if m.again:
            return
        self.senders[m.sender_key or "<>"] += 1
        self.own_n += m.own
        self.bounces += not m.sender
        self.freemail += is_freemail(m.sdom)
        if m.n_ok and self.first_block is not None and m.ts > self.first_block:
            self.after += 1
        if m.n_blocked and self.first_block is None:
            self.first_block = m.ts
        if not judged and m.sreg and not m.own:
            self.outside.add(m.sreg)
        if not bad:
            return
        self.bad += 1
        self.bad_ok += m.n_ok > 0
        self.bad_senders[m.sender_key or "<>"] += 1
        self.bad_buckets.add(b.of(m.ts))
        if self.bad_first is None:
            self.bad_first = m.ts
        if m.n_blocked and self.bad_block is None:
            self.bad_block = m.ts


def by_ip_entry(a: Mapping) -> bool:
    """Its one signal above severity 1 is an IP entry of the threat list. That says who listed the
    address, not what its senders did, so such a finding cannot make a mail service look unshared."""
    signals = {s["kind"]: s for s in a["signals"]}
    return "threat_list" in signals and signals["threat_list"]["tags"][0] == "network" and not any(
        s["severity"] >= 2 for k, s in signals.items() if k != "threat_list")


def credited(a: Mapping, agg, profiles, ctx) -> list:
    """The messages of a finding's session that speak about the address they came from (DESIGN.md
    9.1). `a` is the finding, `agg` its session with all its messages."""
    if a["kind"] not in ("snd", "dom"):
        return []
    ms = [v.message for v in agg.msgs if not v.message.again and v.message.ipc in HOSTS]
    signals = {s["kind"]: s for s in a["signals"]}
    nets = {m.net for m in ms if m.ipc == "public"}
    about: set[str] = set()                         # the networks that the finding is about
    if "novel_source_net" in signals:
        about.update(novel_nets(a["entity"], nets, profiles))
    if a["own"] and "own_domain_spoof" in signals:
        forged = agg.marks.get("forged")
        about.update([forged["net"]] if forged else foreign_nets(agg, nets, profiles))
    basis = signals["threat_list"]["tags"][0] if "threat_list" in signals else ""
    if basis in ("address", "domain"):
        return ms
    if not a["own"] and a["entity"] != "snd:<>":
        if "novel_source_net" not in signals and not by_ip_entry(a):
            return ms
    return [m for m in ms if m.net in about or basis and m.ip in ctx.threat.cidrs]


def _on_freemail(found: Sequence[Mapping]) -> bool:
    """The worst verdict rests on senders of free-mail domains alone: their mail normally comes from
    the provider's servers, so it says little about the address."""
    worst = _rollup(found)["verdict"]
    return bool(found) and all(is_freemail(domain_of(a["entity"])) for a in found if a["analysis"]["verdict"] == worst)


def _ip_row(s: _Source, profiles, ctx) -> dict:
    """Not compared with a baseline that is not there, nor with a network of which only this address
    is known: None."""
    users = None if s.shared == "microsoft" or ctx.cold else profiles.popularity("nets", s.net)
    return {
        "key": s.key, "kind": "ip", "network": s.net, "shared": s.shared, "freemail": s.freemail,
        "threat_list": s.listed or None, "new_net": None if users is None else not users,
        "net_senders": users, "first_seen": s.first, "last_seen": s.last, "messages": s.messages,
        "own_messages": s.own_n, "bounces": s.bounces, "recipients": len(s.rcpts),
        "mailboxes": _top(s.boxes, SAMPLES), "n_mailboxes": len(s.boxes), "delivered": s.delivered,
        "blocked": s.blocked, "failed": s.failed, "other": s.other, "bytes": s.bytes,
        "lures": dict(sorted(s.lures.items())), "subjects": _top(s.subjects, SUBJECTS),
        "senders": _top(s.senders, SAMPLES), "n_senders": len(s.senders),
        "sender_domains": _top(s.doms, SAMPLES), "n_domains": len(s.doms), "other_domains": len(s.outside),
        "finding_messages": s.bad, "finding_delivered": s.bad_ok, "finding_senders": _top(s.bad_senders, SAMPLES),
        "n_finding_senders": len(s.bad_senders), "first_block": s.first_block,
        "delivered_after_block": s.after,
        "time_to_block": None if s.bad_block is None else s.bad_block - s.bad_first,
        "freemail_finding": _on_freemail(s.found), "network_findings":
            sum(a["kind"] == "net" for a in s.beside) if not ctx.target or ctx.target.covers_net(s.net) else None,
        "sessions": [a["session_id"] for a in s.found], "uncredited": [a["session_id"] for a in s.beside],
        **_rollup(s.found), "series": s.series}


def _sum(rows: Sequence[Mapping]) -> dict:
    out = {"ips": len(rows), "flagged": sum(r["anomalies"] > 0 for r in rows),
           "network_only": sum(not r["anomalies"] and (r["network_findings"] or 0) > 0 for r in rows),
           "likely_malicious": sum(r["verdict"] == VERDICTS[2] for r in rows),
           "suspicious": sum(r["verdict"] == VERDICTS[1] for r in rows),
           "listed": sum(r["threat_list"] is not None for r in rows),
           "new_nets": sum(r["new_net"] is True for r in rows),
           "after_block_ips": sum(r["delivered_after_block"] > 0 for r in rows)}
    for k in ("messages", "finding_messages", "delivered", "blocked", "failed", "other", "bytes",
              "delivered_after_block"):
        out[k] = sum(r[k] for r in rows)
    return out


def ip_table(messages: Sequence, flagged: Sequence[tuple[Mapping, object]], profiles, ctx,
             b: Buckets) -> tuple[list[dict], dict, int]:
    """(rows, totals, full size) of the source addresses, rows unsorted. `flagged` pairs every
    anomaly with its session."""
    found: dict[str, list] = {}                     # address -> findings credited to it
    beside: dict[str, list] = {}                    # address -> the others whose sessions hold its mail
    bad: set[str] = set()                           # keys of the messages of credited findings
    judged: set[str] = set()                        # of those with a reason beyond an IP entry
    lost = 0
    for a, agg in flagged:
        ms = credited(a, agg, profiles, ctx)
        bad.update(m.key for m in ms)
        if not by_ip_entry(a):
            judged.update(m.key for m in ms)
        mine = {m.ip for m in ms}
        for ip in mine:
            found.setdefault(ip, []).append(a)
        for ip in {v.message.ip for v in agg.msgs} - mine:
            beside.setdefault(ip, []).append(a)
        if not ms and a["kind"] == "snd" and not a["own"] and a["entity"] != "snd:<>":
            lost += 1
    rows: dict[str, _Source] = {}
    for m in messages:
        if m.ipc in HOSTS and m.ip not in rows and (m.direction == "inbound" or m.ip in found):
            rows[m.ip] = _Source(m, b)
    left = dict.fromkeys(("own_messages", "own_ips", "private_messages", "no_ip_messages", "inbound_private",
                          "inbound_no_ip"), 0)
    own_ips = set()
    threat: dict[str, bool] = {}                    # sender -> on the threat list
    for m in messages:
        s = rows.get(m.ip) if m.ipc in HOSTS else None
        if s is None:
            if not m.again:
                if m.ipc in HOSTS:
                    left["own_messages"] += 1
                    own_ips.add(m.ip)
                else:
                    kind = "private" if m.ipc == "private" else "no_ip"
                    left[kind + "_messages"] += 1
                    left["inbound_" + kind] += m.direction == "inbound"
            continue
        s.see(m, m.key in bad, m.key in judged, b)
        if ctx.threat and not s.listed and not m.own and m.sender:
            if m.sender not in threat:
                threat[m.sender] = any(ctx.threat.match(x, domain_of(x)) for x in (m.sender, claimed(m.sender)))
            if threat[m.sender]:
                s.listed = "sender"
    left["own_ips"] = len(own_ips)
    series = {k: b.zeros() for k in ("ips", "likely_malicious", "messages", "finding_messages")}
    out = []
    for s in rows.values():
        s.found = found.get(s.key, [])
        s.beside = beside.get(s.key, [])
        if s.key in ctx.threat.cidrs:
            s.listed = "address"
        r = _ip_row(s, profiles, ctx)
        for i, n in enumerate(s.series):
            series["ips"][i] += n > 0
            series["messages"][i] += n
        if r["verdict"] == VERDICTS[2] and not r["shared"] and not r["freemail_finding"]:
            for i in s.bad_buckets:
                series["likely_malicious"][i] += 1
        out.append(r)
    for m in messages:
        if m.key in bad:
            series["finding_messages"][b.of(m.ts)] += 1
    kept = _cut(out, lambda r: r["anomalies"] or r["network_findings"] or r["threat_list"],
                lambda r: (-r["messages"], r["key"]))
    keys = {r["key"] for r in kept}
    totals = {"all": _sum(out), "shared": _sum([r for r in out if r["shared"]]),
              "freemail": _sum([r for r in out if r["freemail_finding"] and not r["shared"]]),
              "rest": _sum([r for r in out if r["key"] not in keys]), "excluded": left,
              "findings_without_ip": lost, "shared_domains": SHARED_DOMAINS, "series": series}
    if ctx.target:                                  # what the choice of the rows decides, or hides
        left["no_ip_messages"] = left["inbound_no_ip"] = totals["findings_without_ip"] = None
    for part in ("all", "shared", "freemail", "rest"):
        if ctx.target and not ctx.target.all_nets:
            totals[part]["network_only"] = None
        if ctx.cold:
            totals[part]["new_nets"] = None
    return kept, totals, len(out)


# ------------------------------------------------------------------------------ mailboxes

def _stage(row: Mapping, own: Sequence[Mapping]) -> str | None:
    """The furthest kill-chain stage this mailbox reached."""
    kinds = {s["kind"] for a in own for s in a["signals"]}
    misuse = {k for a in own for k in misuse_of({s["kind"]: s["severity"] for s in a["signals"]})}
    reached = []
    if row["suspicious_blocked"]:
        reached.append("attempt")
    if row["suspicious_delivered"]:
        reached.append("delivery")
    if row["engaged"]:
        reached.append("engagement")
    if misuse:
        reached.append("account_misuse")
    if "internal_spread" in kinds:
        reached.append("internal_spread")
    if kinds & {"external_forwarding", "large_external_send"} or (
            row["engaged"] and "recipient_fanout" in misuse):
        reached.append("exfil_or_fraud")
    return max(reached, key=STAGES.index, default=None)


def mailbox_table(messages: Sequence, anomalies: Sequence[Mapping], profiles,
                  b: Buckets, target=None, cold: bool = False) -> tuple[list[dict], int]:
    """(rows, full size) of the own mailboxes with inbound or outbound mail. Suspicious mail is
    mail of an external sender with an unsuppressed anomaly that is not benign. A targeted run lists
    who got mail from the target; what the mailboxes sent themselves is None there."""
    bad = {a["entity"][4:]: a for a in anomalies
           if a["kind"] == "snd" and not a["own"] and not a["suppressed"] and a["entity"] != "snd:<>"
           and a["analysis"]["verdict"] != VERDICTS[0]}
    boxes: dict[str, dict] = {}

    def box(addr: str) -> dict:
        r = boxes.get(addr)
        if r is None:
            r = boxes[addr] = {"address": addr, "inbound": 0, "delivered": 0, "blocked": 0,
                               "external_senders": set(), "first_contact": 0, "suspicious_delivered": 0,
                               "suspicious_blocked": 0, "suspicious_senders": Counter(), "outbound": 0,
                               "external_recipients": set(), "series": b.zeros()}
        return r

    known: dict[str, bool] = {}
    for m in messages:
        if m.direction == "outbound" and m.sender:
            if target:
                continue
            r = box(m.sender)
            r["outbound"] += 1
            r["external_recipients"].update(x[0] for x in m.rcpts)
            r["series"][b.of(m.ts)] += 1
        elif m.direction == "inbound":
            sender = m.sender_key or "<>"
            if sender not in known:
                known[sender] = bool(profiles.history("snd:" + sender))
            for addr, status, _ in m.rcpts:
                if status in STRUCTURAL:
                    continue
                r = box(addr)
                ok, blocked = status in OK, status in BLOCKED
                r["inbound"] += 1
                r["delivered"] += ok
                r["blocked"] += blocked
                r["external_senders"].add(sender)
                r["first_contact"] += not known[sender]
                r["series"][b.of(m.ts)] += 1
                if sender in bad:
                    r["suspicious_delivered"] += ok
                    r["suspicious_blocked"] += blocked
                    if ok or blocked:
                        r["suspicious_senders"][sender] += 1
    own_found: dict[str, list] = {}
    for a in anomalies:
        if a["own"] and not a["suppressed"] and not target:
            own_found.setdefault(a["entity"][4:], []).append(a)
    rows = _cut(list(boxes.values()), lambda r: r["address"] in own_found or r["suspicious_senders"],
                lambda r: (-r["inbound"], -r["outbound"], r["address"]))
    out = []
    for r in rows:
        own = own_found.get(r["address"], [])
        kinds = {s["kind"] for a in own if a["kind"] == "snd" for s in a["signals"]}
        senders = r["suspicious_senders"]
        r = {**r, "external_senders": len(r["external_senders"]),
             "external_recipients": len(r["external_recipients"]),
             "suspicious_senders": _top(senders, SAMPLES),
             "campaigns": sorted({a["campaign"] for a in own + [bad[s] for s in senders] if a["campaign"]}),
             "engaged": "reply_to_suspect" in kinds, "misuse": sorted(kinds & MISUSE_KINDS),
             "max_risk": max((a["analysis"]["risk_score"] for a in own), default=None)}
        r["stage"] = _stage(r, own)
        if target:
            r.update(dict.fromkeys(("outbound", "external_recipients", "engaged", "misuse", "stage")))
        if cold:
            r["first_contact"] = None
        out.append(r)
    out.sort(key=lambda r: (-(-1 if r["max_risk"] is None else r["max_risk"]), -r["suspicious_delivered"],
                            -r["inbound"], r["address"]))
    return out, len(boxes)
