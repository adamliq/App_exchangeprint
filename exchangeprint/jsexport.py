"""Tables and test vectors for the browser engine.

``python -m exchangeprint.jsexport --out splunk/ui/src/engine/generated`` writes them from the
Python modules, so that nothing is copied by hand: the Config fields, the word lists, the pattern
library, the catalogue, and expected results of the helpers and modules. Same code, same bytes.
Every address and network in them is a reserved example.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
from collections import Counter
from pathlib import Path

from . import __version__, allowlist, analyst, archetypes, campaigns, catalogue, engine, lexicons, messages, progress
from .config import (Config, Context, SenderMatcher, domain_of, ip_class, norm_addr, norm_ip, norm_net, registrable, sender_key,
                     subnet_of)
from .embed import HashingEmbedder, dot, percentile, token_hash
from .fingerprint import SIGNAL_KINDS
from .jsonio import canonical, fixed2, whole
from .library import LIBRARY
from .parser import parse_time, read_sender, read_subject, rows_from_text
from .patterns import (COLD_TEXT, CONFIDENCES, FAMILIES, FEATURES, MIN_SCORE, OBS_NET, OBS_SUBJECT, TOP_K, _NEEDS,
                       PatternView, library_version, match)
from .target import PAST_SIGNALS

FILES = ("config.json", "tables.json", "library.json", "catalogue.json", "vectors.json")

ADDRESSES = ("Jane.Doe@Contoso.com", " <news@fabrikam.com> ", "bounce-4711@mail.fabrikam.com",
             "SMTP:x@contoso.com", "jane+tag@contoso.com", "<>", "", "MicrosoftExchange329e71ec88ae4615bbc36ab6ce41109e",
             "user@xn--bcher-kva.example", "a@b@contoso.co.uk", "bob_123456@gmail.com",
             "SRS0=ab12=CD=fabrikam.com=joe@contoso.com", "bounces+SRS=x1=Y2@contoso.onmicrosoft.com",
             "a+SRS=x1=Y2=contoso.com=jane4711@forward.example", "srs=contoso.com=jane4711@forward.example",
             "postmaster@fabrikam.com", "MAILER-DAEMON@example.net", "ja\u200bne\u3164@contoso.com", "u10234@contoso.com")
DOMAINS = ("contoso.com", "mail.contoso.com", "shop.example.co.uk", "co.uk", "gmail.com", "cont0so.com",
           "contoso-support.com", "contosso.com", "xn--cntoso-dfg.com", "fabrikam.net", "paypal-secure.example",
           "rnicrosoft.com", "northwindtraders.com", "", "contoso.uk.com", "contoso.netlify.app", "contoso.login.example",
           "login.contoso.co", "contoso.com.sign-in.example", "a.b.contoso.net", "c\u043entoso.com", "tailspintoys.net",
           "tailsp1ntoys.com", "tailspintoy.com", "tailspintoys.com", "wingtip-toys.example")
IPS = ("203.0.113.7", "::ffff:198.51.100.9", "2001:db8:1:2::3", "10.1.2.3", "127.0.0.1", "", "None", "300.1.1.1",
       "2001:DB8::1", "fe80::1", "192.0.2.255", "203.0.113.7:25")
ENTRIES = ("203.0.113.9", "203.0.113.0/24", "203.0.113.9:25", "203.0.113.0/255.255.255.0", "[203.0.113.9]", "[203.0.113.9]:25",
           "[203.0.113.0]/24", "::ffff:203.0.113.9", "::ffff:203.0.113.0/120", "[::ffff:203.0.113.0]/120", "::ffff:cb00:7100/120",
           "::ffff:203.0.113.9/128", "2001:DB8:7::/48", "[2001:db8:7::]/48", "[2001:db8:7::1]", "[2001:db8:7::1]:25", "::/0",
           # refused, never read in part
           "::ffff:203.0.113.0/95", "::ffff:203.0.113.0/x", "[2001:db8:7::]:25/48", "[2001:db8:7::]x", "[2001:db8:7::]/48/1",
           "[2001:db8:7::", "[2001:db8:7::/48]", "[[2001:db8:7::]]", "[203.0.113.0:25]/24", "203.0.113.9:25/24", "203.0.113.0/24:25",
           "203.0.113.0/", "203.0.113.0/33", "[2001:db8:7::]/129", "[bad.example]", "[]")
SUBJECTS = ("RE: Invoice 4711 due 2026-12-14", "FW: Fwd: Your password expires today", "Ihre Rechnung Nr. 17",
            "", "  ", "Action required: verify your account", "Gift cards for the team", "Update my direct deposit",
            "[EXT] Re: Budget 2027", "Payroll change request", "caf\u00e9 menu \U0001F37D", "123456",
            "Shared document: sign in with your password", "a" * 400, "Order #A-17/3 shipped", "Automatic reply: Budget",
            "Accepted: RE: Budget talk", "Out of Office: x", "Automatische Antwort: Urlaub", "Your p\u0430ssw\u043erd expires",
            "\u0420\u0430\u0445\u0443\u043d\u043e\u043a", "pass\U000e0061wo\u3164rd reset", "code \u0661\u0662\u0663\u0664 for bob@m\u00fcnchen.de",
            "New bank details for payment", "You have a new voicemail", "Your parcel could not be delivered", "3 @ 5")
TIMES = ("2026-12-14T08:15:30.1234567", "2026-12-14T08:15:30Z", "2026-12-14 08:15:30", "2026-12-14T08:15:30+02:00",
         "1797235200", "1797235200.5", "", "yesterday", "2026-02-30T00:00:00Z", "/Date(1797235200000)/")
FLOATS = (0.0000005, 0.0000015, 0.0000025, 0.1234565, 0.1234575, 0.6666666666, 1 / 3, 2.5, 1e21, 1e-7, 123456.7890125,
          -0.0000005, 0.1 + 0.2, 1e16, 5e-324)
HALVES = (0.0, 0.004, 0.125, 0.375, 0.5, 0.625, 0.98, 1.0, 1.5, 2.5, 12.5, 37.5, 62.4)


def config_table() -> dict:
    fields = [{"name": f.name, "type": str(f.type), "default": getattr(Config(), f.name)}
              for f in dataclasses.fields(Config)]
    return {"exchangeprint": __version__, "fields": fields}


def tables() -> dict:
    return {**lexicons.tables(), "PROGRESS_STAGES": [list(s) for s in progress.STAGES], "PAST_SIGNALS": list(PAST_SIGNALS)}


def library_table() -> dict:
    return {"version": library_version(LIBRARY), "patterns": [d.to_dict() for d in LIBRARY],
            "families": list(FAMILIES), "confidences": list(CONFIDENCES), "features": list(FEATURES),
            "needs": [[what, arg, need] for (what, arg), need in _NEEDS.items()],
            "cold_text": COLD_TEXT, "min_score": MIN_SCORE, "top_k": TOP_K}


def catalogue_table() -> dict:
    return {"rules": [dataclasses.asdict(r) for r in catalogue.RULES.values()],
            "signals": {k: list(catalogue.signal_ids(k)) for k in SIGNAL_KINDS},
            "churn": analyst.CHURN, "techniques": {k: list(v) for k, v in analyst.TECHNIQUES.items()},
            "actions": [[sorted(kinds), text] for kinds, text in analyst.ACTIONS],
            "default_action": analyst.DEFAULT_ACTION, "stages": list(campaigns.STAGES),
            "caveat": campaigns.CAVEAT}


# -------------------------------------------------------------------------------- vectors

def _context() -> Context:
    cfg = Config.from_dict({"partner_domains": ["northwindtraders.com"], "vips": ["jane.doe"],
                            "threat_senders": ["203.0.113.0/24", "bad.example"],
                            "known_senders": ["news@fabrikam.com"]})
    return Context(cfg, ["contoso.com", "contoso.onmicrosoft.com"], ["tailspintoys.com", "wingtiptoys.com"])


def _embeddings() -> list:
    bags = [{"sig:new_sender": 2.0, "kind:snd": 2.0, "dir:inbound": 1.0},
            {"sig:blocked_mail": 4.0, "pillar:structure": 2.0, "kind:snd": 2.0, "status:spam": 1.193147},
            {"tpl:invoice # due": 1.693147, "lure:payment": 1.0, "kind:rcp": 2.0},
            {f"tpl:word {i}": 1.0 + i / 7 for i in range(40)}, {}]
    e = HashingEmbedder(stop=["kind:rcp"])
    rows = [e.embed_one(b) for b in bags]
    return [{"tokens": b, "cols": list(r), "vals": list(r.values()), "dots": [dot(r, x) for x in rows]}
            for b, r in zip(bags, rows)]


def _views() -> list[PatternView]:
    """One view per pattern that satisfies its required predicates and every other support (heaviest first), and a
    few that satisfy none."""
    out = []
    for k, d in enumerate(LIBRARY):
        feats = {f: 0.0 for f in FEATURES}
        sigs: dict[str, int] = {}
        tags: set[str] = set()
        heavy = sorted(d.support, key=lambda p: -p.weight)
        for p in (*d.require, *d.any_of[:1], *heavy[::2]):
            if p.what == "f":
                feats[p.arg] = float(p.value)
            elif p.what == "sig":
                kind, _, tag = p.arg.split("|")[0].partition(":")
                sigs[kind] = max(sigs.get(kind, 0), int(p.value), 1)
                if tag:
                    tags.add(f"{kind}:{tag}")
        timing = d.timing if d.timing != "any" else ("burst", "steady")[k % 2]
        obs = [{OBS_NET, OBS_SUBJECT}, {OBS_NET}, set()][k % 3]
        out.append(PatternView(d.kinds[0], feats, sigs, tags, timing, obs))
    return out


def _matches() -> list:
    return [{"kind": v.kind, "feats": v.feats, "sigs": v.sigs, "tags": sorted(v.tags), "timing": v.timing,
             "obs": sorted(v.obs), "matches": [m.to_dict() for m in match(LIBRARY, v)],
             "all": [m.id for m in match(LIBRARY, v, keep_all=True)]} for v in _views()]


def _leaders() -> dict:
    """Leader clustering and emerging groups over small hand-made rows."""
    e, arch = HashingEmbedder(), archetypes.Archetypes()
    steps = []
    for i in range(24):
        tokens = {f"tpl:kind {i % 3}": 3.0, "kind:snd": 1.0, f"dir:{i % 2}": 0.5, f"x:{i}": 0.7 + i / 50}
        arch.learn(f"s{i}", f"snd:a{i % 5}@fabrikam.com", f"2026-12-{4 + i // 4:02d}", e.embed_one(tokens), tokens)
        steps.append(tokens)
    live = [(i % 3 if i % 7 else -1, "2026-12-14", f"k{i % 4}") for i in range(60)]
    rows, vanished, drift = archetypes.population_report(arch, live, 24.0)
    items = [{"sid": f"n{i}", "entity": f"snd:n{i}@fabrikam.com", "key": f"n{i % 5}", "severity": 1 + i % 3,
              "tokens": {"sig:blocked_mail": 4.0, f"tpl:lure {i % 2}": 5.0}, "pattern": "newsletter" if i % 2 else None}
             for i in range(12)]
    found = archetypes.emerging([{**x, "row": e.embed_one(x["tokens"])} for x in items])
    return {"tokens": steps, "state": arch.to_dict(), "names": {str(k): v for k, v in arch.names().items()},
            "live": [list(x) for x in live], "archetypes": rows, "vanished": vanished, "drift": drift,
            "emerging_items": items, "emerging": found}


def _chains() -> list:
    def ev(stage: str, ts: float, sid: str, suspect: str = "") -> dict:
        return {"stage": stage, "ts": ts, "session_id": sid, "what": f"{stage} in {sid}", "suspect": suspect}

    cases = [
        [ev("attempt", 100.0, "a")],
        [ev("attempt", 100.0, "a"), ev("delivery", 160.5, "a")],
        [ev("delivery", 50.0, "b"), ev("delivery", 200.0, "a"), ev("engagement", 300.0, "v", "a"),
         ev("account_misuse", 250.0, "v"), ev("account_misuse", 900.0, "v"), ev("internal_spread", 950.0, "v")],
        [ev("delivery", 200.0, "a"), ev("engagement", 300.0, "v", "a"), ev("exfil_or_fraud", 900000.0, "v")],
        [ev("engagement", 100.0, "v", "z"), ev("account_misuse", 100.0, "v")]]
    return [{"events": c, "chain": campaigns.kill_chain(c, Config())} for c in cases]


def _allowlists() -> list:
    texts = [
        ("csv", "item,reason,expires\r\nfabrikam.com,\"News, weekly\",2027-01-31\r\n203.0.113.7,x,\r\nA@Contoso.com,,\r\n"),
        ("csv", "sender;reason\nfabrikam.com;x\n"), ("csv", "item,reason\nfabrikam.com,a,b\n203.0.113.9/24,host bits\n"),
        ("txt", "# list\nfabrikam.com  expires=2027-01-31  # newsletter\n198.51.100.0/24\nnot an item\n"),
        ("txt", "co.uk\ngmail.com\n*.fabrikam.com\n0.0.0.0/0\n"),
        ("json", '{"version":1,"entries":[{"item":"fabrikam.com","reason":"x"},{"sender":"2001:db8::/48"}]}'),
        ("json", '{"entries":[]}'), ("json", "[1]"), ("json", '{"version":1,"entries":[{"item":5}]}')]
    out = []
    for fmt, text in texts:
        r = allowlist.parse_text(text, fmt)
        out.append({"format": fmt, "text": text, "result": r, "digest": allowlist.digest(r["entries"]),
                    "export": {f: allowlist.export(r["entries"], f) for f in ("csv", "txt", "json")}})
    return out


def _records() -> dict:
    """Records in the shapes the parser reads, and the rows they become."""
    text = "\n".join(json.dumps(x) for x in (
        {"Organization": "contoso.onmicrosoft.com", "MessageId": "<1@fabrikam.com>", "MessageTraceId": "t1",
         "Received": "2026-12-14T08:15:30.1234567", "SenderAddress": "News@fabrikam.com", "RecipientAddress": "jane.doe@contoso.com",
         "Subject": "Invoice 4711", "Status": "Delivered", "FromIP": "203.0.113.7", "ToIP": None, "Size": "2048"},
        {"id": "t2", "receivedDateTime": "2026-12-14T08:16:00Z", "senderAddress": "", "recipientAddress": "jane.doe@contoso.com",
         "subject": "Undeliverable: hello", "status": "filteredAsSpam", "fromIP": "2001:db8::5", "size": 10},
        {"MessageTraceId": "t3", "Received": "never"}))
    stats: Counter = Counter()
    rows = rows_from_text(text, Config(), stats)
    return {"text": text, "rows": [dataclasses.asdict(r) for r in rows], "stats": dict(stats)}


def _entries() -> list:
    """What a sender list makes of an IP entry: does it hold these two addresses, or the refusal."""
    def read(e: str):
        try:
            nets = SenderMatcher([e]).cidrs
            return [ip in nets for ip in ("203.0.113.9", "2001:db8:7::1")]
        except ValueError as x:
            return str(x)
    return [[e, norm_net(e), read(e)] for e in ENTRIES]


def _own_domains() -> list:
    """Kinds of messages (their domains, how many) and the own domains inferred from them."""
    big = [[["contoso.com", f"x{i}.example"], 40] for i in range(9)] + [[["gmail.com", "contoso.com"], 90]]
    small = [[["shop.contoso.example", f"y{i}.example"], 2] for i in range(4)]
    return [[k, orgs, messages._cover(Counter({frozenset(d): n for d, n in k}), set(orgs))]
            for k, orgs in ((big, []), (big + small, []), (big + [[["fabrikam.com", "x1.example"], 9]], []),
                            (big, ["contoso.com"]), ([[["gmail.com"], 9]], []))]


def _periods() -> list:
    s, out = engine.State(Config()), []
    for times in ([0, 1000, 9000], [4000, 5000], [3000], [20000, 23600, 27201]):
        s.cover(times)
        out.append([times, [list(x) for x in s.learned], [s.has_learned(t) for t in (-1, 0, 4999, 5001, 9000, 25000)]])
    return out


def _cut_array() -> dict:
    text = '[{"MessageTraceId": "t1", "Received": "2026-12-14T08:15:30", "SenderAddress": "a@fabrikam.com", ' \
           '"RecipientAddress": "b@contoso.com", "Status": "Delivered"}, {"MessageTr'
    stats: Counter = Counter()
    rows_from_text(text, Config(), stats)
    return {"text": text, "stats": dict(stats)}


def vectors() -> dict:
    ctx = _context()
    numbers = [i / 7 for i in range(23)]
    return {
        "halves": [[x, whole(x), fixed2(x)] for x in HALVES],
        "own_domains": _own_domains(), "periods": _periods(), "cut_array": _cut_array(),
        "round6": [[x, round(x, 6)] for x in FLOATS], "canonical": [[x, canonical(x)] for x in FLOATS],
        "string_order": sorted(["b", "a", "B", "\u00e9", "\uffee", "\U0001F600", "a#", "a-", ""]),
        "percentile": [[p, percentile(numbers, p)] for p in (0, 0.5, 1, 5, 50, 77.7, 99, 100)], "numbers": numbers,
        "token_hash": [[t, token_hash(t)] for t in ("", "a", "sig:new_sender", "tpl:caf\u00e9 #", "\U0001F600")],
        "embed": _embeddings(),
        "address": [[a, norm_addr(a), domain_of(norm_addr(a)), sender_key(norm_addr(a))] for a in ADDRESSES],
        "sender": [[a, list(read_sender(a))] for a in ADDRESSES],
        "domain": [[d, registrable(d), list(ctx.lookalike(d) or ()), ctx.brand(d) or "",
                    list(ctx.partner_lookalike(d) or ())] for d in DOMAINS],
        "ip": [[i, norm_ip(i), subnet_of(norm_ip(i)), ip_class(norm_ip(i))] for i in IPS],
        "entry": _entries(),
        "subject": [[s, dataclasses.asdict(read_subject(s))] for s in SUBJECTS],
        "time": [[t, parse_time(t)] for t in TIMES], "records": _records(),
        "patterns": _matches(), "archetypes": _leaders(), "kill_chain": _chains(), "allowlist": _allowlists(),
        "eta": [[d, t, s, progress.eta_secs(d, t, s)] for d, t, s in
                ((0, 100, 10), (4, 100, 10), (10, 100, 10), (90, 100, 10), (100, 100, 10), (50, None, 10), (50, 100, 2))]}


def write(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    docs = (config_table(), tables(), library_table(), catalogue_table(), vectors())
    for name, doc in zip(FILES, docs):
        text = json.dumps(doc, sort_keys=True, indent=1, ensure_ascii=True)
        (out / name).write_text(text + "\n", encoding="utf-8", newline="\n")
    return [out / name for name in FILES]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m exchangeprint.jsexport", description=__doc__.split("\n")[0])
    ap.add_argument("--out", default="splunk/ui/src/engine/generated", metavar="DIR")
    for p in write(Path(ap.parse_args(argv).out)):
        print(p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
