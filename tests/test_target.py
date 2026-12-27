"""Targeted runs (DESIGN.md section 16): the grammar, what is kept, what is and is not said, and the
Splunk search as a superset. The browser engine is compared in test_js_parity.py."""
from __future__ import annotations

import ipaddress
import json
import random
import re
from collections import Counter
from pathlib import Path

import pytest

from conftest import DAY, HOUR, MIN, T0, flat, iso, mail
from exchangeprint import cli, engine, parser, spl, synth
from exchangeprint.config import Config, norm_ip
from exchangeprint.jsonio import canonical
from exchangeprint.target import MESSAGES, NOT_EVALUATED, PAST_SIGNALS, NoTargetMail, Target, TargetError, parse_targets, split_items

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "target.json").read_text(encoding="utf-8"))
BAD, OFFICE = "203.0.113.77", "198.51.100.9"
STAFF = [f"user{i:02d}@contoso.com" for i in range(12)]


def text(records) -> str:
    return "\n".join(map(json.dumps, records)) + "\n"


def state_of(records, **cfg) -> engine.State:
    cfg = Config.from_dict({"own_domains": ["contoso.com"], **cfg})
    return engine.build_baseline(parser.rows_from_text(text(records), cfg, Counter()), cfg)


def run(records, state, target=None, **kw) -> dict:
    stats: Counter = Counter()
    target = Target.parse(target) if isinstance(target, str) else target
    rows = parser.rows_from_text(text(records), state.cfg, stats, target)
    return engine.detect(rows, state, stats=stats, target=target, **kw)


def cold(records, target, **cfg) -> dict:
    return run(records, engine.State(Config.from_dict(cfg)), target, baseline=False)


def found(report, entity) -> dict:
    return next(a for a in report["anomalies"] if a["entity"] == entity)


def signals(report) -> dict[str, set]:
    return {r["entity"]: set(r["signals"]) for r in report["results"]}


# ------------------------------------------------------------------------------- the grammar

def test_vectors():
    for given, want in VECTORS["split"]:
        assert split_items(given) == want
    for v in VECTORS["parse"]:
        assert list(parse_targets(v["items"])) == [v["cidrs"], v["query"], v["errors"]], v["items"]
    assert {e["code"] for v in VECTORS["parse"] for e in v["errors"]} == set(MESSAGES)
    for v in VECTORS["contains"]:
        t = Target([v["cidr"]], [v["cidr"]])
        assert [t.contains(ip) for ip, _ in v["ips"]] == [yes for _, yes in v["ips"]]
        assert [t.covers_net(n) for n, _ in v["nets"]] == [yes for _, yes in v["nets"]] and t.all_nets == v["all_nets"]
    for v in VECTORS["spl"]:
        assert spl.target_search(v["cidrs"]) == v["search"]
    for bad in VECTORS["refused"]:
        with pytest.raises(ValueError):
            spl.target_search([bad])


def test_an_error_names_every_bad_item():
    with pytest.raises(TargetError) as e:
        Target.parse("203.0.113.7, evil.example 10.0.0.0/8")
    assert e.value.errors == [{"item": "evil.example", "code": "chars"}, {"item": "10.0.0.0/8", "code": "too_broad"}]
    assert "evil.example: only an address" in str(e.value) and "10.0.0.0/8: too broad" in str(e.value)


# ------------------------------------------------------------------------------ what is kept

def test_every_spelling_of_the_address_and_never_to_ip():
    base = flat(*(mail(d * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7") for d in range(6)))
    same = ["2001:db8::5", "2001:DB8:0:0:0:0:0:5", "[2001:0db8::0005]:25", " 2001:db8::0.0.0.5 "]
    live = flat(*(mail(7 * DAY + i, f"{'abcd'[i]}@evil.example", STAFF[0], ip=ip) for i, ip in enumerate(same)),
                mail(7 * DAY, "x@other.example", STAFF[1], ip="2001:db8::6"), mail(7 * DAY, "y@other.example", STAFF[1]))
    live[-2]["ToIP"] = "2001:db8::5"
    r = run(live, state_of(base), "2001:db8::5")
    assert (r["rows"], r["messages"], r["target"]["input"]["records"], r["target"]["input"]["no_ip"]) == (4, 4, 2, 1)
    assert run(live, state_of(base), "2001:db8::/64")["rows"] == 5
    mapped = flat(*(mail(7 * DAY + i, "a@evil.example", STAFF[0], ip=ip)
                    for i, ip in enumerate(("::ffff:203.0.113.77", "::FFFF:cb00:714d", "203.0.113.77:2525", "203.0.113.78"))))
    assert run(mapped, state_of(base), BAD)["rows"] == 3


def test_filtered_input_gives_the_report_of_the_full_input():
    """Also with broken records, a stray date, a transient row without the address, and a quiet month."""
    base = flat(*(mail(d * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7") for d in range(6)))
    mine = flat(*(mail(40 * DAY + i * MIN, "it@evil.example", s, "Reset your password", ip=BAD) for i, s in enumerate(STAFF * 12)),
                mail(8 * DAY, "it@evil.example", STAFF[0], "Reset your password", "FilteredAsSpam", ip=BAD),
                mail(900 * DAY, "it@evil.example", STAFF[0], ip=BAD), mail(40 * DAY, "it@evil.example", STAFF[1], ip=BAD))
    mine[-1]["Received"] = "never"
    pending = {**mine[0], "Status": "Pending", "FromIP": None}
    others = flat(mail(9 * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7"), mail(9 * DAY, "", STAFF[2]), [pending])
    state = state_of(base)
    before = canonical(state.to_json())
    full = text(others + mine) + "{broken\n" + '{"nothing": 1}\n'
    for asked in ([BAD], ["203.0.113.0/24"]):
        got = []
        for document, prefiltered in ((full, False), (text(mine), True)):
            t, stats = Target.parse(asked, prefiltered=prefiltered), Counter()
            rows = parser.rows_from_text(document, state.cfg, stats, t)
            got.append(engine.detect(rows, state, stats=stats, target=t))
        inputs = [r["target"].pop("input") for r in got]
        assert canonical(got[0]) == canonical(got[1])
        assert inputs[0] == {"filtered_by": "engine", "records": 14, "messages": 2, "no_ip": 2, "outside": 0, "unreadable": 2,
                             "window": {"start": iso(T0 + 8 * DAY)[:19] + "Z", "end": iso(T0 + 40 * DAY + 143 * MIN)[:19] + "Z"}}
        assert set(inputs[1].values()) == {"splunk", None}
        s = got[0]["parse_stats"]
        # the lone blocked row a month earlier is evidence, not a wrong date
        assert (s["records"], s["rows"], s["bad_time"], s["no_time"], s["bad_json"], s["bad_record"]) == (147, 145, 1, 1, 0, 0)
        assert not any(k.startswith("target") for k in s)
    assert canonical(state.to_json()) == before


def test_the_window_is_applied_and_reported():
    state = state_of(flat(*(mail(d * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7") for d in range(6))))
    live = flat(*(mail(7 * DAY + h * HOUR, "it@evil.example", STAFF[h], ip=BAD) for h in range(10)),
                *(mail(7 * DAY + h * HOUR, "z@other.example", STAFF[h]) for h in range(10)))
    t = Target.parse([BAD], (T0 + 7 * DAY + 2 * HOUR, T0 + 7 * DAY + 5 * HOUR))
    r = run(live, state, t)
    got = r["target"]
    assert (r["rows"], got["input"]["outside"], got["input"]["no_ip"], got["input"]["records"]) == (3, 14, 3, 3)
    assert got["window"] == {"start": "2026-12-08T02:00:00Z", "end": "2026-12-08T05:00:00Z"}


def test_no_mail_is_said_with_the_window_and_the_blank_addresses():
    state = state_of(flat(*(mail(d * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7") for d in range(6))))
    live = mail(7 * DAY, "a@evil.example", STAFF, ip="203.0.113.1") + mail(7 * DAY + HOUR, "", STAFF[0])
    for kw in ({}, {"baseline": False}):
        st = state if not kw else engine.State(state.cfg)
        with pytest.raises(NoTargetMail) as e:
            run(live, st, BAD, **kw)
        assert str(e.value) == ("no message trace rows with this source address (203.0.113.77/32) in the input 2026-12-08T00:00:00Z to "
                                "2026-12-08T01:00:00Z. 1 rows there have no source address, so they could not be matched")
        assert e.value.target["rows"] == 0 and e.value.target["baseline"] == ("none" if kw else "used")
        with pytest.raises(NoTargetMail, match="in the window 2026-12-08T00:00:00Z to 2026-12-09.*how much of it there is is not known"):
            run([], st, Target.parse([BAD], (T0 + 7 * DAY, T0 + 8 * DAY), True), **kw)


# ----------------------------------------------------------------------------- what is not said

def test_a_target_never_learns():
    state = state_of(flat(*(mail(d * DAY, "pat@fabrikam.com", STAFF, ip="198.51.100.7") for d in range(6))))
    live = mail(7 * DAY, "a@evil.example", STAFF, ip=BAD)
    with pytest.raises(ValueError, match="never learns"):
        run(live, state, BAD, learn=True)
    with pytest.raises(ValueError, match="needs a target and an empty state"):
        run(live, state, BAD, baseline=False)
    with pytest.raises(ValueError, match="needs a target"):
        run(live, engine.State(state.cfg), baseline=False)


@pytest.fixture(scope="module")
def tenant():
    """A baseline, and a day on which many things happen that an address alone does not show."""
    day = lambda d: flat(*(mail(d * DAY + 9 * HOUR + i * 600, f"pat{'abcdefghijkl'[i]}@fabrikam.com", r, f"{w} plan", ip="198.51.100.7")
                           for i, (r, w) in enumerate(zip(STAFF, ("budget", "roof", "travel", "audit", "summer", "parking") * 2))),
                         *(mail(d * DAY + 10 * HOUR + i, s, "buyer@fabrikam.com", "Order list", ip=OFFICE) for i, s in enumerate(STAFF)))
    t = 8 * DAY + 11 * HOUR
    live = flat(
        day(8),
        # a lure from BAD, answered from the office; then the mailbox writes to the world from elsewhere
        mail(t, "it@c0ntoso.example", STAFF[:8], "Your password expires", ip=BAD),
        mail(t + HOUR, STAFF[0], "it@c0ntoso.example", "Re: Your password expires", ip=OFFICE),
        mail(t + 2 * HOUR, STAFF[0], [f"x{i}@d{i}.example" for i in range(60)], "Shared document", ip="192.0.2.50"),
        # somebody we wrote to an hour ago answers from BAD
        mail(t, STAFF[3], "new@partner.example", "Invoice question", ip=OFFICE),
        mail(t + HOUR, "new@partner.example", STAFF[3], "Re: Invoice question", ip=BAD),
        # a sender of BAD that is blocked elsewhere first
        mail(t, "news@bulk.example", STAFF[5], "Prize draw today", "FilteredAsSpam", ip="192.0.2.9"),
        mail(t + HOUR, "news@bulk.example", STAFF[5], "Prize draw today", ip=BAD),
        # many answers to one of our own mails through BAD
        mail(t, STAFF[4], [f"p@co{i}.example" for i in range(9)], "Summer party invitation", ip=OFFICE),
        *(mail(t + HOUR + i, f"q@co{i}.example", STAFF[4], "Re: Summer party invitation", ip=BAD) for i in range(9)))
    return state_of(flat(*map(day, range(6)))), live


def test_results_that_need_all_mail_are_left_out_and_named(tenant):
    state, live = tenant
    full, r = run(live, state), run(live, state, BAD)
    assert "reply_to_suspect" in signals(full)["snd:" + STAFF[0]]
    assert any(c["kill_chain"] and "engagement" in [s["stage"] for s in c["kill_chain"]["stages"]] for c in full["campaigns"])
    assert "target" not in full and full["vanished"] is not None
    t = r["target"]
    assert t["not_evaluated"] == list(NOT_EVALUATED) and t["baseline"] == "used" and t["without_baseline"] == []
    assert [r[k] for k in ("clusters", "archetypes", "emerging", "vanished", "drift", "networks")] == [[]] * 6
    assert r["thresholds"]["cluster"] is r["completeness"]["ip"] is r["tables_total"]["networks"] is None
    assert {x["entity"][:4] for x in r["results"]} <= {"snd:", "dom:"} and t["networks"] == []
    for c in r["campaigns"]:
        if c["kill_chain"]:
            assert "engagement" in c["kill_chain"]["not_evaluated"] and not {"engagement", "account_misuse"} & set(c["kill_chain"]["missing"])
    # who got mail from it, and nothing about what they did
    assert {m["address"] for m in r["mailboxes"]} == {*STAFF[:8]}
    for m in r["mailboxes"]:
        assert m["inbound"] and all(m[k] is None for k in ("outbound", "external_recipients", "engaged", "misuse", "stage", "max_risk"))
    [row] = r["ips"]
    assert row["network_findings"] is None and r["ip_totals"]["all"]["network_only"] is None
    assert r["ip_totals"]["excluded"]["no_ip_messages"] is r["ip_totals"]["findings_without_ip"] is None
    want = next(x for x in full["ips"] if x["key"] == BAD)
    assert all(row[k] == want[k] for k in ("messages", "recipients", "delivered", "senders", "first_seen", "new_net", "lures", "shared"))
    assert t["against_baseline"] == {"before": 0, "within": 0, "after": r["rows"]}


def test_nothing_is_said_that_the_outgoing_mail_would_refute(tenant):
    state, live = tenant
    full, r = signals(run(live, state)), signals(run(live, state, BAD))
    assert "thread_claim" not in full["snd:new@partner.example"]
    claim = found_signal(run(live, state, BAD), state, live, "snd:new@partner.example", "thread_claim")
    assert claim is None or claim["severity"] == 1
    # nine partners answer one invitation: no distributed campaign
    assert not any("distributed_template" in s for s in (*full.values(), *r.values()))
    # the blocked copy came from another address: named as partial, not claimed
    assert "delivered_after_block" in full["snd:news@bulk.example"] and "delivered_after_block" not in r["snd:news@bulk.example"]
    t = run(live, state, BAD)["target"]
    assert {"after_block", "distributed", "sender_sessions"} <= set(t["partial"]) and "first_contact" in t["can_overstate"]


def found_signal(report, state, live, entity, kind):
    a = next((a for a in report["anomalies"] if a["entity"] == entity), None)
    return a and next((s for s in a["signals"] if s["kind"] == kind), None)


def test_a_reply_that_answers_nothing_is_not_claimed():
    base = flat(*(mail(d * DAY + i, f"pat{'abcdef'[i]}@fabrikam.com", STAFF[i], ip="198.51.100.7") for d in range(6) for i in range(6)))
    live = mail(7 * DAY, "bo@vendor.example", STAFF[:3], "Re: new bank details for the invoice", ip=BAD)
    state = state_of(base)
    full, r = (found(run(live, state, t), "snd:bo@vendor.example") for t in (None, BAD))
    said = [{s["kind"]: s for s in x["signals"]} for x in (full, r)]
    assert said[0]["thread_claim"]["severity"] == 2 and "never written to" in said[0]["thread_claim"]["text"]
    assert said[1]["thread_claim"]["severity"] == 1 and "mail to it in this window is not part" in said[1]["thread_claim"]["text"]
    assert said[1]["new_sender"]["text"] == "not in the baseline"
    assert "thread_hijack_lure" in [m["id"] for m in full["matched_patterns"]]
    assert "thread_hijack_lure" not in [m["id"] for m in r["matched_patterns"]]


def test_a_flood_and_a_network_need_all_addresses(tenant):
    state, _ = tenant
    flood = flat(*(mail(8 * DAY + i * 2, f"n@s{i}.example", STAFF[0], f"Welcome {i}", ip=f"203.0.113.{i % 4 + 1}") for i in range(160)))
    assert any(x["entity"] == "rcp:" + STAFF[0] for x in run(flood, state)["results"])
    one, all_ = run(flood, state, "203.0.113.1"), run(flood, state, "203.0.113.0/24")
    assert not any(x["entity"][:4] in ("rcp:", "net:") for x in one["results"])
    assert all_["target"]["networks"] == ["net:203.0.113.0/24"] and "networks" not in all_["target"]["not_evaluated"]
    assert [n["key"] for n in all_["networks"]] == ["203.0.113.0/24"] and all_["tables_total"]["networks"] == 1
    assert all(isinstance(x["network_findings"], int) for x in all_["ips"])
    assert "mailbox_floods" in all_["target"]["not_evaluated"]


def test_a_window_over_the_baseline_is_said(tenant):
    state, live = tenant
    old = flat(mail(-3 * DAY, "it@evil.example", STAFF[0], ip="198.51.100.7"), mail(2 * DAY, "it@evil.example", STAFF[0], ip="198.51.100.7"))
    t = run(old + live, state, "198.51.100.7")["target"]
    assert t["against_baseline"] == {"before": 1, "within": 1, "after": 12}


def test_an_address_without_mail_is_named(tenant):
    state, live = tenant
    asked = [BAD, "192.88.99.1", "192.0.2.0/24", "2001:db8::/64", "203.0.113.0/24"]
    assert run(live, state, Target.parse(asked))["target"]["without_rows"] == ["192.88.99.1/32", "2001:db8::/64"]
    assert run(live, state, BAD)["target"]["without_rows"] == []


def test_rows_that_cannot_be_used_are_not_called_none(tenant):
    state, live = tenant
    mine = [{**r, "Received": "never"} for r in mail(8 * DAY, "a@evil.example", STAFF[:2], ip="203.0.113.99")]
    mine += [{**r, "RecipientAddress": ""} for r in mail(8 * DAY, "a@evil.example", STAFF[:1], ip="203.0.113.99")]
    for records, prefiltered in ((live + mine, False), (mine, True)):
        with pytest.raises(NoTargetMail) as e:
            run(records, state, Target.parse("203.0.113.99", prefiltered=prefiltered))
        assert e.value.unusable == 3 and e.value.target["rows"] == 0
        assert str(e.value).startswith("3 message trace rows with this source address (203.0.113.99/32) in the input")
        assert ", but none could be used: no readable time or no recipient. " in str(e.value)
    with pytest.raises(NoTargetMail, match="^no message trace rows") as e:
        run(live, state, "203.0.113.99")
    assert e.value.unusable == 0


def test_a_part_of_a_sender_can_look_worse():
    """The ordinary mail that a mailbox sent from the office is not in the run on its other address."""
    office = flat(*(mail(8 * DAY + i * MIN, STAFF[0], f"c{i}@fabrikam.com", f"Offer {i}", ip=OFFICE) for i in range(8)))
    big = flat(*(mail(8 * DAY + HOUR + i * MIN, STAFF[0], "x@gmail.com", f"Photos {i}", ip=BAD, size=30_000_000) for i in range(6)))
    state = state_of(flat(*(mail(d * DAY, STAFF[0], "c1@fabrikam.com", ip=OFFICE) for d in range(6))))
    score = lambda t: next(m["score"] for m in found(run(office + big, state, t), "snd:" + STAFF[0])["matched_patterns"]
                           if m["id"] == "bulk_external_exfil")
    assert score(BAD) > score(None)
    assert "sender_sessions" in run(big, state, BAD)["target"]["can_overstate"]


# --------------------------------------------------------------------------- without a baseline

def test_without_a_baseline_nothing_is_new(tenant):
    _, live = tenant
    r = cold(live, BAD, own_domains=["contoso.com"])
    t = r["target"]
    assert (t["baseline"], t["against_baseline"], r["baseline"]) == ("none", None, None) and "outlier" in t["without_baseline"]
    assert "own_domains" not in t["partial"] and "unknown_history" in t["can_overstate"]
    assert r["thresholds"]["outlier"] is None and r["score_distribution"] == {"p1": None, "p50": None}
    assert all(x["nn_score"] is None and x["nn_session"] is None and x["archetype"] is None and not x["neighbours"] for x in r["results"])
    assert all(x["new"] is None for x in r["senders"] + r["domains"] + r["campaigns"])
    assert all(m["first_contact"] is None for m in r["mailboxes"])
    assert r["ips"][0]["new_net"] is r["ips"][0]["net_senders"] is r["ip_totals"]["all"]["new_nets"] is None
    a = found(r, "snd:it@c0ntoso.example")                     # the evidence of the window itself counts
    assert a["types"] and a["analysis"]["verdict"] != "benign" and "OUTLIER" not in a["types"]
    assert all(a["features"][k] is None for k in ("established", "history", "first_contact"))
    kinds = {k for s in signals(r).values() for k in s}
    assert not kinds & {"new_sender", "new_domain", "thread_claim", "novel_source_net", "novel_template", "novel_recipients", "unusual_hour"}
    assert not kinds & set(PAST_SIGNALS)
    big = flat(*(mail(8 * DAY + i * MIN, STAFF[0], "x@gmail.com", "Photos", ip=BAD, size=30_000_000) for i in range(6)),
               *(mail(8 * DAY + i, STAFF[1], [f"x{i}@d{i}.example" for i in range(60)], "Shared document", "FilteredAsSpam", ip=BAD) for i in range(3)))
    s = cold(big, BAD, own_domains=["contoso.com"])
    assert found(s, "snd:" + STAFF[0])["matched_patterns"][0]["because"] == [
        "own mailbox", "a large amount of data sent outside", "1 external recipients", "a free-mail recipient"]
    assert "a burst of mail" in json.dumps(found(s, "snd:" + STAFF[1])["matched_patterns"])
    said = json.dumps([x[k] for x in (r, s) for k in ("anomalies", "campaigns")])
    assert not re.search(r"never seen|wrote before|without history|no earlier mail|most before|not in the baseline|than usual|new recipient|unusual", said)


def test_a_longer_window_does_not_hide_an_attack():
    """Without a baseline a subject repeated for days is no routine: nothing vouches for it."""
    def day(d):
        return flat(mail(d * DAY, f"a@co{d}.example", STAFF[0], "Your password expires today", "FilteredAsSpam", ip=BAD),
                    mail(d * DAY + HOUR, f"b@cx{d}.example", STAFF[1], "Your password expires today", ip=BAD))

    def wide(d):
        return flat(*(mail(d * DAY + i * MIN, f"a@s{i}.example", STAFF[i], "Your password expires today", ip=BAD) for i in range(12)))
    for one, kind, per_day in ((day, "delivered_after_block", 1), (wide, "distributed_template", 12)):
        for n in (3, 4, 10):
            r = cold(flat(*map(one, range(n))), BAD, own_domains=["contoso.com"])
            hit = [x for x in r["results"] if x["kind"] == "snd" and kind in x["signals"]]
            assert len(hit) == n * per_day, (kind, n)
            assert r["ips"][0]["verdict"] == "likely_malicious" and any(a["analysis"]["risk_score"] >= 8 for a in r["anomalies"]), (kind, n)


def test_what_is_not_known_does_not_speak_against_a_pattern():
    """DESIGN 16.4: history that nobody looked at is neither missing nor part of the score."""
    wave = flat(*(mail(i * MIN, f"a@s{i}.example", STAFF[i], "Your password expires today", ip=BAD) for i in range(12)))
    a = found(cold(wave, BAD, own_domains=["contoso.com"]), "snd:a@s0.example")
    m = next(m for m in a["matched_patterns"] if m["id"] == "snowshoe_campaign")
    assert m["score"] == 0.833 and m["missing"] == ["no partly blocked"] and "PATTERN" in a["types"]


def test_own_domains_from_little_mail():
    def own(records, **cfg):
        r = cold(records, BAD, **cfg)
        return r["own_domains"], "own_domains" in r["target"]["partial"]
    # one attacker, two domains of ours: the attacker is in every message, and still not ours
    two = flat(*(mail(i, "it@aaa.example", f"u{i}@{d}", ip=BAD) for i, d in enumerate(("contoso.com", "contoso-shop.com") * 4)))
    assert own(two) == ({"domains": ["contoso.com", "contoso.onmicrosoft.com"], "source": "inferred"}, True)
    for r in two:
        r["Organization"] = "tenant9.onmicrosoft.com"
    assert own(two)[0]["domains"] == ["contoso-shop.com", "contoso.com", "tenant9.onmicrosoft.com"]
    # a look-alike with our name does not become ours; an own sender does
    assert own(mail(0, "it@contoso.example", STAFF, ip=BAD))[0]["domains"] == ["contoso.com", "contoso.onmicrosoft.com"]
    assert own(mail(0, STAFF[0], ["a@fabrikam.com", "b@gmail.com"], ip=BAD))[0]["domains"] == ["contoso.com", "contoso.onmicrosoft.com"]
    assert own(two, own_domains=["contoso.com"]) == ({"domains": ["contoso.com", "tenant9.onmicrosoft.com"], "source": "configured"}, False)


# ------------------------------------------------------------------- against the full run

@pytest.fixture(scope="module")
def estate(tmp_path_factory):
    d = tmp_path_factory.mktemp("target")
    paths = synth.generate(d, 7, 10)
    cfg = Config.from_dict(json.loads(paths["config"].read_text(encoding="utf-8")))
    state = engine.build_baseline(parser.read_rows([paths["baseline"]], cfg, Counter()), cfg)
    engine.tune(state, True)
    records = [json.loads(x) for x in paths["live"].read_text(encoding="utf-8").splitlines()]
    return state, records, run(records, state)


# What a targeted run may lack; nothing may be added.
NEEDS_ALL_MAIL = {"delivered_after_block", "distributed_template", "external_forwarding", "reply_to_suspect", "adaptive_retry"}


def test_an_attacker_looks_as_in_the_full_run(estate):
    state, records, full = estate
    whole = {x["session_id"]: x for x in full["results"]}
    risk = {a["session_id"]: a["analysis"]["risk_score"] for a in full["anomalies"]}
    attackers = [x for x in full["ips"] if x["verdict"] == "likely_malicious"][::2]
    shared = [x for x in full["ips"] if x["shared"] == "domains" or x["shared"] == "microsoft"][:4]
    assert len(attackers) >= 10 and shared
    compared = flagged = 0
    for row in attackers + shared:
        r = run(records, state, row["key"])
        [got] = r["ips"]
        assert {k: got[k] for k in COMPLETE} == {k: row[k] for k in COMPLETE}, row["key"]
        assert r["messages"] == got["messages"] and r["target"]["input"]["records"] == full["parse_stats"]["records"] - r["parse_stats"]["records"]
        flagged += bool(got["anomalies"])
        for x in r["results"]:
            f = whole.get(x["session_id"])
            if not f or f["messages"] != x["messages"]:
                continue                                                # its sender used other addresses too
            compared += 1
            assert set(x["signals"]) <= set(f["signals"]) and set(f["signals"]) - set(x["signals"]) <= NEEDS_ALL_MAIL, x["session_id"]
            assert set(x["types"]) <= set(f["types"]), x["session_id"]
            if set(x["signals"]) == set(f["signals"]):
                assert x["nn_score"] == f["nn_score"] and x["top_pattern"] == f["top_pattern"]
        assert all(a["analysis"]["risk_score"] <= risk[a["session_id"]] for a in r["anomalies"] if a["session_id"] in risk
                   and whole[a["session_id"]]["messages"] == a["messages"])
    assert compared > 20 and flagged >= 0.8 * len(attackers)     # the others were found by the mail of many addresses


COMPLETE = ("key", "network", "shared", "threat_list", "new_net", "net_senders", "first_seen", "last_seen", "messages", "own_messages",
            "bounces", "recipients", "mailboxes", "n_mailboxes", "delivered", "blocked", "failed", "other", "bytes", "lures", "subjects",
            "senders", "n_senders", "sender_domains", "n_domains", "first_block", "delivered_after_block")


# ------------------------------------------------------------------------------ the command line

@pytest.fixture(scope="module")
def world(tmp_path_factory, tenant):
    state, live = tenant
    d = tmp_path_factory.mktemp("cli")
    state.save(d / "state")
    (d / "live.jsonl").write_text(text(live), encoding="utf-8")
    (d / "config.json").write_text('{"own_domains": ["contoso.com"]}')
    return d


def test_command_line(world, tmp_path, capsys):
    live, st, rep = str(world / "live.jsonl"), str(world / "state"), str(tmp_path / "r.json")
    before = (world / "state" / "state.json.gz").read_bytes()
    assert cli.main(["detect", live, "--state", st, "--target-ip", f"{BAD}, 192.0.2.9", "--target-ip", "[2001:db8::1]:25", "--report", rep]) == 2
    out = capsys.readouterr().out
    assert "Only mail from 192.0.2.9/32, 203.0.113.77/32, 2001:db8::1/128 (FromIP)" in out and "not evaluated: clusters of look-alike sessions" in out
    assert "does not mean that there was none" in out and "snd:it@c0ntoso.example" in out and "gone quiet" not in out
    assert "no usable message trace rows with this source address: 2001:db8::1/128" in out
    assert json.loads(Path(rep).read_text(encoding="utf-8"))["target"]["query"] == [BAD, "192.0.2.9", "[2001:db8::1]:25"]
    assert cli.main(["detect", live, "--target-ip", BAD, "--no-baseline", "--config", str(world / "config.json")]) == 2
    out = capsys.readouterr().out
    assert "compared with no baseline" in out and "warning" not in out
    cli.main(["detect", live, "--target-ip", OFFICE, "--no-baseline"])
    out = capsys.readouterr().out
    assert "warning: own domains inferred from little mail: contoso.com" in out and "no row; the mail from here is outgoing" in out
    assert cli.main(["detect", live, "--state", st, "--target-ip", "192.88.99.1"]) == cli.EXIT_ERROR
    assert "no message trace rows with this source address (192.88.99.1/32) in the input 2026-12-09" in capsys.readouterr().err
    assert (world / "state" / "state.json.gz").read_bytes() == before


def test_usage_errors(world, capsys):
    live, st = str(world / "live.jsonl"), str(world / "state")
    for args, said in [
            (["--state", st, "--target-ip", "evil.example,203.0.0.0/8"], ["evil.example: only an address", "203.0.0.0/8: too broad"]),
            (["--state", st, "--target-ip", ","], ["no address given"]),
            (["--state", st, "--target-ip", BAD, "--learn"], ["never learns"]),
            (["--state", st, "--no-baseline"], ["needs --target-ip"]),
            (["--state", st, "--no-baseline", "--target-ip", BAD], ["do not give --state"]),
            (["--target-ip", BAD], ["--state is required"]), ([], ["--state is required"]),
            (["--state", st, "--target-ip", BAD, "--config", "c.json"], ["--config goes with --no-baseline"])]:
        assert cli.main(["detect", live, *args]) == cli.EXIT_USAGE, args
        err = capsys.readouterr().err
        assert all(x in err for x in said), err


# ------------------------------------------------------- the Splunk search is a superset

MAJOR = re.compile(r"""[\[\]<>(){}|!;,'"*\s&?+]|--""")
MINOR = re.compile(r"[/:=@.\-$#%\\_]")


class Event:
    """An indexed event as Splunk's default segmentation (full) sees it."""

    def __init__(self, record: dict) -> None:
        self.raw = json.dumps(record)
        self.tokens = {t for t in MAJOR.split(self.raw.lower()) if t}
        self.words = self.tokens | {w for t in self.tokens for w in MINOR.split(t) if w}

    def has(self, terms: str) -> bool:
        """TERM(...), quoted words, AND by juxtaposition, OR, brackets."""
        parts = re.findall(r'TERM\([^)]*\)|"[^"]*"|[()]|OR', terms)
        assert "".join(parts) == terms.replace(" ", "")

        def either():
            ok = every()
            while parts and parts[0] == "OR":
                parts.pop(0)
                ok = every() or ok
            return ok

        def every():
            ok = True
            while parts and parts[0] not in ("OR", ")"):
                p = parts.pop(0)
                if p == "(":
                    hit = either()
                    assert parts.pop(0) == ")"
                elif p[0] == '"':
                    hit = p[1:-1] in self.words
                else:
                    want = p[5:-1]
                    hit = any(t.startswith(want[:-1]) for t in self.tokens) if want[-1] == "*" else want in self.tokens
                ok = hit and ok
            return ok
        ok = either()
        assert not parts
        return ok

    def passes(self, where: str) -> bool:
        """The replace() chain of the macro and the where clause."""
        r = json.loads(self.raw)
        x = r.get("FromIP") if r.get("FromIP") is not None else r.get("fromIP")
        if x is None:
            return False
        steps = re.findall(r'replace\(.*?, "((?:[^"])*)", "([^"]*)"\)', spl.macros()["exchangeprint_source"].replace('"FromIP"', "a").replace('"fromIP"', "b"))
        assert len(steps) == 4
        for pattern, to in steps:
            x = re.sub(pattern, to, x)
        for kind, arg in re.findall(r'(cidrmatch|match)\((?:xp_ip, )?"([^"]*)"', where):
            if kind == "match":
                if re.search(arg, x):
                    return True
                continue
            try:                                            # cidrmatch may not read a dotted quad inside IPv6
                if ("." not in x or ":" not in x) and ipaddress.ip_address(x) in ipaddress.ip_network(arg):
                    return True
            except ValueError:
                pass
        return False


def spellings(ip: str, rnd: random.Random) -> str:
    """One of the many ways to write an address that the parser reads."""
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        x = int(a)
        form = rnd.randrange(8)
        if form < 3:
            out = ip
        elif form == 3:
            out = rnd.choice(("::ffff:", "::FFFF:", "0:0:0:0:0:ffff:", "0000:0000:0000:0000:0000:FfFf:", "0::ffff:", "::0:ffff:")) + ip
        elif form == 4:
            return ip + ":25"
        elif form == 5:
            return f"[{ip}]:2525"
        else:
            out = written6(0xffff << 32 | x, rnd)
    else:
        out = written6(int(a), rnd)
    if rnd.random() < 0.25:
        out = f"[{out}]" + rnd.choice(("", ":25"))
    return rnd.choice(("", "", " ")) + out + rnd.choice(("", "", " "))


def written6(n: int, rnd: random.Random) -> str:
    groups = [n >> 16 * (7 - i) & 0xffff for i in range(8)]
    parts = [f"{g:x}".zfill(rnd.choice((1, 1, 2, 3, 4))) for g in groups]
    if rnd.random() < 0.2:
        parts[6:] = [str(ipaddress.IPv4Address(n & 0xffffffff))]
    runs = [(i, j) for i in range(8) for j in range(i + 1, 9) if j <= len(parts) - (len(parts) == 7) and not any(groups[i:j])]
    out = ":".join(parts)
    if runs and rnd.random() < 0.7:
        i, j = rnd.choice(runs)
        out = ":".join(parts[:i]) + "::" + ":".join(parts[j:])
    return "".join(c.upper() if rnd.random() < 0.3 else c for c in out)


def test_the_search_loses_no_event():
    """Random spellings of random addresses in random targets, through both filters of the search, against
    the engine's own judgement."""
    rnd = random.Random(5)
    edges = ["203.0.113.7", "203.0.113.70", "203.0.0.0", "10.1.2.3", "203.0.127.255", "198.51.100.0", "2001:db8::", "2001:db8::1", "2001:db8:0:5::c0a8:7",
             "2001:db8:a:b:c:d:0:0", "2001:db8:0:0:1::", "::1", "fe80::7", "2001:db8:5:12ff::1", "1:2:3:4:5:6:7:8", "2001:db8::198.51.100.7"]
    tried = kept = selective = 0
    for _ in range(400):
        base = ipaddress.ip_address(rnd.choice(edges))
        bits = rnd.choice((16, 17, 20, 23, 24, 25, 30, 32) if base.version == 4 else (48, 52, 56, 64, 65, 96, 112, 120, 128))
        cidrs, _, errors = parse_targets([f"{base}/{bits}", *([rnd.choice(edges)] if rnd.random() < 0.2 else [])])
        assert not errors
        t = Target(cidrs, cidrs)
        terms, where = spl.target_terms(cidrs), spl.target_where(cidrs)
        assert spl.target_search(cidrs) == (f"`exchangeprint_base` {terms + ' ' if terms else ''}| `exchangeprint_source` | {where} "
                                            "| `exchangeprint_columns` | `exchangeprint_end`")
        for net in map(ipaddress.ip_network, cidrs):
            for _ in range(12):
                ip = net[rnd.randrange(net.num_addresses)] if rnd.random() < 0.8 else ipaddress.ip_address(rnd.choice(edges))
                raw = spellings(str(ip), rnd)
                key = rnd.choice(("FromIP", "fromIP"))
                e = Event({key: raw})          # nothing beside it that could match by chance
                assert norm_ip(raw) == norm_ip(str(ip)), raw
                tried += 1
                if t.contains(norm_ip(raw)):
                    kept += 1
                    assert not terms or e.has(terms), (cidrs, raw, terms)
                    assert e.passes(where), (cidrs, raw, where)
        selective += bool(terms) and not Event(mail(0, "a@b.example", "c@contoso.com", ip="192.0.2.200")[0]).has(terms)
    assert tried > 4000 and kept > 3000 and selective > 330


def test_macros_are_parts_of_the_full_search():
    m = spl.macros()
    assert m["exchangeprint_rows"] == "`exchangeprint_base` | " + m["exchangeprint_columns"] + " | " + m["exchangeprint_end"]
