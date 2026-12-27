"""Threat IPs (DESIGN.md 9.1): which addresses get a row, whose findings they carry, what "shared"
and "new" mean, and an independent recount from the raw records."""
from __future__ import annotations

import copy
import ipaddress
import json
from collections import Counter, defaultdict
from datetime import datetime, timezone

import pytest

from conftest import DAY, HOUR, MIN, flat, mail
from exchangeprint import allowlist, cli, engine, entities, synth
from exchangeprint.config import Config, SenderMatcher, registrable, sender_key
from exchangeprint.jsonio import canonical
from exchangeprint.lexicons import MICROSOFT_RANGES
from exchangeprint.parser import rows_from_text
from test_engine import BASE, STAFF, ordinary

CFG = {"own_domains": ["contoso.com"]}
LURE = "Action required: your password expires"
LIVE = 8 * DAY
SHARED, EVIL = "203.0.113.50", "desk@c0ntoso.com"      # a sending service, and a look-alike that uses it
MICROSOFT = "40.92.18.55"


def rows(records):
    return rows_from_text("\n".join(map(json.dumps, records)), Config.from_dict(CFG), Counter())


@pytest.fixture(scope="module")
def base():
    return canonical(engine.build_baseline(rows(BASE), Config.from_dict(CFG)).to_json())


@pytest.fixture
def run(base):
    """run(records, threat=[...], allow=...) -> report on these records beside an ordinary day."""
    def go(records, threat=(), allow=None):
        state = engine.State.from_json(json.loads(base))
        state.cfg.threat_senders = list(threat)
        return engine.detect(rows(ordinary(8) + records), state, allow=allow)
    return go


def ips(report):
    return {r["key"]: r for r in report["ips"]}


def balanced(r):
    """Every message is in exactly one place, and the totals are the sums."""
    t, e = r["ip_totals"], r["ip_totals"]["excluded"]
    assert r["messages"] == t["all"]["messages"] + e["own_messages"] + e["private_messages"] + e["no_ip_messages"]
    assert t["all"]["ips"] == r["tables_total"]["ips"] == len(r["ips"]) + t["rest"]["ips"]
    for k in ("messages", "finding_messages", "delivered", "blocked", "failed", "other", "bytes", "delivered_after_block"):
        assert t["all"][k] == sum(x[k] for x in r["ips"]) + t["rest"][k], k
        assert t["shared"][k] <= t["all"][k]
    assert sum(t["series"]["messages"]) == t["all"]["messages"]
    assert sum(t["series"]["finding_messages"]) == t["all"]["finding_messages"]
    assert t["rest"]["flagged"] == t["rest"]["listed"] == 0
    assert all(len(v) == r["series"]["buckets"] for v in t["series"].values())
    return t


def lure(ip, n=4, sender=EVIL, at=11 * HOUR, blocked=1):
    return flat(*(mail(LIVE + at + i * MIN, sender, STAFF[i], LURE, "Quarantined" if i < blocked else "Delivered",
                       ip=ip, size=1000) for i in range(n)))


# --------------------------------------------------------------------------------- one address

def test_a_row_says_what_came_from_the_address(run):
    r = run(lure("203.0.113.9"))
    x, a = ips(r)["203.0.113.9"], next(a for a in r["anomalies"] if a["entity"] == "snd:" + EVIL)
    assert (x["messages"], x["recipients"], x["delivered"], x["blocked"], x["failed"], x["bytes"]) == (4, 4, 3, 1, 0, 4000)
    assert (x["finding_messages"], x["finding_senders"], x["n_finding_senders"]) == (4, [EVIL], 1)
    assert x["anomalies"] == len(x["sessions"]) == 1 and a["session_id"] in x["sessions"]
    assert (x["max_risk"], x["verdict"]) == (a["analysis"]["risk_score"], a["analysis"]["verdict"])
    assert (x["network"], x["new_net"], x["net_senders"], x["shared"], x["threat_list"]) == ("203.0.113.0/24", True, 0, None, None)
    assert x["n_mailboxes"] == 3 and STAFF[0] not in x["mailboxes"]          # its copy was quarantined
    assert x["delivered_after_block"] == 3 and x["first_block"] == x["first_seen"] and x["time_to_block"] == 0
    known = ips(r)["198.51.100.20"]
    assert not known["new_net"] and known["net_senders"] > 5 and known["anomalies"] == 0 and known["time_to_block"] is None
    assert r["ips"][0]["max_risk"] == max(x["max_risk"] or 0 for x in r["ips"])
    balanced(r)


def test_time_to_block_runs_from_the_first_message_of_a_finding(run):
    late = flat(*(mail(LIVE + 11 * HOUR + i * MIN, EVIL, STAFF[i], LURE, "Quarantined" if i == 3 else "Delivered",
                       ip="203.0.113.9") for i in range(5)))
    other = mail(LIVE + 9 * HOUR, "pat@fourth.example", STAFF[1], "roof plan", "Quarantined", ip="203.0.113.9")
    x = ips(run(other + late))["203.0.113.9"]
    assert x["finding_messages"] == 5 and x["time_to_block"] == 3 * MIN
    assert x["first_block"] == x["first_seen"] and x["delivered_after_block"] == 4       # of any sender
    assert ips(run(lure("203.0.113.9", blocked=0)))["203.0.113.9"]["time_to_block"] is None


# ------------------------------------------------------------------------------- shared or not

def newsletters(ip, n):
    return flat(*(mail(LIVE + 9 * HOUR + i * MIN, f"news@shop{'abcdefghijkl'[i]}.example", STAFF[i], f"{chr(97 + i)} spring offers", ip=ip)
                  for i in range(n)))


def test_a_sending_service_is_shared_and_its_other_mail_stays_apart(run):
    r = run(newsletters(SHARED, 7) + lure(SHARED))
    x = ips(r)[SHARED]
    assert (x["shared"], x["other_domains"], x["n_domains"]) == ("domains", 7, 8)
    assert (x["messages"], x["finding_messages"], x["finding_senders"], x["n_senders"]) == (11, 4, [EVIL], 8)
    assert x["verdict"] == "likely_malicious"
    t = balanced(r)
    assert (t["all"]["likely_malicious"], t["shared"]["likely_malicious"]) == (1, 1)
    assert not any(t["series"]["likely_malicious"])                 # the series leaves shared addresses out


def test_a_few_domains_do_not_make_an_address_shared(run):
    assert ips(run(newsletters(SHARED, entities.SHARED_DOMAINS - 1) + lure(SHARED)))[SHARED]["shared"] is None


def test_many_domains_that_are_all_findings_are_not_a_service(run):
    many = flat(*(lure("203.0.113.9", 3, f"desk@{n}.example", 11 * HOUR + i * 5 * MIN) for i, n in
                  enumerate(("alpha", "bravo", "delta", "echo", "golf", "hotel", "india"))))
    x = ips(run(many))["203.0.113.9"]
    assert x["n_domains"] == 7 and x["other_domains"] == 0 and x["shared"] is None and x["finding_messages"] == 21


def test_microsoft_is_shared_and_never_called_new(run):
    x = ips(run(lure(MICROSOFT)))[MICROSOFT]
    assert (x["shared"], x["new_net"], x["net_senders"], x["finding_messages"]) == ("microsoft", None, None, 4)


def test_free_mail_is_counted_but_not_claimed_to_be_shared(run):
    x = ips(run(mail(LIVE + HOUR, "jo@gmail.com", STAFF[0], "roof plan", ip="203.0.113.77")))["203.0.113.77"]
    assert x["freemail"] == 1 and x["shared"] is None


# ------------------------------------------------------------------------------- whose finding

def test_a_finding_of_a_free_mail_sender_does_not_make_the_providers_server_hostile(run):
    who = "margaret.holt@gmail.com"
    r = run(lure("203.0.113.77", 6, who, blocked=0), [who])
    x, t = ips(r)["203.0.113.77"], balanced(r)
    assert (x["verdict"], x["shared"], x["freemail"], x["freemail_finding"]) == ("likely_malicious", None, 6, True)
    assert t["freemail"]["likely_malicious"] == 1 and not any(t["series"]["likely_malicious"])
    # a sender of another domain with the same verdict is reason enough
    r = run(lure("203.0.113.77", 6, who, blocked=0) + lure("203.0.113.77", at=13 * HOUR), [who])
    x, t = ips(r)["203.0.113.77"], balanced(r)
    assert not x["freemail_finding"] and t["freemail"]["ips"] == 0 and any(t["series"]["likely_malicious"])


def test_only_delivered_messages_of_findings_are_counted_as_such(run):
    other = mail(LIVE + 9 * HOUR, "pat@fourth.example", STAFF[1], "roof plan", ip="203.0.113.9")
    x = ips(run(other + lure("203.0.113.9", blocked=4)))["203.0.113.9"]
    assert (x["delivered"], x["finding_messages"], x["finding_delivered"]) == (1, 4, 0)
    assert ips(run(lure("203.0.113.9")))["203.0.113.9"]["finding_delivered"] == 3


def test_a_session_over_several_addresses_counts_each_for_its_own_messages(run):
    r = run(lure("203.0.113.9") + lure("203.0.114.9", 3, at=11 * HOUR + 10 * MIN, blocked=0))
    a, b = ips(r)["203.0.113.9"], ips(r)["203.0.114.9"]
    assert (a["finding_messages"], b["finding_messages"]) == (4, 3) and set(a["sessions"]) & set(b["sessions"])
    assert b["delivered_after_block"] == 0 and b["first_block"] is None           # the block was at the other one


def test_more_addresses_than_any_list_keeps(run):
    r = run(flat(*(mail(LIVE + 11 * HOUR + i, EVIL, STAFF[i % 30], LURE, ip=f"198.18.{i // 200}.{1 + i % 200}") for i in range(600))))
    mine = [x for x in r["ips"] if x["key"].startswith("198.18.")]
    assert len(mine) == 600 and all(x["finding_messages"] == x["messages"] == 1 for x in mine)     # flagged rows are never cut
    balanced(r)


def test_an_established_senders_usual_server_is_not_blamed_for_the_new_one(run):
    who = "status@proseware.example"
    r = run(flat(*(mail(LIVE + 12 * HOUR + i * MIN, who, STAFF[i], "New bank details for payment", ip="203.0.113.9") for i in range(3))))
    a = next(a for a in r["anomalies"] if a["entity"] == "snd:" + who)
    assert "novel_source_net" in {s["kind"] for s in a["signals"]} and set(a["features"]["source_ips"]) == {"198.51.100.77", "203.0.113.9"}
    assert ips(r)["203.0.113.9"]["sessions"] and a["session_id"] not in ips(r)["198.51.100.77"]["sessions"]


def test_an_own_mailbox_used_from_a_new_network_has_a_row_and_the_office_has_none(run):
    r = run(flat(*(mail(LIVE + 12 * HOUR + i, STAFF[4], f"x{i}@far{i % 20}.example", LURE, ip="203.0.113.140") for i in range(70)),
                 *(mail(LIVE + 13 * HOUR + i, STAFF[4], r, "Shared document: sign in with your password", ip="203.0.113.140")
                   for i, r in enumerate(STAFF[5:]))))
    x = ips(r)["203.0.113.140"]
    assert x["own_messages"] == x["messages"] == x["finding_messages"] == 95 and x["finding_senders"] == [STAFF[4]]
    assert "192.0.2.10" not in ips(r)
    e = balanced(r)["excluded"]
    assert (e["own_messages"], e["own_ips"]) == (12, 1)


def test_a_forged_own_address_leads_to_the_row_of_its_source(run):
    x = ips(run(flat(*(mail(LIVE + 9 * HOUR + i, "helpdesk@contoso.com", STAFF[i], LURE, ip="203.0.113.61") for i in range(5)))))
    assert x["203.0.113.61"]["finding_senders"] == ["helpdesk@contoso.com"]


def test_a_flood_and_bounces_blame_no_server(run):
    names = [f"{a}{b}" for a in "abcdefghijklm" for b in "nopqrstuvwxyz"]
    flood = flat(*(mail(LIVE + 12 * HOUR + i * 10, f"hello@{n}.example", STAFF[0], f"welcome to {n}", ip=f"198.18.7.{1 + i}")
                   for i, n in enumerate(names[:150])))
    bounces = flat(*(mail(LIVE + 4 * HOUR + i, "<>", STAFF[1], "Undeliverable: flights", ip=f"198.18.9.{1 + i}") for i in range(40)))
    r = run(flood + bounces)
    assert {"rcp:" + STAFF[0], "snd:<>"} <= {a["entity"] for a in r["anomalies"]}
    ids = {a["session_id"] for a in r["anomalies"] if a["kind"] == "rcp" or a["entity"] == "snd:<>"}
    assert not any(ids & set(x["sessions"]) for x in r["ips"])
    assert all(x["uncredited"] for x in r["ips"] if x["key"].startswith(("198.18.7.", "198.18.9.")))
    assert ips(r)["198.18.9.1"]["bounces"] == 1 and ips(r)["198.18.9.1"]["senders"] == ["<>"]
    balanced(r)


# ----------------------------------------------------------------------- without a usable address

def test_messages_without_an_address_are_counted_and_stated(run):
    r = run(lure("") + lure("10.1.2.3", 2, "desk@contos0.com") + mail(LIVE + HOUR, STAFF[0], STAFF[1], "roof plan", ip="10.1.2.4"))
    t = balanced(r)
    assert "" not in ips(r) and "10.1.2.3" not in ips(r)
    assert (t["excluded"]["inbound_no_ip"], t["excluded"]["inbound_private"], t["excluded"]["private_messages"]) == (4, 2, 3)
    assert t["findings_without_ip"] == 2


def test_no_message_with_an_address():
    state = engine.build_baseline(rows([{**r, "FromIP": None} for r in BASE]), Config.from_dict(CFG))
    r = engine.detect(rows([{**x, "FromIP": ""} for x in ordinary(8) + lure("")]), state)
    assert r["ips"] == [] and r["ip_totals"]["all"]["ips"] == 0 and balanced(r)["findings_without_ip"] >= 1


def test_a_message_to_both_sides_is_one_message(run):
    x = ips(run(mail(LIVE + HOUR, "pat@fourth.example", [STAFF[0], STAFF[1], "kim@far.example"], "roof plan", ip="203.0.113.77")))["203.0.113.77"]
    assert (x["messages"], x["recipients"], x["delivered"], x["n_mailboxes"]) == (1, 3, 3, 2)


def test_quiet_rows_are_cut_and_summed(run, monkeypatch):
    monkeypatch.setattr(entities, "ROWS_MAX", 3)
    r = run(lure("203.0.113.9") + flat(*(mail(LIVE + HOUR + i, f"a@q{chr(97 + i)}.example", STAFF[i], "roof plan", ip=f"203.0.115.{i + 1}") for i in range(9))))
    t = balanced(r)
    assert t["rest"]["ips"] > 0 and "203.0.113.9" in ips(r)
    assert sum(not x["anomalies"] and not x["network_findings"] for x in r["ips"]) == 3


# --------------------------------------------------------------------------------- threat list

@pytest.mark.parametrize("entry", ["203.0.113.9", "203.0.113.0/24", "::ffff:203.0.113.9", "203.0.113.9:25", "[203.0.113.9]", "[203.0.113.0]/24",
                                   "::ffff:203.0.113.0/120"])
def test_a_listed_address_is_marked_and_flagged(run, entry):
    r = run(mail(LIVE + HOUR, "pat@fourth.example", STAFF[0], "roof plan", ip="203.0.113.9"), [entry])
    x = ips(r)["203.0.113.9"]
    assert x["threat_list"] == "address" and x["anomalies"] == 1 and "PATTERN" in x["types"]
    assert r["ip_totals"]["all"]["listed"] == 1


def test_ipv6_ranges_and_microsoft_addresses_can_be_listed(run):
    one = mail(LIVE + HOUR, "pat@fourth.example", STAFF[0], "roof plan", ip="2001:db8:7::25")
    two = mail(LIVE + HOUR, "kim@fifth.example", STAFF[0], "roof plan", ip=MICROSOFT)
    for net in ("2001:db8:7::/48", "[2001:db8:7::]/48"):
        x = ips(run(one + two, [net, MICROSOFT]))
        assert [(x[k]["threat_list"], x[k]["anomalies"]) for k in ("2001:db8:7::25", MICROSOFT)] == [("address", 1)] * 2


@pytest.mark.parametrize("entry", ["[2001:db8:7::]:25/48", "[2001:db8:7::]x", "[2001:db8:7::/48]", "::ffff:203.0.113.0/90", "203.0.113.9:25/24"])
def test_an_entry_is_refused_and_never_read_in_part(entry):
    with pytest.raises(ValueError, match="not an address or CIDR"):
        SenderMatcher([entry])


def test_listing_the_address_of_a_service_does_not_unshare_it(run):
    """The listing makes every sender a finding; the senders are as unrelated as before."""
    for entry in (SHARED, "203.0.113.0/24"):
        r = run(newsletters(SHARED, 7), [entry])
        x = ips(r)[SHARED]
        assert (x["shared"], x["other_domains"], x["finding_messages"], x["threat_list"]) == ("domains", 7, 7, "address")
        t = balanced(r)
        assert t["all"]["likely_malicious"] == t["shared"]["likely_malicious"] and not any(t["series"]["likely_malicious"])
    # and senders with a reason of their own stay judged
    farm = flat(*(lure(SHARED, 3, f"desk@{n}.example", 11 * HOUR + i * 5 * MIN) for i, n in enumerate(("alpha", "bravo", "delta", "echo", "golf", "hotel"))))
    assert ips(run(farm, [SHARED]))[SHARED]["shared"] is None


def test_a_listed_sender_marks_the_address_as_used_by_it(run):
    x = ips(run(mail(LIVE + HOUR, "pat@fourth.example", STAFF[0], "roof plan", ip="203.0.113.9"), ["fourth.example"]))
    assert x["203.0.113.9"]["threat_list"] == "sender" and x["198.51.100.20"]["threat_list"] is None


def test_own_and_null_senders_from_a_listed_address(run):
    """An own mailbox used from a hostile address is the worst case of all, and was not matched."""
    r = run(mail(LIVE + HOUR, STAFF[2], STAFF[3], "roof plan", ip="192.0.2.99") + mail(LIVE + HOUR, "", STAFF[3], "Undeliverable: x", ip="203.0.113.8")
            + mail(LIVE + HOUR + 1, "<>", STAFF[3], "Undeliverable: y", ip="203.0.114.8"), ["192.0.2.99", "203.0.113.8"])
    x = ips(r)
    assert (x["192.0.2.99"]["threat_list"], x["192.0.2.99"]["own_messages"], x["192.0.2.99"]["anomalies"]) == ("address", 1, 1)
    assert x["203.0.113.8"]["anomalies"] == 1 and x["203.0.114.8"]["anomalies"] == 0
    advice = {a["entity"]: a["analysis"]["recommended_actions"][0] for a in r["anomalies"]}
    assert "sign-in logs" in advice["snd:" + STAFF[2]] and "real bounces" in advice["snd:<>"]
    assert "192.0.2.10" not in x                                      # the office network is not the listed address


def test_one_listed_address_does_not_taint_the_others_of_a_service(run):
    r = run(flat(*(mail(LIVE + 7 * HOUR + 40 * MIN + i, "news@litware.example", STAFF[i], "Litware weekly offers",
                        ip=f"198.51.100.{100 + i}") for i in range(5))), ["198.51.100.102"])
    a = next(a for a in r["anomalies"] if a["entity"] == "snd:news@litware.example")
    assert [x["key"] for x in r["ips"] if a["session_id"] in x["sessions"]] == ["198.51.100.102"]
    x = ips(r)["198.51.100.99"]
    assert x["network_findings"] == 1 and not x["anomalies"]          # the finding on the whole network is stated
    assert r["ip_totals"]["all"]["network_only"] >= 1
    assert {s[:4] for s in x["uncredited"]} == {"net:", "snd:"}       # they hold mail from there, and say nothing about it


# --------------------------------------------------------------------------------- allow-list

def test_an_ip_entry_hides_the_row_and_an_empty_list_brings_it_back(run):
    plain = run(lure("203.0.113.9", sender="desk@stranger.example"))
    r = allowlist.apply(copy.deepcopy(plain), [{"item": "203.0.113.0/24", "reason": "scanner"}])
    assert r["ips"][-1]["key"] == "203.0.113.9" and allowlist.suppressed(r["ips"][-1])
    assert r["ips"][-1]["max_risk"] == ips(plain)["203.0.113.9"]["max_risk"]
    again = allowlist.apply(copy.deepcopy(r), [{"item": "203.0.113.0/24", "reason": "scanner"}])
    assert canonical(again) == canonical(r)
    assert canonical(allowlist.apply(r, [])) == canonical(plain)
    # a sender or domain is only claimed: it vouches for no address
    r = allowlist.apply(copy.deepcopy(plain), [{"item": "stranger.example"}])
    assert not any("allowlisted" in x for x in r["ips"])


def test_a_conflict_is_never_hidden(run):
    r = run(lure("203.0.113.9"), allow=[{"item": "203.0.113.0/24"}])
    x = ips(r)["203.0.113.9"]
    assert "lookalike_domain" in x["allowlisted"]["conflicts"] and r["ips"][0] is not None and not allowlist.suppressed(x)
    r = run(mail(LIVE + HOUR, "pat@fourth.example", STAFF[0], "roof plan", ip="203.0.113.9"), ["203.0.113.9"], [{"item": "203.0.113.9"}])
    assert ips(r)["203.0.113.9"]["allowlisted"]["conflicts"] == ["threat_list"]


def test_a_report_of_an_earlier_version_still_takes_an_allow_list(run, capsys):
    r = run(lure("203.0.113.9"))
    del r["ips"], r["ip_totals"], r["tables_total"]["ips"]
    before = canonical(r)
    assert "ips" not in allowlist.apply(r, [{"item": "203.0.113.0/24"}])
    assert canonical(allowlist.apply(r, [])) == before
    cli.print_report(r)
    assert "Threat IPs" not in capsys.readouterr().out


# ----------------------------------------------------------------------------------------- CLI

def test_the_terminal_names_the_top_addresses_and_calls_shared_ones_shared(run, capsys):
    cli.print_report(run(newsletters(SHARED, 7) + lure(SHARED) + lure("203.0.114.9", sender="help@contos0.com") + lure("", 1, "x@y.example")))
    out = capsys.readouterr().out
    assert "1 with a likely malicious finding (and 1 shared ones)" in out and "1 inbound messages without a usable address" in out
    line = next(x for x in out.splitlines() if f" {SHARED} " in x)
    assert "4 of 11 messages belong to findings" in line and "shared by many sender domains" in line


# ------------------------------------------------------------------------- independent recount

RANK = {"pending": 1, "gettingstatus": 0}
OK, BLOCKED, FAILED = {"delivered"}, {"filteredasspam", "quarantined"}, {"failed"}


def test_recount_from_the_raw_records(tmp_path, monkeypatch):
    """The table against a plain count over the raw records, with none of the engine's messages."""
    monkeypatch.setattr(entities, "ROWS_MAX", 10 ** 6)                       # every address, to compare all
    paths = synth.generate(tmp_path, 5, 4)
    records = {k: [json.loads(x) for x in paths[k].read_text(encoding="utf-8").splitlines()] for k in ("baseline", "live")}
    cfg = Config.from_dict(json.loads(paths["config"].read_text(encoding="utf-8")))

    def read(rs):
        return rows_from_text("\n".join(map(json.dumps, rs)), cfg, Counter())
    r = engine.detect(read(records["live"]), engine.build_baseline(read(records["baseline"]), cfg))

    final: dict = {}
    for x in records["live"]:
        key = x["MessageTraceId"], x["RecipientAddress"].lower()
        if key not in final or RANK.get(x["Status"].lower(), 2) > RANK.get(final[key]["Status"].lower(), 2):
            final[key] = x
    mails = defaultdict(list)
    for (tid, _), x in final.items():
        if x["Status"].lower() not in ("expanded", "resolved", "none"):
            mails[tid].append(x)
    own = lambda a: a.lower().endswith(("@contoso.com", "@contoso.onmicrosoft.com"))                     # noqa: E731
    msft = [ipaddress.ip_network(n) for n in MICROSOFT_RANGES]
    private = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    want, inbound = defaultdict(Counter), set()
    times, senders, rcpts, boxes = defaultdict(list), defaultdict(set), defaultdict(set), defaultdict(set)
    where, when = {}, {}
    for tid, xs in mails.items():
        x = xs[0]
        ip, sender = x["FromIP"] or "", (x["SenderAddress"] or "").lower().strip("<>")
        if not ip or any(ipaddress.ip_address(ip) in n for n in private if n.version == ipaddress.ip_address(ip).version):
            continue
        if any(own(y["RecipientAddress"]) for y in xs) and not own(sender):
            inbound.add(ip)
        c = want[ip]
        c["messages"] += 1
        for y in xs:
            s = y["Status"].lower()
            c["delivered" if s in OK else "blocked" if s in BLOCKED else "failed" if s in FAILED else "other"] += 1
            rcpts[ip].add(y["RecipientAddress"].lower())
            if s in OK and own(y["RecipientAddress"]):
                boxes[ip].add(y["RecipientAddress"].lower())
        ts = min(datetime.fromisoformat(y["Received"][:26]).replace(tzinfo=timezone.utc).timestamp() for y in xs)
        times[ip].append(ts)
        senders[ip].add(sender_key(sender) or "<>")
        where[tid], when[tid] = (ip, sender), ts
    got = ips(r)
    assert inbound <= set(got) and len(got) > 300
    for ip, x in got.items():
        assert {k: x[k] for k in ("messages", "delivered", "blocked", "failed", "other")} == {
            k: want[ip][k] for k in ("messages", "delivered", "blocked", "failed", "other")}, ip
        assert (x["recipients"], x["n_mailboxes"], x["n_senders"]) == (len(rcpts[ip]), len(boxes[ip]), len(senders[ip])), ip
        assert (x["first_seen"], x["last_seen"]) == pytest.approx((min(times[ip]), max(times[ip])), abs=1e-5), ip
        n = ipaddress.ip_address(ip)
        assert (x["shared"] == "microsoft") == any(n in net for net in msft if net.version == n.version), ip

    # the findings: which messages of each flagged sender came from which address
    credit, sessions = defaultdict(set), defaultdict(set)
    for a in r["anomalies"]:
        if a["kind"] not in ("snd", "dom") or a["entity"] == "snd:<>":
            continue
        about = [n for s in a["signals"] if s["kind"] in ("novel_source_net", "own_domain_spoof") for n in s["details"]]
        for tid, (ip, sender) in where.items():
            mine = sender_key(sender) == a["entity"][4:] if a["kind"] == "snd" else registrable(sender.split("@")[-1]) == a["entity"][4:]
            if own(sender):
                mine = sender == a["entity"][4:]
            if not mine or not a["start"] - 1e-5 <= when[tid] <= a["end"] + 1e-5:
                continue
            if (a["own"] or about) and not any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in about if (":" in n) == (":" in ip)):
                continue
            credit[ip].add(tid)
            sessions[ip].add(a["session_id"])
    assert {ip: len(t) for ip, t in credit.items()} == {ip: x["finding_messages"] for ip, x in got.items() if x["finding_messages"]}
    # and the rest of the findings that hold its mail: every address of a flood, a network or the bounces
    for ip, x in got.items():
        assert not set(x["sessions"]) & set(x["uncredited"])
    for a in r["anomalies"]:
        f = a["features"]
        seen = {ip for ip, x in got.items() if a["session_id"] in x["sessions"] + x["uncredited"]}
        if f["n_ips"] == len(f["source_ips"]):                                # the anomaly's own list, where it is whole
            assert set(f["source_ips"]) & set(got) == {ip for ip in seen if got[ip]["shared"] != "microsoft"}, a["entity"]
    assert dict(sessions) == {ip: set(x["sessions"]) for ip, x in got.items() if x["sessions"]}
    assert set(got) == inbound | set(credit)
    balanced(r)
