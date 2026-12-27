"""The sender tables and the mailbox table."""
from __future__ import annotations

import pytest

from conftest import DAY, HOUR, T0, flat, mail
from exchangeprint import entities
from exchangeprint.entities import Buckets, mailbox_table, sender_tables

VICTIM = "user07@contoso.com"
DESK = "desk@account-desk.example"
STAFF = [f"user{i:02d}@contoso.com" for i in range(12)]


def finding(entity, risk, *signals, own=False, campaign=None, suppressed=None, verdict="suspicious", nets=()):
    return {"entity": entity, "kind": entity[:3], "own": own, "campaign": campaign, "suppressed": suppressed,
            "types": ["PATTERN"], "matched_patterns": [], "marks": {}, "start": T0,
            "signals": [{"kind": k, "severity": 2} for k in signals], "features": {"nets": list(nets)},
            "analysis": {"risk_score": risk, "verdict": verdict, "attack_techniques": ["T1566 Phishing"]}}


@pytest.fixture
def day(lab):
    x = lab().baseline(mail(0, "pat@fabrikam.com", VICTIM, ip="198.51.100.7"),
                       mail(HOUR, VICTIM, "pat@fabrikam.com", ip="192.0.2.10"))
    records = flat(
        mail(5 * DAY, DESK, [(r, "Quarantined" if i < 4 else "Delivered") for i, r in enumerate(STAFF)],
             "Your password expires", ip="203.0.113.9", size=100),
        mail(5 * DAY + 60, "desk-two@account-desk.example", VICTIM, ip="203.0.113.10"),
        mail(5 * DAY + HOUR, "pat@fabrikam.com", [VICTIM, "sales@fabrikam.com"], ip="198.51.100.7"),
        mail(5 * DAY + 2 * HOUR, VICTIM, DESK, "RE: Your password expires", ip="192.0.2.10"),
        mail(5 * DAY + 3 * HOUR, "", VICTIM, "Undeliverable: hello"),
        mail(5 * DAY + 4 * HOUR, STAFF[1], STAFF[2], ip="192.0.2.11"))
    x.detect(records)
    x.found = [finding("snd:" + DESK, 9, "credential_lure", campaign="K0001", verdict="likely_malicious",
                       nets=["203.0.113.0/24"]),
               finding("snd:" + VICTIM, 6, "reply_to_suspect", "novel_source_net", own=True, campaign="K0001")]
    x.msgs = x.messages(records)
    x.b = Buckets(x.msgs[0].ts, x.msgs[-1].ts)
    return x


def tables(day):
    t, total = sender_tables(day.msgs, day.found, day.profiles, day.b)
    return {k: {r["key"]: r for r in v} for k, v in t.items()}, total


def test_sender_rows_count_messages_and_recipient_rows(day):
    t, total = tables(day)
    r = t["senders"][DESK]
    assert (r["messages"], r["recipients"], r["delivered"], r["blocked"], r["failed"], r["other"]) == (1, 12, 8, 4, 0, 0)
    assert r["bytes"] == 100 and r["lures"].get("credential") == 1 and r["source_ips"] == ["203.0.113.9"]
    assert sum(r["series"]) == 1 and r["kind"] == "address"
    assert total == {"senders": len(t["senders"]), "domains": 2, "networks": 2}
    assert "<>" in t["senders"] and "<>" not in t["domains"]


def test_findings_roll_up_to_domain_and_network(day):
    t, _ = tables(day)
    for table, key in (("senders", DESK), ("domains", "account-desk.example"), ("networks", "203.0.113.0/24")):
        r = t[table][key]
        assert (r["anomalies"], r["max_risk"], r["verdict"], r["campaigns"]) == (1, 9, "likely_malicious", ["K0001"])
    assert t["senders"]["desk-two@account-desk.example"]["max_risk"] is None
    assert t["domains"]["account-desk.example"]["messages"] == 2


def test_own_mailboxes_are_senders_but_no_outside_domain_or_network(day):
    t, _ = tables(day)
    assert t["senders"][VICTIM]["own"] and t["senders"][VICTIM]["anomalies"] == 1
    assert "contoso.com" not in t["domains"] and "192.0.2.0/24" not in t["networks"]


def test_new_means_not_in_the_baseline(day):
    t, _ = tables(day)
    assert t["senders"][DESK]["new"] and t["domains"]["account-desk.example"]["new"]
    assert t["networks"]["203.0.113.0/24"]["new"]
    assert not t["senders"]["pat@fabrikam.com"]["new"] and not t["domains"]["fabrikam.com"]["new"]
    assert not t["networks"]["198.51.100.0/24"]["new"]


def test_the_victims_mailbox(day):
    rows, total = mailbox_table(day.msgs, day.found, day.profiles, day.b)
    assert total == 12 and rows[0]["address"] == VICTIM
    r = rows[0]
    assert (r["suspicious_delivered"], r["suspicious_blocked"], r["suspicious_senders"]) == (1, 0, [DESK])
    assert r["engaged"] and r["stage"] == "account_misuse" and r["max_risk"] == 6 and r["campaigns"] == ["K0001"]
    assert r["misuse"] == ["novel_source_net", "reply_to_suspect"]
    assert (r["inbound"], r["external_senders"], r["first_contact"]) == (4, 4, 3)
    assert (r["outbound"], r["external_recipients"]) == (1, 1)
    blocked = next(r for r in rows if r["address"] == STAFF[0])
    assert blocked["stage"] == "attempt" and blocked["max_risk"] is None and not blocked["engaged"]


def test_suppressed_and_benign_senders_are_not_suspicious(day):
    day.found = [finding("snd:" + DESK, 2, "credential_lure", suppressed="known sender"),
                 finding("snd:pat@fabrikam.com", 2, "unusual_hour", verdict="benign")]
    rows, _ = mailbox_table(day.msgs, day.found, day.profiles, day.b)
    assert not any(r["suspicious_delivered"] or r["suspicious_blocked"] or r["stage"] for r in rows)


def test_every_flagged_row_stays_when_the_table_is_cut(day, monkeypatch):
    monkeypatch.setattr(entities, "ROWS_MAX", 2)
    t, total = tables(day)
    assert set(t["senders"]) == {DESK, VICTIM, "<>", "desk-two@account-desk.example"} and total["senders"] == 6


def test_a_message_to_both_sides_is_one_message(lab):
    x = lab()
    ms = x.messages(mail(0, VICTIM, [STAFF[1], "pat@fabrikam.com", "kim@fabrikam.com"], ip="192.0.2.10", size=500))
    t, _ = sender_tables(ms, [], x.profiles, Buckets(ms[0].ts, ms[-1].ts))
    r = t["senders"][0]
    assert (r["messages"], r["recipients"], r["delivered"], r["bytes"], r["no_ip"]) == (1, 3, 3, 500, 0)
    assert sum(r["series"]) == 1

def test_buckets():
    b = Buckets(T0 + 100, T0 + DAY + 7200)
    assert (b.unit, b.n, b.of(T0 + 3700)) == ("hour", 27, 1)
    b = Buckets(T0 + 100, T0 + 3 * DAY)
    assert (b.unit, b.n, b.of(T0 + 2 * DAY + 5)) == ("day", 4, 2)
