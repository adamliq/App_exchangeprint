"""Signatures, linking, the life of a campaign across runs, the kill chain, and archetypes."""
from __future__ import annotations

import pytest

from conftest import DAY, HOUR, MIN, T0, flat, mail
from exchangeprint import archetypes, campaigns
from exchangeprint.campaigns import CAVEAT, STAGES, Candidate, band_keys, build, kill_chain, signature
from exchangeprint.config import Config
from exchangeprint.embed import HashingEmbedder
from exchangeprint.engine import cluster_key

CFG = Config()
STAFF = [f"user{i:02d}@contoso.com" for i in range(30)]


def never(_tpl) -> bool:
    return False


def candidates(lab, pattern="credential_phish", family="attack", confidence="medium", only=None):
    out = []
    for a, f in zip(lab.aggs, lab.fps):
        sigs = {s.kind: s.severity for s in f.signals}
        if only is None or a.entity in only:
            out.append(Candidate(a, sigs, pattern, family, confidence, True, cluster_key(a)))
    return out


def lure(ts, sender, rcpts, ip="203.0.113.9", subject="Your password expires today", **kw):
    return flat(*(mail(ts + i, sender, r, subject, ip=ip, **kw) for i, r in enumerate(rcpts)))


# ------------------------------------------------------------------------------ signature

def test_signature_parts_and_bands(lab):
    x = lab().detect(lure(0, "it@account-desk.example", STAFF[:3], size=50_000))
    sig = signature(x.agg("snd:it@account-desk.example"), {"credential_lure": 2}, "credential_phish", never)
    assert sig == {"P": "credential_phish", "T": "your password expires today", "Z": "6",
                   "D": "account-desk.example", "N": "203.0.113.0/24"}
    assert [k.split("|")[0] for k in band_keys(sig)] == ["TZ", "PT", "PD", "PN", "DN"]


def test_popular_subjects_freemail_domains_and_own_senders_do_not_link(lab):
    x = lab().detect(lure(0, "jo.bloggs@gmail.com", STAFF[:2]), lure(0, STAFF[5], STAFF[:2]))
    ext = signature(x.agg("snd:jo.bloggs@gmail.com"), {}, "p", lambda t: True)
    assert ext == {"P": "p", "D": "jo.bloggs@gmail.com", "N": "203.0.113.0/24"}
    own = signature(x.agg("snd:" + STAFF[5]), {"credential_lure": 1}, "", never)
    assert "D" not in own and "N" not in own and own["P"] == "anom:credential_lure"


# -------------------------------------------------------------------------------- linking

def test_two_domains_with_one_subject_become_one_campaign(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3]), lure(HOUR, "b@two.example", STAFF[3:5], ip="198.51.100.3"),
                     lure(HOUR, "c@three.example", STAFF[:2], subject="Quite another matter", ip="192.0.2.1"))
    live, member, stored = build(candidates(x, "", "", ""), [], never, CFG)
    assert len(live) == 1 and stored == live
    c = live[0]
    assert c["id"] == "K0001" and c["sender_domains"] == ["one.example", "two.example"]
    assert len(c["recipients"]) == 5 and c["delivered"] == 5 and not c["attack"]
    assert "snd:c@three.example" not in c["entities"]
    assert {m["id"] for m in member.values()} == {"K0001"}


def test_a_lone_weak_session_is_no_campaign_but_a_strong_attack_is(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3]))
    assert build(candidates(x), [], never, CFG)[0] == []
    assert len(build(candidates(x, confidence="high"), [], never, CFG)[0]) == 1


def test_sessions_that_nothing_flagged_are_no_campaign(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3]), lure(60, "b@two.example", STAFF[:3]))
    quiet = candidates(x)
    for c in quiet:
        c.flagged = False
    assert build(quiet, [], never, CFG)[0] == []


def test_a_campaign_goes_on_in_the_next_run_and_counts_nothing_twice(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3]))
    _, _, stored = build(candidates(x, confidence="high"), [], never, CFG)
    again, _, same = build(candidates(x, confidence="high"), stored, never, CFG)
    assert again[0]["sessions"] == 1 and again[0]["delivered"] == 3 and len(same) == 1
    y = lab().detect(lure(DAY, "z@nine.example", STAFF[4:9], ip="192.0.2.77"))
    live, _, stored = build(candidates(y), stored, never, CFG)
    assert [c["id"] for c in live] == ["K0001"] and live[0]["sessions"] == 2 and len(live[0]["days"]) == 2
    rep = campaigns.report_dict(live[0], {y.aggs[0].session_id}, {"K0001"}, None)
    assert rep["session_ids"][0] == y.aggs[0].session_id and not rep["new"]
    assert rep["recipients_hit"] == 8


def test_campaigns_that_meet_merge_under_the_lowest_number(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3]),
                     lure(0, "b@two.example", STAFF[:3], ip="198.51.100.3", subject="Quite another matter"))
    live, _, stored = build(candidates(x, "", "", "high", None), [], never, CFG)
    assert live == []
    one = candidates(x, "p", confidence="high", only={"snd:a@one.example"})
    two = candidates(x, "q", confidence="high", only={"snd:b@two.example"})
    live, _, stored = build(one + two, [], never, CFG)
    assert [c["id"] for c in stored] == ["K0001", "K0002"]
    y = lab().detect(lure(DAY, "a@one.example", STAFF[:3], ip="198.51.100.3"))
    joined = [Candidate(y.aggs[0], {}, "q", "attack", "high", True, "one.example")]
    live, _, after = build(joined, stored, never, CFG)
    assert [c["id"] for c in after] == ["K0001"] and after[0]["patterns"] == {"p": 1, "q": 2}


def test_old_campaigns_are_forgotten():
    old, new = {"last_seen": T0}, {"last_seen": T0 + 80 * DAY}
    assert campaigns.evict([old, new], T0 + 91 * DAY, CFG) == [new]


# ----------------------------------------------------------------------------- kill chain

VICTIM, SUSPECT = STAFF[7], "desk@account-desk.example"


@pytest.fixture
def incident(lab):
    """A lure, one reply, and then the mailbox writes to many outsiders from a new network."""
    base = lab(threat_senders=["account-desk.example"]).baseline(
        *(mail(d * DAY + 9 * HOUR, VICTIM, "pat@fabrikam.com", f"Plan {'abcdef'[d]}", ip="192.0.2.10")
          for d in range(6)))
    return base.detect(
        lure(8 * DAY + 8 * HOUR, SUSPECT, STAFF[:4], status="Quarantined"),
        lure(8 * DAY + 8 * HOUR + 20 * MIN, SUSPECT, STAFF[4:9]),
        mail(8 * DAY + 9 * HOUR, VICTIM, SUSPECT, "RE: Your password expires today", ip="192.0.2.10"),
        *(mail(8 * DAY + 10 * HOUR + i, VICTIM, f"p{i}@out{i % 30}.example", "Invoice attached", ip="203.0.113.200")
          for i in range(80)))


def test_the_victim_joins_the_campaign_of_the_lure_and_the_chain_is_full(incident):
    live, _, _ = build(candidates(incident), [], never, CFG)
    assert len(live) == 1
    k = kill_chain(live[0]["events"], CFG)
    ts = {s["stage"]: s["ts"] - T0 - 8 * DAY for s in k["stages"]}
    assert k["full_chain"] and k["caveat"] == CAVEAT
    assert ts["attempt"] < ts["delivery"] < ts["engagement"] == 9 * HOUR < ts["account_misuse"] == 10 * HOUR
    assert ts["exfil_or_fraud"] == 10 * HOUR
    assert k["missing"] == ["recon", "internal_spread"]
    assert {s["basis"] for s in k["stages"] if s["stage"] in ("recon", "attempt")} == {"attempt"}
    assert {s["basis"] for s in k["stages"] if s["stage"] not in ("recon", "attempt")} == {"inferred"}


def test_misuse_is_dated_by_its_evidence_not_by_the_next_message(lab):
    """After the reply the owner writes two ordinary messages; the misuse starts later."""
    base = lab(threat_senders=["account-desk.example"]).baseline(
        *(mail(d * DAY + 9 * HOUR, VICTIM, "pat@fabrikam.com", f"Plan {'abcdef'[d]}", ip="192.0.2.10")
          for d in range(6)))
    x = base.detect(
        lure(8 * DAY + 8 * HOUR, SUSPECT, STAFF[4:9]),
        mail(8 * DAY + 9 * HOUR, VICTIM, SUSPECT, "RE: Your password expires today", ip="192.0.2.10"),
        mail(8 * DAY + 10 * HOUR, VICTIM, STAFF[1], "Lunch", ip="192.0.2.10"),
        mail(8 * DAY + 10 * HOUR + MIN, VICTIM, "pat@fabrikam.com", "Plan a", ip="192.0.2.10"),
        *(mail(8 * DAY + 11 * HOUR + i, VICTIM, r, "Password reset for all staff", ip="203.0.113.200")
          for i, r in enumerate([f"u{i}@contoso.com" for i in range(30)])),
        *(mail(8 * DAY + 12 * HOUR + i, VICTIM, f"p{i}@out{i % 30}.example", "Invoice attached", ip="203.0.113.200")
          for i in range(80)))
    live, _, _ = build(candidates(x), [], never, CFG)
    ts = {s["stage"]: (s["ts"] - T0 - 8 * DAY) / HOUR for s in kill_chain(live[0]["events"], CFG)["stages"]}
    assert (ts["engagement"], ts["internal_spread"], ts["exfil_or_fraud"]) == (9, 11, 12)
    assert ts["account_misuse"] in (11, 12)


def test_a_chain_needs_two_stages_the_right_order_and_the_window():
    def ev(stage, ts, sid="a", suspect=""):
        return {"stage": stage, "ts": ts, "session_id": sid, "what": "", "suspect": suspect}
    assert kill_chain([ev("attempt", 1), ev("attempt", 2)], CFG) is None
    start = [ev("delivery", 100), ev("engagement", 200, "v", "a")]
    assert kill_chain(start + [ev("account_misuse", 300)], CFG)["full_chain"]
    assert not kill_chain(start + [ev("account_misuse", 150)], CFG)["full_chain"]
    assert not kill_chain(start + [ev("account_misuse", 100 + CFG.chain_window + 1)], CFG)["full_chain"]
    k = kill_chain([ev("delivery", 10, "other")] + start, CFG)
    assert [(s["stage"], s["ts"]) for s in k["stages"]] == [("delivery", 100), ("engagement", 200)]
    assert k["elapsed_s"] == 100 and [s for s in STAGES if s in k["missing"]] == k["missing"]


def test_a_copy_of_a_session_is_no_evidence_of_its_own(lab):
    x = lab().detect(lure(0, "a@one.example", STAFF[:3], status="Quarantined"),
                     lure(60, "b@two.example", STAFF[:3], status="Quarantined"))
    events = campaigns.stage_events(candidates(x), CFG)
    assert {e["session_id"].split(":")[0] for e in events} == {"snd"}


# ----------------------------------------------------------------------------- archetypes

EMBED = HashingEmbedder()


def learned(kinds=3, per_day=10, days=8):
    arch = archetypes.Archetypes()
    for d in range(days):
        for i in range(per_day):
            t = {f"tpl:kind {i % kinds}": 5.0, "kind:snd": 1.0}
            arch.learn(f"{d}-{i}", f"snd:s{i}@fabrikam.com", f"2026-12-{d + 1:02d}", EMBED.embed_one(t), t)
    return arch


def test_leaders_group_like_with_like():
    arch = learned()
    assert [a["n"] for a in arch.leaders] == [32, 24, 24]
    assert arch.names() == {0: "A01", 1: "A02", 2: "A03"}
    assert arch.leaders[0]["label"] == ["tpl:kind 0", "kind:snd"]
    assert arch.assign(EMBED.embed_one({"tpl:something else": 1.0})) == (-1, 0.0)
    again = archetypes.Archetypes.from_dict(arch.to_dict())
    assert again.to_dict() == arch.to_dict() and again.assign(EMBED.embed_one({"tpl:kind 1": 5.0, "kind:snd": 1.0}))[0] == 1


def test_a_kind_that_stops_vanishes_only_in_a_long_enough_window():
    arch = learned()
    live = [(0, "2026-12-09", "k")] * 60 + [(1, "2026-12-09", "k")] * 20
    rows, gone, drift = archetypes.population_report(arch, live, 24.0)
    assert [r["status"] for r in rows] == ["drift_up", "stable", "vanished"]
    assert [(g["id"], g["observed"], g["expected"]) for g in gone] == [("A03", 0, 24.0)]
    assert [d["id"] for d in drift] == ["A01"]
    _, gone, drift = archetypes.population_report(arch, live, 12.0)
    assert not gone and {d["id"]: d["status"] for d in drift} == {"A01": "drift_up", "A03": "drift_down"}


def test_first_days_and_weekends_do_not_move_the_expectation():
    days = [(0.9, 100), (0.8, 5), (0.7, 5), (0.1, 100), (0.1, 100)]
    assert archetypes._usual_share(days) == 0.1 and archetypes._usual_share([]) == 0.0


def test_a_stray_session_does_not_keep_a_kind_alive():
    live = [(0, "2026-12-09", "k")] * 60 + [(1, "2026-12-09", "k")] * 20
    _, gone, _ = archetypes.population_report(learned(), live + [(2, "2026-12-09", "k")], 24.0)
    assert [(g["id"], g["observed"]) for g in gone] == [("A03", 1)]


def test_eviction_forgets_old_days_and_empty_leaders():
    arch = learned(days=3)
    t = {"tpl:late": 1.0}
    arch.learn("x", "snd:x", "2026-12-20", EMBED.embed_one(t), t)
    arch.evict("2026-12-10")
    assert arch.days == {"2026-12-20": 1} and [a["sid"] for a in arch.leaders] == ["x"]
    assert arch.assign(EMBED.embed_one(t)) == (0, pytest.approx(1.0))


def test_emerging_groups_need_three_sources():
    def item(i, key, tpl="new kind"):
        t = {f"tpl:{tpl}": 3.0}
        return {"sid": f"s{i}", "entity": f"snd:{i}", "key": key, "row": EMBED.embed_one(t), "tokens": t,
                "severity": i % 3, "pattern": "newsletter" if i else None}
    same = [item(i, "one.example") for i in range(5)]
    assert archetypes.emerging(same) == []
    found = archetypes.emerging(same + [item(5, "two.example"), item(6, "three.example"), item(7, "x", "other")])
    assert len(found) == 1 and found[0]["sessions"] == 7 and found[0]["cluster_keys"] == 3
    assert found[0]["top_pattern"] == "newsletter" and found[0]["max_severity"] == 2


# ----------------------------------------- what the reviews found (each a bug once)

@pytest.mark.parametrize("signals, want", [
    ({"recipient_fanout": 2, "message_burst": 2, "payment_lure": 1}, []),            # a monthly invoice run
    ({"recipient_fanout": 2, "novel_recipients": 1}, []),
    ({"recipient_fanout": 2, "novel_recipients": 2}, ["recipient_fanout"]),
    ({"message_burst": 2, "credential_lure": 1}, ["message_burst"]),
    ({"novel_source_net": 2}, ["novel_source_net"]), ({"novel_recipients": 2}, [])])
def test_a_rush_of_mail_alone_is_no_misuse(signals, want):
    assert campaigns.misuse_of(signals) == want


def test_a_colleague_on_a_journey_is_not_joined_to_the_lure_he_received(lab):
    base = lab(threat_senders=["account-desk.example"]).baseline(
        *(mail(d * DAY + 9 * HOUR, VICTIM, "pat@fabrikam.com", f"Plan {'abcdef'[d]}", ip="192.0.2.10") for d in range(6)))
    x = base.detect(lure(8 * DAY + 8 * HOUR, SUSPECT, STAFF[4:9]),
                    mail(8 * DAY + 10 * HOUR, VICTIM, "pat@fabrikam.com", "Plan g", ip="198.51.100.200"))
    assert "novel_source_net" in [s.kind for s in x.fp("snd:" + VICTIM).signals]
    live, _, _ = build(candidates(x), [], never, CFG)
    assert not any({"snd:" + VICTIM, "snd:" + SUSPECT} <= set(c["entities"]) for c in live)


def test_a_first_invoice_and_its_answer_are_no_chain(lab):
    base = lab().baseline(*(mail(d * DAY + 9 * HOUR, VICTIM, "pat@fabrikam.com", f"Plan {'abcdef'[d]}") for d in range(6)))
    x = base.detect(mail(8 * DAY + 9 * HOUR, "bills@litware.example", VICTIM, "Invoice 17 for the new ramp", ip="203.0.113.9"),
                    mail(8 * DAY + 10 * HOUR, VICTIM, "bills@litware.example", "RE: Invoice 17 for the new ramp"))
    assert "reply_to_suspect" not in [s.kind for s in x.fp("snd:" + VICTIM).signals]
