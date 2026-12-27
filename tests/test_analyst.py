"""Risk, caps, verdicts, techniques and advice; the sending mode and the outcome."""
from __future__ import annotations

import pytest

from conftest import DAY, HOUR, MIN, mail
from exchangeprint.analyst import ACTIONS, MAX_ACTIONS, TECHNIQUES, analyse, verdict_of
from exchangeprint.campaigns import CAVEAT
from exchangeprint.fingerprint import SIGNAL_KINDS
from exchangeprint.sending import outcome, sending


def sig(kind, severity=2, text=""):
    return {"kind": kind, "severity": severity, "text": text or kind.replace("_", " "), "tags": [], "details": []}


def matched(id_="credential_phish", family="attack", confidence="high", score=1.0, mitre=("T1566 Phishing",)):
    return {"id": id_, "name": id_, "family": family, "confidence": confidence, "score": score, "mitre": list(mitre),
            "catalogue": ["MSG-008"]}


def anomaly(*signals, matches=(), **kw):
    return {"session_id": "s1", "entity": "snd:a@one.example", "display": "a@one.example", "own": False,
            "signals": list(signals), "matched_patterns": list(matches), "nn_score": 0.9, "cluster": None,
            "suppressed": None, "outcome": "none", "types": ["OUTLIER"], "features": {"established": 0}, **kw}


def campaign(days=1, keys=1):
    return {"id": "K0001", "days": ["d"] * days, "cluster_keys": ["k"] * keys, "sessions": 2}


def chain(*stages, full=False, sid="s1"):
    return {"stages": [{"stage": s, "session_id": sid} for s in stages], "full_chain": full, "caveat": CAVEAT}


def risk(*args, **kw):
    r = analyse(*args, **kw)
    assert sum(f["score_modifier"] for f in r["risk_factors"]) == r["risk_score"]
    return r["risk_score"]


# ----------------------------------------------------------------------------------- risk

def test_risk_is_the_sum_of_its_factors():
    assert risk(anomaly(sig("credential_lure"), sig("new_sender", 1))) == 2         # new_sender adds nothing
    assert risk(anomaly(sig("credential_lure"), nn_score=0.4)) == 3
    assert risk(anomaly(sig("credential_lure"), matches=[matched()], outcome="delivered")) == 4
    assert risk(anomaly(sig("credential_lure"), matches=[matched(confidence="medium")])) == 2
    c = {"cluster_keys": 4, "min_similarity": 0.98, "max_similarity": 1.0}
    assert risk(anomaly(sig("credential_lure"), cluster=c)) == 4


def test_one_new_network_is_counted_once():
    assert risk(anomaly(sig("own_domain_spoof", 3), sig("novel_source_net"), own=True)) == 3


def test_campaign_and_chain_factors():
    a = anomaly(sig("credential_lure"))
    assert risk(a, campaign()) == 2
    assert risk(a, campaign(keys=2)) == 3 == risk(a, campaign(days=2))
    assert risk(a, campaign(), chain("attempt", "delivery")) == 2
    assert risk(a, campaign(), chain("delivery", "engagement")) == 4
    assert risk(a, campaign(), chain("delivery", "engagement", "account_misuse", full=True)) == 5


def test_one_session_does_not_prove_itself_through_its_campaign():
    a = anomaly(sig("internal_spread", 3), own=True)
    assert risk(a, {**campaign(), "sessions": 1}, chain("account_misuse", "internal_spread")) == 3
    c = {"cluster_keys": 4, "min_similarity": 0.98, "max_similarity": 1.0}
    assert risk(anomaly(sig("credential_lure"), cluster=c), campaign(keys=4)) == 4          # one day: counted once
    assert risk(anomaly(sig("credential_lure"), cluster=c), campaign(days=2, keys=4)) == 5


def test_risk_ends_at_ten_and_the_factors_still_add_up():
    assert risk(anomaly(*[sig(k, 3) for k in SIGNAL_KINDS[:6]])) == 10


@pytest.mark.parametrize("a, cap", [
    (anomaly(*[sig(k, 1) for k in ("new_domain", "novel_template", "unusual_hour", "blocked_mail")]), 2),
    (anomaly(sig("message_burst"), sig("blocked_mail"), sig("unusual_hour", 1),
             matches=[matched("newsletter", "benign", mitre=())]), 4),
    (anomaly(*[sig("blocked_mail")] * 5, matches=[matched("unsolicited_bulk", "abuse", mitre=())]), 6),
    (anomaly(*[sig("credential_lure", 3)] * 3, outcome="blocked"), 6),
    (anomaly(*[sig("credential_lure", 3)] * 3, suppressed="known sender"), 2)])
def test_caps(a, cap):
    assert risk(a) == cap


def test_no_cap_where_it_would_hide_something():
    assert risk(anomaly(sig("blocked_mail", 2), sig("new_domain", 1))) == 3         # two rows and more: not churn
    assert risk(anomaly(sig("threat_list", 3), sig("message_burst"),
                        matches=[matched("newsletter", "benign", mitre=())])) == 5
    # the lowest cap wins, whatever the order
    assert risk(anomaly(*[sig("credential_lure", 3)] * 3, outcome="blocked", suppressed="known sender")) == 2


def test_one_rush_of_mail_is_counted_once():
    rush = [sig("recipient_fanout", 3), sig("message_burst"), sig("volume_spike")]
    assert risk(anomaly(*rush, own=True)) == 3
    assert risk(anomaly(*rush, sig("credential_lure", 1), own=True)) == 4


def test_a_blast_that_looks_like_a_new_service_is_capped():
    blast = [sig("recipient_fanout"), sig("credential_lure"), sig("new_domain", 1), sig("unusual_hour", 1)]
    kw = dict(matches=[matched()], outcome="delivered", nn_score=0.3)
    r = analyse(anomaly(*blast, **kw))
    assert r["risk_score"] == 6 and "newly introduced service" in " ".join(r["recommended_actions"])
    assert risk(anomaly(*blast, **{**kw, "outcome": "partly_delivered"})) == 9
    assert risk(anomaly(*blast, sig("lookalike_domain", 3), **kw)) == 10
    assert risk(anomaly(*blast, **kw, features={"established": 1})) == 9        # a hijacked correspondent
    assert risk(anomaly(*blast, **kw), campaign(), chain("delivery", "engagement")) == 10


def test_numbers_in_texts_round_halves_up():
    c = {"cluster_keys": 4, "min_similarity": 0.125, "max_similarity": 0.375}
    text = " ".join(f["explanation"] for f in analyse(anomaly(sig("blocked_mail"), cluster=c))["risk_factors"])
    assert "0.13 to 0.38" in text


def test_verdicts():
    assert [verdict_of(r) for r in (0, 2, 3, 6, 7, 10)] == [
        "benign", "benign", "suspicious", "suspicious", "likely_malicious", "likely_malicious"]


# ---------------------------------------------------------------------------------- texts

def test_techniques_follow_signals_matches_and_stages():
    def techniques(a, *rest):
        return [t.split()[0] for t in analyse(a, *rest)["attack_techniques"]]
    assert techniques(anomaly(sig("payment_lure"))) == ["T1566", "T1657"]
    assert techniques(anomaly(sig("payment_lure", 1))) == []
    assert techniques(anomaly(sig("novel_source_net"))) == ["T1586.002"]
    own = anomaly(sig("novel_source_net"), own=True)
    assert techniques(own) == ["T1078.004"]
    assert techniques(anomaly(matches=[matched(score=0.55)])) == []
    victim = anomaly(sig("volume_spike"), own=True)
    assert techniques(victim, campaign(), chain("engagement", "account_misuse")) == ["T1078.004"]


def test_actions_fit_the_side_and_never_run_out():
    for kinds, _ in ACTIONS:
        assert {k.split(":")[0] for k in kinds} <= set(SIGNAL_KINDS)
    assert set(TECHNIQUES) <= set(SIGNAL_KINDS)
    own = analyse(anomaly(sig("novel_source_net"), own=True))["recommended_actions"]
    ext = analyse(anomaly(sig("novel_source_net")))["recommended_actions"]
    assert "sign-in logs" in own[0] and "known channel" in ext[0]
    assert len(analyse(anomaly(sig("unusual_hour", 1)))["recommended_actions"]) == 1
    assert len(analyse(anomaly(*map(sig, SIGNAL_KINDS)))["recommended_actions"]) == MAX_ACTIONS


def test_advice_does_not_block_a_mail_provider_or_a_colleague():
    def advice(*kinds, **kw):
        return " ".join(analyse(anomaly(*map(sig, kinds), **kw))["recommended_actions"])
    assert "sender address" in advice("vip_lookalike") and "sender domain" not in advice("vip_lookalike")
    assert "block the sender" not in advice("recipient_fanout", "blocked_mail", own=True)
    assert "purge delivered copies" in advice("own_domain_spoof", "credential_lure", own=True)


def test_summary_and_catalogue():
    a = anomaly(sig("blocked_mail"), matches=[matched()], types=["OUTLIER", "CAMPAIGN"])
    r = analyse(a, campaign(), chain("attempt", "delivery"))
    assert r["summary"] == ("Campaign: a@one.example: blocked mail. Resembles 'credential_phish' (high confidence). "
                            "Campaign K0001, 2 sessions.")
    assert r["catalogue"] == ["COR-006", "COR-007", "MSG-005", "MSG-008"]


# ----------------------------------------------------------------------- outcome, sending

def test_outcome():
    assert outcome("snd", True, {"failed": 3}) == "sent"
    assert outcome("rcp", True, {"delivered": 3}) == "delivered"
    assert outcome("snd", False, {"delivered": 3, "spam": 1}) == "partly_delivered"
    assert outcome("snd", False, {"quarantined": 2, "failed": 1}) == "blocked"
    assert outcome("snd", False, {"failed": 1, "pending": 2}) == "none"
    assert outcome("snd", False, {"spam": 1, "pending": 9}) == "none"               # nine may still arrive
    assert outcome("snd", False, {"spam": 1, "expanded": 1}) == "blocked"


def mode(lab, entity, *records):
    x = lab().detect(*records)
    return sending(x.agg(entity), x.fp(entity).timing, x.fp(entity).features)["mode"]


def test_sending_modes(lab):
    a, to = "snd:a@one.example", "user01@contoso.com"
    assert mode(lab, a, mail(0, a[4:], to)) == "unknown"
    assert mode(lab, a, *(mail(i * 10 * MIN, a[4:], to, "Disk usage report") for i in range(12))) == "automated"
    assert mode(lab, a, *(mail(i, a[4:], f"user{i:02d}@contoso.com", "Our news") for i in range(30))) == "bulk"
    gaps = [0, 3 * MIN, 25 * MIN, 27 * MIN, 80 * MIN, 85 * MIN]
    assert mode(lab, a, *(mail(9 * HOUR + g, a[4:], to, f"RE: {w} plans")
                          for g, w in zip(gaps, ("roof", "boat", "train", "tent", "lamp", "desk")))) == "person"
    assert mode(lab, "rcp:" + to, *(mail(DAY + i, f"x{i}@d{i}.example", to) for i in range(20))) == "unknown"
