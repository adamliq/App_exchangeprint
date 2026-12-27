"""The engine over a small hand-made organisation: baseline, tune, detect, learn, state."""
from __future__ import annotations

import json
import random
from collections import Counter

import pytest

from conftest import DAY, HOUR, MIN, T0, flat, mail
from exchangeprint import engine
from exchangeprint.config import Config
from exchangeprint.jsonio import canonical
from exchangeprint.parser import rows_from_text

CFG = {"own_domains": ["contoso.com"], "known_senders": ["drill@phishtest.example"]}
STAFF = [f"user{i:02d}@contoso.com" for i in range(30)]
WORDS = ("budget", "roof", "travel", "audit", "summer", "parking", "training", "supplier", "website", "canteen")


def rows(records):
    return rows_from_text("\n".join(map(json.dumps, records)), Config.from_dict(CFG), Counter())


def ordinary(day: int) -> list[dict]:
    """Colleagues and partners who write, a newsletter and an hourly notifier."""
    t, out = day * DAY, []
    for i in range(12):
        out += mail(t + 8 * HOUR + i * 9 * MIN, STAFF[i], STAFF[(i * 7 + day) % 30],
                    f"{WORDS[(i + day) % 10]} {WORDS[(i * 3 + day) % 10]}", ip="192.0.2.10")
        out += mail(t + 10 * HOUR + i * 9 * MIN, f"pat{'abcdefghijkl'[i]}@fabrikam.com", STAFF[i],
                    f"RE: {WORDS[(i + 2 * day) % 10]} plan", ip="198.51.100.20")
    out += flat(*(mail(t + 7 * HOUR + i, "news@litware.example", r, "Litware weekly offers", ip="198.51.100.99")
                  for i, r in enumerate(STAFF)))
    return out + flat(*(mail(t + h * HOUR + 60, "status@proseware.example", STAFF[3], "Regular status report",
                             ip="198.51.100.77") for h in range(0, 24, 3)))


def attack(day: int) -> list[dict]:
    """One lure from five new domains, partly blocked."""
    return flat(*(mail(day * DAY + 11 * HOUR + d * 5 * MIN + i, f"desk@{name}.example", STAFF[d * 4 + i],
                       "Action required: your password expires", "Quarantined" if i == 0 else "Delivered",
                       ip=f"203.0.113.{d + 1}")
                  for d, name in enumerate(("alpha", "bravo", "delta", "echo", "golf", "hotel")) for i in range(4)))


BASE = flat(*map(ordinary, range(8)))
LIVE = [r for r in ordinary(8) if r["SenderAddress"] != "status@proseware.example"] + attack(8) + flat(
    mail(8 * DAY, STAFF[1], STAFF[21], "Early note", ip="192.0.2.10"), mail(8 * DAY + 23 * HOUR, STAFF[2], STAFF[21], "Late note", ip="192.0.2.10"),
    *(mail(8 * DAY + 13 * HOUR + i, "drill@phishtest.example", r, "Verify your password", ip="203.0.113.200")
      for i, r in enumerate(STAFF)))


@pytest.fixture(scope="module")
def state():
    return engine.build_baseline(rows(BASE), Config.from_dict(CFG))


@pytest.fixture(scope="module")
def report(state):
    return engine.detect(rows(LIVE), state)


def fresh(state):
    return engine.State.from_json(json.loads(canonical(state.to_json())))


# ------------------------------------------------------------------------- state, baseline

def test_the_order_of_the_rows_does_not_matter(state):
    shuffled = BASE[:]
    random.Random(5).shuffle(shuffled)
    assert canonical(engine.build_baseline(rows(shuffled), Config.from_dict(CFG)).to_json()) == canonical(state.to_json())


def test_rows_that_arrive_twice_change_nothing_but_the_counter(state, report):
    twice = LIVE + LIVE
    random.Random(6).shuffle(twice)
    assert canonical(engine.detect(rows(twice), state)) == canonical(report)


def test_state_file_round_trip(state, tmp_path):
    a = state.save(tmp_path / "s")
    again = engine.State.load(tmp_path / "s")
    b = again.save(tmp_path / "other.json.gz")
    assert a.name == engine.STATE_FILE and a.read_bytes() == b.read_bytes()
    assert set(state.to_json()) == {
        "exchangeprint_state", "version", "config", "own_domains", "window", "profiles", "popularity", "stop_tokens",
        "vectors", "archetypes", "days", "campaigns", "results_until", "learned"}


@pytest.mark.parametrize("bad", [{}, [], {"exchangeprint_state": 2}, {"exchangeprint_state": 1},
                                 {"exchangeprint_state": 1, "config": {}, "own_domains": {}, "profiles": 3}])
def test_a_foreign_file_is_refused(bad):
    with pytest.raises(ValueError):
        engine.State.from_json(bad)


def test_append_adds_only_what_is_new(state):
    s = fresh(state)
    with pytest.raises(ValueError, match="no new sessions"):
        engine.build_baseline(rows(BASE), s.cfg, s)
    n = len(s.store)
    engine.build_baseline(rows(ordinary(9)), s.cfg, s)
    assert len(s.store) > n and s.window[1] > state.window[1] and len(s.archetypes.days) == 9


def test_append_forgets_what_is_too_old(state):
    s = fresh(state)
    engine.build_baseline(rows(ordinary(35)), s.cfg, s)
    assert min(s.store.starts) >= T0 + 4 * DAY and min(s.archetypes.days) >= "2026-12-05"
    assert sum(a["n"] for a in s.archetypes.leaders) == len(s.store)


def test_no_rows_is_an_error():
    with pytest.raises(ValueError, match="no sessions"):
        engine.build_baseline([], Config())


def test_tune(state):
    s = fresh(state)
    t = engine.tune(s)
    assert 0.5 <= t["suggested"] <= 0.99 and s.cfg.outlier_threshold == t["current"] == 0.7
    assert engine.tune(s, apply=True)["suggested"] == s.cfg.outlier_threshold == t["suggested"]
    s.cfg.tune_max_queries = 20
    assert engine.tune(s)["queries"] == 20


# --------------------------------------------------------------------------------- detect

def test_report_shape(report):
    assert {"exchangeprint", "schema", "org", "own_domains", "window", "rows", "messages", "sessions", "parse_stats",
            "completeness", "thresholds", "baseline", "score_distribution", "status", "directions", "series",
            "clusters", "cluster_skipped", "anomalies", "results", "patterns", "archetypes", "emerging", "vanished", "drift",
            "campaigns", "senders", "domains", "networks", "ips", "ip_totals", "mailboxes", "tables_total"} == set(report)
    assert len(report["results"]) == report["sessions"]
    assert sum(sum(v) for v in report["series"]["by_status"].values()) == report["rows"] == sum(report["status"].values())
    assert sum(sum(v) for v in report["series"]["by_direction"].values()) == report["messages"]
    assert report["completeness"]["ip"] == 1 and report["completeness"]["to_ip"] == 0
    json.dumps(report, allow_nan=False)


def test_floats_have_six_decimals(report):
    def walk(x):
        if isinstance(x, float):
            assert x == round(x, 6)
        for v in x.values() if isinstance(x, dict) else x if isinstance(x, list) else ():
            walk(v)
    walk(report)


def test_the_distributed_lure_is_a_cluster_and_a_campaign(report):
    hits = [a for a in report["anomalies"] if a["entity"].startswith("snd:desk@")]
    assert len(hits) == 6
    for a in hits:
        assert {"CLUSTER", "CAMPAIGN"} <= set(a["types"]) and a["campaign"] == hits[0]["campaign"]
        assert a["analysis"]["verdict"] == "likely_malicious" and a["cluster"] == report["clusters"][0]["id"]
        assert all(s["catalogue"] for s in a["signals"])
        assert a["features"]["source_ips"] and a["features"]["n_ips"] == 1
    assert report["clusters"][0]["cluster_keys"] == 6
    c = next(c for c in report["campaigns"] if c["id"] == hits[0]["campaign"])
    assert len(c["sender_domains"]) == 6 and c["blocked"] == 6 and c["delivered"] == 18


def test_ordinary_mail_is_not_flagged(report):
    ours = ("desk@", "drill@")
    assert not [a["entity"] for a in report["anomalies"] if a["kind"] == "snd" and not a["display"].startswith(ours)]


def test_no_outlier_shows_everyday_change_alone(report):
    from exchangeprint.analyst import is_churn
    for a in report["anomalies"]:
        assert a["types"] != ["OUTLIER"] or not all(is_churn(s["kind"], s["severity"]) for s in a["signals"])


def test_a_known_sender_is_shown_but_suppressed(report):
    a = next(a for a in report["anomalies"] if a["entity"] == "snd:drill@phishtest.example")
    assert a["suppressed"] == "known sender" and a["analysis"]["verdict"] == "benign"
    assert a["campaign"] is None and a["cluster"] is None


def test_the_silent_notifier_has_vanished(report):
    assert [v["sample_entities"][0] for v in report["vanished"]] == ["snd:status@proseware.example"]


def test_anomalies_come_by_risk_then_time(report):
    keys = [(-a["analysis"]["risk_score"], a["start"], a["entity"]) for a in report["anomalies"]]
    assert keys == sorted(keys)


def test_detect_changes_nothing_and_repeats_exactly(state, report):
    s = fresh(state)
    before = canonical(s.to_json())
    live = LIVE[:]
    random.Random(6).shuffle(live)
    assert canonical(engine.detect(rows(live), s)) == canonical(report)
    assert canonical(s.to_json()) == before


def test_learn_adds_the_quiet_sessions_and_the_campaigns(state, report):
    s = fresh(state)
    r = engine.detect(rows(LIVE), s, learn=True)
    flagged = {a["session_id"] for a in report["anomalies"]}
    assert r["learned"]["sessions"] == report["sessions"] - len(flagged) == len(s.store) - len(state.store)
    assert not flagged & set(s.store.sids) and s.campaigns
    again = engine.detect(rows(LIVE), s, learn=True)
    assert again["learned"]["sessions"] == 0
    assert [(c["id"], c["sessions"]) for c in again["campaigns"]] == [(c["id"], c["sessions"]) for c in r["campaigns"]]
    assert not any(c["new"] for c in again["campaigns"])


def test_a_campaign_is_recognised_on_the_next_day(state):
    s = fresh(state)
    first = engine.detect(rows(LIVE), s, learn=True)
    second = engine.detect(rows(ordinary(9) + attack(9)), s)
    cid = next(a["campaign"] for a in first["anomalies"] if a["entity"] == "snd:desk@alpha.example")
    c = next(c for c in second["campaigns"] if c["id"] == cid)
    assert not c["new"] and len(c["days"]) == 2 and c["delivered"] == 36


def test_detect_needs_a_baseline_and_rows(state):
    with pytest.raises(ValueError, match="no baseline"):
        engine.detect(rows(LIVE), engine.State(Config()))
    with pytest.raises(ValueError, match="no sessions"):
        engine.detect([], state)


def test_cluster_keys(lab):
    x = lab().detect(mail(0, "a@mail.fabrikam.com", STAFF[0], ip="203.0.113.1"), mail(0, STAFF[1], STAFF[0]),
                     mail(0, "", STAFF[2]))
    keys = {a.entity: engine.cluster_key(a) for a in x.aggs}
    assert keys["snd:a@mail.fabrikam.com"] == "fabrikam.com"
    assert keys["snd:" + STAFF[1]] == "snd:" + STAFF[1] and keys["snd:<>"] == "snd:<>"


# ------------------------------------------------------------------------------- jsexport

def test_jsexport_is_reproducible_and_plain_ascii(tmp_path):
    from exchangeprint import jsexport
    a, b = jsexport.write(tmp_path / "a"), jsexport.write(tmp_path / "b")
    assert [p.name for p in a] == list(jsexport.FILES)
    for x, y in zip(a, b):
        assert x.read_bytes() == y.read_bytes() and x.read_bytes().isascii()
        json.loads(x.read_text())
    v = json.loads(a[-1].read_text())
    ids = {m["id"] for case in v["patterns"] for m in case["matches"]}
    from exchangeprint.library import LIBRARY
    assert ids >= {d.id for d in LIBRARY}


# --------------------------------------------------------- what the reviews found (each a bug once)

def test_append_never_learns_a_row_twice(state):
    s = fresh(state)
    seen = {e: p.sessions for e, p in s.profiles.entities.items()}
    with pytest.raises(ValueError, match="already learned"):                # an export that begins in mid-session
        engine.build_baseline([r for r in rows(BASE) if r.ts > T0 + 7 * DAY + 9 * HOUR], s.cfg, s)
    assert seen == {e: p.sessions for e, p in s.profiles.entities.items()}
    old = engine.build_baseline(rows(flat(*map(ordinary, range(40)))), Config.from_dict(CFG))
    n = old.profiles.n_sessions
    with pytest.raises(ValueError, match="already learned"):                # its first days are long forgotten
        engine.build_baseline(rows(ordinary(1)), old.cfg, old)
    assert old.profiles.n_sessions == n
    engine.detect(rows(ordinary(8)), s, learn=True)
    with pytest.raises(ValueError, match="already learned"):
        engine.build_baseline(rows(ordinary(8)), s.cfg, s)


def test_learned_periods_are_joined():
    s = engine.State(Config())
    s.cover([0, 1000, 9000])
    s.cover([4000, 5000])
    assert s.learned == [[0, 5000], [9000, 9000]] or s.learned == [[0, 1000], [4000, 5000], [9000, 9000]]
    s.cover([3000])
    assert s.learned == [[0, 5000], [9000, 9000]]
    assert [s.has_learned(t) for t in (-1, 0, 4999, 5001, 9000)] == [False, True, True, False, True]


def test_overlapping_windows_count_a_campaign_once(state):
    s = fresh(state)
    lure = flat(*(mail(8 * DAY + 8 * HOUR + i * 600, "help@c0ntoso.example", STAFF[i], "Password reset for your account",
                       ip="203.0.113.9") for i in range(30)))
    everything = rows(lure + ordinary(8))
    for lo, hi in ((0, 10), (9, 14)):
        part = [r for r in everything if T0 + 8 * DAY + lo * HOUR <= r.ts < T0 + 8 * DAY + hi * HOUR]
        report = engine.detect(part, s, learn=True)
    (c,) = [c for c in report["campaigns"] if "snd:help@c0ntoso.example" in c["entities"]]
    assert (c["sessions"], c["delivered"], c["recipients_hit"]) == (1, 30, 30)
    a = next(a for a in report["anomalies"] if a["entity"] == "snd:help@c0ntoso.example")
    assert a["session_id"] in c["session_ids"]


@pytest.mark.parametrize("path, value", [
    (("own_domains",), "contoso.com"), (("own_domains", "domains"), [3]), (("archetypes", 0, "n"), "x"), (("days",), []),
    (("campaigns", 0), {}), (("campaigns", 0, "spans"), [1]), (("window",), [None, None]), (("learned",), {}),
    (("vectors", 0), []), (("profiles", "entities"), {"snd:a@b.example": 1}), (("popularity", "nets"), 1)])
def test_an_altered_state_is_refused(state, path, value):
    s = fresh(state)
    engine.detect(rows(LIVE), s, learn=True)
    d = x = json.loads(canonical(s.to_json()))
    engine.State.from_json(json.loads(json.dumps(d)))
    for k in path[:-1]:
        x = x[k]
    x[path[-1]] = value
    with pytest.raises(ValueError, match="damaged"):
        engine.State.from_json(d)


def test_everyday_change_does_not_lower_the_threshold(state):
    s = fresh(state)
    assert not all(s.store.real)
    s.store.real = [False] * len(s.store)
    t = engine.tune(s)
    assert t["suggested"] == engine.TUNE_CEILING and t["limited"]


def test_the_cluster_search_is_bounded(state, report, monkeypatch):
    assert report["cluster_skipped"] == 0
    monkeypatch.setattr(engine, "CLUSTER_MAX", 1)
    r = engine.detect(rows(LIVE), state)
    assert r["cluster_skipped"] > 0 and r["sessions"] == report["sessions"]


def test_a_message_to_both_sides_is_one_message(state):
    r = engine.detect(rows(mail(8 * DAY, STAFF[0], [STAFF[1], "pat@fabrikam.com"])), state)
    assert (r["messages"], r["rows"], r["directions"]) == (1, 2, {"internal": 1, "outbound": 1})


def test_a_new_name_like_a_correspondents_domain(state):
    base = BASE + mail(DAY, STAFF[0], "pata@fabrikam.com")
    s = engine.build_baseline(rows(base), Config.from_dict(CFG))
    r = engine.detect(rows(mail(8 * DAY, "pata@fabrlkam.com", STAFF[0], "RE: Invoice 12")), s)
    a = next(a for a in r["anomalies"] if a["entity"] == "snd:pata@fabrlkam.com")
    assert a["signals"][0]["kind"] == "lookalike_domain" and "fabrikam.com" in a["signals"][0]["text"]


def test_a_monthly_invoice_run_is_no_incident(state):
    """A clerk answers a first invoice, then sends the statements to customers whom the organisation knows."""
    customers = [f"ap@{a}{b}.example" for a in "abcdefgh" for b in "klmnopqr"]
    base = BASE + flat(*(mail(d * DAY + 12 * HOUR, STAFF[d], customers[d * 8:d * 8 + 8], f"Offer {WORDS[d]} hall")
                         for d in range(8))) + flat(*(mail(d * DAY + 15 * HOUR, STAFF[9], STAFF[8], f"{WORDS[d]} list") for d in range(8)))
    s = engine.build_baseline(rows(base), Config.from_dict(CFG))
    live = mail(8 * DAY + 9 * HOUR, "new@supplier.example", STAFF[9], "Invoice 1001 for ramps") \
        + mail(8 * DAY + 10 * HOUR, STAFF[9], "new@supplier.example", "RE: Invoice 1001 for ramps") \
        + flat(*(mail(8 * DAY + 11 * HOUR + i, STAFF[9], c, "Statement of account November") for i, c in enumerate(customers)))
    r = engine.detect(rows(live), s)
    assert not any(c["kill_chain"] and c["kill_chain"]["full_chain"] for c in r["campaigns"])
    assert max((a["analysis"]["risk_score"] for a in r["anomalies"]), default=0) <= 5


@pytest.mark.parametrize("listed", ["news@litware.example", "litware.example", "198.51.100.99", "status@proseware.example", "fabrikam.com"])
def test_a_listed_sender_is_a_finding_however_well_known(listed):
    """The threat list is the operator's word: a baseline that has learned the sender with its mark,
    and a look like a newsletter's or a notifier's, do not outweigh it."""
    cfg = Config.from_dict({**CFG, "threat_senders": [listed]})
    r = engine.detect(rows(ordinary(8)), engine.build_baseline(rows(BASE), cfg))
    hit = [x for x in r["results"] if "threat_list" in x["signals"]]
    assert hit and all("PATTERN" in x["types"] for x in hit)
    assert {x["session_id"] for x in hit} == {a["session_id"] for a in r["anomalies"]}


def test_the_list_counts_whatever_score_flags_a_pattern():
    cfg = Config.from_dict({**CFG, "threat_senders": ["news@litware.example"], "pattern_flag_score": 5})
    r = engine.detect(rows(ordinary(8)), engine.build_baseline(rows(BASE), cfg))
    assert {a["entity"] for a in r["anomalies"]} == {"snd:news@litware.example", "net:198.51.100.0/24"}
