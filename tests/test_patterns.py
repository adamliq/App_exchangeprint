"""The pattern matcher and the library: scoring, confidence, observability, and data quality."""
from __future__ import annotations

import dataclasses
import re

import pytest

from conftest import DAY, HOUR, MIN, flat, mail
from exchangeprint import catalogue
from exchangeprint.fingerprint import features_of
from exchangeprint.library import LIBRARY
from exchangeprint.patterns import (FEATURES, OBS_NET, OBS_SUBJECT, PatternDef, PatternView, Pred, build_view,
                                    evaluate, library_version, match)

BY_ID = {d.id: d for d in LIBRARY}
MITRE = {"T1566", "T1589.002", "T1583.001", "T1684.001", "T1684.002", "T1586.002", "T1078.004", "T1534",
         "T1114.003", "T1048", "T1667", "T1657", "T1199"}


def view(kind="snd", obs=(OBS_NET, OBS_SUBJECT), timing="steady", tags=(), sigs=None, **feats) -> PatternView:
    return PatternView(kind, {**dict.fromkeys(FEATURES, 0.0), **feats}, sigs or {}, set(tags), timing, set(obs))


def pattern(id_="p", family="attack", **kw) -> PatternDef:
    kw.setdefault("require", (Pred("sig", "blocked_mail"),))
    d = PatternDef(id_, id_, family, ("snd",), **kw)
    d.validate()
    return d


# --------------------------------------------------------------------------------- scorer

def test_score_is_support_minus_counter_evidence_over_the_total():
    d = pattern(support=(Pred("f", "messages", ">=", 5, 2.0), Pred("f", "n_nets", ">=", 2, 1.0)),
                against=(Pred("f", "established", "==", 1, 0.5),))
    sigs = {"blocked_mail": 2}
    assert evaluate(d, view(sigs=sigs, messages=5))[0] == 0.75                   # (1 + 2) / 4
    assert evaluate(d, view(sigs=sigs, messages=5, established=1))[0] == 0.625
    assert evaluate(d, view(sigs=sigs, messages=5, n_nets=2))[0] == 1.0
    assert evaluate(d, view(messages=5)) is None                                 # not required signal
    assert evaluate(d, view(kind="dom", sigs=sigs)) is None


def test_declared_timing_counts_as_one_support():
    d = pattern(timing="burst")
    assert evaluate(d, view(sigs={"blocked_mail": 1}, timing="burst"))[0] == 1.0
    assert evaluate(d, view(sigs={"blocked_mail": 1}))[0] == 0.5


def test_signal_predicates_take_alternatives_tags_and_a_minimum_severity():
    d = pattern(require=(Pred("sig", "credential_lure|payment_lure:payroll", value=2),))
    assert evaluate(d, view(sigs={"credential_lure": 2}))
    assert evaluate(d, view(sigs={"credential_lure": 1})) is None
    assert evaluate(d, view(sigs={"payment_lure": 2})) is None
    assert evaluate(d, view(sigs={"payment_lure": 2}, tags=["payment_lure:payroll"]))


def test_confidence_needs_coverage_and_a_margin_over_other_families():
    v = view(sigs={"blocked_mail": 1}, messages=5)
    assert match([pattern()], v)[0].confidence == "high"
    assert [m.confidence for m in match([pattern("a"), pattern("b", "benign")], v)] == ["medium", "medium"]
    assert match([pattern(max_confidence="medium")], v)[0].confidence == "medium"
    blind = pattern(support=(Pred("f", "messages", ">=", 5, 3.0), Pred("f", "n_nets", ">=", 1, 3.0)))
    m = match([blind], view(sigs={"blocked_mail": 1}, messages=5, obs=()), keep_all=True)[0]
    assert m.coverage < 0.8 and m.confidence == "low" and m.missing == []


def test_order_and_limits():
    v = view(sigs={"blocked_mail": 1})
    defs = [pattern("z"), pattern("b", "benign"), pattern("a"), pattern("c", "abuse"),
            pattern("weak", support=(Pred("f", "messages", ">=", 1, 5.0),))]
    assert [m.id for m in match(defs, v)] == ["a", "z", "c"]
    assert len(match(defs, v, keep_all=True)) == 5


@pytest.mark.parametrize("pred", [Pred("sig", "no_such_signal"), Pred("f", "no_such_feature"), Pred("kind", "ip"),
                                  Pred("timing", "slow"), Pred("f", "messages", "<"), Pred("f", "messages", weight=0)])
def test_bad_predicates_are_refused(pred):
    with pytest.raises(ValueError):
        pred.validate()


# -------------------------------------------------------------------------------- library

def test_library_holds_every_family_with_unique_valid_entries():
    assert len(BY_ID) == len(LIBRARY)
    assert {f: sum(d.family == f for d in LIBRARY) for f in ("attack", "abuse", "benign")} == {
        "attack": 20, "abuse": 3, "benign": 7}
    for d in LIBRARY:
        d.validate()
        assert set(d.catalogue) <= catalogue.RULES.keys(), d.id
        if d.family == "attack":
            assert d.mitre and d.catalogue, d.id
        if d.family == "benign":
            assert not d.mitre, d.id


def test_mitre_techniques_are_the_agreed_ones():
    from exchangeprint.analyst import TECHNIQUES
    names = {t for d in LIBRARY for t in d.mitre} | {t for ts in TECHNIQUES.values() for t in ts}
    assert {n.split(" ", 1)[0] for n in names} <= MITRE
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})? [A-Z].+", n) for n in names)


def test_names_do_not_claim_more_than_the_trace_shows():
    for d in LIBRARY:
        if d.id in ("compromised_mailbox_outbound", "own_domain_spoof", "vendor_account_compromise",
                    "credential_phish", "auto_forward_exfil", "bulk_external_exfil"):
            assert "uspected" in d.name


def test_library_version_follows_the_content():
    v = library_version(LIBRARY)
    assert re.fullmatch(r"[0-9a-f]{12}", v) and v == library_version(list(LIBRARY))
    assert v != library_version([dataclasses.replace(LIBRARY[0], note="x"), *LIBRARY[1:]])


# ---------------------------------------------------------------------------- real sessions

def top(lab, entity):
    ms = match(LIBRARY, build_view(lab.agg(entity), lab.fp(entity), lab.profiles))
    return ms[0].id if ms else None


STAFF = [f"user{i:02d}@contoso.com" for i in range(40)]


def history(sender, subjects, days=6, rcpts=("user01@contoso.com",)):
    return [mail(d * DAY + 9 * HOUR + k * MIN, sender, list(rcpts), s, ip="198.51.100.7")
            for d in range(days) for k, s in enumerate(subjects)]


def test_features_cover_the_library(lab):
    x = lab().baseline(mail(0, "a@fabrikam.com", STAFF[0]))
    a = x.agg("snd:a@fabrikam.com")
    assert set(features_of(a, 0, True, x.cfg)) | {"tpl_variety"} == set(FEATURES)


def test_people_and_systems_are_told_apart_by_the_variety_of_their_subjects(lab):
    x = lab().baseline(
        *(mail(d * DAY + 9 * HOUR + k * MIN, "jo@fabrikam.com", STAFF[1], f"{w} question", ip="198.51.100.7")
          for d in range(6) for k, w in enumerate((f"topic{'abcdef'[d]}", f"item{'abcdef'[d]}"))),
        *history("alerts@fabrikam.com", ["Disk usage report"] * 6))
    x.detect(mail(8 * DAY + 9 * HOUR, "jo@fabrikam.com", STAFF[1], "Lunch", ip="198.51.100.7"),
             *(mail(8 * DAY + 9 * HOUR + i * 700, "alerts@fabrikam.com", STAFF[1], "Disk usage report", ip="198.51.100.7")
               for i in range(6)))
    assert top(x, "snd:jo@fabrikam.com") == "person_to_person"
    assert top(x, "snd:alerts@fabrikam.com") == "automated_notifier"


def test_newsletter_and_phishing_blast(lab):
    x = lab().baseline(*(mail(d * DAY + 9 * HOUR + i, "news@fabrikam.com", r, "Fabrikam weekly", ip="198.51.100.7")
                         for d in range(6) for i, r in enumerate(STAFF)))
    x.detect(*(mail(8 * DAY + 9 * HOUR + i, "news@fabrikam.com", r, "Fabrikam weekly", ip="198.51.100.7")
               for i, r in enumerate(STAFF)),
             *(mail(8 * DAY + 11 * HOUR + i, "it@account-desk.example", r, "Your password expires today",
                    "Quarantined" if i % 3 else "Delivered", ip="203.0.113.9") for i, r in enumerate(STAFF)))
    assert top(x, "snd:news@fabrikam.com") == "newsletter"
    ms = match(LIBRARY, build_view(x.agg("snd:it@account-desk.example"), x.fp("snd:it@account-desk.example"),
                                   x.profiles))
    assert "phishing_blast" in [m.id for m in ms] and ms[0].family == "attack" and ms[0].confidence == "high"


def test_a_single_reply_from_a_stranger_is_never_high_confidence(lab):
    x = lab().baseline(flat(*(mail(d * DAY, "a@fabrikam.com", STAFF[0]) for d in range(5))))
    x.detect(mail(8 * DAY, "sam@litware.example", STAFF[0], "RE: Invoice 17 payment overdue"))
    ms = match(LIBRARY, build_view(x.agg("snd:sam@litware.example"), x.fp("snd:sam@litware.example"), x.profiles))
    assert ms[0].id == "thread_hijack_lure" and ms[0].confidence == "medium"


def test_a_hijacked_mailbox_is_recognised_without_a_new_network(lab):
    """Exchange often leaves the address of outbound mail blank."""
    x = lab().baseline(*(mail(d * DAY + 9 * HOUR + k * MIN, STAFF[1], f"pat{k}@fabrikam.com", f"{'abcdef'[d]} plan", ip="")
                         for d in range(6) for k in range(2)))
    x.detect(*(mail(8 * DAY + 9 * HOUR + i, STAFF[1], f"p@out{i}.example", "Shared file", ip="") for i in range(80)))
    ms = match(LIBRARY, build_view(x.agg("snd:" + STAFF[1]), x.fp("snd:" + STAFF[1]), x.profiles))
    assert ms[0].id == "compromised_mailbox_outbound" and ms[0].score >= 0.8


def test_a_correspondent_that_suddenly_behaves_differently(lab):
    x = lab().baseline(*(mail(d * DAY + 9 * HOUR, "pat@fabrikam.com", STAFF[d % 2], f"{'abcdef'[d]} plan", ip="198.51.100.7")
                         for d in range(6)))
    x.detect(*(mail(8 * DAY + 9 * HOUR + i, "pat@fabrikam.com", r, "Shared document for you", ip="198.51.100.7")
               for i, r in enumerate(STAFF)))
    assert top(x, "snd:pat@fabrikam.com") == "vendor_account_compromise"
    x.detect(mail(9 * DAY, "pat@fabrikam.com", STAFF[0], "Our new bank details", ip="198.51.100.7"))
    assert top(x, "snd:pat@fabrikam.com") == "vendor_account_compromise"
    x.detect(mail(10 * DAY, "pat@fabrikam.com", STAFF[0], "Invoice for November", ip="198.51.100.7"))
    assert top(x, "snd:pat@fabrikam.com") != "vendor_account_compromise"
