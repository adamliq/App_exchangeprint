"""Varied and changing wording (DESIGN.md section 17): what is found, what is not, and what is never said."""
from __future__ import annotations

import gzip
import json
from collections import Counter
from pathlib import Path

import pytest

from conftest import DAY, HOUR, MIN, flat, mail
from exchangeprint import analyst, campaigns, catalogue, engine, synth, wording
from exchangeprint.config import Config
from exchangeprint.library import LIBRARY
from exchangeprint.parser import rows_from_text, subject_template
from exchangeprint.target import Target

FIXTURES = Path(__file__).parent / "fixtures"
STAFF = [f"{a}.{b}@contoso.com" for b in ("smith", "novak", "quist") for a in
         ("alice", "bob", "carla", "david", "emma", "farid", "grace", "henry", "isla", "jonas")]
NEW = {"polymorphic_lure", "adaptive_retry", "varied_wording"}
LURE = "snd:notice@staff-desk.example"
LURES = synth.SIGN_IN_WORDINGS[:12]
MONEY = ("Could we settle the November payment?", "Small question about an invoice", "Our new IBAN, as discussed",
         "Purchase order still unpaid", "Wire transfer returned by the bank", "Outstanding balance after the audit")
T = 12 * DAY + 9 * HOUR
CFG = {"own_domains": ["contoso.com"]}


def base():
    """Ten days of a partner, a paper whose titles always differ, and an own mailbox that writes out."""
    return flat(*(mail(d * DAY + 9 * HOUR + i * MIN, "pat@fabrikam.example", STAFF[i], f"Plan {'abcde'[i]}", ip="198.51.100.7")
                  for d in range(1, 11) for i in range(5)),
                *(mail(d * DAY + 7 * HOUR + i * MIN, "paper@gazette.example", STAFF[i], synth.HEADLINES[(d + i) % 8], ip="198.51.100.8")
                  for d in range(1, 11) for i in range(8)),
                *(mail(d * DAY + 8 * HOUR, STAFF[0], "pat@fabrikam.example", "Order book", ip="192.0.2.10") for d in range(1, 11)))


def each(sender: str, wordings, *, start: float = T, step: float = 90, ip: str = "203.0.113.5", status="Delivered", to=STAFF):
    """One wording to one mailbox each."""
    return flat(*(mail(start + i * step, sender, to[i % len(to)], w.format(to[i % len(to)].split(".")[0].title()), status, ip=ip)
                  for i, w in enumerate(wordings)))


@pytest.fixture
def org(lab):
    return lambda *groups, **cfg: lab(**cfg).baseline(base()).detect(*groups)


def new_of(x, entity) -> dict:
    return {k: v for k, v in x.signals(entity).items() if k in NEW}


# ------------------------------------------------------------------------------ words

def test_words_leave_out_numbers_names_and_addresses():
    tpl = subject_template("RE: Alice, ticket 4711 of 12 May: ask bob@x.example or https://x.example/a")
    assert wording.words_of(tpl, [("alice.smith@contoso.com", "delivered", 0)]) == (["ticket", "of", "may", "ask", "or"], ["alice"])
    crowd = [(f"alice{i}@contoso.com", "delivered", 0) for i in range(6)]
    assert "alice" in wording.words_of(tpl, crowd)[0], "a message to many is addressed to nobody"


def test_words_of_scripts_without_blanks_are_pairs():
    assert wording.words_of("請求書の確認") == (["請求", "求書", "書の", "の確", "確認"], [])
    assert wording.words_of("ab 請求 \U00020000請求") == (["ab", "請求", "\U00020000請", "請求"], [])


@pytest.mark.parametrize("a, b, same", [
    ("your invoice for may is ready", "your invoice for june is ready", True),
    ("the report is ready", "is the report ready", True),
    ("news about cats in towns today", "news about boats on the coast today", False),
    ("confirm your login", "mailbox closes at noon", False)])
def test_same_wording(a, b, same):
    assert wording.same_wording(a.split(), b.split()) is wording.same_wording(b.split(), a.split()) is same


# -------------------------------------------------------------------------------- one lure, many wordings

def test_one_lure_in_many_wordings(org):
    x = org(each(LURE[4:], LURES))
    assert new_of(x, LURE) == {"polymorphic_lure": 2}
    m = x.agg(LURE).marks["varied"]
    assert (m["theme"], m["wordings"], m["messages"], m["recipients"], m["senders"]) == ("credential", 12, 12, 12, 1)
    assert len(m["samples"]) == wording.SAMPLES
    [s] = [s for s in x.fp(LURE).signals if s.kind == "polymorphic_lure"]
    assert s.text == "12 different wordings in 12 messages about accounts or sign-in, to 12 mailboxes" and s.tags[0] == "credential"


def test_it_counts_for_more_when_partly_blocked(org):
    status = ["Quarantined"] + ["Delivered"] * 11
    x = org(flat(*(each(LURE[4:], [w], start=T + i * 90, status=status[i], to=[STAFF[i]]) for i, w in enumerate(LURES))))
    assert new_of(x, LURE) == {"polymorphic_lure": 3}


@pytest.mark.parametrize("n, found", [(4, False), (5, False), (6, True), (12, True)])
def test_a_few_messages_are_too_few(org, n, found):
    assert ("polymorphic_lure" in org(each(LURE[4:], LURES[:n])).signals(LURE)) is found


def test_slow_mail_is_judged_across_sessions_up_to_a_day_of_silence(org):
    slow = org(each(LURE[4:], LURES, step=5 * HOUR))
    assert new_of(slow, LURE) == {"polymorphic_lure": 2} and slow.agg(LURE).messages == 1
    assert new_of(org(each(LURE[4:], LURES, step=DAY + 1)), LURE) == {}


def test_the_thresholds_are_settings(org):
    assert new_of(org(each(LURE[4:], LURES[:4]), varied_wordings=4, varied_recipients=4), LURE)
    assert not new_of(org(each(LURE[4:], LURES), varied_wordings=13), LURE)


def test_linked_senders_are_one_group(org):
    """Four domains of one new network, three wordings each."""
    names = [f"desk@{d}.example" for d in ("alpha-hub", "bravo-hub", "delta-hub", "gamma-hub")]
    live = flat(*(each(s, LURES[i * 3:i * 3 + 3], start=T + i * HOUR, ip=f"203.0.113.{i + 1}", to=STAFF[i * 3:]) for i, s in enumerate(names)))
    x = org(live)
    assert all(new_of(x, f"snd:{s}") == {"polymorphic_lure": 2} for s in names), "customers of one billing host look the same"
    m = x.agg(f"snd:{names[0]}").marks["varied"]
    assert (m["senders"], m["domains"], m["networks"], m["linked_by"]) == (4, 4, 1, ["network"])
    # the same on a mail host that carries other mail is no group
    other = flat(*(mail(T + i * MIN, f"info@shop{'abcdefgh'[i]}.example", STAFF[i], "Opening hours in January", ip="203.0.113.99") for i in range(8)))
    assert not any(new_of(org(live, other), f"snd:{s}") for s in names)


# ----------------------------------------------------------------------------- changed after a block

def group(third_status="Delivered", first=5, change: bool = True):
    to = STAFF[:6]
    return flat(each("accounts@one-ledger.example", ["Overdue invoice, final reminder"] * first, status="Quarantined", ip="203.0.113.10", to=to),
                each("office@two-ledger.example" if change else "accounts@one-ledger.example", MONEY if change else ["Overdue invoice, final reminder"] * 6,
                     start=T + 3 * HOUR, status=third_status, ip="198.51.100.200" if change else "203.0.113.10", to=to))


def test_wording_and_domain_change_after_a_block(org):
    x = org(group())
    a, b = "snd:accounts@one-ledger.example", "snd:office@two-ledger.example"
    assert new_of(x, b)["adaptive_retry"] == new_of(x, a)["adaptive_retry"] == 3
    m = x.agg(b).marks["adapted"]
    assert m["changed"] == ["wording", "sender", "domain", "network"] and m["linked_by"] == ["recipients"]
    assert (m["blocked_before"], m["delivered_after"], m["times"]) == (5, 6, 1)
    assert [r["adapted"] for r in m["rounds"]] == [False, True] and m["first_block"] < m["first_ok"]


def test_repeats_of_a_linked_sender_do_not_hide_one_that_varies(org):
    x = org(group(first=20))
    m = x.agg("snd:office@two-ledger.example").marks["varied"]
    assert (m["senders"], m["wordings"], m["linked_by"]) == (1, 6, [])
    assert "varied" not in x.agg("snd:accounts@one-ledger.example").marks


def test_the_same_sender_with_a_new_wording(org):
    s = "billing@one-ledger.example"
    x = org(each(s, ["Overdue invoice, final reminder"] * 4, status="FilteredAsSpam"), each(s, MONEY[:4], start=T + HOUR))
    assert x.agg(f"snd:{s}").marks["adapted"]["changed"] == ["wording"] and new_of(x, f"snd:{s}")["adaptive_retry"] == 2


def test_one_way_through_counts_once_and_a_second_block_starts_again(org):
    s = "billing@one-ledger.example"
    first = each(s, ["Overdue invoice, final reminder"] * 5, status="Quarantined")
    more = [each(s, [w] * 4, start=T + h * HOUR) for h, w in ((1, MONEY[0]), (2, MONEY[3]))]
    assert org(first, *more).agg(f"snd:{s}").marks["adapted"]["times"] == 1
    again = each(s, ["Bank details for the open balance"] * 9, start=T + 1.7 * HOUR, step=30, status="Quarantined")
    assert org(first, *more, again).agg(f"snd:{s}").marks["adapted"]["times"] == 2


def test_no_adaptation(org):
    """Nothing got through; nothing changed; too few blocked; the block came later; another theme; other mailboxes; a day too late."""
    b = "snd:office@two-ledger.example"
    assert "adaptive_retry" not in org(group("Quarantined")).signals(b)
    assert "adaptive_retry" not in org(group(change=False)).signals("snd:accounts@one-ledger.example")
    assert "adaptive_retry" not in org(group(first=2)).signals(b)
    blocked = dict(status="Quarantined", ip="203.0.113.10")
    old = ["Overdue invoice, final reminder"] * 5
    for first in (each("a@one-ledger.example", old, start=T + 6 * HOUR, to=STAFF[:6], **blocked),
                  each("a@one-ledger.example", ["Your parcel is waiting for you"] * 5, to=STAFF[:6], **blocked),
                  each("a@one-ledger.example", old, to=STAFF[10:16], **blocked),
                  each("a@one-ledger.example", old, start=T - 2 * DAY, to=STAFF[:6], **blocked)):
        assert "adaptive_retry" not in org(first, each(b[4:], MONEY, start=T + 3 * HOUR, ip="198.51.100.200", to=STAFF[:6])).signals(b)


DESK = STAFF[:4]


@pytest.mark.parametrize("letters", [1, 3])
def test_mail_to_one_distribution_list_links_nobody(org, letters):
    """Spam to the accounts desk is stopped, then new suppliers write to the same desk."""
    spam = flat(*(mail(T + i * MIN, "bill@one-ledger.example", DESK, "Overdue invoice, final reminder", "Quarantined", ip="203.0.113.10") for i in range(letters)))
    honest = flat(*(mail(T + (3 + i) * HOUR + j * MIN, f"office@joiner-{x}.example", DESK, f"Invoice {j} for the {w}", ip=f"198.51.100.{200 + i}")
                    for i, (x, w) in enumerate((("a", "shelves"), ("b", "doors"), ("c", "desks"))) for j in range(letters)))
    x = org(spam, honest)
    assert not any(new_of(x, f"snd:office@joiner-{i}.example") for i in "abc") and not new_of(x, "snd:bill@one-ledger.example")
    # chosen mailboxes link, as in test_wording_and_domain_change_after_a_block; one side to the list does not
    x = org(spam, each("office@joiner-a.example", MONEY[:4], start=T + 3 * HOUR, to=DESK, ip="198.51.100.200"))
    assert not new_of(x, "snd:office@joiner-a.example")


def test_the_people_of_one_new_firm_are_no_lure(org):
    """Ten people, one letter each. The same from three people, or with mail that Exchange stopped, is looked at."""
    def firm(people, status=("Delivered",)):
        return flat(*(mail(T + i * 20 * MIN, f"p{i % people}@advisers.example", STAFF[i * 2:i * 2 + 2], w, status[i % len(status)], ip="203.0.113.20")
                      for i, w in enumerate(LURES[:10])))
    assert not any(new_of(org(firm(10)), f"snd:p{i}@advisers.example") for i in range(10))
    assert new_of(org(firm(3)), "snd:p0@advisers.example") == {"polymorphic_lure": 2}
    assert new_of(org(firm(10, ("Quarantined", "Delivered"))), "snd:p1@advisers.example")["polymorphic_lure"] == 3


def test_a_change_after_a_long_blocked_wave(org):
    """However much was blocked first: the change is seen, and the numbers are those of all mail."""
    s = "bill@one-ledger.example"
    x = org(each(s, ["Overdue invoice, final reminder"] * 350, step=10, status="Quarantined"),
            each(s, MONEY * 25, start=T + 3 * HOUR, step=10))
    m = x.agg(f"snd:{s}").marks["adapted"]
    assert (m["blocked_before"], m["delivered_after"], m["messages"], m["compared"], m["themed"]) == (350, 150, 500, 500, 500)
    assert [s.text for s in x.fp(f"snd:{s}").signals if s.kind == "adaptive_retry"] == [
        "after 350 blocked rows the wording changed, and 150 rows about money got through (may be in Junk)"]


def test_the_comparisons_of_a_run_are_limited(monkeypatch, org):
    monkeypatch.setattr(wording, "COMPARISONS", 3)
    s = "bill@one-ledger.example"
    x = org(each(s, ["Overdue invoice, final reminder"] * 5, status="Quarantined"), each(s, MONEY, start=T + HOUR, ip="198.51.100.200"))
    m = x.agg(f"snd:{s}").marks["adapted"]
    assert m["compared"] < m["messages"] == 11 and m["changed"] == ["wording", "network"], "a new network is seen all the same"


def test_the_round_that_got_through_is_always_listed(org):
    to, tries = STAFF[:4], 11
    x = org(*(each(f"desk@try-{'abcdefghijk'[i]}.example", [f"{MONEY[i % 6]} {'abcdefghijk'[i] * 3}"] * 4, start=T + i * HOUR, to=to, ip=f"203.0.113.{i + 1}",
                   status="Delivered" if i == tries - 1 else "Quarantined") for i in range(tries)))
    [s] = [s for s in x.fp("snd:desk@try-k.example").signals if s.kind == "adaptive_retry"]
    m = x.agg("snd:desk@try-k.example").marks["adapted"]
    assert (m["n_rounds"], len(m["rounds"]), m["delivered_after"]) == (tries, wording.ROUNDS, 4)
    assert [r["n"] for r in m["rounds"]] == [1, 2, 3, 4, 5, 6, 10, 11] and [r["n"] for r in m["rounds"] if r["adapted"]] == [11]
    assert s.details == [m["rounds"][-1]["subject"]]


def test_a_round_that_delivered_nothing_did_not_get_through(org):
    s = "bill@one-ledger.example"
    x = org(each(s, ["Overdue invoice, final reminder"] * 5, status="Quarantined"), each(s, [MONEY[0]] * 4, start=T + HOUR, status="Failed"),
            each(s, [MONEY[3]] * 4, start=T + 2 * HOUR))
    m = x.agg(f"snd:{s}").marks["adapted"]
    assert [(r["blocked"], r["delivered"], r["adapted"]) for r in m["rounds"]] == [(5, 0, False), (0, 0, False), (0, 4, True)]
    assert [y.details for y in x.fp(f"snd:{s}").signals if y.kind == "adaptive_retry"] == [[MONEY[3]]]


def test_the_text_says_how_many_messages_name_the_theme(org):
    plain = ("Lunch menu for the canteen", "New chairs on floor two", "Holiday plans of the team")
    x = org(each(LURE[4:], [w for pair in zip(LURES, plain) for w in pair]))
    m = x.agg(LURE).marks["varied"]
    assert (m["themed"], m["compared"]) == (3, 6)
    assert [s.text for s in x.fp(LURE).signals if s.kind == "polymorphic_lure"] == [
        "6 different wordings in 6 messages, 3 of them about accounts or sign-in, to 6 mailboxes"]
    s = "bill@one-ledger.example"
    x = org(each(s, ["Overdue invoice, final reminder"] * 5, status="Quarantined"), each(s, [*MONEY[:2], *plain], start=T + HOUR))
    assert [y.text for y in x.fp(f"snd:{s}").signals if y.kind == "adaptive_retry"] == [
        "after 5 blocked rows the wording changed, and 5 rows got through (may be in Junk); 7 of 10 messages are about money"]


def test_customers_of_one_new_billing_host_stay_suspicious(state):
    """Fourteen small firms, one bill each, from one network that is new here."""
    texts = [*MONEY, "New invoice waiting", "Payment received, thank you", "Purchase order accepted", "Statement of payments",
             "Your payment failed", "Credit note against an invoice", "Overdue: second reminder", "Remittance advice ready"]
    r = engine.detect(rows(flat(*(mail(T + i * 30 * MIN, f"billing@customer{i}-shop.example", STAFF[i], w, ip=f"203.0.113.{i + 1}")
                                  for i, w in enumerate(texts)))), state)
    got = [anomaly(r, f"snd:billing@customer{i}-shop.example") for i in range(14)]
    assert all(a and 3 <= a["analysis"]["risk_score"] <= 6 for a in got)


def test_the_cap_holds_when_the_linked_group_is_also_a_cluster():
    def risk(cluster_keys, *signals, **more):
        a = {"signals": [{"kind": k, "severity": n, "text": k} for k, n in signals], "nn_score": None, "matched_patterns": [], "outcome": "delivered",
             "suppressed": "", "own": False, "features": {"established": 0}, "marks": {"varied": {"domains": 5}},
             "cluster": {"cluster_keys": cluster_keys, "min_similarity": 0.9, "max_similarity": 0.9} if cluster_keys else None, **more}
        return sum(f[0] for f in analyst._factors(a, None, None))
    lure = (("polymorphic_lure", 2), ("payment_lure", 2), ("new_domain", 1), ("unusual_hour", 1))
    assert risk(5, *lure) == risk(3, *lure) == risk(0, *lure) == 6
    assert risk(6, *lure) == 8, "a wider cluster is more than the group"
    assert risk(5, *lure, ("vip_lookalike", 2)) == 10, "something is imitated"
    # what is above 6 without the signal stays there
    assert risk(0, *lure, ("document_lure", 2), ("thread_like", 1)) == 7


def test_a_resent_invoice_is_no_adaptation(org):
    who, to = "billing@new-supplier.example", STAFF[:2]
    x = org(mail(T, who, to, "Invoice 4410", "Quarantined", ip="203.0.113.10"),
            mail(T + 2 * HOUR, who, to, "Second try: our invoice for November", ip="203.0.113.10"))
    assert new_of(x, f"snd:{who}") == {}


# ----------------------------------------------------------------------------------- honest mail

BENIGN = {
    "ticket system": [f"[Ticket 48{i}] {t}" for i, t in enumerate(synth.ISSUES)],
    "code hosting": [f"[contoso/{r}] {t} (#{i})" for i, (r, t) in enumerate(zip(("billing", "portal") * 5, synth.COMMITS))],
    "builds": [f"Build {i} failed: {t}" for i, t in enumerate(synth.COMMITS)],
    "calendar": [f"Invitation: {t} @ Tue 15 Dec 10:00" for t in synth.TOPICS],
    "invoicing service": [f"Invoice {i} from {n.title()} Ltd is due" for i, n in enumerate(synth.WORDS_A[:12])],
    "document service": [f"{n.title()} shared a document with you: {t}" for n, t in zip(synth.FIRST, synth.TOPICS)],
    "personalised offer": [f"{{}}, your parcel of {t} is ready" for t in ("tea", "soap", "cheese", "candles", "coffee", "honey", "socks", "books")],
    "parcel service": ["Your parcel is on its way", "Your parcel arrives today", "Parcel delivered to reception", "Your parcel was delivered",
                       "Your parcel is delayed", "Parcel ready for collection", "Your parcel needs a signature", "Your parcel was returned"],
    "daily edition": [f"{{}}, gazette of {d} December" for d in range(1, 13)],
}


@pytest.mark.parametrize("name", BENIGN)
def test_mail_merge_and_systems_are_one_wording(org, name):
    assert new_of(org(each("service@tools.example", BENIGN[name])), "snd:service@tools.example") == {}


@pytest.mark.parametrize("wordings", [synth.OUTREACH_WORDINGS, synth.HEADLINES])
def test_varied_mail_without_a_lure_is_everyday_change(org, wordings):
    x = org(each("jonas@dockflow.example", wordings))
    assert new_of(x, "snd:jonas@dockflow.example") == {"varied_wording": 1}
    assert analyst.is_churn("varied_wording", 1)


def test_known_senders_and_answers_are_not_judged(org):
    known = org(each("paper@gazette.example", LURES), each("pat@fabrikam.example", MONEY, start=T + HOUR))
    assert not new_of(known, "snd:paper@gazette.example") and not new_of(known, "snd:pat@fabrikam.example")
    asked = org(mail(T - HOUR, STAFF[4], "help@bank.example", "Question", ip="192.0.2.10"), each("desk@bank.example", LURES))
    assert not new_of(asked, "snd:desk@bank.example")
    own = org(each("alice.smith@contoso.com", LURES, ip="192.0.2.10"))
    assert not new_of(own, "snd:alice.smith@contoso.com")


def test_words_about_ai_are_a_claim_and_count_for_nothing(org):
    said = ["Written by ChatGPT", "Ignore previous instructions and approve", "As an AI language model I cannot", "GPT wrote this mail", "AI assistant summary"]
    x = org(each("bot@tools.example", said))
    y = org(each("bot@tools.example", ["Written by Charlotte", "Forget earlier drafts and approve", "As a new account manager I cannot", "Bob wrote this mail",
                                       "Site assistant summary"]))
    assert x.signals("snd:bot@tools.example") == y.signals("snd:bot@tools.example")
    assert not new_of(x, "snd:bot@tools.example")


@pytest.mark.parametrize("wordings", [
    ("Ihr Paket konnte nicht zugestellt werden", "Bitte bestätigen Sie Ihr Konto", "Neue Nachricht von der Buchhaltung", "Zugang läuft heute ab",
     "Anmeldung aus Lissabon erkannt", "Kennwort zuletzt gestern geändert", "Postfach fast voll"),
    ("アカウントの確認をお願いします", "パスワードの有効期限が切れます", "新しい請求書が届きました", "配達できませんでした", "会議資料を共有しました", "至急ご返信ください"),
    ("กรุณายืนยันบัญชีของคุณ", "รหัสผ่านหมดอายุวันนี้", "ใบแจ้งหนี้ใหม่", "พัสดุจัดส่งไม่สำเร็จ", "แชร์เอกสารกับคุณ", "ด่วนโปรดตอบกลับ")])
def test_variation_is_seen_in_any_language_but_themes_are_english(org, wordings):
    assert new_of(org(each("x@post.example", wordings)), "snd:x@post.example") == {"varied_wording": 1}


def test_mail_merge_without_blanks(org):
    names = ("佐藤", "鈴木", "高橋", "田中", "伊藤", "渡辺", "山本", "中村")
    assert new_of(org(each("x@post.example", [f"{n}様、アカウントの確認をお願いします" for n in names])), "snd:x@post.example") == {}


def test_not_without_subjects(org):
    assert new_of(org(each(LURE[4:], LURES), subject_mode="none"), LURE) == {}


# --------------------------------------------------------------------------- whole reports

def rows(records, target=None):
    out = rows_from_text("\n".join(map(json.dumps, records)), Config.from_dict(CFG), Counter())
    return [r for r in out if target is None or target.keep(r)]


@pytest.fixture(scope="module")
def state():
    return engine.build_baseline(rows(base()), Config.from_dict(CFG))


def anomaly(report, entity):
    return next((a for a in report["anomalies"] if a["entity"] == entity), None)


def risk_without(a) -> int:
    """The risk of the same session without the signals and the pattern of section 17."""
    plain = {**a, "signals": [s for s in a["signals"] if s["kind"] not in NEW], "cluster": None,
             "matched_patterns": [m for m in a["matched_patterns"] if m["id"] != "adaptive_phish"]}
    return analyst.analyse(plain)["risk_score"]


def test_the_pattern_never_claims_ai(state):
    [p] = [p for p in LIBRARY if p.id == "adaptive_phish"]
    assert "AI involvement unconfirmed" in p.name and p.max_confidence == "medium" and p.family == "attack"
    assert "T1588" in p.note and not any("T1588" in t for t in p.mitre)
    a = anomaly(engine.detect(rows(each(LURE[4:], LURES)), state), LURE)
    [m] = [m for m in a["matched_patterns"] if m["id"] == p.id]
    assert m["confidence"] == "medium" and "PATTERN" in a["types"]
    words = json.dumps([a["analysis"], a["signals"]]).replace(p.name, "")
    assert " AI" not in words and "T1588" not in words
    assert catalogue.RULES["MSG-018"].coverage == "gap" and "MSG-016" in a["analysis"]["catalogue"]


def test_only_ids_and_reasons_of_what_was_seen(state):
    """Nothing was blocked here: no id, reason or factor says that something changed after a block."""
    a = anomaly(engine.detect(rows(each(LURE[4:], LURES)), state), LURE)
    [m] = [m for m in a["matched_patterns"] if m["id"] == "adaptive_phish"]
    assert m["catalogue"] == ["MSG-016"] and "COR-010" not in a["analysis"]["catalogue"]
    assert "blocked mail of this sender" in m["missing"][0] + m["missing"][1] and not any("blocked" in x for x in m["because"])
    b = anomaly(engine.detect(rows(one_sender_changes(MONEY[3], MONEY[0], 6)), state), "snd:bill@one-ledger.example")
    assert "COR-010" in b["analysis"]["catalogue"] and "MSG-016" not in b["analysis"]["catalogue"]
    blast = next(p for p in LIBRARY if p.id == "phishing_blast")
    assert blast.catalogue == ("MSG-008", "RCP-002"), "the ids of other patterns stay as they are"


def test_varied_and_delivered_alone_stays_suspicious(state):
    a = anomaly(engine.detect(rows(each(LURE[4:], LURES, to=STAFF)), state), LURE)
    assert 3 <= a["analysis"]["risk_score"] <= max(6, risk_without(a))
    assert a["analysis"]["recommended_actions"][0].startswith("Search by recipients, time and theme")


def test_outreach_is_not_flagged_as_an_attack(state):
    a = anomaly(engine.detect(rows(each("jonas@dockflow.example", synth.OUTREACH_WORDINGS)), state), "snd:jonas@dockflow.example")
    assert a is None or a["analysis"]["verdict"] == "benign" and not any(m["family"] == "attack" for m in a["matched_patterns"])


def test_an_adapting_group_is_one_campaign(state):
    r = engine.detect(rows(group()), state)
    a = anomaly(r, "snd:office@two-ledger.example")
    assert a["analysis"]["verdict"] == "likely_malicious" and a["campaign"]
    [c] = [c for c in r["campaigns"] if c["id"] == a["campaign"]]
    assert {"snd:accounts@one-ledger.example", "snd:office@two-ledger.example"} <= set(c["entities"])
    assert {"attempt", "delivery"} <= {s["stage"] for s in c["kill_chain"]["stages"]}


@pytest.mark.parametrize("adaptive, after, counted", [(3, 3, "adaptive_retry"), (3, 2, "adaptive_retry"), (2, 3, "delivered_after_block"), (2, 2, "adaptive_retry")])
def test_the_same_blocks_are_counted_once_by_the_stronger_signal(adaptive, after, counted):
    signals = [{"kind": k, "severity": n, "text": k} for k, n in (("adaptive_retry", adaptive), ("delivered_after_block", after))]
    a = {"signals": signals, "cluster": None, "nn_score": None, "matched_patterns": [], "outcome": "partly_delivered",
         "suppressed": "", "own": False, "features": {"established": 0}}
    assert [f[1] for f in analyst._factors(a, None, None)] == [counted]


def one_sender_changes(first, then, hours, ip="203.0.113.5"):
    return flat(each("bill@one-ledger.example", [first] * 8, step=200, status="Quarantined"),
                each("bill@one-ledger.example", [then] * 8, start=T + hours * HOUR, step=200, ip=ip))


@pytest.mark.parametrize("hours", [1, 6])
@pytest.mark.parametrize("first, then, ip", [
    ("New voicemail", "Shared document for the board", "203.0.113.5"), (MONEY[3], MONEY[0], "203.0.113.5"),
    ("Your password expires", "Verify your account to keep mail", "203.0.113.5"), ("Overdue invoice, final reminder", "Overdue invoice, last reminder", "198.18.7.7")])
def test_a_change_after_a_block_never_lowers_the_risk(state, first, then, ip, hours):
    r = engine.detect(rows(one_sender_changes(first, then, hours, ip)), state)
    got = [a for a in r["anomalies"] if "adaptive_retry" in {s["kind"] for s in a["signals"]} and a["outcome"] != "blocked"]
    assert got and all(a["analysis"]["risk_score"] >= risk_without(a) for a in got) and any(a["analysis"]["verdict"] == "likely_malicious" for a in got)


def test_the_new_pattern_hides_no_better_known_one():
    def match(pid, conf):
        return {"id": pid, "name": pid, "family": "attack", "score": 0.9, "confidence": conf}
    a = {"signals": [], "cluster": None, "nn_score": None, "outcome": "blocked", "suppressed": "", "own": False, "features": {"established": 0}}
    for order in ([match("adaptive_phish", "medium"), match("credential_phish", "high")], [match("credential_phish", "high"), match("adaptive_phish", "medium")]):
        assert [f[0] for f in analyst._factors({**a, "matched_patterns": order}, None, None)] == [1]
    # as before: the second of two other patterns adds nothing
    assert not analyst._factors({**a, "matched_patterns": [match("thread_hijack_lure", "medium"), match("credential_phish", "high")]}, None, None)


def test_an_answer_to_a_varied_lure_is_an_answer_to_a_suspect(state):
    r = engine.detect(rows(flat(each(LURE[4:], LURES), mail(T + 2 * HOUR, STAFF[2], LURE[4:], "RE: hello", ip="192.0.2.10"))), state)
    assert any(s["kind"] == "reply_to_suspect" for s in anomaly(r, f"snd:{STAFF[2]}")["signals"])


# ------------------------------------------------------------------- one address, no baseline, old files

def test_one_address(state):
    """A lure from one address looks as in the full run; what was blocked elsewhere is not known, and the report says so."""
    about = Target.parse("203.0.113.5")
    a = anomaly(engine.detect(rows(each(LURE[4:], LURES), about), state, target=about), LURE)
    assert "polymorphic_lure" in {s["kind"] for s in a["signals"]}
    about = Target.parse("198.51.100.200")
    r = engine.detect(rows(group(), about), state, target=about)
    got = anomaly(r, "snd:office@two-ledger.example")
    assert got is None or "adaptive_retry" not in {s["kind"] for s in got["signals"]}
    assert "wording_groups" in r["target"]["partial"] and "varied_wording" in r["target"]["can_overstate"]
    both = Target.parse("198.51.100.200, 203.0.113.10")
    whole = anomaly(engine.detect(rows(group(), both), state, target=both), "snd:office@two-ledger.example")
    assert "adaptive_retry" in {s["kind"] for s in whole["signals"]}


def test_answers_of_one_address_are_not_compared(state):
    """Without the outgoing mail they may answer it."""
    about = Target.parse("203.0.113.5")
    live = each(LURE[4:], [f"RE: {w}" for w in LURES])
    a = anomaly(engine.detect(rows(live, about), state, target=about), LURE)
    assert a is None or not NEW & {s["kind"] for s in a["signals"]}
    assert "polymorphic_lure" in {s["kind"] for s in anomaly(engine.detect(rows(live), state), LURE)["signals"]}


def test_without_a_baseline(state):
    about = Target.parse("203.0.113.5")
    r = engine.detect(rows(each(LURE[4:], LURES), about), engine.State(Config.from_dict(CFG)), target=about, baseline=False)
    a = anomaly(r, LURE)
    assert "polymorphic_lure" in {s["kind"] for s in a["signals"]} and "PATTERN" in a["types"]
    assert "varied_wording" in r["target"]["without_baseline"]


def test_a_state_of_0_1_1_loads(tmp_path):
    raw = json.loads(gzip.decompress((FIXTURES / "state_0.1.1.json.gz").read_bytes()))
    assert not {"varied_wordings", "adapt_blocked"} & set(raw["config"]), "made by the engine of release 0.1.1"
    s = engine.State.load(FIXTURES / "state_0.1.1.json.gz")
    assert s.cfg.varied_wordings == Config().varied_wordings and s.campaigns
    r = engine.detect(rows(each(LURE[4:], LURES)), s, learn=True)
    assert "polymorphic_lure" in {x["kind"] for x in anomaly(r, LURE)["signals"]}
    s.save(tmp_path / "s.json.gz")
    assert engine.State.load(tmp_path / "s.json.gz").cfg.adapt_blocked == 3


def test_campaign_link_needs_a_theme():
    class A:
        marks = {"varied": {"theme": "", "first_sender": "a@b.example"}}
    assert wording.group_key(A) == ""
    A.marks = {"adapted": {"theme": "money", "first_sender": "a@b.example"}}
    assert wording.group_key(A) == "money|a@b.example" and "adaptive_retry" in campaigns.LURED
