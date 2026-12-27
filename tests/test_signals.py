"""Every signal fires on what it describes and stays silent next to it."""
import json

import pytest

from conftest import DAY, HOUR, MIN, flat, mail
from exchangeprint import baseline, fingerprint
from exchangeprint.fingerprint import SIGNAL_KINDS, known_sender, learn_stop_tokens

LIVE = 8 * DAY
OFFICE, HOTEL, OUTSIDE = "192.0.2.10", "198.19.14.52", "203.0.113.77"


def routine(sender, rcpts, days=8, subject="Weekly planning notes", ip="", at=9 * HOUR, **kw):
    """One message a day: enough history to be established, over a warmed-up baseline."""
    return flat(*(mail(d * DAY + at, sender, rcpts, subject, ip=ip, **kw) for d in range(days)))


def staff(n):
    return [f"u{i}@contoso.com" for i in range(n)]


def outsiders(n, dom="cust"):
    return [f"c@{dom}{i}.test" for i in range(n)]


WARM = routine("ann@contoso.com", ["bob@contoso.com", "joe@partner.test"], ip=OFFICE)


def live(lab, records, base=(), **cfg):
    return lab(**cfg).baseline(WARM, base).detect(records)


def test_threat_list(lab):
    m = mail(LIVE, "x@bad.test", "bob@contoso.com", ip=OUTSIDE)
    for entry, basis in (("bad.test", "domain"), ("X@bad.test", "address"), ("203.0.113.0/24", "network")):
        x = live(lab, m, threat_senders=[entry])
        s = x.fp("snd:x@bad.test").signals[0]
        assert (s.kind, s.severity, s.tags) == ("threat_list", 3, [basis])
    assert "threat_list" not in live(lab, m, threat_senders=["good.test"]).signals("snd:x@bad.test")


def test_threat_list_beyond_the_cap_of_a_counter(lab):
    """A counter keeps 256 addresses; a listed one that sent only once still counts."""
    many = flat(*(mail(LIVE + i, "x@bulk.test", "bob@contoso.com", ip=f"198.18.{i % 300 >> 7}.{1 + i % 300 % 128}")
                  for i in range(600)))
    for extra, n in ([], 300), (mail(LIVE + 600, "x@bulk.test", "bob@contoso.com", ip=OUTSIDE), 301):
        x = live(lab, many + extra, threat_senders=["203.0.113.0/24"])
        a = x.agg("snd:x@bulk.test")
        assert (len(a.ips), a.n_ips) == (257, n)
        assert ("threat_list" in x.signals("snd:x@bulk.test")) == bool(extra)


@pytest.mark.parametrize("domain,sev", [("c0ntoso.test", 3), ("contosso.test", 3), ("contoso-login.test", 2), ("other.test", None)])
def test_lookalike_domain(lab, domain, sev):
    assert live(lab, mail(LIVE, f"it@{domain}", "bob@contoso.com")).signals(f"snd:it@{domain}").get("lookalike_domain") == sev


def test_brand_lookalike(lab):
    assert live(lab, mail(LIVE, "a@paypal-login.test", "bob@contoso.com")).signals("snd:a@paypal-login.test")["brand_lookalike"] == 2
    assert "brand_lookalike" not in live(lab, mail(LIVE, "a@paypal.com", "bob@contoso.com")).signals("snd:a@paypal.com")


def test_own_domain_spoof(lab):
    def sig(records):
        return live(lab, records).signals("snd:ceo@contoso.com").get("own_domain_spoof")
    assert sig(mail(LIVE, "ceo@contoso.com", "bob@contoso.com", ip=OUTSIDE)) == 2
    assert sig(mail(LIVE, "ceo@contoso.com", "bob@contoso.com", "Wire transfer today", ip=OUTSIDE)) == 3
    assert sig(mail(LIVE, "ceo@contoso.com", ("bob@contoso.com", "Quarantined"), ip=OUTSIDE)) == 3
    assert sig(mail(LIVE, "ceo@contoso.com", "bob@contoso.com", ip=OFFICE)) is None          # known network
    assert sig(mail(LIVE, "ceo@contoso.com", "bob@contoso.com", ip="52.96.1.1")) is None     # Microsoft
    assert sig(mail(LIVE, "ceo@contoso.com", "bob@contoso.com")) is None                     # no address
    travel = mail(LIVE, "ceo@contoso.com", "x@y.test", ip=HOTEL) + mail(LIVE + 5 * HOUR, "ceo@contoso.com", "bob@contoso.com", ip=HOTEL)
    assert sig(travel) is None                                                               # really inside


def test_a_known_colleague_on_a_new_network_needs_more_than_an_invoice(lab):
    base = routine("ceo@contoso.com", "bob@contoso.com", ip=OFFICE)
    def sig(subject):
        return live(lab, mail(LIVE, "ceo@contoso.com", "bob@contoso.com", subject, ip=OUTSIDE), base).signals("snd:ceo@contoso.com")["own_domain_spoof"]
    assert sig("Purchase order 9722") == 2
    assert sig("Urgent wire transfer needed today") == 3 and sig("Your password expires") == 3


def test_vip_lookalike(lab):
    x = live(lab, mail(LIVE, "jane.doe@gmail.com", "bob@contoso.com"), vips=["jane.doe"])
    assert x.signals("snd:jane.doe@gmail.com")["vip_lookalike"] == 2
    x = live(lab, mail(LIVE, "jane.roe@gmail.com", "bob@contoso.com"), vips=["jane.doe"])
    assert "vip_lookalike" not in x.signals("snd:jane.roe@gmail.com")


def test_recipient_harvest_and_delivery_failures(lab):
    def sig(failed, ok):
        rc = [(u, "Failed") for u in staff(failed)] + [f"k{i}@contoso.com" for i in range(ok)]
        return live(lab, mail(LIVE, "h@x.test", rc)).signals("snd:h@x.test")
    assert sig(20, 5)["recipient_harvest"] == 3 and sig(20, 5)["delivery_failures"] == 2
    assert "recipient_harvest" not in sig(19, 0) and "recipient_harvest" not in sig(20, 21)
    assert "delivery_failures" not in sig(9, 0) and "delivery_failures" not in sig(10, 24)


def test_delivered_after_block(lab):
    bad = mail(LIVE, "a@x.test", ("bob@contoso.com", "Quarantined"), "Quarterly numbers attached")
    x = live(lab, bad + mail(LIVE + MIN, "b@y.test", "bob@contoso.com", "Quarterly numbers attached"))
    s = next(s for s in x.fp("snd:b@y.test").signals if s.kind == "delivered_after_block")
    assert (s.severity, s.tags) == (2, ["template"]) and "may be in Junk" in s.text
    lure = "Your password expires"
    x = live(lab, mail(LIVE, "a@x.test", ("bob@contoso.com", "Quarantined"), lure)
             + mail(LIVE + MIN, "b@y.test", "bob@contoso.com", lure))
    assert x.signals("snd:b@y.test")["delivered_after_block"] == 3
    base = routine("b@y.test", "bob@contoso.com")
    x = live(lab, bad + mail(LIVE + MIN, "b@y.test", "bob@contoso.com", "Quarterly numbers attached"), base)
    assert x.signals("snd:b@y.test")["delivered_after_block"] == 1                      # known sender
    own_usual = mail(LIVE, "b@y.test", ("bob@contoso.com", "FilteredAsSpam")) + mail(LIVE + MIN, "b@y.test", "cat@contoso.com")
    assert "delivered_after_block" not in live(lab, own_usual, base).signals("snd:b@y.test")


def test_distributed_template(lab):
    def run(subject, n=6):
        recs = flat(*(mail(LIVE + i, f"m@d{i}.test", "bob@contoso.com", subject) for i in range(n)))
        return live(lab, recs).signals("snd:m@d0.test").get("distributed_template")
    assert run("Mailbox storage notice") == 2 and run("Your password expires") == 3 and run("Your password expires", 5) is None


def bomb(n, doms=40, at=LIVE, to="vic@contoso.com"):
    return flat(*(mail(at + i * 10, f"n{i}@shop{i % doms}.test", to, f"Welcome aboard {chr(97 + i % 26)}") for i in range(n)))


def test_inbound_flood(lab):
    x = live(lab, bomb(120))
    assert x.signals("rcp:vic@contoso.com") == {"inbound_flood": 3}
    assert x.signals("snd:n1@shop1.test").keys() == {"new_sender", "new_domain"}
    assert live(lab, bomb(90)).signals("rcp:vic@contoso.com") == {}
    assert live(lab, bomb(120, doms=10)).signals("rcp:vic@contoso.com") == {}
    assert live(lab, bomb(120), bomb(60, at=DAY)).signals("rcp:vic@contoso.com") == {}   # usual for it


def forwards(to, day=LIVE, n=6):
    return flat(*(mail(day + i * HOUR, f"c{i}@x.test", "sam@contoso.com", f"Topic {chr(97 + i)} news")
                  + mail(day + i * HOUR + 5, "sam@contoso.com", to, f"FW: Topic {chr(97 + i)} news") for i in range(n)))


def test_external_forwarding(lab):
    assert live(lab, forwards("sam@gmail.com")).signals("snd:sam@contoso.com")["external_forwarding"] == 3
    assert live(lab, forwards("desk@partner.test")).signals("snd:sam@contoso.com")["external_forwarding"] == 2
    assert "external_forwarding" not in live(lab, forwards("sam@gmail.com", n=4)).signals("snd:sam@contoso.com")


def test_reply_to_suspect(lab):
    recs = mail(LIVE, "it@c0ntoso.test", "ann@contoso.com") + mail(LIVE + HOUR, "ann@contoso.com", "it@c0ntoso.test")
    assert live(lab, recs).signals("snd:ann@contoso.com")["reply_to_suspect"] == 2
    recs = mail(LIVE, "joe@partner.test", "ann@contoso.com") + mail(LIVE + HOUR, "ann@contoso.com", "joe@partner.test")
    assert "reply_to_suspect" not in live(lab, recs).signals("snd:ann@contoso.com")


def test_internal_spread(lab):
    def sig(subject, n=25, base=(), ip=OFFICE):
        return live(lab, mail(LIVE, "ann@contoso.com", staff(n), subject, ip=ip), base).signals("snd:ann@contoso.com").get("internal_spread")
    assert sig("Verify your account") == 3
    assert sig("Verify your account", 19) is None
    assert sig("Summer party photos") is None                       # new to many, but no lure
    assert sig("Summer party photos", ip=HOTEL) == 2                # and from a new network
    usual = routine("ann@contoso.com", staff(25), days=4, subject="Password change campaign")
    assert sig("Password change campaign", base=usual) is None      # it always sends this
    assert sig("Verify your account", base=usual) is None           # it always writes to many


def test_recipient_fanout(lab):
    def out(n, base=()):
        return live(lab, mail(LIVE, "ann@contoso.com", outsiders(n)), base).signals("snd:ann@contoso.com").get("recipient_fanout")
    assert (out(49), out(50), out(200)) == (None, 2, 3)
    assert out(60, routine("ann@contoso.com", outsiders(30, "old"), days=3)) is None

    def inbound(n, base=()):
        return live(lab, mail(LIVE, "a@x.test", staff(n)), base).signals("snd:a@x.test").get("recipient_fanout")
    assert (inbound(19), inbound(20)) == (None, 2)
    usual = routine("a@x.test", staff(5))                                   # five mailboxes before
    assert (inbound(24, usual), inbound(25, usual)) == (None, 2)


def test_blocked_mail(lab):
    def sig(blocked, ok):
        rc = [(u, "Quarantined") for u in staff(blocked)] + [f"k{i}@contoso.com" for i in range(ok)]
        return live(lab, mail(LIVE, "a@x.test", rc)).signals("snd:a@x.test").get("blocked_mail")
    assert (sig(0, 3), sig(1, 0), sig(2, 3), sig(2, 2), sig(5, 12)) == (None, 1, 1, 2, 2)


def test_bounce_flood(lab):
    def ndr(n):
        return flat(*(mail(LIVE + i, "", "bob@contoso.com", "Undeliverable: hello") for i in range(n)))
    x = live(lab, ndr(20))
    assert x.signals("snd:<>") == {"bounce_flood": 2} == x.signals("rcp:bob@contoso.com")
    assert live(lab, ndr(19)).signals("snd:<>") == {}


def test_large_external_send(lab):
    big = 30 * 1024 * 1024

    def sig(to, size=big, base=()):
        return live(lab, mail(LIVE, "ann@contoso.com", to, size=size), base).signals("snd:ann@contoso.com").get("large_external_send")
    assert sig("me@gmail.com") == 2 and sig("x@new.test") == 2
    assert sig("joe@partner.test") is None                      # a known contact
    assert sig("me@gmail.com", 1024) is None
    assert sig("me@gmail.com", base=routine("ann@contoso.com", "me@gmail.com", size=big)) is None


def test_lures(lab):
    pw, inv = "Your password expires", "Invoice overdue"
    x = live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", pw))
    assert x.signals("snd:a@x.test")["credential_lure"] == 2
    x = live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", inv), routine("a@x.test", "bob@contoso.com"))
    assert x.signals("snd:a@x.test")["payment_lure"] == 1            # established
    x = live(lab, mail(LIVE, "new@partner.test", "bob@contoso.com", inv))
    assert x.signals("snd:new@partner.test")["payment_lure"] == 1    # we wrote to that domain
    x = live(lab, mail(LIVE, "ann@contoso.com", "bob@contoso.com", pw))
    assert x.signals("snd:ann@contoso.com")["credential_lure"] == 1
    x = live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", "Lunch on Friday"))
    assert not {"credential_lure", "payment_lure"} & x.signals("snd:a@x.test").keys()


def test_thread_claim(lab):
    def sig(sender, subject):
        return live(lab, mail(LIVE, sender, "bob@contoso.com", subject)).signals(f"snd:{sender}").get("thread_claim")
    assert sig("a@x.test", "RE: our plan") == 1 and sig("a@x.test", "RE: invoice") == 2
    assert sig("a@x.test", "our plan") is None and sig("joe@partner.test", "RE: our plan") is None


def test_message_burst(lab):
    def many(n, at):
        return flat(*(mail(at + i, "a@x.test", "bob@contoso.com") for i in range(n)))
    assert live(lab, many(30, LIVE)).signals("snd:a@x.test")["message_burst"] == 2
    assert "message_burst" not in live(lab, many(29, LIVE)).signals("snd:a@x.test")
    usual = flat(*(many(25, d * DAY) for d in range(4)))
    assert "message_burst" not in live(lab, many(35, LIVE), usual).signals("snd:a@x.test")


def test_volume_spike(lab):
    def sig(n, base):
        return live(lab, flat(*(mail(LIVE + i * 60, "a@x.test", "bob@contoso.com") for i in range(n))), base).signals("snd:a@x.test")
    base = routine("a@x.test", "bob@contoso.com")
    assert sig(50, base)["volume_spike"] == 2
    assert "volume_spike" not in sig(49, base) and "volume_spike" not in sig(50, ())


def test_novel_source_net(lab):
    def sig(ip, base_ip="198.18.1.1", extra=()):
        base = routine("a@x.test", "bob@contoso.com", ip=base_ip) + list(extra)
        return live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", ip=ip), base).signals("snd:a@x.test").get("novel_source_net")
    assert sig(OUTSIDE) == 2
    assert sig("198.18.1.200") is None and sig("40.92.1.1") is None and sig("") is None
    assert sig(OUTSIDE, base_ip="") is None                 # it never showed a network
    esp = flat(*(mail(DAY + i, f"n@s{i}.test", "bob@contoso.com", ip=OUTSIDE) for i in range(5)))
    assert sig(OUTSIDE, extra=esp) is None                  # a mail service many senders use


def test_novel_recipients(lab):
    def sig(n):
        return live(lab, mail(LIVE, "ann@contoso.com", outsiders(n))).signals("snd:ann@contoso.com").get("novel_recipients")
    assert (sig(2), sig(3), sig(10)) == (None, 1, 2)


def test_novel_template(lab):
    base = routine("a@x.test", "bob@contoso.com", subject="Nightly backup report")
    varied = flat(*(mail(d * DAY, "a@x.test", "bob@contoso.com", f"Topic {chr(97 + d)} news") for d in range(8)))

    def sig(subject, b):
        return live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", subject), b).signals("snd:a@x.test").get("novel_template")
    assert sig("Something else entirely", base) == 1
    assert sig("Nightly backup report", base) is None and sig("Something else entirely", varied) is None


def test_unusual_hour(lab):
    def sig(hour, days=8):
        return live(lab, mail(LIVE + hour * HOUR, "a@x.test", "bob@contoso.com"),
                    routine("a@x.test", "bob@contoso.com", days=days, at=0)).signals("snd:a@x.test").get("unusual_hour")
    assert sig(3) == 1 and sig(1) is None and sig(23) is None and sig(3, days=4) is None


def test_new_domain_and_new_sender(lab):
    s = live(lab, mail(LIVE, "a@new.test", "bob@contoso.com")).signals("snd:a@new.test")
    assert s == {"new_domain": 1, "new_sender": 1}
    base = routine("b@new.test", "bob@contoso.com")
    assert live(lab, mail(LIVE, "a@new.test", "bob@contoso.com"), base).signals("snd:a@new.test") == {"new_sender": 1}
    assert live(lab, mail(LIVE + 9 * HOUR, "b@new.test", "bob@contoso.com"), base).signals("snd:b@new.test") == {}
    assert live(lab, mail(LIVE, "a@gmail.com", "bob@contoso.com")).signals("snd:a@gmail.com") == {"new_sender": 1}
    cold = lab().detect(mail(0, "a@new.test", "bob@contoso.com"))
    assert cold.signals("snd:a@new.test") == {"new_sender": 1}          # nothing is rare without a baseline


def test_periodic_send(lab):
    recs = flat(*(mail(LIVE + i * HOUR, "a@x.test", "bob@contoso.com") for i in range(8)))
    x = live(lab, recs)
    assert x.signals("snd:a@x.test")["periodic_send"] == 1 and x.fp("snd:a@x.test").timing == "periodic"


def test_blocked_senders_never_become_established(lab):
    base = routine("s@spam.test", ("bob@contoso.com", "Quarantined"), subject="Verify your account")
    x = live(lab, mail(LIVE, "s@spam.test", "bob@contoso.com", "Verify your account"), base)
    assert x.signals("snd:s@spam.test")["credential_lure"] == 2 and x.fp("snd:s@spam.test").features["history"] == 0


def test_every_kind_is_tested_and_ordered():
    text = open(__file__, encoding="utf-8").read()
    assert [k for k in SIGNAL_KINDS if k not in text.replace("SIGNAL_KINDS", "")] == []


def test_known_sender(lab):
    m = mail(LIVE, "a@sim.test", "bob@contoso.com", ip=OUTSIDE)
    for entry, want in (("sim.test", True), ("a@sim.test", True), ("203.0.113.0/24", True), ("b.test", False)):
        x = live(lab, m, known_senders=[entry])
        assert known_sender(x.agg("snd:a@sim.test"), x.fp("snd:a@sim.test").signals, x.ctx) is want


def test_tokens_leave_the_entity_out(lab):
    x = live(lab, flat(*(mail(LIVE, f"m@d{i}.test", "bob@contoso.com", "Your password expires", ip=f"198.18.{i}.1") for i in range(6))))
    bags = [x.fp(f"snd:m@d{i}.test").tokens for i in range(6)]
    assert all(b == bags[0] for b in bags)
    assert bags[0]["sig:credential_lure"] == 4.0 and bags[0]["sig:credential_lure:credential"] == 2.0
    assert bags[0]["tpl:your password expires"] == 1 + fingerprint.LN2 and list(bags[0]) == sorted(bags[0])


def test_subject_mode_none_shows_no_subject(lab):
    x = live(lab, mail(LIVE, "a@x.test", "bob@contoso.com", "Verify your account secretword"), subject_mode="none")
    f, a = x.fp("snd:a@x.test"), x.agg("snd:a@x.test")
    assert "secretword" not in json.dumps([f.text, f.tokens, a.edges, a.tpls, [s.to_dict() for s in f.signals]])
    assert "credential_lure" in x.signals("snd:a@x.test")


def test_stop_tokens():
    bags = [{"kind:snd": 1.0, "own:1": 1.0, f"tpl:{i}": 1.0} for i in range(200)]
    from exchangeprint.config import Config
    assert learn_stop_tokens(bags, Config()) == ["own:1"]
    assert learn_stop_tokens(bags[:199], Config()) == []


def test_profiles_round_trip_and_evict(lab):
    x = lab().baseline(WARM, routine("a@x.test", "bob@contoso.com", days=2, ip=OUTSIDE))
    d = x.profiles.to_dict()
    again = baseline.Profiles.from_dict(json.loads(json.dumps(d)), x.cfg)
    assert again.to_dict() == d
    assert again.was_contacted("other@partner.test") and not again.was_contacted("a@x.test")
    assert again.popularity("sdoms", "x.test") == 1 and again.popularity("sdoms", "x.test", "snd:a@x.test") == 0
    again.evict(again.window_end + 28 * DAY)
    assert again.history("snd:a@x.test") == 0 and again.history("snd:ann@contoso.com") == 8
    assert again.popularity("sdoms", "x.test") == 0


def test_a_full_set_is_not_used_for_novelty(lab):
    x = live(lab, mail(LIVE, "ann@contoso.com", outsiders(9)), routine("ann@contoso.com", outsiders(5, "old")), profile_set_cap=4)
    assert "novel_recipients" not in x.signals("snd:ann@contoso.com")


def test_wording(lab):
    x = live(lab, mail(LIVE, "it@c0ntoso.test", staff(30), "Verify your account"))
    text = x.fp("snd:it@c0ntoso.test").text.lower()
    assert text.startswith("key signals: ") and " . session summary: " in text
    for claim in ("opened", "clicked", "spf", "malicious", "stolen", "inbox"):
        assert claim not in text


def test_a_popular_subject_stays_popular_when_its_first_users_are_forgotten(lab):
    """The table remembers the latest senders, not the first ones."""
    early = flat(*(mail(i * MIN, f"a{i}@d{i}.test", "bob@contoso.com", "Question about your products") for i in range(70)))
    late = flat(*(mail(40 * DAY + i * MIN, f"b{i}@e{i}.test", "bob@contoso.com", "Question about your products") for i in range(70)))
    p = lab().baseline(early, late).profiles
    p.evict(40 * DAY + 2 * HOUR + p.window_start)
    assert p.usual_template("question about your products")


# --------------------------------------------------------- what the reviews found (each a bug once)

def test_document_lure(lab):
    def sig(sender, rcpts, subject, base=()):
        return live(lab, mail(LIVE, sender, rcpts, subject), base).signals("snd:" + sender).get("document_lure")
    assert sig("a@x.test", staff(1), "You have a new voicemail") == 1               # ordinary first contact
    assert sig("a@x.test", staff(5), "You have a new voicemail") == 2
    assert sig("a@x.test", staff(1), "Shared document: action required") == 2       # two kinds in one subject
    assert sig("a@x.test", staff(9), "Invoice for the shared document") is None     # payment_lure says it
    assert sig("dse@docusign.net", staff(9), "Signature required") == 1
    known = routine("a@x.test", staff(3))
    assert sig("a@x.test", staff(9), "You have a new voicemail", known) == 1
    assert sig("a@x.test", staff(25), "You have a new voicemail", known) == 2       # a hijacked correspondent


def test_new_bank_details_count_from_a_known_sender(lab):
    known = routine("a@x.test", staff(3))
    for subject, sev in (("Invoice 4711", 1), ("Our new bank details", 2)):
        assert live(lab, mail(LIVE, "a@x.test", staff(1), subject), known).signals("snd:a@x.test")["payment_lure"] == sev


def test_a_hijacked_correspondent_blasts_a_lure(lab):
    known = routine("a@x.test", staff(3))
    s = live(lab, mail(LIVE, "a@x.test", staff(40), "Verify your account"), known).signals("snd:a@x.test")
    assert s["recipient_fanout"] == 2 and s["credential_lure"] == 2


def test_recipients_new_to_everybody(lab):
    def sig(rcpts, base=()):
        return live(lab, mail(LIVE, "ann@contoso.com", rcpts), base).signals("snd:ann@contoso.com").get("novel_recipients")
    assert sig(outsiders(12)) == 2
    customers = routine("sales@contoso.com", outsiders(12), days=2)
    assert sig(outsiders(12), customers) == 1                                       # a colleague knows them
    assert live(lab, mail(LIVE, "new@contoso.com", outsiders(12))).signals("snd:new@contoso.com")["novel_recipients"] == 2


def test_one_network_that_poses_as_colleagues(lab):
    x = live(lab, flat(*(mail(LIVE + i, f"u{i}@contoso.com", "bob@contoso.com", "Updated travel policy", ip=OUTSIDE)
                         for i in range(3))))
    assert x.signals("snd:u0@contoso.com")["own_domain_spoof"] == 3
    assert x.agg("snd:u0@contoso.com").marks["forged"] == {
        "net": "203.0.113.0/24", "template": "updated travel policy", "senders": 3}
    real = mail(LIVE + 9, "u1@contoso.com", "joe@partner.test", ip=OUTSIDE)         # they also write out from there
    x = live(lab, flat(*(mail(LIVE + i, f"u{i}@contoso.com", "bob@contoso.com", "Updated travel policy", ip=OUTSIDE)
                         for i in range(3)), real))
    assert "forged" not in x.agg("snd:u0@contoso.com").marks


def test_names_like_a_correspondents(lab):
    base = flat(routine("joe@litwarefoods.test", "bob@contoso.com"), routine("ann@contoso.com", "joe@litwarefoods.test"))

    def sig(domain, subject="Weekly planning notes"):
        x = lab()
        x.baseline(WARM, base)
        from exchangeprint.config import Context
        x.ctx = Context(x.cfg, x.cfg.own_domains, ["litwarefoods.test"])
        return x.detect(mail(LIVE, f"a@{domain}", "bob@contoso.com", subject)).signals(f"snd:a@{domain}").get("lookalike_domain")
    assert (sig("litwarefood.test"), sig("litwarefood.test", "Invoice 12")) == (1, 2)       # one letter off
    assert (sig("1itwarefoods.test"), sig("1itwarefoods.test", "RE: Invoice 12")) == (2, 3)
    assert (sig("litwarefoods.example"), sig("litwarefoods.example", "Invoice 12")) == (1, 1)
    assert sig("litwarefoods.test") is None and sig("other-foods.test") is None


def test_a_sister_company_is_no_lookalike_for_long(lab):
    base = flat(*(routine(f"p{i}@contoso.example", "bob@contoso.com", days=2) for i in range(3)),
                routine("ann@contoso.com", "p0@contoso.example", days=2))
    x = live(lab, mail(LIVE, "p9@contoso.example", "bob@contoso.com"), base)
    assert x.signals("snd:p9@contoso.example")["lookalike_domain"] == 1
    assert live(lab, mail(LIVE, "p9@contoso.example", "bob@contoso.com")).signals("snd:p9@contoso.example")["lookalike_domain"] == 3


def test_a_vips_name_stays_out_of_the_text(lab):
    s = next(s for s in live(lab, mail(LIVE, "jane.doe@gmail.com", "bob@contoso.com"), vips=["jane.doe"])
             .fp("snd:jane.doe@gmail.com").signals if s.kind == "vip_lookalike")
    assert "jane" not in s.text and s.details == ["jane.doe"]


def test_a_known_sender_is_not_believed_against_the_evidence(lab):
    base = routine("news@sim.test", "bob@contoso.com", ip=OFFICE)
    m = mail(LIVE, "news@sim.test", "bob@contoso.com", ip=OUTSIDE)
    for entry, want in (("sim.test", False), ("203.0.113.0/24", True)):
        x = live(lab, m, base, known_senders=[entry])
        assert x.signals("snd:news@sim.test")["novel_source_net"] == 2
        assert known_sender(x.agg("snd:news@sim.test"), x.fp("snd:news@sim.test").signals, x.ctx) is want


def test_threat_list_sees_through_changing_digits(lab):
    ms = flat(mail(LIVE, "news-1001@bulk.test", "bob@contoso.com"), mail(LIVE + 60, "news-1002@bulk.test", "bob@contoso.com"))
    assert live(lab, ms, threat_senders=["news-1001@bulk.test"]).signals("snd:news-#@bulk.test")["threat_list"] == 3


def test_varied_and_changing_wording(lab):
    """The three kinds of section 17 in short; tests/test_varied.py has the rest."""
    to = [f"user{i}@contoso.com" for i in range(6)]
    lures = ("Your password expires", "Confirm the new login", "Mailbox closes at noon", "Account locked after a visit", "Unusual sign-in found", "Verify who you are")
    plain = ("Lunch on Friday", "Our trip to the coast", "Three chairs for sale", "Photos from the workshop", "Rain expected at noon", "A question about bees")

    def sent(texts, status="Delivered", at=0.0):
        return flat(*(mail(LIVE + at + i * MIN, "a@new.test", (to[i], status), t, ip=OUTSIDE) for i, t in enumerate(texts)))
    assert live(lab, sent(lures)).signals("snd:a@new.test")["polymorphic_lure"] == 2
    assert live(lab, sent(plain)).signals("snd:a@new.test")["varied_wording"] == 1
    x = live(lab, flat(sent(["Password reset notice"] * 5, "Quarantined"), sent(lures, at=2 * HOUR)))
    assert x.signals("snd:a@new.test")["adaptive_retry"] == 2
