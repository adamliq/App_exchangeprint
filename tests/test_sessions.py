import json

from conftest import DAY, HOUR, MIN, T0, flat, mail
from exchangeprint import aggregate
from exchangeprint.config import Config, Context
from exchangeprint.sessionize import sessionize


def entities(lab_):
    return [a.entity for a in lab_.aggs]


def test_views(lab):
    x = lab(min_events_rcp=2).detect(
        mail(0, "a@x.test", ["p@contoso.com", "q@contoso.com"], ip="198.51.100.1"),
        mail(9, "b@x.test", "p@contoso.com", ip="198.51.100.2"),
        mail(20, "c@y.test", "q@contoso.com", ip="198.51.100.3"),
        mail(30, "", "q@contoso.com", ip="203.0.113.5"),
        mail(40, "p@contoso.com", "a@x.test", ip="203.0.113.5"),
        mail(50, "k@gmail.com", "z@contoso.com", ip="52.96.1.1"), mail(51, "l@gmail.com", "z@contoso.com"))
    assert sorted(entities(x)) == [
        "dom:x.test", "net:198.51.100.0/24", "rcp:p@contoso.com", "rcp:q@contoso.com", "rcp:z@contoso.com",
        "snd:<>", "snd:a@x.test", "snd:b@x.test", "snd:c@y.test", "snd:k@gmail.com", "snd:l@gmail.com",
        "snd:p@contoso.com"]
    q = x.agg("rcp:q@contoso.com")
    assert (q.messages, q.recipients, q.n_rcpts, q.own) == (3, 3, 1, True)
    assert set(x.agg("snd:a@x.test").related) == {
        x.agg(e).session_id for e in ("dom:x.test", "net:198.51.100.0/24", "rcp:p@contoso.com", "rcp:q@contoso.com")}
    assert x.agg("snd:a@x.test").session_id == "snd:a@x.test@20261201T000000Z"


def test_cut_rules():
    cfg = Config(idle_gap=100, max_session=250)

    def cut(times):
        from conftest import Lab
        lab_ = Lab(idle_gap=100, max_session=250)
        ms = lab_.messages(flat(*(mail(t, "a@x.test", "p@contoso.com") for t in times)))
        return [len(s.views) for s in sessionize(ms, cfg)]
    assert cut([0, 100, 200]) == [3]                    # a gap of exactly idle_gap does not cut
    assert cut([0, 101]) == [1, 1]
    assert cut([0, 100, 200, 250, 251, 300]) == [4, 2]  # longer than max_session


def test_pace_counts_messages_not_rows(lab):
    many = [f"u{i}@contoso.com" for i in range(200)]
    a = lab().detect(mail(0, "a@x.test", many)).agg("snd:a@x.test")
    assert (a.messages, a.recipients, a.max_10m, a.max_1h, a.max_rcpt_1h) == (1, 200, 1, 1, 200)
    assert a.gap_median is None and a.gap_cv is None and a.period_s is None


def test_windows():
    assert aggregate.max_in_window([0, 1, 2, 10, 11], 2) == 3
    assert aggregate.max_in_window([], 2) == 0
    assert aggregate.max_distinct_in_window([(0, "a"), (1, "b"), (1, "a"), (5, "c"), (6, "d"), (7, "c")], 4) == 3


def test_caps_cut_evidence_never_counts(lab):
    recs = [mail(i, "a@contoso.com", [f"u{i}@d{i}.test", "all@z.test"]) for i in range(300)]
    a = lab().detect(*recs).agg("snd:a@contoso.com")
    assert len(a.rcpts) == aggregate.MAX_KEYS + 1 and a.n_rcpts == 301 and a.n_rdoms == 301
    assert a.rcpts["all@z.test"] == 300 and a.rcpts[aggregate.OTHER] == 45
    assert len(a.edges) == aggregate.MAX_EDGES
    assert (a.edges[0]["recipient"], a.edges[0]["messages"]) == ("all@z.test", 300)


def test_aggregate_fields(lab):
    x = lab().detect(
        mail(0, "a@contoso.com", [("p@x.test", "Failed"), "q@y.test"], "Your invoice 123", size=1000),
        mail(60, "a@contoso.com", "b@contoso.com", "Re: plan", size=500, ip="198.51.100.4"),
        mail(120, "a@contoso.com", ("p@x.test", "Quarantined"), "Your invoice 124", size=3000))
    a = x.agg("snd:a@contoso.com")
    assert a.status == {"delivered": 2, "failed": 1, "quarantined": 1}
    assert a.directions == {"internal": 1, "outbound": 2}
    assert (a.bytes, a.bytes_ext, a.size_max, a.ext_bytes) == (4500, 1000, 3000, {"q@y.test": 1000})
    assert (a.n_own_rcpts, a.n_ext_rcpts, a.n_failed_rcpts) == (1, 2, 1)
    assert (a.first_ok, a.first_block) == (T0, T0 + 120)
    assert a.tpls == {"plan": 1, "your invoice #": 2} and a.lures == {"payment": 2}
    assert a.ok["rdoms"] == ["contoso.com", "y.test"] and a.ok["nets"] == ["198.51.100.0/24"]
    assert (a.gap_median, a.gap_cv, a.reply_n) == (60.0, 0.0, 1)


def test_period(lab):
    def period(times):
        return lab().detect(*(mail(t, "a@x.test", "p@contoso.com") for t in times)).agg("snd:a@x.test").period_s
    assert period(range(0, 7 * HOUR, HOUR)) == 3600
    assert period(range(0, 6 * HOUR, HOUR)) is None         # five gaps only
    assert period(range(0, 70, 10)) is None                 # a queue being emptied, not a schedule
    assert period([0, 600, 700, 2000, 2100, 5000, 5500]) is None


def test_mark_after_block(lab):
    def marks(*groups, **cfg):
        return lab(**cfg).detect(*groups)
    blocked = mail(0, "a@x.test", ("p@contoso.com", "Quarantined"), "Pay slip attached")
    x = marks(blocked, mail(HOUR, "a@x.test", "q@contoso.com", "Another subject"))
    assert x.agg("snd:a@x.test").marks["after_block"] == {
        "first_block": T0, "first_ok": T0 + HOUR, "delivered": 1, "basis": "sender"}
    x = marks(blocked, mail(HOUR, "b@y.test", "q@contoso.com", "FW: Pay slip attached"))
    assert x.agg("snd:b@y.test").marks["after_block"]["basis"] == "template"
    assert "after_block" not in x.agg("snd:a@x.test").marks
    assert not marks(blocked, mail(2 * DAY, "b@y.test", "q@contoso.com", "Pay slip attached")).agg("snd:b@y.test").marks
    assert not marks(mail(0, "b@y.test", "q@contoso.com"), mail(5, "b@y.test", ("p@contoso.com", "FilteredAsSpam"))
                     ).agg("snd:b@y.test").marks                 # delivered first, then blocked
    assert not marks(mail(0, "b@y.test", ["q@contoso.com", ("p@contoso.com", "Quarantined")])
                     ).agg("snd:b@y.test").marks                 # one message, two outcomes


def test_mark_distributed(lab):
    def recs(n, step=60, subject="Mailbox storage notice"):
        return [mail(i * step, f"m@d{i}.test", "p@contoso.com", subject, ip=f"198.18.{i}.1") for i in range(n)]
    a = lab().detect(*recs(6)).agg("snd:m@d0.test")
    assert a.marks["distributed"] == {"template": "mailbox storage notice", "domains": 6, "nets": 6}
    assert not lab().detect(*recs(5)).agg("snd:m@d0.test").marks
    assert not lab().detect(*recs(6, subject="Hello")).agg("snd:m@d0.test").marks          # one word
    assert not lab(distributed_window=100).detect(*recs(6)).agg("snd:m@d0.test").marks
    x = lab().baseline(*recs(6)).detect(*(mail(5 * DAY + i, f"m@e{i}.test", "p@contoso.com", "Mailbox storage notice")
                                          for i in range(6)))
    assert not x.agg("snd:m@e0.test").marks                                                 # popular by now


def test_mark_forwarding(lab):
    def day(n_in, n_out, to="me@home.test"):
        out = []
        for i in range(n_in):
            out += mail(i * HOUR, f"c{i}@x.test", "sam@contoso.com", f"Topic {chr(97 + i)} news", mid=f"<{i}@x>")
            if i < n_out:
                out += mail(i * HOUR + 5, "sam@contoso.com", to, f"FW: Topic {chr(97 + i)} news")
        return out
    a = lab().detect(day(6, 6)).agg("snd:sam@contoso.com")
    assert a.marks["forwarding"] == {"to": "me@home.test", "count": 6, "share": 1.0}
    assert not lab().detect(day(6, 4)).agg("snd:sam@contoso.com").marks
    replies = [mail(i * HOUR, "c@x.test", "sam@contoso.com", f"Topic {chr(97 + i)} news") +
               mail(i * HOUR + 5, "sam@contoso.com", "c@x.test", f"RE: Topic {chr(97 + i)} news") for i in range(6)]
    assert not lab().detect(*replies).agg("snd:sam@contoso.com").marks       # answers, not forwards


def test_mark_reply_to_suspect(lab):
    lure = mail(0, "it@c0ntoso.test", "ann@contoso.com", "Your password expires")
    x = lab().detect(lure, mail(HOUR, "ann@contoso.com", "it@c0ntoso.test", "RE: Your password expires"))
    assert x.agg("snd:ann@contoso.com").marks["reply_to_suspect"] == {
        "to": "it@c0ntoso.test", "suspect_session": x.agg("snd:it@c0ntoso.test").session_id, "delay_s": 3600}
    x = lab().detect(lure, mail(HOUR, "ann@contoso.com", "drop@c0ntoso.test"))
    assert x.agg("snd:ann@contoso.com").marks["reply_to_suspect"]["to"] == "drop@c0ntoso.test"   # same domain
    for other in (mail(HOUR, "bob@contoso.com", "it@c0ntoso.test"),        # did not receive it
                  mail(4 * DAY, "bob@contoso.com", "it@c0ntoso.test")):    # too late
        assert not lab().detect(lure, other).agg("snd:bob@contoso.com").marks
    held = mail(0, "it@c0ntoso.test", ("ann@contoso.com", "Quarantined"))
    assert not lab().detect(held, mail(9, "ann@contoso.com", "it@c0ntoso.test")).agg("snd:ann@contoso.com").marks


def test_known_contact(lab):
    x = lab().detect(mail(0, "ann@contoso.com", "sales@new.test"), mail(HOUR, "eve@new.test", "ann@contoso.com"),
                     mail(0, "ann@contoso.com", "joe@gmail.com"), mail(HOUR, "jim@gmail.com", "ann@contoso.com"))
    assert x.agg("snd:eve@new.test").known_contact
    assert not x.agg("snd:jim@gmail.com").known_contact       # sharing freemail means nothing


def test_row_order_does_not_matter(lab):
    import random
    recs = flat(*(mail(i * 700, f"s{i % 9}@d{i % 4}.test", [f"u{i % 5}@contoso.com", "k@contoso.com"],
                       f"Report {i % 3} ready now", ("Delivered", "Quarantined")[i % 7 == 0], ip=f"198.18.{i % 6}.9")
                  for i in range(120)))
    seen = set()
    for seed in range(3):
        random.Random(seed).shuffle(recs)
        x = lab().baseline(recs)
        seen.add(json.dumps([[f.session_id, f.text, f.tokens, f.features] for f in x.fps]
                            + [x.profiles.to_dict(), [a.edges for a in x.aggs]], sort_keys=True))
    assert len(seen) == 1


def test_context_is_reused_across_runs():
    ctx = Context(Config(), ["contoso.com"])
    assert ctx.is_own("mail.contoso.com") and not ctx.is_own("notcontoso.com")
