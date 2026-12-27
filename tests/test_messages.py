import pytest

from conftest import mail
from exchangeprint import config, messages
from exchangeprint.config import Config, Context
from exchangeprint.fingerprint import known_sender


def test_counts_groups_and_first_time(lab):
    recs = mail(5, "a@x.test", ["b@contoso.com", ("c@contoso.com", "Failed"), ("d@contoso.com", "Quarantined"),
                                ("all@contoso.com", "Expanded")], tid="t", ip="198.51.100.9")
    recs[1]["Received"] = "2026-12-01T00:00:03"
    (m,) = lab().messages(recs)
    assert m.ts == 1796083203.0
    assert (m.n_ok, m.n_blocked, m.n_failed, m.n_other) == (1, 1, 1, 0)
    assert [a for a, _, _ in m.rcpts] == ["b@contoso.com", "c@contoso.com", "d@contoso.com"]
    assert m.groups == ["all@contoso.com"]
    assert (m.net, m.ipc, m.sreg, m.own) == ("198.51.100.0/24", "public", "x.test", False)


def test_only_structural_rows_stay(lab):
    (m,) = lab().messages(mail(0, "a@x.test", ("all@contoso.com", "Expanded")))
    assert [r[:2] for r in m.rcpts] == [("all@contoso.com", "expanded")] and m.n_other == 1


@pytest.mark.parametrize("sender,rcpt,direction", [
    ("a@x.test", "b@contoso.com", "inbound"), ("a@contoso.com", "b@x.test", "outbound"),
    ("a@contoso.com", "b@mail.contoso.com", "internal"), ("a@x.test", "b@y.test", "relay"),
    ("<>", "b@contoso.com", "inbound"), ("<>", "b@x.test", "outbound")])
def test_direction(lab, sender, rcpt, direction):
    (m,) = lab().messages(mail(0, sender, rcpt))
    assert m.direction == direction


def test_mixed_recipients_split(lab):
    recs = mail(0, "a@contoso.com", ["b@contoso.com", "c@x.test", ("team@contoso.com", "Expanded")], tid="t")
    inside, outside = lab().messages(recs)
    assert (inside.key, inside.direction, inside.groups) == ("t/i", "internal", ["team@contoso.com"])
    assert (outside.key, outside.direction, outside.groups) == ("t/x", "outbound", [])
    assert [r[0] for r in outside.rcpts] == ["c@x.test"]


def test_own_senders_keep_their_address_and_srs_names_the_forwarder(lab):
    (m,) = lab().messages(mail(0, "u100234@contoso.com", "b@x.test"))
    assert m.sender_key == "u100234@contoso.com"
    (m,) = lab().messages(mail(0, "sam+SRS=ab=cd=x.test=ann@contoso.com", "sam@home.test"))
    assert (m.sender, m.direction, m.srs) == ("sam@contoso.com", "outbound", True)
    (m,) = lab().messages(mail(0, "sam+SRS=ab=cd=x.test=ann@partner.test", "b@contoso.com"))
    assert (m.sender, m.direction, m.sreg) == ("srs=x.test=ann@partner.test", "inbound", "partner.test")


def test_a_forged_srs_sender_is_nobody_it_names(lab):
    """The original sender in an SRS address is a claim: here of an own address and of a partner."""
    for claim in ("contoso.com=ceo", "partner.test=bill"):
        (m,) = lab().messages(mail(0, f"x+SRS=ab=cd={claim}@evil.test", "b@contoso.com"))
        assert not m.own and m.direction == "inbound" and m.sdom == "evil.test"
        x = lab(known_senders=["partner.test"]).detect(mail(0, f"x+SRS=ab=cd={claim}@evil.test", "b@contoso.com"))
        assert [a.entity for a in x.aggs if a.kind == "snd"] == [f"snd:srs={claim}@evil.test"]
        assert not known_sender(x.aggs[0], x.fps[0].signals, x.ctx)


def test_a_bounce_sender_elsewhere_keeps_its_name(lab):
    (m,) = lab().messages(mail(0, "postmaster@evil.test", "b@contoso.com", "Your password expires"))
    assert (m.sender, m.sreg, m.bounce, m.direction) == ("postmaster@evil.test", "evil.test", True, "inbound")
    x = lab(threat_senders=["evil.test"]).detect(mail(0, "postmaster@evil.test", "b@contoso.com"))
    assert x.signals("snd:postmaster@evil.test")["threat_list"] == 3
    for own in ("postmaster@contoso.com", "MicrosoftExchange329e71ec88ae4615bbc36ab6ce41109e@contoso.com", "<>"):
        (m,) = lab().messages(mail(0, own, "b@contoso.com"))
        assert (m.sender, m.own, m.bounce) == ("", False, True)


def test_the_second_half_of_a_split_message_is_marked(lab):
    a, b = lab().messages(mail(0, "ann@contoso.com", ["bob@contoso.com", "joe@x.test"]))
    assert (a.direction, a.again, b.direction, b.again) == ("internal", False, "outbound", True)

def _traffic(extra=()):
    out = []
    for i in range(40):
        out += mail(i, f"p{i % 7}@contoso.com", f"q{i % 5}@x{i % 9}.test")
        out += mail(i, f"r{i}@y{i}.test", f"p{i % 7}@contoso.com")
        out += mail(i, f"p{i % 7}@gmail.com", "p1@contoso.com")
    return out + list(extra)


def test_own_domains_inferred(lab):
    rows = lab().rows(_traffic())
    assert messages.own_domains(rows, Config()) == {
        "domains": ["contoso.com", "contoso.onmicrosoft.com"], "source": "inferred"}
    second = [r for i in range(20) for r in mail(i, f"a{i}@z{i}.test", "s@contoso.de")]
    rows = lab().rows(_traffic(second))
    assert "contoso.de" in messages.own_domains(rows, Config())["domains"]


def test_a_small_own_domain_is_found_and_no_partner(lab):
    big = [r for i in range(2000) for r in mail(i, f"p{i % 50}@contoso.com", f"q@x{i % 300}.test")]
    small = [r for i in range(20) for r in mail(i, f"a@z{i % 9}.test", "s@contoso-shop.test")]      # 1 % of the messages
    partner = [r for i in range(300) for r in mail(i, "bill@partner.test", f"p{i % 50}@contoso.com")]
    got = messages.own_domains(lab().rows(big + small + partner), Config())["domains"]
    assert got == ["contoso-shop.test", "contoso.com", "contoso.onmicrosoft.com"]


def test_own_domains_configured(lab):
    rows = lab().rows(_traffic())
    got = messages.own_domains(rows, Config.from_dict({"own_domains": ["Fabrikam.com"]}))
    assert got == {"domains": ["contoso.onmicrosoft.com", "fabrikam.com"], "source": "configured"}
    assert messages.own_domains([], Config()) == {"domains": [], "source": "inferred"}


def test_config_round_trip_and_errors():
    c = Config.from_dict({"own_domains": ["@Contoso.com "], "idle_gap": 60, "unknown": 1})
    assert c.own_domains == ["contoso.com"] and Config.from_dict(c.to_dict()) == c
    for bad in ({"idle_gap": "x"}, {"idle_gap": True}, {"idle_gap": 1.5}, {"beacon_cv": -1}, {"vips": "jane"},
                {"subject_mode": "raw"}, {"threat_senders": ["10.0.0.0/99"]}):
        with pytest.raises(ValueError, match=next(iter(bad))):
            Config.from_dict(bad)
    with pytest.raises(ValueError):
        Config.from_dict([])


@pytest.mark.parametrize("domain,want", [
    ("mail.shop.example.co.uk", "example.co.uk"), ("example.com", "example.com"), ("a.b.example.com", "example.com"),
    ("eu.contoso.onmicrosoft.com", "contoso.onmicrosoft.com"), ("co.uk", "co.uk"), ("localhost", "localhost"),
    ("[192.0.2.1]", "[192.0.2.1]"), ("", "")])
def test_registrable(domain, want):
    assert config.registrable(domain) == want


@pytest.mark.parametrize("raw,ip,kind,net", [
    ("198.51.100.7", "198.51.100.7", "public", "198.51.100.0/24"), ("10.1.2.3", "10.1.2.3", "private", "10.1.2.0/24"),
    ("52.96.45.123:25", "52.96.45.123", "microsoft", "52.96.45.0/24"), ("255.255.255.255", "255.255.255.255", "private",
                                                                       "255.255.255.0/24"),
    ("[2001:DB8::0:1]:25", "2001:db8::1", "public", "2001:db8::/64"), ("::ffff:192.0.2.9", "192.0.2.9", "public", "192.0.2.0/24"),
    ("2a01:111:f400:7e88::1", "2a01:111:f400:7e88::1", "microsoft", "2a01:111:f400:7e88::/64"),
    ("1.2.3", "", "none", ""), ("1.2.3.4.", "", "none", ""), ("999.1.1.1", "", "none", ""), ("", "", "none", "")])
def test_networks(raw, ip, kind, net):
    assert (config.norm_ip(raw), config.ip_class(ip), config.subnet_of(ip)) == (ip, kind, net)


CTX = Context(Config(partner_domains=["fabrikam.com"], vips=["jane.doe"]), ["contoso.com"])


@pytest.mark.parametrize("domain,how", [
    ("c0ntoso.com", "confusable"), ("c\u043entoso.com", "confusable"), ("xn--cntoso-wqf.com", "confusable"),
    ("contoso.net", "same-name"), ("contosso.com", "near"), ("cotnoso.com", "near"), ("fabrikarn.com", "confusable"),
    ("contoso-login.com", "embedded"), ("mycontoso.com", "embedded"), ("contoso.com.sign-in.test", "embedded"),
    ("contoso.com", None), ("mail.contoso.com", None), ("fabrikam.com", None), ("consoto-tools.test", None),
    ("example.com", None), ("gmail.com", None), ("", None)])
def test_lookalike(domain, how):
    found = CTX.lookalike(domain)
    assert (found[1] if found else None) == how


def test_punycode_matches_the_standard_codec():
    for name in ("m\u00fcnchen", "\u043f\u0440\u0438\u043c\u0435\u0440", "c\u043entoso", "\u4f8b\u3048", "b\u00fccher-\u00e4"):
        label = "xn--" + name.encode("punycode").decode()
        assert config.puny_decode(label) == name
    for bad in ("xn--", "xn--\u00e4", "xn--99999999999", "plain"):
        config.puny_decode(bad)


@pytest.mark.parametrize("domain,brand", [
    ("paypal-secure-login.test", "paypal"), ("micros0ft.test", "microsoft"), ("login.dhl-parcel.test", "dhl"),
    ("microsoft-support.test", "microsoft"), ("mail.paypal.com", ""), ("applegate.test", ""), ("contoso.com", "")])
def test_brand(domain, brand):
    assert CTX.brand(domain) == brand


def test_vip():
    assert CTX.vip("jane_doe77@gmail.com") == "jane.doe"
    assert CTX.vip("jane@gmail.com") == ""


def test_edit_distance():
    assert config.edit_distance("contoso", "cotnoso", 2) == 1
    assert config.edit_distance("abc", "xyz", 2) == 3
    assert config.edit_distance("abc", "abcdef", 2) == 3
