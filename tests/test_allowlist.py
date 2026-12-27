"""The allow-list: items, the three file formats, limits, matching, marks and conflicts."""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from exchangeprint import allowlist as AL
from exchangeprint.jsonio import canonical

FIXTURE = Path(__file__).parent / "fixtures" / "allowlist" / "demo.csv"


def codes(res, what="errors"):
    return [e["code"] for e in res[what]]


# ---------------------------------------------------------------------------------- items

@pytest.mark.parametrize("text, item, kind", [
    ("Jane.Doe@Contoso.com", "jane.doe@contoso.com", "address"),
    ("Fabrikam.COM", "fabrikam.com", "domain"), ("@fabrikam.com", "fabrikam.com", "domain"),
    ("news.fabrikam.co.uk", "news.fabrikam.co.uk", "domain"),
    ("203.0.113.7", "203.0.113.7/32", "ip"), ("203.0.113.0/24", "203.0.113.0/24", "ip"),
    ("2001:DB8:0::1", "2001:db8::1/128", "ip")])
def test_items(text, item, kind):
    assert AL.parse_item(text)[:3] == (item, kind, None)


@pytest.mark.parametrize("text, code", [
    ("", "empty"), ("contoso", "domain"), ("*.contoso.com", "domain"), ("a b@contoso.com", "address"),
    ("a@contoso", "address"), ("co.uk", "too_broad"), ("10.0.0.0/8", "too_broad"), ("203.0.113.9/24", "host_bits"),
    ("300.1.1.1", "ip"), ("01.2.3.4", "ip"), ("2001:db8::/32", "too_broad"), ("a" * 300, "too_long")])
def test_bad_items(text, code):
    assert AL.parse_item(text)[2] == code


def test_wide_entries_are_warned_about():
    assert codes(AL.parse_text("gmail.com # partner\n203.0.0.0/16 # x\n", "txt"), "warnings") == ["broad", "broad"]


# ---------------------------------------------------------------------------------- files

def test_formats_round_trip():
    e = AL.parse_text('item,reason,expires\nfabrikam.com,"News, weekly",2027-01-31\n203.0.113.7,=1+1,\n'
                      "a@contoso.com,x,\n", "csv")["entries"]
    assert [x["kind"] for x in e] == ["address", "domain", "ip"]
    for fmt in AL.FORMATS:
        r = AL.parse_text(AL.export(e, fmt), fmt)
        assert not r["errors"] and AL.digest(r["entries"]) == AL.digest(e), fmt
    assert "'=1+1" in AL.export(e, "csv")                    # a spreadsheet must not run it


@pytest.mark.parametrize("name, text, fmt", [
    ("x.csv", "", "csv"), ("x.json", "", "json"), ("x.txt", "item,reason\n", "csv"), (None, " {", "json"),
    (None, "# c\nsender\n", "csv"), (None, "fabrikam.com\n", "txt")])
def test_format_detection(name, text, fmt):
    assert AL.detect_format(text, name) == fmt


@pytest.mark.parametrize("text, fmt, code", [
    ("item;reason\nfabrikam.com;x\n", "csv", "header"), ("item\nfabrikam.com,x\n", "csv", "columns"),
    ('item\n"fabrikam.com\n', "csv", "quote"), ("fabrikam.com x\n", "txt", "token"),
    ("fabrikam.com expires=tomorrow\n", "txt", "expires"), ("item,kind\nfabrikam.com,ip\n", "csv", "kind"),
    ("[1]", "json", "json"), ("{", "json", "json"), ('{"entries":[]}', "json", "version"), ("{}", "json", "version"),
    ('{"version":1,"entries":[{"item":5}]}', "json", "field_type"),
    ('{"version":1,"entries":[{"__proto__":"x","item":"fabrikam.com"}]}', "json", "forbidden_key"),
    ("[[[[1]]]]", "json", "json"), (b"\xff\xfe", "txt", "encoding"), ("x" * (AL.MAX_BYTES + 1), "txt", "too_large"),
    ("\n" * (AL.MAX_LINES + 1), "txt", "too_many_lines"), ("a" * 1100, "txt", "too_long")])
def test_bad_files(text, fmt, code):
    assert codes(AL.parse_text(text, fmt)) == [code]


def test_reasons_are_cleaned_and_duplicates_dropped():
    r = AL.parse_text("fabrikam.com # a\x1b[2Jb\u202e  c\nFABRIKAM.com # again\n203.0.113.7\n", "txt")
    assert r["entries"][0]["reason"] == "a[2Jb c" and len(r["entries"]) == 2
    assert codes(r, "warnings") == ["dup", "no_reason"]


def test_expiry():
    assert AL.expires_epoch("2026-12-14") - AL.expires_epoch("2026-12-14T00:00:00Z") == 86399
    assert AL.expires_epoch("2028-02-29") and not AL.expires_epoch("2027-02-29") and not AL.expires_epoch("1999-01-01")


def test_merge_reports_what_changes():
    old = AL.parse_text("fabrikam.com # a\nlitware.example # b\n", "txt")["entries"]
    new = AL.parse_text("fabrikam.com # c\nadatum.example # d\n", "txt")["entries"]
    m = AL.merge(old, new)
    assert len(m["entries"]) == 3 and [e["item"] for e in m["diff"]["added"]] == ["adatum.example"]
    assert m["diff"]["changed"][0]["before"]["reason"] == "a" and not m["diff"]["removed"]
    r = AL.merge(old, new, "replace")
    assert len(r["entries"]) == 2 and [e["item"] for e in r["diff"]["removed"]] == ["litware.example"]


def test_load_names_file_and_line(tmp_path):
    bad = tmp_path / "bad.txt"
    bad.write_text("fabrikam.com\nnot an item\n")
    with pytest.raises(AL.AllowlistError) as e:
        AL.load([FIXTURE, bad])
    assert e.value.lines == [f"{bad}:2: token: {AL.MESSAGES['token']} (an)"]
    assert len(AL.load([FIXTURE])[0]) == 6


# ------------------------------------------------------------------------------- matching

def entries(text):
    r = AL.parse_text(text, "txt")
    assert not r["errors"]
    return r["entries"]


def test_the_most_specific_entry_wins():
    m = AL.Matcher(entries("fabrikam.com\nmail.fabrikam.com\nnews@mail.fabrikam.com\n203.0.113.0/24\n203.0.113.7\n"))
    assert m.entity("snd:news@mail.fabrikam.com")["item"] == "news@mail.fabrikam.com"
    assert m.entity("snd:x@mail.fabrikam.com")["item"] == "mail.fabrikam.com"
    assert m.entity("dom:fabrikam.com")["item"] == "fabrikam.com"
    assert m.entity("snd:x@notfabrikam.com") is None
    assert m.entity("snd:x@one.example", ["203.0.113.7"], 1)["item"] == "203.0.113.7/32"
    assert m.entity("snd:x@one.example", ["203.0.113.7", "203.0.113.8"], 2)["item"] == "203.0.113.0/24"
    assert m.entity("snd:x@one.example", ["203.0.113.7", "192.0.2.1"], 2) is None    # every address must match
    assert m.entity("snd:x@one.example", ["203.0.113.7"], 40) is None                # the list was cut
    assert m.entity("net:203.0.113.0/24")["item"] == "203.0.113.0/24"
    assert m.entity("rcp:x@fabrikam.com") is None                                    # a victim is never hidden


def test_an_entry_covers_a_sender_with_changing_digits():
    assert AL.Matcher(entries("bounce-123@mail.fabrikam.com")).entity("snd:bounce-#@mail.fabrikam.com")


# -------------------------------------------------------------------------------- reports

def anomaly(entity, risk, *kinds, ips=("203.0.113.7",), campaign=None, start=0.0, own=False):
    return {"session_id": entity + "@x", "entity": entity, "own": own, "start": start, "campaign": campaign,
            "suppressed": None, "signals": [{"kind": k, "severity": 2} for k in kinds], "analysis": {"risk_score": risk},
            "features": {"source_ips": list(ips), "n_ips": len(ips), "no_ip": 0, "nets": ["203.0.113.0/24"]}}


def row(key, n=1, risk=5, ips=("203.0.113.7",)):
    return {"key": key, "anomalies": n, "messages": 1, "max_risk": risk, "source_ips": list(ips), "n_ips": len(ips),
            "no_ip": 0}


def report():
    return {"window": {"end": "2026-12-14T23:00:00Z"},
            "anomalies": [anomaly("snd:a@one.example", 9, "blocked_mail"),
                          anomaly("snd:b@0ne.example", 8, "lookalike_domain", start=1.0),
                          anomaly("snd:c@two.example", 5, "novel_source_net", campaign="K0001")],
            "senders": [row("a@one.example", risk=9), row("b@0ne.example", risk=8), row("c@two.example")],
            "domains": [row("one.example", risk=9), row("0ne.example", risk=8), row("two.example")],
            "networks": [row("203.0.113.0/24", 3, 9)],
            "campaigns": [{"id": "K0001", "kill_chain": {"full_chain": True}}, {"id": "K0002", "kill_chain": None}]}


def test_marks_hide_from_view_but_never_change_a_score():
    r = AL.apply(report(), entries("one.example # known\n"))
    assert [a["entity"] for a in r["anomalies"]] == ["snd:b@0ne.example", "snd:c@two.example", "snd:a@one.example"]
    a = r["anomalies"][-1]
    assert AL.suppressed(a) and a["analysis"]["risk_score"] == 9 and a["allowlisted"]["item"] == "one.example"
    assert r["allowlist"]["suppressed"] == {"anomalies": 1, "rows": 2}
    assert [x["key"] for x in r["senders"]][-1] == "a@one.example"


def test_conflicts_stay_in_view():
    r = AL.apply(report(), entries("0ne.example # typo\ntwo.example # partner\n"))
    assert {(c["entity"], c["reason"]) for c in r["allowlist"]["conflicts"]} == {
        ("snd:b@0ne.example", "lookalike_domain"), ("snd:c@two.example", "full_chain"),
        ("snd:c@two.example", "novel_source_net")}
    assert not any(AL.suppressed(a) for a in r["anomalies"])
    assert not any(AL.suppressed(x) for t in ("senders", "domains") for x in r[t])


def test_an_address_range_vouches_for_the_network_only():
    r = AL.apply(report(), entries("203.0.113.0/24 # our relay\n"))
    why = {a["entity"]: a["allowlisted"]["conflicts"] for a in r["anomalies"]}
    assert why == {"snd:a@one.example": [], "snd:b@0ne.example": ["lookalike_domain"], "snd:c@two.example": ["full_chain"]}
    assert r["networks"][0]["allowlisted"]["conflicts"] == ["full_chain", "lookalike_domain"]


def test_an_address_entry_does_not_hide_a_strong_signal():
    r = report()
    r["anomalies"][0]["signals"].append({"kind": "distributed_template", "severity": 3})
    why = {a["entity"]: a["allowlisted"]["conflicts"]
           for a in AL.apply(copy.deepcopy(r), entries("one.example\n"))["anomalies"] if "allowlisted" in a}
    assert why == {"snd:a@one.example": ["distributed_template"]}
    r["anomalies"][0]["own"] = True                     # an own mailbox is no mere claim
    assert AL.suppressed(AL.apply(copy.deepcopy(r), entries("a@one.example\n"))["anomalies"][-1])


def test_a_range_needs_every_message_to_come_from_it():
    m = AL.Matcher(entries("203.0.113.0/24\n"))
    assert m.entity("snd:a@one.example", ["203.0.113.7"], 1, 0)
    assert not m.entity("snd:a@one.example", ["203.0.113.7"], 1, 11)        # 11 messages without an address


def test_own_addresses_with_digits_can_be_listed():
    m = AL.Matcher(entries("u100234@contoso.com\n"))
    assert m.entity("snd:u100234@contoso.com") and not m.entity("snd:u100235@contoso.com")


def test_expired_entries_do_nothing_and_apply_is_reversible():
    plain = AL.apply(report(), None)
    r = AL.apply(copy.deepcopy(plain), entries("one.example expires=2026-12-13 # old\n"))
    assert r["allowlist"]["expired"] == 1 and "allowlisted" not in str(r["anomalies"])
    r = AL.apply(r, entries("one.example\n"))
    assert canonical(AL.apply(copy.deepcopy(r), entries("one.example\n"))) == canonical(r)
    assert canonical(AL.apply(r, [])) == canonical(plain)
