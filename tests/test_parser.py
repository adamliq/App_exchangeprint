import csv
import gzip
import io
import json
import random
from collections import Counter

import pytest

from conftest import mail
from exchangeprint import jsonio, parser
from exchangeprint.config import Config

CFG = Config()

SAMPLE = {
    "Organization": "contoso.onmicrosoft.com",
    "MessageId": "<spam-campaign-88721@malicious-domain.ru>",
    "Received": "2025-12-22T03:47:09.887312",
    "SenderAddress": "Security-Alert@paypal-secure-login.com",
    "RecipientAddress": "Finance@contoso.com",
    "Subject": "URGENT: Your account has been locked \u2013 verify now",
    "Status": "FilteredAsSpam", "ToIP": None, "FromIP": "185.220.101.45", "Size": 8743,
    "MessageTraceId": "9C8B7A6D-5e4f-3a2b-1c0d-9e8f7a6b5c4d", "Index": 4512,
    "StartDate": "2025-12-22T03:30:00Z", "EndDate": "2025-12-22T04:00:00Z"}
GRAPH = {
    "id": "9c8b7a6d-5e4f-3a2b-1c0d-9e8f7a6b5c4d", "senderAddress": "security-alert@paypal-secure-login.com",
    "recipientAddress": "finance@contoso.com", "messageId": SAMPLE["MessageId"],
    "receivedDateTime": "2025-12-22T03:47:09.887312Z", "subject": SAMPLE["Subject"], "size": 8743,
    "fromIP": "185.220.101.45", "toIP": "", "status": "filteredAsSpam"}


def parse(rec, cfg=CFG):
    stats = Counter()
    return parser.parse_record(rec, cfg, stats), stats


def read(text):
    stats = Counter()
    return parser.rows_from_text(text, CFG, stats), stats


def test_sample_record():
    r, stats = parse(SAMPLE)
    assert r.key == "9c8b7a6d-5e4f-3a2b-1c0d-9e8f7a6b5c4d"
    assert (r.sender, r.recipient) == ("security-alert@paypal-secure-login.com", "finance@contoso.com")
    assert r.ts == 1766375229.887312
    assert (r.status, r.size, r.ip, r.to_ip) == ("spam", 8743, "185.220.101.45", "")
    assert r.tpl == "urgent your account has been locked verify now"
    assert r.lures == ("credential", "urgency")
    assert stats == {"records": 1}


def test_graph_shape_is_the_same_row():
    a, b = parse(SAMPLE)[0], parse(GRAPH)[0]
    assert a.org == "contoso.onmicrosoft.com" and b.org == ""
    assert {f: getattr(a, f) for f in a.__slots__ if f != "org"} == \
           {f: getattr(b, f) for f in b.__slots__ if f != "org"}


@pytest.mark.parametrize("raw,status", [
    ("Delivered", "delivered"), ("Failed", "failed"), ("FilteredAsSpam", "spam"),
    ("Quarantined", "quarantined"), ("Expanded", "expanded"), ("Resolved", "resolved"),
    ("Pending", "pending"), ("GettingStatus", "getting_status"), ("None", "none"), (None, "none"),
    ("recalled", "recalled"), ("unknownFutureValue", "other"), ("delivered", "delivered")])
def test_status(raw, status):
    r, stats = parse({**SAMPLE, "Status": raw})
    assert r.status == status
    assert stats["unknown_status"] == (status == "other")


@pytest.mark.parametrize("text,ts", [
    ("2025-12-20T14:22:18", 1766240538.0), ("2025-12-20T14:22:18Z", 1766240538.0),
    ("2025-12-20 14:22:18.421", 1766240538.421), ("2025-12-20T14:22:18.4215679Z", 1766240538.421567),
    ("2025-12-20T15:22:18+01:00", 1766240538.0), ("2025-12-20T09:22:18.000-0500", 1766240538.0),
    ("1766240538.421", 1766240538.421), ("2024-02-29T00:00:00", 1709164800.0),
    ("2025-02-29T00:00:00", None), ("0001-01-01T00:00:00Z", None), ("2025-13-01T00:00:00", None),
    ("yesterday", None), ("", None), ("2025-12-20", None)])
def test_parse_time(text, ts):
    assert parser.parse_time(text) == ts


def test_time_falls_back_to_index_time():
    r, _ = parse({**SAMPLE, "Received": None, "_time": 1766375229.5})
    assert r.ts == 1766375229.5
    r, stats = parse({**SAMPLE, "Received": "-"})
    assert r is None and stats["no_time"] == 1


def test_bad_records_are_counted_not_raised():
    for rec, why in ((None, "bad_record"), (7, "bad_record"), ([], "bad_record"), ({}, "bad_record"),
                     ({"a": 1}, "bad_record"), ({**SAMPLE, "RecipientAddress": ""}, "no_recipient")):
        r, stats = parse(rec)
        assert r is None and stats == {"records": 1, why: 1}
    odd = {**SAMPLE, "Size": "12 KB", "FromIP": "not an ip", "Subject": {"x": 1}, "SenderAddress": ["a@b.test"]}
    r, _ = parse(odd)
    assert (r.size, r.ip, r.subject, r.sender) == (0, "", "", "a@b.test")
    for size, want in (("33584", 33584), (33584.0, 33584), (-1, 0), (float("nan"), 0), (True, 0), ("1e9", 0)):
        assert parse({**SAMPLE, "Size": size})[0].size == want
    assert parse({**SAMPLE, "Subject": "bad \ud800 surrogate"})[0].subject == "bad \ufffd surrogate"


def test_senders():
    def s(raw):
        return parser.read_sender(raw)
    for raw in ("<>", "", "Postmaster@contoso.com", "MAILER-DAEMON@x.test",
                "MicrosoftExchange329e71ec88ae4615bbc36ab6ce41109e@contoso.onmicrosoft.com"):
        assert s(raw)[:2] == ("", True), raw
    assert s("prvs=0123ab4567=Bob@x.test")[0] == "bob@x.test"
    assert s("john.work+SRS=44ldt=IX=fabrikam.com=bob@contoso.com") == (
        "bob@fabrikam.com", False, True, "contoso.com", "john.work@contoso.com")
    assert s("SRS0=HHH=TT=example.org=alice@fwd.test") == ("alice@example.org", False, True, "fwd.test", "")
    assert s("SRS1=GG=one.test==HHH=TT=example.org=alice@two.test")[0] == "alice@example.org"
    assert s("bounces+SRS=44ldt=IX@contoso.com") == ("", True, True, "contoso.com", "")
    assert s("  <\uff21lice@X.Test> ")[0] == "alice@x.test"


@pytest.mark.parametrize("raw,key", [
    ("bounce-9f8e7d6c5b4a@news.test", "bounce-#@news.test"),
    ("bounces+1234567-ab12-bob=contoso.com@em.test", "bounces+#@em.test"),
    ("ticket4711@help.test", "ticket#@help.test"), ("jane.doe@x.test", "jane.doe@x.test"),
    ("decade@x.test", "decade@x.test"), ("team24@x.test", "team24@x.test"),
    ("john198012@gmail.com", "john198012@gmail.com")])
def test_sender_key(raw, key):
    assert parse({**SAMPLE, "SenderAddress": raw})[0].sender_key == key


@pytest.mark.parametrize("raw,tpl", [
    ("RE: Fwd: [EXTERNAL] Q4 Report", "# report"), ("AW: WG: Rechnung 4711", "rechnung #"),
    ("Invoice #INV-2025-88421 \u2013 Payment Required", "invoice # payment required"),
    ("Order 12 34 56 shipped!", "order # shipped"), ("Hi bob@contoso.com, see www.x.test/a", "hi @ see ~"),
    ("https://evil.test/x now", "~ now"), ("p\u200bass\u00adword   reset", "password reset"),
    ("\uff30\uff41\uff59\uff50\uff41\uff4c", "paypal"), ("\u202eUrgent\u202c", "urgent"),
    ("\U0001f525 Sale", "\U0001f525 sale"), ("report: draft", "report draft"), ("", ""), ("???", ""),
    ("don't wait", "don t wait"), ("\u0420\u0430\u0445\u0443\u043d\u043e\u043a", "\u0440\u0430\u0445\u0443\u043d\u043e\u043a")])
def test_subject_template(raw, tpl):
    assert parser.subject_template(raw) == tpl


def test_subject_flags_and_caps():
    s = parser.read_subject("Re[2]: FW: plan")
    assert (s.reply, s.forward, s.tpl) == (True, True, "plan")
    assert not parser.read_subject("Regarding the plan").reply
    assert len(parser.subject_template("abc " * 5000)) <= 80
    assert len(parser.redact_subject("abc " * 5000)) <= 120


@pytest.mark.parametrize("subject,found", [
    ("Your password expires today", ["credential"]), ("Invoice overdue - act now", ["payment", "urgency"]),
    ("Direct deposit change", ["payroll"]), ("Gift cards needed ASAP", ["giftcard", "urgency"]),
    ("You have a new voicemail", ["document"]), ("Your parcel is waiting", ["delivery"]),
    ("Passwordless future", []), ("Weekly standup", []), ("W-2 forms", ["payroll"])])
def test_lures(subject, found):
    assert parser.lures(subject) == found


def test_redaction():
    red = parser.redact_subject("Fwd: Card 4111111111111111 for bob@x.test\r\nBcc: tok " + "A1" * 15 + " PIN 123")
    assert red == "Fwd: Card # for @ Bcc: tok \u2026 PIN 123"
    s = parser.read_subject("Your password expires", "none")
    assert s.redacted == "" and s.tpl.startswith("~h") and "password" not in s.tpl
    assert parser.tpl_words(s.tpl) == 3 == parser.tpl_words("your password expires")
    assert s.lures == ("credential",)


def test_dedupe_prefers_the_final_status_whatever_the_order():
    recs = flat = []
    for st in ("GettingStatus", "Pending", "Delivered", "Delivered"):
        flat = flat + mail(60, "a@x.test", "b@contoso.com", status=st, tid="t1")
    recs = flat + mail(61, "a@x.test", "b@contoso.com", status="Pending", tid="t2")
    seen = set()
    for seed in range(6):
        random.Random(seed).shuffle(recs)
        rows, stats = read("\n".join(json.dumps(r) for r in recs))
        assert [r.status for r in rows] == ["delivered", "pending"]
        seen.add(json.dumps(stats, sort_keys=True))
    assert len(seen) == 1
    assert (stats["duplicates"], stats["status_upgraded"], stats["rows"]) == (3, 1, 2)


def test_identity_ignores_index_and_query_window():
    again = {**SAMPLE, "Index": 1, "StartDate": "2025-12-22T00:00:00Z", "EndDate": None}
    rows, stats = read(json.dumps([SAMPLE, again]))
    assert len(rows) == 1 and stats["duplicates"] == 1


def test_missing_trace_id_uses_the_message_id():
    recs = [{**SAMPLE, "MessageTraceId": None, "RecipientAddress": f"{x}@contoso.com"} for x in "ab"]
    rows, _ = read(json.dumps(recs))
    assert len(rows) == 2 and rows[0].key == rows[1].key and "malicious-domain" in rows[0].key


def test_input_shapes(tmp_path):
    recs = mail(0, "a@x.test", ["b@contoso.com", "c@contoso.com"], subject='He said "hi", twice')
    out = io.StringIO()
    w = csv.DictWriter(out, list(recs[0]))
    w.writeheader()
    w.writerows(recs)
    lines = "\n".join(json.dumps(r) for r in recs)
    shapes = {
        "nd.jsonl": lines, "bom.json": "\ufeff" + lines, "array.json": json.dumps(recs, indent=2),
        "page.json": json.dumps({"@odata.context": "x", "value": recs}, indent=1),
        "oneline.json": json.dumps({"value": recs}),
        "splunk.json": "\n".join(json.dumps({"preview": False, "result": r}) for r in recs),
        "raw.json": "\n".join(json.dumps({"result": {"_time": "x", "_raw": json.dumps(r)}}) for r in recs),
        "results.json": json.dumps({"results": recs}), "export.csv": out.getvalue(),
        "raw.csv": "_time,_raw\n" + "\n".join('x,"' + json.dumps(r).replace('"', '""') + '"' for r in recs)}
    want = read(lines)[0]
    assert len(want) == 2
    for name, text in shapes.items():
        assert read(text)[0] == want, name
        (tmp_path / name).write_text(text, encoding="utf-8")
        stats = Counter()
        assert parser.read_rows([tmp_path / name], CFG, stats) == want, name
        assert stats["records"] == 2 and not stats["bad_json"], name
    with gzip.open(tmp_path / "nd.jsonl.gz", "wt") as fp:
        fp.write(lines)
    stats = Counter()
    assert parser.read_rows([tmp_path], CFG, stats) == want           # a directory, .gz included
    assert stats["records"] == 2 * (len(shapes) + 1)


def test_app_csv_columns_and_sentinel():
    text = ("received,time,org,messageid,traceid,sender,recipient,subject,status,fromip,toip,size\n"
            "2025-12-22T03:47:09,1766375229,contoso.onmicrosoft.com,<m>,T1,a@x.test,b@contoso.com,Hi,"
            "Delivered,198.51.100.7,,12\n~end,,,,,,,,,,,\n")
    rows, stats = read(text)
    assert len(rows) == 1 and stats["records"] == 1
    assert (rows[0].key, rows[0].ip, rows[0].size) == ("t1", "198.51.100.7", 12)


def test_splunk_multivalue_is_one_value():
    r, _ = parse({**SAMPLE, "Status": ["Delivered", "Delivered"], "RecipientAddress": "b@x.test\nb@x.test"})
    assert (r.status, r.recipient) == ("delivered", "b@x.test")


def test_broken_lines_are_counted():
    good = json.dumps(SAMPLE)
    rows, stats = read(good + "\n{broken\n\n" + good.replace("9C8B", "AAAA"))
    assert len(rows) == 2 and stats["bad_json"] == 1
    rows, stats = read("{broken\n" + good)
    assert len(rows) == 1 and stats["bad_json"] == 1
    assert read("")[0] == [] and read("[]")[0] == []
    assert read("[" * 100_000)[0] == []
    rows, _ = read(json.dumps([SAMPLE, SAMPLE])[:-40])                 # truncated array
    assert len(rows) == 1


def test_iter_array_across_blocks():
    items = [{"s": 'a"]},{[\\' * i, "n": [i, {"x": []}]} for i in range(30)]
    text = (" " + json.dumps(items, indent=1)).encode()
    for block in (1, 7, 64, 1 << 20):
        got = [json.loads(x) for x in jsonio.iter_array(io.BytesIO(text), block)]
        assert got == items


def test_canonical_and_state_file(tmp_path):
    assert jsonio.canonical({"b": 1.0, "a": [2, 0.1, True, None, "\u00e9"]}) == '{"a":[2,0.1,true,null,"\u00e9"],"b":1}'
    p = tmp_path / "s.json.gz"
    jsonio.write_gz_json(p, {"x": 1})
    first = p.read_bytes()
    jsonio.write_gz_json(p, {"x": 1})
    assert p.read_bytes() == first and jsonio.read_gz_json(p) == {"x": 1}
    p.write_bytes(b"junk")
    with pytest.raises(ValueError):
        jsonio.read_gz_json(p)
