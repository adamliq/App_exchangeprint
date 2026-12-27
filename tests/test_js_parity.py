"""JS parity (DESIGN.md sections 2 and 14): the browser engine (splunk/ui/src/engine) against the
Python engine on the same files.

Both run baseline, append, tune --apply, detect, detect --learn with an allow-list, and a detect on
the next day; `splunk/ui/tools/parity_dump.mjs` is the JavaScript side and describes the steps. The
canonical form (`jsonio.canonical`) of every report and state must be byte-identical. A failure
names the case, the step and the first JSON path that differs.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import random
import shutil
import subprocess
import zlib
from collections import Counter
from pathlib import Path

import pytest

from conftest import DAY, HOUR, MIN, flat, mail
from exchangeprint import cli, engine, jsexport, parser, synth, target
from exchangeprint.config import Config
from exchangeprint.jsonio import canonical, write_gz_json

ROOT = Path(__file__).resolve().parent.parent
UI = ROOT / "splunk" / "ui"
DUMP = UI / "tools" / "parity_dump.mjs"
GENERATED = UI / "src" / "engine" / "generated"
DEMO = ROOT / "docs" / "demo" / "data"
NODE = shutil.which("node")


def _node_ok() -> bool:
    try:
        v = subprocess.run([NODE, "--version"], capture_output=True, text=True, timeout=30).stdout
        return int(v.strip().lstrip("v").split(".")[0]) >= 22
    except (OSError, TypeError, ValueError, subprocess.SubprocessError):
        return False


needs_node = pytest.mark.skipif(not _node_ok(), reason="node 22 or later is needed for the JS engine")

ALLOW = [{"item": "fabrikam.example", "reason": "partner"}, {"item": "198.18.0.0/16", "expires": "2026-12-31"},
         {"item": "jane.doe@contoso.com", "reason": "\u00e9", "expires": "2020-01-01"}, {"item": "203.0.113.0/24"},
         {"item": "c0ntoso.example"}, {"item": "tailspin.example"}, {"item": "2001:db8::/32"}]


# ------------------------------------------------------------------------------ comparing

def first_diff(a, b, path: str = "$") -> str | None:
    """The JSON path of the first difference between two parsed documents; None when equal."""
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return f"{path}.{k}: only in {'Python' if k in a else 'JS'}"
            if d := first_diff(a[k], b[k], f"{path}.{k}"):
                return d
        return None
    if isinstance(a, list) and isinstance(b, list):
        for i, (x, y) in enumerate(zip(a, b)):
            name = f" {x['session_id']}" if isinstance(x, dict) and "session_id" in x else ""
            if d := first_diff(x, y, f"{path}[{i}{name}]"):
                return d
        return None if len(a) == len(b) else f"{path}: {len(a)} items in Python, {len(b)} in JS"
    if type(a) is type(b) and a == b:
        return None
    return f"{path}: Python {json.dumps(a)[:200]}, JS {json.dumps(b)[:200]}"


def assert_same(py: str, js: str, what: str) -> None:
    if py != js:
        try:
            where = first_diff(json.loads(py), json.loads(js))
        except ValueError:
            where = f"Python {py[:300]!r}, JS {js[:300]!r}"
        pytest.fail(f"{what}: first difference at {where or 'the text itself (equal when parsed)'}")


def _read(files, cfg) -> tuple[list, Counter]:
    """Rows as `index.js` (and the command line) reads them: cut-off or empty input is refused."""
    stats: Counter = Counter()
    rows = parser.read_rows(files, cfg, stats)
    if stats["truncated"]:
        raise ValueError(f"{stats['truncated']} JSON file(s) end in the middle: the export is incomplete. Export again")
    if not rows:
        raise ValueError("no message trace rows in the input")
    return rows, stats


def _text(state) -> str:
    return json.dumps(state.to_json(), sort_keys=True)


def target_report(files, state, t: dict, baseline: bool, allow) -> str:
    """One targeted run, as index.js detectTarget."""
    about = target.Target.parse(t["ips"], t.get("window"), bool(t.get("prefiltered")))
    stats: Counter = Counter()
    rows = parser.read_rows(files, state.cfg, stats, about)
    return canonical(engine.detect(rows, state, allow=allow, stats=stats, target=about, baseline=baseline))


def run_python(case: dict) -> dict[str, str]:
    """The steps of parity_dump.mjs, by the Python engine."""
    got: dict[str, str] = {}

    def detect(files, state, **kw) -> str:
        rows, stats = _read(files, state.cfg)
        return canonical(engine.detect(rows, state, stats=stats, **kw))
    try:
        if case.get("state"):
            state = engine.State.from_json(json.loads(Path(case["state"]).read_text(encoding="utf-8")))
        else:
            cfg = Config.from_dict(case["config"])
            state = engine.build_baseline(_read(case["baseline"], cfg)[0], cfg)
            got["state"] = canonical(json.loads(_text(state)))
            if case.get("append"):
                engine.build_baseline(_read(case["append"], cfg)[0], cfg, state)
                got["append"] = canonical(json.loads(_text(state)))
            got["tune"] = canonical(engine.tune(state, True))
            got["tuned"] = _text(state)
        got["report"] = detect(case["live"], state)
        for name, t in case.get("targets", {}).items():
            cold = Config.from_dict({**state.cfg.to_dict(), "own_domains": case["config"].get("own_domains", [])})
            for kind, st, base in (("target", state, True), ("cold", engine.State(cold), False)):
                try:
                    got[f"{kind}:{name}"] = target_report(t.get("live", case["live"]), st, t, base, case.get("allow"))
                except (target.TargetError, target.NoTargetMail) as e:
                    got[f"{kind}:{name}"] = f"ERR {e}"
        got["learned"] = detect(case["live"], state, learn=True, allow=case.get("allow"))
        got["after"] = _text(state)
        if case.get("next"):
            got["next"] = detect(case["next"], engine.State.from_json(json.loads(got["after"])))
    except ValueError as e:
        got["error"] = f"ERR {e}"
    return got


def run_js(cases: list[dict], out: Path) -> subprocess.Popen:
    out.mkdir(parents=True, exist_ok=True)
    (out / "cases.json").write_text(json.dumps(cases, default=str), encoding="utf-8")
    return subprocess.Popen([NODE, str(DUMP), str(out / "cases.json"), str(out)], cwd=UI,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def compare(cases: list[dict], out: Path) -> dict[str, dict]:
    """Every case through both engines (Node works while Python does); returns Python's results."""
    node = run_js(cases, out)
    try:
        results = {c["name"]: run_python(c) for c in cases}
    finally:
        _, err = node.communicate(timeout=1800)
    assert node.returncode == 0, f"parity_dump failed:\n{err[-4000:]}"
    for name, py in results.items():
        js = json.loads((out / f"{name}.json").read_text(encoding="utf-8"))
        for step, text in py.items():
            if step not in js:
                pytest.fail(f"{name}, {step}: Python went on, JS stopped with {js.get('error')}")
            other = js[step]
            if step in ("tuned", "after"):           # as written: 1.0 in one file is 1 in the other
                text, other = canonical(json.loads(text)), canonical(json.loads(other))
            assert_same(text, other, f"{name}, {step}")
        assert set(js) == set(py), f"{name}: JS went on where Python stopped with {py.get('error')}"
    return results


def assert_whole(py: dict[str, str], *steps: str) -> dict:
    """The case ran to its end and found something; returns the parsed report."""
    assert "error" not in py and set(steps) <= set(py), py.get("error")
    report = json.loads(py["report"])
    assert report["sessions"] and report["anomalies"]
    return report


# -------------------------------------------------------------------------------- the data

def _records(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def _ndjson(path: Path, records, ascii_only: bool = False) -> Path:
    path.write_text("".join(json.dumps(r, ensure_ascii=ascii_only) + "\n" for r in records), encoding="utf-8")
    return path


def _next_day(records) -> list[dict]:
    """The live day again, a day later, as other messages."""
    return [{**r, "Received": r["Received"].replace("2026-12-14", "2026-12-15"),
             "MessageTraceId": f"n{r.get('MessageTraceId')}"} for r in records]


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    """world(seed, days) -> a synthetic organisation on disk, with the live day once more as 'next'."""
    made: dict[tuple[int, int], dict] = {}

    def get(seed: int, days: int = 10) -> dict:
        if (seed, days) not in made:
            d = tmp_path_factory.mktemp(f"seed{seed}d{days}")
            paths = synth.generate(d, seed, days)
            made[seed, days] = {
                "baseline": [paths["baseline"]], "live": [paths["live"]],
                "next": [_ndjson(d / "next.jsonl", _next_day(_records(paths["live"])))],
                "config": json.loads(paths["config"].read_text(encoding="utf-8")), "allow": ALLOW}
        return made[seed, days]
    return get


# ------------------------------------------------------------------------- generated files

def test_generated_files_are_current(tmp_path):
    for fresh in jsexport.write(tmp_path):
        have = (GENERATED / fresh.name).read_text(encoding="utf-8")
        assert fresh.read_text(encoding="utf-8") == have, (
            f"generated/{fresh.name} is stale: run python -m exchangeprint.jsexport --out {GENERATED.relative_to(ROOT)}")


# ------------------------------------------------------------------- whole runs, both engines

@needs_node
@pytest.mark.parametrize("seed", [3, 7, 11, 42])
def test_seed(world, tmp_path, seed):
    """Baseline, tune --apply, detect, detect --learn with an allow-list, the next day."""
    py = compare([{"name": f"seed{seed}", **world(seed)}], tmp_path)[f"seed{seed}"]
    report = assert_whole(py, "state", "tune", "tuned", "learned", "after", "next")
    assert report["campaigns"] and json.loads(py["learned"])["allowlist"]


@needs_node
def test_short_baseline_and_variants(world, tmp_path):
    """Three days of baseline: the defaults (own domains inferred), hashed subjects, other
    thresholds, networks in the lists, and a baseline that arrives in two parts."""
    w = world(7, 3)
    parts = [[], []]
    for r in _records(w["baseline"][0]):
        parts[r["Received"] >= "2026-12-12"].append(r)
    early, late = (_ndjson(tmp_path / f"{n}.jsonl", p) for n, p in zip(("early", "late"), parts))
    known = sorted({r["SenderAddress"] for r in _records(w["baseline"][0])
                    if r["SenderAddress"] and not r["SenderAddress"].endswith("contoso.com") and "@" in r["SenderAddress"]})
    odd = {"outlier_threshold": 0.8, "cluster_threshold": 0.8, "cluster_min_entities": 2, "min_history": 1,
           "warmup_days": 0, "profile_set_cap": 20, "idle_gap": 900, "profile_ttl_days": 2, "tune_max_queries": 101,
           "known_senders": ["198.51.100.0/24", "litware.example"], "threat_senders": ["2001:db8::/32", "203.0.113.0/25"]}
    cases = [{**w, "name": "own-config"}, {**w, "name": "inferred", "config": {}},
             {**w, "name": "own-domains", "config": {"own_domains": ["contoso.com"]}},
             {**w, "name": "no-subjects", "config": {**w["config"], "subject_mode": "none"}},
             {**w, "name": "threat-list", "config": {**w["config"], "threat_senders": known}},
             {**w, "name": "odd-config", "config": {**w["config"], **odd}},
             {**w, "name": "append", "baseline": [early], "append": [late]}]
    results = compare(cases, tmp_path / "out")
    reports = {name: assert_whole(py, "after", "next") for name, py in results.items()}
    assert "append" in results["append"]
    assert reports["inferred"]["own_domains"]["source"] == "inferred"
    listed = [x for x in reports["threat-list"]["results"] if "threat_list" in x["signals"]]
    assert len(listed) > 50 and all("PATTERN" in x["types"] for x in listed)
    assert len({canonical(r["anomalies"]) for r in reports.values()}) >= 4      # the settings do something


@needs_node
def test_input_shapes(world, tmp_path):
    """The Graph shape (a document per page), the app's own CSV (gzip, with its sentinel row), and
    a JSON array of Splunk exports. The shape changes no finding."""
    w = world(3, 5)
    config = w["config"]
    shapes: dict[str, dict] = {"graph": {}, "csv": {}, "export": {}}
    for part in ("baseline", "live"):
        records = _records(w[part][0])
        graph = [synth.to_graph(r) for r in records]
        pages = []
        for i in range(0, len(graph), 5000):
            pages.append(tmp_path / f"{part}{i}.json")
            pages[-1].write_text(json.dumps({"@odata.context": "x", "value": graph[i:i + 5000]}, ensure_ascii=False,
                                            indent=1 if i else None), encoding="utf-8")
        shapes["graph"][part] = pages
        shapes["csv"][part] = [tmp_path / f"{part}.csv.gz"]
        shapes["csv"][part][0].write_bytes(cli._csv_gz(records))
        shapes["export"][part] = [tmp_path / f"{part}.export.json"]
        shapes["export"][part][0].write_text(json.dumps(
            [{"preview": False, "result": {"_raw": json.dumps(r), "_time": r["Received"]}} for r in records]), encoding="utf-8")
    results = compare([{"name": k, "config": config, **files} for k, files in shapes.items()], tmp_path / "out")
    plain = json.loads(run_python({"config": config, "baseline": w["baseline"], "live": w["live"]})["report"])
    for name, py in results.items():
        report = assert_whole(py, "after")
        assert [a["session_id"] for a in report["anomalies"]] == [a["session_id"] for a in plain["anomalies"]], name


@needs_node
def test_states_cross_over(world, tmp_path):
    """A state that one engine wrote gives the same results in the other, byte for byte as written."""
    w = world(11, 3)
    base = compare([{"name": "own", **w}], tmp_path / "out")["own"]
    js = json.loads((tmp_path / "out" / "own.json").read_text(encoding="utf-8"))
    steps = ("report", "learned", "next")
    # Python's state (as `State.save` writes it) read by JS
    write_gz_json(tmp_path / "py.json.gz", json.loads(base["tuned"]))
    node = run_js([{"name": "from-python", **w, "state": tmp_path / "py.json.gz"}], tmp_path / "out")
    _, err = node.communicate(timeout=600)
    assert node.returncode == 0, err
    got = json.loads((tmp_path / "out" / "from-python.json").read_text(encoding="utf-8"))
    # JS's state read by Python
    (tmp_path / "js.json").write_text(js["tuned"], encoding="utf-8")
    back = run_python({**w, "state": tmp_path / "js.json"})
    for step in steps:
        assert_same(base[step], got[step], f"Python's state in JS, {step}")
        assert_same(back[step], js[step], f"JS's state in Python, {step}")


@needs_node
def test_demo_digest(tmp_path):
    """The browser demo checks this digest (docs/demo/data/manifest.json)."""
    if not (DEMO / "manifest.json").exists():
        pytest.skip("no demo data: python -m exchangeprint demo --out docs/demo/data")
    man = json.loads((DEMO / "manifest.json").read_text(encoding="utf-8"))
    py = compare([{"name": "demo", "config": json.loads((DEMO / man["config"]).read_text(encoding="utf-8")),
                   "baseline": [DEMO / f for f in man["baseline"]], "live": [DEMO / f for f in man["live"]]}], tmp_path)["demo"]
    assert hashlib.sha256(py["report"].encode("utf-8")).hexdigest() == man["report"]["canonical_sha256"], (
        "docs/demo/data is older than the engine: python -m exchangeprint demo --out docs/demo/data")


# ------------------------------------------------------------------------------ odd input

LONG = "9" * 5000
SUBJECTS = [
    "\u00dcn\u00efc\u00f6d\u00e9 Rechnung \U0001f600 4711", "\u202eEvil\u200b pass\u00adword", "", "  ", "null", "RE: AW: Fwd: invoice 1.234,50 EUR",
    "\ufb01nance update", "=SUM(A1)", "__proto__", "constructor", "\u0130stanbul verify your account",
    "\u00df STRASSE gift card", "\uffee \U0001f600 order", "V\u0435rify your p\u0430ssword 12", "\u0663\u0664\u0665 payment \U0001d7d9\U0001d7da",
    "\U0001f468\u200d\U0001f469\u200d\U0001f467 family \U0001f1ec\U0001f1e7 news", "a\u0301 e\u0301 \u1e9b\u0323 \u212b", "\u2028line\u2029 sep\u0085x",
    "\ud83d lone", "tab\tand\r\nnew line", 'quote " and, comma', "x" * 3000, "\U000e0041\U000e0042 tag invoice", "\u0391\u03a3 \u03c3\u03c2 \u03a3",
    "https://evil.example/a?b=1 user@mail.example 550e8400-e29b-41d4-a716-446655440000", 12345, 1.0, 1e300, None, True, ["a", "b"], {"a": 1}]
SENDERS = [
    "", "<>", "__proto__@evil.example", "constructor", "toString@gmail.com", "bounce+a=b.com@list.example",
    "SRS0=ab=cd=orig.example=bob@contoso.com", "x+SRS=h=t=orig.example=amy@fwd.example", "prvs=1234abcd=bob@fabrikam.example",
    "admin@c\u043entoso.com", "it-support@xn--cntoso-wxa.com", "it@xn--.com", "it@xn--\u00e9.example", "a@paypa1.com", "a@rnicrosoft.com",
    "\uffeez@x.example", "\U0001f600@x.example", "\uff41\uff42@contoso.com", "news-123456@bulk.example", "MicrosoftExchange329e71ec88ae4615bbc36ab6ce41109e@contoso.com",
    "\"odd name\"@x.example", "a@b@c.example", "@x.example", "a@", "a@[192.0.2.1]", "o'neil@co.uk", "\u0130@\u0130.example", "a" * 500 + "@x.example", 7, None, ["x@y.example"]]
ADDRESSES = [
    "", "2001:db8::1", "2001:DB8:0:0::1", "2a01:111:f400::5", "::ffff:203.0.113.9", "::", "::1", "fe80::1%3", "10.0.0.4", "40.92.1.1",
    "bad", "203.0.113.9:25", "[2001:db8::9]", "198.51.100.7", "198.051.100.007", "256.1.1.1", "1.2.3", "0.0.0.0", "255.255.255.255",
    "203.0.113.\u0663", "1::2::3", "64:ff9b::1.2.3.4", 3221225985, 1.5, None]
SIZES = [0, None, "12 KB", 50_000_000, 3.7, -5, "x", "1e5", "0012", 10 ** 15, 10 ** 15 - 1, 2 ** 53 + 1, 10 ** 400, 1e308, 1e15, "999999999999999", "9" * 40,
         "\u0663", True, [5, 6], 5.0, "7.9"]
TIMES = ["2026-12-14T08:00:00", "2026-12-14 08:00:00.1234567Z", "2026-12-14T08:00:00.5+05:30", "2026-12-13T23:59:60", "2026-02-30T00:00:00", "1969-12-31T23:59:59",
         "9999-12-31T23:59:59.999999Z", "0001-01-01T00:00:00", "1797235200", "1797235200.9999999", 1797235200, 1797235200.25, 1e18, "", None, "yesterday", "2026-12-14T08:00:00-23:59"]
STATUSES = ["Delivered", "Failed", "FilteredAsSpam", "Quarantined", "Expanded", "Resolved", "Pending", "GettingStatus", "getting status", "None", "Recalled", "Weird", "", None, 3, "DEL\u0130VERED"]
IDS = ["", None, "ABC", "\u00c9\U0001f600" * 60, 12345678901234567890, 1.0, "x" * 400, "a|b", "a\nb"]
ODD = {"Subject": SUBJECTS, "SenderAddress": SENDERS, "RecipientAddress": SENDERS + ["u@gmail.com", "bob@contoso.com, amy@contoso.com"], "FromIP": ADDRESSES, "ToIP": ADDRESSES,
       "Size": SIZES, "Received": TIMES, "Status": STATUSES, "MessageTraceId": IDS, "MessageId": IDS, "Organization": IDS}
JUNK = ["{bad json", "[]", "{}", "[[[[[[[[[[1]]]]]]]]]]", "null", "5", '"text"', '{"result": {}}', '{"result": []}', '{"value": []}', '{"_raw": "{\\"a\\": 1"}',
        '{"_raw": "{}", "_time": 1797235200}', '{"Received": NaN, "RecipientAddress": Infinity}', '{"Size": ' + LONG + ', "RecipientAddress": "a@contoso.com"}',
        '{"a": "\\ud800", "Received": "2026-12-14T09:00:00", "RecipientAddress": "\\ud800@contoso.com"}', "\ufeff{}", '{"received": "~end"}', '{"a": 1} trailing',
        '{"Received": "2026-12-14T09:00:00", "received": "x", "RECIPIENTADDRESS": "a@contoso.com", "__proto__": {"x": 1}}', "[" * 400 + "]" * 400, "\x00", "\u00a0"]


def _damage(rng: random.Random, records, share: float) -> list[dict]:
    out = []
    for r in records:
        r = dict(r)
        if rng.random() < share:
            for k in rng.sample(sorted(ODD), rng.choice((1, 1, 1, 2, 4))):
                r[k] = rng.choice(ODD[k])
            if rng.random() < 0.1:
                del r[rng.choice(sorted(r))]
            if rng.random() < 0.1:
                out.append(dict(r))
        out.append(r)
    return out


def _csv(records) -> str:
    """CSV with quoted line ends, short rows and extra cells."""
    text = io.StringIO()
    w = csv.writer(text, lineterminator="\r\n")
    keys = sorted({k for r in records for k in r})
    w.writerow(keys)
    for i, r in enumerate(records):
        cells = ["" if r.get(k) is None else r.get(k) for k in keys]
        w.writerow(cells[:-2] if i % 97 == 5 else cells + ["more"] if i % 89 == 3 else cells)
    return text.getvalue()


def _shaped(rng: random.Random, d: Path, name: str, records, junk: bool) -> list[Path]:
    """The records as one or two files in a random shape."""
    def nd(rs) -> str:
        lines = [json.dumps(r, ensure_ascii=rng.random() < 0.5) for r in rs]
        if junk:
            for x in rng.sample(JUNK, 8):
                lines.insert(rng.randint(1, max(1, len(lines))), x)
        return rng.choice(("\n", "\r\n", "\n\n")).join(lines)
    shape = rng.choice(("ndjson", "ndjson", "array", "csv", "mixed"))
    half = len(records) // 2
    texts = {"ndjson": lambda: [nd(records)], "array": lambda: [json.dumps(records, indent=rng.choice((None, 1)))],
             "csv": lambda: [_csv(records)], "mixed": lambda: [_csv(records[:half]), nd(records[half:])]}[shape]()
    out = []
    for i, t in enumerate(texts):
        out.append(d / f"{name}{i}.txt")
        out[-1].write_bytes(t.encode("utf-8", "replace" if rng.random() < 0.5 else "surrogatepass"))
    return out


CONFIGS = {"subject_mode": ["none"], "outlier_threshold": [0.5, 0.95], "cluster_threshold": [0.7, 0.8], "cluster_min_entities": [2],
           "min_history": [1], "warmup_days": [0, 5], "profile_set_cap": [2, 20], "idle_gap": [300], "profile_ttl_days": [3], "cluster_max_nn": [0.5],
           "pattern_flag_score": [0.3], "fanout_inbound": [3], "burst_messages": [5], "forward_min": [1], "distributed_domains": [2], "bomb_messages": [10],
           "known_senders": [["fabrikam.example", "198.18.0.0/16"]], "threat_senders": [["gmail.com", "2001:db8::/32", "news-123456@bulk.example"]],
           "vips": [["jane.doe", "constructor"]], "protected_domains": [["paypal.com", "x\u00e4mple.example"]]}


def fuzz_cases(d: Path, records: dict[str, list[dict]], seed: int, n: int) -> list[dict]:
    """`n` small worlds of damaged rows: a sample of the senders, odd values, random shapes and settings."""
    rng = random.Random(seed)
    cases = []
    for i in range(n):
        share, damage, salt = rng.choice((0.03, 0.1)), rng.choice((0.02, 0.2, 0.7)), rng.random()

        def pick(rs):
            return [r for r in rs if zlib.crc32(f"{r['SenderAddress']}{salt}".encode()) % 1000 < share * 1000]
        base, live = (_damage(rng, pick(records[k]), damage) for k in ("baseline", "live"))
        if rng.random() < 0.3:
            rng.shuffle(base), rng.shuffle(live)
        cut, folder = len(base) * 2 // 3, d / f"w{seed}-{i}"
        folder.mkdir(parents=True)
        config = {k: rng.choice(v) for k, v in CONFIGS.items() if rng.random() < 0.2}
        if rng.random() < 0.6:
            config["own_domains"] = ["contoso.com"]
        later = _next_day([r for r in live if isinstance(r.get("Received"), str)])
        cases.append({"name": folder.name, "raw": True, "config": config, "allow": ALLOW,
                      **{k: _shaped(rng, folder, k, rs, rng.random() < 0.5) for k, rs in
                         (("baseline", base[:cut]), ("append", base[cut:]), ("live", live), ("next", later))}})
    return cases


@needs_node
def test_odd_and_hostile_rows(world, tmp_path):
    w = world(3, 3)
    records = {k: _records(w[k][0]) for k in ("baseline", "live")}
    results = compare(fuzz_cases(tmp_path, records, 1, 24), tmp_path / "out")
    whole = [r for r in results.values() if "next" in r]
    assert len(whole) >= 16, {k: r.get("error") for k, r in results.items()}
    found = [json.loads(r["report"]) for r in whole]
    assert sum(len(r["anomalies"]) for r in found) > 50
    assert all(any(r["parse_stats"][k] for r in found) for k in ("bad_json", "bad_record", "no_time", "no_recipient", "unknown_status", "duplicates"))


@needs_node
def test_more_addresses_than_a_counter_keeps(tmp_path):
    """Senders with over 256 source addresses, recipients and subjects, and a threat list of networks."""
    def day(d: str) -> list[dict]:
        out = []
        for i in range(700):
            row = {"Received": f"2026-12-{d}T08:{i // 60:02d}:{i % 60:02d}", "Status": "Delivered", "Size": 1000 + i}
            out.append({**row, "MessageTraceId": f"{d}n{i}", "SenderAddress": "news@mailer.example", "RecipientAddress": f"u{i % 400}@contoso.com",
                        "Subject": "offer " + "".join(chr(97 + int(c)) for c in str(i % 350)), "FromIP": f"198.18.{i % 350 >> 7}.{1 + i % 350 % 128}"})
            out.append({**row, "MessageTraceId": f"{d}o{i}", "SenderAddress": "box@contoso.com", "RecipientAddress": f"c{i % 500}@d{i % 300}.example",
                        "Subject": "statement", "FromIP": ""})
        for k in range(12):
            out.append({"MessageTraceId": f"{d}q{k}", "Received": f"2026-12-{d}T{k + 10}:30:00", "Status": "Delivered", "Size": 9,
                        "SenderAddress": f"p{k}@partner.example", "RecipientAddress": "amy@contoso.com", "Subject": "notes", "FromIP": "198.19.0.1"})
        return out
    listed = {**day("14")[0], "MessageTraceId": "z", "FromIP": "203.0.113.200"}
    files = {"baseline": [_ndjson(tmp_path / "b.jsonl", day("10") + day("11"))], "live": [_ndjson(tmp_path / "l.jsonl", day("14") + [listed])]}
    config = {"own_domains": ["contoso.com"], "threat_senders": ["203.0.113.0/24"]}
    py = compare([{"name": "big", "config": config, **files}], tmp_path / "out")["big"]
    a = next(x for x in assert_whole(py, "after")["anomalies"] if x["entity"] == "snd:news@mailer.example")
    assert a["features"]["n_ips"] == 351 and "threat_list" in {s["kind"] for s in a["signals"]}


@needs_node
def test_threat_ips(tmp_path):
    """The address table where it is hard: shared services, one sender on several addresses, listed
    addresses of own, null and Microsoft-hosted senders, floods, no address, and more quiet
    addresses than are listed."""
    def day(d: int, extra=()) -> list[dict]:
        t = d * DAY
        out = flat(*(mail(t + 8 * HOUR + i * 300, f"pat{'abcdefghijkl'[i]}@fabrikam.example", f"u{i}@contoso.com", f"plan {'abcdefghijkl'[(i + d) % 12]} notes",
                          ip="198.51.100.20", tid=f"{d}-p{i}") for i in range(12)),
                   *(mail(t + 9 * HOUR + i * 300, f"u{i}@contoso.com", f"u{(i + d) % 12}@contoso.com", f"talk {'abcdefghijkl'[(i + d) % 12]}",
                          ip="192.0.2.10", tid=f"{d}-o{i}") for i in range(12)),
                   *(mail(t + HOUR + i * 120, f"team{'abcdefghijkl'[i % 12]}@litware.example", f"u{i % 12}@contoso.com", f"list {'abcdefghijkl'[(i + d) % 12]} digest",
                          ip=f"198.18.{i % 250}.{1 + i // 250}", tid=f"{d}-q{i}") for i in range(620)))
        return out + list(extra)
    lure = "Action required: your password expires"
    shared, listed = "203.0.113.50", "192.0.2.99"
    extra = flat(
        *(mail(8 * DAY + 10 * HOUR + i * 60, f"news@shop{'abcdefg'[i]}.example", "u1@contoso.com", f"offers {'abcdefg'[i]}", ip=shared, tid=f"s{i}") for i in range(7)),
        *(mail(8 * DAY + 11 * HOUR + i * 60, "desk@c0ntoso.com", f"u{i}@contoso.com", lure, "Quarantined" if i == 1 else "Delivered",
               ip=shared if i % 2 else f"203.0.114.{i + 1}", tid=f"l{i}") for i in range(10)),
        *(mail(8 * DAY + 12 * HOUR + i, "u3@contoso.com", [f"u{i}@contoso.com", f"x{i}@far{i}.example"], lure, ip="203.0.113.140", tid=f"h{i}") for i in range(12)),
        mail(8 * DAY + 13 * HOUR, "u4@contoso.com", "u5@contoso.com", "talk x", ip=listed, tid="own"), mail(8 * DAY + 13 * HOUR, "<>", "u5@contoso.com", "Undeliverable: x", ip="2001:db8:9::1", tid="null"),
        mail(8 * DAY + 13 * HOUR, "kim@fifth.example", "u5@contoso.com", "hello there", ip="40.92.18.55", tid="ms"), mail(8 * DAY + 13 * HOUR, "jo@sixth.example", "u5@contoso.com", lure, ip="", tid="none"),
        mail(8 * DAY + 13 * HOUR, "jo@sixth.example", "u6@contoso.com", lure, ip="10.0.0.9", tid="private"), mail(8 * DAY + 14 * HOUR, "pata@fabrikam.example", "u6@contoso.com", "New bank details for payment", ip="203.0.115.4", tid="v"))
    config = {"own_domains": ["contoso.com"], "threat_senders": ["::ffff:192.0.2.99", "2001:db8:9::/48", "40.92.18.55:25", "198.18.0.2", "[198.18.1.1]", "[2001:db8:a::]/48", "::ffff:198.18.2.0/120"]}
    allow = [{"item": "203.0.113.0/24"}, {"item": "2001:db8:9::/48"}, {"item": "fabrikam.example"}]
    py = compare([{"name": "ips", "config": config, "allow": allow, "baseline": [_ndjson(tmp_path / "b.jsonl", flat(*map(day, range(8))))],
                   "live": [_ndjson(tmp_path / "l.jsonl", day(8, extra))]}], tmp_path / "out")["ips"]
    r, marked = assert_whole(py, "after"), json.loads(py["learned"])
    got, t = {x["key"]: x for x in r["ips"]}, r["ip_totals"]
    assert (got[shared]["shared"], got[shared]["finding_messages"], got[shared]["messages"]) == ("domains", 5, 12)
    assert {k for k, x in got.items() if x["threat_list"] == "address"} == {listed, "2001:db8:9::1", "40.92.18.55", "198.18.0.2",
                                                                               "198.18.1.1", "198.18.2.1", "198.18.2.2", "198.18.2.3"}
    assert all(x["anomalies"] for x in got.values() if x["threat_list"])
    assert got["203.0.113.140"]["own_messages"] == 12 and got["203.0.115.4"]["anomalies"] and not got["198.51.100.20"]["anomalies"]
    assert t["rest"]["ips"] > 100 and t["excluded"]["inbound_no_ip"] == t["excluded"]["inbound_private"] == 1
    assert next(x for x in marked["ips"] if x["key"] == "2001:db8:9::1")["allowlisted"]["conflicts"] == ["threat_list"]


# ------------------------------------------------------------------- targeted runs (section 16)

def _busiest(records, n: int) -> list[str]:
    return [ip for ip, _ in Counter(r["FromIP"] for r in records if r.get("FromIP")).most_common(n)]


@needs_node
def test_targeted_runs(world, tmp_path):
    """Attackers, shared and own addresses, ranges, windows and errors; with a baseline and without. The rows
    that Splunk has filtered give the report of the full input but for the account of what was left out."""
    w = world(7)
    recs = _records(w["live"][0])
    rows = parser.read_rows(w["live"], Config(), Counter())
    ips = sorted({r.ip for r in rows if r.ip})
    asked = {f"a{i}": {"ips": [ip]} for i, ip in enumerate(_busiest(recs, 8) + ips[5::97])}
    noon = sum(max(r.ts for r in rows) if up else min(r.ts for r in rows) for up in (0, 1)) / 2
    asked |= {"range": {"ips": ["198.18.0.0/16", "203.0.113.0/24"]}, "v6": {"ips": ["2001:db8::/48"]},
              "window": {"ips": ["198.19.0.0/16"], "window": [noon - 7200, noon + 7200.5]},
              "nothing": {"ips": ["192.88.99.1"]}, "bad": {"ips": ["203.0.113.0/8", "x y"]}}
    for name in ("a0", "range", "window"):
        t = target.Target.parse(asked[name]["ips"], asked[name].get("window"))
        some = [r for r in recs if t.contains(parser.norm_ip(r.get("FromIP") or ""))]
        asked[f"{name}_splunk"] = {**asked[name], "prefiltered": True, "live": [_ndjson(tmp_path / f"{name}.jsonl", some)]}
    py = compare([{"name": "t", **{k: w[k] for k in ("baseline", "live", "config", "allow")}, "targets": asked},
                  {"name": "inferred", **{k: w[k] for k in ("baseline", "live")}, "config": {}, "targets": asked}], tmp_path / "out")
    for case in py.values():
        assert "error" not in case
        got = {k: json.loads(v) if v[:1] == "{" else v for k, v in case.items() if k[:5] in ("targe", "cold:")}
        assert got["target:nothing"].startswith("ERR no message trace rows with this source address (192.88.99.1/32) in the input 2026-12-1")
        assert got["cold:bad"].startswith("ERR invalid target: 203.0.113.0/8: too broad")
        assert sum(isinstance(v, dict) and bool(v["anomalies"]) for v in got.values()) > 12
        for kind in ("target", "cold"):
            for name in ("a0", "range", "window"):
                a, b = got[f"{kind}:{name}"], got[f"{kind}:{name}_splunk"]
                x, y = a["target"].pop("input"), b["target"].pop("input")
                assert a == b and x["records"] > 0 and y["records"] is y["no_ip"] is y["window"] is None


@needs_node
def test_targeted_runs_of_ten_days(tmp_path):
    """A subject repeated for days, a large send, a burst, addresses without mail, and rows that cannot be used."""
    bad, own = "203.0.113.77", [f"user{i:02d}@contoso.com" for i in range(12)]
    base = flat(*(mail(d * DAY + i, s, "buyer@fabrikam.com", "Order list", ip="198.51.100.9") for d in range(6) for i, s in enumerate(own)))
    live = flat(*(mail(8 * DAY + d * DAY + i * MIN, f"a@s{i}.example", own[i], "Your password expires today",
                       "FilteredAsSpam" if i == d else "Delivered", ip=bad) for d in range(10) for i in range(12)),
                *(mail(8 * DAY + i * MIN, own[0], "x@gmail.com", "Photos", ip=bad, size=30_000_000) for i in range(6)),
                *(mail(8 * DAY + i, own[1], [f"x{i}@d{i}.example" for i in range(60)], "Shared document", "FilteredAsSpam", ip=bad) for i in range(3)),
                [{**r, "Received": "never"} for r in mail(8 * DAY, "a@evil.example", own[:2], ip="203.0.113.99")])
    py = compare([{"name": "days", "config": {"own_domains": ["contoso.com"]}, "baseline": [_ndjson(tmp_path / "b.jsonl", base)],
                   "live": [_ndjson(tmp_path / "l.jsonl", live)],
                   "targets": {"attack": {"ips": [bad, "192.88.99.1"]}, "unusable": {"ips": ["203.0.113.99"]}}}], tmp_path / "out")["days"]
    for kind in ("target", "cold"):
        r = json.loads(py[f"{kind}:attack"])
        assert r["target"]["without_rows"] == ["192.88.99.1/32"] and r["ips"][0]["verdict"] == "likely_malicious"
        assert py[f"{kind}:unusable"].startswith("ERR 2 message trace rows with this source address (203.0.113.99/32) in the input")
    assert "a large amount of data sent outside" in py["cold:attack"] and "a large amount" not in py["target:attack"]


THEMED = [*synth.SIGN_IN_WORDINGS, "Your invoice is overdue", "Invoice due, please pay", "New bank details", "Payment returned", "Overdue balance, final reminder",
          "Your parcel waits", "Parcel at the depot", "Shipment held", "New voicemail", "Shared document for you"]
PLAIN = [*synth.OUTREACH_WORDINGS, *synth.HEADLINES, "請求書の確認をお願いします", "パスワードの有効期限が切れます", "\U00020000\U00020001\U00020002 請求", "รหัสผ่านหมดอายุวันนี้",
         "Ihr Konto läuft ab", "ab", "", "12", "佐藤様、確認", "鈴木様、確認"]


def _lure_groups(seed: int) -> list[dict]:
    """Groups of senders that share domains, networks and mailboxes at random, are blocked at random and change wording."""
    rng = random.Random(seed)
    boxes = [f"{a}.{b}@contoso.com" for a in synth.FIRST[:9] for b in synth.LAST[:3]]
    out: list[dict] = []
    for g in range(26):
        themed, start, fix = rng.random() < 0.8, rng.uniform(8, 9.5) * DAY, rng.random() < 0.2
        texts, to = rng.sample(THEMED if themed else PLAIN, rng.randint(1, 10)), rng.sample(boxes, rng.randint(3, 10))
        doms = [f"g{g}{x}.example" for x in "abc"] + ["gmail.com"]
        for r in range(rng.randint(1, 6)):
            who = f"{rng.choice(('info', 'desk', 'bo.li'))}@{rng.choice(doms)}"
            ip = rng.choice((f"203.0.113.{g * 9 + r % 3}", f"198.18.{g}.{r}", f"198.18.{g}.9", "198.18.200.4", "40.92.1.1", ""))
            blocked = rng.choice((0, 0, 0.3, 1, 1))
            for i in range(rng.randint(1, 12)):
                text = rng.choice(texts).format(to[i % len(to)].split(".")[0].title())
                rcpts = [(x, rng.choice(("Quarantined", "FilteredAsSpam")) if rng.random() < blocked else rng.choice(("Delivered",) * 9 + ("Failed",)))
                         for x in ([to[i % len(to)]] if rng.random() < 0.9 else to[:7])]
                out += mail(start + r * rng.choice((0.1, 1, 9)) * HOUR + i * rng.choice((1, 40, 700)), who, rcpts,
                            rng.choice(("", "", "RE: ")) + ("Reminder: " if fix else "") + text, ip=ip, size=rng.randrange(5000, 90000))
    return out + mail(8.4 * DAY, boxes[0], "desk@g3a.example", "Question", ip="192.0.2.9")


def _long_runs() -> list[dict]:
    """A long blocked wave before the change, a dozen rounds, one whose mail only failed, and one whose
    subjects use up the comparisons."""
    rng = random.Random(5)
    boxes = [f"{a}.{b}@contoso.com" for a in synth.FIRST[:20] for b in synth.LAST[:10]]
    out: list[dict] = []

    def wave(start: float, who: str, ip: str, texts, status: str, step: float, to=boxes) -> None:
        for i, text in enumerate(texts):
            out.extend(mail(start + i * step, who, to[i % len(to)], text, status, ip=ip))
    wave(8.3 * DAY, "bill@long.example", "203.0.113.10", ["Overdue invoice, final reminder"] * 420, "Quarantined", 15, boxes[:100])
    wave(8.5 * DAY, "pay@long.example", "203.0.113.11", ["Your invoice is overdue", "New bank details", "Payment returned"] * 60, "Delivered", 15, boxes[:100])
    for i in range(12):
        status = {8: "Failed", 11: "Delivered"}.get(i, "Quarantined")
        wave(8.3 * DAY + i * HOUR, f"desk@{'abcdefghijkl'[i]}try.example", f"198.18.7.{i + 1}", [f"{THEMED[i]} {'abcdefghijkl'[i] * 4}"] * 5, status, 60, boxes[:5])
    letters = "abcdefghijklmnopqrstuvwxyz"
    texts = [" ".join(["invoice", *("".join(rng.choices(letters, k=6)) for _ in range(5))]) for _ in range(500)]
    wave(8.3 * DAY, "x@many.example", "198.51.100.90", texts, "Quarantined", 20, boxes[100:])
    wave(8.6 * DAY, "y@many.example", "198.51.100.90", ["Your invoice is overdue"] * 9, "Delivered", 20, boxes[100:])
    return out


@needs_node
def test_varied_and_changing_wording(tmp_path):
    """Section 17, whole and targeted runs, and a state of version 0.1.1."""
    base = _ndjson(tmp_path / "base.jsonl", flat(*(mail(d * DAY + 9 * HOUR + i, f"pat{i}@fabrikam.example", f"alice.{synth.LAST[i]}@contoso.com", f"Plan {i}", ip="198.51.100.7")
                                                   for d in range(1, 8) for i in range(6))))
    config = {"own_domains": ["contoso.com"]}
    cases = []
    for seed in range(8):
        live = _ndjson(tmp_path / f"live{seed}.jsonl", _lure_groups(seed), ascii_only=seed % 2 == 0)
        change = {1: {"varied_wordings": 3, "varied_recipients": 2, "adapt_blocked": 1}, 2: {"varied_share": 0.2}, 3: {"subject_mode": "none"}}.get(seed, {})
        cases.append({"name": f"groups{seed}", "config": {**config, **change}, "baseline": [base], "live": [live],
                      "targets": {"nets": {"ips": "203.0.113.0/24"}, "host": {"ips": "198.18.200.4"}}})
    cases.append({"name": "long", "config": config, "baseline": [base], "live": [_ndjson(tmp_path / "long.jsonl", _long_runs())]})
    old = ROOT / "tests" / "fixtures" / "state_0.1.1.json.gz"
    cases.append({"name": "state-0.1.1", "config": config, "state": tmp_path / "old.json", "live": [tmp_path / "live0.jsonl"]})
    (tmp_path / "old.json").write_bytes(gzip.decompress(old.read_bytes()))
    got = compare(cases, tmp_path)
    marks: Counter = Counter()
    for name, py in got.items():
        report = assert_whole(py)
        for text in [py["report"], *(v for k, v in py.items() if k.startswith(("target:", "cold:")) and not v.startswith("ERR"))]:
            marks.update(k for a in json.loads(text)["anomalies"] for k in a["marks"])
        if name == "groups3":
            assert not any({"varied", "adapted"} & set(a["marks"]) for a in report["anomalies"])
    long = {a["entity"]: a["marks"]["adapted"] for a in json.loads(got["long"]["report"])["anomalies"] if "adapted" in a["marks"]}
    assert (long["snd:pay@long.example"]["blocked_before"], long["snd:pay@long.example"]["delivered_after"]) == (420, 180)
    assert long["snd:desk@ltry.example"]["n_rounds"] == 12 and long["snd:desk@ltry.example"]["rounds"][-1]["adapted"]
    assert long["snd:y@many.example"]["compared"] < long["snd:y@many.example"]["messages"] == 509
    assert marks["varied"] >= 10 and marks["adapted"] >= 10, marks
