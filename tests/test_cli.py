"""The command line: exit codes, files, and output that is safe for a terminal."""
from __future__ import annotations

import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import DAY, HOUR, flat, mail
from exchangeprint import cli
from exchangeprint.cli import main, terminal_safe

ROOT = Path(__file__).resolve().parent.parent
STAFF = [f"user{i:02d}@contoso.com" for i in range(12)]
WORDS = ("budget", "roof", "travel", "audit", "summer", "parking")


def write(path, records):
    path.write_text("\n".join(map(json.dumps, records)) + "\n", encoding="utf-8")
    return str(path)


def ordinary(day):
    return flat(*(mail(day * DAY + 9 * HOUR + i * 600, f"pat{'abcdefghijkl'[i]}@fabrikam.com", r,
                       f"{WORDS[(i + day) % 6]} plan", ip="198.51.100.7") for i, r in enumerate(STAFF)))


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    d = tmp_path_factory.mktemp("cli")
    write(d / "base.jsonl", flat(*map(ordinary, range(6))))
    write(d / "quiet.jsonl", ordinary(6))
    write(d / "live.jsonl", ordinary(6) + flat(*(mail(
        6 * DAY + 11 * HOUR + i, "it@c0ntoso.com", r, "Your password expires \x1b[2J", ip="203.0.113.9")
        for i, r in enumerate(STAFF))))
    (d / "config.json").write_text('{"own_domains": ["contoso.com"]}')
    assert main(["baseline", str(d / "base.jsonl"), "--state", str(d / "state"), "--config", str(d / "config.json")]) == 0
    return d


def detect(world, name, *extra):
    return main(["detect", str(world / name), "--state", str(world / "state"), *extra])


def test_detect_exit_codes_and_report(world, tmp_path, capsys):
    assert detect(world, "quiet.jsonl") == cli.EXIT_OK
    assert detect(world, "live.jsonl", "--report", str(tmp_path / "r.json")) == cli.EXIT_FOUND
    out = capsys.readouterr().out
    assert "snd:it@c0ntoso.com" in out and "\x1b" not in out
    r = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert r["parse_stats"]["records"] == 24 and r["anomalies"]
    assert detect(world, "live.jsonl", "--min-risk", "11") == cli.EXIT_OK
    assert "below risk 11" in capsys.readouterr().out


def test_the_allow_list_changes_the_exit_code_only_without_a_conflict(world, tmp_path, capsys):
    (tmp_path / "a.txt").write_text("c0ntoso.com # a mistake\n")
    assert detect(world, "live.jsonl", "--allowlist", str(tmp_path / "a.txt")) == cli.EXIT_FOUND
    assert "shown because of: lookalike_domain" in capsys.readouterr().out
    (tmp_path / "bad.txt").write_text("not an item\n")
    assert detect(world, "live.jsonl", "--allowlist", str(tmp_path / "bad.txt")) == cli.EXIT_USAGE
    assert "bad.txt:1: token" in capsys.readouterr().err


def test_only_learn_saves_the_state(world, tmp_path):
    state = tmp_path / "s"
    assert main(["baseline", str(world / "base.jsonl"), "--state", str(state)]) == 0
    before = (state / "state.json.gz").read_bytes()
    args = ["detect", str(world / "quiet.jsonl"), "--state", str(state), "--outlier-threshold", "0.6"]
    main(args)
    assert (state / "state.json.gz").read_bytes() == before
    main(args + ["--learn"])
    after = json.loads(gzip.decompress((state / "state.json.gz").read_bytes()))
    assert (state / "state.json.gz").read_bytes() != before
    assert after["config"]["outlier_threshold"] == 0.7                 # the flag is for one run


def test_append_and_tune(world, tmp_path, capsys):
    s = str(tmp_path / "s")
    assert main(["baseline", str(world / "base.jsonl"), "--state", s, "--config", str(world / "config.json")]) == 0
    assert main(["baseline", str(world / "quiet.jsonl"), "--state", s, "--append"]) == 0
    assert "before)" in capsys.readouterr().out
    assert main(["tune", "--state", s, "--apply"]) == 0
    assert "and applied" in capsys.readouterr().out
    assert main(["baseline", "x", "--state", s, "--append", "--config", "y"]) == cli.EXIT_USAGE


def test_show(world, capsys):
    s = str(world / "state")
    assert main(["show", "--state", s]) == 0
    assert "own domains (configured): contoso.com" in capsys.readouterr().out
    assert main(["show", "--state", s, "--entity", "snd:pata@fabrikam.com"]) == 0
    assert "6 sessions with delivered mail" in capsys.readouterr().out
    assert main(["show", "--state", s, "--entity", "snd:nobody@x.example"]) == cli.EXIT_ERROR


@pytest.mark.parametrize("argv", [[], ["nonsense"], ["detect"], ["detect", "f", "--state", "s", "--min-risk", "-1"],
                                  ["detect", "f", "--state", "s", "--outlier-threshold", "2"],
                                  ["patterns", "explain", "no_such"], ["allowlist", "apply", "x.csv"]])
def test_usage_errors(argv, capsys):
    assert main(argv) == cli.EXIT_USAGE
    assert capsys.readouterr().err


def test_runtime_errors(world, tmp_path, capsys):
    assert main(["show", "--state", str(tmp_path / "none")]) == cli.EXIT_ERROR
    (tmp_path / "state.json.gz").write_bytes(b"not gzip")
    assert main(["show", "--state", str(tmp_path)]) == cli.EXIT_ERROR
    empty = write(tmp_path / "e.jsonl", [{"a": 1}])
    assert main(["baseline", empty, "--state", str(tmp_path / "x")]) == cli.EXIT_ERROR
    (tmp_path / "c.json").write_text('{"min_history": "x"}')
    assert main(["baseline", str(world / "base.jsonl"), "--state", str(tmp_path / "x"),
                 "--config", str(tmp_path / "c.json")]) == cli.EXIT_ERROR
    assert "min_history" in capsys.readouterr().err


def test_interrupt(monkeypatch):
    def stop(_args):
        raise KeyboardInterrupt
    monkeypatch.setitem(cli.COMMANDS, "macros", stop)
    assert main(["macros"]) == cli.EXIT_INTERRUPTED


def test_patterns_catalogue_and_macros(tmp_path, capsys):
    assert main(["patterns", "list"]) == 0
    assert "phishing_blast" in capsys.readouterr().out
    assert main(["patterns", "explain", "newsletter"]) == 0
    assert "needs: f established == 1" in capsys.readouterr().out
    assert main(["catalogue", "--out", str(tmp_path / "c.md")]) == 0
    assert (tmp_path / "c.md").read_text().startswith("# Detection catalogue")
    capsys.readouterr()
    assert main(["macros"]) == 0
    text = capsys.readouterr().out
    for name in ("index", "sourcetype", "base", "census", "rows"):
        assert f"[exchangeprint_{name}]" in text


def test_allowlist_commands(world, tmp_path, capsys):
    allow = tmp_path / "a.csv"
    allow.write_text("item,reason\nc0ntoso.com,x\n")
    assert main(["allowlist", "check", str(allow)]) == 0
    assert "1 entries, sha256" in capsys.readouterr().out
    detect(world, "live.jsonl", "--report", str(tmp_path / "r.json"))
    assert main(["allowlist", "apply", str(allow), "--report", str(tmp_path / "r.json"), "--out", str(tmp_path / "o.json")]) == 0
    assert json.loads((tmp_path / "o.json").read_text())["allowlist"]["active"] == 1
    assert "allowlist" not in json.loads((tmp_path / "r.json").read_text())
    assert main(["allowlist", "apply", str(allow), "--report", str(world / "config.json")]) == cli.EXIT_ERROR


def test_terminal_safe():
    assert terminal_safe("a\x1b[2J\u202eb\u009b\tc") == "a\\x1b[2J\\u202eb\\x9b\\x09c"
    assert terminal_safe("plain caf\u00e9\nline") == "plain caf\u00e9\nline"


def test_demo_data(tmp_path):
    out = tmp_path / "data"
    assert main(["demo", "--out", str(out), "--days", "3"]) == 0
    man = json.loads((out / "manifest.json").read_text())
    assert man["days"] == 3 and man["flow"] == {"learn": False, "tune_apply": True}
    for name, f in man["files"].items():
        data = (out / name).read_bytes()
        assert hashlib.sha256(data).hexdigest() == f["sha256"]
        lines = gzip.decompress(data).decode("utf-8").splitlines()
        assert lines[0].startswith("received,time,org,") and lines[-1].startswith("~end,")
        assert len(lines) == f["rows"] + 2
    from exchangeprint.jsonio import canonical, read_gz_json
    report = canonical(read_gz_json(out / man["report"]["file"]))
    assert hashlib.sha256(report.encode("utf-8")).hexdigest() == man["report"]["canonical_sha256"]
    assert main(["baseline", str(out / "baseline.csv.gz"), "--state", str(tmp_path / "s"),
                 "--config", str(out / man["config"])]) == 0


# --------------------------------------------------------- what the reviews found (each a bug once)

def test_a_cut_file_is_an_error_unless_accepted(world, tmp_path, capsys):
    text = json.dumps(ordinary(6), indent=1)
    (tmp_path / "cut.json").write_text(text[:-200])
    args = ["detect", str(tmp_path / "cut.json"), "--state", str(world / "state")]
    assert main(args) == cli.EXIT_ERROR
    assert "the export is incomplete" in capsys.readouterr().err
    assert main(args + ["--partial"]) == cli.EXIT_OK
    assert "truncated 1" in capsys.readouterr().err


def test_a_console_without_the_characters_changes_nothing(world, tmp_path):
    import os
    import subprocess
    import sys
    live = write(tmp_path / "l.jsonl", ordinary(6) + flat(*(mail(
        6 * DAY + 11 * HOUR + i, "it@c0ntoso.com", r, "Your password \u4f8b \u2713 expires", ip="203.0.113.9") for i, r in enumerate(STAFF))))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = subprocess.run([sys.executable, "-m", "exchangeprint", "detect", live, "--state", str(world / "state")], cwd=root,
                       env={**os.environ, "PYTHONIOENCODING": "cp1252"}, capture_output=True)
    assert p.returncode == cli.EXIT_FOUND, p.stderr


def test_damaged_files_give_one_line(world, tmp_path, capsys):
    good = (world / "state" / "state.json.gz").read_bytes()
    for name, data in (("cut", good[:-50]), ("junk", b"junk"), ("list", gzip.compress(b"[]")), ("deep", gzip.compress(b"[" * 200_000))):
        (tmp_path / f"{name}.gz").write_bytes(data)
        assert main(["show", "--state", str(tmp_path / f"{name}.gz")]) == cli.EXIT_ERROR
        assert capsys.readouterr().err.startswith("exchangeprint: error: ")
    (tmp_path / "in.jsonl.gz").write_bytes(gzip.compress((world / "live.jsonl").read_bytes())[:-20])
    assert main(["detect", str(tmp_path / "in.jsonl.gz"), "--state", str(world / "state")]) == cli.EXIT_ERROR
    (tmp_path / "deep.json").write_text('{"value":' + "[" * 100_000)
    assert main(["detect", str(tmp_path / "deep.json"), "--state", str(world / "state")]) == cli.EXIT_ERROR


def test_hidden_characters_are_shown_by_number():
    assert terminal_safe("a\u3164b\U000e0041c") == "a\\u3164b\\U000e0041c"


def test_the_exit_code_survives_a_reader_that_stops_early(world):
    """`detect ... | head`: 2 still means anomalies found, whether the pipe breaks in the middle or at the end."""
    for name, code in (("live.jsonl", cli.EXIT_FOUND), ("quiet.jsonl", cli.EXIT_OK)):
        p = subprocess.Popen([sys.executable, "-m", "exchangeprint", "detect", str(world / name), "--state", str(world / "state")],
                             cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p.stdout.close()
        assert (p.stderr.read(), p.wait(timeout=120)) == (b"", code), name


@pytest.mark.parametrize("option, value, wanted", [
    ("--outlier-threshold", "abc", "a number between 0 and 1"), ("--outlier-threshold", "7", "a number between 0 and 1"),
    ("--outlier-threshold", "nan", "a number between 0 and 1"), ("--min-risk", "x", "a whole number, 0 or more"),
    ("--min-risk", "-1", "a whole number, 0 or more")])
def test_a_bad_number_is_explained(world, option, value, wanted, capsys):
    assert detect(world, "quiet.jsonl", f"{option}={value}") == cli.EXIT_USAGE
    err = capsys.readouterr().err
    assert wanted in err and value in err and "_similarity" not in err and "_count" not in err
