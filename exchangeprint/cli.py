"""Command line (DESIGN.md section 11).

Exit codes: 0 success (detect: nothing to look at), 1 error, 2 detect found an anomaly that is
neither suppressed nor hidden by the allow-list, 64 usage error, 130 interrupted.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, jsonio
from .lexicons import INVISIBLE
from .progress import Progress, stderr

EXIT_OK, EXIT_ERROR, EXIT_FOUND, EXIT_USAGE, EXIT_INTERRUPTED = 0, 1, 2, 64, 130
TOP_ANOMALIES = 20
TOP_IPS = 10
_UNPRINTABLE = re.compile(f"[\\x00-\\x09\\x0b-\\x1f\\x7f-\\x9f\u2028\u2029{INVISIBLE}]")


class UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse exits with 2 on a usage error; here 2 means 'anomalies found'."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        raise UsageError(f"{self.prog}: error: {message}")


# --------------------------------------------------------------------------------- output

def terminal_safe(s: str) -> str:
    """`s` with control and invisible characters (ESC, C1, bidi overrides) shown by number: subjects
    and addresses are written by the sender, and a raw ESC would drive the analyst's terminal."""
    def shown(m) -> str:
        c = ord(m.group())
        return f"\\x{c:02x}" if c < 0x100 else f"\\u{c:04x}" if c < 0x10000 else f"\\U{c:08x}"
    return _UNPRINTABLE.sub(shown, s)


def _say(text: str = "", err: bool = False) -> None:
    print(terminal_safe(text), file=sys.stderr if err else sys.stdout)


def _progress(op: str) -> Progress:
    return stderr(op) if sys.stderr.isatty() else Progress()


def _when(ts: float) -> str:
    return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d %H:%M")


# ------------------------------------------------------------------------------ arguments

def _count(s: str) -> int:
    n = int(s) if re.fullmatch(r"\s*[0-9]+\s*", s) else -1
    if n < 0:
        raise argparse.ArgumentTypeError(f"must be a whole number, 0 or more, not {s!r}")
    return n


def _similarity(s: str) -> float:
    try:
        x = float(s)
    except ValueError:
        x = -1.0
    if not 0 <= x <= 1:
        raise argparse.ArgumentTypeError(f"must be a number between 0 and 1, not {s!r}")
    return x


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="exchangeprint",
                 description="Behaviour fingerprints for Exchange Online message traces.")
    ap.add_argument("--version", action="version", version=f"exchangeprint {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    def command(name: str, text: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, help=text, description=text)

    def with_state(p) -> None:
        p.add_argument("--state", required=True, metavar="DIR", help="where the state is kept")

    p = command("synth", "Write the synthetic organisation: baseline, live day, config, expectations")
    p.add_argument("--out", required=True, metavar="DIR")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--days", type=_count, default=10)

    p = command("baseline", "Learn a baseline from message trace files (JSON, JSON lines or CSV; .gz too)")
    p.add_argument("files", nargs="+", metavar="FILE")
    with_state(p)
    p.add_argument("--partial", action="store_true", help="accept a JSON file that ends too early")
    p.add_argument("--append", action="store_true", help="extend the baseline that is there")
    p.add_argument("--config", metavar="FILE", help="JSON object of settings (not with --append)")

    p = command("tune", "Suggest an outlier threshold from the baseline itself")
    with_state(p)
    p.add_argument("--apply", action="store_true", help="store it")

    p = command("detect", "Compare a live window with the baseline")
    p.add_argument("files", nargs="+", metavar="FILE")
    p.add_argument("--state", metavar="DIR", help="where the state is kept (needed unless --no-baseline)")
    p.add_argument("--target-ip", action="append", default=[], metavar="A", help="only the mail that came from this source "
                   "address or range (FromIP); may be repeated, or several with commas")
    p.add_argument("--no-baseline", action="store_true", help="with --target-ip: compare with nothing")
    p.add_argument("--config", metavar="FILE", help="with --no-baseline: JSON object of settings")
    p.add_argument("--partial", action="store_true", help="accept a JSON file that ends too early")
    p.add_argument("--report", metavar="FILE", help="write the full report as JSON")
    p.add_argument("--learn", action="store_true", help="add the unflagged sessions to the baseline")
    p.add_argument("--min-risk", type=_count, default=0, metavar="N", help="list and count only this risk or more")
    p.add_argument("--allowlist", action="append", default=[], metavar="FILE", help="may be repeated")
    p.add_argument("--outlier-threshold", type=_similarity, metavar="X", help="for this run only")

    p = command("show", "What the state holds")
    with_state(p)
    p.add_argument("--entity", metavar="E", help="for example snd:jane.doe@contoso.com")

    p = command("patterns", "The pattern library")
    p.add_argument("action", choices=("list", "explain"))
    p.add_argument("id", nargs="?", help="explain: one pattern (default: all)")

    p = command("catalogue", "The behaviour catalogue as Markdown")
    p.add_argument("--out", metavar="FILE")

    p = command("allowlist", "Check allow-list files, or apply them to a report")
    p.add_argument("action", choices=("check", "apply"))
    p.add_argument("files", nargs="+", metavar="FILE")
    p.add_argument("--report", metavar="FILE", help="apply: the report to change")
    p.add_argument("--out", metavar="FILE", help="apply: where to write it (default: the same file)")

    p = command("demo", "Write the data of the browser demo")
    p.add_argument("--out", required=True, metavar="DIR")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--days", type=_count, default=10)

    command("macros", "Print the search macros of the Splunk app (macros.conf)")
    return ap


# ------------------------------------------------------------------------------- commands

def cmd_synth(args) -> int:
    from .synth import generate
    for name, path in generate(args.out, args.seed, args.days).items():
        _say(f"{name}: {path}")
    return EXIT_OK


def _read_config(path: str | None):
    from .config import Config
    if not path:
        return Config()
    return Config.from_dict(jsonio.loads(Path(path).read_bytes()))


SKIPPED = ("bad_json", "bad_record", "truncated", "no_time", "bad_time", "no_recipient")


def _read_rows(files, cfg, prog: Progress, partial: bool = False, target=None):
    from .parser import read_rows
    stats: Counter = Counter()
    prog.step("read")
    rows = read_rows(files, cfg, stats, target)
    if stats["truncated"] and not partial:
        raise ValueError(f"{stats['truncated']} JSON file(s) end in the middle: the export is incomplete. "
                         "Export again, or give --partial to use the records before the break")
    skipped = {k: stats[k] for k in SKIPPED if stats[k]}
    if skipped:
        _say("skipped records: " + ", ".join(f"{k} {n}" for k, n in skipped.items()), err=True)
    if not rows and not target:
        raise ValueError(f"no message trace rows in {', '.join(map(str, files))}")
    return rows, stats


def cmd_baseline(args) -> int:
    from . import engine
    if args.append and args.config:
        raise UsageError("baseline: --append keeps the stored settings; do not give --config")
    prog = _progress("baseline")
    state = engine.State.load(args.state) if args.append else None
    cfg = state.cfg if state else _read_config(args.config)
    rows, _ = _read_rows(args.files, cfg, prog, args.partial)
    before = len(state.store) if state else 0
    state = engine.build_baseline(rows, cfg, state, prog)
    path = state.save(args.state)
    own = state.own_domains
    _say(f"{len(rows)} rows, {len(state.store)} sessions" + (f" ({before} before)" if before else "")
         + f", {_when(state.window[0])} to {_when(state.window[1])} UTC")
    _say(f"own domains ({own['source']}): {', '.join(own['domains']) or 'none'}")
    _say(f"state: {path}")
    return EXIT_OK


def cmd_tune(args) -> int:
    from . import engine
    state = engine.State.load(args.state)
    t = engine.tune(state, args.apply, _progress("tune"))
    if args.apply:
        state.save(args.state)
    _say(f"{t['queries']} of {t['sessions']} baseline sessions against the others: "
         + ", ".join(f"{k} {v:.4f}" for k, v in t["percentiles"].items()))
    _say(f"outlier threshold: {t['current']} now, {t['suggested']} suggested"
         + (" and applied" if args.apply else ""))
    if t["limited"]:
        _say(f"the scores alone would give a value outside {engine.TUNE_FLOOR} to {engine.TUNE_CEILING}")
    return EXIT_OK


def _allow_entries(paths) -> list[dict]:
    from .allowlist import AllowlistError, load
    try:
        entries, warnings = load(paths)
    except AllowlistError as e:
        raise UsageError("allow-list not applied:\n  " + "\n  ".join(e.lines)) from None
    for w in warnings:
        _say(f"warning: {w}", err=True)
    return entries


def _target(args):
    """The Target of --target-ip, or None; what does not go together is a usage error."""
    from .target import MESSAGES, Target, TargetError, split_items
    if not args.target_ip:
        if args.no_baseline:
            raise UsageError("detect: --no-baseline needs --target-ip")
    elif args.learn:
        raise UsageError("detect: a targeted run never learns; do not give --learn with --target-ip")
    if args.no_baseline and args.state:
        raise UsageError("detect: --no-baseline reads no state; do not give --state")
    if not args.no_baseline and not args.state:
        raise UsageError("detect: --state is required (only --target-ip with --no-baseline goes without)")
    if args.config and not args.no_baseline:
        raise UsageError("detect: the settings are those of the state; --config goes with --no-baseline")
    if not args.target_ip:
        return None
    try:
        return Target.parse([x for v in args.target_ip for x in split_items(v)])
    except TargetError as e:
        raise UsageError("detect: --target-ip:\n  " + "\n  ".join(
            (f"{x['item'][:80]}: " if x["item"] else "") + MESSAGES[x["code"]] for x in e.errors)) from None


def cmd_detect(args) -> int:
    from . import engine
    target = _target(args)
    allow = _allow_entries(args.allowlist)
    prog = _progress("detect")
    state = engine.State(_read_config(args.config)) if args.no_baseline else engine.State.load(args.state)
    stored = state.cfg.outlier_threshold
    if args.outlier_threshold is not None:
        state.cfg.outlier_threshold = args.outlier_threshold
    rows, stats = _read_rows(args.files, state.cfg, prog, args.partial, target)
    report = engine.detect(rows, state, args.learn, allow, stats=stats, progress=prog, target=target,
                           baseline=not args.no_baseline)
    if args.report:
        jsonio.write_pretty(args.report, report)
    if args.learn:
        state.cfg.outlier_threshold = stored
        state.save(args.state)
    code = EXIT_FOUND if _alerts(report, args.min_risk) else EXIT_OK
    try:
        print_report(report, args.min_risk)
        sys.stdout.flush()
    except BrokenPipeError:                  # `detect | head`: the finding stands
        _no_stdout()
    return code


def _alerts(report: dict, min_risk: int) -> list[dict]:
    from .allowlist import suppressed
    return [a for a in report["anomalies"] if not a["suppressed"] and not suppressed(a)
            and a["analysis"]["risk_score"] >= min_risk]


def print_report(r: dict, min_risk: int = 0) -> None:
    """The report in short, for a terminal."""
    w = r["window"]
    if r.get("target"):
        _print_target(r)
    _say(f"{w['start']} to {w['end']}: {r['rows']} rows, {r['messages']} messages, {r['sessions']} sessions; "
         + (f"baseline {r['baseline']['sessions']} sessions in {r['baseline']['days']} days" if r["baseline"] else "no baseline"))
    alerts = _alerts(r, min_risk)
    hidden = len(_alerts(r, 0)) - len(alerts)
    quiet = len(r["anomalies"]) - len(alerts) - hidden
    _say(f"{len(alerts)} anomalies" + (f", {hidden} below risk {min_risk}" if hidden else "")
         + (f", {quiet} suppressed or allow-listed" if quiet else ""))
    for a in alerts[:TOP_ANOMALIES]:
        an = a["analysis"]
        _say()
        _say(f"[{an['risk_score']:>2}] {an['verdict'].replace('_', ' ')}  {a['entity']}  "
             f"{_when(a['start'])} UTC  {'+'.join(a['types'])}")
        _say(f"     {an['summary']}")
        if a.get("allowlisted"):
            _say(f"     on the allow-list ({a['allowlisted']['item']}), shown because of: "
                 + ", ".join(a["allowlisted"]["conflicts"]))
        _say(f"     next: {an['recommended_actions'][0]}")
    if len(alerts) > TOP_ANOMALIES:
        _say(f"\n... and {len(alerts) - TOP_ANOMALIES} more (see the report)")
    _print_ips(r, min_risk)
    chains = [c for c in r["campaigns"] if c["kill_chain"] and c["kill_chain"]["full_chain"]]
    for c in chains:
        k = c["kill_chain"]
        _say()
        _say(f"{c['id']}: mail kill chain, inferred: " + " > ".join(s["stage"] for s in k["stages"]))
        _say(f"     {k['caveat']}")
    if r.get("target"):
        return
    for v in r["vanished"]:
        _say(f"gone quiet: {', '.join(v['sample_entities'])} (about {jsonio.whole(v['expected'])} sessions expected)")


NOT_EVALUATED = {
    "clusters": "clusters of look-alike sessions", "population": "archetypes that emerged, vanished or drifted",
    "networks": "source networks as a whole", "mailbox_floods": "floods to one mailbox",
    "mailbox_activity": "what the receiving mailboxes did afterwards", "replies": "replies to suspect mail",
    "forwarding": "forwarding to the outside", "thread_hijack": "replies that answer nothing", "learn": "learning"}


def _print_target(r: dict) -> None:
    """What a targeted run is about, and what it cannot say."""
    t = r["target"]
    got, against = t["input"], t["against_baseline"]
    _say(f"Only mail from {', '.join(t['cidrs'])} (FromIP)" + (", compared with no baseline" if t["baseline"] == "none" else ""))
    if t["without_rows"]:
        _say(f"  no usable message trace rows with this source address: {', '.join(t['without_rows'])}")
    if got["records"] is not None:
        span = got["window"]
        _say("  the input" + (f" ({span['start']} to {span['end']})" if span else "") + f" also holds {got['messages']} messages from "
             f"elsewhere; {got['no_ip']} rows have no source address and could not be matched"
             + (f"; {got['unreadable']} records could not be read" if got["unreadable"] else ""))
    _say("  not evaluated: " + ", ".join(NOT_EVALUATED[k] for k in t["not_evaluated"] if k != "learn")
         + ". That none is listed here does not mean that there was none")
    _say("  a sender that also uses other addresses appears only with its mail from here, so it can look worse than it is; campaigns, blocked copies, linked wordings and "
         "distributed subjects are partial")
    if against and against["before"] + against["within"]:
        _say(f"  {against['within']} rows are from the period of the baseline and {against['before']} from before it: such mail can look "
             "known, or new, without being so")
    if t["baseline"] == "none":
        _say("  without a baseline nothing is called new or unusual, and only strong patterns, campaigns and the threat list flag a session")
        if r["own_domains"]["source"] == "inferred":
            _say(f"  warning: own domains inferred from little mail: {', '.join(r['own_domains']['domains']) or 'none'}; "
                 "set own_domains with --config if this is wrong")


SHARED = {"microsoft": "shared: Microsoft 365", "domains": "shared by many sender domains"}


def _print_ips(r: dict, min_risk: int) -> None:
    """The source addresses that most need a look: those of a finding or on the threat list."""
    from .allowlist import suppressed
    if "ip_totals" not in r:
        return
    every, shared = r["ip_totals"]["all"], r["ip_totals"]["shared"]
    gone = r["ip_totals"]["excluded"]
    free = r["ip_totals"]["freemail"]["likely_malicious"]
    if r.get("target"):
        if not r["ips"]:
            _say("\nThreat IPs: no row; the mail from here is outgoing, internal or relayed, or its address is private")
    else:
        _say(f"\nThreat IPs: {every['ips']} source addresses, {every['likely_malicious'] - shared['likely_malicious'] - free} "
             f"with a likely malicious finding (and {shared['likely_malicious']} shared ones"
             + (f", {free} where only free-mail senders have it" if free else "")
             + f"), {every['network_only']} with a finding on their network only, {every['new_nets']} in networks "
             f"without delivered mail in the baseline, {every['listed']} on the threat list; {gone['inbound_no_ip'] + gone['inbound_private']} "
             "inbound messages without a usable address")
    rows = [x for x in r["ips"] if not suppressed(x) and (x["threat_list"] or x["verdict"] not in (None, "benign"))
            and (x["max_risk"] or 0) >= min_risk]
    if rows:
        _say("Top threat IPs (the risk is that of the worst finding of a sender that used the address):")
    for x in rows[:TOP_IPS]:
        net = ("not compared" if not r["baseline"] and x["shared"] != "microsoft" else "Microsoft network") if x["new_net"] is None else "no delivered mail from its network in the baseline" if x["new_net"] else "known network"
        notes = [net, *([SHARED[x["shared"]]] if x["shared"] else []),
                 *(["free-mail senders: probably shared"] if x["freemail"] and not x["shared"] else []),
                 *([f"{x['threat_list']} on the threat list"] if x["threat_list"] else [])]
        risk = "--" if x["max_risk"] is None else x["max_risk"]
        _say(f"[{risk:>2}] {x['key']}  {x['finding_messages']} of {x['messages']} messages belong to findings "
             f"({', '.join(x['finding_senders'][:2]) or 'none'}{', ...' if x['n_finding_senders'] > 2 else ''}); {'; '.join(notes)}")
    if len(rows) > TOP_IPS:
        _say(f"... and {len(rows) - TOP_IPS} more (see the report)")


def cmd_show(args) -> int:
    from . import engine
    state = engine.State.load(args.state)
    if args.entity:
        return _show_entity(state, args.entity)
    kinds = Counter(e[:3] for e in state.store.entities)
    _say(f"{len(state.store)} sessions, {_when(state.window[0])} to {_when(state.window[1])} UTC: "
         + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items())))
    _say(f"own domains ({state.own_domains['source']}): {', '.join(state.own_domains['domains'])}")
    _say(f"known entities: {len(state.profiles.entities)}; campaigns: {len(state.campaigns)}; "
         f"outlier threshold: {state.cfg.outlier_threshold}")
    leaders = state.archetypes.leaders
    for i, name in state.archetypes.names().items():
        _say(f"{name} {leaders[i]['n']:>6}  {' '.join(leaders[i]['label'])}")
    return EXIT_OK


def _show_entity(state, entity: str) -> int:
    p = state.profiles.get(entity)
    mine = [(start, sid) for sid, e, start, *_ in state.store.rows() if e == entity]
    if p is None and not mine:
        _say(f"{entity}: not in the baseline", err=True)
        return EXIT_ERROR
    if p:
        _say(f"{entity}: {p.sessions} sessions with delivered mail, {_when(p.first_seen)} to "
             f"{_when(p.last_seen)} UTC")
        _say(f"  most messages in a session: {p.max_messages}")
        for name, values in p.sets.items():
            if values:
                shown = sorted(values)
                _say(f"  {name} ({len(shown)}): {', '.join(map(str, shown[:10]))}"
                     + (" ..." if len(shown) > 10 else ""))
    for _, sid in sorted(mine):
        _say(f"  {sid}")
    return EXIT_OK


def cmd_patterns(args) -> int:
    from .library import LIBRARY
    if args.action == "list":
        for d in LIBRARY:
            _say(f"{d.id:<30} {d.family:<7} {','.join(d.kinds):<16} {d.name}")
        return EXIT_OK
    found = [d for d in LIBRARY if args.id in (None, d.id)]
    if not found:
        raise UsageError(f"patterns explain: unknown pattern {args.id!r}")
    for d in found:
        _say(f"{d.id}: {d.name} ({d.family}; {', '.join(d.kinds)})")
        for title, preds in (("needs", d.require), ("and one of", d.any_of), ("raised by", d.support),
                             ("lowered by", d.against)):
            for p in preds:
                weight = f", weight {p.weight:g}" if title in ("raised by", "lowered by") else ""
                level = f" at severity {p.value:g}" if p.what == "sig" and p.value > 1 else ""
                test = f"{p.arg} {p.op} {p.value:g}" if p.what == "f" else p.arg.replace("|", " or ")
                _say(f"  {title}: {p.what} {test}{level}{weight}")
        if d.max_confidence != "high":
            _say(f"  confidence at most {d.max_confidence}")
        for t in d.mitre:
            _say(f"  ATT&CK {t}")
        if d.note:
            _say(f"  {d.note}")
    return EXIT_OK


def cmd_catalogue(args) -> int:
    from .catalogue import coverage_markdown
    from .library import LIBRARY
    text = coverage_markdown(LIBRARY)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return EXIT_OK


def cmd_allowlist(args) -> int:
    from . import allowlist
    if args.action == "check":
        entries = _allow_entries(args.files)
        _say(f"{len(entries)} entries" + (f", sha256 {allowlist.digest(entries)}" if entries else ""))
        return EXIT_OK
    if not args.report:
        raise UsageError("allowlist apply: --report is required")
    entries = _allow_entries(args.files)
    report = jsonio.loads(Path(args.report).read_bytes())
    if not isinstance(report, dict) or "exchangeprint" not in report or "anomalies" not in report:
        raise ValueError(f"{args.report}: not an exchangeprint report")
    allowlist.apply(report, entries)
    jsonio.write_pretty(args.out or args.report, report)
    al = report.get("allowlist")
    _say(f"{al['active']} active entries: {al['suppressed']['anomalies']} anomalies hidden, "
         f"{len(al['conflicts'])} conflicts kept in view" if al else "no entries: marks removed")
    return EXIT_OK


def cmd_macros(args) -> int:
    from .spl import macros_conf
    sys.stdout.write(macros_conf())
    return EXIT_OK


# ----------------------------------------------------------------------------------- demo

def _csv_gz(rows) -> bytes:
    """Trace records as the Splunk app exports them: gzip CSV in the columns of the row macro, with
    the sentinel row last. Same rows, same bytes."""
    from .spl import COLUMNS, SENTINEL
    fields = {"received": "Received", "org": "Organization", "messageid": "MessageId",
              "traceid": "MessageTraceId", "sender": "SenderAddress", "recipient": "RecipientAddress",
              "subject": "Subject", "status": "Status", "fromip": "FromIP", "toip": "ToIP", "size": "Size"}
    text = io.StringIO()
    out = csv.writer(text, lineterminator="\n")
    out.writerow(COLUMNS)
    for r in rows:
        out.writerow([r.get(fields[c]) if c in fields else "" for c in COLUMNS])
    out.writerow([SENTINEL if c == "received" else "" for c in COLUMNS])
    raw = io.BytesIO()
    with gzip.GzipFile("", "wb", 9, raw, mtime=0) as gz:
        gz.write(text.getvalue().encode("utf-8"))
    return raw.getvalue()


def cmd_demo(args) -> int:
    """The data of the browser demo: both files, the settings, the Python report and a manifest
    with the digests that the browser engine is checked against."""
    import tempfile
    from . import engine
    from .config import Config
    from .synth import generate
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    files = {}
    with tempfile.TemporaryDirectory() as tmp:
        paths = generate(tmp, args.seed, args.days)
        overlay = json.loads(paths["config"].read_text(encoding="utf-8"))
        for part in ("baseline", "live"):
            records = [json.loads(x) for x in paths[part].read_text(encoding="utf-8").splitlines()]
            data = _csv_gz(records)
            name = f"{part}.csv.gz"
            (out / name).write_bytes(data)
            files[name] = {"rows": len(records), "sha256": hashlib.sha256(data).hexdigest()}
    prog = _progress("demo")
    rows, _ = _read_rows([out / "baseline.csv.gz"], Config.from_dict(overlay), prog)
    state = engine.build_baseline(rows, Config.from_dict(overlay), progress=prog)
    engine.tune(state, apply=True)
    live, stats = _read_rows([out / "live.csv.gz"], state.cfg, prog)
    report = engine.detect(live, state, stats=stats, progress=prog)
    text = jsonio.canonical(report)
    jsonio.write_gz_json(out / "report.json.gz", report)
    jsonio.write_pretty(out / "config.json", overlay)
    jsonio.write_pretty(out / "manifest.json", {
        "baseline": ["baseline.csv.gz"], "live": ["live.csv.gz"], "config": "config.json", "days": args.days,
        "seed": args.seed, "files": files, "flow": {"learn": False, "tune_apply": True},
        "report": {"file": "report.json.gz", "canonical_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                   "sessions": report["sessions"], "anomalies": len(report["anomalies"])}})
    _say(f"{out}: {report['sessions']} live sessions, {len(report['anomalies'])} anomalies")
    return EXIT_OK


COMMANDS = {"synth": cmd_synth, "baseline": cmd_baseline, "tune": cmd_tune, "detect": cmd_detect,
            "show": cmd_show, "patterns": cmd_patterns, "catalogue": cmd_catalogue,
            "allowlist": cmd_allowlist, "demo": cmd_demo, "macros": cmd_macros}


def _no_stdout() -> None:
    """The reader of the output (head, less) has seen enough: drop the rest quietly."""
    sys.stdout = open(os.devnull, "w", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):         # a console that cannot show a character is no error
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        args = build_parser().parse_args(argv)
        code = COMMANDS[args.cmd](args)
        sys.stdout.flush()
        return code
    except UsageError as e:
        _say(str(e), err=True)
        return EXIT_USAGE
    except KeyboardInterrupt:
        _say("interrupted", err=True)
        return EXIT_INTERRUPTED
    except BrokenPipeError:
        _no_stdout()
        return EXIT_OK
    except (OSError, ValueError) as e:
        _say(f"exchangeprint: error: {e}", err=True)
        return EXIT_ERROR
