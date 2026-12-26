"""End to end: synth -> baseline -> tune --apply -> detect, asserted against expected.json.

The assertions are scenario outcomes (DESIGN.md sections 13 and 14), never golden totals: every
planted attack is flagged with the expected signals, patterns, campaign and kill chain; every
benign look-alike stays below its ceiling; ordinary senders match their named pattern and are
(almost) never flagged. The checks are plain functions, so they also run on any report:

    python tests/test_end_to_end.py expected.json report.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

try:
    import pytest
except ImportError:                  # the standalone check needs no test runner
    pytest = None

VERDICTS = {"benign": 0, "suspicious": 1, "likely_malicious": 2}
FIXTURES = Path(__file__).resolve().parent / "fixtures"


# --------------------------------------------------------------------------------- checks
def _matches(entity: str, patterns) -> bool:
    return any(entity.startswith(p[:-1]) if p.endswith("*") else entity == p for p in patterns)


def _verdict(a: dict) -> int:
    return VERDICTS[a["analysis"]["verdict"]]


class Report:
    """Lookups over one detect report."""

    def __init__(self, report: dict) -> None:
        self.r = report
        self.anomalies = report["anomalies"]
        self.results = report["results"]
        self.campaigns = report["campaigns"]

    def anomalies_of(self, ents) -> list[dict]:
        return [a for a in self.anomalies if _matches(a["entity"], ents)]

    def results_of(self, ents) -> list[dict]:
        return [r for r in self.results if _matches(r["entity"], ents)]

    def campaigns_of(self, ents) -> list[dict]:
        """Campaigns that hold a session or a listed entity of these."""
        ids = {r["session_id"] for r in self.results_of(ents)}
        return [c for c in self.campaigns
                if ids & set(c["session_ids"]) or any(_matches(e, ents) for e in c["entities"])]


def _check_campaign(name: str, want: dict, campaigns: list[dict]) -> list[str]:
    have = [{"min_entities": c["n_entities"], "min_domains": len(c["sender_domains"]),
             "min_networks": len(c["networks"])} for c in campaigns]
    if any(all(h[k] >= v for k, v in want.items()) for h in have):
        return []
    return [f"{name}: no campaign with {want}; have {have}"]


def _check_chain(name: str, want: dict, campaigns: list[dict]) -> list[str]:
    chains = [c["kill_chain"] for c in campaigns if c.get("kill_chain")]
    if not chains:
        return [f"{name}: no kill chain in {len(campaigns)} campaigns"]
    k = max(chains, key=lambda k: (k["full_chain"], len(k["stages"])))
    stages = [s["stage"] for s in k["stages"]]
    errs = []
    if k["full_chain"] != want["full_chain"]:
        errs.append(f"{name}: full_chain is {k['full_chain']} (stages {stages})")
    absent = [s for s in want.get("stages", []) if s not in stages]
    if absent:
        errs.append(f"{name}: kill chain lacks {absent} (has {stages})")
    unlisted = [s for s in want.get("missing", []) if s not in k["missing"]]
    if unlisted:
        errs.append(f"{name}: not reported as missing: {unlisted}")
    if not k.get("caveat"):
        errs.append(f"{name}: kill chain without its caveat")
    loose = [s["stage"] for s in k["stages"] if s["basis"] not in ("attempt", "inferred")]
    if loose:
        errs.append(f"{name}: stages claimed as more than inferred: {loose}")
    return errs


def check_expectation(rep: Report, e: dict) -> list[str]:
    """Problems with one scenario or benign look-alike (empty: it holds)."""
    name, ents, errs = e["name"], e["entities"], []
    anoms, sessions = rep.anomalies_of(ents), rep.results_of(ents)
    flagged = [a for a in anoms if not a["suppressed"]]

    if e["vanished"]:
        return _check_vanished(rep, name, ents)
    if not sessions:
        return [f"{name}: no live sessions"]
    if e["suppressed"]:
        if not anoms or flagged:
            errs.append(f"{name}: expected only suppressed anomalies, got {len(anoms)} ({len(flagged)} not)")
        if any(_verdict(a) for a in anoms):
            errs.append(f"{name}: a suppressed anomaly is not benign")
        return errs
    if e["require_flag"] and not flagged:
        errs.append(f"{name}: nothing flagged (nn {[r['nn_score'] for r in sessions]}, "
                    f"signals {[r['signals'] for r in sessions]}, top {[r['top_pattern'] for r in sessions]})")

    top = max(map(_verdict, flagged), default=0)
    if not VERDICTS[e["min_verdict"]] <= top <= VERDICTS[e["max_verdict"]]:
        risks = [(a["entity"], a["analysis"]["risk_score"], [s["kind"] for s in a["signals"]]) for a in flagged]
        errs.append(f"{name}: verdict {list(VERDICTS)[top]} outside {e['min_verdict']}..{e['max_verdict']}: "
                    f"{risks[:5]}")
    types = {t for a in flagged for t in a["types"]}
    if set(e["types"]) - types:
        errs.append(f"{name}: types missing {sorted(set(e['types']) - types)} (have {sorted(types)})")
    have = ({s["kind"] for a in flagged for s in a["signals"]} if e["require_flag"]
            else {k for r in sessions for k in r["signals"]})
    if set(e["signals"]) - have:
        errs.append(f"{name}: signals missing {sorted(set(e['signals']) - have)} (have {sorted(have)})")
    matched = {m["id"] for a in anoms for m in a["matched_patterns"]} | {r["top_pattern"] for r in sessions}
    for p in e["patterns"]:
        if p not in matched:
            errs.append(f"{name}: pattern {p} not matched (have {sorted(filter(None, matched))})")
    for p in e["not_patterns"]:
        if any(r["top_pattern"] == p for r in sessions):
            errs.append(f"{name}: {p} is a top match")
    if e["campaign"]:
        errs += _check_campaign(name, e["campaign"], rep.campaigns_of(ents))
    if e["kill_chain"]:
        errs += _check_chain(name, e["kill_chain"], rep.campaigns_of(ents))
    return errs


def _check_vanished(rep: Report, name: str, ents) -> list[str]:
    """The senders are silent, and an archetype that held them is reported as gone or rarer."""
    if rep.results_of(ents):
        return [f"{name}: still has live sessions"]
    down = [x for x in rep.r["vanished"]] + [x for x in rep.r["drift"] if x.get("status") == "drift_down"
                                             or x.get("z", 0) < 0]
    arch = {a["id"]: a for a in rep.r["archetypes"]}
    text = json.dumps([[x, arch.get(x.get("id"))] for x in down])
    names = [ent.split("@")[-1] for ent in ents]
    if any(n in text for n in names):
        return []
    return [f"{name}: {names} not among {len(down)} vanished or drifting archetypes"]


def check_groups(rep: Report, expected: dict, share: float = 0.8) -> list[str]:
    """The top pattern of at least `share` of each ordinary group's sessions is a named one."""
    errs = []
    for group, pats in expected["patterns"].items():
        rows = rep.results_of(set(expected["groups"][group]))
        tops = [r["top_pattern"] or "none" for r in rows]
        hit = sum(t in pats for t in tops)
        if not rows or hit < share * len(rows):
            others = {t: tops.count(t) for t in sorted(set(tops) - set(pats))}
            errs.append(f"group {group}: {hit} of {len(rows)} match {pats} (others {others})")
    return errs


def _ordinary(expected: dict) -> set[str]:
    """Entities that are not ordinary: planted, on the receiving end of a planted scenario, or
    senders of filtered spam."""
    skip = set(expected["planted"]) | set(expected["touched"]) | set(expected["noise"])
    for e in expected["scenarios"] + expected["benign"]:
        skip.update(e["entities"])
    return skip


def false_positives(rep: Report, expected: dict) -> tuple[list[dict], list[dict], int]:
    """(likely malicious, flagged, session count) among ordinary live sessions."""
    skip = _ordinary(expected)
    rows = [r for r in rep.results if r["entity"] not in skip]
    flagged = [a for a in rep.anomalies if a["entity"] not in skip and not a["suppressed"]]
    return [a for a in flagged if _verdict(a) == 2], flagged, len(rows)


def check_ordinary(rep: Report, expected: dict) -> list[str]:
    bad, flagged, n = false_positives(rep, expected)
    errs = []
    if n <= 200:
        errs.append(f"ordinary: only {n} sessions, too few to judge")
    if bad:
        errs.append(f"ordinary: likely malicious {[a['entity'] for a in bad]}")
    if len(flagged) > max(3, 0.02 * n):
        errs.append(f"ordinary: {len(flagged)} of {n} sessions flagged: "
                    f"{[(a['entity'], [s['kind'] for s in a['signals']]) for a in flagged][:12]}")
    # spam that the filter stopped completely may be listed, but is not an incident
    noise = set(expected["noise"])
    loud = [a["entity"] for a in rep.anomalies if a["entity"] in noise and _verdict(a) == 2]
    if loud:
        errs.append(f"noise: likely malicious although every row was blocked: {loud[:8]}")
    return errs


def all_problems(report: dict, expected: dict) -> list[str]:
    rep = Report(report)
    errs = [x for e in expected["scenarios"] + expected["benign"] for x in check_expectation(rep, e)]
    return errs + check_groups(rep, expected) + check_ordinary(rep, expected)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python tests/test_end_to_end.py expected.json report.json")
    exp, rpt = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:])
    problems = all_problems(rpt, exp)
    print("\n".join(problems) or "all expectations hold")
    lm_, fl_, n_ = false_positives(Report(rpt), exp)
    print(f"ordinary sessions {n_}: flagged {len(fl_)}, likely malicious {len(lm_)}")
    sys.exit(1 if problems else 0)


# -------------------------------------------------------------------------------- the run
from exchangeprint.synth import BENIGN, SCENARIOS  # noqa: E402


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    from exchangeprint.cli import main
    d = tmp_path_factory.mktemp("e2e")
    state, report = str(d / "state"), d / "report.json"
    assert main(["synth", "--out", str(d)]) == 0
    assert main(["baseline", str(d / "baseline.jsonl"), "--state", state,
                 "--config", str(d / "config.json")]) == 0
    assert main(["tune", "--state", state, "--apply"]) == 0
    assert main(["detect", str(d / "live.jsonl"), "--state", state, "--report", str(report)]) == 2
    rpt = json.loads(report.read_text(encoding="utf-8"))
    return {"dir": d, "state": state, "report": rpt, "rep": Report(rpt),
            "expected": json.loads((d / "expected.json").read_text(encoding="utf-8"))}


@pytest.mark.parametrize("name", [e.name for e in SCENARIOS])
def test_attack_scenario(run, name):
    e = next(x for x in run["expected"]["scenarios"] if x["name"] == name)
    assert check_expectation(run["rep"], e) == []


@pytest.mark.parametrize("name", [e.name for e in BENIGN])
def test_benign_lookalike(run, name):
    e = next(x for x in run["expected"]["benign"] if x["name"] == name)
    assert check_expectation(run["rep"], e) == []


def test_groups_match_their_named_pattern(run):
    assert check_groups(run["rep"], run["expected"]) == []


def test_ordinary_traffic_is_left_alone(run):
    assert check_ordinary(run["rep"], run["expected"]) == []


def test_kill_chain_is_in_order(run):
    e = next(x for x in run["expected"]["scenarios"] if x["name"] == "full_kill_chain")
    chain = next(c["kill_chain"] for c in run["rep"].campaigns_of(e["entities"])
                 if c["kill_chain"] and c["kill_chain"]["full_chain"])
    ts = {s["stage"]: s["ts"] for s in chain["stages"]}
    # some of the probing messages were delivered before the filter first stopped the lure
    assert ts["recon"] <= ts["delivery"] < ts["engagement"] and ts["attempt"] < ts["engagement"]
    # reply and misuse fall in one session of the victim, so their stages may share its first time
    assert all(ts["engagement"] <= ts[s] for s in ("account_misuse", "internal_spread", "exfil_or_fraud"))


def test_the_victim_and_the_attacker_share_a_campaign(run):
    rep = run["rep"]
    victim, desk = "snd:olivia.marsh@contoso.com", "snd:service.desk@cont0so.example"
    ids = [{c["id"] for c in rep.campaigns_of([x])} for x in (victim, desk)]
    assert ids[0] & ids[1]


def test_allowlist(run, tmp_path):
    """The same scores; listed senders leave the alerts unless a conflict keeps them there."""
    from exchangeprint.cli import main
    out = tmp_path / "report.json"
    assert main(["detect", str(run["dir"] / "live.jsonl"), "--state", run["state"], "--report", str(out),
                 "--allowlist", str(FIXTURES / "allowlist" / "demo.csv")]) == 2
    rpt = json.loads(out.read_text(encoding="utf-8"))
    al = rpt["allowlist"]
    risk = lambda r: {a["session_id"]: a["analysis"]["risk_score"] for a in r["anomalies"]}  # noqa: E731
    assert risk(rpt) == risk(run["report"])
    assert al["entries"] == 6 and al["expired"] == 1 and al["suppressed"]["anomalies"] >= 1
    reasons = {(c["item"], c["reason"]) for c in al["conflicts"]}
    assert ("northvvind-traders.example", "lookalike_domain") in reasons
    assert ("accounts@adatum.example", "novel_source_net") in reasons
    assert ("198.51.100.0/24", "full_chain") in reasons
