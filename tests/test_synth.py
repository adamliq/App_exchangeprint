"""The synthetic tenant (exchangeprint/synth.py): shape, volume and planting, not detection."""
from __future__ import annotations

import filecmp
import ipaddress
import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from exchangeprint import synth as S

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = json.loads((FIXTURES / "sample.json").read_text(encoding="utf-8"))
GRAPH = json.loads((FIXTURES / "graph_sample.json").read_text(encoding="utf-8"))
TEST_NETS = [ipaddress.ip_network(n) for n in
             ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "10.0.0.0/8",
              "40.92.0.0/15", "40.107.0.0/16", "52.96.0.0/14")]


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(scope="module")
def tenant(tmp_path_factory):
    t = time.perf_counter()
    paths = S.generate(tmp_path_factory.mktemp("synth"), seed=7)
    elapsed = time.perf_counter() - t
    return {"paths": paths, "elapsed": elapsed, "base": _rows(paths["baseline"]),
            "live": _rows(paths["live"]), "expected": json.loads(paths["expected"].read_text())}


def test_volume_and_speed(tenant):
    assert tenant["elapsed"] < 20
    counts = tenant["expected"]["counts"]
    assert counts == {"baseline_rows": len(tenant["base"]), "live_rows": len(tenant["live"])}
    assert 20_000 <= counts["baseline_rows"] <= 60_000
    assert 3_000 <= counts["live_rows"] <= 8_000


def test_same_seed_identical_files(tenant, tmp_path):
    again = S.generate(tmp_path, seed=7)
    for name, path in tenant["paths"].items():
        assert filecmp.cmp(path, again[name], shallow=False), name


def test_other_seed_and_short_baseline(tenant, tmp_path):
    other = S.generate(tmp_path, seed=3, days=4)
    assert not filecmp.cmp(tenant["paths"]["live"], other["live"], shallow=False)
    days = {r["Received"][:10] for r in _rows(other["baseline"])}
    assert days == {f"2026-12-{d}" for d in (10, 11, 12, 13)}
    for days in (0, 61):
        with pytest.raises(ValueError):
            S.generate(tmp_path, days=days)


def test_rows_have_the_shape_of_the_sample(tenant):
    keys = set(SAMPLE[0])
    for r in tenant["base"] + tenant["live"]:
        assert set(r) == keys
        assert re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}\.[0-9]{6}", r["Received"])
        assert isinstance(r["Size"], int) and isinstance(r["Index"], int)
        assert r["StartDate"][:19] <= r["Received"] < r["EndDate"][:19]
    assert {r["Status"] for r in SAMPLE} <= {r["Status"] for r in tenant["live"]}


def test_windows_do_not_overlap(tenant):
    assert max(r["Received"] for r in tenant["base"]) < "2026-12-14"
    assert {r["Received"][:10] for r in tenant["live"]} == {"2026-12-14"}


def test_addresses_are_reserved_private_or_microsoft(tenant):
    ips = {r[k] for r in tenant["base"] + tenant["live"] for k in ("FromIP", "ToIP") if r[k]}
    stray = [i for i in ips if not any(ipaddress.ip_address(i) in n for n in TEST_NETS)]
    assert stray == []


def test_domains_are_reserved_or_freemail(tenant):
    ok = re.compile(r".*\.(example|test)|contoso\.com|fabrikam\.com|" + "|".join(map(re.escape, S.FREEMAIL)))
    doms = {S.domain(r[k]) for r in tenant["base"] + tenant["live"]
            for k in ("SenderAddress", "RecipientAddress")} - {"<>"}
    assert [d for d in sorted(doms) if not ok.fullmatch(d)] == []


@pytest.mark.parametrize("part", ["base", "live"])
def test_trace_oddities_occur(tenant, part):
    rows = tenant[part]
    status = Counter(r["Status"] for r in rows)
    assert {"Delivered", "Failed", "FilteredAsSpam", "Quarantined", "Expanded", "Resolved",
            "Pending"} <= set(status)
    seen = defaultdict(list)
    for r in rows:
        seen[r["MessageTraceId"], r["RecipientAddress"]].append(r["Status"])
    pairs = [v for v in seen.values() if len(v) > 1]
    assert any("Pending" in v and "Delivered" in v for v in pairs)      # late status
    assert any(v == ["Delivered", "Delivered"] for v in pairs)          # overlapping API windows
    assert all(set(v) != {"Pending"} for v in seen.values())
    assert any("+SRS=" in r["SenderAddress"] for r in rows)
    assert any(r["SenderAddress"] == "<>" for r in rows)


def test_expanded_rows_come_with_member_rows(tenant):
    traces = defaultdict(set)
    for r in tenant["live"]:
        traces[r["MessageTraceId"]].add((r["RecipientAddress"], r["Status"]))
    groups = [t for t in traces.values() if any(s == "Expanded" for _, s in t)]
    assert groups and all(len(t) > 5 for t in groups)
    assert any(len(t) > 280 for t in groups)                            # all staff


def test_every_planted_entity_is_in_the_records(tenant):
    exp = tenant["expected"]
    live = set()
    for r in tenant["live"]:
        dom = S.registrable(S.domain(r["SenderAddress"]))
        live |= {"snd:" + r["SenderAddress"], "dom:" + dom, "rcp:" + r["RecipientAddress"]}
        if r["FromIP"]:
            live.add("net:" + r["FromIP"].rsplit(".", 1)[0] + ".0/24")
    assert set(exp["planted"]) <= live
    assert set(exp["touched"]) <= live
    for e in exp["scenarios"] + exp["benign"]:
        assert e["entities"], e["name"]
        if not e["vanished"]:
            assert e["planted"] and set(e["entities"]) <= live, e["name"]
        else:
            assert not set(e["entities"]) & live


def test_scenario_actors_are_new_or_known_as_intended(tenant):
    """Attack senders outside the organisation were never seen before; the abused mailboxes, the
    supplier and the benign look-alikes were."""
    base = {"snd:" + r["SenderAddress"] for r in tenant["base"]}
    known = {"snd:" + S.VENDOR, "snd:<>"}
    for e in tenant["expected"]["scenarios"]:
        for ent in e["entities"]:
            if ent.startswith("snd:"):
                own = ent.endswith("@" + S.OWN) and e["name"] != "own_domain_spoof"
                assert (ent in base) == (own or ent in known), ent
    for name in ("marketing", "payroll", "internal.comms", "design.studio", S.TRAVELLER):
        assert f"snd:{name}@{S.OWN}" in base


def test_groups_are_live(tenant):
    exp = tenant["expected"]
    assert set(exp["patterns"]) == set(exp["groups"])
    live = {"snd:" + re.sub(r"bounce-[0-9]+", "bounce-#", r["SenderAddress"]) for r in tenant["live"]}
    for name, ents in exp["groups"].items():
        assert len(live & set(ents)) >= 0.9 * len(ents), name


def test_graph_shape():
    assert [S.to_graph(r) for r in SAMPLE] == GRAPH
    assert GRAPH[2]["status"] == "filteredAsSpam" and GRAPH[1]["toIP"] == ""
