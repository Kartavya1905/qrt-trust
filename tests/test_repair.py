"""M15 evidence repair planner. Unit cases use recorded real parents (read-only) and SYNTHETIC prerequisite sets;
the executor timeout/cancel path uses a SYNTHETIC sleeping script. Real repair runs are re-checked from results/m15."""
import json
import shutil
from pathlib import Path

import pytest

from qrt_trust import repair as R

RES = Path(__file__).resolve().parents[1] / "results"
M7 = RES / "m7"
need_m7 = pytest.mark.skipif(not (M7 / "host" / "guest.txt.gz").exists(),
                             reason="recorded m7 runs are local only (licence); run on the owner's machine")
ALL = {k: True for k in ("qemu_running", "guest_workload", "guest_syncd", "guest_witness", "tracefs", "vcpu_pinned",
                         "overhead_study", "baseline_binary")}


@need_m7
def test_gap_detection_on_recorded_parents():
    assert [g["gap"] for g in R.detect_gaps(RES / "m7" / "bare1")] == ["NO_QUALIFICATION"]
    host = {g["gap"] for g in R.detect_gaps(RES / "m7" / "host")}
    assert {"HOST_CONTAMINATION", "MIXED_INTERFERENCE"} <= host
    app = {g["gap"] for g in R.detect_gaps(RES / "m7" / "app")}
    assert "SUSPECTED_CODE_REGRESSION" in app


@need_m7
def test_plan_is_deterministic_minimal_and_budgeted():
    gaps = R.detect_gaps(RES / "m7" / "host")
    p1 = R.plan(gaps, ALL, {"max_runs": 3, "max_seconds": 600})
    assert p1 == R.plan(gaps, ALL, {"max_runs": 3, "max_seconds": 600})
    st = {s["action"]: s["status"] for s in p1}
    assert st["CONTROLLED_HOST_COMPARISON"] == "SCHEDULED"
    assert st["REGRESSION_ISOLATION"] == "PLANNED_NOT_AUTOMATED"           # 8 runs: planned, never auto-run here
    assert all(s["status"] == "BUDGET_EXCEEDED" for s in R.plan(gaps, ALL, {"max_runs": 0, "max_seconds": 600})
               if s["action"] == "CONTROLLED_HOST_COMPARISON")
    blocked = R.plan(gaps, dict(ALL, vcpu_pinned=False, baseline_binary=False), {"max_runs": 3, "max_seconds": 600})
    assert {s["status"] for s in blocked} == {"BLOCKED_PREREQUISITE"}


def test_full_recapture_supersedes_recalibration():
    gaps = [{"gap": "CLOCK_NOT_ACCEPTABLE", "actions": ["RECALIBRATE_CLOCK"]},
            {"gap": "NO_QUALIFICATION", "actions": ["RECAPTURE_FULL_EVIDENCE"]}]
    p = R.plan(gaps, ALL, {"max_runs": 5, "max_seconds": 900})
    assert [s["action"] for s in p] == ["RECAPTURE_FULL_EVIDENCE"]
    assert set(p[0]["for_gaps"]) == {"CLOCK_NOT_ACCEPTABLE", "NO_QUALIFICATION"}


@need_m7
def test_dry_run_executes_nothing_and_never_touches_parent(tmp_path):
    parent = tmp_path / "parent"
    shutil.copytree(RES / "m7" / "host", parent, ignore=shutil.ignore_patterns("guest.kev", "*.gz", "host"))
    before = {p: p.read_bytes() for p in parent.rglob("*") if p.is_file()}
    r = R.repair(parent, tmp_path / "out", {}, {"max_runs": 3, "max_seconds": 600}, dry_run=True, prereqs=ALL)
    assert r["parent_unchanged"] and r["overall"] == "INCONCLUSIVE"
    assert all(s.get("outcome") in ("NOT_EXECUTED", "INCONCLUSIVE") for s in r["steps"])
    assert {p: p.read_bytes() for p in parent.rglob("*") if p.is_file()} == before
    assert r["parent"]["observed"] == {"jobs": 600, "fail": 102}               # original failures stay visible
    with pytest.raises(SystemExit):
        R.repair(parent, tmp_path / "out", {}, {"max_runs": 3, "max_seconds": 600}, dry_run=True, prereqs=ALL)


def test_executor_timeout_kills_and_records(tmp_path):
    script = tmp_path / "slow.sh"
    script.write_text("sleep 30\n")                                           # SYNTHETIC executor
    rec = R.execute({"action": "RECAPTURE_FULL_EVIDENCE"}, tmp_path / "c", "x",
                    {"executor": str(script), "run_dir": str(tmp_path), "overhead": "none"}, timeout=1)
    assert rec["stopped"] == "timeout" and rec["rc"] is None and rec["seconds"] < 15
    assert rec["vm_after"].startswith("unchecked")                            # no VM here: cleanup reports, never raises


@need_m7
def test_controlled_limit_from_same_configuration_references():
    lim, why = R.low_runnable_limit([RES / "m7" / f"clean{i}" for i in (1, 2, 3)])
    assert 0.08 < lim < 0.09 and "3 same-configuration" in why
    assert R.low_runnable_limit([])[0] == R.LOW_RUNNABLE_MAX


@pytest.mark.skipif(not (RES / "m15" / "repair_host").exists(), reason="recorded M15 runs not present")
def test_recorded_real_repairs():
    b = json.loads((RES / "m15" / "repair_bare1" / "repair_report.json").read_text())
    assert b["overall"] == "RESOLVED" and b["parent_unchanged"] and b["parent"]["observed"]["fail"] == 1
    child = RES / "m15" / "repair_bare1" / "child0_recapture_full_evidence"
    step = b["steps"][0]
    assert R.evaluate_child(step, child, b["gaps"])["outcome"] == "RESOLVED_BY_CHILD"
    h = json.loads((RES / "m15" / "repair_host" / "repair_report.json").read_text())
    assert h["overall"] == "INCONCLUSIVE" and h["steps"][0]["outcome"] == "UNRESOLVED"     # original judgement kept
    h2 = json.loads((RES / "m15" / "repair_host" / "repair_report_reevaluated.json").read_text())
    assert h2["overall"] == "PARTIALLY_RESOLVED" and h2["reevaluation_of"]["original_overall"] == "INCONCLUSIVE"
    lim, _ = R.low_runnable_limit([RES / "m7" / f"clean{i}" for i in (1, 2, 3)])
    child = RES / "m15" / "repair_host" / "child0_controlled_host_comparison"
    assert R.evaluate_child(h["steps"][0], child, h["gaps"], lim)["outcome"] == "RESOLVED_BY_CHILD"
    assert R.evaluate_child(h["steps"][0], child, h["gaps"])["outcome"] == "UNRESOLVED"
    assert h2["parent"]["observed"]["fail"] > 0 and h2["steps"][1]["outcome"] == "INCONCLUSIVE"
