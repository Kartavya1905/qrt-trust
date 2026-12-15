"""Autonomous evidence repair (M15): deterministic evidence-gap planner and bounded executor.

Sections: 1. action catalogue  2. gap detection  3. planning (budget, prerequisites, dry-run)  4. execution
          (timeout, cancellation, cleanup, parent/child records)  5. evaluation of child evidence  6. CLI

Rules: every action runs at most once per plan (never "retry until PASS"); original evidence is only read (children
are written under a new --out directory); the parent's observed deadline failures are always carried into the report;
no system-wide setting is changed (executors use the existing collectors, which restore tracefs state, and the VM
is always left running). Unresolvable or unaffordable gaps stay INCONCLUSIVE.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import signal
import subprocess
import time
from pathlib import Path
from typing import Optional

SV = "1.0"
ROOT = Path(__file__).resolve().parents[2]

# --- 1. action catalogue ---------------------------------------------------------------------------------
# cost: additional VM runs and an upper bound on wall time (s). prereqs: names checked by probe().
ACTIONS = {
    "RECAPTURE_FULL_EVIDENCE": {"runs": 1, "seconds": 120, "prereqs": ["qemu_running", "guest_workload", "guest_syncd", "tracefs", "overhead_study"],
                                "purpose": "capture guest trace, host vCPU trace and clock exchanges for the same workload/config"},
    "RECALIBRATE_CLOCK": {"runs": 1, "seconds": 120, "prereqs": ["qemu_running", "guest_workload", "guest_syncd", "tracefs", "overhead_study"],
                          "purpose": "recapture with fresh clock exchanges (alignment is only valid for its own window)"},
    "CONTROLLED_HOST_COMPARISON": {"runs": 1, "seconds": 120, "prereqs": ["qemu_running", "guest_workload", "guest_syncd", "tracefs", "overhead_study", "vcpu_pinned"],
                                   "purpose": "rerun the same workload with no host contenders on the pinned vCPU CPU; verify low runnable time"},
    "OVERHEAD_STUDY": {"runs": 6, "seconds": 600, "prereqs": ["qemu_running", "guest_workload", "guest_syncd", "tracefs"],
                       "purpose": "compare bare vs fully instrumented runs (experiment overhead)"},
    "BINARY_COMPARISON": {"runs": 4, "seconds": 400, "prereqs": ["qemu_running", "baseline_binary"],
                          "purpose": "compare baseline and candidate binaries under identical low-contention conditions"},
    "REGRESSION_ISOLATION": {"runs": 8, "seconds": 900, "prereqs": ["qemu_running", "baseline_binary", "tracefs"],
                             "purpose": "2x2 factorial code x host (M14), minimum 2 runs per cell"},
    "ACTIVATE_WITNESS": {"runs": 1, "seconds": 120, "prereqs": ["qemu_running", "guest_witness"],
                         "purpose": "independent host-side request/response witness (M13)"},
}
EXECUTABLE = {"RECAPTURE_FULL_EVIDENCE", "RECALIBRATE_CLOCK", "CONTROLLED_HOST_COMPARISON"}   # others: planned only
PRIORITY = ["RECAPTURE_FULL_EVIDENCE", "RECALIBRATE_CLOCK", "OVERHEAD_STUDY", "ACTIVATE_WITNESS",
            "CONTROLLED_HOST_COMPARISON", "BINARY_COMPARISON", "REGRESSION_ISOLATION"]
DEFAULT_BUDGET = {"max_runs": 3, "max_seconds": 600}
LOW_RUNNABLE_MAX = 0.02
CHILD_HOST_AFFECTED_MAX = 0.02    # controlled rerun counts as clean if <= 2% of jobs remain host-affected


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _json(p: Path) -> Optional[dict]:
    return json.loads(p.read_text()) if p.exists() else None


# --- 2. gap detection --------------------------------------------------------------------------------------
def observed_failures(d: Path) -> dict:
    w = d / "w.jsonl"
    if not w.exists():
        return {"jobs": None, "fail": None}
    jobs = [json.loads(x) for x in w.read_text().splitlines() if '"type":"job"' in x.replace(" ", "")]
    return {"jobs": len(jobs), "fail": sum(1 for j in jobs if j["end"] > j["deadline"])}


def detect_gaps(d: Path) -> list[dict]:
    """Deterministic: each gap names the evidence item, what was observed, and the candidate repair actions."""
    gaps: list[dict] = []
    q = _json(d / "qualify" / "summary.json")
    if q is None:
        missing = [n for n, p in (("host trace", d / "host" / "summary.json"),
                                  ("guest trace", d / "guest.txt.gz"), ("clock exchanges", d / "sync" / "sync_exchanges.jsonl"))
                   if not p.exists() and not (n == "guest trace" and (d / "guest.txt").exists())]
        gaps.append({"gap": "NO_QUALIFICATION", "observed": f"no qualification; missing: {', '.join(missing) or 'none'}",
                     "actions": ["RECAPTURE_FULL_EVIDENCE"]})
    else:
        ctx = q.get("run_context", {})
        for item, action in (("host_run", "RECAPTURE_FULL_EVIDENCE"), ("mapping", "RECAPTURE_FULL_EVIDENCE"),
                             ("guest_run", "RECAPTURE_FULL_EVIDENCE"), ("clock", "RECALIBRATE_CLOCK"),
                             ("overhead", "OVERHEAD_STUDY")):
            st = (ctx.get(item) or ["unknown", "absent"])
            if st[0] != "yes":
                gaps.append({"gap": f"{item.upper()}_NOT_ACCEPTABLE", "observed": f"{item}: {st[0]} ({st[1]})", "actions": [action]})
        c = q.get("counts", {})
        hc = sum(v for k, v in c.items() if k.endswith("/HOST_CONTAMINATED"))
        mx = sum(v for k, v in c.items() if k.endswith("/MIXED"))
        if hc:
            gaps.append({"gap": "HOST_CONTAMINATION", "observed": f"{hc} jobs HOST_CONTAMINATED", "actions": ["CONTROLLED_HOST_COMPARISON"]})
        if mx:
            gaps.append({"gap": "MIXED_INTERFERENCE", "observed": f"{mx} jobs MIXED", "actions": ["REGRESSION_ISOLATION"]})
        qf = c.get("FAIL/QUALIFIED", 0)
        app = (q.get("attribution", {}).get("classification_counts", {}) or {}).get("APPLICATION", 0)
        if qf and app:
            gaps.append({"gap": "SUSPECTED_CODE_REGRESSION", "observed": f"{qf} qualified FAIL, {app} attributed APPLICATION",
                         "actions": ["BINARY_COMPARISON"]})
    ws = _json(d / "witness_summary.json")
    if ws:
        ag = ws.get("agreement", {})
        if ag.get("CONTRADICTORY_WITNESS_EVIDENCE") or ag.get("MISSING_WITNESS_EVIDENCE"):
            gaps.append({"gap": "WITNESS_EVIDENCE_INCONSISTENT", "observed": str(ag), "actions": ["ACTIVATE_WITNESS"]})
    elif q is not None and q.get("contract_conflict"):
        gaps.append({"gap": "CONFLICTING_TIMING_CONTRACTS", "observed": "contract conflict", "actions": ["ACTIVATE_WITNESS"]})
    return gaps


# --- 3. planning ------------------------------------------------------------------------------------------
def probe(env: dict) -> dict:
    """Real environment checks (read-only). env: {run_dir, overhead, baseline_binary, guest_ssh}."""
    run = Path(env.get("run_dir") or "/nonexistent")
    pid = (run / "qemu.pid").read_text().strip() if (run / "qemu.pid").exists() else ""
    alive = bool(pid) and Path(f"/proc/{pid}").exists()

    def guest_has(path: str) -> bool:
        if not alive:
            return False
        r = subprocess.run(["/root/qrt/g.sh", f"test -x {path}"], capture_output=True, timeout=20)
        return r.returncode == 0

    pinned = False
    if alive:
        for t in Path(f"/proc/{pid}/task").iterdir():
            try:
                if (t / "comm").read_text().startswith("CPU 0/KVM"):
                    lst = [x for x in (t / "status").read_text().splitlines() if x.startswith("Cpus_allowed_list")]
                    pinned = bool(lst) and "," not in lst[0] and "-" not in lst[0].split(":")[1]
            except OSError:
                pass
    return {"qemu_running": alive, "tracefs": Path("/sys/kernel/tracing/instances").exists(),
            "guest_workload": guest_has("/tmp/qrt_workload"), "guest_syncd": guest_has("/tmp/qrt_syncd"),
            "guest_witness": guest_has("/tmp/qrt_witness"), "vcpu_pinned": pinned,
            "overhead_study": bool(env.get("overhead")) and Path(env["overhead"]).exists(),
            "baseline_binary": bool(env.get("baseline_binary")) and Path(env["baseline_binary"]).exists()}


def plan(gaps: list[dict], prereqs: dict, budget: dict) -> list[dict]:
    """Smallest appropriate set: one action per distinct need, cheapest-first within PRIORITY, deduplicated
    (a full recapture also covers a recalibration), bounded by budget. Deterministic for equal inputs."""
    wanted = []
    for g in gaps:
        for a in g["actions"]:
            if a not in wanted:
                wanted.append(a)
    if "RECAPTURE_FULL_EVIDENCE" in wanted and "RECALIBRATE_CLOCK" in wanted:
        wanted.remove("RECALIBRATE_CLOCK")
    wanted.sort(key=PRIORITY.index)
    runs = secs = 0
    steps = []
    for a in wanted:
        spec = ACTIONS[a]
        miss = [p for p in spec["prereqs"] if not prereqs.get(p)]
        if miss:
            st = "BLOCKED_PREREQUISITE"
        elif a not in EXECUTABLE:
            st = "PLANNED_NOT_AUTOMATED"
        elif runs + spec["runs"] > budget["max_runs"] or secs + spec["seconds"] > budget["max_seconds"]:
            st = "BUDGET_EXCEEDED"
        else:
            st = "SCHEDULED"
            runs += spec["runs"]; secs += spec["seconds"]
        steps.append({"action": a, "status": st, "missing_prerequisites": miss, "cost": {"runs": spec["runs"], "seconds": spec["seconds"]},
                      "purpose": spec["purpose"], "for_gaps": [g["gap"] for g in gaps if a in g["actions"]
                                                                or (a == "RECAPTURE_FULL_EVIDENCE" and "RECALIBRATE_CLOCK" in g["actions"])]})
    return steps


# --- 4. execution -----------------------------------------------------------------------------------------
class Cancelled(Exception):
    pass


def _ensure_vm_running(run_dir: str) -> str:
    try:
        from . import qmp as Q
        with Q.QMP(str(Path(run_dir) / "qmp.sock")) as q:
            if q.execute("query-status").get("status") != "running":
                q.execute("cont")
            return q.execute("query-status").get("status", "?")
    except Exception as e:      # noqa: BLE001 - cleanup must not raise
        return f"unchecked ({e})"


def execute(step: dict, child: Path, run_id: str, env: dict, timeout: float) -> dict:
    contend = "0"
    script = env.get("executor") or str(ROOT / "experiments" / "capture_one.sh")
    cmd = ["bash", script, str(child), run_id, contend, str(env["run_dir"]), str(env["overhead"])]
    t0 = time.time()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    rc, why = None, ""
    try:
        out, _ = proc.communicate(timeout=timeout)
        rc = proc.returncode
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as e:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
        out, why = b"", ("timeout" if isinstance(e, subprocess.TimeoutExpired) else "cancelled")
    vm = _ensure_vm_running(env["run_dir"])
    rec = {"command": cmd, "rc": rc, "stopped": why or None, "seconds": round(time.time() - t0, 1), "vm_after": vm,
           "output_tail": out.decode(errors="replace")[-400:]}
    if why == "cancelled":
        raise Cancelled(json.dumps(rec))
    return rec


# --- 5. evaluation ----------------------------------------------------------------------------------------
def runnable_fraction(d: Path) -> Optional[float]:
    s = _json(d / "host" / "summary.json") or {}
    st = s.get("vcpu_state_ns") or {}
    busy = st.get("RUNNING", 0) + st.get("RUNNABLE", 0)
    return st.get("RUNNABLE", 0) / busy if busy else None


def low_runnable_limit(reference_clean: list[Path]) -> tuple[float, str]:
    """Controlled-condition limit for the SAME capture configuration: max runnable fraction of recorded clean
    (uncontended) reference runs + 25%. Without references the generic 0.02 (uninstrumented M14 runs) applies."""
    fr = [f for f in (runnable_fraction(d) for d in reference_clean) if f is not None]
    if not fr:
        return LOW_RUNNABLE_MAX, "generic limit 0.02 (no same-configuration clean references given)"
    return max(fr) * 1.25, f"max of {len(fr)} same-configuration clean references ({max(fr):.4f}) x 1.25"


def evaluate_child(step: dict, child: Path, parent_gaps: list[dict], low_limit: float = LOW_RUNNABLE_MAX) -> dict:
    q = _json(child / "qualify" / "summary.json")
    if q is None:
        return {"outcome": "UNRESOLVED", "why": "child produced no qualification"}
    child_gaps = {g["gap"] for g in detect_gaps(child)}
    res = {"child_counts": q.get("counts"), "child_gaps": sorted(child_gaps), "child_observed": observed_failures(child)}
    if step["action"] == "CONTROLLED_HOST_COMPARISON":
        f = runnable_fraction(child)
        res["child_runnable_fraction"] = f
        res["placement"] = (child / "placement.txt").read_text().strip() if (child / "placement.txt").exists() else None
        res["controlled_limit"] = low_limit
        if f is None or f > low_limit:
            res.update(outcome="UNRESOLVED", why=f"controlled condition not achieved (runnable fraction {f})")
            return res
        c = q.get("counts") or {}
        qf, jobs = c.get("FAIL/QUALIFIED", 0), sum(c.values()) or 1
        hc = sum(v for k, v in c.items() if k.endswith(("/HOST_CONTAMINATED", "/MIXED")))
        res["child_host_affected_fraction"] = hc / jobs
        ok = hc / jobs <= CHILD_HOST_AFFECTED_MAX
        res.update(outcome="RESOLVED_BY_CHILD" if ok else "UNRESOLVED",
                   why=f"same workload under verified low contention: {hc}/{jobs} jobs host-affected, {qf} qualified FAIL; "
                       "an association with the host condition, not proof of the parent's cause")
        return res
    fixed = [g for g in step["for_gaps"] if g not in child_gaps]
    ok = all(g not in child_gaps for g in step["for_gaps"]) and "NO_QUALIFICATION" not in child_gaps
    res.update(outcome="RESOLVED_BY_CHILD" if ok else "UNRESOLVED", resolved_gaps=fixed,
               why="child evidence is complete for these items" if ok else "gap persists in child evidence")
    return res


def repair(parent: Path, out: Path, env: dict, budget: dict, dry_run: bool, prereqs: Optional[dict] = None,
           reference_clean: Optional[list[Path]] = None) -> dict:
    if out.exists() and any(out.iterdir()):
        raise SystemExit(f"refusing to write into non-empty {out}")
    out.mkdir(parents=True, exist_ok=True)
    gaps = detect_gaps(parent)
    pre = prereqs if prereqs is not None else probe(env)
    low_limit, low_why = low_runnable_limit(reference_clean or [])
    steps = plan(gaps, pre, budget)
    pid = hashlib.sha256(json.dumps([str(parent), gaps, steps, budget], sort_keys=True).encode()).hexdigest()[:12]
    parent_files = {p.name: _sha(p) for p in (parent / "w.jsonl", parent / "qualify" / "summary.json") if p.exists()}
    report = {"schema_version": SV, "plan_id": pid, "parent": {"dir": str(parent), "files_sha256": parent_files,
              "observed": observed_failures(parent), "counts": (_json(parent / "qualify" / "summary.json") or {}).get("counts")},
              "gaps": gaps, "prerequisites": pre, "budget": budget, "controlled_limit": [low_limit, low_why], "dry_run": dry_run, "steps": steps}
    log = out / "repair_log.jsonl"
    used = 0.0
    for i, s in enumerate(steps):
        if s["status"] != "SCHEDULED" or dry_run:
            s.setdefault("outcome", "NOT_EXECUTED" if dry_run and s["status"] == "SCHEDULED" else "INCONCLUSIVE")
            continue
        child = out / f"child{i}_{s['action'].lower()}"
        remaining = budget["max_seconds"] - used
        s["child"] = {"dir": str(child), "parent_plan": pid, "run_id": f"rep-{pid}-{i}"}
        try:
            s["execution"] = execute(s, child, s["child"]["run_id"], env, timeout=min(s["cost"]["seconds"], remaining))
        except Cancelled as c:
            s["execution"] = json.loads(str(c)); s["outcome"] = "CANCELLED"
            with log.open("a") as f:
                f.write(json.dumps({"step": i, **s}) + "\n")
            report["stopped"] = "cancelled by user; remaining steps not executed"
            break
        used += s["execution"]["seconds"]
        s.update(evaluate_child(s, child, gaps, low_limit) if s["execution"]["rc"] == 0 else
                 {"outcome": "UNRESOLVED", "why": f"executor failed rc={s['execution']['rc']} {s['execution']['stopped'] or ''}"})
        with log.open("a") as f:
            f.write(json.dumps({"step": i, **s}) + "\n")
    # parent parity check: the original evidence must be byte-identical after repair
    report["parent_unchanged"] = all(_sha(parent / n if n == "w.jsonl" else parent / "qualify" / n) == h
                                     for n, h in parent_files.items())
    report["overall"] = ("RESOLVED" if steps and all(s.get("outcome") == "RESOLVED_BY_CHILD" for s in steps)
                         else "PARTIALLY_RESOLVED" if any(s.get("outcome") == "RESOLVED_BY_CHILD" for s in steps)
                         else "INCONCLUSIVE")
    report["note"] = ("Parent verdicts and observed deadline failures are unchanged; child runs add new evidence about the "
                      "same workload and configuration. They do not rewrite the parent's results.")
    (out / "repair_report.json").write_text(json.dumps(report, indent=1))
    return report


def reevaluate(out: Path, reference_clean: list[Path]) -> dict:
    """Re-judge EXISTING child evidence under a corrected policy. Runs nothing; writes a new file next to the
    original report, which is left untouched."""
    rep = json.loads((out / "repair_report.json").read_text())
    low_limit, low_why = low_runnable_limit(reference_clean)
    new = json.loads(json.dumps(rep))
    for s in new["steps"]:
        if s.get("child") and s.get("execution", {}).get("rc") == 0:
            for k in ("outcome", "why", "child_runnable_fraction", "controlled_limit", "child_host_affected_fraction"):
                s.pop(k, None)
            s.update(evaluate_child(s, Path(s["child"]["dir"]), new["gaps"], low_limit))
    new["controlled_limit"] = [low_limit, low_why]
    new["reevaluation_of"] = {"report_sha256": _sha(out / "repair_report.json"), "original_overall": rep["overall"]}
    new["overall"] = ("RESOLVED" if new["steps"] and all(s.get("outcome") == "RESOLVED_BY_CHILD" for s in new["steps"])
                      else "PARTIALLY_RESOLVED" if any(s.get("outcome") == "RESOLVED_BY_CHILD" for s in new["steps"])
                      else "INCONCLUSIVE")
    (out / "repair_report_reevaluated.json").write_text(json.dumps(new, indent=1))
    return new


# --- 6. CLI -------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust.repair")
    ap.add_argument("--parent", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--run-dir", help="QEMU run dir (qemu.pid, qmp.sock)"); ap.add_argument("--overhead")
    ap.add_argument("--baseline-binary"); ap.add_argument("--max-runs", type=int, default=DEFAULT_BUDGET["max_runs"])
    ap.add_argument("--max-seconds", type=int, default=DEFAULT_BUDGET["max_seconds"]); ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--reference-clean", action="append", default=[], help="clean run dir of the same capture configuration")
    ap.add_argument("--reevaluate", action="store_true", help="re-judge existing children in --out; runs nothing")
    a = ap.parse_args(argv)
    refs = [Path(x) for x in a.reference_clean]
    if a.reevaluate:
        r = reevaluate(Path(a.out), refs)
        print(json.dumps({"overall": r["overall"], "controlled_limit": r["controlled_limit"],
                          "steps": [(s["action"], s.get("outcome")) for s in r["steps"]]}))
        return 0
    env = {"run_dir": a.run_dir, "overhead": a.overhead, "baseline_binary": a.baseline_binary}
    r = repair(Path(a.parent), Path(a.out), env, {"max_runs": a.max_runs, "max_seconds": a.max_seconds}, a.dry_run,
               reference_clean=refs)
    print(json.dumps({"plan_id": r["plan_id"], "overall": r["overall"], "parent_unchanged": r["parent_unchanged"],
                      "steps": [(s["action"], s["status"], s.get("outcome")) for s in r["steps"]]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
