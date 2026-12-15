"""Controlled regression isolation (M14): randomized 2x2 factorial over real runs.

Sections: 1. design + seeded plan  2. per-run statistics + intervention verification  3. effects with uncertainty
          4. classification  5. analysis of a result directory  6. CLI

Factors: code (baseline binary / candidate binary)  x  host (controlled low contention / pinned host contention).
Cells: A = base+low, B = base+contended, C = cand+low, D = cand+contended.
The experimental unit is a RUN (one VM workload execution). Jobs inside one run are never treated as independent
repetitions: each run is reduced to run-level statistics first. Effects (positive = slower):
  code        = ((C + D) - (A + B)) / 2          host = ((B + D) - (A + C)) / 2
  interaction = (D - C) - (B - A)                 simple code effects: C - A (low host), D - B (contended host)
Uncertainty: two-sided 95% t intervals, conservative df = min(completed runs per cell) - 1. Delays are not assumed
additive; the interaction term is estimated, not assumed zero. Classifications describe supported experimental
findings (associations under controlled conditions), not proof of a mechanism.
"""
from __future__ import annotations

import argparse
import json
import math
import random
from pathlib import Path
from statistics import mean, median, stdev
from typing import Optional

SV = "1.0"
CELLS = {"A": ("base", "low"), "B": ("base", "contended"), "C": ("cand", "low"), "D": ("cand", "contended")}
POLICY = {
    "metric": "mean_response_ns",           # per-run mean of (end - release)
    "min_effect_ns": 100_000,               # practical significance: smaller effects are not reported as regressions
    "min_runs_per_cell": 2,
    "contended_min_runnable_frac": 0.05,    # vCPU RUNNABLE/(RUNNING+RUNNABLE) required to count as contended
    "low_max_runnable_frac": 0.02,          # ... and allowed for the controlled low-contention cell
}
T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
        12: 2.179, 15: 2.131, 20: 2.086, 30: 2.042}


def t975(df: int) -> float:
    if df < 1:
        return math.inf
    return T975[max(k for k in T975 if k <= df)]       # conservative: the next smaller tabulated df


# --- 1. plan --------------------------------------------------------------------------------------------------
def make_plan(reps: int, seed: int) -> list[dict]:
    """Blocked randomization: every block holds each cell once, in a seeded random order (guards against drift)."""
    rnd = random.Random(seed)
    plan = []
    for r in range(1, reps + 1):
        block = list(CELLS)
        rnd.shuffle(block)
        for c in block:
            plan.append({"order": len(plan), "cell": c, "rep": r, "code": CELLS[c][0], "host": CELLS[c][1]})
    return plan


# --- 2. per-run statistics ------------------------------------------------------------------------------------
def run_stats(export: Path) -> dict:
    rows = [json.loads(x) for x in export.read_text().splitlines() if x.strip()]
    hdr = next(r for r in rows if r.get("type") == "header")
    jobs = [r for r in rows if r.get("type") == "job"]
    cps = hdr["cycles_per_sec"]
    resp = sorted((j["end"] - j["release"]) * 1_000_000_000 // cps for j in jobs)
    p95 = resp[min(len(resp) - 1, int(math.ceil(0.95 * len(resp))) - 1)] if resp else None
    return {"jobs": len(jobs), "jobs_expected": hdr.get("jobs"), "mean_response_ns": mean(resp) if resp else None,
            "median_response_ns": median(resp) if resp else None, "p95_response_ns": p95,
            "misses": sum(1 for j in jobs if j["end"] > j["deadline"]), "workload_config": {k: hdr.get(k) for k in
            ("period_us", "deadline_us", "work_us", "jobs", "priority", "delay_us", "delay_every")}}


def verify_run(m: dict, host_summary: Optional[dict], guest_sha: Optional[str], expected_sha: str,
               policy: dict) -> tuple[bool, list[str], Optional[float]]:
    """Did the intended interventions actually occur? -> (verified, reasons, runnable_frac)."""
    why = []
    if guest_sha != expected_sha:
        why.append(f"binary identity: guest sha256 {guest_sha} != intended {expected_sha}")
    frac = None
    if not host_summary:
        why.append("host trace summary missing")
    else:
        if (host_summary.get("mapping") or {}).get("state") != "verified":
            why.append("vCPU thread mapping not verified")
        if (host_summary.get("buffer_stats") or {}).get("lost_total", 1) != 0:
            why.append("host trace lost events")
        st = host_summary.get("vcpu_state_ns") or {}
        busy = st.get("RUNNING", 0) + st.get("RUNNABLE", 0)
        frac = st.get("RUNNABLE", 0) / busy if busy else None
        if frac is None:
            why.append("no vCPU running/runnable time observed")
        elif m["host"] == "contended" and frac < policy["contended_min_runnable_frac"]:
            why.append(f"host contention not observed (runnable fraction {frac:.3f})")
        elif m["host"] == "low" and frac > policy["low_max_runnable_frac"]:
            why.append(f"low-contention cell was contended (runnable fraction {frac:.3f})")
        if m["host"] == "contended" and not host_summary.get("contenders"):
            why.append("contenders not started")
        if m["host"] == "low" and host_summary.get("contenders"):
            why.append("contenders present in low-contention cell")
    return (not why), why, frac


# --- 3. effects ----------------------------------------------------------------------------------------------
def _cell(vals: list[float]) -> dict:
    n = len(vals)
    return {"n": n, "mean": mean(vals) if n else None, "sd": stdev(vals) if n > 1 else None}


def _ci(est: float, se: float, df: int) -> list[float]:
    h = t975(df) * se
    return [est - h, est + h]


def effects(cells: dict[str, list[float]]) -> dict:
    s = {c: _cell(cells.get(c, [])) for c in CELLS}
    if any(s[c]["n"] < 2 for c in CELLS):
        return {"cells": s, "available": False}
    m = {c: s[c]["mean"] for c in CELLS}
    v = {c: s[c]["sd"] ** 2 / s[c]["n"] for c in CELLS}
    df = min(s[c]["n"] for c in CELLS) - 1
    out = {"cells": s, "available": True, "df": df}
    defs = {"code": (((m["C"] + m["D"]) - (m["A"] + m["B"])) / 2, 0.5 * math.sqrt(sum(v.values()))),
            "host": (((m["B"] + m["D"]) - (m["A"] + m["C"])) / 2, 0.5 * math.sqrt(sum(v.values()))),
            "interaction": ((m["D"] - m["C"]) - (m["B"] - m["A"]), math.sqrt(sum(v.values()))),
            "code_at_low_host": (m["C"] - m["A"], math.sqrt(v["A"] + v["C"])),
            "code_at_contended_host": (m["D"] - m["B"], math.sqrt(v["B"] + v["D"])),
            "host_at_base_code": (m["B"] - m["A"], math.sqrt(v["A"] + v["B"])),
            "host_at_cand_code": (m["D"] - m["C"], math.sqrt(v["C"] + v["D"]))}
    for k, (e, se) in defs.items():
        out[k] = {"estimate_ns": e, "se_ns": se, "ci95_ns": _ci(e, se, df)}
    return out


# --- 4. classification -----------------------------------------------------------------------------------------
def _sig(e: dict, thr: float) -> Optional[int]:
    """+1 / -1 when the whole CI lies beyond +-thr, 0 when the whole CI lies inside (-thr, thr), None otherwise."""
    lo, hi = e["ci95_ns"]
    if lo >= thr:
        return 1
    if hi <= -thr:
        return -1
    if -thr < lo and hi < thr:
        return 0
    return None


def classify(eff: dict, invalid_runs: int, policy: dict) -> tuple[str, list[str]]:
    thr = policy["min_effect_ns"]
    if not eff.get("available"):
        return "INCONCLUSIVE", [f"fewer than {policy['min_runs_per_cell']} verified runs in at least one cell"]
    sc, sh, si = _sig(eff["code"], thr), _sig(eff["host"], thr), _sig(eff["interaction"], thr)
    sl, sk = _sig(eff["code_at_low_host"], thr), _sig(eff["code_at_contended_host"], thr)
    why = [f"code {sc}, host {sh}, interaction {si}, code|low {sl}, code|contended {sk} "
           f"(+1 slower beyond {thr} ns with 95% CI, 0 excluded, None unresolved)"]
    if invalid_runs:
        why.append(f"{invalid_runs} run(s) excluded: intended intervention not verified")
    if si == 1 or si == -1:
        if sl != sk:                       # the code effect depends on the host condition
            return "INTERACTION_DEPENDENT", why + ["code effect differs between host conditions"]
    if sc == 1 and sh == 1:
        return "MIXED", why + (["interaction also present (effects are not additive)"] if si in (1, -1) else [])
    if sc == 1 and sh in (0, -1, None) and sl == 1:
        return "CODE_ASSOCIATED", why
    if sh == 1 and sc in (0, -1):
        return "HOST_ASSOCIATED", why
    if sc == 0 and sh == 0 and si == 0:
        return "NO_DETECTED_REGRESSION", why
    if sc == 0 and sh in (0, -1) and si in (0, None) and sl == 0 and sk == 0:
        return "NO_DETECTED_REGRESSION", why
    return "INCONCLUSIVE", why + ["confidence intervals do not separate the effects from the practical threshold"]


# --- 5. directory analysis ---------------------------------------------------------------------------------------
def analyse(root: Path, policy: Optional[dict] = None) -> dict:
    pol = dict(POLICY, **(policy or {}))
    design = json.loads((root / "design.json").read_text())
    runs, cells = [], {c: [] for c in CELLS}
    for p in design["plan"]:
        d = root / f"run{p['order']:02d}_{p['cell']}{p['rep']}"
        rec = dict(p, dir=d.name)
        if not (d / "w.jsonl").exists():
            rec.update(status="NOT_COMPLETED")
            runs.append(rec)
            continue
        st = run_stats(d / "w.jsonl")
        hs = json.loads((d / "host" / "summary.json").read_text()) if (d / "host" / "summary.json").exists() else None
        gsha = design["guest_sha256"].get(p["code"])
        ok, why, frac = verify_run(p, hs, gsha, design["binary_sha256"][p["code"]], pol)
        if st["jobs"] != st["jobs_expected"]:
            ok, why = False, why + ["incomplete workload export"]
        rec.update(stats=st, runnable_frac=frac, status="VERIFIED" if ok else "INTERVENTION_UNVERIFIED", reasons=why)
        runs.append(rec)
        if ok:
            cells[p["cell"]].append(st[pol["metric"]])
    invalid = sum(1 for r in runs if r["status"] != "VERIFIED")
    eff = effects(cells)
    cls, why = classify(eff, invalid, pol)
    per_cell = {c: {"runs_verified": len(cells[c]),
                    "misses": [r["stats"]["misses"] for r in runs if r["cell"] == c and r.get("stats")],
                    "p95_response_ns": [r["stats"]["p95_response_ns"] for r in runs if r["cell"] == c and r.get("stats")],
                    "mean_response_ns": [r["stats"]["mean_response_ns"] for r in runs if r["cell"] == c and r.get("stats")]}
                for c in CELLS}
    configs = {json.dumps(r["stats"]["workload_config"], sort_keys=True) for r in runs if r.get("stats")}
    return {"schema_version": SV, "design": {k: design[k] for k in design if k != "plan"}, "policy": pol,
            "runs_planned": len(design["plan"]), "runs_completed": sum(1 for r in runs if r.get("stats")),
            "runs_verified": len(runs) - invalid, "workload_config_identical": len(configs) == 1,
            "per_cell": per_cell, "effects": eff, "classification": cls, "reasons": why, "runs": runs,
            "limitations": ["2 levels per factor, one workload, one VM configuration on WSL2 (Hyper-V layer unobserved)",
                            "classification states a controlled association, not a mechanism",
                            "the candidate's code change is known to the experimenter; the analysis reads only "
                            "binary hashes and timing, never the build flag"]}


# --- 6. CLI ------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust.factorial")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--reps", type=int, required=True); p.add_argument("--seed", type=int, required=True)
    a2 = sub.add_parser("analyse")
    a2.add_argument("--dir", required=True); a2.add_argument("--out")
    a = ap.parse_args(argv)
    if a.cmd == "plan":
        for r in make_plan(a.reps, a.seed):
            print(f"{r['order']:02d} {r['cell']} {r['rep']} {r['code']} {r['host']}")
        return 0
    res = analyse(Path(a.dir))
    Path(a.out or Path(a.dir) / "factorial_result.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({"classification": res["classification"], "runs_verified": res["runs_verified"],
                      "runs_planned": res["runs_planned"],
                      **{k: round(res["effects"][k]["estimate_ns"]) for k in ("code", "host", "interaction")
                         if res["effects"].get("available")}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
