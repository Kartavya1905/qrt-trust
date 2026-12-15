"""Controlled-experiment analysis (M7): tracing-overhead study and ground-truth comparison of attribution.

Sections:
  1. overhead study (instrumented vs bare runs of the same workload) -> overhead.json consumed by qualify
  2. ground truth per scenario (injected application delay, host contention window, guest hog busy periods)
  3. truth evaluation of attribution/qualification results
  4. CLI: overhead | truth

Ground truth always comes from the experiment's own injection record (workload export `injected_cycles`, the host contention
window recorded by the collector, the hog workload's own export) - never from the attribution being evaluated.
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION as SV
from . import clock_sync as CS
from . import guest_normalize as GN

OVERHEAD_POLICY = {"median_response_delta_frac_of_deadline": 0.05, "p95_response_delta_frac_of_deadline": 0.20,
                   "miss_rate_delta_abs": 0.01, "min_runs_each": 3}


# --- 1. overhead ---------------------------------------------------------------------------------------------------------
def _pct(v: list[float], q: float) -> float:
    s = sorted(v)
    return s[min(len(s) - 1, int(q * len(s)))]


def run_stats(export: Path) -> dict:
    header, jobs = GN.load_export(export)
    cps = header["cycles_per_sec"]
    resp = [(j["end"] - j["release"]) * 1e9 / cps for j in jobs]
    wake = [(j["start"] - j["release"]) * 1e9 / cps for j in jobs]
    miss = sum(j["end"] > j["deadline"] for j in jobs) / len(jobs)
    return {"file": export.name, "jobs": len(jobs), "resp_median_ns": statistics.median(resp), "resp_p95_ns": _pct(resp, .95),
            "wake_median_ns": statistics.median(wake), "wake_p95_ns": _pct(wake, .95), "miss_rate": miss,
            "relative_deadline_ns": header["deadline_us"] * 1000, "work_us": header["work_us"], "period_us": header["period_us"]}


def overhead(bare: list[Path], instr: list[Path], policy: Optional[dict] = None) -> dict:
    pol = {**OVERHEAD_POLICY, **(policy or {})}
    b, i = [run_stats(p) for p in bare], [run_stats(p) for p in instr]
    base = {"schema_version": SV, "policy": pol, "bare": b, "instrumented": i}
    if min(len(b), len(i)) < pol["min_runs_each"]:
        return base | {"state": "unavailable", "acceptable": False, "summary": f"fewer than {pol['min_runs_each']} runs per configuration"}
    cfg = {(x["relative_deadline_ns"], x["work_us"], x["period_us"]) for x in b + i}
    if len(cfg) != 1:
        return base | {"state": "unavailable", "acceptable": False, "summary": "bare and instrumented runs used different workload configurations"}
    D = b[0]["relative_deadline_ns"]
    med = lambda rs, k: statistics.median(r[k] for r in rs)  # noqa: E731
    d_med = med(i, "resp_median_ns") - med(b, "resp_median_ns")
    d_p95 = med(i, "resp_p95_ns") - med(b, "resp_p95_ns")
    d_miss = med(i, "miss_rate") - med(b, "miss_rate")
    spread = lambda rs, k: max(r[k] for r in rs) - min(r[k] for r in rs)  # noqa: E731
    checks = {"median_response": {"delta_ns": d_med, "limit_ns": pol["median_response_delta_frac_of_deadline"] * D,
                                  "run_to_run_spread_bare_ns": spread(b, "resp_median_ns"), "run_to_run_spread_instr_ns": spread(i, "resp_median_ns")},
              "p95_response": {"delta_ns": d_p95, "limit_ns": pol["p95_response_delta_frac_of_deadline"] * D,
                               "run_to_run_spread_bare_ns": spread(b, "resp_p95_ns"), "run_to_run_spread_instr_ns": spread(i, "resp_p95_ns")},
              "miss_rate": {"delta": d_miss, "limit": pol["miss_rate_delta_abs"]}}
    ok = d_med <= checks["median_response"]["limit_ns"] and d_p95 <= checks["p95_response"]["limit_ns"] and d_miss <= pol["miss_rate_delta_abs"]
    return base | {"state": "measured", "acceptable": bool(ok), "checks": checks,
                   "summary": (f"instrumented vs bare ({len(i)} vs {len(b)} runs): median response {d_med / 1000:+.0f} us (limit {checks['median_response']['limit_ns'] / 1000:.0f}), "
                               f"p95 {d_p95 / 1000:+.0f} us (limit {checks['p95_response']['limit_ns'] / 1000:.0f}), miss rate {d_miss:+.3f}; "
                               f"valid for this workload/configuration only"),
                   "scope": "this workload configuration on this host; not a general overhead claim"}


# --- 2./3. ground truth ---------------------------------------------------------------------------------------------------
def _jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in Path(p).read_text(encoding="utf-8").splitlines() if l.strip()]


def truth_sets(scenario: str, d: Path) -> tuple[dict[str, bool], str]:
    """-> ({sample_id: truth_present}, description). Truth is from the injection record only."""
    run_id = json.loads((d / "qualify" / "summary.json").read_text())["run_id"]
    header, jobs = GN.load_export(d / "w.jsonl")
    sid = lambda i: f"{run_id}-j{i:05d}"  # noqa: E731
    cps = header["cycles_per_sec"]
    if scenario == "app":
        return {sid(j["i"]): j["injected_cycles"] > 0 for j in jobs}, "workload injected a busy delay in this job (export injected_cycles)"
    if scenario == "guest":
        hog = _jl(d / "hog.jsonl")[1:]
        hogs = [(h["start"], h["end"]) for h in hog if h.get("type") == "job"]
        need = int(cps * 0.0005)            # >= 0.5 ms of overlap with a hog busy period
        return {sid(j["i"]): any(min(j["end"], e) - max(j["release"], s) >= need for s, e in hogs) for j in jobs}, \
            "job window overlaps a higher-priority guest hog busy period by >= 0.5 ms (hog's own export)"
    if scenario == "host":
        hs = json.loads((d / "host" / "summary.json").read_text())
        w = hs.get("contention_window_host_ns")
        if not w:
            raise ValueError("host scenario without recorded contention window")
        al = CS.fit(_jl(d / "sync" / "sync_exchanges.jsonl"), run_id, cps)
        need = 500_000
        out = {}
        for j in jobs:
            try:
                lo, _, hi, _ = al.to_host_bounds(j["release"], cps)
                lo2, _, hi2, _ = al.to_host_bounds(j["end"], cps)
            except CS.ClockSyncError:
                continue
            a, b = (lo + hi) // 2, (lo2 + hi2) // 2
            out[sid(j["i"])] = min(b, w[1]) - max(a, w[0]) >= need
        return out, "job window overlaps the recorded host busy-loop period by >= 0.5 ms (collector's own record; +/- process start latency)"
    if scenario == "clean":
        return {sid(j["i"]): False for j in jobs}, "no interference injected"
    raise ValueError(scenario)


EXPECT = {"app": {"APPLICATION"}, "guest": {"GUEST_SCHEDULING", "MIXED"}, "host": {"HOST_INTERFERENCE", "MIXED"}}


def evaluate(scenario: str, d: Path) -> dict:
    truth, desc = truth_sets(scenario, d)
    verdicts = {v["sample_id"]: v for v in _jl(d / "qualify" / "verdicts.jsonl")}
    fails = [v for v in verdicts.values() if v["observed_outcome"] == "FAIL"]
    out = {"scenario": scenario, "truth_definition": desc, "jobs": len(verdicts), "observed_fail": len(fails),
           "truth_present_jobs": sum(truth.values())}
    exp = EXPECT.get(scenario)
    cnt = lambda sel: _counts(v["attribution"] for v in sel)  # noqa: E731
    f_t = [v for v in fails if truth.get(v["sample_id"])]
    f_n = [v for v in fails if truth.get(v["sample_id"]) is False]
    out |= {"fail_with_truth": cnt(f_t), "fail_without_truth": cnt(f_n)}
    if exp:
        out["recall_on_failed_jobs_with_truth"] = (sum(v["attribution"] in exp for v in f_t) / len(f_t)) if f_t else None
        out["abstained_or_other_with_truth"] = len(f_t) - sum(v["attribution"] in exp for v in f_t)
        out["false_attribution_on_failed_jobs_without_truth"] = (sum(v["attribution"] in exp for v in f_n) / len(f_n)) if f_n else None
    if scenario == "host":
        hostish = lambda v: v["qualification"] in ("HOST_CONTAMINATED", "MIXED")  # noqa: E731
        pt = [v for v in verdicts.values() if truth.get(v["sample_id"])]
        pn = [v for v in verdicts.values() if truth.get(v["sample_id"]) is False]
        out["contaminated_flag_rate_inside_contention"] = sum(map(hostish, pt)) / len(pt) if pt else None
        out["contaminated_flag_rate_outside_contention"] = sum(map(hostish, pn)) / len(pn) if pn else None
    out["qualification_counts"] = _counts(f"{v['observed_outcome']}/{v['qualification']}" for v in verdicts.values())
    return out


def _counts(it) -> dict:
    c: dict = {}
    for x in it:
        c[x] = c.get(x, 0) + 1
    return dict(sorted(c.items()))


# --- 4. CLI --------------------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust experiment analysis")
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("overhead"); o.add_argument("--bare", nargs="+", required=True); o.add_argument("--instr", nargs="+", required=True); o.add_argument("--out", required=True)
    t = sub.add_parser("truth"); t.add_argument("--scenario", required=True); t.add_argument("--dir", required=True); t.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "overhead":
        r = overhead([Path(x) for x in a.bare], [Path(x) for x in a.instr])
    else:
        r = evaluate(a.scenario, Path(a.dir))
    Path(a.out).write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: r[k] for k in r if k in ("state", "acceptable", "summary", "scenario", "recall_on_failed_jobs_with_truth",
                                                  "false_attribution_on_failed_jobs_without_truth", "qualification_counts")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
