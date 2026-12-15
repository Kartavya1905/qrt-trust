"""Qualification engine (M6): what can each measured result legitimately demonstrate? Deterministic, no model.

Sections:
  1. policy + helpers (tri-state evidence, config hash)
  2. guest trace integrity (QNX kernel trace buffer sequence continuity)
  3. evidence basis per job (six tri-state items)
  4. qualification rule (pure function)
  5. run driver + completeness + CLI

Four independent fields per job: observed_outcome (never changed), attribution, qualification, scope.
Rule summary (first match wins; any item that is not 'yes' can only LOWER the result):
  NOT_EVALUABLE job                                                  -> UNQUALIFIED
  attribution MIXED                                                  -> MIXED
  no_unresolved_host_interference == 'no' (certain host overlap)     -> HOST_CONTAMINATED
  all six evidence items 'yes' and attribution not UNKNOWN / not EMULATION_OR_TIMER_SUSPECTED -> QUALIFIED
  anything else                                                      -> UNQUALIFIED (reasons name each item that is not 'yes')
QUALIFIED never means 'passes on real hardware'; it means the observed result is not contaminated by host interference or
evidence gaps, for the virtualized environment, under the stated conditions.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION as SV
from . import attribute as A
from . import clock_sync as CS
from . import correlate as C
from . import guest_normalize as GN
from . import schema as S
from .invariants import check_verdict_vs_measurement

# --- 1. policy -------------------------------------------------------------------------------------------
POLICY = {"max_halfwidth_ns": 500_000, "min_overlap_ns": A.POLICY["min_overlap_ns"], "declared_purpose": "timing evidence for QNX 8.0 workload under QEMU"}
LIMITATIONS = [
    "Virtualized (QEMU) evidence: says nothing about bare-metal QNX timing.",
    "Host trace sees the Linux scheduler only; a hypervisor underneath (WSL2/Hyper-V) is invisible.",
    "Clock alignment bounds are empirical: valid only under the listed causality/affine-clock assumptions.",
    "Guest tracing itself consumes guest CPU time (observer effect) unless overhead is shown acceptable.",
    "Host RUNNING means on a host CPU, not necessarily executing guest instructions.",
    "Overlap is not causation: classes bound lateness by overlap, they do not prove cause.",
]


def config_hash(extra: Optional[dict] = None) -> str:
    cfg = {"qualify": POLICY, "attribute": A.POLICY, "clock_sync": CS.POLICY, "extra": extra or {}}
    return hashlib.sha256(json.dumps(cfg, sort_keys=True).encode()).hexdigest()


def tri(v: Optional[bool]) -> str:
    return "unknown" if v is None else ("yes" if v else "no")


# --- 2. guest trace integrity --------------------------------------------------------------------------------
_BUF = re.compile(r"CPU:(\d+)\s+CONTROL\s+:BUFFER\s+sequence = (\d+), num_events = (\d+)")
_END = re.compile(r"CONTROL\s+:BUFFER_END")


def guest_trace_integrity(text: str) -> dict:
    """Kernel trace buffers carry a per-CPU sequence number. A gap means a buffer was lost. Evidence only; no inference."""
    seqs: dict[int, list[int]] = {}
    n_end = 0
    for line in text.splitlines():
        m = _BUF.search(line)
        if m:
            seqs.setdefault(int(m.group(1)), []).append(int(m.group(2)))
        elif _END.search(line):
            n_end += 1
    if not seqs:
        return {"state": "unknown", "reason": "no buffer sequence records found in trace text"}
    gaps = {cpu: [(a, b) for a, b in zip(s, s[1:]) if b != a + 1] for cpu, s in seqs.items()}
    starts_at_1 = all(s[0] == 1 for s in seqs.values())
    lost = any(gaps.values())
    n_buf = sum(len(s) for s in seqs.values())
    state = "lost" if lost else ("complete" if starts_at_1 and n_end == n_buf else "unknown")
    return {"state": state, "buffers": n_buf, "buffer_ends": n_end, "starts_at_sequence_1": starts_at_1,
            "gaps": {str(k): v for k, v in gaps.items() if v}}


# --- 3. evidence basis per job -------------------------------------------------------------------------------------
def cross_layer(run_id: str, alignment: CS.Alignment, intervals: list[dict], mapping: dict, host_summary: dict,
                events: Optional[list[dict]], cps: Optional[int] = None, max_contradiction_fraction: float = 0.01) -> dict:
    """M17 consistency checks between independently captured layers (evidence only, no inference):
    identity - every host artifact carries this run's run_id;
    physics  - a guest kernel event (workload marker) can only occur while the vCPU thread is RUNNING on the host, so a
               marker whose whole aligned host-time interval lies in non-RUNNING observed host states contradicts the
               combination of host trace, mapping and clock alignment."""
    ids = {i.get("run_id") for i in intervals} | {mapping.get("run_id"), host_summary.get("run_id")}
    foreign = sorted(x for x in ids if x is not None and x != run_id)
    out: dict = {"identity": "contradicted" if foreign else "consistent", "foreign_run_ids": foreign[:3]}
    if events is None or not alignment.reliable or not intervals:
        out.update(physics="unknown", checked=0, contradictions=0)
        return out
    tl = C.HostTimeline(intervals)
    n = bad = 0
    for e in events:
        if e["kind"] not in ("APP_START", "APP_COMPLETE"):
            continue
        try:
            lo, _, hi, _ = alignment.to_host_bounds(e["timestamp"]["raw"]["value"], cps)
        except CS.ClockSyncError:
            continue
        ov = tl.overlap(lo, hi + 1)
        n += 1
        if ov["RUNNING"] == 0 and ov["UNKNOWN"] == 0:
            bad += 1
    frac = bad / n if n else None
    out.update(checked=n, contradictions=bad, contradiction_fraction=frac,
               physics="unknown" if not n else ("consistent" if frac <= max_contradiction_fraction else "contradicted"))
    return out


def run_context(alignment: CS.Alignment, mapping: dict, host_summary: dict, guest_integrity: dict, clock_rel: dict,
                overhead: Optional[dict], cross: Optional[dict] = None) -> dict:
    """Run-level facts that every job shares, each as yes/no/unknown with a reason."""
    st = host_summary["buffer_stats"]
    lost = st.get("lost_total") if st.get("state") != "unavailable" else None
    parse_err = host_summary.get("interval_stats", {}).get("parse_errors", None)
    blocking = [f["code"] for f in host_summary["findings"] if f["severity"] == "blocking"]
    host_ok = None if lost is None else (lost == 0 and not blocking)
    ms = mapping["verification"]["state"]
    ctx = {
        "host_run": (tri(host_ok), "buffer stats " + ("unavailable" if lost is None else f"lost={lost}") + (f"; blocking findings {blocking}" if blocking else "")),
        "mapping": ({"verified": "yes", "contradicted": "no"}.get(ms, "unknown"), f"vCPU mapping {ms}"),
        "clock": ("yes" if alignment.reliable and (alignment.record["uncertainty"]["halfwidth_ns_max"] or 10**9) <= POLICY["max_halfwidth_ns"]
                  else ("no" if alignment.record["reliability"]["state"] == "unreliable" else "unknown"),
                  "alignment " + alignment.record["reliability"]["state"] + (": " + ",".join(alignment.record["reliability"]["reasons"]) if alignment.record["reliability"]["reasons"] else "")),
        "guest_run": ("yes" if guest_integrity["state"] == "complete" and clock_rel.get("state") == "verified"
                      else "no" if guest_integrity["state"] == "lost" or clock_rel.get("state") == "contradicted" else "unknown",
                      f"guest trace buffers {guest_integrity['state']}; guest/trace clock relation {clock_rel.get('state')}"),
        "overhead": (("yes" if overhead["acceptable"] else "no") if overhead and overhead.get("state") == "measured" else "unknown",
                     (overhead or {}).get("summary", "tracing overhead not measured")),
    }
    if cross:
        if cross["identity"] == "contradicted":
            ctx["host_run"] = ("no", f"host evidence belongs to another run {cross['foreign_run_ids']}")
            ctx["mapping"] = ("no", "vCPU mapping belongs to another run")
        if cross["physics"] == "contradicted":
            ctx["clock"] = ("no", f"cross-layer contradiction: {cross['contradictions']}/{cross['checked']} guest markers fall in "
                                  "host time where the vCPU was not running")
    return ctx


def evidence_basis(v: Optional[C.JobView], ctx: dict, host_att_state: str) -> dict:
    """Six tri-state items for one job. host_att_state: 'none' (excluded) | 'possible' | 'certain' | 'unassessable'."""
    job_guest = None if v is None or not v.ok or "unavailable" in v.guest_ns else (v.guest_ns.get("UNKNOWN", 1) == 0)
    host_window_known = None if v is None or not v.ok else (v.host["unknown_possible"][1] == 0)
    g = ctx["guest_run"][0]
    gt = "no" if g == "no" else ("unknown" if (g == "unknown" or job_guest is None) else tri(job_guest))
    h = ctx["host_run"][0]
    ht = "no" if h == "no" else ("unknown" if (h == "unknown" or host_window_known is None) else tri(host_window_known))
    ca = ctx["clock"][0]
    if ca == "yes" and (v is None or not v.ok or v.extrapolated):
        ca = "unknown"
    return {"guest_trace_complete": gt, "host_trace_complete": ht, "vcpu_mapping_valid": ctx["mapping"][0],
            "clock_alignment_acceptable": ca, "overhead_acceptable": ctx["overhead"][0],
            "no_unresolved_host_interference": {"none": "yes", "certain": "no"}.get(host_att_state, "unknown")}


def host_state(v: Optional[C.JobView], ctx_ok: bool) -> str:
    if v is None or not v.ok or not ctx_ok:
        return "unassessable"
    dl, du = v.host["descheduled"]
    mn = POLICY["min_overlap_ns"]
    return "certain" if dl >= mn else ("possible" if du >= mn else "none")


# --- 4. qualification rule -----------------------------------------------------------------------------------------------
def qualify(outcome: str, attribution: str, basis: dict) -> tuple[str, list[str]]:
    """Pure function -> (qualification, reasons). Evidence can only lower the result."""
    not_yes = [k for k, x in basis.items() if x != "yes"]
    if outcome == "NOT_EVALUABLE":
        return "UNQUALIFIED", ["job outcome not evaluable from available timestamps"]
    if attribution == "MIXED":
        return "MIXED", ["host interference and guest-side effects both certainly overlap this job"]
    if basis["no_unresolved_host_interference"] == "no":
        return "HOST_CONTAMINATED", ["vCPU was certainly runnable-but-descheduled inside this job's window"]
    if attribution == "EMULATION_OR_TIMER_SUSPECTED":
        return "UNQUALIFIED", ["lateness suspected to come from emulation/timer latency, which is not a property of the workload"]
    if attribution == "UNKNOWN" and outcome == "FAIL":
        return "UNQUALIFIED", ["failure could not be attributed"] + [f"{k} is {basis[k]}" for k in not_yes]
    if not not_yes:
        return "QUALIFIED", ["all six evidence items hold; no host interference overlaps this job"]
    return "UNQUALIFIED", [f"{k} is {basis[k]}" for k in not_yes]


# --- 5. run driver ---------------------------------------------------------------------------------------------------------
def verdicts_for_run(measurements: list[dict], attributions: list[dict], views: dict, ctx: dict, ctx_ok: bool,
                     input_hashes: dict, purpose: str, floor: Optional[int]) -> list[dict]:
    att = {a["sample_id"]: a for a in attributions}
    out = []
    for m in measurements:
        sid = m["sample_id"]
        v = views.get(sid)
        hs = host_state(v, ctx_ok)
        outcome = m["observed_outcome"]
        if outcome == "FAIL":
            cls = att[sid]["classification"] if sid in att else "UNKNOWN"
        elif hs == "certain":
            cls = "HOST_INTERFERENCE"
        elif hs == "none" and v is not None and v.ok:
            cls = "NO_ATTRIBUTED_INTERFERENCE"
        else:
            cls = "UNKNOWN"
        resolved_note = []
        if outcome == "FAIL" and cls == "APPLICATION" and hs in ("certain", "possible"):
            hs = "none"      # attribution already removed the LARGEST possible host steal and the job still exceeds its budget: host overlap is irrelevant to this FAIL
            resolved_note = ["host overlap present but irrelevant: failure holds even with all possible host steal removed"]
        basis = evidence_basis(v, ctx, hs)
        q, why = qualify(outcome, cls, basis)
        conds = [f"clock alignment half-width <= {POLICY['max_halfwidth_ns']} ns", "host trace lost no events",
                 "vCPU thread mapping verified for this run", "guest kernel trace buffers contiguous",
                 f"host-descheduled overlap below {POLICY['min_overlap_ns']} ns",
                 "tracing overhead shown acceptable by a separate controlled comparison"]
        verdict = {"schema_version": SV, "run_id": m["run_id"], "sample_id": sid, "observed_outcome": outcome, "attribution": cls,
                   "qualification": q, "evidence_basis": basis,
                   "scope": {"environment": "virtualized_qemu", "declared_purpose": purpose, "not_hardware_certification": True},
                   "reasons": why + resolved_note + [f"{k}: {x[1]}" for k, x in ctx.items() if x[0] != "yes"], "confidence_conditions": conds,
                   "limitations": LIMITATIONS, "analysis_config_sha256": config_hash({"timer_floor_ns": floor}),
                   "input_hashes": input_hashes,
                   "provenance": {"state": "derived", "source": "qualify.qualify", "derived_from": [sid]}}
        errs = S.validate(verdict, "qualification_verdict") + check_verdict_vs_measurement(verdict, m)
        if errs:
            raise ValueError(f"internal: verdict for {sid} invalid: {errs[:3]}")
        out.append(verdict)
    return out


def _jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust qualification of one run")
    ap.add_argument("--run-id", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--export", required=True); ap.add_argument("--trace-text", required=True)
    ap.add_argument("--sync", required=True); ap.add_argument("--host-dir", required=True)
    ap.add_argument("--overhead", help="overhead.json from a controlled tracing on/off comparison (M7)")
    ap.add_argument("--timer-floor-ns", type=int)
    a = ap.parse_args(argv)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    hdir = Path(a.host_dir); ex = Path(a.export); tt = Path(a.trace_text); sy = Path(a.sync)
    header, jobs = GN.load_export(ex)
    meas = GN.measurements_from_export(header, jobs, a.run_id, ex.name, GN.sha256_file(ex))
    text = tt.read_text(encoding="utf-8")
    events, tmeta = GN.parse_trace(text, a.run_id, tt.name, GN.sha256_file(tt))
    clock_rel = GN.clock_relation(header, jobs, events, tmeta["cycles_per_sec"])
    integ = guest_trace_integrity(text)
    cps = header["cycles_per_sec"]
    al = CS.fit(_jl(sy), a.run_id, cps)
    mapping = json.loads((hdir / "vcpu_mapping.json").read_text())
    hsum = json.loads((hdir / "summary.json").read_text())
    ov = json.loads(Path(a.overhead).read_text()) if a.overhead else None
    views: dict = {}
    # an untrusted guest/trace clock relation must stop correlation (attribution then abstains)
    pre_ok = clock_rel["state"] == "verified"
    intervals = _jl(hdir / "vcpu_intervals.jsonl")
    cross = cross_layer(a.run_id, al, intervals, mapping, hsum, events, cps)
    attrs, summ = A.attribute_run(meas, a.run_id, al, intervals, mapping, hsum["findings"] + ([] if pre_ok else [
        {"code": "GUEST_CLOCK_RELATION", "severity": "blocking", "text": "guest clock relation not verified"}]),
        events, cps, (header["pid"], header["tid"]), floor_ns=a.timer_floor_ns, only_fail=True, views_out=views)
    ctx = run_context(al, mapping, hsum, integ, clock_rel, ov, cross)
    hashes = {p.name: GN.sha256_file(p) for p in (ex, tt, sy, hdir / "vcpu_intervals.jsonl", hdir / "vcpu_mapping.json", hdir / "summary.json")}
    vs = verdicts_for_run(meas, attrs, views, ctx, summ["context_ok"], hashes, POLICY["declared_purpose"], summ["timer_floor_ns"])
    (out / "verdicts.jsonl").write_text("\n".join(json.dumps(v) for v in vs) + "\n", encoding="utf-8")
    (out / "attribution_results.jsonl").write_text("\n".join(json.dumps(r) for r in attrs) + ("\n" if attrs else ""), encoding="utf-8")
    counts: dict = {}
    for v in vs:
        k = f"{v['observed_outcome']}/{v['qualification']}"
        counts[k] = counts.get(k, 0) + 1
    summary = {"run_id": a.run_id, "jobs": len(vs), "counts": counts, "run_context": {k: list(x) for k, x in ctx.items()},
               "guest_trace_integrity": integ, "guest_clock_relation": {k: clock_rel.get(k) for k in ("state", "n_matched_markers", "n_mismatched_markers", "n_expected_markers", "workload_thread_in_trace")},
               "cross_layer": cross,
               "attribution": summ, "inputs": hashes, "config_sha256": config_hash({"timer_floor_ns": summ["timer_floor_ns"]})}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"counts": counts, "run_context": {k: x[0] for k, x in ctx.items()}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
