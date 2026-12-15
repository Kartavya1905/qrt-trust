"""Deterministic interference attribution (M5, stage 2). No learned model, no randomness, no LLM.

Sections:
  1. policy
  2. decision procedure (pure function of one JobView + lateness + context) -> classification + reasons
  3. per-job result objects (schema attribution_result) and a run driver
  4. CLI

Claim discipline:
  * Only jobs whose OBSERVED outcome is FAIL are attributed. PASS stays PASS; this module never touches outcomes.
  * "Overlap" is not "cause". HOST_INTERFERENCE/GUEST_SCHEDULING/MIXED only say that overlap which is CERTAIN under the
    clock-uncertainty bounds is at least as large as the lateness. lateness_contribution is BOUNDED_BY_OVERLAP then, else NOT_ESTABLISHED.
  * Missing or unreliable evidence -> UNKNOWN (with the reason), never a default class.
Decision order (first match wins), L = observed lateness, Drel = relative deadline, min = POLICY.min_overlap_ns:
  0 evidence insufficient (alignment unreliable / mapping not verified / blocking host finding / window not placeable) -> UNKNOWN
  1 APPLICATION      guest-visible own CPU demand, with the largest possible host steal removed, still exceeds Drel
  2 MIXED            host-certain >= L and guest READY certain >= sig, or guest-certain >= L and host-certain >= sig,
                     (sig = max(min, 10% of L)). Two certain overlaps that are each < L are NOT summed: without proof that
                     they are disjoint in time their certain union is only max(a, b) and their certain union >= L. Merely POSSIBLE overlap goes to unresolved_alternatives, never to the class
  3 HOST_INTERFERENCE   host-certain overlap >= L
  4 GUEST_SCHEDULING    guest READY time >= L and certain host overlap < min
  5 EMULATION_OR_TIMER_SUSPECTED  guest-blocked (wake) time beyond the clean-run floor, after removing the largest possible host steal, is >= min
  6 NO_ATTRIBUTED_INTERFERENCE    COMPLETE evidence, floor known, no interference of any kind possible above min
  7 UNKNOWN          anything else (overlap present but its lower bound does not cover L, partial evidence, ...)
"""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION as SV
from . import clock_sync as CS
from . import correlate as C
from . import schema as S
from .invariants import check_attribution

# --- 1. policy -------------------------------------------------------------------------------------------
POLICY = {"min_overlap_ns": 100_000, "min_clean_jobs_for_floor": 20, "mixed_min_fraction_of_lateness": 0.1}


def _b(lo: int, hi: int) -> dict:
    return {"lower_ns": int(max(0, lo)), "upper_ns": int(max(0, max(lo, hi)))}


def _na(why: str) -> dict:
    return {"state": "unavailable", "reason": why}


# --- 2. decision procedure ---------------------------------------------------------------------------------------
def decide(v: C.JobView, lateness_ns: int, rel_deadline_ns: int, floor_ns: Optional[int], ctx_ok: bool, ctx_why: str,
           pol: dict) -> dict:
    """Pure function. Returns {classification, reasons[], alternatives[], quality, bounds{}, contribution}."""
    mn = pol["min_overlap_ns"]
    if not ctx_ok or not v.ok:
        why = ctx_why if not ctx_ok else v.why
        na = _na(why)
        return {"classification": "UNKNOWN", "reasons": [], "alternatives": ["host interference", "guest scheduling", "application", "emulation/timer"],
                "quality": "INSUFFICIENT", "abstain": f"evidence insufficient: {why}", "contribution": "NOT_ESTABLISHED",
                "bounds": {k: na for k in ("guest_scheduling", "host_descheduled", "host_blocked", "emulation_or_timer", "application", "unexplained")}}
    L = lateness_ns
    dl, du = v.host["descheduled"]
    bl, bu = v.host["blocked"]
    guest_ok = "unavailable" not in v.guest_ns
    g_unknown = v.guest_ns.get("UNKNOWN", 0) if guest_ok else 0
    guest_full = guest_ok and g_unknown == 0
    alt: list[str] = []
    reasons: list[str] = []
    if guest_ok:
        gl = v.guest_ns["READY"]
        gu = gl + g_unknown
        run = v.guest_ns["RUNNING"]
        blk = v.guest_ns["BLOCKED"]
        rl, ru = v.host["desched_in_RUNNING"]
        kl, ku = v.host["desched_in_BLOCKED"]
        app_lo, app_hi = max(0, run - ru), run + g_unknown
        if floor_ns is not None:
            e_lo, e_hi = max(0, blk - ku - floor_ns), max(0, blk + g_unknown - kl - floor_ns)
            emu = _b(e_lo, e_hi)
        else:
            e_lo = e_hi = None
            emu = _na("no clean-run wake-latency floor available")
        gs = _b(gl, gu)
        app = _b(app_lo, app_hi)
    else:
        gl = gu = 0
        gs = _na("no guest scheduler trace for this job")
        emu = _na("no guest scheduler trace for this job")
        app = _na("no guest scheduler trace for this job")
        e_lo = e_hi = None
        app_lo = 0
    # certain union of host-descheduled and guest-READY (they may overlap in time, so subtract the largest possible overlap)
    union_l = max(dl, gl, dl + gl - min(du, gu))
    poss_total = du + gu + (e_hi or 0)
    cert_total = union_l + (e_lo or 0)
    unexplained = _b(L - poss_total, L - cert_total)
    bounds = {"guest_scheduling": gs, "host_descheduled": _b(dl, du), "host_blocked": _b(bl, bu), "emulation_or_timer": emu,
              "application": app, "unexplained": unexplained}
    quality = "COMPLETE" if (guest_full and not v.extrapolated) else "PARTIAL"
    if not guest_ok:
        alt.append("guest scheduling / application / timer effects cannot be assessed without the guest trace")
    elif not guest_full:
        alt.append("part of the guest thread state timeline is unknown")
    if v.extrapolated:
        alt.append("job window lies partly outside the clock calibration window")
    if floor_ns is None:
        alt.append("timer/emulation latency cannot be separated without a clean-run floor")

    def out(cls: str, contrib: str, why: list[str], abstain: Optional[str] = None, extra_alt: Optional[list[str]] = None) -> dict:
        return {"classification": cls, "reasons": why, "alternatives": alt + (extra_alt or []), "quality": quality,
                "abstain": abstain, "contribution": contrib, "bounds": bounds}

    # 1 APPLICATION
    if guest_ok and app_lo > rel_deadline_ns:
        return out("APPLICATION", "NOT_ESTABLISHED",
                   [f"own CPU demand >= {app_lo} ns exceeds relative deadline {rel_deadline_ns} ns even after removing the largest possible host steal"])
    # 2/3/4 overlap based
    host_cov, guest_cov = dl >= max(L, mn), guest_ok and gl >= max(L, mn)     # below `min` an overlap is noise, whatever L is
    sig = max(mn, int(pol["mixed_min_fraction_of_lateness"] * L))      # a second factor must be significant relative to the lateness
    poss_alt = []
    if du >= mn and dl < mn:
        poss_alt.append(f"host-descheduled overlap up to {du} ns is possible but not certain")
    if gu >= mn and gl < mn:
        poss_alt.append(f"guest READY time up to {gu} ns is possible but not certain")
    if host_cov and guest_ok and gl >= sig:
        return out("MIXED", "BOUNDED_BY_OVERLAP", [f"host-descheduled certain overlap {dl} ns >= lateness {L} ns, and guest READY {gl} ns is also certain"])
    if guest_cov and dl >= sig:
        return out("MIXED", "BOUNDED_BY_OVERLAP", [f"guest READY {gl} ns >= lateness {L} ns, and host-descheduled overlap {dl} ns is also certain"])
    if host_cov:
        return out("HOST_INTERFERENCE", "BOUNDED_BY_OVERLAP", [f"vCPU runnable-but-descheduled overlap >= {dl} ns (certain) >= lateness {L} ns"],
                   extra_alt=poss_alt + ([] if guest_ok else ["guest-side preemption not excluded (no guest trace)"]))
    if guest_cov:
        return out("GUEST_SCHEDULING", "BOUNDED_BY_OVERLAP", [f"guest thread READY (preempted/waiting for CPU) {gl} ns >= lateness {L} ns; certain host-descheduled overlap < {mn} ns"],
                   extra_alt=poss_alt)
    # 5 timer / emulation
    if guest_full and e_lo is not None and e_lo >= mn and du < L:
        return out("EMULATION_OR_TIMER_SUSPECTED", "NOT_ESTABLISHED",
                   [f"guest was blocked waiting {e_lo} ns beyond the clean-run floor ({floor_ns} ns) with host steal removed"],
                   extra_alt=[f"host-descheduled overlap up to {du} ns not excluded"] if du >= mn else None)
    # 6 clean negative
    if quality == "COMPLETE" and floor_ns is not None and du < mn and gu < mn and (e_hi or 0) < mn:
        return out("NO_ATTRIBUTED_INTERFERENCE", "NOT_ESTABLISHED",
                   [f"no host (<{mn} ns possible), guest-scheduling or timer effect above threshold overlaps this late job; lateness {L} ns unexplained by observed interference"])
    # 7 abstain
    parts = []
    if du >= mn:
        parts.append(f"host-descheduled overlap {dl}..{du} ns")
    if gu >= mn:
        parts.append(f"guest READY {gl}..{gu} ns")
    why = ("overlap present (" + "; ".join(parts) + f") but certain lower bounds do not cover lateness {L} ns") if parts else \
        "evidence incomplete: cannot exclude interference classes"
    return out("UNKNOWN", "NOT_ESTABLISHED", [], abstain=why)


# --- 3. run driver ---------------------------------------------------------------------------------------------------
def timer_floor(views: list[tuple[dict, C.JobView]], pol: dict) -> Optional[int]:
    """Max guest BLOCKED time among clean PASS jobs (no host overlap possible). None unless enough clean jobs exist."""
    mn = pol["min_overlap_ns"]
    clean = [v.guest_ns["BLOCKED"] for m, v in views
             if m["observed_outcome"] == "PASS" and v.ok and "unavailable" not in v.guest_ns and v.guest_ns.get("UNKNOWN", 1) == 0
             and v.host["descheduled"][1] < mn]
    return max(clean) if len(clean) >= pol["min_clean_jobs_for_floor"] else None


def context_ok(alignment: CS.Alignment, mapping: dict, host_findings: list[dict]) -> tuple[bool, str]:
    if not alignment.reliable:
        return False, "clock alignment unreliable (" + ",".join(alignment.record["reliability"]["reasons"]) + ")"
    if mapping["verification"]["state"] != "verified":
        return False, f"vCPU mapping {mapping['verification']['state']}"
    blocking = [f["code"] for f in host_findings if f["severity"] == "blocking"]
    if blocking:
        return False, "blocking host findings: " + ",".join(blocking)
    return True, ""


def _gcyc(ts: dict) -> Optional[int]:
    return ts["raw"]["value"] if ts.get("clock_domain") == "GUEST_CLOCKCYCLES" and "raw" in ts else None


def attribute_run(measurements: list[dict], run_id: str, alignment: CS.Alignment, host_intervals: list[dict], mapping: dict,
                  host_findings: list[dict], guest_events: Optional[list[dict]], cps: int, workload_id: Optional[tuple[int, int]],
                  policy: Optional[dict] = None, floor_ns: Optional[int] = None, only_fail: bool = True,
                  views_out: Optional[dict] = None) -> tuple[list[dict], dict]:
    pol = {**POLICY, **(policy or {})}
    host = C.HostTimeline(host_intervals)
    gtl = C.GuestTimeline(guest_events, *workload_id) if (guest_events is not None and workload_id) else None
    ok, why = context_ok(alignment, mapping, host_findings)
    views: list[tuple[dict, C.JobView]] = []
    for m in measurements:
        g0, g1 = _gcyc(m["release_time"]), _gcyc(m["completion_time"])
        if g0 is None or g1 is None:
            views.append((m, C.JobView(False, "job timestamps unavailable or not in guest cycles")))
        elif not ok:
            views.append((m, C.JobView(False, why)))
        else:
            views.append((m, C.job_view(alignment, host, gtl, g0, g1, cps)))
    fl = floor_ns if floor_ns is not None else (timer_floor(views, pol) if ok else None)
    if views_out is not None:
        views_out.update({m["sample_id"]: v for m, v in views})
    results = []
    for m, v in views:
        if only_fail and m["observed_outcome"] != "FAIL":
            continue
        if m["observed_outcome"] == "NOT_EVALUABLE":
            continue
        L = m["lateness"]["value"] if m["lateness"]["state"] != "unavailable" else None
        if L is None or L <= 0:
            continue
        d = decide(v, L, m["relative_deadline_ns"], fl, ok, why, pol)
        evid = [{"kind": "deadline_measurement", "ref": m["sample_id"], "description": f"observed FAIL, lateness {L} ns"}]
        if v.ok:
            evid.append({"kind": "clock_alignment", "ref": alignment.record["provenance"]["derived_from"][0],
                         "description": f"guest->host mapping half-width <= {v.mapping_halfwidth_ns} ns"})
            if "unavailable" not in v.guest_ns:
                evid.append({"kind": "guest_thread_states", "ref": m["sample_id"],
                             "description": "guest ns in window " + json.dumps({k: x for k, x in v.guest_ns.items() if x})})
        for r in d["reasons"]:
            evid.append({"kind": "rule", "ref": m["sample_id"], "description": r})
        res = {"schema_version": SV, "run_id": run_id, "sample_id": m["sample_id"], "classification": d["classification"],
               "supporting_evidence": evid, "intervals": v.host_interval_ids[:50], "bounds": d["bounds"],
               "evidence_quality": d["quality"], "unresolved_alternatives": d["alternatives"],
               "abstention_reason": d["abstain"] if d["classification"] == "UNKNOWN" else None,
               "lateness_contribution": d["contribution"],
               "provenance": {"state": "derived", "source": "attribute.decide", "derived_from": [m["sample_id"]],
                              "note": f"policy={json.dumps(pol, sort_keys=True)}; timer_floor_ns={fl}"}}
        errs = S.validate(res, "attribution_result") + check_attribution(res)
        if errs:
            raise ValueError(f"internal: attribution for {m['sample_id']} invalid: {errs[:3]}")
        results.append(res)
    counts: dict[str, int] = {}
    for r in results:
        counts[r["classification"]] = counts.get(r["classification"], 0) + 1
    return results, {"policy": pol, "timer_floor_ns": fl, "context_ok": ok, "context_why": why, "attributed_jobs": len(results),
                     "classification_counts": counts, "jobs_total": len(measurements),
                     "jobs_fail": sum(m["observed_outcome"] == "FAIL" for m in measurements)}


# --- 4. CLI --------------------------------------------------------------------------------------------------------------
def _jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def main(argv: Optional[list[str]] = None) -> int:
    from . import guest_normalize as GN
    ap = argparse.ArgumentParser(description="QRT-Trust attribution")
    ap.add_argument("--run-id", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--export", required=True, help="workload export jsonl")
    ap.add_argument("--trace-text", help="traceprinter text of the guest kernel trace")
    ap.add_argument("--sync", required=True, help="sync_exchanges.jsonl (alignment calibration)")
    ap.add_argument("--host-dir", required=True, help="host_collect output dir")
    ap.add_argument("--timer-floor-ns", type=int)
    ap.add_argument("--all-jobs", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    hdir = Path(a.host_dir)
    header, jobs = GN.load_export(Path(a.export))
    meas = GN.measurements_from_export(header, jobs, a.run_id, Path(a.export).name, GN.sha256_file(Path(a.export)))
    events = None
    if a.trace_text:
        tt = Path(a.trace_text)
        events, _ = GN.parse_trace(tt.read_text(encoding="utf-8"), a.run_id, tt.name, GN.sha256_file(tt))
    al = CS.fit(_jl(Path(a.sync)), a.run_id, header["cycles_per_sec"])
    mapping = json.loads((hdir / "vcpu_mapping.json").read_text())
    hsum = json.loads((hdir / "summary.json").read_text())
    res, summ = attribute_run(meas, a.run_id, al, _jl(hdir / "vcpu_intervals.jsonl"), mapping, hsum["findings"], events,
                              header["cycles_per_sec"], (header["pid"], header["tid"]) if events is not None else None,
                              floor_ns=a.timer_floor_ns, only_fail=not a.all_jobs)
    (out / "attribution_results.jsonl").write_text("\n".join(json.dumps(r) for r in res) + ("\n" if res else ""), encoding="utf-8")
    (out / "alignment.json").write_text(json.dumps(al.record, indent=2) + "\n", encoding="utf-8")
    (out / "deadline_measurements.jsonl").write_text("\n".join(json.dumps(m) for m in meas) + "\n", encoding="utf-8")
    summ["alignment"] = {"reliable": al.reliable, "reasons": al.record["reliability"]["reasons"],
                         "halfwidth_ns_max": al.record["uncertainty"]["halfwidth_ns_max"]}
    (out / "summary.json").write_text(json.dumps(summ, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: summ[k] for k in ("jobs_total", "jobs_fail", "classification_counts", "timer_floor_ns", "context_ok")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
