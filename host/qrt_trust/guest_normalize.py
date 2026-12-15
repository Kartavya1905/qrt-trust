"""Guest evidence normalization (M2): workload export + QNX kernel trace text -> schema objects.

Sections:
  1. Workload export (JSON Lines from target/qrt_workload) -> deadline_measurement
  2. traceprinter text -> guest_event (THREAD_STATE, APP_START, APP_COMPLETE)
  3. Clock relation check: workload ClockCycles vs kernel-trace timestamps (never assumed)
  4. Association of kernel scheduler events with the workload identity
  5. CLI:  python -m qrt_trust.guest_normalize --export X.jsonl --trace-text T.txt --run-id ID --out DIR

Raw files are only read. Nothing is defaulted: malformed input raises ValueError.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION as SV

# --- 1. workload export ---------------------------------------------------------
EXPORT_FORMAT = "qrt-workload-export/1"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def cycles_to_ns(cycles: int, cps: int) -> int:
    return cycles * 1_000_000_000 // cps


def _ts(cycles: int, cps: int, domain: str) -> dict:
    return {"clock_domain": domain, "raw": {"value": cycles, "unit": "cycles"},
            "ns": cycles_to_ns(cycles, cps), "ns_state": "derived"}


def load_export(path: Path) -> tuple[dict, list[dict]]:
    lines = [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]
    if not lines or lines[0].get("type") != "header" or lines[0].get("format") != EXPORT_FORMAT:
        raise ValueError("export: missing/unsupported header")
    header, jobs = lines[0], lines[1:]
    if any(j.get("type") != "job" for j in jobs):
        raise ValueError("export: non-job record after header")
    if len(jobs) != header["jobs"]:
        raise ValueError(f"export truncated: {len(jobs)} jobs, header says {header['jobs']}")
    if [j["i"] for j in jobs] != list(range(len(jobs))):
        raise ValueError("export: job indices not contiguous")
    return header, jobs


def measurements_from_export(header: dict, jobs: list[dict], run_id: str, export_file: str, export_sha: str) -> list[dict]:
    cps = header["cycles_per_sec"]
    dom = "GUEST_CLOCKCYCLES"
    out = []
    for j in jobs:
        late = j["end"] - j["deadline"]
        out.append({
            "schema_version": SV, "run_id": run_id, "sample_id": f"{run_id}-j{j['i']:05d}",
            "task_id": f"qrt_workload-pid{header['pid']}-tid{header['tid']}",
            "release_time": _ts(j["release"], cps, dom), "start_time": _ts(j["start"], cps, dom),
            "completion_time": _ts(j["end"], cps, dom), "deadline_time": _ts(j["deadline"], cps, dom),
            "period_ns": header["period_us"] * 1000, "relative_deadline_ns": header["deadline_us"] * 1000,
            "priority": header["priority"], "pid": header["pid"], "tid": header["tid"], "guest_cpu": header["pinned_cpu"],
            "response_time": {"state": "derived", "unit": "ns", "value": cycles_to_ns(j["end"] - j["release"], cps)},
            "lateness": {"state": "derived", "unit": "ns",
                         "value": cycles_to_ns(late, cps) if late >= 0 else -cycles_to_ns(-late, cps)},
            "observed_outcome": "FAIL" if j["end"] > j["deadline"] else "PASS",
            "outcome_basis": "completion cycles > deadline cycles (same ClockCycles domain)",
            "provenance": {"state": "measured", "source": "qrt_workload export", "source_file": export_file,
                           "source_sha256": export_sha, "tool": "target/qrt_workload.c"},
        })
    return out


# --- 2. traceprinter text -------------------------------------------------------
_EV = re.compile(r"^t:0x([0-9a-f]+) CPU:(\d+) (\w+)\s*:(.*)$")
_USR = re.compile(r"EVENT:(\d+)\s.*d0:0x([0-9a-f]+)\s+d1:0x([0-9a-f]+)")
_BLOCKED = {"THRECEIVE", "THREPLY", "THSEND", "THNANOSLEEP", "THMUTEX", "THCONDVAR", "THSEM", "THINTR",
            "THSIGWAITINFO", "THSIGSUSPEND", "THWAITTHREAD", "THWAITPAGE", "THWAITCTX", "THSTOPPED",
            "THJOIN", "THNET_SEND", "THNET_REPLY"}
MARK_START, MARK_COMPLETE = 1, 2


def trace_header(text: str) -> dict:
    h: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("-- KERNEL EVENTS") or line.startswith(" -- KERNEL EVENTS"):
            break
        m = re.match(r"\s*(TRACE_\w+)::\s*(.*)$", line)
        if m:
            h[m.group(1)] = m.group(2).strip()
    return h


def parse_trace(text: str, run_id: str, source_file: str, source_sha: str) -> tuple[list[dict], dict]:
    """-> (guest_events, meta). Only scheduler-state and user-marker events are materialized."""
    th = trace_header(text)
    if "TRACE_CYCLES_PER_SEC" not in th:
        raise ValueError("trace text: missing TRACE_CYCLES_PER_SEC header")
    cps = int(th["TRACE_CYCLES_PER_SEC"])
    prov_base = {"source": "traceprinter text of QNX kernel trace", "source_file": source_file,
                 "source_sha256": source_sha, "tool": "traceprinter"}
    events: list[dict] = []
    running: dict[int, tuple[int, int, str]] = {}   # cpu -> (pid, tid, event_id of the THRUNNING)
    first = last = None
    unparsed_usr = 0
    for line in text.splitlines():
        m = _EV.match(line)
        if not m:
            continue
        cyc, cpu, cls, rest = int(m.group(1), 16), int(m.group(2)), m.group(3), m.group(4)
        first = cyc if first is None else first
        last = cyc
        eid = f"{run_id}-g{len(events):06d}"
        if cls == "THREAD":
            name = rest.split()[0] if rest.split() else ""
            pm = re.search(r"pid:(\d+)\s+tid:(\d+)", rest)
            if not pm or name in ("THCREATE", "THDESTROY"):
                continue
            pid, tid = int(pm.group(1)), int(pm.group(2))
            state = "RUNNING" if name == "THRUNNING" else "READY" if name == "THREADY" \
                else "BLOCKED" if name in _BLOCKED else "OTHER"
            if name == "THRUNNING":
                running[cpu] = (pid, tid, eid)
            events.append({"schema_version": SV, "event_id": eid, "run_id": run_id, "source": "qnx_kernel_trace",
                           "kind": "THREAD_STATE", "timestamp": _ts(cyc, cps, "GUEST_KTRACE"), "guest_cpu": cpu,
                           "pid": pid, "tid": tid, "state": state, "raw_name": name,
                           "provenance": {"state": "measured", **prov_base}})
        elif cls == "USREVENT":
            um = _USR.search(rest)
            if not um:
                unparsed_usr += 1
                continue
            code, d0, d1 = int(um.group(1)), int(um.group(2), 16), int(um.group(3), 16)
            if code not in (MARK_START, MARK_COMPLETE):
                continue
            who = running.get(cpu)
            ev = {"schema_version": SV, "event_id": eid, "run_id": run_id, "source": "qnx_app_marker",
                  "kind": "APP_START" if code == MARK_START else "APP_COMPLETE",
                  "timestamp": _ts(cyc, cps, "GUEST_KTRACE"), "guest_cpu": cpu, "raw_name": f"USREVENT:{code}",
                  "payload": {"job": d0, "cycles_low32": d1}}
            if who:  # marker lines carry no pid/tid: owner = thread most recently scheduled on that CPU
                ev["pid"], ev["tid"] = who[0], who[1]
                ev["payload"]["identity_basis"] = "running_thread_on_cpu"
                ev["provenance"] = {"state": "derived", **prov_base, "derived_from": [who[2]]}
            else:
                ev["provenance"] = {"state": "measured", **prov_base,
                                    "note": "no THRUNNING seen on this CPU before marker; identity unknown"}
            events.append(ev)
    meta = {"cycles_per_sec": cps, "first_event_cycles": first, "last_event_cycles": last,
            "n_events": len(events), "unparsed_user_events": unparsed_usr, "header": th}
    return events, meta


# --- 3. clock relation --------------------------------------------------------------
def clock_relation(header: dict, jobs: list[dict], events: list[dict], trace_cps: int, max_lag_ms: float = 1.0) -> dict:
    """Compare workload ClockCycles (low 32 bits sent in the marker) with the marker's kernel-trace timestamp.
    A marker timestamp must be >= the value it carries and no later than max_lag_ms after it."""
    cps = header["cycles_per_sec"]
    exp = {(MARK_START, j["i"]): j["start"] & 0xFFFFFFFF for j in jobs}
    exp |= {(MARK_COMPLETE, j["i"]): j["end"] & 0xFFFFFFFF for j in jobs}
    deltas, bad = [], 0
    for e in events:
        if e["kind"] not in ("APP_START", "APP_COMPLETE"):
            continue
        code = MARK_START if e["kind"] == "APP_START" else MARK_COMPLETE
        want = exp.get((code, e["payload"]["job"]))
        if want is None or e["payload"]["cycles_low32"] != want:
            bad += 1
            continue
        deltas.append((e["timestamp"]["raw"]["value"] - want) & 0xFFFFFFFF)
    lim = int(cps * max_lag_ms / 1000)
    out = {"n_matched_markers": len(deltas), "n_mismatched_markers": bad, "workload_cps": cps, "trace_cps": trace_cps,
           "cps_equal": cps == trace_cps, "limit_cycles": lim}
    if deltas:
        out |= {"lag_cycles_min": min(deltas), "lag_cycles_median": int(statistics.median(deltas)),
                "lag_cycles_max": max(deltas),
                "lag_ns_max": cycles_to_ns(max(deltas), cps)}
    # Identity of epoch/rate is shown by EXACT low-32-bit matches of every marker. Lag (marker insertion latency) may legitimately
    # be large for a few markers when the thread is preempted or the vCPU is descheduled between ClockCycles() and TraceEvent():
    # those are reported as outliers. Contradiction = a mismatch, a negative lag (appears as > 2^31 cycles) or a median lag over the limit.
    outliers = sum(1 for d in deltas if lim < d <= 0x7FFFFFFF)
    negative = sum(1 for d in deltas if d > 0x7FFFFFFF)
    out |= {"n_lag_outliers": outliers, "n_negative_lag": negative}
    med_ok = bool(deltas) and statistics.median(deltas) <= lim
    # M17: completeness (every exported job's START and COMPLETE marker present) and identity (the exported
    # workload thread appears in the trace). Missing markers -> unverified; an absent thread -> contradicted.
    expected = len(exp) if header.get("markers", True) else 0
    out["n_expected_markers"] = expected
    complete = len(deltas) == expected
    pid, tid = header.get("pid"), header.get("tid")
    running: dict = {}                  # guest cpu -> (pid, tid) last seen RUNNING
    on_cpu = n_mark = 0
    for e in sorted(events, key=lambda e: e["timestamp"]["raw"]["value"]):
        if e["kind"] == "THREAD_STATE" and e.get("state") == "RUNNING":
            running[e.get("guest_cpu")] = (e.get("pid"), e.get("tid"))
        elif e["kind"] in ("APP_START", "APP_COMPLETE"):
            n_mark += 1
            on_cpu += running.get(e.get("guest_cpu")) == (pid, tid)
    # markers are emitted by the workload thread itself, so it must be the running thread at each marker
    seen = bool(n_mark) and on_cpu >= 0.95 * n_mark
    out |= {"workload_thread_in_trace": seen, "markers_on_workload_thread": on_cpu}
    ok = bool(deltas) and bad == 0 and out["cps_equal"] and negative == 0 and med_ok and outliers <= 0.05 * len(deltas) \
        and seen
    contradicted = bad > 0 or negative > 0 or (bool(deltas) and not med_ok) or (n_mark > 0 and not seen)
    out["state"] = "verified" if ok else ("contradicted" if contradicted else "unverified")
    out["meaning"] = ("workload ClockCycles and kernel trace timestamps share one epoch and rate "
                      "(marker lag = TraceEvent call latency)") if ok else "relation NOT established; do not correlate"
    return out


# --- 4. identity association ----------------------------------------------------------
def thread_events(events: list[dict], pid: int, tid: int) -> list[dict]:
    return [e for e in events if e["kind"] == "THREAD_STATE" and e["pid"] == pid and e["tid"] == tid]


def job_window_states(events: list[dict], pid: int, tid: int, t0: int, t1: int) -> list[tuple[int, str]]:
    """Scheduler states of the workload thread inside [t0,t1] (trace cycles)."""
    return [(e["timestamp"]["raw"]["value"], e["state"]) for e in thread_events(events, pid, tid)
            if t0 <= e["timestamp"]["raw"]["value"] <= t1]


# --- 5. CLI ----------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--export", required=True)
    ap.add_argument("--trace-text", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    ex, tt, out = Path(a.export), Path(a.trace_text), Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    header, jobs = load_export(ex)
    meas = measurements_from_export(header, jobs, a.run_id, ex.name, sha256_file(ex))
    events, meta = parse_trace(tt.read_text(encoding="utf-8"), a.run_id, tt.name, sha256_file(tt))
    rel = clock_relation(header, jobs, events, meta["cycles_per_sec"])
    (out / "deadline_measurements.jsonl").write_text("\n".join(json.dumps(m) for m in meas) + "\n", encoding="utf-8")
    wev = thread_events(events, header["pid"], header["tid"])
    markers = [e for e in events if e["kind"] in ("APP_START", "APP_COMPLETE")]
    summary = {"run_id": a.run_id, "jobs": len(meas), "fail": sum(m["observed_outcome"] == "FAIL" for m in meas),
               "pass": sum(m["observed_outcome"] == "PASS" for m in meas),
               "workload_identity": {"pid": header["pid"], "tid": header["tid"]},
               "kernel_events_for_workload_thread": len(wev),
               "markers": len(markers), "markers_attributed_to_workload": sum(
                   e.get("pid") == header["pid"] and e.get("tid") == header["tid"] for e in markers),
               "clock_relation": rel, "trace_meta": {k: v for k, v in meta.items() if k != "header"},
               "inputs": {ex.name: sha256_file(ex), tt.name: sha256_file(tt)}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("jobs", "pass", "fail", "markers", "markers_attributed_to_workload")}),
          rel["state"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
