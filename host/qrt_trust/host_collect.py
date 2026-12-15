"""Host evidence collector (M3): QMP vCPU mapping + isolated ftrace capture + interval reconstruction.

Sections:
  1. vCPU mapping verification (QMP tid vs the tid seen in the host trace; never assumed equal)
  2. Evidence completeness + configuration findings
  3. Controlled host contention (bounded, self-terminating busy loops)
  4. Orchestration + CLI:
       python3 -m qrt_trust.host_collect --qmp SOCK --pidfile F --run-id ID --out DIR --duration S
              [--contend N --pin-cpu C] [--during-cmd CMD]
Raw files written: host.dat (trace-cmd), qmp_log.jsonl. Derived: host_report.txt, host_stat.txt, *.json(l).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION as SV
from . import host_trace as HT
from . import qmp as Q
from .guest_normalize import sha256_file

_VCPU_COMM = re.compile(r"^CPU (\d+)/(KVM|TCG)$")


# --- 1. mapping -------------------------------------------------------------------------------
def verify_mapping(run_id: str, qemu_pid_qmp: int, vcpu_index: int, tid_qmp: int, tid_qmp_after: Optional[int],
                   accelerator: str, events: list[dict], captured_mono_ns: Optional[int], derived_from: list[str]) -> dict:
    """Build a vcpu_mapping object. 'verified' needs a unique 'CPU n/KVM|TCG' comm in the trace AND either
    (a) kvm_entry/exit events of that vcpu coming from the same tid, or (b) a constant PID-namespace offset that
    also places the QEMU main thread in the trace. Contradicting evidence -> 'contradicted'."""
    comm_tids: dict[int, set[int]] = {}   # vcpu -> tids whose comm matches
    comms: dict[int, str] = {}
    for e in events:
        if e["kind"] == "SCHED_SWITCH":
            pairs = [(e["prev_tid"], e["payload"]["prev_comm"]), (e["next_tid"], e["payload"]["next_comm"])]
        elif e["kind"] == "SCHED_WAKEUP":
            pairs = [(e["tid"], e["payload"]["woken_comm"])]
        else:
            pairs = []
        for t, c in pairs:
            comms[t] = c
            m = _VCPU_COMM.match(c)
            if m:
                comm_tids.setdefault(int(m.group(1)), set()).add(t)
    kvm_tids = {e["tid"] for e in events if e["kind"] == "KVM_ENTRY" and e["payload"]["vcpu"] == vcpu_index}
    cands = comm_tids.get(vcpu_index, set())
    notes: list[str] = []
    state, method, tid_host, offset, tmethod = "unverified", "no 'CPU n/KVM' thread name in trace", None, None, "none"
    if tid_qmp_after is not None and tid_qmp_after != tid_qmp:
        state, method = "contradicted", "QMP vCPU thread id changed during capture (stale mapping)"
    elif len(cands) == 1:
        tid_host = next(iter(cands))
        offset = tid_host - tid_qmp
        tmethod = "identity" if offset == 0 else "pid_namespace_offset"
        main_seen = (qemu_pid_qmp + offset) in comms and comms[qemu_pid_qmp + offset].startswith("qemu-system")
        if kvm_tids and kvm_tids != {tid_host}:
            state, method = "contradicted", f"kvm_entry events for vcpu {vcpu_index} come from tid(s) {sorted(kvm_tids)}, not {tid_host}"
        elif kvm_tids == {tid_host}:
            state, method = "verified", "unique thread comm 'CPU n/..' + kvm_entry events (which name the vcpu) from the same tid"
        elif main_seen:
            state, method = "verified", "unique thread comm 'CPU n/..' + same offset places QEMU main thread in trace"
        else:
            state, method = "unverified", "unique comm match only; no independent confirmation"
    elif len(cands) > 1:
        state, method = "unverified", f"ambiguous: {len(cands)} threads named for vcpu {vcpu_index}"
    elif kvm_tids and len(kvm_tids) == 1:
        tid_host = next(iter(kvm_tids)); offset = tid_host - tid_qmp
        tmethod = "kvm_event_match"
        state, method = "verified", "kvm_entry events of this vcpu come from a single tid (no thread names)"
    ts = {"state": "unavailable", "reason": "QMP query time not recorded"} if captured_mono_ns is None else \
        {"clock_domain": "HOST_MONOTONIC", "raw": {"value": captured_mono_ns, "unit": "ns"}, "ns": captured_mono_ns, "ns_state": "measured"}
    return {"schema_version": SV, "run_id": run_id, "qemu_pid_qmp": qemu_pid_qmp, "vcpu_index": vcpu_index,
            "tid_qmp": tid_qmp, "tid_host_trace": tid_host, "tid_translation": {"method": tmethod, "offset": offset},
            "verification": {"state": state, "method": method},
            "accelerator": "tcg" if any(c.endswith("/TCG") for c in comms.values() if _VCPU_COMM.match(c)) else accelerator,
            "captured_at": ts,
            "provenance": {"state": "derived", "source": "host_collect.verify_mapping", "derived_from": derived_from or ["qmp_log"]}}


# --- 2. completeness + findings -----------------------------------------------------------------
def host_completeness(run_id: str, meta: dict, stat: dict, mapping: dict, events_found: dict[str, int]) -> dict:
    """Host-side part of evidence_completeness. Guest/clock facets are explicitly not assessed here."""
    na = lambda why: {"state": "unavailable", "reason": why}   # noqa: E731
    first, last = meta.get("first_ns"), meta.get("last_ns")
    ts = lambda v, why: na(why) if v is None else {"clock_domain": "HOST_MONOTONIC", "raw": {"value": v, "unit": "ns"},   # noqa: E731
                                                  "ns": v, "ns_state": "measured"}
    if stat.get("state") == "measured":
        lost = stat["lost_total"] + meta["lost_markers"]
    else:
        lost = na("buffer statistics unavailable")
    has_sw = events_found.get("sched_switch", 0) > 0
    present = "yes" if has_sw else "no"
    missing = []
    if not has_sw: missing.append("host sched_switch events")
    if stat.get("state") != "measured": missing.append("host buffer statistics")
    if meta["parse_errors"]: missing.append(f"{meta['parse_errors']} unparseable host event lines")
    if mapping["verification"]["state"] != "verified": missing.append("verified vCPU mapping")
    missing += ["guest trace (not assessed by host collector)", "clock alignment (M4)", "sync markers (M4)"]
    return {"schema_version": SV, "run_id": run_id,
            "guest_trace": {"present": "unknown", "lost_events": na("not assessed by host collector"),
                            "coverage_start": na("not assessed by host collector"), "coverage_end": na("not assessed by host collector")},
            "host_trace": {"present": present, "lost_events": lost, "coverage_start": ts(first, "no host events"),
                           "coverage_end": ts(last, "no host events")},
            "vcpu_mapping": {"verified": "yes", "unverified": "unknown", "contradicted": "no"}[mapping["verification"]["state"]],
            "clock_alignment": "unknown", "sync_markers": {"count": 0, "required_min": 0},
            "workload_samples": {"count": 0}, "missing": missing,
            "provenance": {"state": "derived", "source": "host_collect.host_completeness", "derived_from": ["host.dat", "host_stat.txt"]}}


def config_findings(accelerator: str, mapping: dict, meta: dict, stat: dict, clock_in_effect: str, restore: dict) -> list[dict]:
    f: list[dict] = []
    add = lambda code, sev, text: f.append({"code": code, "severity": sev, "text": text})   # noqa: E731
    if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop") or "microsoft" in Path("/proc/version").read_text().lower():
        add("HOST_IS_WSL2", "warn", "Host kernel runs inside WSL2/Hyper-V: a further scheduling layer is invisible to this trace.")
    if mapping["accelerator"] != "kvm":
        add("ACCEL_NOT_KVM", "warn", "Accelerator is not confirmed KVM; host RUNNING time may be instruction emulation (TCG).")
    if mapping["verification"]["state"] != "verified":
        add("VCPU_MAPPING_" + mapping["verification"]["state"].upper(), "blocking", mapping["verification"]["method"])
    if meta["parse_errors"]:
        add("HOST_PARSE_ERRORS", "blocking", f"{meta['parse_errors']} event lines did not parse")
    if not meta["counts"].get("sched_switch"):
        add("NO_SCHED_SWITCH", "blocking", "no sched_switch events captured")
    if not (meta["counts"].get("kvm_entry") or meta["counts"].get("kvm_exit")):
        add("NO_KVM_EVENTS", "info", "no kvm_entry/kvm_exit events: guest execution vs QEMU userspace time cannot be separated")
    lost = (stat.get("lost_total", 0) if stat.get("state") == "measured" else None)
    if lost is None:
        add("NO_BUFFER_STATS", "blocking", "buffer statistics missing: trace loss cannot be excluded")
    elif lost or meta["lost_markers"]:
        add("TRACE_LOSS", "blocking", f"{lost} events lost by kernel buffers, {meta['lost_markers']} loss markers in report")
    if "mono" not in clock_in_effect or "[mono]" not in clock_in_effect:
        add("TRACE_CLOCK_NOT_MONO", "blocking", f"trace clock in effect: {clock_in_effect!r}")
    if not restore.get("instance_removed") or not restore.get("global_state_unchanged"):
        add("TRACE_STATE_NOT_RESTORED", "blocking", "tracing instance/global settings were not restored")
    return f


# --- 3. contention ------------------------------------------------------------------------------------
class Contention:
    """N busy-loop processes pinned to one host CPU. Each exits by itself after `seconds` (bounded)."""

    def __init__(self, cpu: int, n: int, seconds: float, delay: float = 0.0):
        self.cpu, self.n, self.seconds, self.delay, self.procs = cpu, n, seconds, delay, []
        self.t_spawn_ns = None            # CLOCK_MONOTONIC at spawn; busy period is [spawn+delay, spawn+delay+seconds] up to process start latency

    def __enter__(self) -> "Contention":
        code = ("import os,time\nos.sched_setaffinity(0,{%d})\ntime.sleep(%f)\nt=time.monotonic()+%f\nwhile time.monotonic()<t: pass\n"
                % (self.cpu, self.delay, self.seconds))
        self.t_spawn_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        for _ in range(self.n):
            self.procs.append(subprocess.Popen([sys.executable, "-c", code], start_new_session=True))
        return self

    def __exit__(self, *a) -> None:
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()


# --- 4. orchestration ----------------------------------------------------------------------------------
def collect(qmp_path: str, pidfile: str, run_id: str, out: Path, duration: float, contend: int = 0,
            pin_cpu: Optional[int] = None, during_cmd: Optional[str] = None, buffer_kb: int = 8192,
            use_kvm_events: bool = True, contend_delay: float = 0.0, contend_seconds: Optional[float] = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    qemu_pid = int(Path(pidfile).read_text().strip())
    with Q.QMP(qmp_path) as q:
        vcpus = Q.query_vcpus(q)
        accel = Q.query_accelerator(q)
        vc = next(v for v in vcpus if v["cpu-index"] == 0)
        cap_mono = next((l["t_recv_mono_ns"] for l in q.log if l["cmd"] == "query-cpus-fast"), None)
        names = HT.SCHED_EVENTS + (HT.KVM_EVENTS if use_kvm_events else [])
        ok_events, missing_events = HT.available_events(names)
        sess = HT.TraceSession(f"qrt-{run_id}"[:40], out / "host.dat", ok_events, buffer_kb)
        sess.start()
        t_start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        contention_window = None
        try:
            if contend:
                if pin_cpu is None:
                    raise ValueError("--contend needs --pin-cpu")
                with Contention(pin_cpu, contend, contend_seconds or duration, contend_delay) as cont:
                    contention_window = [cont.t_spawn_ns + int(contend_delay * 1e9), cont.t_spawn_ns + int((contend_delay + (contend_seconds or duration)) * 1e9)]
                    rc = _during(during_cmd, duration)
            else:
                rc = _during(during_cmd, duration)
        finally:
            restore = sess.stop()
        vcpus_after = Q.query_vcpus(q)
        (out / "qmp_log.jsonl").write_text("\n".join(json.dumps(x) for x in q.log) + "\n", encoding="utf-8")
    tid_after = next(v for v in vcpus_after if v["cpu-index"] == 0)["thread-id"]
    ev_txt, st_txt = HT.run_report(out / "host.dat")
    (out / "host_report.txt").write_text(ev_txt, encoding="utf-8")
    (out / "host_stat.txt").write_text(st_txt, encoding="utf-8")
    events, meta = HT.parse_report(ev_txt, run_id, sess.name, "host_report.txt", sha256_file(out / "host_report.txt"))
    stat = HT.parse_stat(st_txt, sess.name)
    mapping = verify_mapping(run_id, qemu_pid, 0, vc["thread-id"], tid_after, accel, events, cap_mono, ["qmp_log.jsonl", "host_report.txt"])
    intervals, istats = [], {}
    if mapping["tid_host_trace"] is not None and meta["first_ns"] is not None:
        intervals, istats = HT.build_intervals(events, mapping["tid_host_trace"], run_id, meta["first_ns"], meta["last_ns"])
    comp = host_completeness(run_id, meta, stat, mapping, meta["counts"])
    findings = config_findings(accel, mapping, meta, stat, restore["trace_clock_in_effect"], restore)
    if missing_events:
        findings.append({"code": "EVENTS_UNAVAILABLE", "severity": "info", "text": f"tracepoints not available: {missing_events}"})
    (out / "host_events.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    (out / "vcpu_intervals.jsonl").write_text("\n".join(json.dumps(i) for i in intervals) + "\n", encoding="utf-8")
    (out / "vcpu_mapping.json").write_text(json.dumps(mapping, indent=2) + "\n", encoding="utf-8")
    (out / "host_completeness.json").write_text(json.dumps(comp, indent=2) + "\n", encoding="utf-8")
    summary = {"run_id": run_id, "duration_requested_s": duration, "window_ns": (meta["last_ns"] or 0) - (meta["first_ns"] or 0),
               "contenders": contend, "pin_cpu": pin_cpu, "contention_window_host_ns": contention_window, "during_cmd_rc": rc, "events_traced": ok_events,
               "event_counts": meta["counts"], "mapping": mapping["verification"] | {"tid_qmp": mapping["tid_qmp"],
               "tid_host_trace": mapping["tid_host_trace"]}, "vcpu_state_ns": HT.durations(intervals), "interval_stats": istats,
               "buffer_stats": stat, "restore": restore, "findings": findings,
               "files": {n: sha256_file(out / n) for n in ("host.dat", "qmp_log.jsonl", "host_report.txt", "host_stat.txt")}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _during(cmd: Optional[str], duration: float) -> Optional[int]:
    if cmd:
        return subprocess.run(cmd, shell=True, timeout=duration + 60).returncode
    time.sleep(duration)
    return None


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust host evidence collector")
    ap.add_argument("--qmp", required=True); ap.add_argument("--pidfile", required=True)
    ap.add_argument("--run-id", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--contend", type=int, default=0); ap.add_argument("--pin-cpu", type=int)
    ap.add_argument("--contend-delay", type=float, default=0.0); ap.add_argument("--contend-seconds", type=float)
    ap.add_argument("--during-cmd"); ap.add_argument("--buffer-kb", type=int, default=8192)
    ap.add_argument("--no-kvm-events", action="store_true")
    a = ap.parse_args(argv)
    s = collect(a.qmp, a.pidfile, a.run_id, Path(a.out), a.duration, a.contend, a.pin_cpu, a.during_cmd,
                a.buffer_kb, not a.no_kvm_events, a.contend_delay, a.contend_seconds)
    print(json.dumps({"mapping": s["mapping"]["state"], "vcpu_state_ns": s["vcpu_state_ns"],
                      "lost": s["buffer_stats"].get("lost_total"), "findings": [x["code"] for x in s["findings"]]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
