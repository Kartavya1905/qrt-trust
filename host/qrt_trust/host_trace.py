"""Host (Linux) scheduler evidence: isolated ftrace capture, report parsing, interval reconstruction, loss checks.

Sections:
  1. TraceSession   - dedicated tracefs instance via `trace-cmd record -B`, restore verification
  2. Report parsing - `trace-cmd report -t` text -> host_event objects (parse errors counted, never dropped silently)
  3. Buffer stats   - `trace-cmd report --stat` -> per-CPU overrun / dropped-event counters
  4. Intervals      - RUNNING / RUNNABLE / BLOCKED / UNKNOWN reconstruction for one thread (tiles the coverage window)
Requires root + tracefs for capture; parsing/reconstruction are pure functions.
"""
from __future__ import annotations

import hashlib
import os
import re
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

from . import SCHEMA_VERSION as SV

TRACEFS = Path("/sys/kernel/tracing")
SCHED_EVENTS = ["sched:sched_switch", "sched:sched_wakeup", "sched:sched_wakeup_new", "sched:sched_migrate_task"]
KVM_EVENTS = ["kvm:kvm_entry", "kvm:kvm_exit"]


class TraceError(Exception):
    pass


# --- 1. capture -----------------------------------------------------------------------
def _global_state() -> dict:
    def rd(n: str) -> str:
        try:
            return (TRACEFS / n).read_text()
        except OSError:
            return "<unreadable>"
    return {"tracing_on": rd("tracing_on").strip(), "current_tracer": rd("current_tracer").strip(),
            "trace_clock": rd("trace_clock").strip(), "set_event_sha256": hashlib.sha256(rd("set_event").encode()).hexdigest()}


def available_events(names: list[str]) -> tuple[list[str], list[str]]:
    ok, missing = [], []
    for n in names:
        sysn, ev = n.split(":")
        (ok if (TRACEFS / "events" / sysn / ev).exists() else missing).append(n)
    return ok, missing


class TraceSession:
    """One dedicated tracing instance. Global tracing settings are snapshotted and compared after stop()."""

    def __init__(self, name: str, out_dat: Path, events: list[str], buffer_kb: int = 8192, clock: str = "mono"):
        self.name, self.out, self.events, self.kb, self.clock = name, Path(out_dat), events, buffer_kb, clock
        self.proc: Optional[subprocess.Popen] = None
        self.before: dict = {}
        self.instance_dir = TRACEFS / "instances" / name
        self.start_mono_ns = self.stop_mono_ns = 0
        self.clock_in_effect = ""

    def start(self, timeout: float = 15.0) -> None:
        if os.geteuid() != 0:
            raise TraceError("tracing needs root")
        if not TRACEFS.exists():
            raise TraceError("tracefs not mounted at /sys/kernel/tracing")
        if self.instance_dir.exists():
            raise TraceError(f"instance {self.name} already exists (stale?)")
        self.before = _global_state()
        cmd = ["trace-cmd", "record", "-B", self.name, "-C", self.clock, "-b", str(self.kb), "-o", str(self.out)]
        for e in self.events:
            cmd += ["-e", e]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        # trace-cmd block-buffers stdout when piped, so readiness is read from tracefs: the instance exists and tracing_on == 1.
        deadline = time.monotonic() + timeout
        while True:
            if self.proc.poll() is not None:
                raise TraceError(f"trace-cmd exited early: {(self.proc.stdout.read() or '')[-300:]}")
            try:
                if (self.instance_dir / "tracing_on").read_text().strip() == "1":
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                self.stop()
                raise TraceError("trace-cmd did not become ready")
            time.sleep(0.05)
        self.start_mono_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        try:
            self.clock_in_effect = (self.instance_dir / "trace_clock").read_text().strip()
        except OSError:
            self.clock_in_effect = "<unreadable>"

    def stop(self) -> dict:
        """Stop recording, remove the instance, verify global settings are unchanged. Returns a restore report."""
        self.stop_mono_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGINT)
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        removed_manually = False
        if self.instance_dir.exists():
            try:
                self.instance_dir.rmdir()
                removed_manually = True
            except OSError:
                pass
        after = _global_state()
        return {"instance_removed": not self.instance_dir.exists(), "removed_manually": removed_manually,
                "global_state_unchanged": after == self.before, "before": self.before, "after": after,
                "trace_clock_in_effect": self.clock_in_effect}


def run_report(dat: Path) -> tuple[str, str]:
    """(events text with ns timestamps, buffer stats text)."""
    ev = subprocess.run(["trace-cmd", "report", "-i", str(dat), "-t"], capture_output=True, text=True, check=True).stdout
    st = subprocess.run(["trace-cmd", "report", "-i", str(dat), "--stat"], capture_output=True, text=True, check=True).stdout
    return ev, st


# --- 2. report parsing ---------------------------------------------------------------------
_SW = re.compile(r"^(?P<pc>.+):(?P<pp>\d+) \[\d+\] (?P<ps>\S+) ==> (?P<nc>.+):(?P<np>\d+) \[\d+\]$")
_WK = re.compile(r"^(?P<c>.+):(?P<p>\d+) \[\d+\] CPU:(?P<cpu>\d+)")
_MG = re.compile(r"^comm=(?P<c>.+?) pid=(?P<p>\d+) prio=\d+ orig_cpu=(?P<o>\d+) dest_cpu=(?P<d>\d+)")
_KV = re.compile(r"^vcpu (?P<v>\d+)")           # kvm_entry
_KX = re.compile(r"^reason (?P<r>\S+)")          # kvm_exit carries no vcpu number; the thread identifies it
_LOSTMARK = re.compile(r"(LOST|DROPPED)", re.I)
_EVENTS = {"sched_switch", "sched_wakeup", "sched_wakeup_new", "sched_migrate_task", "kvm_entry", "kvm_exit"}


def _line_re(instance: str) -> re.Pattern:
    pre = rf"(?:{re.escape(instance)}:)?" if instance else ""
    return re.compile(rf"^{pre}\s*(?P<comm>.+)-(?P<tid>\d+)\s+\[(?P<cpu>\d+)\]\s+\S+\s+(?P<s>\d+)\.(?P<f>\d+):\s+(?P<ev>\w+):\s*(?P<rest>.*)$")


def _ns(sec: str, frac: str) -> int:
    return int(sec) * 1_000_000_000 + int(frac.ljust(9, "0")[:9])


def _ts(ns: int) -> dict:
    return {"clock_domain": "HOST_MONOTONIC", "raw": {"value": ns, "unit": "ns"}, "ns": ns, "ns_state": "measured"}


def parse_report(text: str, run_id: str, instance: str, source_file: str, source_sha: str) -> tuple[list[dict], dict]:
    """-> (host_events, meta). Lines of a known event type that fail to parse are counted in meta['parse_errors']."""
    rx = _line_re(instance)
    prov = {"state": "measured", "source": "trace-cmd report -t", "source_file": source_file,
            "source_sha256": source_sha, "tool": "trace-cmd"}
    events: list[dict] = []
    meta = {"parse_errors": 0, "parse_error_samples": [], "lost_markers": 0, "ignored_lines": 0, "counts": {}}

    def err(line: str) -> None:
        meta["parse_errors"] += 1
        if len(meta["parse_error_samples"]) < 3:
            meta["parse_error_samples"].append(line[:160])

    for line in text.splitlines():
        if not line.strip():
            continue
        if _LOSTMARK.search(line) and "[" in line and "]:" not in line:
            meta["lost_markers"] += 1       # no timestamp is invented for a loss marker; it is kept in meta only
            meta.setdefault("lost_marker_lines", []).append(line.strip()[:160])
            continue
        m = rx.match(line)
        if not m:
            meta["ignored_lines"] += 1
            continue
        ev, rest, cpu, tid, comm = m["ev"], m["rest"], int(m["cpu"]), int(m["tid"]), m["comm"]
        if ev not in _EVENTS:
            continue
        ns = _ns(m["s"], m["f"])
        base = {"schema_version": SV, "event_id": f"{run_id}-h{len(events):07d}", "run_id": run_id,
                "source": "host_ftrace", "timestamp": _ts(ns), "host_cpu": cpu, "comm": comm, "provenance": prov}
        meta["counts"][ev] = meta["counts"].get(ev, 0) + 1
        if ev == "sched_switch":
            x = _SW.match(rest)
            if not x:
                err(line); continue
            events.append(base | {"kind": "SCHED_SWITCH", "tid": tid, "prev_tid": int(x["pp"]), "next_tid": int(x["np"]),
                                  "prev_state": x["ps"], "payload": {"prev_comm": x["pc"], "next_comm": x["nc"]}})
        elif ev in ("sched_wakeup", "sched_wakeup_new"):
            x = _WK.match(rest)
            if not x:
                err(line); continue
            events.append(base | {"kind": "SCHED_WAKEUP", "tid": int(x["p"]), "host_cpu": int(x["cpu"]),
                                  "payload": {"woken_comm": x["c"], "waker_tid": tid, "waker_cpu": cpu, "new": ev.endswith("new")}})
        elif ev == "sched_migrate_task":
            x = _MG.match(rest)
            if not x:
                err(line); continue
            events.append(base | {"kind": "SCHED_MIGRATE", "tid": int(x["p"]), "host_cpu": int(x["o"]), "dest_cpu": int(x["d"]),
                                  "payload": {"comm": x["c"]}})
        elif ev == "kvm_entry":
            x = _KV.match(rest)
            if not x:
                err(line); continue
            events.append(base | {"kind": "KVM_ENTRY", "tid": tid, "payload": {"vcpu": int(x["v"]), "raw": rest}})
        else:  # kvm_exit
            x = _KX.match(rest)
            if not x:
                err(line); continue
            events.append(base | {"kind": "KVM_EXIT", "tid": tid, "payload": {"reason": x["r"], "raw": rest}})
    timed = [e["timestamp"]["ns"] for e in events if e["timestamp"]["ns"] is not None]
    meta["first_ns"], meta["last_ns"] = (min(timed), max(timed)) if timed else (None, None)
    return events, meta


# --- 3. buffer stats ----------------------------------------------------------------------------
def parse_stat(text: str, buffer_name: str = "") -> dict:
    """Per-CPU counters for the named buffer. lost_total = overrun + commit overrun + dropped events."""
    cpus: dict[int, dict[str, int]] = {}
    in_buf = not buffer_name
    cur = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Buffer:"):
            in_buf = (s.split(":", 1)[1].strip() == buffer_name) if buffer_name else True
            cur = None
        elif in_buf and s.startswith("CPU:"):
            cur = int(s.split(":")[1]); cpus[cur] = {}
        elif in_buf and cur is not None and ":" in s:
            k, v = s.split(":", 1)
            k = k.strip().replace(" ", "_")
            if k in ("entries", "overrun", "commit_overrun", "bytes", "dropped_events", "read_events"):
                cpus[cur][k] = int(v.strip())
    if not cpus:
        return {"state": "unavailable", "reason": "no per-CPU buffer statistics found", "cpus": {}}
    lost = sum(c.get("overrun", 0) + c.get("commit_overrun", 0) + c.get("dropped_events", 0) for c in cpus.values())
    return {"state": "measured", "cpus": cpus, "lost_total": lost,
            "entries_left_in_kernel": sum(c.get("entries", 0) for c in cpus.values())}


# --- 4. intervals ----------------------------------------------------------------------------------
def _blocked(prev_state: str) -> bool:
    return not prev_state.startswith("R")


def build_intervals(events: list[dict], tid: int, run_id: str, tmin: int, tmax: int,
                    subject_kind: str = "vcpu", subject_id: str = "0") -> tuple[list[dict], dict]:
    """Reconstruct states of thread `tid` over [tmin, tmax). Segments tile the window without overlap.
    Anything not explained by consecutive consistent events is UNKNOWN (coverage 'gap'), never guessed."""
    rel = [e for e in events if (e["kind"] == "SCHED_SWITCH" and tid in (e["prev_tid"], e["next_tid"]))
           or (e["kind"] == "SCHED_WAKEUP" and e["tid"] == tid)]
    rel.sort(key=lambda e: e["timestamp"]["ns"])
    segs: list[dict] = []
    stats = {"anomalies": {"missing_wakeup": 0, "switch_out_while_not_running": 0, "redundant_wakeup": 0,
                           "running_twice": 0}, "migrations": 0}
    st: Optional[str] = None
    t_cur, cpu, note, start_ev = tmin, None, "", None

    def close(t: int, state: str, cov: str, end_ev: Optional[str], why: str = "") -> None:
        nonlocal t_cur
        t = min(max(t, t_cur), tmax)
        if t > t_cur:
            segs.append({"start": t_cur, "end": t, "state": state, "cov": cov, "cpu": cpu,
                         "note": why or note, "ev": [x for x in (start_ev, end_ev) if x]})
        t_cur = t

    last_run_cpu = None
    for e in rel:
        t, eid = e["timestamp"]["ns"], e["event_id"]
        if t < tmin or t > tmax:
            continue
        if e["kind"] == "SCHED_SWITCH" and e["next_tid"] == tid:
            if st is None:
                close(t, "UNKNOWN", "gap", eid, "no event for thread before first observation")
            elif st == "RUNNING":
                stats["anomalies"]["running_twice"] += 1
                close(t, "UNKNOWN", "gap", eid, "switch-in while believed RUNNING (missed switch-out)")
            elif st == "BLOCKED":
                stats["anomalies"]["missing_wakeup"] += 1
                close(t, "UNKNOWN", "gap", eid, "switched in from BLOCKED without wakeup (wakeup missed)")
            else:
                close(t, "RUNNABLE", "observed", eid)
            if last_run_cpu is not None and e["host_cpu"] != last_run_cpu:
                stats["migrations"] += 1
            last_run_cpu = cpu = e["host_cpu"]
            st, start_ev, note = "RUNNING", eid, ""
        elif e["kind"] == "SCHED_SWITCH":  # prev == tid, switching out
            if st is None:
                close(t, "UNKNOWN", "gap", eid, "no event for thread before first observation")
            elif st == "RUNNING":
                close(t, "RUNNING", "observed", eid)
            else:
                stats["anomalies"]["switch_out_while_not_running"] += 1
                close(t, "UNKNOWN", "gap", eid, f"switch-out while believed {st}")
            st = "BLOCKED" if _blocked(e["prev_state"]) else "RUNNABLE"
            start_ev, note = eid, f"prev_state={e['prev_state']}"
        else:  # wakeup of tid
            if st == "BLOCKED":
                close(t, "BLOCKED", "observed", eid)
                st, start_ev, note = "RUNNABLE", eid, "after wakeup"
            elif st is None:
                close(t, "UNKNOWN", "gap", eid, "no event for thread before first observation")
                st, start_ev, note = "RUNNABLE", eid, "after wakeup"
            else:
                stats["anomalies"]["redundant_wakeup"] += 1
    if st is None:
        close(tmax, "UNKNOWN", "gap", None, "thread never observed in trace")
    else:
        close(tmax, st, "observed", None, note)
    out = []
    for i, s in enumerate(segs):
        ids = s["ev"] or [f"{run_id}-trace-window"]
        out.append({"schema_version": SV, "interval_id": f"{run_id}-t{tid}-i{i:05d}", "run_id": run_id, "layer": "host",
                    "subject": {"kind": subject_kind, "id": subject_id}, "state": s["state"], "coverage": s["cov"],
                    "clock_domain": "HOST_MONOTONIC", "start_ns": s["start"], "end_ns": s["end"],
                    "uncertainty": {"state": "unavailable", "reason": "boundary uncertainty is estimated in M4/M5, not by the collector"},
                    "provenance": {"state": "derived", "source": "host_trace.build_intervals", "derived_from": ids,
                                   **({"note": s["note"]} if s["note"] else {})}})
    return out, stats


def durations(intervals: list[dict]) -> dict[str, int]:
    d: dict[str, int] = {}
    for i in intervals:
        d[i["state"]] = d.get(i["state"], 0) + i["end_ns"] - i["start_ns"]
    return d
