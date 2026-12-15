"""M3 tests: host trace parsing, interval reconstruction, buffer stats, mapping verification, failure detection.
Synthetic text is labelled; real captures live in results/m3 (QEMU/KVM guest on WSL2, trace-cmd instance capture)."""
import json
import os
import signal
import subprocess
import time
from pathlib import Path

import pytest

from qrt_trust import host_collect as HC
from qrt_trust import host_trace as HT
from qrt_trust import qmp as Q
from qrt_trust import schema as S

ROOT = Path(__file__).resolve().parents[1]
R3 = ROOT / "results" / "m3"
INST = "qrt-syn"


# --- SYNTHETIC trace text helpers ---------------------------------------------------------
def sw(t, cpu, pc, pp, ps, nc, np_):
    return f"{INST}:  {pc}-{pp}  [{cpu:03d}] d..2.  {t // 10**9}.{t % 10**9:09d}: sched_switch:  {pc}:{pp} [120] {ps} ==> {nc}:{np_} [120]"


def wk(t, cpu, c, p):
    return f"{INST}:  <idle>-0  [{cpu:003d}] dNh2.  {t // 10**9}.{t % 10**9:09d}: sched_wakeup:  {c}:{p} [120] CPU:{cpu:03d}"


def parse(lines):
    return HT.parse_report("\n".join(lines) + "\n", "syn", INST, "x.txt", "0" * 64)


V = 100  # vCPU tid in the synthetic trace


def evs(*lines):
    return parse(lines)[0]


# --- parsing -----------------------------------------------------------------------------------
def test_parse_switch_wakeup_migrate_kvm_and_comm_with_spaces():
    ev, meta = parse([
        sw(1_000_000_001, 2, "CPU 0/KVM", V, "S", "swapper/2", 0),
        wk(1_000_000_500, 2, "CPU 0/KVM", V),
        f"{INST}:  migration/1-42  [001] d..3.  1.000000600: sched_migrate_task:  comm=CPU 0/KVM pid={V} prio=120 orig_cpu=2 dest_cpu=5",
        f"{INST}:  CPU 0/KVM-{V}  [005] d..1.  1.000000700: kvm_entry:  vcpu 0 rip 0xffff",
        f"{INST}:  CPU 0/KVM-{V}  [005] d..1.  1.000000800: kvm_exit:  reason EXIT_HLT rip 0xffff info 0 0",
    ])
    assert [e["kind"] for e in ev] == ["SCHED_SWITCH", "SCHED_WAKEUP", "SCHED_MIGRATE", "KVM_ENTRY", "KVM_EXIT"]
    assert ev[0]["timestamp"]["ns"] == 1_000_000_001 and ev[0]["payload"]["prev_comm"] == "CPU 0/KVM"
    assert ev[1]["tid"] == V and ev[2]["dest_cpu"] == 5 and ev[3]["payload"]["vcpu"] == 0
    assert meta["parse_errors"] == 0
    for e in ev:
        assert S.validate(e, "host_event") == []


def test_unparseable_known_event_is_counted_not_dropped():
    ev, meta = parse([f"{INST}:  a-1  [000] d..2.  1.000000001: sched_switch:  garbage payload"])
    assert ev == [] and meta["parse_errors"] == 1 and meta["parse_error_samples"]


def test_loss_marker_is_counted_and_gets_no_invented_timestamp():
    ev, meta = parse(["CPU:3 [14 EVENTS DROPPED]"])
    assert meta["lost_markers"] == 1 and ev == []


def test_empty_trace_has_no_coverage():
    ev, meta = parse([])
    assert ev == [] and meta["first_ns"] is None


# --- buffer stats ---------------------------------------------------------------------------------
STAT = """
Buffer: {b}

CPU: 0
entries: 0
overrun: {o}
commit overrun: 0
bytes: 0
dropped events: {d}
read events: 10

CPU: 1
entries: 0
overrun: 0
commit overrun: 0
bytes: 0
dropped events: 0
read events: 5
"""


def test_stat_parsing_detects_loss_and_other_buffer_is_ignored():
    s = HT.parse_stat(STAT.format(b="mine", o=7, d=3) + STAT.format(b="other", o=1000, d=0), "mine")
    assert s["state"] == "measured" and s["lost_total"] == 10
    assert HT.parse_stat("nothing useful", "mine")["state"] == "unavailable"


# --- intervals ---------------------------------------------------------------------------------------
def tile_ok(iv, tmin, tmax):
    assert iv[0]["start_ns"] == tmin and iv[-1]["end_ns"] == tmax
    for a, b in zip(iv, iv[1:]):
        assert a["end_ns"] == b["start_ns"] and a["end_ns"] > a["start_ns"]
    for i in iv:
        assert S.validate(i, "interval") == []


def build(lines, tmin, tmax):
    return HT.build_intervals(evs(*lines), V, "syn", tmin, tmax)


def test_running_preempted_runnable_running_blocked_wakeup():
    iv, st = build([
        sw(1000, 1, "other", 7, "S", "CPU 0/KVM", V),                 # switch in
        sw(2000, 1, "CPU 0/KVM", V, "R+", "stress", 9),               # preempted -> RUNNABLE
        sw(5000, 1, "stress", 9, "R", "CPU 0/KVM", V),                # back
        sw(6000, 1, "CPU 0/KVM", V, "S", "swapper/1", 0),             # sleeps -> BLOCKED
        wk(8000, 1, "CPU 0/KVM", V),                                  # wakeup -> RUNNABLE
        sw(8500, 1, "swapper/1", 0, "R", "CPU 0/KVM", V),
    ], 500, 9000)
    assert [(i["state"], i["start_ns"], i["end_ns"]) for i in iv] == [
        ("UNKNOWN", 500, 1000), ("RUNNING", 1000, 2000), ("RUNNABLE", 2000, 5000), ("RUNNING", 5000, 6000),
        ("BLOCKED", 6000, 8000), ("RUNNABLE", 8000, 8500), ("RUNNING", 8500, 9000)]
    assert HT.durations(iv)["RUNNABLE"] == 3500 and sum(HT.durations(iv).values()) == 8500
    tile_ok(iv, 500, 9000)
    assert iv[0]["coverage"] == "gap" and not any(st["anomalies"].values())


def test_missing_wakeup_becomes_unknown_not_runnable():
    iv, st = build([sw(1000, 0, "CPU 0/KVM", V, "S", "i", 0), sw(4000, 0, "i", 0, "R", "CPU 0/KVM", V)], 1000, 5000)
    states = [(i["state"], i["start_ns"], i["end_ns"]) for i in iv]
    assert states == [("UNKNOWN", 1000, 4000), ("RUNNING", 4000, 5000)] and st["anomalies"]["missing_wakeup"] == 1
    tile_ok(iv, 1000, 5000)


def test_unobserved_thread_is_all_unknown_gap():
    iv, _ = build([sw(1000, 0, "a", 1, "S", "b", 2)], 0, 3000)
    assert len(iv) == 1 and iv[0]["state"] == "UNKNOWN" and iv[0]["coverage"] == "gap"


def test_migration_counted_and_redundant_wakeup_ignored():
    iv, st = build([
        sw(1000, 1, "x", 1, "S", "CPU 0/KVM", V), sw(2000, 1, "CPU 0/KVM", V, "R", "y", 2),
        sw(2500, 3, "z", 3, "S", "CPU 0/KVM", V), wk(2600, 3, "CPU 0/KVM", V),
    ], 1000, 3000)
    assert st["migrations"] == 1 and st["anomalies"]["redundant_wakeup"] == 1
    tile_ok(iv, 1000, 3000)


def test_switch_out_without_prior_state_keeps_gap():
    iv, _ = build([sw(2000, 0, "CPU 0/KVM", V, "S", "i", 0)], 1000, 3000)
    assert [(i["state"], i["end_ns"]) for i in iv] == [("UNKNOWN", 2000), ("BLOCKED", 3000)]


# --- mapping verification ----------------------------------------------------------------------------------
def kvm_entry(tid, vcpu=0, t=10):
    return evs(f"{INST}:  CPU 0/KVM-{tid}  [000] d..1.  1.{t:09d}: kvm_entry:  vcpu {vcpu} rip 0x1")[0]


def named(tid, comm="CPU 0/KVM", t=1):
    return evs(sw(t, 0, "a", 1, "S", comm, tid))[0]


def vm(events, tid_qmp=50, after=None, qemu_pid=40):
    return HC.verify_mapping("syn", qemu_pid, 0, tid_qmp, after, "kvm", events, 123, ["x"])


def test_mapping_verified_by_comm_and_kvm_entry_with_offset():
    m = vm([named(V), kvm_entry(V)])
    assert m["verification"]["state"] == "verified" and m["tid_host_trace"] == V
    assert m["tid_translation"] == {"method": "pid_namespace_offset", "offset": V - 50}
    assert S.validate(m, "vcpu_mapping") == []


def test_mapping_verified_by_offset_places_qemu_main_thread():
    main = evs(sw(5, 0, "a", 1, "S", "qemu-system-x86", 40 + (V - 50)))[0]
    assert vm([named(V), main])["verification"]["state"] == "verified"


def test_mapping_unverified_without_thread_names_or_confirmation():
    assert vm([named(V, comm="qemu-system-x86")])["verification"]["state"] == "unverified"
    m = vm([named(V)])                                             # name only, nothing independent
    assert m["verification"]["state"] == "unverified" and m["tid_host_trace"] == V


def test_mapping_contradicted_when_kvm_events_come_from_another_tid():
    assert vm([named(V), kvm_entry(V + 5)])["verification"]["state"] == "contradicted"


def test_mapping_contradicted_when_qmp_tid_changes_during_capture():
    assert vm([named(V), kvm_entry(V)], after=51)["verification"]["state"] == "contradicted"


def test_mapping_ambiguous_names_unverified():
    m = vm([named(V), named(V + 1)])
    assert m["verification"]["state"] == "unverified" and m["tid_host_trace"] is None


def test_verified_mapping_without_host_tid_is_impossible_in_schema():
    m = vm([named(V), kvm_entry(V)]); m["tid_host_trace"] = None
    assert S.validate(m, "vcpu_mapping")


# --- findings / completeness ------------------------------------------------------------------------------------
def test_findings_flag_missing_trace_loss_and_unrestored_state():
    ev, meta = parse([])
    unver = vm([])
    stat = {"state": "measured", "lost_total": 4, "cpus": {}}
    restore = {"instance_removed": True, "global_state_unchanged": False}
    codes = {f["code"] for f in HC.config_findings("kvm", unver, meta, stat, "[mono]", restore)}
    assert {"NO_SCHED_SWITCH", "VCPU_MAPPING_UNVERIFIED", "TRACE_LOSS", "TRACE_STATE_NOT_RESTORED"} <= codes
    comp = HC.host_completeness("syn", meta, stat, unver, meta["counts"])
    assert comp["host_trace"]["present"] == "no" and comp["vcpu_mapping"] == "unknown"
    assert S.validate(comp, "evidence_completeness") == []


def test_wrong_trace_clock_is_blocking():
    ev, meta = parse([sw(1, 0, "a", 1, "S", "b", 2)])
    codes = {f["code"] for f in HC.config_findings("kvm", vm([named(V), kvm_entry(V)]), meta,
             {"state": "measured", "lost_total": 0, "cpus": {}}, "[local] global", {"instance_removed": True, "global_state_unchanged": True})}
    assert "TRACE_CLOCK_NOT_MONO" in codes


def test_unexpected_qemu_termination_is_an_error(tmp_path):
    import socket, threading
    p = str(tmp_path / "q.sock"); srv = socket.socket(socket.AF_UNIX); srv.bind(p); srv.listen(1)

    def serve():  # SYNTHETIC QMP peer that sends a greeting, accepts capabilities, then dies mid-session
        c, _ = srv.accept(); f = c.makefile("rw")
        f.write(json.dumps({"QMP": {"version": {}, "capabilities": []}}) + "\n"); f.flush()
        f.readline(); f.write(json.dumps({"return": {}}) + "\n"); f.flush(); f.readline(); c.close()
    threading.Thread(target=serve, daemon=True).start()
    with Q.QMP(p) as q:
        with pytest.raises(Q.QMPError, match="closed"):
            q.execute("query-cpus-fast")


# --- REAL captures (QEMU/KVM + QNX 8.0 on WSL2) -------------------------------------------------------------------------
needs_real = pytest.mark.skipif(not (R3 / "contended" / "summary.json").exists(), reason="M3 evidence not present")


def load(run):
    d = R3 / run
    return d, json.loads((d / "summary.json").read_text())


@needs_real
@pytest.mark.parametrize("run", ["baseline", "contended"])
def test_real_run_artifacts_are_consistent(run):
    d, s = load(run)
    import hashlib
    for n, h in s["files"].items():
        assert hashlib.sha256((d / n).read_bytes()).hexdigest() == h
    assert S.validate(json.loads((d / "vcpu_mapping.json").read_text()), "vcpu_mapping") == []
    assert S.validate(json.loads((d / "host_completeness.json").read_text()), "evidence_completeness") == []
    assert s["mapping"]["state"] == "verified" and s["buffer_stats"]["lost_total"] == 0
    assert s["restore"]["instance_removed"] and s["restore"]["global_state_unchanged"]
    assert not any(f["severity"] == "blocking" for f in s["findings"])
    iv = [json.loads(l) for l in (d / "vcpu_intervals.jsonl").read_text().splitlines() if l]
    tile_ok(iv[:200], iv[0]["start_ns"], iv[:200][-1]["end_ns"])
    tile_ok(iv, iv[0]["start_ns"], iv[-1]["end_ns"])
    assert sum(HT.durations(iv).values()) == s["window_ns"]


@needs_real
def test_real_text_reparses_identically_offline():
    d, s = load("baseline")
    ev, meta = HT.parse_report((d / "host_report.txt").read_text(), "m3-baseline", "qrt-m3-baseline", "host_report.txt", "0" * 64)
    assert meta["parse_errors"] == 0 and meta["counts"] == s["event_counts"]
    assert all(S.validate(e, "host_event") == [] for e in ev)
    m = HC.verify_mapping("m3-baseline", 0, 0, s["mapping"]["tid_qmp"], None, "kvm", ev, None, ["x"])
    assert m["verification"]["state"] == "verified" and m["tid_host_trace"] == s["mapping"]["tid_host_trace"]


@needs_real
def test_real_host_contention_is_observable_in_vcpu_runnable_time():
    _, b = load("baseline")
    _, c = load("contended")
    rb, rc = b["vcpu_state_ns"]["RUNNABLE"], c["vcpu_state_ns"]["RUNNABLE"]
    assert rc > 50 * rb and rc > 1_000_000_000            # contention must dominate runnable time
    gb = [json.loads(l) for l in (R3 / "baseline" / "guest_workload.jsonl").read_text().splitlines()[1:] if l.strip()]
    gc = [json.loads(l) for l in (R3 / "contended" / "guest_workload.jsonl").read_text().splitlines()[1:] if l.strip()]
    assert sum(j["end"] > j["deadline"] for j in gc) > 10 * max(1, sum(j["end"] > j["deadline"] for j in gb))


# --- LIVE tracing tests (root + tracefs + trace-cmd only) ------------------------------------------------------------------
live = pytest.mark.skipif(not (getattr(os, "geteuid", lambda: -1)() == 0 and HT.TRACEFS.exists() and subprocess.call(["which", "trace-cmd"], stdout=subprocess.DEVNULL) == 0),
                          reason="needs root, tracefs and trace-cmd")


@live
def test_trace_session_isolated_and_restores_state(tmp_path):
    s = HT.TraceSession("qrt-test-iso", tmp_path / "t.dat", HT.SCHED_EVENTS[:2], 1024)
    s.start()
    assert "[mono]" in s.clock_in_effect and s.instance_dir.exists()
    time.sleep(0.3)
    r = s.stop()
    assert r["instance_removed"] and r["global_state_unchanged"] and (tmp_path / "t.dat").stat().st_size > 0


@live
def test_forced_trace_loss_is_detected(tmp_path):
    s = HT.TraceSession("qrt-test-loss", tmp_path / "l.dat", HT.SCHED_EVENTS[:2], 4)
    s.start()
    gen = [subprocess.Popen(["bash", "-c", "end=$((SECONDS+3)); while [ $SECONDS -lt $end ]; do sleep 0.0005; done"]) for _ in range(6)]
    os.killpg(s.proc.pid, signal.SIGSTOP)            # starve the userspace readers so kernel ring buffers overflow
    time.sleep(1.5)
    os.killpg(s.proc.pid, signal.SIGCONT)
    for g in gen:
        g.wait()
    s.stop()
    ev, st = HT.run_report(tmp_path / "l.dat")
    stat = HT.parse_stat(st, "qrt-test-loss")
    assert stat["state"] == "measured" and stat["lost_total"] > 0
