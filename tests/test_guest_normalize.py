"""M2 tests: workload export + kernel trace normalization. Synthetic inputs are labelled; real runs live in results/m2."""
import json
from pathlib import Path

import pytest

from qrt_trust import guest_normalize as G
from qrt_trust import invariants as inv
from qrt_trust import schema as S

ROOT = Path(__file__).resolve().parents[1]
R2 = ROOT / "results" / "m2"
CPS = 1_000_000_000  # SYNTHETIC: 1 cycle == 1 ns for readable arithmetic


# --- synthetic builders (label: synthetic) ------------------------------------------
def syn_header(jobs=2):
    return {"type": "header", "format": G.EXPORT_FORMAT, "cycles_per_sec": CPS, "pid": 50, "tid": 1, "pinned_cpu": 0,
            "priority": 20, "period_us": 10, "deadline_us": 5, "jobs": jobs}


def syn_job(i, rel, start, end, dl):
    return {"type": "job", "i": i, "release": rel, "start": start, "end": end, "deadline": dl, "injected_cycles": 0}


def syn_trace(cps=CPS, lag=100):
    # job0: ok, job1: late. Events are SYNTHETIC text mimicking traceprinter output.
    return f"""TRACE_CYCLES_PER_SEC:: {cps}
 -- KERNEL EVENTS --
t:0x{1000:x} CPU:00 THREAD          :THRUNNING          pid:50 tid:1
t:0x{1000 + lag:x} CPU:00 USREVENT        :EVENT:1            STR:"", d0:0x00000000 d1:0x{1000:08x}
t:0x{1500:x} CPU:00 THREAD          :THNANOSLEEP        pid:50 tid:1
t:0x{1600:x} CPU:00 THREAD          :THRUNNING          pid:9 tid:3
t:0x{2000:x} CPU:00 THREAD          :THREADY            pid:50 tid:1
"""


def test_export_to_measurements_validate_and_outcomes():
    jobs = [syn_job(0, 1000, 1010, 1400, 1500), syn_job(1, 2000, 2010, 2600, 2500)]
    ms = G.measurements_from_export(syn_header(), jobs, "syn", "x.jsonl", "a" * 64)
    assert [m["observed_outcome"] for m in ms] == ["PASS", "FAIL"]
    for m in ms:
        assert S.validate(m, "deadline_measurement") == [] and inv.check_deadline_measurement(m) == []
    assert ms[1]["lateness"]["value"] == 100 and ms[0]["lateness"]["value"] == -100
    assert ms[0]["response_time"]["value"] == 400


def test_truncated_or_malformed_export_rejected(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text(json.dumps(syn_header(jobs=2)) + "\n" + json.dumps(syn_job(0, 1, 2, 3, 4)) + "\n")
    with pytest.raises(ValueError, match="truncated"):
        G.load_export(p)
    p.write_text(json.dumps({**syn_header(), "format": "other"}) + "\n")
    with pytest.raises(ValueError, match="header"):
        G.load_export(p)


def test_trace_parse_states_markers_and_identity():
    ev, meta = G.parse_trace(syn_trace(), "syn", "t.txt", "b" * 64)
    assert meta["cycles_per_sec"] == CPS
    states = [(e["pid"], e["tid"], e["state"]) for e in ev if e["kind"] == "THREAD_STATE"]
    assert states == [(50, 1, "RUNNING"), (50, 1, "BLOCKED"), (9, 3, "RUNNING"), (50, 1, "READY")]
    mk = [e for e in ev if e["kind"] == "APP_START"][0]
    assert (mk["pid"], mk["tid"]) == (50, 1) and mk["provenance"]["state"] == "derived"
    for e in ev:
        assert S.validate(e, "guest_event") == []


def test_marker_without_running_thread_has_unknown_identity():
    txt = "TRACE_CYCLES_PER_SEC:: 1000000000\n -- KERNEL EVENTS --\n" \
          't:0x10 CPU:00 USREVENT        :EVENT:1            STR:"", d0:0x00000000 d1:0x0000000f\n'
    ev, _ = G.parse_trace(txt, "syn", "t.txt", "b" * 64)
    assert "pid" not in ev[0] and ev[0]["provenance"]["state"] == "measured"


def test_missing_trace_cps_rejected():
    with pytest.raises(ValueError):
        G.parse_trace("no header\n", "syn", "t.txt", "b" * 64)


def test_clock_relation_verified_and_contradicted():
    jobs = [syn_job(0, 1000, 1000, 1400, 1500)]
    ev, meta = G.parse_trace(syn_trace(), "syn", "t.txt", "b" * 64)
    ev = [e for e in ev if e["kind"] != "APP_COMPLETE"]
    rel = G.clock_relation(syn_header(1), jobs, ev, meta["cycles_per_sec"])
    assert rel["state"] == "verified" and rel["lag_cycles_max"] == 100
    # different epoch: marker payload no longer matches the export
    jobs[0]["start"] = 999999
    assert G.clock_relation(syn_header(1), jobs, ev, CPS)["state"] == "contradicted"
    # different rate: never verified
    jobs[0]["start"] = 1000
    assert G.clock_relation(syn_header(1), jobs, ev, CPS + 5)["state"] != "verified"
    # no markers at all: unverified, not assumed
    assert G.clock_relation(syn_header(1), jobs, [], CPS)["state"] == "unverified"


def test_job_window_states():
    ev, _ = G.parse_trace(syn_trace(), "syn", "t.txt", "b" * 64)
    assert G.job_window_states(ev, 50, 1, 1000, 1600) == [(1000, "RUNNING"), (1500, "BLOCKED")]


# --- real QNX 8.0 captures (m2: pass-only run without trace, delay-injected run with kernel trace) ----
needs_real = pytest.mark.skipif(not (R2 / "b.jsonl").exists(), reason="M2 evidence not present")


@needs_real
def test_real_pass_run_has_no_misses():
    h, jobs = G.load_export(R2 / "a.jsonl")
    ms = G.measurements_from_export(h, jobs, "m2-pass", "a.jsonl", G.sha256_file(R2 / "a.jsonl"))
    assert len(ms) == 100 and all(m["observed_outcome"] == "PASS" for m in ms)
    assert all(S.validate(m, "deadline_measurement") == [] and inv.check_deadline_measurement(m) == [] for m in ms)


@needs_real
def test_real_delay_run_misses_match_injection_and_markers_associate():
    h, jobs = G.load_export(R2 / "b.jsonl")
    ms = G.measurements_from_export(h, jobs, "m2b", "b.jsonl", G.sha256_file(R2 / "b.jsonl"))
    failed = {j["i"] for j, m in zip(jobs, ms) if m["observed_outcome"] == "FAIL"}
    injected = {j["i"] for j in jobs if j["injected_cycles"] > 0}
    assert failed == injected and len(failed) == 10          # intended delay vs observed outcome (M2 sanity only)
    txt = (R2 / "b.txt").read_text(encoding="utf-8")
    ev, meta = G.parse_trace(txt, "m2b", "b.txt", G.sha256_file(R2 / "b.txt"))
    markers = [e for e in ev if e["kind"] in ("APP_START", "APP_COMPLETE")]
    assert len(markers) == 200
    assert all((e.get("pid"), e.get("tid")) == (h["pid"], h["tid"]) for e in markers)
    assert all(S.validate(e, "guest_event") == [] for e in ev)
    rel = G.clock_relation(h, jobs, ev, meta["cycles_per_sec"])
    assert rel["state"] == "verified" and rel["n_mismatched_markers"] == 0
    states = {e["state"] for e in G.thread_events(ev, h["pid"], h["tid"])}
    assert {"RUNNING", "READY", "BLOCKED"} <= states


@needs_real
def test_saved_summary_matches_recomputation():
    s = json.loads((R2 / "run_b" / "summary.json").read_text(encoding="utf-8"))
    assert (s["jobs"], s["fail"], s["pass"]) == (100, 10, 90)
    assert s["clock_relation"]["state"] == "verified"
    assert s["inputs"]["b.jsonl"] == G.sha256_file(R2 / "b.jsonl")
