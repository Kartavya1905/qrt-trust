"""M5 tests: correlation and deterministic attribution. SYNTHETIC cases are labelled; REAL cases use results/m5
(QNX guest + QEMU/KVM host on WSL2, controlled scenarios: app delay, host contention, guest higher-priority hog, natural)."""
import copy
import gzip
import json
import random
from pathlib import Path

import pytest

from qrt_trust import attribute as A
from qrt_trust import clock_sync as CS
from qrt_trust import correlate as C
from qrt_trust import guest_normalize as GN
from qrt_trust import schema as S
from test_clock_sync import CPS, synth

ROOT = Path(__file__).resolve().parents[1]
R5 = ROOT / "results" / "m5"
POL = {**A.POLICY}
MS = 1_000_000


# --- SYNTHETIC: decision procedure on hand-made views --------------------------------------------------------------------
def view(dl=0, du=None, gl=0, gu_extra=0, run=2 * MS, blk=0, rdl=0, rdu=None, kdl=0, kdu=None, host_blocked=(0, 0), guest=True, unknown=0, extrap=False):
    du = dl if du is None else du
    rdu = rdl if rdu is None else rdu
    kdu = kdl if kdu is None else kdu
    v = C.JobView(True, window_guest_ns=10 * MS, mapping_halfwidth_ns=200_000, extrapolated=extrap)
    v.host = {"descheduled": (dl, du), "blocked": host_blocked, "unknown_possible": (0, 0),
              "desched_in_RUNNING": (rdl, rdu), "desched_in_READY": (0, 0), "desched_in_BLOCKED": (kdl, kdu)}
    v.guest_ns = {"RUNNING": run, "READY": gl, "BLOCKED": blk, "OTHER": 0, "UNKNOWN": unknown} if guest else {"unavailable": True}
    return v


def dec(v, L=3 * MS, drel=5 * MS, floor=1 * MS, ok=True, why=""):
    return A.decide(v, L, drel, floor, ok, why, POL)


def test_insufficient_context_abstains_with_unavailable_bounds():
    d = dec(view(dl=10 * MS), ok=False, why="clock alignment unreliable (X)")
    assert d["classification"] == "UNKNOWN" and d["quality"] == "INSUFFICIENT" and "unreliable" in d["abstain"]
    assert all(b["state"] == "unavailable" for b in d["bounds"].values()) and d["contribution"] == "NOT_ESTABLISHED"
    bad = C.JobView(False, "window outside calibration")
    assert dec(bad)["classification"] == "UNKNOWN"


def test_application_when_own_demand_exceeds_budget_even_after_removing_host_steal():
    assert dec(view(run=7 * MS, rdl=0, rdu=1 * MS), L=3 * MS)["classification"] == "APPLICATION"
    # steal could explain the long RUNNING time -> cannot claim application
    assert dec(view(run=7 * MS, rdl=0, rdu=3 * MS, dl=0, du=3 * MS), L=3 * MS)["classification"] != "APPLICATION"


def test_host_interference_needs_certain_overlap_at_least_lateness():
    d = dec(view(dl=4 * MS, du=4 * MS))
    assert d["classification"] == "HOST_INTERFERENCE" and d["contribution"] == "BOUNDED_BY_OVERLAP"
    d2 = dec(view(dl=2 * MS, du=5 * MS))                                     # possible but not certain -> abstain
    assert d2["classification"] == "UNKNOWN" and "do not cover" in d2["abstain"]


def test_guest_scheduling_and_possible_host_overlap_is_only_an_alternative():
    d = dec(view(gl=4 * MS, dl=0, du=2 * MS))
    assert d["classification"] == "GUEST_SCHEDULING"
    assert any("possible but not certain" in a for a in d["alternatives"])


def test_mixed_requires_both_certain_and_significant_and_never_sums_overlaps():
    assert dec(view(dl=4 * MS, gl=2 * MS))["classification"] == "MIXED"
    assert dec(view(dl=4 * MS, gl=50_000))["classification"] == "HOST_INTERFERENCE"      # guest part below significance
    assert dec(view(gl=4 * MS, dl=2 * MS))["classification"] == "MIXED"
    assert dec(view(gl=2 * MS, dl=2 * MS), L=3 * MS)["classification"] == "UNKNOWN"   # each < L; disjointness unprovable so not summed


def test_emulation_or_timer_needs_floor_and_excess_after_steal():
    v = view(blk=6 * MS, kdl=0, kdu=0)
    assert dec(v, floor=1 * MS)["classification"] == "EMULATION_OR_TIMER_SUSPECTED"
    assert dec(v, floor=None)["classification"] == "UNKNOWN"                      # cannot separate timer effects without a floor
    assert dec(view(blk=6 * MS, kdl=0, kdu=5 * MS, dl=0, du=5 * MS), floor=1 * MS)["classification"] == "UNKNOWN"   # steal could explain the wait


def test_no_attributed_interference_only_with_complete_evidence_and_floor():
    d = dec(view(blk=1 * MS))
    assert d["classification"] == "NO_ATTRIBUTED_INTERFERENCE" and d["quality"] == "COMPLETE" and d["contribution"] == "NOT_ESTABLISHED"
    assert dec(view(blk=1 * MS), floor=None)["classification"] == "UNKNOWN"
    assert dec(view(blk=1 * MS, unknown=2 * MS))["classification"] == "UNKNOWN"          # part of guest timeline unknown
    assert dec(view(blk=1 * MS, extrap=True))["classification"] == "UNKNOWN"
    assert dec(view(blk=1 * MS, du=300_000))["classification"] == "UNKNOWN"              # host overlap possible above min


def test_without_guest_trace_nothing_is_excluded():
    d = dec(view(dl=4 * MS, guest=False))
    assert d["classification"] == "HOST_INTERFERENCE" and d["quality"] == "PARTIAL" and any("guest" in a for a in d["alternatives"])
    assert d["bounds"]["guest_scheduling"]["state"] == "unavailable"
    assert dec(view(guest=False))["classification"] == "UNKNOWN"


def test_unexplained_bound_never_negative_and_consistent():
    d = dec(view(dl=1 * MS, du=2 * MS, gl=0), L=10 * MS)
    u = d["bounds"]["unexplained"]
    assert 0 <= u["lower_ns"] <= u["upper_ns"] <= 10 * MS


def test_decision_is_deterministic_and_class_implies_evidence_property():
    rnd = random.Random(7)
    for _ in range(3000):
        dl = rnd.choice([0, 0, 50_000, 300_000, 2 * MS, 6 * MS]); du = dl + rnd.choice([0, 100_000, 3 * MS])
        gl = rnd.choice([0, 0, 200_000, 2 * MS, 5 * MS]); L = rnd.choice([20_000, 1 * MS, 3 * MS, 8 * MS])
        v = view(dl=dl, du=du, gl=gl, run=rnd.choice([1 * MS, 4 * MS, 9 * MS]), blk=rnd.choice([0, 1 * MS, 5 * MS]),
                 rdu=rnd.choice([0, 2 * MS]), kdu=rnd.choice([0, 3 * MS]), unknown=rnd.choice([0, 0, MS]), guest=rnd.random() > .1)
        fl = rnd.choice([None, 1 * MS])
        d1, d2 = dec(v, L=L, floor=fl), dec(copy.deepcopy(v), L=L, floor=fl)
        assert d1 == d2
        c = d1["classification"]
        if c == "HOST_INTERFERENCE":
            assert dl >= L and dl >= 100_000
        if c == "GUEST_SCHEDULING":
            assert gl >= L and gl >= 100_000
        if c == "MIXED":
            assert dl >= 100_000 and gl >= 100_000
        if c in ("HOST_INTERFERENCE", "GUEST_SCHEDULING", "MIXED"):
            assert d1["contribution"] == "BOUNDED_BY_OVERLAP"
        else:
            assert d1["contribution"] == "NOT_ESTABLISHED"
        if c == "NO_ATTRIBUTED_INTERFERENCE":
            assert fl is not None and du < 100_000 and d1["quality"] == "COMPLETE"
        if c == "UNKNOWN":
            assert d1["abstain"]
        for b in d1["bounds"].values():
            assert b.get("state") == "unavailable" or 0 <= b["lower_ns"] <= b["upper_ns"]


# --- SYNTHETIC: correlation with a ground-truth clock -------------------------------------------------------------------
G0, B, A_TRUE = 10**12, 5_000_000_000, 0.4


def g_at(host_ns):   # guest cycles at which the ground-truth host clock reads host_ns
    return int(G0 + (host_ns - B) / A_TRUE)


def mk_alignment():
    m, truth = synth(n=300, seed=11)
    al = CS.fit(m, "syn", CPS)
    assert al.reliable
    return al


def host_iv(spans, lo=10 * 10**9, hi=17 * 10**9):
    """spans: [(start,end,state)] tiling [lo,hi)."""
    out = []
    for i, (a, b, st) in enumerate(spans):
        out.append({"interval_id": f"h{i}", "clock_domain": "HOST_MONOTONIC", "start_ns": a, "end_ns": b, "state": st})
    return out


def gev(pid, tid, items):
    return [{"kind": "THREAD_STATE", "pid": pid, "tid": tid, "state": st, "timestamp": {"raw": {"value": g_at(t), "unit": "cycles"}}} for t, st in items]


def test_host_timeline_overlap_and_gaps():
    h = C.HostTimeline(host_iv([(100, 200, "RUNNING"), (200, 300, "RUNNABLE"), (300, 400, "BLOCKED")]))
    assert h.overlap(150, 350) == {"RUNNING": 50, "RUNNABLE": 100, "BLOCKED": 50, "UNKNOWN": 0}
    o = h.overlap(50, 450)
    assert o["UNKNOWN"] == 100 and o["RUNNABLE"] == 100                          # outside covered span = no evidence
    assert C.HostTimeline([]).overlap(0, 10)["UNKNOWN"] == 10


def test_guest_timeline_segments_and_unknown_before_first_event():
    gt = C.GuestTimeline([{"kind": "THREAD_STATE", "pid": 1, "tid": 1, "state": s, "timestamp": {"raw": {"value": t}}} for t, s in [(100, "RUNNING"), (200, "READY"), (250, "RUNNING")]], 1, 1)
    assert gt.segments(50, 300) == [(50, 100, "UNKNOWN"), (100, 200, "RUNNING"), (200, 250, "READY"), (250, 300, "RUNNING")]
    assert gt.segments(120, 130) == [(120, 130, "RUNNING")]


def test_synthetic_host_steal_found_within_certain_possible_bounds_and_classified():
    al = mk_alignment()
    t0 = 12 * 10**9
    ivs = host_iv([(10 * 10**9, t0 + 2 * MS, "RUNNING"), (t0 + 2 * MS, t0 + 8 * MS, "RUNNABLE"), (t0 + 8 * MS, 17 * 10**9, "RUNNING")])
    ev = gev(1, 1, [(t0 - MS, "BLOCKED"), (t0, "READY"), (t0 + 100_000, "RUNNING")])
    v = C.job_view(al, C.HostTimeline(ivs), C.GuestTimeline(ev, 1, 1), g_at(t0), g_at(t0 + 10 * MS), CPS)
    assert v.ok
    dl, du = v.host["descheduled"]
    hw = al.record["uncertainty"]["halfwidth_ns_max"]
    assert dl <= 6 * MS <= du + 1 and 6 * MS - dl <= 2 * hw + 2 and du - 6 * MS <= 2 * hw + 2          # truth (6 ms) bracketed; slack bounded by clock uncertainty
    assert v.guest_ns["READY"] == pytest.approx(100_000, abs=2000)


def synthetic_run(steal=True):
    al = mk_alignment()
    t0 = 12 * 10**9
    st = [(10 * 10**9, t0 + 2 * MS, "RUNNING"), (t0 + 2 * MS, t0 + 8 * MS, "RUNNABLE" if steal else "RUNNING"), (t0 + 8 * MS, 17 * 10**9, "RUNNING")]
    ev = gev(1, 1, [(t0 - MS, "BLOCKED"), (t0, "READY"), (t0 + 100_000, "RUNNING")])
    gc = lambda t: {"clock_domain": "GUEST_CLOCKCYCLES", "raw": {"value": g_at(t), "unit": "cycles"}, "ns": 0, "ns_state": "derived"}  # noqa: E731
    q = lambda v: {"state": "derived", "unit": "ns", "value": v}  # noqa: E731
    m = {"run_id": "syn", "sample_id": "syn-j0", "release_time": gc(t0), "completion_time": gc(t0 + 10 * MS),
         "deadline_time": gc(t0 + 6 * MS), "start_time": gc(t0 + 100_000), "relative_deadline_ns": 6 * MS, "observed_outcome": "FAIL",
         "lateness": q(4 * MS), "response_time": q(10 * MS)}
    mp = {"verification": {"state": "verified"}}
    return al, m, host_iv(st), ev, mp


def test_attribute_run_end_to_end_synthetic_truth_host_interference():
    al, m, ivs, ev, mp = synthetic_run()
    res, summ = A.attribute_run([m], "syn", al, ivs, mp, [], ev, CPS, (1, 1), floor_ns=1 * MS)
    assert len(res) == 1 and res[0]["classification"] == "HOST_INTERFERENCE" and res[0]["lateness_contribution"] == "BOUNDED_BY_OVERLAP"
    assert S.validate(res[0], "attribution_result") == []
    al2, m2, ivs2, ev2, mp2 = synthetic_run(steal=False)                       # same job, no steal
    res2, _ = A.attribute_run([m2], "syn", al2, ivs2, mp2, [], ev2, CPS, (1, 1), floor_ns=1 * MS)
    assert res2[0]["classification"] not in ("HOST_INTERFERENCE", "MIXED")          # no steal in the trace -> never blamed on the host


def test_attribute_run_refuses_on_bad_context_and_ignores_pass_jobs():
    al, m, ivs, ev, mp = synthetic_run()
    pass_job = copy.deepcopy(m); pass_job["sample_id"] = "syn-j1"; pass_job["observed_outcome"] = "PASS"; pass_job["lateness"]["value"] = -1
    res, _ = A.attribute_run([m, pass_job], "syn", al, ivs, mp, [], ev, CPS, (1, 1), floor_ns=1 * MS)
    assert [r["sample_id"] for r in res] == ["syn-j0"]                              # PASS never attributed
    for mapping, findings in ((({"verification": {"state": "unverified"}}), []), (({"verification": {"state": "contradicted"}}), []),
                              (mp, [{"code": "TRACE_LOSS", "severity": "blocking", "text": "x"}])):
        r, s = A.attribute_run([m], "syn", al, ivs, mapping, findings, ev, CPS, (1, 1), floor_ns=1 * MS)
        assert r[0]["classification"] == "UNKNOWN" and r[0]["evidence_quality"] == "INSUFFICIENT" and not s["context_ok"]
    bad, _ = synth(n=300, step_at=150, step_ns=5_000_000)                           # clock step -> unreliable alignment
    r, s = A.attribute_run([m], "syn", CS.fit(bad, "syn", CPS), ivs, mp, [], ev, CPS, (1, 1), floor_ns=1 * MS)
    assert r[0]["classification"] == "UNKNOWN" and "unreliable" in r[0]["abstention_reason"]


def test_job_outside_calibration_window_is_unknown_not_guessed():
    al, m, ivs, ev, mp = synthetic_run()
    far = copy.deepcopy(m)
    for k in ("release_time", "completion_time"):
        far[k]["raw"]["value"] += 30 * CPS
    r, _ = A.attribute_run([far], "syn", al, ivs, mp, [], ev, CPS, (1, 1), floor_ns=1 * MS)
    assert r[0]["classification"] == "UNKNOWN" and "calibration" in r[0]["abstention_reason"]


def test_missing_host_evidence_is_possible_never_certain():
    al, m, _, ev, mp = synthetic_run()
    r, _ = A.attribute_run([m], "syn", al, [], mp, [], ev, CPS, (1, 1), floor_ns=1 * MS)         # empty host trace
    b = r[0]["bounds"]["host_descheduled"]
    assert b["lower_ns"] == 0 and b["upper_ns"] > 0 and r[0]["classification"] != "HOST_INTERFERENCE"


# --- REAL ---------------------------------------------------------------------------------------------------------------------------
needs_real = pytest.mark.skipif(not (R5 / "natural" / "attr" / "summary.json").exists(), reason="M5 evidence not present")


def results(n):
    return [json.loads(l) for l in (R5 / n / "attr" / "attribution_results.jsonl").read_text().splitlines() if l.strip()]


def meas(n):
    return {m["sample_id"]: m for m in (json.loads(l) for l in (R5 / n / "attr" / "deadline_measurements.jsonl").read_text().splitlines() if l.strip())}


def counts(n):
    c = {}
    for r in results(n):
        c[r["classification"]] = c.get(r["classification"], 0) + 1
    return c


@needs_real
@pytest.mark.parametrize("n", ["app", "host", "guest", "natural"])
def test_real_results_valid_failonly_and_consistent(n):
    ms, rs = meas(n), results(n)
    assert len(rs) == sum(m["observed_outcome"] == "FAIL" for m in ms.values())            # exactly the observed FAILs are attributed
    for r in rs:
        assert S.validate(r, "attribution_result") == [] and ms[r["sample_id"]]["observed_outcome"] == "FAIL"
        L = ms[r["sample_id"]]["lateness"]["value"]
        b = r["bounds"]
        if r["classification"] == "HOST_INTERFERENCE":
            assert b["host_descheduled"]["lower_ns"] >= L
        if r["classification"] == "GUEST_SCHEDULING":
            assert b["guest_scheduling"]["lower_ns"] >= L
        if r["classification"] == "UNKNOWN":
            assert r["abstention_reason"]
    s = json.loads((R5 / n / "attr" / "summary.json").read_text())
    assert s["context_ok"] and s["alignment"]["reliable"]


@needs_real
def test_real_controlled_scenarios_get_the_expected_dominant_class():
    a, h, g, nat = counts("app"), counts("host"), counts("guest"), counts("natural")
    assert a.get("APPLICATION", 0) >= 0.9 * sum(a.values())                      # injected application delay
    assert g.get("GUEST_SCHEDULING", 0) >= 0.7 * sum(g.values())                 # higher-priority guest hog
    assert h.get("HOST_INTERFERENCE", 0) + h.get("MIXED", 0) >= 0.7 * sum(h.values())   # host busy loops on the vCPU's CPU
    assert h.get("HOST_INTERFERENCE", 0) > a.get("HOST_INTERFERENCE", 0) + g.get("HOST_INTERFERENCE", 0)
    assert g.get("APPLICATION", 0) < 0.2 * sum(g.values())
    assert sum(nat.values()) > 0


@needs_real
def test_real_host_classes_cluster_in_the_contention_period():
    ms = meas("host")
    cps = json.loads((R5 / "host" / "sync" / "summary.json").read_text())["guest_cycles_per_sec"]
    t0 = min(m["release_time"]["raw"]["value"] for m in ms.values())
    hits = sorted((ms[r["sample_id"]]["release_time"]["raw"]["value"] - t0) / cps for r in results("host")
                  if r["classification"] in ("HOST_INTERFERENCE", "MIXED"))
    core = hits[int(.05 * len(hits)):int(.95 * len(hits))]
    assert 1.0 < core[0] and core[-1] < 3.5                                         # contention ran from ~+2.5 s for 1.5 s (trace start offset ~+1 s)


@needs_real
def test_real_offline_reproduction_of_one_scenario():
    n = "guest"
    d = R5 / n
    header, jobs = GN.load_export(d / "w.jsonl")
    ms = GN.measurements_from_export(header, jobs, f"m5-{n}", "w.jsonl", GN.sha256_file(d / "w.jsonl"))
    text = gzip.decompress((d / "guest.txt.gz").read_bytes()).decode()
    events, _ = GN.parse_trace(text, f"m5-{n}", "guest.txt", "0" * 64)
    jl = lambda p: [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]  # noqa: E731
    al = CS.fit(jl(d / "sync" / "sync_exchanges.jsonl"), f"m5-{n}", header["cycles_per_sec"])
    hs = json.loads((d / "host" / "summary.json").read_text())
    res, _ = A.attribute_run(ms, f"m5-{n}", al, jl(d / "host" / "vcpu_intervals.jsonl"), json.loads((d / "host" / "vcpu_mapping.json").read_text()),
                             hs["findings"], events, header["cycles_per_sec"], (header["pid"], header["tid"]))
    stored = results(n)
    assert [(r["sample_id"], r["classification"], r["bounds"]) for r in res] == [(r["sample_id"], r["classification"], r["bounds"]) for r in stored]
