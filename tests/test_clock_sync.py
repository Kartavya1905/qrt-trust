"""M4 tests: clock alignment. SYNTHETIC tests use generated exchanges with a KNOWN ground-truth clock relation (labelled);
REAL tests use results/m4 (QNX guest <-> Linux host over TCP on QEMU/KVM)."""
import copy
import json
import random
from pathlib import Path

import pytest

from qrt_trust import clock_sync as CS
from qrt_trust import schema as S
from qrt_trust import SCHEMA_VERSION as SV

ROOT = Path(__file__).resolve().parents[1]
R4 = ROOT / "results" / "m4"
CPS = 2_500_000_000
A_TRUE = 0.4000000   # ns per cycle  (host rate 2.5 GHz)


def mk(seq, htx, grx, gtx, hrx, rid="syn"):
    g = lambda c: {"clock_domain": "GUEST_CLOCKCYCLES", "raw": {"value": c, "unit": "cycles"}, "ns": c * 10**9 // CPS, "ns_state": "derived"}
    h = lambda v: {"clock_domain": "HOST_MONOTONIC", "raw": {"value": v, "unit": "ns"}, "ns": v, "ns_state": "measured"}
    return {"schema_version": SV, "run_id": rid, "sync_id": f"{rid}-s{seq:05d}", "seq": seq, "initiator": "host", "channel": "syn",
            "host_tx": h(htx), "guest_rx": g(grx), "guest_tx": g(gtx), "host_rx": h(hrx),
            "provenance": {"state": "synthetic", "source": "test"}}


def synth(n=300, step_ms=20, a=A_TRUE, b=5_000_000_000, seed=1, fwd=(80_000, 400_000), back=(80_000, 400_000), gturn=(5_000, 20_000),
          nonlin=None, step_at=None, step_ns=0):
    """SYNTHETIC: truth is host = a*g + b (+optional nonlinearity/step). One-way delays random; returns markers and the truth fn."""
    rnd = random.Random(seed)
    out = []
    g0 = 10**12

    def truth(g):
        t = a * (g - g0) + b
        if nonlin:
            t += nonlin * ((g - g0) / (CPS)) ** 2
        return t
    for i in range(n):
        htx = 10**10 + i * step_ms * 10**6 + rnd.randint(0, 5000)
        grx = int(g0 + (htx + rnd.randint(*fwd) - b) / a)           # guest receives after a forward delay
        gtx = grx + rnd.randint(*gturn)
        hrx = int(truth(gtx) + rnd.randint(*back))                    # host receives after a backward delay
        if step_at is not None and i >= step_at:
            htx += step_ns; hrx += step_ns
        out.append(mk(i, htx, grx, gtx, hrx))
    return out, truth


# --- SYNTHETIC: recovery -----------------------------------------------------------------------------------
def test_synthetic_truth_is_inside_bounds_and_rate_recovered():
    for seed in range(5):
        mk_, truth = synth(seed=seed)
        al = CS.fit(mk_, "syn", CPS)
        assert al.reliable, al.record["reliability"]
        r = al.record["rate"]
        assert r["a_lo"] <= A_TRUE <= r["a_hi"]
        g0, g1 = al.window
        for g in range(g0, g1, (g1 - g0) // 25):
            lo, est, hi, _ = al.to_host_bounds(g, CPS)
            assert lo <= truth(g) <= hi, (seed, g)
        assert S.validate(al.record, "clock_alignment") == []
        assert al.record["uncertainty"]["basis"] == "empirical" and al.record["uncertainty"]["assumptions"]


def test_bounds_shrink_with_lower_delay_and_stay_honest_with_asymmetry():
    lo_, _ = synth(fwd=(20_000, 60_000), back=(20_000, 60_000), seed=3)
    hi_, _ = synth(fwd=(20_000, 900_000), back=(20_000, 900_000), seed=3)
    a, b = CS.fit(lo_, "syn", CPS), CS.fit(hi_, "syn", CPS)
    assert a.record["uncertainty"]["halfwidth_ns_max"] < b.record["uncertainty"]["halfwidth_ns_max"]
    asym, truth = synth(fwd=(10_000, 20_000), back=(300_000, 900_000), seed=4)     # strongly asymmetric path
    al = CS.fit(asym, "syn", CPS)
    g = (al.window[0] + al.window[1]) // 2
    lo, est, hi, _ = al.to_host_bounds(g, CPS)
    assert lo <= truth(g) <= hi


def test_estimate_is_inside_bounds():
    m, _ = synth()
    al = CS.fit(m, "syn", CPS)
    g = (al.window[0] + al.window[1]) // 2
    lo, est, hi, ex = al.to_host_bounds(g, CPS)
    assert lo <= est <= hi and not ex


# --- SYNTHETIC: rejection / unreliable ---------------------------------------------------------------------------
def reasons(markers):
    return CS.fit(markers, "syn", CPS).record["reliability"]["reasons"]


def test_clock_step_makes_causality_infeasible_and_unreliable():
    m, _ = synth(n=300, step_at=150, step_ns=5_000_000)       # host clock jumps 5 ms mid-run
    al = CS.fit(m, "syn", CPS)
    assert not al.reliable and "CAUSALITY_INFEASIBLE" in al.record["reliability"]["reasons"]
    assert al.record["model"]["state"] == "unavailable"
    with pytest.raises(CS.ClockSyncError):
        al.to_host_bounds(10**12 + 10**9, CPS)


def test_nonlinear_clock_is_not_silently_accepted():
    m, _ = synth(n=300, nonlin=2_000_000.0, seed=2)             # 2 ms/s^2 curvature: not affine
    r = reasons(m)
    assert any(x in r for x in ("CAUSALITY_INFEASIBLE", "INTERPOLATION_FAILED", "UNCERTAINTY_TOO_LARGE"))


def test_too_few_and_too_short_are_unreliable():
    m, _ = synth(n=10)
    assert "TOO_FEW_EXCHANGES" in reasons(m)
    m2, _ = synth(n=60, step_ms=10)                                # 0.6 s span
    assert "SPAN_TOO_SHORT" in reasons(m2)
    assert not CS.fit([], "syn", CPS).reliable and not CS.fit(synth(n=2)[0], "syn", CPS).reliable


def test_huge_delays_give_uncertainty_too_large():
    m, _ = synth(fwd=(3_000_000, 4_000_000), back=(3_000_000, 4_000_000), seed=5)
    assert "UNCERTAINTY_TOO_LARGE" in reasons(m)


def test_bad_exchanges_are_rejected_individually_and_reported():
    m, _ = synth()
    bad = copy.deepcopy(m)
    bad[5]["host_rx"]["raw"]["value"] = bad[5]["host_tx"]["raw"]["value"] - 1          # rx before tx
    bad[6]["guest_tx"]["raw"]["value"] = bad[6]["guest_rx"]["raw"]["value"] - 1        # guest tx before rx
    bad[7]["guest_rx"]["clock_domain"] = "HOST_MONOTONIC"                              # wrong domain
    bad[8]["sync_id"] = bad[9]["sync_id"]                                              # duplicate id
    bad[10]["host_tx"] = {"state": "unavailable", "reason": "not captured"}            # unavailable boundary
    al = CS.fit(bad, "syn", CPS)
    rej = {r["sync_id"]: r["reason"] for r in al.record["calibration"]["rejects"]}
    assert al.record["calibration"]["n_rejected"] == 5 and len(rej) == 5
    assert al.record["calibration"]["n_exchanges_used"] == len(m) - 5
    assert al.reliable                                            # 5/300 is below the reject limit; truth still bounded


def test_many_rejects_or_missing_exchanges_flag_unreliable():
    m, _ = synth()
    lossy = [x for i, x in enumerate(m) if i % 3]                 # 1/3 of sequence numbers never observed
    assert "TOO_MANY_REJECTS_OR_MISSING" in reasons(lossy)


def test_non_monotonic_host_clock_is_fatal():
    m, _ = synth()
    m[100]["host_tx"]["raw"]["value"] = m[50]["host_tx"]["raw"]["value"]
    m[100]["host_rx"]["raw"]["value"] = m[100]["host_tx"]["raw"]["value"] + 100000
    al = CS.fit(m, "syn", CPS)
    assert any(r.startswith("FATAL") for r in al.record["reliability"]["reasons"]) and not al.reliable


def test_extrapolation_beyond_margin_refused():
    m, _ = synth()
    al = CS.fit(m, "syn", CPS)
    with pytest.raises(CS.ClockSyncError, match="outside calibration window"):
        al.to_host_bounds(al.window[1] + 5 * CPS, CPS)
    lo, est, hi, ex = al.to_host_bounds(al.window[1] + CPS // 10, CPS)     # within 0.5 s margin: allowed, flagged
    assert ex is True and hi - lo > 0


# --- REAL ----------------------------------------------------------------------------------------------------------
needs_real = pytest.mark.skipif(not (R4 / "long" / "summary.json").exists(), reason="M4 evidence not present")


def load_markers(run):
    return [json.loads(l) for l in (R4 / run / "sync_exchanges.jsonl").read_text().splitlines() if l.strip()]


@needs_real
@pytest.mark.parametrize("run", ["idle", "contended", "long"])
def test_real_alignment_valid_and_reproducible(run):
    stored = json.loads((R4 / run / "alignment.json").read_text())
    assert S.validate(stored, "clock_alignment") == []
    cps = json.loads((R4 / run / "summary.json").read_text())["guest_cycles_per_sec"]
    again = CS.fit(load_markers(run), f"m4-{run}", cps).record
    assert again == stored                                       # offline refit is deterministic
    assert stored["reliability"]["state"] == "reliable" and stored["checks"]["interpolation"]["state"] == "pass"
    assert stored["uncertainty"]["halfwidth_ns_max"] < 500_000
    raw = [json.loads(l) for l in (R4 / run / "sync_raw.jsonl").read_text().splitlines() if l.strip()]
    assert len(raw) == len(load_markers(run))


@needs_real
def test_real_rates_agree_across_runs_and_trace_clock_is_host_monotonic():
    ra = {r: json.loads((R4 / r / "alignment.json").read_text())["rate"] for r in ("idle", "contended", "long")}
    lo = max(v["a_lo"] for v in ra.values()); hi = min(v["a_hi"] for v in ra.values())
    assert lo <= hi, ra                                           # rate intervals from independent runs overlap
    clk = json.loads((R4 / "idle" / "summary.json").read_text())["trace_clock_check"]
    assert clk["state"] == "consistent" and clk["markers_found"] == clk["markers_written"] == 40
    assert clk["restore"]["instance_removed"] and clk["restore"]["global_state_unchanged"]


@needs_real
def test_real_combined_runs_remain_causally_feasible_over_70_seconds():
    """Independent cross-check: all three captures share one guest boot; one affine relation must satisfy every exchange."""
    allm, seq = [], 0
    for r in ("idle", "contended", "long"):
        for m in load_markers(r):
            m = copy.deepcopy(m); m["seq"] = seq; m["sync_id"] = f"all-{seq}"; seq += 1; allm.append(m)
    cps = json.loads((R4 / "idle" / "summary.json").read_text())["guest_cycles_per_sec"]
    al = CS.fit(allm, "all", cps)
    assert al.record["checks"]["causality_feasible"] == "yes"
    assert al.record["calibration"]["guest_span_s"] > 60
    assert al.record["uncertainty"]["halfwidth_ns_max"] < 500_000
    assert al.reliable or set(al.record["reliability"]["reasons"]) <= {"TOO_MANY_REJECTS_OR_MISSING"}   # gaps between runs are real
