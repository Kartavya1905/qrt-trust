"""M17 adversarial evidence challenge suite: real m7 evidence (public), seeded mutations, invariant checks.
Witness cases use SYNTHETIC observations here (real witness evidence is kept local, see docs/LICENSE_COMPLIANCE.md)."""
import copy
import random
from pathlib import Path

import pytest

from qrt_trust import challenge as CH
from qrt_trust import clock_sync as CS
from qrt_trust import evaluate as E
from qrt_trust import guest_normalize as GN
from qrt_trust import qualify as Q
from qrt_trust import witness as W

ROOT = Path(__file__).resolve().parents[1] / "results" / "m7"
need = pytest.mark.skipif(not (ROOT / "host" / "guest.txt.gz").exists(), reason="m7 evidence not present")


@pytest.fixture(scope="module")
def host_run():
    ev = CH.load_case_ev(ROOT / "host", "clean1")
    return ev, E.analyse(ev, ev["_run_id"])


@need
@pytest.mark.parametrize("seed", [17, 2026])
def test_every_case_holds_on_real_run(host_run, seed):
    ev, base = host_run
    ran = []
    for name in CH.CASES:
        if name == "hidden_guest_contention":
            continue
        r = CH.run_case(name, ev, base, seed)
        assert r["passed"], (name, r["violations"])
        ran.append(name)
    assert len(ran) == len(CH.CASES) - 1      # counted from the case table, not hardcoded


@need
def test_mutators_change_evidence_and_leave_original_intact(host_run):
    ev, _ = host_run
    snap = copy.deepcopy({k: v for k, v in ev.items() if k != "d"})
    for name, (fn, *_r) in CH.CASES.items():
        if name == "hidden_guest_contention":
            continue
        m = fn(ev, random.Random(1))
        assert any(m[k] != ev[k] for k in ("text", "sync", "intervals", "mapping", "header", "jobs", "hsum")), name
    assert {k: v for k, v in ev.items() if k != "d"} == snap


@need
def test_hidden_guest_contention_not_relabelled():
    ev = CH.load_case_ev(ROOT / "guest", "clean2")
    base = E.analyse(ev, ev["_run_id"])
    assert any(v["attribution"] == "GUEST_SCHEDULING" for v in base)
    r = CH.run_case("hidden_guest_contention", ev, base, 17)
    assert r["passed"], r["violations"]


def test_checker_is_not_vacuous():
    base = [{"sample_id": i, "observed_outcome": "FAIL", "qualification": "INSUFFICIENT_EVIDENCE", "attribution": "UNKNOWN"} for i in range(3)]
    mut = copy.deepcopy(base)
    mut[0]["observed_outcome"] = "PASS"
    mut[1]["qualification"] = "QUALIFIED"
    mut[2]["attribution"] = "HOST_INTERFERENCE"
    v = CH.check(base, mut, ("I1", "I2", "I3", "I4"), "no_qualified")
    assert any(x.startswith("I1") for x in v) and any(x.startswith("I2") for x in v)
    assert any("newly attributed" in x for x in v) and any("verdicts changed" in x for x in v)
    assert any("expected no QUALIFIED" in x for x in v)
    assert CH.check(base, copy.deepcopy(base), ("I1", "I2", "I3", "I4", "I5"), None) == []


@need
def test_tampered_reports_fail_recomputation():
    for c in CH.tamper_cases(ROOT / "host", 3):
        assert c["passed"], (c["case"], c["violations"])


@need
def test_wrong_binary_hash_never_decisive():
    import json
    from qrt_trust import contract as K
    k = json.loads((ROOT.parents[1] / "contracts" / "periodic_workload.contract.json").read_text())
    k["workload"]["binary_sha256"] = "ab" * 32
    r = CH.binary_identity_case(k, K.load_evidence(ROOT / "guest"))
    assert r["decisive_with_matching_hash"] and r["passed"]


def _synthetic_witness(n=200, seed=5):
    """SYNTHETIC witness observations (consistent: host interval contains the guest one)."""
    rnd, cps, out = random.Random(seed), 1_000_000_000, []
    for s in range(n):
        g0 = s * 10_000_000
        st = [g0, g0 + 20_000, g0 + 40_000, g0 + 40_000 + rnd.randint(1_000_000, 2_500_000)]
        st += [st[-1] + 20_000, st[-1] + 40_000]
        g = dict(zip(W.GUEST_ORDER, st), cps=cps)
        tx = g0 + 5_000_000_000 - rnd.randint(50_000, 300_000)
        out.append({"seq": s, "request_id": f"syn-{s}", "guest": g, "host_tx_ns": tx,
                    "host_rx_ns": tx + (st[-1] - st[0]) + rnd.randint(100_000, 600_000)})
    return out


def test_contradictory_witness_flagged():
    obs = _synthetic_witness()
    assert all(W.analyse_one(o, W.DEFAULT_CONTRACTS)["containment"] == "CONSISTENT" for o in obs)
    r = CH.witness_contradiction_case(obs, W.DEFAULT_CONTRACTS, 11, frac=0.1)
    assert r["mutated"] > 0 and r["flagged"] == r["mutated"] and r["passed"]


def test_exact_bounds_match_bruteforce():
    """Vertex enumeration of the feasible (a,b) polygon gives the same T bounds as a dense scan."""
    rnd = random.Random(4)
    ex = []
    for i in range(40):
        g = i * 1_000_000 + rnd.randint(0, 5000)
        h = int(g * 0.4) + 10_000
        ex.append(CS.Exchange(sync_id=f"s{i}", seq=i, htx=h - rnd.randint(2_000, 30_000), grx=g, gtx=g + 3000, hrx=h + 1200 + rnd.randint(2_000, 30_000)))
    p = CS._Poly(ex, 0, 0, 0.01)
    assert p.feasible
    for gc in (0.0, 7e6, 39e6, 45e6):
        lo, hi = p.bounds(gc)
        aa = [p.a_lo + (p.a_hi - p.a_lo) * k / 20000 for k in range(20001)]
        blo = min(a * gc + p.L(a) for a in aa if p.f(a) >= 0)
        bhi = max(a * gc + p.U(a) for a in aa if p.f(a) >= 0)
        assert lo <= blo + 1e-6 and hi >= bhi - 1e-6
        assert blo - lo < 2.0 and hi - bhi < 2.0    # dense scan can only approach the exact vertex value


@need
def test_stale_identity_and_cross_layer_detected():
    ev = E.load(ROOT / "host")
    gev, m = GN.parse_trace(ev["text"], "r", "g", "0" * 64)
    ok = GN.clock_relation(ev["header"], ev["jobs"], gev, m["cycles_per_sec"])
    h = dict(ev["header"], pid=ev["header"]["pid"] + 1)
    assert ok["state"] == "verified" and GN.clock_relation(h, ev["jobs"], gev, m["cycles_per_sec"])["state"] == "contradicted"
    cps = ev["header"]["cycles_per_sec"]
    al = CS.fit(ev["sync"], "r", cps)
    run_id = ev["intervals"][0]["run_id"]
    good = Q.cross_layer(run_id, al, ev["intervals"], ev["mapping"], ev["hsum"], gev, cps)
    assert good["identity"] == "consistent" and good["physics"] == "consistent"
    other = E.load(ROOT / "clean1")
    sh = ev["intervals"][0]["start_ns"] - other["intervals"][0]["start_ns"]
    forged = [dict(i, run_id=run_id, start_ns=i["start_ns"] + sh, end_ns=i["end_ns"] + sh) for i in other["intervals"]]
    bad = Q.cross_layer(run_id, al, forged, ev["mapping"], ev["hsum"], gev, cps)
    assert bad["physics"] == "contradicted"
