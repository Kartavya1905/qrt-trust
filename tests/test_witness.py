"""M13 independent deadline witness: synthetic unit cases (SYNTHETIC fixtures, not QNX captures) + recorded real runs."""
import json
from pathlib import Path

import pytest

from qrt_trust import witness as W

CPS = 1_000_000_000          # synthetic: 1 cycle = 1 ns
C = {"internal_ns": 3_000_000, "guest_ns": 4_000_000, "external_ns": 6_000_000}
REAL = Path(__file__).resolve().parents[1] / "results" / "m13"


def obs(seq=0, exec_ns=2_000_000, guest_extra=50_000, transport=800_000, t0=10_000_000, inter=None, **over):
    rx = t0 + transport // 2
    g = {"cps": CPS, "guest_rx": rx, "ipc_send": rx + 10, "exec_start": rx + 20_000, "exec_end": rx + 20_000 + exec_ns,
         "ipc_done": rx + guest_extra + exec_ns - 10, "guest_tx": rx + guest_extra + exec_ns, "guest_rx_mono_ns": rx,
         "pid": 1, "worker_tid": 2, "worker_prio": 40}
    g.update(over.pop("guest", {}))
    o = {"request_id": f"syn-{seq}", "seq": seq, "host_tx_ns": t0, "host_rx_ns": g["guest_tx"] + transport // 2,
         "guest": g, "intervention": inter}
    o.update(over)
    return o


def test_all_four_agreement_categories_and_separate_contracts():
    assert W.analyse_one(obs(), C)["agreement"] == "GUEST_PASS_EXTERNAL_PASS"
    r = W.analyse_one(obs(exec_ns=4_300_000), C)                    # guest 4.35 ms FAIL, external 5.15 ms PASS
    assert r["agreement"] == "GUEST_FAIL_EXTERNAL_PASS"
    assert r["contracts"]["internal"]["outcome"] == "FAIL" and r["contracts"]["external"]["outcome"] == "PASS"
    assert W.analyse_one(obs(transport=5_000_000), C)["agreement"] == "GUEST_PASS_EXTERNAL_FAIL"
    assert W.analyse_one(obs(exec_ns=6_000_000), C)["agreement"] == "GUEST_FAIL_EXTERNAL_FAIL"


def test_guest_fail_external_pass_impossible_when_external_contract_not_looser():
    c = dict(C, external_ns=4_000_000)
    r = W.analyse_one(obs(exec_ns=4_300_000, transport=0, host_rx_ns=None), c)
    assert r["agreement"] == "MISSING_WITNESS_EVIDENCE"
    o = obs(exec_ns=4_300_000)
    o["host_rx_ns"] = o["host_tx_ns"] + 3_900_000                     # external shorter than the guest interval it contains
    r = W.analyse_one(o, c)
    assert r["containment"] == "CONTRADICTORY" and r["agreement"] == "CONTRADICTORY_WITNESS_EVIDENCE"


def test_missing_or_corrupt_stamps_never_pass():
    o = obs()
    del o["guest"]["exec_end"]
    r = W.analyse_one(o, C)
    assert r["contracts"]["internal"]["outcome"] == "MISSING" and r["agreement"] == "MISSING_WITNESS_EVIDENCE"
    o = obs()
    o["guest"]["exec_start"] = o["guest"]["exec_end"] + 1               # non-monotonic guest stamps
    r = W.analyse_one(o, C)
    assert "guest stamps not monotonic" in r["problems"] and r["contracts"]["guest"]["outcome"] == "MISSING"
    o = obs(); o["host_rx_ns"] = o["host_tx_ns"] - 1
    assert W.analyse_one(o, C)["contracts"]["external"]["outcome"] == "MISSING"


def test_observed_fail_is_never_upgraded_by_other_contract():
    r = W.analyse_one(obs(exec_ns=4_300_000), C)
    assert r["contracts"]["guest"]["outcome"] == "FAIL"                # external PASS does not change it


def test_contract_validation():
    for bad in ({"internal_ns": 0, "guest_ns": 1, "external_ns": 1}, {"internal_ns": 1, "guest_ns": 1},
                {"internal_ns": 1.5, "guest_ns": 1, "external_ns": 1}, {"internal_ns": True, "guest_ns": 1, "external_ns": 1}):
        with pytest.raises(ValueError):
            W.validate_contracts(bad)


def _pause_pair(guest_gap, pause_ns=500_000_000):
    a = obs(seq=0, t0=0)
    it = {"type": "qmp_pause_idle_before_request", "stop_tx_ns": a["host_rx_ns"] + 1_000, "stop_rx_ns": a["host_rx_ns"] + 2_000}
    it["cont_tx_ns"] = it["stop_rx_ns"] + pause_ns
    it["cont_rx_ns"] = it["cont_tx_ns"] + 1_000
    t1 = it["cont_rx_ns"] + 1_000
    b = obs(seq=1, t0=t1, inter=it)
    b["guest"] = {k: (v - (t1 - a["host_tx_ns"]) + guest_gap if k in W.GUEST_ORDER or k == "guest_rx_mono_ns" else v)
                  for k, v in b["guest"].items()}
    return [a, b]


def test_pause_clock_verdicts():
    real_gap = _pause_pair(0)[1]["host_tx_ns"]
    ran = W.pause_clock_analysis(_pause_pair(real_gap))[0]["clocks"]
    assert {v["verdict"] for v in ran.values()} == {"ADVANCED_THROUGH_PAUSE"}
    froze = W.pause_clock_analysis(_pause_pair(real_gap - 500_002_000))[0]["clocks"]
    assert {v["verdict"] for v in froze.values()} == {"STOPPED_DURING_PAUSE"}
    odd = W.pause_clock_analysis(_pause_pair(real_gap - 250_000_000))[0]["clocks"]
    assert {v["verdict"] for v in odd.values()} == {"NEITHER_MODEL_FITS"}


@pytest.mark.skipif(not (REAL / "pause1" / "observations.jsonl").exists(), reason="recorded M13 runs not present")
@pytest.mark.parametrize("run", ["pause1", "pause2"])
def test_recorded_real_runs_reproduce(run, tmp_path):
    d = tmp_path / run
    d.mkdir()
    for f in ("observations.jsonl", "manifest.json"):
        (d / f).write_text((REAL / run / f).read_text())
    s = W.analyse_dir(d, C)
    stored = json.loads((REAL / run / "witness_summary.json").read_text())
    assert s["agreement"] == stored["agreement"] and s["per_contract"] == stored["per_contract"]
    res = [json.loads(x) for x in (d / "witness_results.jsonl").read_text().splitlines()]
    inflight = [r for r in res if r["intervention"] == "qmp_pause_request_in_flight"]
    assert inflight and all(r["agreement"] == "GUEST_PASS_EXTERNAL_FAIL" for r in inflight)
    assert all(r["containment"] == "CONSISTENT" for r in res)
    assert all(v["verdict"] == "ADVANCED_THROUGH_PAUSE" for p in s["pause_clock"] for v in p["clocks"].values())
