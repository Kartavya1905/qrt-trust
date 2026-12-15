"""M14 factorial regression isolation. Unit cases use SYNTHETIC cell values (labelled), plus recorded real runs."""
import json
from pathlib import Path

import pytest

from qrt_trust import factorial as F

REAL = Path(__file__).resolve().parents[1] / "results" / "m14"
P = F.POLICY


def cells(a, b, c, d, jitter=(0, 10_000, -10_000, 5_000)):
    """SYNTHETIC: four runs per cell around the given cell means (ns)."""
    return {k: [m + j for j in jitter] for k, m in zip("ABCD", (a, b, c, d))}


def cls(*m, **kw):
    return F.classify(F.effects(cells(*m, **kw)), 0, P)[0]


def test_plan_is_blocked_seeded_and_complete():
    p = F.make_plan(4, 14)
    assert p == F.make_plan(4, 14) and p != F.make_plan(4, 15)
    assert len(p) == 16 and all(sorted(x["cell"] for x in p[i:i + 4]) == list("ABCD") for i in range(0, 16, 4))


def test_classes():
    base = 2_100_000
    assert cls(base, base, base + 400_000, base + 400_000) == "CODE_ASSOCIATED"
    assert cls(base, base + 900_000, base, base + 900_000) == "HOST_ASSOCIATED"
    assert cls(base, base + 900_000, base + 400_000, base + 1_300_000) == "MIXED"
    assert cls(base, base, base, base + 900_000) == "INTERACTION_DEPENDENT"     # code slows only under contention
    assert cls(base, base, base, base) == "NO_DETECTED_REGRESSION"


def test_simultaneous_code_and_host_problems_are_not_hidden():
    base = 2_100_000
    r = cls(base, base + 3_000_000, base + 400_000, base + 3_400_000)     # large host effect must not mask the code effect
    assert r == "MIXED"


def test_inadequate_evidence_is_inconclusive():
    base = 2_100_000
    noisy = (0, 900_000, -900_000, 400_000)
    assert cls(base, base, base + 300_000, base + 300_000, jitter=noisy) == "INCONCLUSIVE"
    one = {k: v[:1] for k, v in cells(base, base, base + 400_000, base + 400_000).items()}
    assert F.classify(F.effects(one), 0, P)[0] == "INCONCLUSIVE"          # a single run per cell gives no variation estimate


def test_samples_within_a_run_are_not_repetitions(tmp_path):
    """Adding jobs to a run cannot add experimental units: the unit is the run."""
    e1 = F.effects({k: [1.0, 2.0] for k in "ABCD"})
    assert e1["cells"]["A"]["n"] == 2 and e1["df"] == 1


def test_intervention_verification():
    hs = {"mapping": {"state": "verified"}, "buffer_stats": {"lost_total": 0}, "contenders": 2,
          "vcpu_state_ns": {"RUNNING": 900, "RUNNABLE": 100}}
    m = {"host": "contended", "code": "cand"}
    assert F.verify_run(m, hs, "x", "x", P)[0]
    assert not F.verify_run(m, hs, "y", "x", P)[0]                         # wrong binary on the guest
    assert not F.verify_run(m, dict(hs, vcpu_state_ns={"RUNNING": 1000, "RUNNABLE": 1}), "x", "x", P)[0]
    assert not F.verify_run({"host": "low"}, hs, "x", "x", P)[0]           # low cell must not be contended
    assert not F.verify_run(m, None, "x", "x", P)[0]


@pytest.mark.parametrize("name,expected", [("m14", "INCONCLUSIVE"), ("m14b", "MIXED")])
def test_recorded_real_factorial_reproduces(name, expected):
    d = REAL.parent / name
    if not (d / "design.json").exists():
        pytest.skip("recorded M14 runs not present")
    stored = json.loads((d / "factorial_result.json").read_text())
    live = F.analyse(d)
    assert live["classification"] == expected
    assert live["classification"] == stored["classification"]
    assert live["runs_verified"] == stored["runs_verified"] and live["workload_config_identical"]
    for k in ("code", "host", "interaction"):
        assert live["effects"][k]["estimate_ns"] == pytest.approx(stored["effects"][k]["estimate_ns"])
