"""M10 tests: evidence-degradation properties on recorded real evidence (results/m10/evaluation.json is the stored run of
qrt_trust.evaluate; one scenario is re-analysed live to prove the stored numbers are reproducible)."""
import json
from pathlib import Path

import pytest

from qrt_trust import evaluate as E

ROOT = Path(__file__).resolve().parents[1]
R10 = ROOT / "results" / "m10" / "evaluation.json"
needs = pytest.mark.skipif(not R10.exists(), reason="M10 evaluation not present")


def stored():
    return json.loads(R10.read_text())


@needs
def test_degradation_never_creates_qualification_host_labels_or_changes_outcomes():
    for n, per in stored()["scenarios"].items():
        for dg, s in per.items():
            if dg == "none":
                continue
            assert s["new_qualified_vs_recorded"] == 0, (n, dg)
            if dg != "no_guest_trace":
                assert s["new_host_labels_vs_recorded"] == 0, (n, dg)
            else:        # without the guest trace an APPLICATION failure can no longer be shown robust to host overlap: more jobs stay host-affected (conservative)
                assert s["new_host_labels_vs_recorded"] <= 5, (n, dg)
            assert s["outcome_changes"] == 0, (n, dg)
            assert s["qualified"] <= per["none"]["qualified"], (n, dg)


@needs
def test_withholding_evidence_removes_qualification_and_never_regresses_to_pass():
    for n, per in stored()["scenarios"].items():
        for dg in ("no_host_trace", "clock_step", "mapping_unverified", "mapping_contradicted", "no_overhead"):
            assert per[dg]["qualified"] == 0, (n, dg)
            assert per[dg]["gate"] in ("INCONCLUSIVE", "ERROR") or per[dg]["observed_fail"] == 0, (n, dg)
        assert per["no_host_trace"]["host_labels"] == 0


@needs
def test_gate_beats_trust_all_on_host_contention():
    h = stored()["scenarios"]["host"]["none"]
    assert h["naive_trust_all"] == "REGRESSION" and h["gate"] == "INCONCLUSIVE"        # naive baseline would blame the code for host noise
    a = stored()["scenarios"]["app"]["none"]
    assert a["gate"] == "REGRESSION"                                                    # real application slowness is still caught


@needs
def test_stored_numbers_reproduce_for_one_scenario():
    ev = E.load(ROOT / "results" / "m7" / "app")
    assert E.summarize(E.analyse(ev, "m7-app")) == stored()["scenarios"]["app"]["none"]
    assert E.summarize(E.analyse(ev, "m7-app", "host_gaps_30")) == {k: v for k, v in stored()["scenarios"]["app"]["host_gaps_30"].items()
                                                                     if k not in ("new_qualified_vs_recorded", "new_host_labels_vs_recorded", "outcome_changes")}
