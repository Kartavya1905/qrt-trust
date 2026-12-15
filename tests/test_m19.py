"""M19 blind comparative evaluation: blinding removes injection metadata without changing V2 verdicts; scoring is
non-vacuous with shared denominators. Real-run tests use public m7 evidence copied into tmp_path."""
import json
from pathlib import Path

import pytest

from qrt_trust import evaluate as E
from qrt_trust import m19 as M

M7 = Path(__file__).resolve().parents[1] / "results" / "m7"
need = pytest.mark.skipif(not (M7 / "app" / "guest.txt.gz").exists(), reason="m7 evidence not present")


@need
def test_blinding_removes_injection_metadata_and_keeps_verdicts(tmp_path):
    plan = [{"name": "m7-app", "kind": "run", "scenario": "app", "source": str(M7 / "app"), "app_fault": True},
            {"name": "m7-bare1", "kind": "export_only", "scenario": "missing_evidence", "source": str(M7 / "bare1"),
             "app_fault": False, "evidence_missing": True}]
    s = M.seal(plan, tmp_path / "e", 3)
    key = json.loads((tmp_path / "e" / "key.json").read_text())
    assert s["cases"] == 2 and len(key) == 2
    app = next(c for c in key if key[c]["name"] == "m7-app")
    d = tmp_path / "e" / "cases" / app
    blob = "".join(p.read_text(errors="ignore") for p in d.rglob("*") if p.is_file() and p.suffix != ".gz")
    for leak in ("injected_cycles", "delay_every", "contention_window_host_ns", "m7-app"):
        assert leak not in blob, leak
    assert not (d / "truth.json").exists() and not (d / "hog.jsonl").exists()
    assert key[app]["truth_jobs"] and set(key[app]["truth_jobs"].values()) == {"APPLICATION"}
    assert key[app]["pass_supportable"] is False
    blinded = E.analyse(E.load(d), app)
    orig = E._jl(M7 / "app" / "qualify" / "verdicts.jsonl")
    assert [(v["observed_outcome"], v["qualification"], v["attribution"]) for v in blinded] == \
           [(v["observed_outcome"], v["qualification"], v["attribution"]) for v in orig]
    with pytest.raises(FileExistsError):
        M.seal(plan, tmp_path / "e", 3)                  # never overwrites a sealed evaluation


def _row(dec, causes=None, acc=0):
    return {"decision": dec, "job_causes": causes, "accepted_jobs": acc}


def test_scoring_counts_and_shared_denominators():
    key = {"a": {"scenario": "app", "app_fault": True, "pass_supportable": False, "truth_jobs": {"1": "APPLICATION", "2": "APPLICATION"}},
           "h": {"scenario": "host", "app_fault": False, "pass_supportable": False, "truth_jobs": {"5": "HOST"},
                 "evidence_compromised": True, "jobs": 10},
           "c": {"scenario": "clean", "app_fault": False, "pass_supportable": True, "truth_jobs": {}}}
    failed = {"a": {"1", "2"}, "h": {"5"}, "c": set()}
    dec = {"a": {"timing_only": _row("FAIL_APPLICATION"), "guest_only": _row("ABSTAIN"),
                 "qrt_v1": _row("FAIL_APPLICATION", {"1": "APPLICATION", "2": "UNKNOWN"}), "qrt_v2": _row("FAIL_APPLICATION", {"1": "APPLICATION", "2": "APPLICATION"})},
           "h": {"timing_only": _row("FAIL_APPLICATION", None, 10), "guest_only": _row("PASS", {}, 10),
                 "qrt_v1": _row("ABSTAIN"), "qrt_v2": _row("FAIL_ENVIRONMENT", {"5": "HOST_INTERFERENCE"})},
           "c": {m: _row("PASS") for m in M.METHODS}}
    s = M.score(key, dec, failed)
    assert s["timing_only"]["incorrect_application_conclusions"] == [1, 2]
    assert s["timing_only"]["failed_job_cause_correct"] == [2, 3]
    assert s["guest_only"]["unsupported_pass"] == [1, 2] and s["guest_only"]["failed_job_cause_abstained"] == [3, 3]
    assert s["qrt_v1"]["failed_job_cause_correct"] == [1, 3] and s["qrt_v1"]["abstentions"] == [1, 3]
    assert s["qrt_v2"]["failed_job_cause_correct"] == [3, 3] and s["qrt_v2"]["incorrect_application_conclusions"] == [0, 2]
    assert s["qrt_v2"]["genuine_application_fault_detected"] == [1, 1]
    assert s["timing_only"]["jobs_accepted_on_compromised_evidence"] == [10, 10]
    assert all(s[m]["failed_job_cause_correct"][1] == 3 for m in M.METHODS)          # same denominator for all
