"""M8 tests: CLI contract (exit codes) and CI gate. SYNTHETIC verdict lists (labelled) + REAL recorded verdict files."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from qrt_trust import cli
from test_qualify import YES

ROOT = Path(__file__).resolve().parents[1]
R7 = ROOT / "results" / "m7"


def v(outcome, qual, i=0):
    return {"schema_version": "qrt-trust/1.0", "run_id": "r", "sample_id": f"r-j{i}", "observed_outcome": outcome,
            "attribution": "UNKNOWN", "qualification": qual, "evidence_basis": dict(YES),
            "scope": {"environment": "virtualized_qemu", "declared_purpose": "t", "not_hardware_certification": True},
            "reasons": [], "confidence_conditions": [], "limitations": ["x"], "analysis_config_sha256": "0" * 64, "input_hashes": {},
            "provenance": {"state": "derived", "source": "t", "derived_from": [f"r-j{i}"]}}


def many(n_pass_q, n_fail_q=0, n_fail_host=0, n_pass_unq=0):
    out = [v("PASS", "QUALIFIED", i) for i in range(n_pass_q)]
    out += [v("FAIL", "QUALIFIED", 1000 + i) for i in range(n_fail_q)]
    out += [v("FAIL", "HOST_CONTAMINATED", 2000 + i) for i in range(n_fail_host)]
    out += [v("PASS", "UNQUALIFIED", 3000 + i) for i in range(n_pass_unq)]
    return out


def test_gate_pass_regression_inconclusive_and_error():
    assert cli.gate(many(100))["exit_code"] == 0
    assert cli.gate(many(99, n_fail_q=1))["status"] == "REGRESSION"
    assert cli.gate(many(99, n_fail_q=1), max_qualified_fail=1)["exit_code"] == 0
    g = cli.gate(many(99, n_fail_host=1))
    assert g["status"] == "INCONCLUSIVE" and g["exit_code"] == 3                  # host-contaminated failure is NOT a regression
    assert cli.gate(many(50, n_pass_unq=50))["status"] == "INCONCLUSIVE"            # unqualified passes are NOT a pass
    assert cli.gate([])["exit_code"] == 2


def test_gate_precedence_regression_beats_inconclusive():
    assert cli.gate(many(90, n_fail_q=1, n_fail_host=5))["status"] == "REGRESSION"


def test_cli_validate_and_gate_via_subprocess(tmp_path):
    f = tmp_path / "v.jsonl"
    f.write_text("\n".join(json.dumps(x) for x in many(10)) + "\n")
    env_cmd = [sys.executable, "-m", "qrt_trust"]
    run = lambda *a: subprocess.run(env_cmd + list(a), cwd=ROOT / "host", capture_output=True, text=True)  # noqa: E731
    r = run("gate", "--verdicts", str(f)); assert r.returncode == 0 and json.loads(r.stdout)["status"] == "PASS"
    r = run("validate", str(f), "--schema", "qualification_verdict"); assert r.returncode == 0
    bad = tmp_path / "bad.jsonl"; bad.write_text(json.dumps({"x": 1}) + "\n{not json\n")
    assert run("validate", str(bad), "--schema", "qualification_verdict").returncode == 1
    assert run("gate", "--verdicts", str(bad)).returncode == 2
    assert run("gate", "--verdicts", str(tmp_path / "missing.jsonl")).returncode == 2
    assert run("nonsense").returncode == 2 and run().returncode == 2


needs_real = pytest.mark.skipif(not (R7 / "app" / "qualify" / "verdicts.jsonl").exists(), reason="M7 evidence not present")


@needs_real
@pytest.mark.parametrize("name,code", [("app", 1), ("guest", 1), ("host", 3), ("clean2", 3)])
def test_real_recorded_runs_give_documented_exit_codes(name, code, capsys):
    assert cli.main(["gate", "--verdicts", str(R7 / name / "qualify" / "verdicts.jsonl")]) == code


@needs_real
def test_real_validate_recorded_artifacts(capsys):
    assert cli.main(["validate", str(R7 / "app" / "qualify" / "verdicts.jsonl"), "--schema", "qualification_verdict"]) == 0
    assert cli.main(["validate", str(R7 / "host" / "host" / "vcpu_intervals.jsonl"), "--schema", "interval"]) == 0
    assert cli.main(["validate", str(R7 / "app" / "qualify" / "attribution_results.jsonl"), "--schema", "attribution_result"]) == 0
