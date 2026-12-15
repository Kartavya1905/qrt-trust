"""M20 judge: synthetic fixtures behave as injected; the one-command check passes on publishable evidence and labels
synthetic content; views escape text."""
import json
from pathlib import Path

import pytest

from qrt_trust import judge as J

M7 = Path(__file__).resolve().parents[1] / "results" / "m7"
need = pytest.mark.skipif(not (M7 / "host" / "guest.txt.gz").exists(), reason="m7 evidence not present")


def test_synthetic_witness_separates_guest_and_external():
    w = J.synthetic_witness()
    by = {r["seq"]: r for r in w["results"]}
    assert all(by[s]["agreement"] == "GUEST_PASS_EXTERNAL_FAIL" for s, t in w["truth"].items() if t == "vm_pause_in_flight")
    assert all(by[s]["contracts"]["guest"]["outcome"] == "FAIL" for s, t in w["truth"].items() if t == "extra_work")
    assert w["label"].startswith("SYNTHETIC")


def test_synthetic_factorial_recovers_injected_effects():
    f = J.synthetic_factorial()
    lo, hi = f["effects"]["code"]["ci95_ns"]
    assert f["classification"] == "MIXED" and lo <= f["truth"]["code_effect_ns"] <= hi


def test_views_escape_and_label():
    h = J.view_history([{"step": "<b>x</b>", "result": "R", "expect": "R", "why": ["<i>"]}], "t")
    assert "<b>x</b>" not in h and "&lt;b&gt;" in h and "as expected" in h
    d = J.view_disagreement(J.synthetic_witness(), "<t>", True)
    assert "SYNTHETIC" in d and "&lt;t&gt;" in d


@need
def test_one_command_judge_passes(tmp_path):
    r = J.run(tmp_path)
    assert r["failed"] == [] and r["checks"] == r["passed"] >= 8 and not r["local_evidence_included"]
    page = (tmp_path / "judge.html").read_text()
    for anchor in ("id='claims'", "id='disagreement'", "id='isolation'", "id='history'", "SYNTHETIC fixture"):
        assert anchor in page
    assert "LOCAL real" not in page
    c = json.loads((tmp_path / "judge_checks.json").read_text())
    assert len(c["check_list"]) == r["checks"] and all(x["passed"] for x in c["check_list"])


# --- M23 static demo (SYNTHETIC only) ---------------------------------------------------------------------------------
def test_demo_is_synthetic_only_deterministic_and_passes(tmp_path):
    a, b = J.demo(tmp_path / "a"), J.demo(tmp_path / "b")
    assert a["failed"] == [] and a["checks"] == a["passed"] >= 8 and a["synthetic_only"]
    pa, pb = (tmp_path / "a" / "index.html").read_text(), (tmp_path / "b" / "index.html").read_text()
    assert pa == pb                                                     # deterministic: same code, same page
    assert "SYNTHETIC DEMO DATA" in pa and pa.count("SYNTHETIC fixture (generated, not measured)") >= 5
    for leak in ("m7", "results/", "genuine_qnx", "LOCAL real", str(tmp_path)):
        assert leak not in pa                                          # no recorded/local evidence, no temp paths


def test_demo_conclusions_change_only_with_new_evidence(tmp_path):
    ct = J.demo_claims(J.demo_contract(), J.synthetic_bundle(tmp_path))
    one, two, three = (ct[k]["claims"] for k in ct)
    assert all(v == "UNSUPPORTED" for v in one.values())
    assert two["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"] == "REFUTED" and three["APPLICATION_REGRESSION"] == "SUPPORTED"
    assert all(ct[k]["claims"]["INTERNAL_DEADLINE_COMPLIANCE"] == "UNSUPPORTED" for k in ct)   # never from a witness


def test_demo_rejects_local_evidence():
    with pytest.raises(SystemExit):
        J.main(["--demo", "--local", "--out", "unused"])


def test_committed_demo_matches_generator(tmp_path):
    committed = Path(__file__).resolve().parents[1] / "docs" / "demo" / "index.html"
    J.demo(tmp_path)
    assert committed.read_text(encoding="utf-8") == (tmp_path / "index.html").read_text(encoding="utf-8"), \
        "docs/demo/index.html is stale: run `cd host && PYTHONPATH=. python3 -m qrt_trust judge --demo --out ../docs/demo`"


def test_judge_without_recorded_evidence_falls_back_to_synthetic(tmp_path, monkeypatch):
    monkeypatch.setattr(J, "M7", tmp_path / "absent")                  # as in a public clone (licence decision P2)
    r = J.run(tmp_path / "out")
    assert r["failed"] == [] and r["checks"] == r["passed"] >= 8 and r["recorded_evidence"] is False
    page = (tmp_path / "out" / "judge.html").read_text()
    assert "SYNTHETIC DEMO DATA" in page and "m7" not in page
    c = json.loads((tmp_path / "out" / "judge_checks.json").read_text())
    assert c["recorded_evidence"] is False and all(x["passed"] for x in c["check_list"])
    with pytest.raises(SystemExit):
        J.run(tmp_path / "out2", local=True)


def test_fixtures_cli_writes_synthetic_sets_only(tmp_path, capsys):
    assert J.main(["--fixtures", str(tmp_path / "fx")]) == 0
    r = json.loads(capsys.readouterr().out)
    assert r["synthetic_only"] and sorted(p.name for p in (tmp_path / "fx").iterdir()) == ["export", "factorial", "witness"]
    assert json.loads((tmp_path / "fx" / "export" / "provenance.json").read_text())["state"] == "synthetic"
    with pytest.raises(SystemExit):
        J.main(["--fixtures", str(tmp_path / "fx")])          # never overwrites
