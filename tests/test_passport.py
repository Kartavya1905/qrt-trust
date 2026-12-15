"""M18 Evidence Passport V2: build, independent recomputation, tamper detection, licence-aware mode, package refusal.
Uses the public m7 evidence copied into tmp_path (originals never modified)."""
import importlib.util
import json
import shutil
import zipfile
from pathlib import Path

import pytest

from qrt_trust import passport as P
from qrt_trust import report as R

ROOT = Path(__file__).resolve().parents[1]
M7 = ROOT / "results" / "m7"
need = pytest.mark.skipif(not (M7 / "host" / "guest.txt.gz").exists(), reason="m7 evidence not present")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp("pp")
    shutil.copytree(M7 / "host", d / "host")
    shutil.copy(M7 / "overhead.json", d / "overhead.json")
    return d, P.build(d / "host")


def _fresh(built, tmp_path):
    d, pp = built
    shutil.copytree(d, tmp_path / "c")
    return tmp_path / "c", json.loads(json.dumps(pp))


@need
def test_genuine_passport_recomputes(built):
    d, pp = built
    assert pp["format"] == P.FORMAT and pp["provenance"]["state"] == "genuine_qnx"
    for k in ("guest_deadline", "qualification_counts", "interference_evidence", "unknown_intervals", "clock_uncertainty",
              "identity", "environment", "experiments", "evidence_files", "analysis", "limitations", "external_deadline"):
        assert k in pp
    assert pp["identity"]["binary_sha256"] is None and pp["identity"]["binary_note"]      # not invented
    stored = json.loads((d / "host" / "qualify" / "summary.json").read_text())
    assert pp["qualification_counts"] == stored["counts"]
    r = P.verify(pp, d / "host")
    assert r["state"] == "CONSISTENT", r["problems"]
    assert "not proof of authenticity" in r["note"].lower() or "NOT proof" in r["note"]


@need
def test_modified_summary_detected(built, tmp_path):
    c, pp = _fresh(built, tmp_path)
    sp = c / "host" / "qualify" / "summary.json"
    s = json.loads(sp.read_text())
    s["counts"]["PASS/QUALIFIED"] += 5
    sp.write_text(json.dumps(s))
    r = P.verify(pp, c / "host")
    assert r["state"] == "INCONSISTENT" and any("summary.json counts" in x for x in r["problems"])


@need
def test_modified_verdicts_and_passport_and_evidence_detected(built, tmp_path):
    c, pp = _fresh(built, tmp_path)
    vp = c / "host" / "qualify" / "verdicts.jsonl"
    vs = [json.loads(x) for x in vp.read_text().splitlines()]
    f = next(v for v in vs if v["observed_outcome"] == "FAIL")
    f["observed_outcome"] = "PASS"
    vp.write_text("\n".join(json.dumps(v) for v in vs) + "\n")
    assert any("verdicts.jsonl" in x for x in P.verify(pp, c / "host")["problems"])
    pp2 = json.loads(json.dumps(pp))
    pp2["guest_deadline"]["observed_fail"] = 0            # edited passport, self-hash kept
    p2 = P.verify(pp2, c / "host")["problems"]
    assert any("passport_sha256" in x for x in p2) and any("recomputed guest_deadline" in x for x in p2)
    pp2["passport_sha256"] = P.canonical_sha(pp2)          # attacker also re-hashes: recomputation still catches it
    assert any("recomputed guest_deadline" in x for x in P.verify(pp2, c / "host")["problems"])
    w = c / "host" / "w.jsonl"
    w.write_text(w.read_text().replace('"deadline_us":5000', '"deadline_us":9000'))
    assert any("evidence file changed: w.jsonl" in x for x in P.verify(pp, c / "host")["problems"])


@need
def test_missing_and_extra_files_detected(built, tmp_path):
    c, pp = _fresh(built, tmp_path)
    (c / "host" / "truth.json").unlink()
    (c / "host" / "extra.txt").write_text("x")
    pr = P.verify(pp, c / "host")["problems"]
    assert any("missing: truth.json" in x for x in pr) and any("not in passport: extra.txt" in x for x in pr)


@need
def test_licence_aware_public_view_and_package(built, tmp_path, monkeypatch):
    d, pp = built
    pub = P.public_view(pp)
    for k in P.NUMERIC_SECTIONS:
        assert isinstance(pub[k], str) and pub[k].startswith("WITHHELD")
    assert pub["publication"]["status"] == "NOT_CLEARED" and "cycles_per_sec" not in pub["environment"]
    assert P.verify(pub, d / "host")["state"] == "NOT_VERIFIABLE"
    monkeypatch.delenv("QRT_PUBLICATION_APPROVED", raising=False)
    with pytest.raises(P.PublicationRefused):
        P.package(pp, d / "host", tmp_path / "x.qrtpkg.zip")
    assert not (tmp_path / "x.qrtpkg.zip").exists()


@need
def test_synthetic_label_on_qnx_evidence_ignored(built, tmp_path):
    c, _ = _fresh(built, tmp_path)
    (c / "host" / "provenance.json").write_text('{"state": "synthetic"}')
    pv = P.provenance(c / "host", {"sysname": "QNX"})
    assert pv["state"] == "genuine_qnx" and "IGNORED" in pv["basis"]


def test_synthetic_package_allowed_and_excludes_kev(tmp_path, monkeypatch):
    monkeypatch.delenv("QRT_PUBLICATION_APPROVED", raising=False)
    run = tmp_path / "syn"
    run.mkdir()
    (run / "provenance.json").write_text('{"state": "synthetic"}')
    (run / "w.jsonl").write_text('{"type":"header","sysname":"SYNTHETIC"}\n')
    (run / "x.kev").write_bytes(b"\0")
    assert P.provenance(run, {"sysname": "SYNTHETIC"})["state"] == "synthetic"
    pp = {"provenance": P.provenance(run, {"sysname": "SYNTHETIC"}), "evidence_files": P.file_hashes(run)}
    out = P.package(pp, run, tmp_path / "s.qrtpkg.zip")
    names = zipfile.ZipFile(out["out"]).namelist()
    assert "evidence/w.jsonl" in names and not any(n.endswith(".kev") for n in names)
    with pytest.raises(FileExistsError):
        P.package(pp, run, tmp_path / "s.qrtpkg.zip")


def test_publication_guard_blocks_passports():
    spec = importlib.util.spec_from_file_location("cp", ROOT / "tools" / "check_publication.py")
    cp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cp)
    assert cp.blocked(["a/m7_host.passport.json", "b.public.json", "c.qrtpkg.zip"]) == ["a/m7_host.passport.json", "b.public.json", "c.qrtpkg.zip"]
    assert cp.blocked(["host/qrt_trust/passport.py"]) == []


@need
def test_report_panel_escaped(built):
    d, pp = built
    pp2 = json.loads(json.dumps(pp))
    pp2["provenance"]["basis"] = "<script>alert(1)</script>"
    h = R.passport_html(pp2, {"state": "CONSISTENT", "note": "n", "problems": []})
    assert "<script>alert" not in h and "&lt;script&gt;" in h and "CONSISTENT" in h
    assert R.passport_html(None) == ""
