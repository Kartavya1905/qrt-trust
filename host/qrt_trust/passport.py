"""Evidence Passport V2 (M18): one per run, built from the underlying evidence; independent recomputing verifier;
licence-aware public mode; portable package only where licensing permits.

Sections: 1. hashing + provenance  2. build  3. public (licence-aware) view  4. verify  5. package  6. CLI

The passport extends the existing evidence report (report.py `--passport` renders it as a panel); it is not a new report.
Verification recomputes verdicts with evaluate.analyse from the raw evidence and never trusts stored summary fields.
Hash agreement establishes FILE CONSISTENCY, NOT AUTHENTICITY: whoever controls the files can recompute every hash.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
import os
import zipfile
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION, __version__
from . import attribute as A
from . import clock_sync as CS
from . import evaluate as E
from . import qualify as Q

FORMAT = "qrt-trust-passport/2"
PUBLIC_FORMAT = "qrt-trust-passport/2-public"
SKIP_SUFFIX = (".kev",)            # raw binary kernel trace: hashed but never packaged
LICENCE_NOTE = ("Genuine QNX evidence: QNX licence s4.6(i) restricts publishing performance/functional evaluation results "
                "without BlackBerry's prior written approval. Redaction does not by itself resolve this; see docs/LICENSE_COMPLIANCE.md.")


# --- 1. hashing + provenance --------------------------------------------------------------------------------------
def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def file_hashes(run: Path) -> dict:
    """sha256 of every evidence file (excluding qualify/ outputs, which are recomputed, and passports). For .gz files the
    hash of the decompressed content is also given (that is what qualify recorded as its input)."""
    out = {}
    for p in sorted(run.rglob("*")):
        rel = p.relative_to(run).as_posix()
        if not p.is_file() or rel.startswith("qualify/") or rel.startswith("passport"):
            continue
        b = p.read_bytes()
        out[rel] = {"sha256": _sha(b), "bytes": len(b)}
        if p.suffix == ".gz":
            out[rel]["content_sha256"] = _sha(gzip.decompress(b))
    return out


def canonical_sha(obj: dict) -> str:
    o = {k: v for k, v in obj.items() if k != "passport_sha256"}
    return _sha(json.dumps(o, sort_keys=True, separators=(",", ":")).encode())


def provenance(run: Path, header: dict) -> dict:
    """GENUINE unless explicitly marked synthetic AND not a QNX export (a QNX export labelled synthetic stays genuine:
    mislabelling must not unlock publication)."""
    mark = run / "provenance.json"
    claimed = json.loads(mark.read_text()).get("state") if mark.exists() else None
    qnx = header.get("sysname") == "QNX" or (run / "guest.kev").exists() or (run / "guest.txt.gz").exists()
    if claimed == "synthetic" and not qnx:
        return {"state": "synthetic", "basis": "provenance.json says synthetic; no QNX export or kernel trace present"}
    why = "QNX export / kernel trace present" + ("; a 'synthetic' label was IGNORED" if claimed == "synthetic" else "")
    return {"state": "genuine_qnx", "basis": why, "licence_note": LICENCE_NOTE}


# --- 2. build -------------------------------------------------------------------------------------------------------
def _cnt(vs: list[dict], f) -> int:
    return sum(1 for v in vs if f(v))


def derived(ev: dict, run_id: str) -> dict:
    """Everything numeric in the passport, recomputed from raw evidence (also used by the verifier)."""
    vs = E.analyse(ev, run_id)
    cps = ev["header"]["cycles_per_sec"]
    al = CS.fit(ev["sync"], run_id, cps)
    counts: dict = {}
    for v in vs:
        k = f"{v['observed_outcome']}/{v['qualification']}"
        counts[k] = counts.get(k, 0) + 1
    attr: dict = {}
    for v in vs:
        if v["observed_outcome"] == "FAIL":
            attr[v["attribution"]] = attr.get(v["attribution"], 0) + 1
    unk = [i for i in ev["intervals"] if i["state"] == "UNKNOWN"]
    return {
        "guest_deadline": {"jobs": len(vs), "observed_pass": _cnt(vs, lambda v: v["observed_outcome"] == "PASS"),
                           "observed_fail": _cnt(vs, lambda v: v["observed_outcome"] == "FAIL"),
                           "deadline_us": ev["header"].get("deadline_us"), "clock": "guest ClockCycles (internal boundary)"},
        "qualification_counts": dict(sorted(counts.items())),
        "interference_evidence": {"fail_attribution_counts": dict(sorted(attr.items())),
                                  "meaning": "overlap-bounded classes, not causation"},
        "unknown_intervals": {"host_unknown_intervals": len(unk), "host_unknown_ns": sum(i["end_ns"] - i["start_ns"] for i in unk),
                              "fail_left_unknown": attr.get("UNKNOWN", 0)},
        "clock_uncertainty": {"reliability": al.record["reliability"]["state"], "reasons": al.record["reliability"]["reasons"],
                              "halfwidth_ns_max": al.record["uncertainty"]["halfwidth_ns_max"],
                              "assumptions": al.record["uncertainty"]["assumptions"]},
        "verdict_digest": _sha("\n".join(f"{v['sample_id']}|{v['observed_outcome']}|{v['qualification']}|{v['attribution']}"
                                         for v in sorted(vs, key=lambda v: v["sample_id"])).encode()),
    }


def _overhead_path(run: Path, overhead: Optional[Path]) -> Optional[Path]:
    if overhead:
        return Path(overhead)
    return run.parent / "overhead.json" if (run.parent / "overhead.json").exists() else None


def build(run: Path, claims: Optional[Path] = None, witness: Optional[Path] = None, repair: Optional[Path] = None,
          overhead: Optional[Path] = None) -> dict:
    run = Path(run)
    ov = _overhead_path(run, overhead)
    ev = E.load(run, ov)
    stored_summary = json.loads((run / "qualify" / "summary.json").read_text())
    run_id = stored_summary["run_id"]
    hdr = ev["header"]
    bs = run / "binary_sha256.txt"
    pp = {
        "format": FORMAT, "tool": {"name": "qrt-trust", "version": __version__, "schema": SCHEMA_VERSION},
        "run": {"run_id": run_id, "dir": run.name},
        "provenance": provenance(run, hdr),
        "identity": {"binary_sha256": bs.read_text().strip() if bs.exists() else None,
                     "binary_note": None if bs.exists() else "binary hash not recorded for this run (pre-M14 capture)",
                     "process": {"pid": hdr.get("pid"), "tid": hdr.get("tid")}, "export_format": hdr.get("format")},
        "environment": {"guest_os": f"{hdr.get('sysname')} {hdr.get('release')}", "guest_cpus": hdr.get("num_cpus"),
                        "cycles_per_sec": hdr.get("cycles_per_sec"), "accelerator": ev["mapping"].get("accelerator"),
                        "host_pin_cpu": ev["hsum"].get("pin_cpu"), "host_trace_events": ev["hsum"].get("events_traced"),
                        "type": "virtualized (QEMU); no bare-metal claim"},
        **derived(ev, run_id),
        "external_deadline": {"state": "not_measured", "why": "no host witness for this run"},
        "claims": None, "experiments": {"original": run_id, "follow_up": []},
        "evidence_files": file_hashes(run),
        "overhead_study": {"file": ov.name, "sha256": _sha(ov.read_bytes())} if ov else None,
        "analysis": {"config_sha256": Q.config_hash({"timer_floor_ns": stored_summary["attribution"]["timer_floor_ns"]}),
                     "qualify_policy": Q.POLICY, "attribute_policy": A.POLICY, "clock_policy": CS.POLICY,
                     "recompute": "qrt_trust.evaluate.analyse over the raw evidence"},
        "limitations": list(Q.LIMITATIONS) + ["Hash agreement establishes file consistency, not authenticity."],
    }
    if witness:
        ws = json.loads((Path(witness) / "witness_summary.json").read_text())
        pp["external_deadline"] = {"state": "measured", "witness_dir": Path(witness).name,
                                   "summary_sha256": _sha((Path(witness) / "witness_summary.json").read_bytes()),
                                   "agreement": ws.get("agreement"), "contracts": ws.get("contracts")}
    if claims:
        c = json.loads(Path(claims).read_text())
        pp["claims"] = {"contract_id": c["contract_id"], "ci": c["ci"]["status"],
                        "claims": {k: v["outcome"] for k, v in c["claims"].items()}, "file_sha256": _sha(Path(claims).read_bytes())}
    if repair:
        r = json.loads(Path(repair).read_text())
        pp["experiments"]["follow_up"] = [{"action": st.get("action"), "status": st.get("status"),
                                           "child_run_id": (st.get("child") or {}).get("run_id"),
                                           "outcome": (st.get("evaluation") or {}).get("outcome")} for st in r.get("steps", [])]
        pp["experiments"]["repair_overall"] = r.get("overall")
        pp["experiments"]["parent_unchanged"] = r.get("parent_unchanged")
        pp["experiments"]["repair_report_sha256"] = _sha(Path(repair).read_bytes())
    pp["passport_sha256"] = canonical_sha(pp)
    return pp


# --- 3. licence-aware public view -----------------------------------------------------------------------------------------
NUMERIC_SECTIONS = ("guest_deadline", "qualification_counts", "interference_evidence", "unknown_intervals", "clock_uncertainty",
                    "external_deadline", "claims")


def public_view(pp: dict) -> dict:
    """Structure, identities, hashes and rules only. For genuine QNX evidence every measured or derived result is withheld.
    This is a precaution, NOT a licence clearance: publishing even this view still needs the owner's decision."""
    out = copy.deepcopy(pp)
    out["format"] = PUBLIC_FORMAT
    if pp["provenance"]["state"] != "synthetic":
        for k in NUMERIC_SECTIONS:
            out[k] = "WITHHELD (genuine QNX evaluation result; publication needs written permission)"
        out["environment"].pop("cycles_per_sec", None)
        out["verdict_digest"] = "WITHHELD"
    out["publication"] = {"status": "NOT_CLEARED", "note": "redaction does not resolve licensing restrictions",
                          "full_passport_sha256": pp["passport_sha256"]}
    out["passport_sha256"] = canonical_sha(out)
    return out


# --- 4. verify ------------------------------------------------------------------------------------------------------------
def verify(pp: dict, run: Path, overhead: Optional[Path] = None) -> dict:
    """Independent offline verification: passport self-hash, every evidence file hash, every derived field recomputed from
    raw evidence, and the run's stored qualify summary compared with the recomputation."""
    run = Path(run)
    problems: list[str] = []
    if pp.get("format") != FORMAT:
        return {"state": "NOT_VERIFIABLE", "problems": [f"format {pp.get('format')!r}: only full passports can be recomputed"]}
    if canonical_sha(pp) != pp.get("passport_sha256"):
        problems.append("passport content does not match its passport_sha256 (edited after build)")
    disk = file_hashes(run)
    for f, h in pp["evidence_files"].items():
        if f not in disk:
            problems.append(f"evidence file missing: {f}")
        elif disk[f]["sha256"] != h["sha256"]:
            problems.append(f"evidence file changed: {f}")
    for f in sorted(set(disk) - set(pp["evidence_files"])):
        problems.append(f"evidence file not in passport: {f}")
    ov = _overhead_path(run, overhead)
    want = pp.get("overhead_study")
    if (want is None) != (ov is None) or (ov and want and _sha(ov.read_bytes()) != want["sha256"]):
        problems.append("overhead study file missing or different from the one recorded")
    ev = E.load(run, ov)
    run_id = pp["run"]["run_id"]
    rec = derived(ev, run_id)
    for k, v in rec.items():
        if pp.get(k) != v:
            problems.append(f"recomputed {k} differs from passport")
    sp = run / "qualify" / "summary.json"
    if sp.exists():
        s = json.loads(sp.read_text())
        if s.get("counts") != rec["qualification_counts"]:
            problems.append("stored qualify/summary.json counts differ from recomputation")
        if s.get("run_id") != run_id:
            problems.append("stored summary run_id differs")
    vp = run / "qualify" / "verdicts.jsonl"
    if vp.exists():
        st = E._jl(vp)
        d = _sha("\n".join(f"{v['sample_id']}|{v['observed_outcome']}|{v['qualification']}|{v['attribution']}"
                           for v in sorted(st, key=lambda v: v["sample_id"])).encode())
        if d != rec["verdict_digest"]:
            problems.append("stored qualify/verdicts.jsonl differ from recomputation")
    return {"state": "CONSISTENT" if not problems else "INCONSISTENT", "problems": problems,
            "recomputed_from": "raw evidence via evaluate.analyse (stored summaries not trusted)",
            "note": "consistency of files and recomputation; NOT proof of authenticity"}


# --- 5. package -----------------------------------------------------------------------------------------------------------
class PublicationRefused(Exception):
    pass


def package(pp: dict, run: Path, out: Path) -> dict:
    """Portable evidence package (zip of passport + evidence files). Only for synthetic evidence, or with the owner's
    explicit approval (QRT_PUBLICATION_APPROVED=1, recorded in the package). Never includes .kev raw traces."""
    approved = os.environ.get("QRT_PUBLICATION_APPROVED") == "1"
    if pp["provenance"]["state"] != "synthetic" and not approved:
        raise PublicationRefused("genuine QNX evidence: portable package refused (licence s4.6(i)); "
                                 "set QRT_PUBLICATION_APPROVED=1 only after written permission")
    out = Path(out)
    if out.exists():
        raise FileExistsError(out)
    files = [f for f in pp["evidence_files"] if not f.endswith(SKIP_SUFFIX)]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("passport.json", json.dumps(pp, indent=1))
        z.writestr("PACKAGE.json", json.dumps({"provenance": pp["provenance"]["state"], "owner_approved": approved,
                                               "excluded": [f for f in pp["evidence_files"] if f.endswith(SKIP_SUFFIX)]}))
        for f in files:
            z.write(Path(run) / f, "evidence/" + f)
    return {"out": str(out), "files": len(files)}


# --- 6. CLI ---------------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust passport")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--run", required=True); b.add_argument("--out", required=True)
    b.add_argument("--claims"); b.add_argument("--witness"); b.add_argument("--repair"); b.add_argument("--overhead")
    b.add_argument("--public-out", help="also write the licence-aware public view")
    v = sub.add_parser("verify"); v.add_argument("--passport", required=True); v.add_argument("--run", required=True); v.add_argument("--overhead")
    k = sub.add_parser("package"); k.add_argument("--passport", required=True); k.add_argument("--run", required=True); k.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        pp = build(Path(a.run), a.claims, a.witness, a.repair, a.overhead)
        Path(a.out).write_text(json.dumps(pp, indent=1), encoding="utf-8")
        if a.public_out:
            Path(a.public_out).write_text(json.dumps(public_view(pp), indent=1), encoding="utf-8")
        print(json.dumps({"out": a.out, "provenance": pp["provenance"]["state"], "files": len(pp["evidence_files"]),
                          "passport_sha256": pp["passport_sha256"]}))
        return 0
    pp = json.loads(Path(a.passport).read_text())
    if a.cmd == "verify":
        r = verify(pp, Path(a.run), a.overhead)
        print(json.dumps(r, indent=1))
        return 0 if r["state"] == "CONSISTENT" else 1
    try:
        print(json.dumps(package(pp, Path(a.run), Path(a.out))))
        return 0
    except PublicationRefused as e:
        print(json.dumps({"refused": str(e)}))
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
