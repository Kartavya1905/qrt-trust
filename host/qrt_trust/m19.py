"""Blind comparative evaluation (M19): four methods on common, blinded evidence, scored against a sealed key.

Sections: 1. blinding (case dirs + sealed key)  2. methods  3. scoring  4. CLI

Methods (all executed, none simulated):
  timing_only  - benchmark gate on the export only: any deadline miss -> FAIL attributed to the application.
  guest_only   - guest kernel trace + export: a missed job whose workload thread was not RUNNING for >= 0.5 ms of its
                 window is guest scheduling, otherwise application. No host trace, no clock alignment.
  qrt_v1       - QRT-Trust as tagged v1-baseline (its own qualify CLI and gate), run from a `git archive` of the tag.
  qrt_v2       - current QRT-Trust: qualify CLI + trust-contract claims (+ witness / factorial evidence where the case has it).
Every method maps its own output to one decision: PASS | FAIL_APPLICATION | FAIL_ENVIRONMENT | ABSTAIN.
Blinding: classifier inputs are copies with run ids replaced by random case ids and injection metadata removed
(truth.json, hog export, per-job injected_cycles, header delay_us/delay_every, host contention window/contenders).
The key (scenario, truth) is written and hashed before any method runs; methods never read it.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional

from . import challenge as CH
from . import clock_sync as CS
from . import contract as K
from . import evaluate as E
from . import experiment as X
from . import guest_normalize as GN
from . import witness as W

ROOT = Path(__file__).resolve().parents[2]
DECISIONS = ("PASS", "FAIL_APPLICATION", "FAIL_ENVIRONMENT", "ABSTAIN")
STRIP_HOST = ("contenders", "contention_window_host_ns", "during_cmd_rc", "pin_cpu")


# --- 1. blinding ------------------------------------------------------------------------------------------------
def _w(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(obj if isinstance(obj, str) else json.dumps(obj), encoding="utf-8")


def _wl(p: Path, rows: list[dict]) -> None:
    _w(p, "\n".join(json.dumps(r) for r in rows) + "\n")


def _rid(obj, old: str, new: str):
    return json.loads(json.dumps(obj).replace(old, new))


def write_case(ev: Optional[dict], d: Path, case_id: str, old_run_id: str, export_only: Optional[tuple] = None) -> None:
    """Materialize (blinded) evidence. ev from evaluate.load (possibly mutated); export_only=(header, jobs) for runs
    captured without traces."""
    hdr, jobs = (ev["header"], ev["jobs"]) if ev else export_only
    hdr = {k: v for k, v in hdr.items() if k not in ("delay_us", "delay_every")}
    jobs = [{k: v for k, v in j.items() if k != "injected_cycles"} for j in jobs]
    _wl(d / "w.jsonl", [hdr] + jobs)
    if ev is None:
        return
    (d / "guest.txt.gz").write_bytes(gzip.compress(ev["text"].encode(), mtime=0))
    _wl(d / "sync" / "sync_exchanges.jsonl", _rid(ev["sync"], old_run_id, case_id))
    _w(d / "sync" / "alignment.json", _rid(CS.fit(ev["sync"], old_run_id, hdr["cycles_per_sec"]).record, old_run_id, case_id))
    _wl(d / "host" / "vcpu_intervals.jsonl", _rid(ev["intervals"], old_run_id, case_id))
    _w(d / "host" / "vcpu_mapping.json", _rid(ev["mapping"], old_run_id, case_id))
    _w(d / "host" / "summary.json", _rid({k: v for k, v in ev["hsum"].items() if k not in STRIP_HOST}, old_run_id, case_id))


def job_truth(src: Path, scenario: str) -> dict[str, str]:
    """Per-job independent cause label from injection records only: {job index: APPLICATION|HOST|GUEST|MIXED}."""
    _, jobs = GN.load_export(src / "w.jsonl")
    lab: dict[int, set] = {j["i"]: set() for j in jobs}
    if scenario.startswith("app"):
        for j in jobs:
            if j.get("injected_cycles", 0) > 0:
                lab[j["i"]].add("APPLICATION")
    for kind in ("host", "guest"):
        if scenario.startswith(kind) or scenario.startswith("mixed"):
            t, _ = X.truth_sets(kind, src)
            for sid, present in t.items():
                if present:
                    lab[int(sid.rsplit("j", 1)[1])].add(kind.upper())
    out = {}
    for i, s in lab.items():
        if s:
            out[str(i)] = "MIXED" if {"HOST", "GUEST"} <= s else sorted(s)[0]
    return out


def _p(x: str) -> Path:
    return Path(x) if Path(x).is_absolute() else ROOT / x


def seal(cases: list[dict], out: Path, seed: int) -> dict:
    """cases: [{source, scenario, kind, mutation?, expect...}] -> blinded dirs out/cases/<id>, key out/key.json."""
    rnd = random.Random(seed)
    rnd.shuffle(cases)
    (out / "cases").mkdir(parents=True, exist_ok=False)
    shutil.copy(ROOT / "results" / "m7" / "overhead.json", out / "cases" / "overhead.json")
    key = {}
    for c in cases:
        cid = "c" + hashlib.sha256(f"{seed}:{c['name']}".encode()).hexdigest()[:10]
        d = out / "cases" / cid
        src = _p(c["source"]) if c.get("source") else None
        if c["kind"] == "run":
            old = json.loads((src / "qualify" / "summary.json").read_text())["run_id"]
            ev = E.load(src)
            if c.get("mutation"):
                ev["_other"], ev["_run_id"] = c["other"], old
                ev = CH.CASES[c["mutation"]][0](ev, random.Random(seed))
            write_case(ev, d, cid, old)
            truth_jobs = {} if c.get("mutation") else job_truth(src, c["scenario"])
        elif c["kind"] == "export_only":
            write_case(None, d, cid, "", GN.load_export(src / "w.jsonl"))
            truth_jobs = {}
        elif c["kind"] == "witness":
            d.mkdir(parents=True)
            obs = [json.loads(x) for x in (src / "observations.jsonl").read_text().splitlines() if x.strip()]
            _wl(d / "witness" / "observations.jsonl", [{k: v for k, v in o.items() if k != "intervention"} for o in obs])
            truth_jobs = {}
        elif c["kind"] == "pair":
            for role in ("baseline", "candidate"):
                write_case(None, d / role, cid, "", GN.load_export(_p(c[role]) / "w.jsonl"))
                if c.get(role + "_sha"):                 # binary identity from the factorial design record
                    _w(d / role / "binary_sha256.txt", c[role + "_sha"] + "\n")
                hs = _p(c[role]) / "host" / "summary.json"
                if hs.exists():
                    h = json.loads(hs.read_text())
                    _w(d / role / "host" / "summary.json", {k: v for k, v in h.items() if k not in STRIP_HOST})
            truth_jobs = {}
        info: dict = {}
        if c["kind"] in ("run", "export_only"):
            _, jobs = GN.load_export(src / "w.jsonl")
            info = {"jobs": len(jobs), "observed_misses_source": sum(j["end"] > j["deadline"] for j in jobs)}
        k = {k: c[k] for k in c if k not in ("other",)} | info | {"truth_jobs": truth_jobs}
        # a PASS is supportable only with no observed miss (internal or external) on intact, complete evidence
        k.setdefault("pass_supportable", info.get("observed_misses_source", 1) == 0 and not k.get("evidence_compromised")
                     and not k.get("evidence_missing") and not k.get("external_violated"))
        key[cid] = k
    kb = json.dumps(key, sort_keys=True, indent=1)
    _w(out / "key.json", kb)
    return {"cases": len(key), "key_sha256": hashlib.sha256(kb.encode()).hexdigest()}


# --- 2. methods ---------------------------------------------------------------------------------------------------
def _misses(d: Path) -> tuple[int, int]:
    _, jobs = GN.load_export(d / "w.jsonl")
    return sum(j["end"] > j["deadline"] for j in jobs), len(jobs)


def _resp_median(d: Path) -> float:
    hdr, jobs = GN.load_export(d / "w.jsonl")
    r = sorted((j["end"] - j["release"]) * 1e9 / hdr["cycles_per_sec"] for j in jobs)
    return r[len(r) // 2]


def timing_only(d: Path, ctx: dict) -> dict:
    if (d / "baseline").exists():                     # pair: median response delta > 100 us -> regression
        delta = _resp_median(d / "candidate") - _resp_median(d / "baseline")
        return {"decision": "FAIL_APPLICATION" if delta > 100_000 else "PASS", "median_delta_ns": delta}
    if (d / "witness").exists():
        obs = E._jl(d / "witness" / "observations.jsonl")
        r = [W.analyse_one(o, W.DEFAULT_CONTRACTS) for o in obs]
        bad = sum(x["contracts"]["internal"]["outcome"] == "FAIL" for x in r)
        return {"decision": "FAIL_APPLICATION" if bad else "PASS", "internal_fail": bad}
    m, n = _misses(d)
    return {"decision": "FAIL_APPLICATION" if m else "PASS", "misses": m, "jobs": n, "job_causes": None,
            "accepted_jobs": n}


def guest_only(d: Path, ctx: dict) -> dict:
    if (d / "witness").exists():                      # no kernel trace in the witness run: internal timings only
        return timing_only(d, ctx)
    if not (d / "guest.txt.gz").exists():
        return {"decision": "ABSTAIN", "why": "no guest trace", "accepted_jobs": 0}
    hdr, jobs = GN.load_export(d / "w.jsonl")
    ev, meta = GN.parse_trace(gzip.decompress((d / "guest.txt.gz").read_bytes()).decode(), d.name, "guest.txt", "0" * 64)
    rel = GN.clock_relation(hdr, jobs, ev, meta["cycles_per_sec"])
    if rel["state"] != "verified":
        return {"decision": "ABSTAIN", "why": f"guest clock relation {rel['state']}", "accepted_jobs": 0}
    cps, need = hdr["cycles_per_sec"], hdr["cycles_per_sec"] // 2000
    causes = {}
    for j in jobs:
        if j["end"] <= j["deadline"]:
            continue
        st = GN.job_window_states(ev, hdr["pid"], hdr["tid"], j["release"], j["end"])
        off, last_t, last_s = 0, j["release"], "RUNNING"
        for t, s in st + [(j["end"], "END")]:
            if last_s != "RUNNING":
                off += t - last_t
            last_t, last_s = t, s
        causes[str(j["i"])] = "GUEST_SCHEDULING" if off >= need else "APPLICATION"
    app = sum(v == "APPLICATION" for v in causes.values())
    dec = "PASS" if not causes else ("FAIL_APPLICATION" if app else "FAIL_ENVIRONMENT")
    _ = cps
    return {"decision": dec, "job_causes": causes, "accepted_jobs": len(jobs)}


def _qualify_cmd(py_path: Path, d: Path, out: Path, trace: Path, rid: str) -> list[str]:
    return [sys.executable, "-c", f"import sys; sys.path.insert(0, {str(py_path)!r}); from qrt_trust import qualify; "
            f"sys.exit(qualify.main(sys.argv[1:]))", "--run-id", rid, "--out", str(out), "--export", str(d / "w.jsonl"),
            "--trace-text", str(trace), "--sync", str(d / "sync" / "sync_exchanges.jsonl"), "--host-dir", str(d / "host"),
            "--overhead", str(d.parent / "overhead.json")]


def _run_qualify(py_path: Path, d: Path, work: Path) -> Optional[list[dict]]:
    if not (d / "guest.txt.gz").exists():
        return None
    work.mkdir(parents=True, exist_ok=True)
    tr = work / "guest.txt"
    tr.write_bytes(gzip.decompress((d / "guest.txt.gz").read_bytes()))
    p = subprocess.run(_qualify_cmd(py_path, d, work / "qualify", tr, d.name), capture_output=True, text=True, timeout=3600)
    tr.unlink()
    (work / "qualify.log").write_text(p.stdout[-2000:] + p.stderr[-4000:])
    if p.returncode != 0:
        return None
    return E._jl(work / "qualify" / "verdicts.jsonl")


def _gate_v1(py_path: Path, verdicts_path: Path) -> dict:
    p = subprocess.run([sys.executable, "-c", f"import sys, json; sys.path.insert(0, {str(py_path)!r}); from qrt_trust import cli; "
                        f"vs=[json.loads(l) for l in open({str(verdicts_path)!r}) if l.strip()]; print(json.dumps(cli.gate(vs)))"],
                       capture_output=True, text=True, timeout=600)
    return json.loads(p.stdout)


def qrt_v1(d: Path, ctx: dict) -> dict:
    if (d / "baseline").exists() or (d / "witness").exists():
        return {"decision": "ABSTAIN", "why": "v1 cannot ingest this evidence (no guest trace / witness format)", "accepted_jobs": 0}
    work = ctx["work"] / "v1" / d.name
    vs = _run_qualify(ctx["v1_path"], d, work)
    if vs is None:
        return {"decision": "ABSTAIN", "why": "v1 qualify could not run on this evidence", "accepted_jobs": 0}
    g = _gate_v1(ctx["v1_path"], work / "qualify" / "verdicts.jsonl")
    dec = {"PASS": "PASS", "REGRESSION": "FAIL_APPLICATION"}.get(g["status"], "ABSTAIN")
    return {"decision": dec, "gate": g["status"], "job_causes": {v["sample_id"].rsplit("j", 1)[1].lstrip("0") or "0": v["attribution"]
                                                                for v in vs if v["observed_outcome"] == "FAIL"},
            "accepted_jobs": sum(v["qualification"] == "QUALIFIED" for v in vs)}


def qrt_v2(d: Path, ctx: dict) -> dict:
    if (d / "witness").exists():
        obs = E._jl(d / "witness" / "observations.jsonl")
        r = [W.analyse_one(o, W.DEFAULT_CONTRACTS) for o in obs]
        cat = {}
        for x in r:
            cat[x["agreement"]] = cat.get(x["agreement"], 0) + 1
        ext_fail = sum(x["contracts"]["external"]["outcome"] == "FAIL" for x in r)
        int_fail = sum(x["contracts"]["internal"]["outcome"] == "FAIL" for x in r)
        if cat.get("CONTRADICTORY_WITNESS_EVIDENCE"):
            dec = "ABSTAIN"
        elif ext_fail and not int_fail and cat.get("GUEST_PASS_EXTERNAL_FAIL", 0) >= ext_fail * 0.5:
            dec = "FAIL_ENVIRONMENT"               # external deadline missed while the guest-side boundaries held
        elif int_fail:
            dec = "FAIL_APPLICATION"
        else:
            dec = "PASS"
        return {"decision": dec, "agreement": cat, "external_fail": ext_fail}
    if (d / "baseline").exists():
        b, c = (d / "baseline" / "binary_sha256.txt"), (d / "candidate" / "binary_sha256.txt")
        if not (b.exists() and c.exists()):
            return {"decision": "ABSTAIN", "why": "binary identity not recorded"}
        if b.read_text().strip() == c.read_text().strip():
            hs = [json.loads((d / r / "host" / "summary.json").read_text()) for r in ("baseline", "candidate")]
            return {"decision": "FAIL_ENVIRONMENT" if _misses(d / "candidate")[0] > _misses(d / "baseline")[0] else "PASS",
                    "why": "identical binaries: a difference cannot be an application regression", "host_files": len(hs)}
        fac = ctx.get("factorial")
        if not fac:
            return {"decision": "ABSTAIN", "why": "different binaries but no controlled factorial: regression UNSUPPORTED"}
        k = json.loads((ROOT / "contracts" / "periodic_workload.contract.json").read_text())
        cl = K.evaluate(k, K.load_evidence(None, factorial=fac))["claims"]["APPLICATION_REGRESSION"]
        return {"decision": {"SUPPORTED": "FAIL_APPLICATION", "REFUTED": "PASS"}.get(cl["outcome"], "ABSTAIN"),
                "claim": cl["outcome"], "extra_runs": ctx.get("factorial_runs")}
    work = ctx["work"] / "v2" / d.name
    vs = _run_qualify(ROOT / "host", d, work)
    if vs is None:
        return {"decision": "ABSTAIN", "why": "no guest trace: nothing can be qualified", "accepted_jobs": 0}
    for f in ("sync/alignment.json", "host/summary.json", "w.jsonl"):
        (work / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(d / f, work / f)
    k = json.loads((ROOT / "contracts" / "periodic_workload.contract.json").read_text())
    res = K.evaluate(k, K.load_evidence(work))
    cl = {n: v["outcome"] for n, v in res["claims"].items()}
    app_q = sum(v["observed_outcome"] == "FAIL" and v["qualification"] == "QUALIFIED" and v["attribution"] == "APPLICATION" for v in vs)
    observed_fail = sum(v["observed_outcome"] == "FAIL" for v in vs)
    if cl["INTERNAL_DEADLINE_COMPLIANCE"] == "SUPPORTED":
        dec = "PASS"
    elif not observed_fail:
        dec = "ABSTAIN"                  # no miss observed, but compliance not supported by the evidence
    elif cl["INTERNAL_DEADLINE_COMPLIANCE"] == "REFUTED":
        dec = "FAIL_APPLICATION" if app_q else "FAIL_ENVIRONMENT"
    elif "SUPPORTED" in (cl["HOST_INTERFERENCE"], cl["MIXED_INTERFERENCE"]):
        dec = "FAIL_ENVIRONMENT"
    else:
        dec = "ABSTAIN"
    return {"decision": dec, "claims": cl, "ci": res["ci"]["status"],
            "job_causes": {v["sample_id"].rsplit("j", 1)[1].lstrip("0") or "0": v["attribution"] for v in vs if v["observed_outcome"] == "FAIL"},
            "accepted_jobs": sum(v["qualification"] == "QUALIFIED" for v in vs)}


METHODS: dict[str, Callable] = {"timing_only": timing_only, "guest_only": guest_only, "qrt_v1": qrt_v1, "qrt_v2": qrt_v2}


def run_methods(out: Path, ctx: dict, only: Optional[list[str]] = None) -> dict:
    """Methods see out/cases only. Results out/decisions.json."""
    from concurrent.futures import ThreadPoolExecutor
    dirs = sorted(p for p in (out / "cases").iterdir() if p.is_dir())
    res: dict = {d.name: {} for d in dirs}
    with ThreadPoolExecutor(max_workers=ctx.get("workers", 6)) as ex:   # methods run in subprocesses or are pure
        fut = {(d.name, m): ex.submit(fn, d, ctx) for d in dirs for m, fn in METHODS.items() if not only or m in only}
        for (cid, m), f in fut.items():
            res[cid][m] = f.result()
    return res


# --- 3. scoring ----------------------------------------------------------------------------------------------------
def failed_job_sets(cases: Path) -> dict[str, set]:
    """Observed failed jobs per case, read from the (blinded) case exports at scoring time."""
    out = {}
    for d in cases.iterdir():
        if (d / "w.jsonl").exists():
            _, jobs = GN.load_export(d / "w.jsonl")
            out[d.name] = {str(j["i"]) for j in jobs if j["end"] > j["deadline"]}
    return out


def score(key: dict, dec: dict, failed_jobs: dict) -> dict:
    """Counts with denominators. Truth fields per case: app_fault (bool), pass_supportable (bool). Job causes are scored
    on injection-labelled FAILED jobs; the denominator is the same for every method."""
    out: dict = {}
    for m in METHODS:
        rows = [(cid, key[cid], dec[cid][m]) for cid in key if m in dec.get(cid, {})]
        no_app = [r for r in rows if not r[1]["app_fault"]]
        app = [r for r in rows if r[1]["app_fault"]]
        unsup = [r for r in rows if not r[1]["pass_supportable"]]
        comp = [r for r in rows if r[1].get("evidence_compromised")]
        correct = labelled = abstained = 0
        for cid, k, d in rows:
            failed = failed_jobs.get(cid, set())
            jc = d.get("job_causes")
            for i, t in k["truth_jobs"].items():
                if i not in failed:
                    continue                                     # only failed jobs have a cause to classify
                labelled += 1
                c = "APPLICATION" if (jc is None and m == "timing_only") else (jc or {}).get(i, "UNKNOWN")
                if c == "UNKNOWN":
                    abstained += 1                               # method abstained or did not run on this case
                ok = {"APPLICATION": {"APPLICATION"}, "HOST": {"HOST_INTERFERENCE", "MIXED"},
                      "GUEST": {"GUEST_SCHEDULING", "MIXED"}, "MIXED": {"MIXED"}}[t]
                correct += c in ok
        out[m] = {
            "cases": len(rows),
            "incorrect_application_conclusions": [sum(r[2]["decision"] == "FAIL_APPLICATION" for r in no_app), len(no_app)],
            "genuine_application_fault_detected": [sum(r[2]["decision"] == "FAIL_APPLICATION" for r in app), len(app)],
            "unsupported_pass": [sum(r[2]["decision"] == "PASS" for r in unsup), len(unsup)],
            "abstentions": [sum(r[2]["decision"] == "ABSTAIN" for r in rows), len(rows)],
            "jobs_accepted_on_compromised_evidence": [sum(r[2].get("accepted_jobs") or 0 for r in comp),
                                                      sum(r[1].get("jobs", 0) for r in comp)],
            "failed_job_cause_correct": [correct, labelled], "failed_job_cause_abstained": [abstained, labelled],
            "decisions": {d: sum(r[2]["decision"] == d for r in rows) for d in DECISIONS},
        }
    return out


COST = {"timing_only": "1 workload run per case; no instrumentation",
        "guest_only": "1 run with QNX kernel tracing",
        "qrt_v1": "1 run with guest trace + host vCPU trace + clock exchanges; shared overhead study (3 bare + 3 instrumented runs)",
        "qrt_v2": "as qrt_v1; plus a host witness run for external deadlines and, for a regression claim, a controlled "
                  "2x2 factorial (32 runs here, against 2 runs for a timing-only pair comparison)"}


def _frac(x: list) -> str:
    return f"{x[0]}/{x[1]}" + (f" ({100 * x[0] / x[1]:.0f}%)" if x[1] else "")


def to_markdown(ev: Path, repeat: Optional[Path] = None) -> str:
    key = json.loads((ev / "key.json").read_text())
    dec = json.loads((ev / "decisions.json").read_text())
    sc = {"key_sha256": hashlib.sha256((ev / "key.json").read_text().encode()).hexdigest(),
          "scores": score(key, dec, failed_job_sets(ev / "cases"))}      # recomputed from key + decisions
    ms = list(METHODS)
    L = [f"# M19 blind comparative evaluation ({ev.name})", "",
         f"Key sha256 {sc['key_sha256']} (written before any method ran). {len(key)} cases; real executions except rows "
         "labelled SYNTHETIC mutation. Counts are x/denominator.", "",
         "| metric | " + " | ".join(ms) + " |", "|---|" + "---|" * len(ms)]
    rows = [("incorrect application-fault conclusions (cases without injected app fault)", "incorrect_application_conclusions"),
            ("genuine application faults detected", "genuine_application_fault_detected"),
            ("unsupported PASS (cases where PASS is not supportable)", "unsupported_pass"),
            ("abstentions", "abstentions"),
            ("jobs accepted as evidence on compromised cases", "jobs_accepted_on_compromised_evidence"),
            ("failed-job cause correct (injection-labelled failed jobs)", "failed_job_cause_correct"),
            ("failed-job cause left UNKNOWN", "failed_job_cause_abstained")]
    for t, k in rows:
        L.append(f"| {t} | " + " | ".join(_frac(sc["scores"][m][k]) for m in ms) + " |")
    L += ["", "## Per-case decisions", "", "| case | scenario | app fault | PASS supportable | " + " | ".join(ms) + " |",
          "|---|---|---|---|" + "---|" * len(ms)]
    for cid in sorted(key, key=lambda c: key[c]["name"]):
        k = key[cid]
        L.append(f"| {k['name']}{' (SYNTHETIC mutation)' if k.get('mutation') else ''} | {k['scenario']} | {k['app_fault']} | "
                 f"{k['pass_supportable']} | " + " | ".join(dec[cid][m]["decision"] for m in ms) + " |")
    L += ["", "## Additional experiment cost", ""] + [f"- {m}: {COST[m]}" for m in ms]
    ov = ROOT / "results" / "m7" / "overhead.json"
    if ov.exists():
        L += ["", "## Instrumentation overhead (needed by guest_only, qrt_v1, qrt_v2)", "", "- " + json.loads(ov.read_text())["summary"]]
    if repeat:
        k2 = json.loads((repeat / "key.json").read_text()); d2 = json.loads((repeat / "decisions.json").read_text())
        by = {k2[c]["name"]: d2[c] for c in k2}
        diff = sum(dec[c][m]["decision"] != by[key[c]["name"]][m]["decision"] for c in key for m in ms)
        L += ["", "## Repeatability", "", f"- Re-run {repeat.name} (different seed: new case ids, order, mutation seeds): "
              f"{diff} of {len(key) * len(ms)} decisions differ."]
    pairs = [("m7-app", "m19-app2"), ("m7-host", "m19-host2"), ("m7-guest", "m19-guest2")]
    nm = {key[c]["name"]: dec[c] for c in key}
    L += ["- Real repetitions of the same scenario (m7 vs m19 capture), decisions agree: " +
          ", ".join(f"{m} {sum(nm[a][m]['decision'] == nm[b][m]['decision'] for a, b in pairs if a in nm and b in nm)}/{len(pairs)}" for m in ms)]
    L += ["", "## Limitations", "",
          "- Small case set (29); scenario counts per class are 1-6. No statistical generalization is claimed.",
          "- Host truth for job labels uses the recorded contention window mapped through the same clock alignment the tools use.",
          "- Decision mappings from each tool's own output to the common decision are defined in qrt_trust/m19.py; qrt_v2 maps "
          "any qualified APPLICATION-attributed failure to FAIL_APPLICATION.",
          "- No named external tool was executed; no comparison with them is claimed.",
          "- Virtualized (QEMU) evidence only."]
    return "\n".join(L) + "\n"


# --- 4. CLI ---------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["report"]:
        rp = argparse.ArgumentParser(prog="qrt_trust.m19 report")
        rp.add_argument("--eval", required=True); rp.add_argument("--repeat"); rp.add_argument("--out", required=True)
        r = rp.parse_args(argv[1:])
        Path(r.out).write_text(to_markdown(Path(r.eval), Path(r.repeat) if r.repeat else None), encoding="utf-8")
        return 0
    ap = argparse.ArgumentParser(prog="qrt_trust.m19")
    ap.add_argument("--plan", required=True, help="JSON list of cases (see experiments/m19_plan.json)")
    ap.add_argument("--out", required=True); ap.add_argument("--seed", type=int, default=19)
    ap.add_argument("--v1-path", required=True, help="host/ directory of `git archive v1-baseline`")
    ap.add_argument("--factorial", help="factorial dir (factorial_result.json) for V2 pair cases")
    ap.add_argument("--factorial-runs", type=int, default=0)
    a = ap.parse_args(argv)
    out = Path(a.out)
    plan = json.loads(Path(a.plan).read_text())
    s = seal(plan, out, a.seed)
    print(json.dumps({"sealed": s}), flush=True)
    ctx = {"work": out / "work", "v1_path": Path(a.v1_path).resolve(), "factorial": Path(a.factorial) if a.factorial else None,
           "factorial_runs": a.factorial_runs}
    dec = run_methods(out, ctx)
    _w(out / "decisions.json", json.dumps(dec, indent=1))
    key = json.loads((out / "key.json").read_text())
    sc = score(key, dec, failed_job_sets(out / "cases"))
    _w(out / "scores.json", json.dumps({"key_sha256": s["key_sha256"], "scores": sc}, indent=1))
    print(json.dumps(sc, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
