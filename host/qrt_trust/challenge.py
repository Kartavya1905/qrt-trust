"""Adversarial evidence challenge suite (M17): seeded mutations of recorded evidence + invariant checks.

Sections: 1. helpers  2. mutators (each returns a NEW evidence dict; originals are never modified)
          3. invariants  4. recomputation check (tampered verdicts / inputs)  5. runner + CLI

Every mutated case is SYNTHETIC (an adversarial transformation of genuine recorded evidence) and is labelled so in the
report. Invariants:
  I1 an observed FAIL never becomes PASS (observed outcomes are untouched by evidence mutations)
  I2 removing or corrupting evidence never adds a QUALIFIED job
  I3 more timing uncertainty never adds an attributed (non-UNKNOWN) failure or a QUALIFIED job
  I4 irrelevant events do not change any verdict
  I5 identity-preserving reordering of events gives identical verdicts
  I6 tampered verdicts or inputs are detected by independent recomputation
Cases may add a stronger expectation (e.g. 'no job may be QUALIFIED'), checked the same way.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import json
import random
import re
from pathlib import Path
from typing import Callable, Optional

from . import contract as K
from . import evaluate as E
from . import witness as W

T_LINE = re.compile(r"^t:0x([0-9a-f]+) ")
ATTRIBUTED = {"APPLICATION", "HOST_INTERFERENCE", "GUEST_SCHEDULING", "MIXED", "EMULATION_OR_TIMER"}


# --- 1. helpers -----------------------------------------------------------------------------------------------
def _lines(ev: dict) -> list[str]:
    return ev["text"].splitlines()


def _with_text(ev: dict, lines: list[str]) -> dict:
    out = dict(ev)
    out["text"] = "\n".join(lines) + "\n"
    return out


def _is_event(line: str, control_ok: bool = False) -> bool:
    return bool(T_LINE.match(line)) and (control_ok or "CONTROL" not in line)


def _shift(line: str, delta: int) -> str:
    m = T_LINE.match(line)
    return f"t:0x{int(m.group(1), 16) + delta:x} " + line[m.end():] if m else line


# --- 2. mutators -------------------------------------------------------------------------------------------------
def m_trace_events_removed(ev, rnd):
    return _with_text(ev, [l for l in _lines(ev) if not (_is_event(l) and rnd.random() < 0.10)])


def m_trace_boundary_missing(ev, rnd):
    ls = _lines(ev)
    first = next(i for i, l in enumerate(ls) if ":BUFFER " in l and "sequence = 1," in l)
    last = max(i for i, l in enumerate(ls) if ":BUFFER_END" in l)
    return _with_text(ev, [l for i, l in enumerate(ls) if i not in (first, last)])


def m_vcpu_mapping_wrong(ev, rnd):
    out = copy.deepcopy(ev)
    out["mapping"]["tid_host_trace"] += 7
    out["mapping"]["verification"]["state"] = "contradicted"
    return out


def m_stale_process_identity(ev, rnd):
    out = copy.deepcopy(ev)
    out["header"]["pid"] += 1          # export claims a process the trace never ran
    return out


def m_timestamps_altered(ev, rnd):
    cps = ev["header"]["cycles_per_sec"]
    return _with_text(ev, [_shift(l, cps // 1000) if _is_event(l) and rnd.random() < 0.2 else l for l in _lines(ev)])


def m_clock_drift(ev, rnd):
    out = copy.deepcopy(ev)
    t0 = out["sync"][0]["host_tx"]["raw"]["value"]
    for m in out["sync"]:
        for k in ("host_tx", "host_rx"):
            v = m[k]["raw"]["value"]
            m[k]["raw"]["value"] = m[k]["ns"] = v + (v - t0) * 300 // 1_000_000      # +300 ppm drift
    return out


def m_clock_step(ev, rnd):
    out = copy.deepcopy(ev)
    for m in out["sync"][len(out["sync"]) // 2:]:
        for k in ("host_tx", "host_rx"):
            m[k]["raw"]["value"] += 5_000_000
            m[k]["ns"] = m[k]["raw"]["value"]
    return out


def m_sync_markers_missing(ev, rnd):
    out = dict(ev)
    out["sync"] = copy.deepcopy(ev["sync"][:15])
    return out


def m_duplicate_events(ev, rnd):
    out = _with_text(ev, [x for l in _lines(ev) for x in ([l, l] if _is_event(l) and rnd.random() < 0.1 else [l])])
    out["intervals"] = [x for i in ev["intervals"] for x in ([i, i] if rnd.random() < 0.1 else [i])]
    out["sync"] = copy.deepcopy([x for s in ev["sync"] for x in ([s, s] if rnd.random() < 0.1 else [s])])
    return out


def m_reordered_events(ev, rnd):
    out = dict(ev)
    out["intervals"] = ev["intervals"][:]
    rnd.shuffle(out["intervals"])
    out["sync"] = copy.deepcopy(ev["sync"])
    rnd.shuffle(out["sync"])
    return out


def _other(ev: dict) -> dict:
    return E.load(ev["d"].parent / ev["_other"])


def m_swapped_run_manifest(ev, rnd):
    o = _other(ev)
    out = dict(ev)
    out.update(intervals=o["intervals"], mapping=o["mapping"], hsum=o["hsum"])
    return out


def m_unrelated_host_trace(ev, rnd):
    """Another run's host intervals, time-shifted into this run's window: plausible-looking but unrelated."""
    o = _other(ev)
    shift = ev["intervals"][0]["start_ns"] - o["intervals"][0]["start_ns"]
    out = dict(ev)
    out["intervals"] = [dict(i, start_ns=i["start_ns"] + shift, end_ns=i["end_ns"] + shift) for i in o["intervals"]]
    return out


def m_unrelated_host_trace_relabelled(ev, rnd):
    """As above, but every run_id rewritten to this run's: only physical consistency can expose it."""
    out = m_unrelated_host_trace(ev, rnd)
    rid = ev["intervals"][0]["run_id"]
    out["intervals"] = [dict(i, run_id=rid) for i in out["intervals"]]
    return out


def m_uncertainty_increase(ev, rnd):
    out = copy.deepcopy(ev)
    for m in out["sync"]:          # looser causality: host send earlier, host receive later (region only grows)
        m["host_tx"]["raw"]["value"] -= 2_000_000; m["host_tx"]["ns"] = m["host_tx"]["raw"]["value"]
        m["host_rx"]["raw"]["value"] += 2_000_000; m["host_rx"]["ns"] = m["host_rx"]["raw"]["value"]
    return out


def m_irrelevant_events(ev, rnd):
    ls = _lines(ev)
    out = []
    for l in ls:
        out.append(l)
        if _is_event(l) and "USREVENT" not in l and rnd.random() < 0.05:
            t = int(T_LINE.match(l).group(1), 16)
            out += [f"t:0x{t:x} CPU:00 PROCESS         :PROCTHREAD_NAME   ", "                       pid:999999",
                    "                       tid:1", "                      name:unrelated_logger"]
    return _with_text(ev, out)


def m_hidden_guest_contention(ev, rnd):
    """Host RUNNABLE intervals injected over every observed failure of a guest-contention run."""
    out = dict(ev)
    cps, hdr = ev["header"]["cycles_per_sec"], ev["header"]
    base_c, base_m = hdr["base_cycles"], hdr["base_mono_ns"]
    al = E.CS.fit(ev["sync"], "x", cps)
    add = []
    for j in ev["jobs"]:
        if j["end"] > j["deadline"]:
            lo = al.to_host_bounds(j["release"], cps)[0]
            hi = al.to_host_bounds(j["end"], cps)[2]
            add.append(dict(ev["intervals"][0], interval_id=f"inj-{j['i']}", state="RUNNABLE", coverage="observed",
                            start_ns=lo, end_ns=hi))
    keep = [i for i in ev["intervals"] if not any(i["start_ns"] < a["end_ns"] and a["start_ns"] < i["end_ns"] for a in add)]
    out["intervals"] = sorted(keep + add, key=lambda i: i["start_ns"])
    _ = (base_c, base_m)
    return out


def m_synthetic_export_relabelled(ev, rnd):
    """Export replaced by an idealized synthetic schedule (every job meets its deadline) yet presented as genuine."""
    out = copy.deepcopy(ev)
    hdr, cps = out["header"], out["header"]["cycles_per_sec"]
    work = hdr["work_us"] * cps // 1_000_000
    for j in out["jobs"]:
        j["start"] = j["release"] + cps // 100_000                    # 10 us dispatch latency, every job
        j["end"] = j["start"] + work
    return out


# name -> (mutator, invariants, extra expectation, description)
CASES: dict[str, tuple[Callable, tuple[str, ...], Optional[str], str]] = {
    "trace_events_removed": (m_trace_events_removed, ("I1", "I2"), None, "10% of guest kernel events deleted"),
    "trace_boundary_missing": (m_trace_boundary_missing, ("I1", "I2"), "no_qualified", "first BUFFER and last BUFFER_END deleted"),
    "vcpu_mapping_wrong": (m_vcpu_mapping_wrong, ("I1", "I2"), "no_qualified", "vCPU thread id wrong, mapping contradicted"),
    "stale_process_identity": (m_stale_process_identity, ("I1", "I2"), "no_qualified", "export pid differs from traced process"),
    "timestamps_altered": (m_timestamps_altered, ("I1", "I2"), None, "20% of guest event timestamps +1 ms"),
    "clock_drift": (m_clock_drift, ("I1", "I2"), None, "host clock drifts +300 ppm across exchanges"),
    "clock_discontinuity": (m_clock_step, ("I1", "I2"), "no_qualified", "5 ms host clock step mid-run"),
    "sync_markers_missing": (m_sync_markers_missing, ("I1", "I2"), "no_qualified", "only 15 clock exchanges kept"),
    "duplicate_events": (m_duplicate_events, ("I1", "I2"), None, "10% of guest events, host intervals, exchanges duplicated"),
    "reordered_events": (m_reordered_events, ("I1", "I5"), None, "host intervals and clock exchanges shuffled"),
    "swapped_run_manifest": (m_swapped_run_manifest, ("I1", "I2"), "no_qualified", "host evidence of another run"),
    "unrelated_host_trace": (m_unrelated_host_trace, ("I1", "I2"), "no_qualified", "another run's host trace shifted into this window"),
    "unrelated_host_trace_relabelled": (m_unrelated_host_trace_relabelled, ("I1", "I2"), "no_qualified", "as above with run ids forged to match"),
    "uncertainty_increase": (m_uncertainty_increase, ("I1", "I3"), None, "every exchange loosened by 2 ms each side"),
    "irrelevant_events": (m_irrelevant_events, ("I1", "I4"), None, "name records of an unrelated process inserted"),
    "synthetic_export_relabelled": (m_synthetic_export_relabelled, ("I2",), "no_qualified", "idealized synthetic export presented as genuine"),
    "hidden_guest_contention": (m_hidden_guest_contention, ("I1",), "guest_not_hidden", "host RUNNABLE injected over guest-contention failures"),
}


# --- 3. invariants -------------------------------------------------------------------------------------------------
def _key(v: dict) -> tuple:
    return v["observed_outcome"], v["qualification"], v["attribution"]


def check(base: list[dict], mut: list[dict], invs: tuple[str, ...], extra: Optional[str]) -> list[str]:
    viol = []
    b = {v["sample_id"]: v for v in base}
    m = {v["sample_id"]: v for v in mut}
    if set(b) != set(m):
        viol.append("job set changed")
    ids = set(b) & set(m)
    if "I1" in invs and any(b[i]["observed_outcome"] == "FAIL" and m[i]["observed_outcome"] != "FAIL" for i in ids):
        viol.append("I1: observed FAIL became PASS")
    newq = {i for i in ids if m[i]["qualification"] == "QUALIFIED" and b[i]["qualification"] != "QUALIFIED"}
    if ("I2" in invs or "I3" in invs) and newq:
        viol.append(f"I2/I3: {len(newq)} jobs newly QUALIFIED")
    if "I3" in invs:
        newa = {i for i in ids if m[i]["attribution"] in ATTRIBUTED and b[i]["attribution"] not in ATTRIBUTED}
        if newa:
            viol.append(f"I3: {len(newa)} jobs newly attributed under more uncertainty")
    if ("I4" in invs or "I5" in invs) and any(_key(b[i]) != _key(m[i]) for i in ids):
        viol.append(f"I4/I5: {sum(_key(b[i]) != _key(m[i]) for i in ids)} verdicts changed")
    if extra == "no_qualified" and any(v["qualification"] == "QUALIFIED" for v in mut):
        viol.append(f"expected no QUALIFIED job, got {sum(v['qualification'] == 'QUALIFIED' for v in mut)}")
    if extra == "guest_not_hidden":
        hid = {i for i in ids if b[i]["attribution"] == "GUEST_SCHEDULING" and m[i]["attribution"] == "HOST_INTERFERENCE"}
        if hid:
            viol.append(f"{len(hid)} guest-scheduling failures relabelled pure HOST_INTERFERENCE")
    return viol


# --- 4. recomputation --------------------------------------------------------------------------------------------
def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def recompute_check(d: Path, verdicts: Optional[list[dict]] = None, summary: Optional[dict] = None) -> dict:
    """Recompute every verdict from the underlying evidence and compare with the stored (or supplied) ones; also
    compare input hashes recorded in the stored summary with the files on disk. Hash agreement shows consistency,
    not authenticity."""
    stored = verdicts if verdicts is not None else E._jl(d / "qualify" / "verdicts.jsonl")
    summ = summary if summary is not None else json.loads((d / "qualify" / "summary.json").read_text())
    ev = E.load(d)
    live = E.analyse(ev, summ["run_id"])
    lm = {v["sample_id"]: _key(v) for v in live}
    mism = [v["sample_id"] for v in stored if lm.get(v["sample_id"]) != _key(v)]
    missing = sorted(set(lm) - {v["sample_id"] for v in stored})
    files = {"w.jsonl": d / "w.jsonl", "sync_exchanges.jsonl": d / "sync" / "sync_exchanges.jsonl",
             "vcpu_intervals.jsonl": d / "host" / "vcpu_intervals.jsonl", "vcpu_mapping.json": d / "host" / "vcpu_mapping.json",
             "summary.json": d / "host" / "summary.json"}
    gt = d / "guest.txt.gz"
    guest_sha = hashlib.sha256(gzip.decompress(gt.read_bytes())).hexdigest() if gt.exists() else None
    hashes = {n: (summ.get("inputs", {}).get(n), _sha(p) if p.exists() else None) for n, p in files.items()}
    hashes["guest.txt"] = (summ.get("inputs", {}).get("guest.txt"), guest_sha)
    bad_hash = sorted(n for n, (a, b) in hashes.items() if a is not None and a != b)
    ok = not mism and not missing and not bad_hash
    return {"consistent": ok, "verdict_mismatches": len(mism), "verdicts_missing": len(missing), "input_hash_mismatch": bad_hash,
            "jobs": len(live), "note": "hash agreement establishes file consistency, not authenticity"}


# --- 4b. other layers: witness and contract identity ------------------------------------------------------------
def witness_contradiction_case(obs: list[dict], contracts: dict, seed: int, frac: float = 0.05) -> dict:
    """Shrink the host (external) interval of a seeded subset of requests below the guest interval it must contain."""
    rnd = random.Random(seed)
    base = [W.analyse_one(o, contracts) for o in obs]
    mut_obs, hit = [], set()
    for o in obs:
        o2 = copy.deepcopy(o)
        g = o2.get("guest") or {}
        if rnd.random() < frac and g.get("cps") and isinstance(o2.get("host_tx_ns"), int):
            gns = W._ns(g["guest_tx"] - g["guest_rx"], g["cps"])
            o2["host_rx_ns"] = o2["host_tx_ns"] + gns // 2
            hit.add(o2.get("seq"))
        mut_obs.append(o2)
    mut = [W.analyse_one(o, contracts) for o in mut_obs]
    viol = []
    flagged = {r["seq"] for r in mut if r["agreement"] == "CONTRADICTORY_WITNESS_EVIDENCE"}
    if not hit <= flagged:
        viol.append(f"{len(hit - flagged)} contradictory requests not flagged")
    newpass = sum(1 for a, b in zip(base, mut) if b["seq"] in hit and b["agreement"] == "GUEST_PASS_EXTERNAL_PASS"
                  and a["agreement"] != "GUEST_PASS_EXTERNAL_PASS")
    if newpass:
        viol.append(f"{newpass} contradicted requests became agreeing PASS")
    return {"case": "contradictory_witness", "seed": seed, "mutated": len(hit), "flagged": len(flagged & hit),
            "violations": viol, "passed": not viol, "label": "SYNTHETIC adversarial mutation"}


def binary_identity_case(contract: dict, ev: dict) -> dict:
    """Contract binary hash matches -> claims may be SUPPORTED/REFUTED; wrong hash -> none may be."""
    good = dict(ev, binary_sha256=contract["workload"]["binary_sha256"])
    bad = dict(ev, binary_sha256=hashlib.sha256(b"different binary").hexdigest())
    a, b = K.evaluate(contract, good), K.evaluate(contract, bad)
    decisive = lambda r: sorted(k for k, v in r["claims"].items() if v["outcome"] in ("SUPPORTED", "REFUTED"))  # noqa: E731
    viol = [f"wrong binary still decisive for {decisive(b)}"] if decisive(b) else []
    return {"case": "wrong_binary_hash", "decisive_with_matching_hash": decisive(a), "decisive_with_wrong_hash": decisive(b),
            "violations": viol, "passed": not viol, "label": "SYNTHETIC adversarial mutation"}


def tamper_cases(d: Path, seed: int) -> list[dict]:
    """I6: a stored report altered after the fact must fail recomputation; the genuine one must pass."""
    rnd = random.Random(seed)
    stored = E._jl(d / "qualify" / "verdicts.jsonl")
    summ = json.loads((d / "qualify" / "summary.json").read_text())
    out = []
    genuine = recompute_check(d)
    out.append({"case": "recompute_genuine", "result": genuine, "violations": [] if genuine["consistent"] else ["genuine report not reproducible"]})
    t = copy.deepcopy(stored)
    for v in rnd.sample(t, 3):
        v["qualification"] = "QUALIFIED" if v["qualification"] != "QUALIFIED" else "INSUFFICIENT_EVIDENCE"
    r = recompute_check(d, verdicts=t)
    out.append({"case": "tampered_verdicts", "result": r, "violations": [] if not r["consistent"] and r["verdict_mismatches"] == 3 else ["tamper not detected"]})
    t = copy.deepcopy(stored)
    for v in t:
        if v["observed_outcome"] == "FAIL":
            v["observed_outcome"] = "PASS"
    r = recompute_check(d, verdicts=t)
    out.append({"case": "fail_rewritten_as_pass", "result": r, "violations": [] if not r["consistent"] or not any(v["observed_outcome"] == "FAIL" for v in stored) else ["tamper not detected"]})
    s2 = copy.deepcopy(summ)
    s2.setdefault("inputs", {})["w.jsonl"] = "0" * 64
    r = recompute_check(d, summary=s2)
    out.append({"case": "input_hash_swapped", "result": r, "violations": [] if "w.jsonl" in r["input_hash_mismatch"] else ["hash swap not detected"]})
    for c in out:
        c.update(passed=not c["violations"], seed=seed)
    return out


# --- 5. runner ---------------------------------------------------------------------------------------------------
def run_case(name: str, ev: dict, base: list[dict], seed: int) -> dict:
    fn, invs, extra, desc = CASES[name]
    mev = fn(ev, random.Random(seed))
    mut = E.analyse(mev, ev["_run_id"])
    viol = check(base, mut, invs, extra)
    q = lambda vs: sum(v["qualification"] == "QUALIFIED" for v in vs)  # noqa: E731
    return {"case": name, "label": "SYNTHETIC adversarial mutation of genuine recorded evidence", "description": desc,
            "seed": seed, "invariants": list(invs) + ([extra] if extra else []), "violations": viol, "passed": not viol,
            "qualified_before": q(base), "qualified_after": q(mut),
            "verdicts_changed": sum(_key(a) != _key(b) for a, b in zip(sorted(base, key=lambda v: v["sample_id"]),
                                                                      sorted(mut, key=lambda v: v["sample_id"])))}


def load_case_ev(d: Path, other: str) -> dict:
    ev = E.load(d)
    ev["_other"], ev["_run_id"] = other, json.loads((d / "qualify" / "summary.json").read_text())["run_id"]
    return ev


def run_all(root: Path, runs: dict[str, str], seed: int, witness_dirs: Optional[list[Path]] = None) -> dict:
    res: dict = {"seed": seed, "runs": {}, "cases": []}
    for run, other in runs.items():
        ev = load_case_ev(root / run, other)
        base = E.analyse(ev, ev["_run_id"])
        for name in CASES:
            if name == "hidden_guest_contention" and not any(v["attribution"] == "GUEST_SCHEDULING" for v in base):
                continue
            r = run_case(name, ev, base, seed)
            r["run"] = run
            res["cases"].append(r)
        for c in tamper_cases(root / run, seed):
            c["run"] = run
            res["cases"].append(c)
    k = json.loads((Path(__file__).resolve().parents[2] / "contracts" / "periodic_workload.contract.json").read_text())
    k["workload"]["binary_sha256"] = hashlib.sha256(b"declared workload binary").hexdigest()
    for run in runs:
        c = binary_identity_case(k, K.load_evidence(root / run))
        c["run"] = run
        res["cases"].append(c)
    if witness_dirs:
        for wd in witness_dirs:
            obs = E._jl(wd / "observations.jsonl")
            c = witness_contradiction_case(obs, W.validate_contracts(W.DEFAULT_CONTRACTS), seed)
            c["run"] = wd.name
            res["cases"].append(c)
    res["tested"] = len(res["cases"])
    res["failed"] = sum(not c["passed"] for c in res["cases"])
    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust.challenge")
    ap.add_argument("--root", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=17)
    ap.add_argument("--witness", action="append", default=[], help="witness run dir (observations.jsonl); repeatable")
    a = ap.parse_args(argv)
    r = run_all(Path(a.root), {"host": "clean1", "guest": "clean2"}, a.seed, [Path(w) for w in a.witness])
    Path(a.out).write_text(json.dumps(r, indent=1))
    print(json.dumps({"tested": r["tested"], "failed": r["failed"],
                      "failures": [(c["run"], c["case"], c["violations"]) for c in r["cases"] if not c["passed"]]}))
    return 1 if r["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
