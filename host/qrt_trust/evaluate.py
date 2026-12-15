"""Integration + evaluation (M10): re-run the whole analysis on recorded real evidence under controlled evidence DEGRADATION and
compare with a naive baseline. Offline, deterministic, no new measurements.

Degradations (applied to a copy of the recorded evidence, never to the files):
  none            the recorded evidence
  no_host_trace   host intervals removed
  host_gaps_30    30% of host intervals replaced by evidence gaps (UNKNOWN), seeded
  clock_step      half of the sync exchanges shifted by +5 ms on the host side (a clock step)
  mapping_unverified / mapping_contradicted
  no_guest_trace  guest scheduler events removed
  no_overhead     overhead study withheld
Properties demanded (checked in tests, reported here): a degradation never creates a QUALIFIED job, never newly judges a job host-affected (HOST_CONTAMINATED/MIXED; an attribution may shift MIXED->HOST_INTERFERENCE when the guest trace is withheld),
and never flips an observed outcome. Naive baselines: 'trust all' (every FAIL is a regression) vs the QRT-Trust gate.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import random
from pathlib import Path
from typing import Optional

from . import attribute as A
from . import clock_sync as CS
from . import cli
from . import guest_normalize as GN
from . import qualify as Q

DEGRADATIONS = ["none", "no_host_trace", "host_gaps_30", "clock_step", "mapping_unverified", "mapping_contradicted", "no_guest_trace", "no_overhead"]


def _jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in Path(p).read_text(encoding="utf-8").splitlines() if l.strip()]


def _jl_any(p: Path) -> list[dict]:
    """JSONL, or its .gz form when the capture script compressed it (M15 children)."""
    if not p.exists() and p.with_name(p.name + ".gz").exists():
        return [json.loads(l) for l in gzip.decompress(p.with_name(p.name + ".gz").read_bytes()).decode().splitlines() if l.strip()]
    return _jl(p)


def load(d: Path, overhead: Optional[Path] = None) -> dict:
    header, jobs = GN.load_export(d / "w.jsonl")
    text = gzip.decompress((d / "guest.txt.gz").read_bytes()).decode()
    return {"d": d, "header": header, "jobs": jobs, "text": text, "sync": _jl(d / "sync" / "sync_exchanges.jsonl"),
            "intervals": _jl_any(d / "host" / "vcpu_intervals.jsonl"), "mapping": json.loads((d / "host" / "vcpu_mapping.json").read_text()),
            "hsum": json.loads((d / "host" / "summary.json").read_text()),
            "overhead": json.loads(Path(overhead).read_text()) if overhead else
            (json.loads((d.parent / "overhead.json").read_text()) if (d.parent / "overhead.json").exists() else None)}


def analyse(ev: dict, run_id: str, degradation: str = "none", seed: int = 1) -> list[dict]:
    header, jobs, cps = ev["header"], ev["jobs"], ev["header"]["cycles_per_sec"]
    meas = GN.measurements_from_export(header, jobs, run_id, "w.jsonl", "0" * 64)
    events, tmeta = GN.parse_trace(ev["text"], run_id, "guest.txt", "0" * 64)
    clock_rel = GN.clock_relation(header, jobs, events, tmeta["cycles_per_sec"])
    integ = Q.guest_trace_integrity(ev["text"])
    sync, intervals, mapping, overhead = copy.deepcopy(ev["sync"]), ev["intervals"], copy.deepcopy(ev["mapping"]), ev["overhead"]
    gev = events
    if degradation == "no_host_trace":
        intervals = []
    elif degradation == "host_gaps_30":
        rnd = random.Random(seed)
        intervals = [dict(i, state="UNKNOWN", coverage="gap") if rnd.random() < 0.3 else i for i in intervals]
    elif degradation == "clock_step":
        for m in sync[len(sync) // 2:]:
            for k in ("host_tx", "host_rx"):
                m[k]["raw"]["value"] += 5_000_000
                m[k]["ns"] = m[k]["raw"]["value"]
    elif degradation in ("mapping_unverified", "mapping_contradicted"):
        mapping["verification"]["state"] = degradation.split("_")[1]
    elif degradation == "no_guest_trace":
        gev = None
    elif degradation == "no_overhead":
        overhead = None
    al = CS.fit(sync, run_id, cps)
    views: dict = {}
    pre_ok = clock_rel["state"] == "verified"
    findings = ev["hsum"]["findings"] + ([] if pre_ok else [{"code": "GUEST_CLOCK_RELATION", "severity": "blocking", "text": "x"}])
    attrs, summ = A.attribute_run(meas, run_id, al, intervals, mapping, findings, gev, cps, (header["pid"], header["tid"]) if gev is not None else None, views_out=views)
    hsum = copy.deepcopy(ev["hsum"])
    cross = Q.cross_layer(run_id, al, intervals, mapping, hsum, gev, cps)
    ctx = Q.run_context(al, mapping, hsum, integ if gev is not None else {"state": "unknown"}, clock_rel if gev is not None else {"state": "unknown"}, overhead, cross)
    return Q.verdicts_for_run(meas, attrs, views, ctx, summ["context_ok"], {"w.jsonl": "0" * 64}, Q.POLICY["declared_purpose"], summ["timer_floor_ns"])


def summarize(vs: list[dict]) -> dict:
    c = lambda f: sum(1 for v in vs if f(v))  # noqa: E731
    g = cli.gate(vs)
    return {"jobs": len(vs), "observed_fail": c(lambda v: v["observed_outcome"] == "FAIL"), "qualified": c(lambda v: v["qualification"] == "QUALIFIED"),
            "qualified_fail": c(lambda v: v["qualification"] == "QUALIFIED" and v["observed_outcome"] == "FAIL"),
            "host_contaminated_or_mixed": c(lambda v: v["qualification"] in ("HOST_CONTAMINATED", "MIXED")),
            "host_labels": c(lambda v: v["attribution"] == "HOST_INTERFERENCE"), "unknown_fail": c(lambda v: v["observed_outcome"] == "FAIL" and v["attribution"] == "UNKNOWN"),
            "gate": g["status"], "naive_trust_all": "REGRESSION" if c(lambda v: v["observed_outcome"] == "FAIL") else "PASS"}


def evaluate_root(root: Path, scenarios: list[str]) -> dict:
    out: dict = {"root": str(root), "scenarios": {}}
    for n in scenarios:
        ev = load(root / n)
        base = analyse(ev, f"m7-{n}")
        per = {"none": summarize(base)}
        base_q = {v["sample_id"] for v in base if v["qualification"] == "QUALIFIED"}
        base_h = {v["sample_id"] for v in base if v["qualification"] in ("HOST_CONTAMINATED", "MIXED")}
        for dg in DEGRADATIONS[1:]:
            vs = analyse(ev, f"m7-{n}", dg)
            s = summarize(vs)
            s["new_qualified_vs_recorded"] = len({v["sample_id"] for v in vs if v["qualification"] == "QUALIFIED"} - base_q)
            s["new_host_labels_vs_recorded"] = len({v["sample_id"] for v in vs if v["qualification"] in ("HOST_CONTAMINATED", "MIXED")} - base_h)   # jobs newly judged host-affected
            s["outcome_changes"] = sum(a["observed_outcome"] != b["observed_outcome"] for a, b in zip(base, vs))
            per[dg] = s
        out["scenarios"][n] = per
    return out


def to_markdown(r: dict) -> str:
    lines = ["# QRT-Trust evaluation (generated by `qrt_trust.evaluate`; offline re-analysis of recorded real runs)", "",
             "Naive baseline = every observed FAIL is a regression. Gate = QRT-Trust CI gate. Degradations are applied to copies of the evidence.", ""]
    for n, per in r["scenarios"].items():
        lines += [f"## {n}", "", "| degradation | qualified | qualified FAIL | host-contaminated/mixed | HOST labels | FAIL left UNKNOWN | gate | naive | new QUALIFIED | newly host-affected |", "|---|---|---|---|---|---|---|---|---|---|"]
        for dg, s in per.items():
            lines.append(f"| {dg} | {s['qualified']} | {s['qualified_fail']} | {s['host_contaminated_or_mixed']} | {s['host_labels']} | {s['unknown_fail']} | {s['gate']} | {s['naive_trust_all']} | {s.get('new_qualified_vs_recorded', '-')} | {s.get('new_host_labels_vs_recorded', '-')} |")
        lines.append("")
    return "\n".join(lines) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust evaluation on recorded evidence")
    ap.add_argument("--root", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--scenarios", nargs="+", default=["clean2", "app", "host", "guest"])
    a = ap.parse_args(argv)
    r = evaluate_root(Path(a.root), a.scenarios)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
    (out / "EVALUATION.md").write_text(to_markdown(r), encoding="utf-8")
    print(to_markdown(r))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
