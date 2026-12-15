"""One-command judge verification and the three judge views (M20).

    cd host && PYTHONPATH=. python3 -m qrt_trust judge --out ../judge_out          # publishable evidence + synthetic fixtures
    ... judge --out DIR --local                                                       # also the owner's local real evidence
    ... judge --demo --out ../docs/demo                                               # static demo: SYNTHETIC fixtures only

Sections: 1. synthetic fixtures (labelled)  2. checks on recorded evidence  3. views (HTML)  4. CLI
          5. static demo (SYNTHETIC only; never reads results/)
Every check recomputes from evidence with the project's own code; nothing is read from a stored conclusion without
recomputing it. Synthetic fixtures are generated deterministically and labelled SYNTHETIC wherever they appear.
Exit 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import random
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from . import challenge as CH
from . import contract as K
from . import factorial as F
from . import passport as P
from . import repair as R
from . import witness as W

ROOT = Path(__file__).resolve().parents[2]
M7 = ROOT / "results" / "m7"
SYN = "SYNTHETIC fixture (generated, not measured)"
e = html.escape


# --- 1. synthetic fixtures ----------------------------------------------------------------------------------------
def synthetic_witness(seed: int = 20, n: int = 300) -> dict:
    """Request/response service: every 10th request does +2.3 ms of extra work (guest-side failure); requests 100 and
    200 are hit by a 300 ms VM pause while in flight (external-only failure)."""
    rnd, cps, obs, truth = random.Random(seed), 1_000_000_000, [], {}
    for s in range(n):
        g0 = s * 20_000_000
        work = rnd.randint(1_900_000, 2_100_000) + (2_300_000 if s % 10 == 9 else 0)
        st = [g0, g0 + 30_000, g0 + 60_000, g0 + 60_000 + work]
        st += [st[-1] + 30_000, st[-1] + 60_000]
        g = dict(zip(W.GUEST_ORDER, st), cps=cps)
        tx = 9_000_000_000 + g0 - rnd.randint(100_000, 300_000)
        pause = 300_000_000 if s in (100, 200) else 0
        obs.append({"seq": s, "request_id": f"syn-w-{s}", "guest": g, "host_tx_ns": tx,
                    "host_rx_ns": tx + (st[-1] - st[0]) + rnd.randint(200_000, 600_000) + pause})
        truth[s] = "vm_pause_in_flight" if pause else ("extra_work" if s % 10 == 9 else "none")
    res = [W.analyse_one(o, W.DEFAULT_CONTRACTS) for o in obs]
    return {"label": SYN, "observations": obs, "results": res, "truth": truth}


def synthetic_factorial(seed: int = 21, reps: int = 8) -> dict:
    """Run-level mean response (ns) per cell with a true code effect of +400 us and host effect of +2.8 ms."""
    rnd = random.Random(seed)
    base = {"A": 2_100_000, "B": 4_900_000, "C": 2_500_000, "D": 5_300_000}
    cells = {c: [m + rnd.gauss(0, 150_000) for _ in range(reps)] for c, m in base.items()}
    eff = F.effects(cells)
    cls, why = F.classify(eff, 0, F.POLICY)
    return {"label": SYN, "truth": {"code_effect_ns": 400_000, "host_effect_ns": 2_800_000}, "effects": eff,
            "classification": cls, "reasons": why}


# --- 2. checks on recorded (publishable) evidence -------------------------------------------------------------------
def claims_table(runs: list[str]) -> dict:
    k = K.load(ROOT / "contracts" / "periodic_workload.contract.json")
    out = {}
    for r in runs:
        d = M7 / r
        if (d / "w.jsonl").exists():
            res = K.evaluate(k, K.load_evidence(d if (d / "qualify").exists() else None))
            out[r] = {"ci": res["ci"]["status"], "claims": {n: v["outcome"] for n, v in res["claims"].items()},
                      "why": {n: v["reasons"][:1] for n, v in res["claims"].items()}}
    return out


def history_recorded(work: Path) -> list[dict]:
    """Verification history on public m7 evidence: passport verify, tamper detection, adversarial cases, repair plan."""
    ev: list[dict] = []
    d = work / "host"
    shutil.copytree(M7 / "host", d)
    shutil.copy(M7 / "overhead.json", work / "overhead.json")
    pp = P.build(d)
    ev.append({"step": "passport build + independent recomputation (m7-host)", "result": P.verify(pp, d)["state"],
               "expect": "CONSISTENT"})
    s = d / "qualify" / "summary.json"
    j = json.loads(s.read_text())
    j["counts"]["PASS/QUALIFIED"] += 1
    s.write_text(json.dumps(j))
    r = P.verify(pp, d)
    ev.append({"step": "edit one stored summary count, verify again", "result": r["state"], "expect": "INCONSISTENT",
               "why": r["problems"][:2], "earlier": "CONSISTENT (kept above)"})
    ce = CH.load_case_ev(M7 / "host", "clean1")
    base = CH.E.analyse(ce, ce["_run_id"])
    for name in ("unrelated_host_trace_relabelled", "stale_process_identity", "clock_discontinuity", "irrelevant_events"):
        c = CH.run_case(name, ce, base, 17)
        ev.append({"step": f"adversarial: {CH.CASES[name][3]} (SYNTHETIC mutation)", "result": "HELD" if c["passed"] else "VIOLATED",
                   "expect": "HELD", "why": [f"QUALIFIED {c['qualified_before']} -> {c['qualified_after']}"] + c["violations"]})
    rep = R.repair(M7 / "bare1", work / "repair_bare1", {}, {"max_runs": 3, "max_seconds": 600}, dry_run=True,
                   prereqs={p: False for a in R.ACTIONS.values() for p in a["prereqs"]})          # judge machine: no VM
    ev.append({"step": "evidence repair plan for m7-bare1 (dry run, nothing executed)", "result": rep["overall"],
               "expect": "INCONCLUSIVE", "why": [f"{s['action']}: {s['status']}" for s in rep["steps"]] + [rep["note"]]})
    return ev


def history_local() -> list[dict]:
    """Owner's local real repair history (M15): original report and its re-evaluation, both kept."""
    out = []
    for name in ("repair_bare1", "repair_host"):
        d = ROOT / "results" / "m15" / name
        if not (d / "repair_report.json").exists():
            continue
        a = json.loads((d / "repair_report.json").read_text())
        out.append({"step": f"{name}: original repair report", "result": a["overall"], "expect": None,
                    "why": [f"{s['action']}: {s.get('outcome')} - {s.get('why', '')}" for s in a["steps"]]})
        if (d / "repair_report_reevaluated.json").exists():
            b = json.loads((d / "repair_report_reevaluated.json").read_text())
            out.append({"step": f"{name}: re-evaluated under corrected controlled-host limit (no new run)",
                        "result": b["overall"], "expect": None, "earlier": a["overall"] + " (kept)",
                        "why": [f"limit {b['controlled_limit'][0]:.3f}: {b['controlled_limit'][1]}"] +
                               [f"{s['action']}: {s.get('outcome')} - {s.get('why', '')}" for s in b["steps"]]})
    return out


# --- 3. views ---------------------------------------------------------------------------------------------------------
CSS = """body{font:14px system-ui,sans-serif;margin:0;color:#1a1a1a;background:#fafafa}header,section{padding:16px 24px}
header{background:#14213d;color:#fff}h1{margin:0 0 4px;font-size:20px}h2{font-size:16px;margin:0 0 8px}
section{border-bottom:1px solid #ddd;background:#fff;margin:12px 24px;border-radius:6px;overflow-x:auto}
table{border-collapse:collapse;margin:6px 0}td,th{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}
.SUPPORTED{background:#d8f3dc}.REFUTED{background:#ffd6d6}.UNSUPPORTED{background:#fff3bf}.NOT_ALLOWED{color:#888}
.syn{display:inline-block;background:#ffe8cc;color:#7a3e00;padding:1px 6px;border-radius:4px;font-size:12px}
.ok{color:#1b7a2e;font-weight:600}.bad{color:#b00020;font-weight:600}.mut{color:#555}nav a{color:#fff;margin-right:14px}"""


def view_claims(ct: dict, title: str = "recorded m7 evidence, periodic contract", prefix: str = "m7-",
                synthetic: bool = False) -> str:
    names = list(next(iter(ct.values()))["claims"]) if ct else []
    rows = "".join(f"<tr><td>{e(prefix + r)}</td><td>{e(v['ci'])}</td>" + "".join(
        f"<td class='{e(v['claims'][n])}' title='{e('; '.join(v['why'][n]))}'>{e(v['claims'][n])}</td>" for n in names) + "</tr>"
                   for r, v in ct.items())
    return (f"<section id='claims'><h2>Supported vs unsupported conclusions ({e(title)}) "
            f"{('<span class=syn>' + SYN + '</span>') if synthetic else ''}</h2>"
            "<table><tr><th>run</th><th>CI</th>" + "".join(f"<th>{e(n)}</th>" for n in names) + "</tr>" + rows + "</table>"
            "<p class='mut'>SUPPORTED needs every required evidence item; observed failures never become compliance; "
            "hover a cell for the reason. Virtualized evidence only.</p></section>")


def _scatter(res: list[dict], c: dict) -> str:
    pts = [(r["measured"]["guest_ns"] / 1e6, r["measured"]["external_ns"] / 1e6, r["agreement"]) for r in res
           if r["measured"]["guest_ns"] is not None and r["measured"]["external_ns"] is not None]
    if not pts:
        return ""
    W_, H_, xm, ym = 420, 260, max(p[0] for p in pts) * 1.1, 12.0
    col = {"GUEST_PASS_EXTERNAL_PASS": "#2a9d8f", "GUEST_FAIL_EXTERNAL_FAIL": "#e76f51", "GUEST_PASS_EXTERNAL_FAIL": "#7b2cbf",
           "GUEST_FAIL_EXTERNAL_PASS": "#f4a261", "CONTRADICTORY_WITNESS_EVIDENCE": "#000"}
    sx = lambda x: 40 + x / xm * (W_ - 50)  # noqa: E731
    sy = lambda y: H_ - 30 - min(y, ym) / ym * (H_ - 40)  # noqa: E731
    dots = "".join(f"<circle cx='{sx(x):.1f}' cy='{sy(y):.1f}' r='{4 if y > ym else 2.5}' fill='{col.get(a, '#999')}'><title>{e(a)} guest {x:.2f} ms, external {y:.1f} ms</title></circle>" for x, y, a in pts)
    gx, ey = sx(c["guest_ns"] / 1e6), sy(c["external_ns"] / 1e6)
    return (f"<svg width='{W_}' height='{H_}' role='img' aria-label='guest vs external response'>"
            f"<line x1='{gx}' y1='10' x2='{gx}' y2='{H_ - 30}' stroke='#999' stroke-dasharray='4'/>"
            f"<line x1='40' y1='{ey}' x2='{W_ - 10}' y2='{ey}' stroke='#999' stroke-dasharray='4'/>{dots}"
            f"<text x='{W_ / 2}' y='{H_ - 8}' font-size='11' text-anchor='middle'>guest response (ms), dashed = guest deadline</text>"
            f"<text x='12' y='{H_ / 2}' font-size='11' transform='rotate(-90 12 {H_ / 2})' text-anchor='middle'>external (ms, capped at {ym:g})</text></svg>")


def view_disagreement(wit: dict, title: str, synthetic: bool) -> str:
    res, c = wit["results"], W.DEFAULT_CONTRACTS
    m = {}
    for r in res:
        m[(r["contracts"]["guest"]["outcome"], r["contracts"]["external"]["outcome"])] = m.get((r["contracts"]["guest"]["outcome"], r["contracts"]["external"]["outcome"]), 0) + 1
    grid = ("<table><tr><th></th><th>external PASS</th><th>external FAIL</th></tr>" + "".join(
        f"<tr><th>guest {g}</th><td>{m.get((g, 'PASS'), 0)}</td><td>{m.get((g, 'FAIL'), 0)}</td></tr>" for g in ("PASS", "FAIL")) + "</table>")
    contra = sum(r["agreement"] == "CONTRADICTORY_WITNESS_EVIDENCE" for r in res)
    tr = ""
    if wit.get("truth"):
        inflight = [r for r in res if wit["truth"].get(r["seq"]) == "vm_pause_in_flight"]
        tr = (f"<p>Injected (fixture truth): {len(inflight)} requests paused in flight - agreement "
              f"{e(', '.join(sorted({r['agreement'] for r in inflight})))}.</p>")
    return (f"<section id='disagreement'><h2>1. Deadline disagreement: guest vs external {('<span class=syn>' + SYN + '</span>') if synthetic else ''}</h2>"
            f"<p>{e(title)}. Guest deadline {c['guest_ns'] / 1e6:g} ms (guest clock, request receipt to reply), external "
            f"deadline {c['external_ns'] / 1e6:g} ms (host clock, send to receive). The two outcomes are shown separately; "
            f"neither is derived from the other.</p>{grid}{_scatter(res, c)}{tr}"
            f"<p class='mut'>{len(res)} requests; {contra} contradictory (an external interval shorter than the guest interval it "
            "must contain) - contradictions are reported, never resolved by trusting one clock.</p></section>")


def view_isolation(fac: dict, title: str, synthetic: bool) -> str:
    eff = fac["effects"]
    cells = eff["cells"]
    g = lambda c: f"<td><b>{c}</b>: {cells[c]['mean'] / 1e6:.3f} ms<br><span class=mut>n={cells[c]['n']}</span></td>"  # noqa: E731
    grid = (f"<table><tr><th></th><th>baseline code</th><th>candidate code</th></tr><tr><th>low host load</th>{g('A')}{g('C')}</tr>"
            f"<tr><th>contended host</th>{g('B')}{g('D')}</tr></table>")
    rows = "".join(f"<tr><td>{k}</td><td>{eff[k]['estimate_ns'] / 1e3:+.0f} us</td><td>[{eff[k]['ci95_ns'][0] / 1e3:+.0f}, "
                   f"{eff[k]['ci95_ns'][1] / 1e3:+.0f}] us</td></tr>" for k in ("code", "host", "interaction", "code_at_low_host", "code_at_contended_host")
                   if k in eff)
    tr = (f"<p>Fixture truth: code {fac['truth']['code_effect_ns'] / 1e3:+.0f} us, host {fac['truth']['host_effect_ns'] / 1e3:+.0f} us.</p>"
          if fac.get("truth") else "")
    return (f"<section id='isolation'><h2>2. Four-way regression isolation {('<span class=syn>' + SYN + '</span>') if synthetic else ''}</h2>"
            f"<p>{e(title)}</p>{grid}<table><tr><th>effect</th><th>estimate</th><th>95% CI</th></tr>{rows}</table>{tr}"
            f"<p>Classification: <b>{e(fac['classification'])}</b> - {e('; '.join(fac['reasons']))}</p>"
            "<p class='mut'>A code regression is claimed only when its interval clears the practical threshold; host "
            "contention is separated by design, not by subtracting noise.</p></section>")


def view_history(items: list[dict], title: str, synthetic: bool = False) -> str:
    li = []
    for it in items:
        exp = it.get("expect")
        st = "" if exp is None else (" <span class=ok>as expected</span>" if it["result"] == exp else " <span class=bad>UNEXPECTED</span>")
        li.append(f"<li><b>{e(it['step'])}</b>: {e(str(it['result']))}{st}"
                  + (f" <span class=mut>(earlier: {e(it['earlier'])})</span>" if it.get("earlier") else "")
                  + ("<ul>" + "".join(f"<li class=mut>{e(str(w))}</li>" for w in it.get("why", [])) + "</ul>" if it.get("why") else "") + "</li>")
    return (f"<section id='history'><h2>3. Evidence repair and verification history "
            f"{('<span class=syn>' + SYN + '</span>') if synthetic else ''}</h2><p>{e(title)}. Earlier findings are "
            f"kept; a later step adds evidence or re-judges, it never deletes.</p><ol>{''.join(li)}</ol></section>")


def page(parts: list[str], checks: list[dict], local: bool) -> str:
    ok = all(c["passed"] for c in checks)
    ck = "".join(f"<tr><td>{e(c['name'])}</td><td class={'ok' if c['passed'] else 'bad'}>{'PASS' if c['passed'] else 'FAIL'}</td>"
                 f"<td class=mut>{e(c.get('detail', ''))}</td></tr>" for c in checks)
    return (f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><title>QRT-Trust judge view</title><style>{CSS}</style></head><body>"
            f"<header><h1>QRT-Trust judge view</h1><div>{'All checks passed' if ok else 'SOME CHECKS FAILED'} - "
            f"{'includes the owner&#39;s LOCAL real evidence (do not publish)' if local else 'publishable recorded evidence + labelled synthetic fixtures'}</div>"
            "<nav><a href='#claims'>Conclusions</a><a href='#disagreement'>Disagreement</a><a href='#isolation'>Isolation</a>"
            "<a href='#history'>History</a><a href='#checks'>Checks</a></nav></header>"
            + "".join(parts) + f"<section id='checks'><h2>Judge checks</h2><table>{ck}</table></section></body></html>")


# --- 5. static demo: SYNTHETIC fixtures only (for GitHub Pages; never reads results/) ---------------------------------
DEMO_BIN = hashlib.sha256(b"SYNTHETIC demo workload binary").hexdigest()


def demo_contract() -> dict:
    """The periodic contract with a declared binary identity, so the binary-identity check can be shown."""
    c = K.load(ROOT / "contracts" / "periodic_workload.contract.json")
    c = json.loads(json.dumps(c))
    c["contract_id"] = "synthetic-demo-contract"
    c["workload"]["binary_sha256"] = DEMO_BIN
    return c


def synthetic_export(d: Path, seed: int = 22, n: int = 200) -> None:
    """A periodic-workload export WITHOUT traces (the 'bare run' a CI job usually has): 5 ms deadline, every 25th job
    late. Header sysname SYNTHETIC; provenance.json says synthetic."""
    rnd, cps = random.Random(seed), 1_000_000_000
    d.mkdir(parents=True)
    rows = [{"type": "header", "format": "qrt-workload-export/1", "cycles_per_sec": cps, "pid": 1, "tid": 1, "jobs": n,
             "period_us": 10000, "deadline_us": 5000, "work_us": 2000, "sysname": "SYNTHETIC", "release": "fixture",
             "label": SYN}]
    for i in range(n):
        rel = 1_000_000_000 + i * 10_000_000
        st = rel + rnd.randint(20_000, 80_000)
        end = st + rnd.randint(1_900_000, 2_200_000) + (4_000_000 if i % 25 == 24 else 0)
        rows.append({"type": "job", "i": i, "release": rel, "start": st, "end": end, "deadline": rel + 5_000_000,
                     "injected_cycles": 0})
    (d / "w.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (d / "provenance.json").write_text(json.dumps({"state": "synthetic", "label": SYN}))
    (d / "binary_sha256.txt").write_text(DEMO_BIN + "\n")          # as a real run records its workload binary


def synthetic_bundle(work: Path) -> dict:
    """Writes the three synthetic evidence sets in the formats the real tools read: export, witness dir, factorial."""
    run, wd, fd = work / "export", work / "witness", work / "factorial"
    synthetic_export(run)
    sw = synthetic_witness()
    wd.mkdir()
    (wd / "observations.jsonl").write_text("".join(json.dumps(o) + "\n" for o in sw["observations"]))
    (wd / "manifest.json").write_text(json.dumps({"run_id": "synthetic-witness", "label": SYN, "provenance": "synthetic",
                                                  "workload": {"binary_sha256": DEMO_BIN}}))
    W.analyse_dir(wd, W.DEFAULT_CONTRACTS)
    sf = synthetic_factorial()
    fd.mkdir()
    (fd / "factorial_result.json").write_text(json.dumps({"classification": sf["classification"], "effects": sf["effects"],
                                                          "reasons": sf["reasons"], "runs_planned": 32, "runs_verified": 32,
                                                          "label": SYN}))
    return {"run": run, "witness": wd, "factorial": fd, "sw": sw, "sf": sf}


def _claims_row(c: dict, ev: dict) -> dict:
    r = K.evaluate(c, ev)
    return {"ci": r["ci"]["status"], "claims": {n: v["outcome"] for n, v in r["claims"].items()},
            "why": {n: v["reasons"][:1] for n, v in r["claims"].items()}}


def demo_claims(c: dict, b: dict) -> dict:
    """The same contract evaluated as evidence is added: shows why a conclusion changes after a follow-up."""
    ev_a = K.load_evidence(b["run"])
    ev_b = K.load_evidence(b["run"], witness=b["witness"])
    ev_c = K.load_evidence(b["run"], witness=b["witness"], factorial=b["factorial"])
    return {"1 export only (no traces)": _claims_row(c, ev_a), "2 + external witness": _claims_row(c, ev_b),
            "3 + 2x2 factorial": _claims_row(c, ev_c)}


def _witness_recompute(wd: Path) -> tuple[str, list]:
    """Recompute every witness result from raw observations and compare with the stored results."""
    c = W.validate_contracts(W.DEFAULT_CONTRACTS)
    obs = [json.loads(x) for x in (wd / "observations.jsonl").read_text().splitlines() if x.strip()]
    stored = [json.loads(x) for x in (wd / "witness_results.jsonl").read_text().splitlines() if x.strip()]
    rec = [W.analyse_one(o, c) for o in obs]
    diff = [r["seq"] for a, r in zip(stored, rec) if a != r]
    ok = not diff and len(stored) == len(rec)
    return ("CONSISTENT" if ok else "INCONSISTENT"), [f"stored result differs from recomputation for request {s}" for s in diff]


def demo_history(c: dict, b: dict, work: Path) -> list[dict]:
    ev: list[dict] = []
    st, why = _witness_recompute(b["witness"])
    ev.append({"step": "recompute all 300 witness results from raw observations", "result": st, "expect": "CONSISTENT"})
    p = b["witness"] / "witness_results.jsonl"
    rows = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
    rows[100]["contracts"]["external"]["outcome"] = "PASS"            # tamper: hide one external failure
    rows[100]["agreement"] = "GUEST_PASS_EXTERNAL_PASS"
    p.write_text("".join(json.dumps(r) + "\n" for r in rows))
    st, why = _witness_recompute(b["witness"])
    ev.append({"step": "edit one stored result (external FAIL -> PASS), recompute again", "result": st,
               "expect": "INCONSISTENT", "why": why[:2], "earlier": "CONSISTENT (kept above)"})
    W.analyse_dir(b["witness"], W.DEFAULT_CONTRACTS)                   # restore from raw observations
    wc = CH.witness_contradiction_case(b["sw"]["observations"], W.DEFAULT_CONTRACTS, 17)
    ev.append({"step": "adversarial: shrink host intervals below the guest interval they must contain (SYNTHETIC mutation)",
               "result": "HELD" if wc["passed"] else "VIOLATED", "expect": "HELD",
               "why": [f"{wc['flagged']}/{wc['mutated']} mutated requests flagged CONTRADICTORY_WITNESS_EVIDENCE"] + wc["violations"]})
    bi = CH.binary_identity_case(c, K.load_evidence(b["run"], witness=b["witness"], factorial=b["factorial"]))
    ev.append({"step": "adversarial: same evidence attributed to a different binary (SYNTHETIC mutation)",
               "result": "HELD" if bi["passed"] else "VIOLATED", "expect": "HELD", "why": bi["violations"] or
               ["with a mismatched binary hash no claim stays SUPPORTED or REFUTED"]})
    rep = R.repair(b["run"], work / "repair", {}, {"max_runs": 3, "max_seconds": 600}, dry_run=True,
                   prereqs={p_: False for a in R.ACTIONS.values() for p_ in a["prereqs"]})   # static page: no VM
    ev.append({"step": "bounded evidence repair plan for the export-only run (dry run, nothing executed)",
               "result": rep["overall"], "expect": "INCONCLUSIVE",
               "why": [f"{s['action']}: {s['status']}" for s in rep["steps"]] + [rep["note"]]})
    return ev


TOUR = [("claims", "Start here: what may be concluded?",
         "The same contract is evaluated three times as evidence is added. With only a timing export, nothing is "
         "SUPPORTED. The external witness then REFUTES external compliance. The factorial SUPPORTS a code regression "
         "and host interference. Earlier rows stay visible. Hover a cell for its reason."),
        ("disagreement", "Deadline disagreement",
         "Guest and external deadlines are judged separately, each on its own clock. The two requests hit by a VM pause "
         "while in flight are guest PASS but external FAIL. The guest cannot see that time."),
        ("isolation", "Four-way regression isolation",
         "Baseline and candidate code under low and contended host load, with runs randomized. The code effect interval "
         "contains the injected +400 us; host load is estimated separately, so the verdict is MIXED."),
        ("history", "Bounded evidence repair",
         "For the export-only run, the planner names the missing evidence and the smallest recapture that would fix it. "
         "Without a VM the prerequisites fail, so the plan stays INCONCLUSIVE. Nothing is guessed."),
        ("history", "Independent verification",
         "Every stored result is recomputed from raw observations. Editing one stored outcome is detected, the earlier "
         "CONSISTENT result is kept, and both adversarial mutations are caught.")]

TOUR_JS = """<script>
const T=%s;let i=0;
function show(k){i=Math.max(0,Math.min(T.length-1,k));const [id,h,b]=T[i];
document.getElementById('tour-h').textContent=(i+1)+'/'+T.length+' '+h;document.getElementById('tour-b').textContent=b;
document.querySelectorAll('section').forEach(s=>s.classList.toggle('focus',s.id===id));
document.getElementById(id).scrollIntoView({behavior:'smooth',block:'start'});}
document.getElementById('prev').onclick=()=>show(i-1);document.getElementById('next').onclick=()=>show(i+1);
</script>"""

DEMO_CSS = (".banner{background:#7a3e00;color:#fff;padding:8px 24px;font-weight:600;position:sticky;top:0;z-index:2}"
            "#tour{position:sticky;top:36px;z-index:1;background:#fff8e6;border:1px solid #e0b060}"
            "#tour button{margin-right:8px}section.focus{outline:3px solid #e0b060}section{scroll-margin-top:240px}")


def demo_page(parts: list[str], checks: list[dict]) -> str:
    ok = all(c["passed"] for c in checks)
    ck = "".join(f"<tr><td>{e(c['name'])}</td><td class={'ok' if c['passed'] else 'bad'}>{'PASS' if c['passed'] else 'FAIL'}</td>"
                 f"<td class=mut>{e(c.get('detail', ''))}</td></tr>" for c in checks)
    tour = ("<section id='tour'><h2 id='tour-h'>Guided tour</h2><p id='tour-b'>Five steps through the three views. Use Next.</p>"
            "<button id='prev'>Previous</button><button id='next'>Next</button></section>")
    return ("<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            f"<title>QRT-Trust demo (synthetic data)</title><style>{CSS}{DEMO_CSS}</style></head><body>"
            "<div class=banner>SYNTHETIC DEMO DATA. Invented values that illustrate the analysis: not QNX measurements, not benchmarks, and not representative of QNX performance. Run the tool on your own "
            "QNX 8.0 target for your own results, and keep them internal.</div>"
            "<header><h1>QRT-Trust: interactive judge demo</h1><div>Is a QNX deadline result under QEMU good enough to "
            f"conclude anything? {'All demo checks passed.' if ok else 'SOME DEMO CHECKS FAILED.'} Generated by "
            "<code>python3 -m qrt_trust judge --demo</code>, using the same analysis code as real runs.</div>"
            "<nav><a href='#claims'>Conclusions</a><a href='#disagreement'>Disagreement</a><a href='#isolation'>Isolation</a>"
            "<a href='#history'>Repair &amp; verification</a><a href='#checks'>Checks</a>"
            "<a href='https://github.com/Kartavya1905/qrt-trust'>Repository</a></nav></header>" + tour + "".join(parts)
            + f"<section id='checks'><h2>Demo checks <span class=syn>{SYN}</span></h2><table>{ck}</table></section>"
            + TOUR_JS % json.dumps(TOUR) + "</body></html>")


def demo(out: Path) -> dict:
    """Static, synthetic-only demo. Deterministic: same code, same page."""
    out.mkdir(parents=True, exist_ok=True)
    c, checks, parts = demo_contract(), [], []
    with tempfile.TemporaryDirectory() as t:
        b = synthetic_bundle(Path(t))
        ct = demo_claims(c, b)
        parts.append(view_claims(ct, "one contract, evidence added step by step", "", True))
        s3 = ct["3 + 2x2 factorial"]["claims"]
        checks.append({"name": "conclusions change only as evidence is added; nothing SUPPORTED from the export alone",
                       "passed": all(v != "SUPPORTED" for v in ct["1 export only (no traces)"]["claims"].values())
                       and ct["2 + external witness"]["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"] == "REFUTED"
                       and s3["APPLICATION_REGRESSION"] == "SUPPORTED", "detail": SYN})
        sw = b["sw"]
        infl = [r for r in sw["results"] if sw["truth"][r["seq"]] == "vm_pause_in_flight"]
        checks.append({"name": "in-flight VM pauses: guest PASS, external FAIL", "detail": SYN,
                       "passed": bool(infl) and all(r["agreement"] == "GUEST_PASS_EXTERNAL_FAIL" for r in infl)})
        parts.append(view_disagreement(sw, "Request/response service with injected extra work and two in-flight VM pauses", True))
        sf = b["sf"]
        lo, hi = sf["effects"]["code"]["ci95_ns"]
        checks.append({"name": "factorial recovers the injected code effect", "passed": sf["classification"] == "MIXED" and lo <= 400_000 <= hi,
                       "detail": f"{SYN}; code CI [{lo / 1e3:.0f}, {hi / 1e3:.0f}] us contains the injected 400 us"})
        parts.append(view_isolation(sf, "Run-level mean response per cell, 8 runs per cell", True))
        hist = demo_history(c, b, Path(t))
    for h in hist:
        checks.append({"name": h["step"], "passed": h["result"] == h["expect"], "detail": f"got {h['result']}"})
    parts.append(view_history(hist, "Generated fixtures; every step recomputed by the project's own code", True))
    (out / "index.html").write_text(demo_page(parts, checks), encoding="utf-8", newline="\n")
    return {"out": str(out / "index.html"), "checks": len(checks), "passed": sum(c_["passed"] for c_ in checks),
            "failed": [c_["name"] for c_ in checks if not c_["passed"]], "synthetic_only": True, "check_list": checks}


# --- 4. CLI -------------------------------------------------------------------------------------------------------------
def recorded_available() -> bool:
    """Recorded QNX evidence is local only since the licence decision P2 (2026-12-14); public clones do not have it."""
    return (M7 / "host" / "guest.txt.gz").exists()


def run(out: Path, local: bool = False) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    if not recorded_available():
        if local:
            raise SystemExit("--local needs the owner's local evidence (results/ is not in this checkout)")
        r = demo(out)                                   # synthetic-only checks, same views and analysis code
        (out / "index.html").replace(out / "judge.html")
        r.update(out=str(out / "judge.html"), recorded_evidence=False, local_evidence_included=False,
                 note="recorded QNX evidence is not published (licence); checks ran on SYNTHETIC fixtures only")
        (out / "judge_checks.json").write_text(json.dumps(r, indent=1))
        r.pop("check_list")
        return r
    checks: list[dict] = []
    parts: list[str] = []
    ct = claims_table(["clean1", "app", "host", "guest", "bare1"])
    checks.append({"name": "contract claims recomputed on 5 recorded m7 runs", "passed": len(ct) == 5 and
                   all(v["claims"]["INTERNAL_DEADLINE_COMPLIANCE"] != "SUPPORTED" for k, v in ct.items() if k in ("host", "bare1")),
                   "detail": "observed failures / missing evidence never yield SUPPORTED compliance"})
    parts.append(view_claims(ct))
    sw = synthetic_witness()
    infl = [r for r in sw["results"] if sw["truth"][r["seq"]] == "vm_pause_in_flight"]
    checks.append({"name": "synthetic witness: in-flight pauses fail externally while the guest passes", "passed":
                   bool(infl) and all(r["agreement"] == "GUEST_PASS_EXTERNAL_FAIL" for r in infl), "detail": SYN})
    parts.append(view_disagreement(sw, "Request/response service with injected extra work and two in-flight VM pauses", True))
    sf = synthetic_factorial()
    lo, hi = sf["effects"]["code"]["ci95_ns"]
    checks.append({"name": "synthetic factorial: code and host effects separated", "passed": sf["classification"] == "MIXED" and lo <= 400_000 <= hi,
                   "detail": f"{SYN}; code CI [{lo / 1e3:.0f}, {hi / 1e3:.0f}] us contains the injected 400 us"})
    parts.append(view_isolation(sf, "Run-level mean response per cell, 8 runs per cell", True))
    with tempfile.TemporaryDirectory() as t:
        hist = history_recorded(Path(t))
    for h in hist:
        checks.append({"name": h["step"], "passed": h["result"] == h["expect"], "detail": f"got {h['result']}"})
    parts.append(view_history(hist, "Recorded m7 evidence (copies; originals untouched)"))
    if local:
        wd = ROOT / "results" / "m13" / "pause1"
        if (wd / "observations.jsonl").exists():
            obs = [json.loads(x) for x in (wd / "observations.jsonl").read_text().splitlines() if x.strip()]
            parts.append(view_disagreement({"results": [W.analyse_one(o, W.DEFAULT_CONTRACTS) for o in obs]},
                                           "LOCAL real witness run m13/pause1 (QMP pauses)", False))
        fr = ROOT / "results" / "m14b" / "factorial_result.json"
        if fr.exists():
            f = json.loads(fr.read_text())
            parts.append(view_isolation({"effects": f["effects"], "classification": f["classification"], "reasons": f["reasons"]},
                                        "LOCAL real factorial m14b (32 runs)", False))
        hl = history_local()
        if hl:
            parts.append(view_history(hl, "LOCAL real repair history (M15)"))
    (out / "judge.html").write_text(page(parts, checks, local), encoding="utf-8")
    res = {"out": str(out / "judge.html"), "checks": len(checks), "passed": sum(c["passed"] for c in checks),
           "failed": [c["name"] for c in checks if not c["passed"]], "recorded_evidence": True, "local_evidence_included": local}
    (out / "judge_checks.json").write_text(json.dumps({**res, "check_list": checks}, indent=1))
    return res


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust judge")
    ap.add_argument("--out", default=str(ROOT / "judge_out"))
    ap.add_argument("--local", action="store_true", help="also show the owner's local real evidence (never publish the output)")
    ap.add_argument("--demo", action="store_true", help="static demo page from SYNTHETIC fixtures only (index.html)")
    ap.add_argument("--fixtures", metavar="DIR", help="write the SYNTHETIC evidence sets (export, witness, factorial) to "
                    "DIR for the codelab, then exit")
    a = ap.parse_args(argv)
    if a.fixtures:
        if Path(a.fixtures).exists():
            ap.error(f"{a.fixtures} exists; give a new directory")
        Path(a.fixtures).mkdir(parents=True)
        b = synthetic_bundle(Path(a.fixtures))
        print(json.dumps({"fixtures": {k: str(b[k]) for k in ("run", "witness", "factorial")}, "synthetic_only": True}))
        return 0
    if a.demo and a.local:
        ap.error("--demo is synthetic-only and cannot include local evidence")
    r = demo(Path(a.out)) if a.demo else run(Path(a.out), a.local)
    r.pop("check_list", None)
    print(json.dumps(r))
    return 0 if not r["failed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
