"""Evidence report generator (M9): one self-contained HTML file per run (no network, no external assets).

Not a dashboard or profiler: it shows, per job, WHAT the evidence says and how uncertain the cross-layer placement is:
  guest thread states | host vCPU states placed through the clock alignment (with the uncertainty band) | bounds | evidence basis | verdict.
All numbers are copied from the analysis objects; the page computes nothing new except pixel positions.

Sections: 1. data assembly (python)  2. HTML template (inline CSS/JS/SVG)  3. CLI
  python -m qrt_trust.report --run-id ID --out report.html --export w.jsonl --trace-text guest.txt --sync sync_exchanges.jsonl --host-dir HOST --verdicts verdicts.jsonl
"""
from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Optional

from . import attribute as A
from . import clock_sync as CS
from . import correlate as C
from . import guest_normalize as GN

PAD_NS = 1_000_000          # context shown either side of the job window
MAX_QUALIFIED_SHOWN = 30    # QUALIFIED jobs are listed in full but only this many carry timelines (everything else always does)


def _jl(p: Path) -> list[dict]:
    return [json.loads(l) for l in Path(p).read_text(encoding="utf-8").splitlines() if l.strip()]


# --- 1. data assembly ----------------------------------------------------------------------------------------------
def assemble(run_id: str, export: Path, trace_text: Path, sync: Path, host_dir: Path, verdicts: Path) -> dict:
    header, jobs = GN.load_export(export)
    cps = header["cycles_per_sec"]
    meas = {m["sample_id"]: m for m in GN.measurements_from_export(header, jobs, run_id, export.name, GN.sha256_file(export))}
    events, _ = GN.parse_trace(trace_text.read_text(encoding="utf-8"), run_id, trace_text.name, GN.sha256_file(trace_text))
    al = CS.fit(_jl(sync), run_id, cps)
    gtl = C.GuestTimeline(events, header["pid"], header["tid"])
    intervals = _jl(host_dir / "vcpu_intervals.jsonl")
    host = C.HostTimeline(intervals)
    vs = _jl(verdicts)
    attr = {a["sample_id"]: a for a in _jl(verdicts.parent / "attribution_results.jsonl")} if (verdicts.parent / "attribution_results.jsonl").exists() else {}
    shown = 0
    out_jobs = []
    for v in vs:
        m = meas[v["sample_id"]]
        keep = v["qualification"] != "QUALIFIED" or v["observed_outcome"] != "PASS" or shown < MAX_QUALIFIED_SHOWN
        shown += (v["qualification"] == "QUALIFIED" and v["observed_outcome"] == "PASS")
        j = {"id": v["sample_id"].rsplit("-", 1)[-1], "outcome": v["observed_outcome"], "qual": v["qualification"], "attr": v["attribution"],
             "basis": v["evidence_basis"], "reasons": v["reasons"], "lateness_ns": m["lateness"]["value"]}
        a = attr.get(v["sample_id"])
        if a:
            j["bounds"] = a["bounds"]; j["alt"] = a["unresolved_alternatives"]; j["abstain"] = a["abstention_reason"]; j["rules"] = [e["description"] for e in a["supporting_evidence"] if e["kind"] == "rule"]
        if keep and al.reliable:
            g = {k: m[k]["raw"]["value"] for k in ("release_time", "start_time", "completion_time", "deadline_time")}
            r0, r1 = g["release_time"], max(g["completion_time"], g["deadline_time"])
            try:
                lo0, est0, hi0, _ = al.to_host_bounds(r0, cps)
                lo1, est1, hi1, _ = al.to_host_bounds(r1, cps)
                rel = lambda c: (c - r0) * 1e9 / cps  # noqa: E731
                pad = PAD_NS
                hv = []
                for iv in intervals:          # linear scan is fine here (report-sized)
                    if iv["end_ns"] > lo0 - pad and iv["start_ns"] < hi1 + pad:
                        hv.append([max(iv["start_ns"], lo0 - pad) - est0, min(iv["end_ns"], hi1 + pad) - est0, iv["state"][0], iv["state"]])
                gs = [[rel(a_), rel(b_), st] for a_, b_, st in gtl.segments(r0, r1)]
                j["tl"] = {"events": {"release": 0, "start": rel(g["start_time"]), "completion": rel(g["completion_time"]), "deadline": rel(g["deadline_time"])},
                           "host": [[round(a_), round(b_), s, st] for a_, b_, s, st in hv],
                           "guest": [[round(a_), round(b_), st] for a_, b_, st in gs],
                           "band": {"start_ns": [lo0 - est0, hi0 - est0], "end_ns": [lo1 - est0, hi1 - est0]}, "span": [-pad, rel(r1) + pad]}
            except CS.ClockSyncError:
                pass
        out_jobs.append(j)
    s = json.loads((verdicts.parent / "summary.json").read_text()) if (verdicts.parent / "summary.json").exists() else {}
    return {"run_id": run_id, "alignment": {"reliable": al.reliable, "reasons": al.record["reliability"]["reasons"],
            "halfwidth_ns_max": al.record["uncertainty"]["halfwidth_ns_max"], "assumptions": al.record["uncertainty"]["assumptions"],
            "n": al.record["calibration"]["n_exchanges_used"]}, "context": s.get("run_context", {}), "counts": s.get("counts", {}),
            "jobs": out_jobs, "limitations": vs[0]["limitations"] if vs else [], "scope": vs[0]["scope"] if vs else {},
            "config_sha256": vs[0]["analysis_config_sha256"] if vs else None}


# --- 2. template -------------------------------------------------------------------------------------------------------------
TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>QRT-Trust evidence report - __RUN__</title>
<style>
:root{--bg:#fff;--fg:#1b1f24;--mut:#59636e;--line:#d0d7de;--card:#f6f8fa;--yes:#1a7f37;--no:#cf222e;--unk:#9a6700;--run:#0969da;--rdy:#bc4c00;--blk:#8c959f;--unkc:#d4a72c}
@media(prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#9198a1;--line:#30363d;--card:#161b22;--yes:#3fb950;--no:#f85149;--unk:#d29922;--run:#4493f8;--rdy:#f0883e;--blk:#6e7681;--unkc:#d29922}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:16px 20px;border-bottom:1px solid var(--line)}h1{font-size:18px;margin:0 0 4px}h2{font-size:14px;margin:18px 0 6px}
.mut{color:var(--mut)}.wrap{display:grid;grid-template-columns:minmax(260px,330px) 1fr;gap:0;min-height:70vh}
aside{border-right:1px solid var(--line);padding:12px;max-height:calc(100vh - 130px);overflow:auto}main{padding:14px 20px;min-width:0}
.chip{display:inline-block;border:1px solid var(--line);border-radius:999px;padding:1px 9px;margin:2px 4px 2px 0;font-size:12px;background:var(--card)}
.yes::before{content:"\2713 ";color:var(--yes)}.no::before{content:"\2717 ";color:var(--no)}.unknown::before{content:"? ";color:var(--unk)}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:3px 8px;border-bottom:1px solid var(--line);font-size:13px}
td.n{text-align:right;font-variant-numeric:tabular-nums}
#list button{display:block;width:100%;text-align:left;border:0;border-bottom:1px solid var(--line);background:none;color:inherit;padding:5px 6px;cursor:pointer;font:inherit}
#list button[aria-current=true]{background:var(--card);outline:2px solid var(--run);outline-offset:-2px}
select{font:inherit;background:var(--card);color:inherit;border:1px solid var(--line);padding:3px}
svg{width:100%;height:auto;max-width:1100px;display:block}svg text{fill:var(--fg);font:11px system-ui}
.card{background:var(--card);border:1px solid var(--line);border-radius:6px;padding:10px 12px;margin:10px 0}
.banner{border-left:4px solid var(--unk);padding:6px 10px;background:var(--card);margin:8px 0}
@media(max-width:800px){.wrap{grid-template-columns:1fr}aside{border-right:0;max-height:40vh}}
</style></head><body>
<header><h1>QRT-Trust evidence report <span class="mut">__RUN__</span></h1>
<div class="mut">Virtualized (QEMU) timing evidence only. A qualified result is not a hardware certification. Config <code>__CFG__</code></div>
<div id="ctx"></div>__CLAIMS____PASSPORT__</header>
<div class="wrap"><aside><label>Filter <select id="f"></select></label><div id="list" role="list" style="margin-top:8px"></div></aside>
<main id="main"><p class="mut">Select a job.</p></main></div>
<script id="data" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent);
const $=s=>document.querySelector(s), ms=n=>(n/1e6).toFixed(3)+' ms', esc=t=>String(t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const tri=(k,v)=>`<span class="chip ${v}">${esc(k)}: ${v}</span>`;
$('#ctx').innerHTML=Object.entries(D.context).map(([k,[v,why]])=>tri(k,v)+'').join('')+
 `<span class="chip ${D.alignment.reliable?'yes':'no'}">clock alignment ${D.alignment.reliable?'reliable':'unreliable'} (&plusmn;${D.alignment.halfwidth_ns_max} ns, ${D.alignment.n} exchanges)</span>`+
 Object.entries(D.counts).map(([k,v])=>`<span class="chip">${esc(k)} ${v}</span>`).join('');
const opts=['all','FAIL','not QUALIFIED','HOST_CONTAMINATED','MIXED','UNQUALIFIED','QUALIFIED'];
$('#f').innerHTML=opts.map(o=>`<option>${o}</option>`).join('');
const pass=(j,f)=>f=='all'||(f=='FAIL'&&j.outcome=='FAIL')||(f=='not QUALIFIED'&&j.qual!='QUALIFIED')||j.qual==f;
function list(){const f=$('#f').value;$('#list').innerHTML=D.jobs.map((j,i)=>pass(j,f)?`<button data-i="${i}"><b>${esc(j.id)}</b> ${j.outcome} &middot; ${j.qual}<br><span class="mut">${j.attr}${j.tl?'':' (no timeline)'}</span></button>`:'').join('')||'<p class="mut">none</p>';}
$('#f').onchange=list;list();
$('#list').onclick=e=>{const b=e.target.closest('button');if(!b)return;document.querySelectorAll('#list button').forEach(x=>x.removeAttribute('aria-current'));b.setAttribute('aria-current','true');show(D.jobs[b.dataset.i]);};
const HC={R:'var(--run)',B:'var(--blk)',U:'var(--unkc)'},HN={RUNNING:'running',RUNNABLE:'runnable, descheduled',BLOCKED:'sleeping/blocked',UNKNOWN:'no evidence'};
const GC={RUNNING:'var(--run)',READY:'var(--rdy)',BLOCKED:'var(--blk)',UNKNOWN:'var(--unkc)',OTHER:'var(--blk)'};
function timeline(j){const t=j.tl;if(!t)return'<p class="banner">No timeline: clock alignment unreliable or job outside the calibration window.</p>';
 const W=1000,L=110,R=10,x0=t.span[0],x1=t.span[1],X=v=>L+(Math.min(Math.max(v,x0),x1)-x0)/(x1-x0)*(W-L-R);
 let s=`<svg viewBox="0 0 ${W} 215" role="img" aria-label="Guest and host timeline for this job">`;
 s+=`<defs><pattern id="h" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="3" height="6" fill="var(--fg)" opacity=".35"/></pattern><pattern id="u" width="6" height="6" patternUnits="userSpaceOnUse"><path d="M0 6L6 0" stroke="var(--fg)" stroke-width="1"/></pattern></defs>`;
 const row=(y,label)=>`<text x="4" y="${y+17}">${label}</text>`;
 s+=row(40,'guest thread');
 t.guest.forEach(g=>{const a=X(g[0]),b=X(g[1]);s+=`<rect x="${a}" y="40" width="${Math.max(1,b-a)}" height="24" fill="${GC[g[2]]||'var(--blk)'}"${g[2]=='UNKNOWN'?' fill-opacity=".5"':''}><title>guest ${g[2]} ${ms(g[1]-g[0])}</title></rect>`;});
 s+=row(110,'host vCPU');
 t.host.forEach(h=>{const a=X(h[0]),b=X(h[1]);const run=h[3]=='RUNNABLE';s+=`<rect x="${a}" y="110" width="${Math.max(1,b-a)}" height="24" fill="${run?'var(--rdy)':HC[h[2]]||'var(--run)'}"><title>host ${HN[h[3]]} ${ms(h[1]-h[0])}</title></rect>`;
   if(run)s+=`<rect x="${a}" y="110" width="${Math.max(1,b-a)}" height="24" fill="url(#h)"/>`;if(h[3]=='UNKNOWN')s+=`<rect x="${a}" y="110" width="${Math.max(1,b-a)}" height="24" fill="url(#u)"/>`;});
 const bs=t.band.start_ns,be=t.band.end_ns;
 s+=`<rect x="${X(bs[0])}" y="104" width="${Math.max(1,X(bs[1])-X(bs[0]))}" height="36" fill="none" stroke="var(--fg)" stroke-dasharray="3 2"><title>window start could lie anywhere in this band on the host clock</title></rect>`;
 s+=`<rect x="${X(be[0])}" y="104" width="${Math.max(1,X(be[1])-X(be[0]))}" height="36" fill="none" stroke="var(--fg)" stroke-dasharray="3 2"><title>window end could lie anywhere in this band</title></rect>`;
 const ev=t.events;[['release',ev.release],['start',ev.start],['deadline',ev.deadline],['completion',ev.completion]].forEach(([n,v],k)=>{const x=X(v);s+=`<line x1="${x}" x2="${x}" y1="22" y2="150" stroke="var(--fg)" ${n=='deadline'?'stroke-width="2"':'stroke-dasharray="4 3"'}/><text x="${x+3}" y="${16+(k%2)*0}" ${x>W-80?'text-anchor="end"':''}>${n}</text>`;});
 for(let k=0;k<=4;k++){const v=x0+(x1-x0)*k/4;s+=`<text x="${X(v)}" y="170" text-anchor="middle">${(v/1e6).toFixed(1)} ms</text>`;}
 s+=`<g transform="translate(${L},190)" font-size="11">${[['RUNNING','var(--run)'],['READY / host runnable (hatched)','var(--rdy)'],['blocked','var(--blk)'],['no evidence (lines)','var(--unkc)']].map((a,i)=>`<rect x="${i*220}" y="-9" width="12" height="12" fill="${a[1]}"/><text x="${i*220+16}" y="1">${a[0]}</text>`).join('')}</g></svg>`;
 return s+`<div class="mut">Host row is placed with the point estimate of the clock alignment; dashed boxes show where the window edges could lie (&plusmn;${D.alignment.halfwidth_ns_max} ns max). Time is relative to the job release.</div>`;}
function bounds(j){if(!j.bounds)return'<p class="mut">No attribution record (job did not fail).</p>';
 return '<table><tr><th>Component</th><th class="n">lower</th><th class="n">upper</th></tr>'+Object.entries(j.bounds).map(([k,b])=>b.state?`<tr><td>${k}</td><td colspan="2" class="mut">unavailable: ${esc(b.reason)}</td></tr>`:`<tr><td>${k}</td><td class="n">${ms(b.lower_ns)}</td><td class="n">${ms(b.upper_ns)}</td></tr>`).join('')+'</table>';}
function show(j){$('#main').innerHTML=`<h2 style="margin-top:0">Job ${esc(j.id)} &mdash; observed ${j.outcome}${j.lateness_ns>0?` (late by ${ms(j.lateness_ns)})`:''}</h2>
 <div><span class="chip"><b>qualification</b> ${j.qual}</span><span class="chip"><b>attribution</b> ${j.attr}</span></div>
 <div class="card">${timeline(j)}</div>
 <h2>Evidence basis</h2><div>${Object.entries(j.basis).map(([k,v])=>tri(k,v)).join('')}</div>
 <h2>Why</h2><ul>${j.reasons.map(r=>`<li>${esc(r)}</li>`).join('')}${(j.rules||[]).map(r=>`<li>${esc(r)}</li>`).join('')}</ul>
 ${j.abstain?`<div class="banner">Abstained: ${esc(j.abstain)}</div>`:''}${(j.alt&&j.alt.length)?`<h2>Unresolved alternatives</h2><ul>${j.alt.map(r=>`<li>${esc(r)}</li>`).join('')}</ul>`:''}
 <h2>Attribution bounds (overlap, not causation)</h2>${bounds(j)}
 <h2>Limitations</h2><ul class="mut">${D.limitations.map(r=>`<li>${esc(r)}</li>`).join('')}<li>Clock-alignment assumptions: ${esc(D.alignment.assumptions.join('; '))}</li></ul>`;}
const first=D.jobs.findIndex(j=>j.outcome=='FAIL'&&j.tl);if(first>=0){const b=document.querySelector(`#list button[data-i="${first}"]`);if(b)b.click();}
</script></body></html>
"""


def claims_html(claims: Optional[dict]) -> str:
    """Claim-specific verdicts (M16), rendered server-side and escaped. Empty when no contract was evaluated."""
    if not claims:
        return ""
    e = html.escape
    rows = "".join(f"<tr><td>{e(k)}</td><td><b>{e(v['outcome'])}</b></td><td>{e('; '.join(v['reasons']))}</td></tr>"
                   for k, v in claims["claims"].items())
    return (f'<section id="claims"><h2>Claims under contract <code>{e(claims["contract_id"])}</code> - CI {e(claims["ci"]["status"])}</h2>'
            f'<table><tr><th>claim</th><th>verdict</th><th>why</th></tr>{rows}</table>'
            f'<p class="mut">{e(claims["scope_note"])}. Each claim is judged separately; an internal result never qualifies an external claim.</p></section>')


def passport_html(pp: Optional[dict], check: Optional[dict] = None) -> str:
    """Evidence Passport V2 panel (M18): identity, provenance, hashes, recomputation result. Escaped server-side."""
    if not pp:
        return ""
    e = html.escape
    idn, prov = pp["identity"], pp["provenance"]
    chk = (f'<b>{e(check["state"])}</b> ({e(check["note"])})' + "".join(f"<li>{e(x)}</li>" for x in check["problems"])) if check else "not run"
    fu = "".join(f"<li>{e(str(x.get('action')))}: {e(str(x.get('status')))} -> {e(str(x.get('outcome')))}</li>" for x in pp["experiments"]["follow_up"]) or "<li>none</li>"
    return (f'<section id="passport"><h2>Evidence Passport <code>{e(pp["format"])}</code></h2>'
            f'<p>Provenance: <b>{e(prov["state"])}</b> - {e(prov["basis"])}. Binary: <code>{e(str(idn["binary_sha256"]))}</code>'
            f'{" (" + e(idn["binary_note"]) + ")" if idn.get("binary_note") else ""}. Environment: {e(pp["environment"]["type"])}.</p>'
            f'<p>{len(pp["evidence_files"])} evidence files hashed; passport sha256 <code>{e(pp["passport_sha256"][:16])}</code>. '
            f'Independent recomputation: {chk}</p><p>Follow-up experiments:</p><ul>{fu}</ul>'
            f'<p class="mut">{e(prov.get("licence_note", ""))} Hash agreement establishes file consistency, not authenticity.</p></section>')


def render(data: dict, claims: Optional[dict] = None, passport: Optional[dict] = None, check: Optional[dict] = None) -> str:
    blob = json.dumps(data, separators=(",", ":")).replace("</", "<\\/")
    return TEMPLATE.replace("__CLAIMS__", claims_html(claims)).replace("__PASSPORT__", passport_html(passport, check)).replace("__DATA__", blob).replace("__RUN__", html.escape(data["run_id"])).replace("__CFG__", (data["config_sha256"] or "")[:12])


# --- 3. CLI --------------------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust evidence report")
    for k in ("run-id", "out", "export", "trace-text", "sync", "host-dir", "verdicts"):
        ap.add_argument("--" + k, required=True)
    ap.add_argument("--claims", help="claims JSON from `qrt_trust contract evaluate --out` (optional)")
    ap.add_argument("--passport", help="passport JSON from `qrt_trust passport build` (optional; verified against --run-dir)")
    ap.add_argument("--run-dir", help="run directory for passport recomputation")
    a = ap.parse_args(argv)
    d = assemble(a.run_id, Path(a.export), Path(a.trace_text), Path(a.sync), Path(a.host_dir), Path(a.verdicts))
    cl = json.loads(Path(a.claims).read_text()) if a.claims else None
    pp = json.loads(Path(a.passport).read_text()) if a.passport else None
    chk = None
    if pp and a.run_dir:
        from . import passport as P
        chk = P.verify(pp, Path(a.run_dir))
    Path(a.out).write_text(render(d, cl, pp, chk), encoding="utf-8")
    print(json.dumps({"out": a.out, "jobs": len(d["jobs"]), "with_timeline": sum("tl" in j for j in d["jobs"]), "bytes": Path(a.out).stat().st_size}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
