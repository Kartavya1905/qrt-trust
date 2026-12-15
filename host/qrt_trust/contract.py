"""Benchmark trust contracts (M16): a versioned JSON contract and claim-specific qualification.

Sections: 1. contract format + validation  2. evidence loading  3. claim evaluators  4. CI policy  5. CLI

A contract states what a developer wants to claim and what evidence each claim needs. Each claim is judged on its own:
  SUPPORTED     the required evidence is present and acceptable and the observations support the claim
  REFUTED       acceptable evidence contradicts the claim (e.g. a QUALIFIED deadline failure)
  UNSUPPORTED   evidence is missing, unacceptable or insufficient: no conclusion either way
  NOT_ALLOWED   the contract does not allow this conclusion
Missing evidence can only lower a claim (never SUPPORTED). An observed FAIL is never turned into compliance. A qualified
internal result never qualifies an external claim. Contracts may only describe virtualized (QEMU) environments: bare-metal
timing claims are rejected at validation. JSON only (stdlib), no extra dependencies.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Optional

FORMAT = "qrt-trust-contract/1"
CLAIMS = ("INTERNAL_DEADLINE_COMPLIANCE", "EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE", "APPLICATION_REGRESSION",
          "HOST_INTERFERENCE", "MIXED_INTERFERENCE")
SOURCES = ("guest_trace", "host_trace", "clock_alignment", "vcpu_mapping", "overhead_study", "witness", "factorial")
ENVIRONMENTS = ("virtualized_qemu",)
BOUNDARIES = ("internal_release_to_completion", "guest_request_to_response", "external_host_request_to_response")
OUTCOMES = ("SUPPORTED", "REFUTED", "UNSUPPORTED", "NOT_ALLOWED")
EXIT = {"PASS": 0, "FAIL": 1, "ERROR": 2, "INCONCLUSIVE": 3}


class ContractError(ValueError):
    pass


# --- 1. validation ------------------------------------------------------------------------------------------
def _pos_int(c: dict, path: str) -> None:
    cur: Any = c
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            raise ContractError(f"missing {path}")
        cur = cur[k]
    if not isinstance(cur, int) or isinstance(cur, bool) or cur <= 0:
        raise ContractError(f"{path} must be a positive integer, got {cur!r}")


def validate(c: Any) -> dict:
    """Returns the contract unchanged or raises ContractError naming the first problem. Unknown keys are errors."""
    if not isinstance(c, dict):
        raise ContractError("contract must be a JSON object")
    allowed = {"format", "contract_id", "workload", "deadlines", "boundaries", "required_evidence", "environment",
               "max_alignment_halfwidth_ns", "trace_completeness", "allowed_conclusions", "repair_budget", "ci_policy",
               "description"}
    extra = set(c) - allowed
    if extra:
        raise ContractError(f"unknown fields: {sorted(extra)}")
    if c.get("format") != FORMAT:
        raise ContractError(f"format must be {FORMAT!r}")
    if not isinstance(c.get("contract_id"), str) or not c["contract_id"]:
        raise ContractError("contract_id must be a non-empty string")
    w = c.get("workload")
    if not isinstance(w, dict) or not isinstance(w.get("name"), str):
        raise ContractError("workload.name is required")
    if "binary_sha256" in w and (not isinstance(w["binary_sha256"], str) or len(w["binary_sha256"]) != 64):
        raise ContractError("workload.binary_sha256 must be a 64-hex sha256")
    for k in ("internal_ns", "external_ns"):
        _pos_int(c, f"deadlines.{k}")
    if set(c["deadlines"]) - {"internal_ns", "external_ns", "guest_ns"}:
        raise ContractError("deadlines: only internal_ns, guest_ns, external_ns")
    if "guest_ns" in c["deadlines"]:
        _pos_int(c, "deadlines.guest_ns")
    b = c.get("boundaries")
    if not isinstance(b, dict) or set(b) != {"internal", "external"} or b["internal"] not in BOUNDARIES or b["external"] not in BOUNDARIES:
        raise ContractError(f"boundaries.internal/external must each be one of {BOUNDARIES}")
    if b["internal"] == b["external"]:
        raise ContractError("internal and external boundaries must differ (different quantities)")
    req = c.get("required_evidence")
    if not isinstance(req, list) or not req or any(s not in SOURCES for s in req):
        raise ContractError(f"required_evidence must be a non-empty list of {SOURCES}")
    env = c.get("environment")
    if not isinstance(env, dict) or env.get("type") not in ENVIRONMENTS:
        raise ContractError(f"environment.type must be one of {ENVIRONMENTS}; bare-metal timing cannot be claimed from VM measurements")
    if env.get("claims_bare_metal") not in (None, False):
        raise ContractError("claims_bare_metal must be false: VM-only measurements never support bare-metal guarantees")
    _pos_int(c, "max_alignment_halfwidth_ns")
    tc = c.get("trace_completeness")
    if not isinstance(tc, dict) or set(tc) - {"guest_buffers_contiguous", "host_lost_events_max"} or \
            not isinstance(tc.get("guest_buffers_contiguous"), bool) or not isinstance(tc.get("host_lost_events_max"), int) \
            or tc["host_lost_events_max"] < 0:
        raise ContractError("trace_completeness needs guest_buffers_contiguous (bool) and host_lost_events_max (int >= 0)")
    ac = c.get("allowed_conclusions")
    if not isinstance(ac, list) or not ac or any(x not in CLAIMS for x in ac):
        raise ContractError(f"allowed_conclusions must be a non-empty list of {CLAIMS}")
    rb = c.get("repair_budget")
    if not isinstance(rb, dict) or set(rb) != {"max_runs", "max_seconds"} or any(
            not isinstance(rb[k], int) or isinstance(rb[k], bool) or rb[k] < 0 for k in rb):
        raise ContractError("repair_budget needs max_runs and max_seconds (int >= 0)")
    ci = c.get("ci_policy")
    if not isinstance(ci, dict) or set(ci) - {"required_claims", "fail_on_refuted", "inconclusive_on_unsupported", "min_qualified_fraction"}:
        raise ContractError("ci_policy has unknown fields")
    rc = ci.get("required_claims", [])
    if not isinstance(rc, list) or any(x not in ac for x in rc):
        raise ContractError("ci_policy.required_claims must be a subset of allowed_conclusions")
    mq = ci.get("min_qualified_fraction", 0.9)
    if not isinstance(mq, (int, float)) or isinstance(mq, bool) or not 0 <= mq <= 1:
        raise ContractError("ci_policy.min_qualified_fraction must be in [0, 1]")
    return c


def load(p: Path) -> dict:
    try:
        c = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as e:
        raise ContractError(f"not valid JSON: {e}") from None
    return validate(c)


# --- 2. evidence -----------------------------------------------------------------------------------------------
def _j(p: Optional[Path]) -> Optional[Any]:
    return json.loads(p.read_text()) if p and p.exists() else None


def _jl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def load_evidence(run: Optional[Path], witness: Optional[Path] = None, factorial: Optional[Path] = None) -> dict:
    ev: dict = {"available": set()}
    if run:
        q = _j(run / "qualify" / "summary.json")
        ev["qualify"] = q
        ev["verdicts"] = _jl(run / "qualify" / "verdicts.jsonl")
        ev["alignment"] = _j(run / "sync" / "alignment.json")
        ev["host_summary"] = _j(run / "host" / "summary.json")
        ev["export_header"] = next((json.loads(x) for x in (run / "w.jsonl").read_text().splitlines()[:1]), None) \
            if (run / "w.jsonl").exists() else None
        ctx = (q or {}).get("run_context", {})
        for src, key in (("guest_trace", "guest_run"), ("host_trace", "host_run"), ("vcpu_mapping", "mapping"),
                         ("clock_alignment", "clock"), ("overhead_study", "overhead")):
            if (ctx.get(key) or ["no"])[0] == "yes":
                ev["available"].add(src)
        bs = run / "binary_sha256.txt"
        ev["binary_sha256"] = bs.read_text().strip() if bs.exists() else None
    if witness:
        man = _j(witness / "manifest.json") or {}
        ev.setdefault("binary_sha256", (man.get("workload") or {}).get("binary_sha256"))
        ev["witness"] = _j(witness / "witness_summary.json")
        ev["witness_results"] = _jl(witness / "witness_results.jsonl")
        if ev["witness"]:
            ev["available"].add("witness")
    if factorial:
        ev["factorial"] = _j(factorial / "factorial_result.json")
        if ev["factorial"]:
            ev["available"].add("factorial")
    return ev


# --- 3. claims ----------------------------------------------------------------------------------------------------
def _r(outcome: str, why: list[str], basis: Optional[dict] = None) -> dict:
    return {"outcome": outcome, "reasons": why, "basis": basis or {}}


def _evidence_gate(c: dict, ev: dict, needs: tuple[str, ...]) -> list[str]:
    """Problems that forbid SUPPORTED for a claim that needs these sources (contract requirements + claim needs)."""
    probs = [f"required evidence '{s}' missing or not acceptable" for s in sorted(set(c["required_evidence"]) | set(needs))
             if s not in ev["available"]]
    al = ev.get("alignment")
    if "clock_alignment" in needs or "clock_alignment" in c["required_evidence"]:
        hw = ((al or {}).get("uncertainty") or {}).get("halfwidth_ns_max")
        if hw is None or (al.get("reliability") or {}).get("state") != "reliable":
            probs.append("clock alignment unavailable or unreliable")
        elif hw > c["max_alignment_halfwidth_ns"]:
            probs.append(f"alignment half-width {hw} ns > contract {c['max_alignment_halfwidth_ns']} ns")
    q = ev.get("qualify") or {}
    if c["trace_completeness"]["guest_buffers_contiguous"] and "guest_trace" in (set(needs) | set(c["required_evidence"])):
        if (q.get("guest_trace_integrity") or {}).get("state") != "complete":
            probs.append("guest trace buffers not contiguous/complete")
    hs = ev.get("host_summary")
    if "host_trace" in (set(needs) | set(c["required_evidence"])):
        lost = ((hs or {}).get("buffer_stats") or {}).get("lost_total")
        if lost is None or lost > c["trace_completeness"]["host_lost_events_max"]:
            probs.append(f"host trace lost events {lost} > contract {c['trace_completeness']['host_lost_events_max']}")
    return probs


def claim_internal(c: dict, ev: dict) -> dict:
    vs = ev.get("verdicts") or []
    hdr = ev.get("export_header") or {}
    if not vs:
        return _r("UNSUPPORTED", ["no qualification verdicts for this run"])
    dl = c["deadlines"]["internal_ns"]
    wl = (hdr.get("deadline_us") or 0) * 1000
    basis = {"contract_internal_ns": dl, "workload_deadline_ns": wl}
    if wl != dl:
        return _r("UNSUPPORTED", [f"run was judged against a {wl} ns deadline, contract states {dl} ns: different contracts"], basis)
    fails = [v for v in vs if v["observed_outcome"] == "FAIL"]
    qfail = [v for v in fails if v["qualification"] == "QUALIFIED"]
    qual = sum(1 for v in vs if v["qualification"] == "QUALIFIED") / len(vs)
    basis.update(jobs=len(vs), observed_fail=len(fails), qualified_fail=len(qfail), qualified_fraction=round(qual, 4))
    if qfail:
        return _r("REFUTED", [f"{len(qfail)} observed deadline failures are QUALIFIED"], basis)
    probs = _evidence_gate(c, ev, ("guest_trace", "clock_alignment"))
    if fails:
        return _r("UNSUPPORTED", [f"{len(fails)} observed deadline failures (not qualified): compliance cannot be claimed"] + probs, basis)
    if probs:
        return _r("UNSUPPORTED", probs, basis)
    mq = c["ci_policy"].get("min_qualified_fraction", 0.9)
    if qual < mq:
        return _r("UNSUPPORTED", [f"qualified fraction {qual:.3f} < {mq}"], basis)
    return _r("SUPPORTED", ["all jobs PASS, qualified fraction meets the contract, required evidence acceptable"], basis)


def claim_external(c: dict, ev: dict) -> dict:
    ws, wr = ev.get("witness"), ev.get("witness_results") or []
    if not ws or not wr:
        return _r("UNSUPPORTED", ["no independent external witness evidence (internal qualification does not transfer)"])
    dl = c["deadlines"]["external_ns"]
    ext = [r["measured"]["external_ns"] for r in wr]
    miss = sum(1 for r in wr if r["measured"]["external_ns"] is None)
    contra = sum(1 for r in wr if r["containment"] == "CONTRADICTORY")
    fails = sum(1 for x in ext if x is not None and x > dl)
    basis = {"requests": len(wr), "external_fail": fails, "missing": miss, "contradictory": contra, "contract_external_ns": dl}
    if fails and not contra:
        return _r("REFUTED", [f"{fails} requests exceeded the external deadline as observed by the host witness"], basis)
    probs = [p for p in _evidence_gate(c, ev, ("witness",)) if "witness" in p] + \
        ([f"{contra} contradictory witness observations"] if contra else []) + ([f"{miss} requests missing"] if miss else [])
    if fails:
        return _r("UNSUPPORTED", [f"{fails} external failures but witness evidence is contradictory"] + probs, basis)
    if probs:
        return _r("UNSUPPORTED", probs, basis)
    return _r("SUPPORTED", ["every request met the external deadline; witness evidence consistent and complete"], basis)


def claim_regression(c: dict, ev: dict) -> dict:
    f = ev.get("factorial")
    if not f:
        return _r("UNSUPPORTED", ["no controlled baseline-vs-candidate comparison (a single run cannot show a regression)"])
    cl = f.get("classification")
    basis = {"classification": cl, "runs_verified": f.get("runs_verified"), "runs_planned": f.get("runs_planned")}
    if f.get("effects", {}).get("available"):
        basis["code_effect_ci95_ns"] = f["effects"]["code"]["ci95_ns"]
    if cl in ("CODE_ASSOCIATED", "MIXED") or (cl == "INTERACTION_DEPENDENT"):
        return _r("SUPPORTED", [f"controlled factorial: {cl} (association under controlled conditions)"], basis)
    if cl in ("NO_DETECTED_REGRESSION", "HOST_ASSOCIATED"):
        return _r("REFUTED", [f"controlled factorial: {cl}; no code-associated slowdown beyond the threshold"], basis)
    return _r("UNSUPPORTED", [f"controlled factorial: {cl}"], basis)


def _counts(ev: dict) -> tuple[int, int, int]:
    c = (ev.get("qualify") or {}).get("counts", {})
    host = sum(v for k, v in c.items() if k.endswith("/HOST_CONTAMINATED"))
    mixed = sum(v for k, v in c.items() if k.endswith("/MIXED"))
    return host, mixed, sum(c.values())


def claim_host(c: dict, ev: dict) -> dict:
    f = ev.get("factorial")
    if f and f.get("classification") in ("HOST_ASSOCIATED", "MIXED"):
        return _r("SUPPORTED", [f"controlled factorial: {f['classification']}"], {"classification": f["classification"]})
    probs = _evidence_gate(c, ev, ("host_trace", "vcpu_mapping", "clock_alignment"))
    if probs:
        return _r("UNSUPPORTED", probs)
    host, mixed, n = _counts(ev)
    basis = {"host_contaminated_jobs": host, "mixed_jobs": mixed, "jobs": n}
    if host + mixed:
        return _r("SUPPORTED", [f"{host + mixed}/{n} jobs overlap certain host descheduling (overlap, not causation)"], basis)
    return _r("REFUTED", ["complete host evidence shows no host-affected jobs"], basis)


def claim_mixed(c: dict, ev: dict) -> dict:
    f = ev.get("factorial")
    if f and f.get("classification") == "MIXED":
        return _r("SUPPORTED", ["controlled factorial: MIXED (code and host effects both supported)"], {"classification": "MIXED"})
    probs = _evidence_gate(c, ev, ("host_trace", "guest_trace", "vcpu_mapping", "clock_alignment"))
    if probs:
        return _r("UNSUPPORTED", probs)
    _, mixed, n = _counts(ev)
    if mixed:
        return _r("SUPPORTED", [f"{mixed}/{n} jobs with both host and guest overlap (MIXED attribution)"], {"mixed_jobs": mixed})
    return _r("REFUTED", ["complete host and guest evidence shows no MIXED jobs"], {"mixed_jobs": 0, "jobs": n})


EVAL = {"INTERNAL_DEADLINE_COMPLIANCE": claim_internal, "EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE": claim_external,
        "APPLICATION_REGRESSION": claim_regression, "HOST_INTERFERENCE": claim_host, "MIXED_INTERFERENCE": claim_mixed}


def evaluate(c: dict, ev: dict) -> dict:
    validate(c)
    claims = {}
    for k in CLAIMS:
        claims[k] = EVAL[k](c, ev) if k in c["allowed_conclusions"] else _r("NOT_ALLOWED", ["not in allowed_conclusions"])
    hdr = ev.get("export_header") or {}
    ident = {"contract_binary_sha256": c["workload"].get("binary_sha256"), "workload_name": c["workload"]["name"],
             "export_sysname": hdr.get("sysname")}
    want = c["workload"].get("binary_sha256")
    ident["evidence_binary_sha256"] = ev.get("binary_sha256")
    if want and ev.get("binary_sha256") != want:
        why = "binary identity not recorded in the evidence" if ev.get("binary_sha256") is None else "binary identity does not match the contract"
        for k in claims:
            if claims[k]["outcome"] in ("SUPPORTED", "REFUTED"):
                claims[k] = _r("UNSUPPORTED", [why], claims[k]["basis"])
    return {"format": "qrt-trust-claims/1", "contract_id": c["contract_id"], "identity": ident,
            "environment": c["environment"]["type"], "claims": claims, "ci": ci_decision(c, claims),
            "scope_note": "virtualized (QEMU) evidence; no claim here concerns bare-metal timing"}


# --- 4. CI policy -------------------------------------------------------------------------------------------------
def ci_decision(c: dict, claims: dict) -> dict:
    pol = c["ci_policy"]
    req = pol.get("required_claims", [])
    refuted = [k for k in req if claims[k]["outcome"] == "REFUTED"]
    unsup = [k for k in req if claims[k]["outcome"] in ("UNSUPPORTED", "NOT_ALLOWED")]
    if refuted and pol.get("fail_on_refuted", True):
        st = "FAIL"
    elif unsup and pol.get("inconclusive_on_unsupported", True):
        st = "INCONCLUSIVE"
    else:
        st = "PASS"
    return {"status": st, "exit_code": EXIT[st], "refuted": refuted, "unsupported": unsup, "required_claims": req}


# --- 5. CLI ---------------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust contract")
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("validate"); v.add_argument("contract")
    e = sub.add_parser("evaluate")
    e.add_argument("--contract", required=True); e.add_argument("--run"); e.add_argument("--witness")
    e.add_argument("--factorial"); e.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        c = load(Path(a.contract))
    except (ContractError, OSError) as x:
        print(json.dumps({"status": "ERROR", "exit_code": 2, "reason": f"invalid contract: {x}"}))
        return 2
    if a.cmd == "validate":
        print(json.dumps({"status": "VALID", "contract_id": c["contract_id"]}))
        return 0
    ev = load_evidence(Path(a.run) if a.run else None, Path(a.witness) if a.witness else None,
                       Path(a.factorial) if a.factorial else None)
    r = evaluate(c, ev)
    if a.out:
        Path(a.out).write_text(json.dumps(r, indent=1))
    print(json.dumps({"contract_id": r["contract_id"], "ci": r["ci"], "claims": {k: v["outcome"] for k, v in r["claims"].items()}}))
    return r["ci"]["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
