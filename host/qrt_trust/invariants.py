"""Semantic invariants that JSON Schema cannot express.

Sections:
  1. helpers (timestamp comparison without fabricating values)
  2. per-object checks (interval, bounds, deadline measurement)
  3. cross-object check (verdict must never change the observed outcome)
Each check returns a list of violation strings ([] = ok).
"""
from __future__ import annotations

from typing import Any, Optional


# --- 1. helpers ---------------------------------------------------------------
def _is_unavail(ts: Any) -> bool:
    return isinstance(ts, dict) and ts.get("state") == "unavailable"


def _cmp(a: Any, b: Any) -> Optional[int]:
    """-1/0/1 comparing two timestamps in the same clock domain, or None if not comparable."""
    if _is_unavail(a) or _is_unavail(b):
        return None
    if a["clock_domain"] != b["clock_domain"]:
        return None
    if a["raw"]["unit"] == b["raw"]["unit"]:
        x, y = a["raw"]["value"], b["raw"]["value"]
    elif a["ns"] is not None and b["ns"] is not None:
        x, y = a["ns"], b["ns"]
    else:
        return None
    return (x > y) - (x < y)


# --- 2. per-object checks -----------------------------------------------------
def check_interval(iv: dict) -> list[str]:
    if iv["end_ns"] < iv["start_ns"]:
        return [f"interval {iv['interval_id']}: end_ns < start_ns"]
    return []


def check_bounds(b: dict, label: str = "bounds") -> list[str]:
    if b.get("state") == "unavailable":
        return []
    return [f"{label}: lower_ns > upper_ns"] if b["lower_ns"] > b["upper_ns"] else []


def check_attribution(a: dict) -> list[str]:
    errs: list[str] = []
    for k, b in a["bounds"].items():
        errs += check_bounds(b, f"bounds.{k}")
    if a["classification"] == "UNKNOWN" and a["lateness_contribution"] != "NOT_ESTABLISHED":
        errs.append("UNKNOWN attribution cannot claim a lateness contribution")
    return errs


def expected_outcome(m: dict) -> str:
    """Outcome implied by raw timestamps. NOT_EVALUABLE whenever evidence is missing/incomparable."""
    c = _cmp(m["completion_time"], m["deadline_time"])
    if c is None:
        return "NOT_EVALUABLE"
    return "FAIL" if c > 0 else "PASS"


def check_deadline_measurement(m: dict) -> list[str]:
    errs: list[str] = []
    exp = expected_outcome(m)
    if m["observed_outcome"] != exp:
        errs.append(f"observed_outcome {m['observed_outcome']} contradicts timestamps (expected {exp})")
    for a, b, label in (("release_time", "start_time", "release<=start"),
                        ("start_time", "completion_time", "start<=completion")):
        c = _cmp(m[a], m[b])
        if c is not None and c > 0:
            errs.append(f"timestamp order violated: {label}")
    if m["lateness"]["state"] != "unavailable" and m["observed_outcome"] == "PASS" and m["lateness"]["value"] > 0:
        errs.append("PASS with positive lateness")
    return errs


# --- 3. cross-object ----------------------------------------------------------
def check_verdict_vs_measurement(v: dict, m: dict) -> list[str]:
    """A FAIL must stay FAIL; verdict must refer to the same job and outcome."""
    errs: list[str] = []
    if (v["run_id"], v["sample_id"]) != (m["run_id"], m["sample_id"]):
        errs.append("verdict and measurement refer to different jobs")
    if v["observed_outcome"] != m["observed_outcome"]:
        errs.append(f"verdict outcome {v['observed_outcome']} != measured {m['observed_outcome']}")
    return errs
