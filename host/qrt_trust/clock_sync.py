"""Guest->host clock alignment with uncertainty (M4). Pure functions, stdlib only.

Model:  host_ns = host_ref_ns + a * (guest_cycles - guest_ref_cycles)   (a = ns per guest cycle)
Each exchange (host_tx -> guest_rx -> guest_tx -> host_rx) gives two causality constraints on (a, b):
     host_tx <= T(guest_rx)          and          T(guest_tx) <= host_rx        with T(g) = a*g + b.
The feasible (a,b) region is a convex polygon; its extent gives bounds on T(g) for any guest time g.
Bounds are labelled 'empirical': they are only as true as the ASSUMPTIONS below, which cannot be proven here.

Sections:
  1. policy + assumptions
  2. exchange validation (rejects bad data, flags discontinuities)
  3. feasible-region maths (centered arithmetic)
  4. fit -> Alignment (record + to_host_bounds); reliability decision
"""
from __future__ import annotations

import math
import statistics
from dataclasses import dataclass
from typing import Any, Optional

from . import SCHEMA_VERSION as SV
from . import schema as S

# --- 1. policy / assumptions -------------------------------------------------------------
ASSUMPTIONS = [
    "guest ClockCycles is an affine function of host CLOCK_MONOTONIC over the calibration window (constant rate, no steps)",
    "causality: host_tx <= host-time(guest_rx) <= host-time(guest_tx) <= host_rx for every exchange",
    "timestamps were taken as documented: host_tx just before send, host_rx just after recv, guest_rx just after recv, guest_tx just before send",
    "host CLOCK_MONOTONIC is not stepped, and its slew is negligible over the window",
]
POLICY = {"min_exchanges": 20, "min_span_s": 2.0, "max_halfwidth_ns": 500_000, "max_reject_fraction": 0.2,
          "extrapolation_margin_s": 0.5, "rate_search_fraction": 0.05}


class ClockSyncError(Exception):
    """Raised when a conversion is requested from an unreliable alignment (attribution must be disabled)."""


@dataclass(frozen=True)
class Exchange:
    sync_id: str
    seq: int
    htx: int
    grx: int
    gtx: int
    hrx: int


# --- 2. validation ---------------------------------------------------------------------------
def _raw(ts: Any, domain: str, unit: str) -> Optional[int]:
    if not isinstance(ts, dict) or ts.get("state") == "unavailable":
        return None
    if ts.get("clock_domain") != domain or ts["raw"]["unit"] != unit:
        return None
    return int(ts["raw"]["value"])


def validate_exchanges(markers: list[dict]) -> tuple[list[Exchange], list[dict], list[str], int]:
    """-> (usable exchanges sorted by seq, rejects[{sync_id,reason}], fatal reasons, n_missing_seq).
    'fatal' = evidence that the clock relation itself is broken (non-monotonic clocks)."""
    rejects: list[dict] = []
    ok: list[Exchange] = []
    ids: set[str] = set(); seqs: set[int] = set()

    def rej(sid: str, why: str) -> None:
        rejects.append({"sync_id": sid, "reason": why})

    for m in markers:
        sid = str(m.get("sync_id", "?")) if isinstance(m, dict) else "?"
        errs = S.validate(m, "sync_marker")
        if errs:
            rej(sid, "schema: " + errs[0]); continue
        if sid in ids or m["seq"] in seqs:
            rej(sid, "duplicate sync_id or seq"); continue
        ids.add(sid); seqs.add(m["seq"])
        vals = {"host_tx": _raw(m["host_tx"], "HOST_MONOTONIC", "ns"), "guest_rx": _raw(m["guest_rx"], "GUEST_CLOCKCYCLES", "cycles"),
                "guest_tx": _raw(m["guest_tx"], "GUEST_CLOCKCYCLES", "cycles"), "host_rx": _raw(m["host_rx"], "HOST_MONOTONIC", "ns")}
        miss = [k for k, v in vals.items() if v is None]
        if miss:
            rej(sid, "missing/ill-typed boundary: " + ",".join(miss)); continue
        if vals["host_rx"] < vals["host_tx"]:
            rej(sid, "host_rx before host_tx"); continue
        if vals["guest_tx"] < vals["guest_rx"]:
            rej(sid, "guest_tx before guest_rx"); continue
        ok.append(Exchange(sid, m["seq"], vals["host_tx"], vals["guest_rx"], vals["guest_tx"], vals["host_rx"]))
    ok.sort(key=lambda e: e.seq)
    fatal: list[str] = []
    good: list[Exchange] = []
    for e in ok:
        if good and (e.htx <= good[-1].htx or e.grx <= good[-1].grx):
            fatal.append(f"non-monotonic clock at seq {e.seq} (host_tx or guest_rx did not advance)")
            rej(e.sync_id, "non-monotonic with previous exchange"); continue
        good.append(e)
    missing = (max(seqs) - min(seqs) + 1 - len(seqs)) if seqs else 0   # sequence numbers never observed (lost exchanges)
    return good, rejects, fatal, missing


# --- 3. feasible region ------------------------------------------------------------------------
class _Poly:
    """Feasible (a,b) set for a list of exchanges, in coordinates centered on `gref`/`href` (exact ints)."""

    def __init__(self, ex: list[Exchange], gref: int, href: int, search: float):
        self.g_rx = [float(e.grx - gref) for e in ex]; self.g_tx = [float(e.gtx - gref) for e in ex]
        self.h_tx = [float(e.htx - href) for e in ex]; self.h_rx = [float(e.hrx - href) for e in ex]
        self.s0 = self._ols_slope()
        lo, hi = self.s0 * (1 - search), self.s0 * (1 + search)
        a_star = self._argmax(lo, hi)
        self.feasible = self.f(a_star) >= -1e-3
        self.range_limited = False
        if self.feasible:
            self.a_star = a_star
            self.a_lo = lo if self.f(lo) >= 0 else self._cross(lo, a_star)
            self.a_hi = hi if self.f(hi) >= 0 else self._cross(hi, a_star)
            self.range_limited = self.f(lo) >= 0 or self.f(hi) >= 0

    def _ols_slope(self) -> float:
        x = [(a + b) / 2 for a, b in zip(self.g_rx, self.g_tx)]
        y = [(a + b) / 2 for a, b in zip(self.h_tx, self.h_rx)]
        n = len(x)
        mx, my = sum(x) / n, sum(y) / n
        sxx = sum((v - mx) ** 2 for v in x)
        return sum((u - mx) * (v - my) for u, v in zip(x, y)) / sxx if sxx > 0 else 1.0

    def L(self, a: float) -> float:           # b >= L(a)
        return max(h - a * g for h, g in zip(self.h_tx, self.g_rx))

    def U(self, a: float) -> float:           # b <= U(a)
        return min(h - a * g for h, g in zip(self.h_rx, self.g_tx))

    def f(self, a: float) -> float:
        return self.U(a) - self.L(a)

    def _argmax(self, lo: float, hi: float) -> float:
        for _ in range(100):
            m1, m2 = lo + (hi - lo) / 3, hi - (hi - lo) / 3
            lo, hi = (m1, hi) if self.f(m1) < self.f(m2) else (lo, m2)
        return (lo + hi) / 2

    def _cross(self, outside: float, inside: float) -> float:
        for _ in range(100):
            mid = (outside + inside) / 2
            outside, inside = (mid, inside) if self.f(mid) < 0 else (outside, mid)
        return inside

    @staticmethod
    def _breaks(slopes: list[float], icpts: list[float]) -> list[float]:
        """x-coordinates of the breakpoints of max_i(icpt_i + slope_i * x) (upper envelope of lines)."""
        best: dict[float, float] = {}
        for m, c in zip(slopes, icpts):
            if c > best.get(m, -math.inf):
                best[m] = c
        hull: list[tuple[float, float]] = []
        for m in sorted(best):
            c = best[m]
            while len(hull) >= 2:
                (m1, c1), (m2, c2) = hull[-2], hull[-1]
                # line 2 is useless if line 3 overtakes line 1 no later than line 2 does
                if (c - c1) * (m2 - m1) >= (c2 - c1) * (m - m1):
                    hull.pop()
                else:
                    break
            hull.append((m, c))
        return [(c1 - c2) / (m2 - m1) for (m1, c1), (m2, c2) in zip(hull, hull[1:])]

    def _vertices(self) -> list[tuple[float, float, float]]:
        """(a, L(a), U(a)) at every a where either boundary of the feasible polygon can bend, plus the range ends.
        A linear objective a*gc + b reaches its extremes over the convex polygon at these points (exact)."""
        if getattr(self, "_vx", None) is None:
            lb = self._breaks([-g for g in self.g_rx], self.h_tx)                       # L(a) = max(h_tx - a g_rx)
            ub = self._breaks(self.g_tx, [-h for h in self.h_rx])                       # U(a) = -max(-h_rx + a g_tx)
            cand = sorted({self.a_lo, self.a_hi, *[a for a in lb + ub if self.a_lo < a < self.a_hi]})
            self._vx = [(a, self.L(a), self.U(a)) for a in cand]
        return self._vx

    def bounds(self, gc: float) -> tuple[float, float]:
        """[T_lo, T_hi] at centered guest time gc over the whole feasible region (exact vertex enumeration)."""
        vx = self._vertices()
        return min(a * gc + lo for a, lo, _ in vx), max(a * gc + hi for a, _, hi in vx)

    def admits(self, e: Exchange, gref: int, href: int) -> bool:
        """Does this (held-out) exchange satisfy causality under the region? Needs T_hi(g_rx)>=h_tx and T_lo(g_tx)<=h_rx."""
        hi = self.bounds(float(e.grx - gref))[1]
        lo = self.bounds(float(e.gtx - gref))[0]
        return hi >= float(e.htx - href) - 1e-3 and lo <= float(e.hrx - href) + 1e-3


# --- 4. fit / alignment ----------------------------------------------------------------------------
class Alignment:
    def __init__(self, record: dict, poly: Optional[_Poly], gref: int, href: int, window: Optional[tuple[int, int]], policy: dict):
        self.record, self._p, self._gref, self._href, self.window, self.policy = record, poly, gref, href, window, policy

    @property
    def reliable(self) -> bool:
        return self.record["reliability"]["state"] == "reliable"

    def to_host_bounds(self, g: int, cps: Optional[int] = None) -> tuple[int, int, int, bool]:
        """(host_lo_ns, host_est_ns, host_hi_ns, extrapolated) for guest cycle count g. Refuses when unreliable."""
        if not self.reliable:
            raise ClockSyncError("clock alignment unreliable: " + ",".join(self.record["reliability"]["reasons"]))
        assert self._p is not None and self.window is not None
        m = self.record["model"]
        margin = int(self.policy["extrapolation_margin_s"] * (cps or 1_000_000_000 / max(m["a_ns_per_cycle"], 1e-12)))
        if g < self.window[0] - margin or g > self.window[1] + margin:
            raise ClockSyncError("guest time outside calibration window (extrapolation beyond margin refused)")
        lo, hi = self._p.bounds(float(g - self._gref))
        est = m["host_ref_ns"] + m["a_ns_per_cycle"] * (g - m["guest_ref_cycles"])
        h = self._href
        return (int(lo + h) - 1, int(round(est)), int(hi + h) + 1, not (self.window[0] <= g <= self.window[1]))


def _ols_estimate(ex: list[Exchange], gref: int, href: int, s0: float) -> tuple[float, float]:
    """OLS of host-midpoint on guest-midpoint over the lowest-delay half of exchanges (centered arithmetic)."""
    delay = [(e.hrx - e.htx) - s0 * (e.gtx - e.grx) for e in ex]
    cut = statistics.median(delay)
    sel = [e for e, d in zip(ex, delay) if d <= cut] or ex
    x = [((e.grx + e.gtx) / 2 - gref) for e in sel]
    y = [((e.htx + e.hrx) / 2 - href) for e in sel]
    n = len(x); mx, my = sum(x) / n, sum(y) / n
    sxx = sum((v - mx) ** 2 for v in x)
    a = sum((u - mx) * (v - my) for u, v in zip(x, y)) / sxx if sxx > 0 else s0
    return a, my - a * mx


def fit(markers: list[dict], run_id: str, nominal_cps: Optional[int] = None, policy: Optional[dict] = None) -> Alignment:
    pol = {**POLICY, **(policy or {})}
    ex, rejects, fatal, missing = validate_exchanges(markers)
    total = len(markers)
    reasons: list[str] = [f"FATAL: {f}" for f in fatal]
    base_cal = {"n_exchanges_total": total, "n_exchanges_used": len(ex), "n_rejected": len(rejects), "rejects": rejects[:50],
                "guest_span_s": None, "host_span_s": None, "min_rtt_ns": None, "median_rtt_ns": None}
    empty_rec = lambda why, extra=None: {   # noqa: E731
        "schema_version": SV, "run_id": run_id, "model": {"state": "unavailable", "reason": why},
        "calibration": base_cal, "rate": {"a_lo": None, "a_hi": None, "ppm_vs_nominal": None},
        "uncertainty": {"basis": "empirical", "assumptions": ASSUMPTIONS, "halfwidth_ns_max": None, "halfwidth_ns_at_ref": None,
                        "residual_rms_ns": None, "residual_max_ns": None},
        "checks": {"causality_feasible": "unknown", "interpolation": {"state": "not_run", "max_error_ns": None}},
        "reliability": {"state": "unreliable", "reasons": reasons + (extra or []), "thresholds": {k: float(v) for k, v in pol.items()}},
        "provenance": {"state": "derived", "source": "clock_sync.fit", "derived_from": [m.get("sync_id", "?") for m in markers[:1]] or ["no-exchanges"]}}
    if len(ex) < 3:
        reasons.append("TOO_FEW_EXCHANGES")
        return Alignment(empty_rec("fewer than 3 valid exchanges"), None, 0, 0, None, pol)

    gref, href = ex[0].grx, ex[0].htx
    poly = _Poly(ex, gref, href, pol["rate_search_fraction"])
    rtts = [e.hrx - e.htx for e in ex]
    base_cal.update({"guest_span_s": None, "host_span_s": (ex[-1].hrx - ex[0].htx) / 1e9,
                     "min_rtt_ns": min(rtts), "median_rtt_ns": int(statistics.median(rtts)),
                     "guest_window_cycles": [ex[0].grx, ex[-1].gtx]})
    if not poly.feasible:
        reasons.append("CAUSALITY_INFEASIBLE")
        return Alignment(empty_rec("no (a,b) satisfies causality for all exchanges (clock step/nonlinearity/bad timestamps)"),
                         None, gref, href, None, pol)
    if poly.range_limited:
        reasons.append("RATE_RANGE_LIMITED")
    a_hat, b_hat = _ols_estimate(ex, gref, href, poly.s0)
    src = "ols_low_delay"
    if not (poly.L(a_hat) - 1e-3 <= b_hat <= poly.U(a_hat) + 1e-3 and poly.a_lo <= a_hat <= poly.a_hi):
        a_hat = (poly.a_lo + poly.a_hi) / 2
        b_hat = (poly.L(a_hat) + poly.U(a_hat)) / 2
        src = "feasible_region_center"
    host_ref = href + round(b_hat)                          # integer reference stored in the record
    b_int = host_ref - href                                 # use exactly what is stored
    res = [((e.htx + e.hrx) / 2 - href) - (a_hat * ((e.grx + e.gtx) / 2 - gref) + b_int) for e in ex]
    rms = (sum(r * r for r in res) / len(res)) ** 0.5
    # uncertainty over the calibration window
    g0, g1 = ex[0].grx, ex[-1].gtx
    pts = [g0 + (g1 - g0) * i // 40 for i in range(41)]
    hw = []
    for g in pts:
        lo, hi = poly.bounds(float(g - gref))
        hw.append((hi - lo) / 2)
    hw_ref = (lambda lh: (lh[1] - lh[0]) / 2)(poly.bounds(0.0))
    span_g = (g1 - g0) / (nominal_cps or (1e9 / a_hat))
    base_cal["guest_span_s"] = span_g
    # held-out interpolation check: region from the first/last 30% must admit the middle exchanges
    interp: dict = {"state": "not_run", "max_error_ns": None, "reason": "fewer than 12 exchanges"}
    if len(ex) >= 12:
        k = max(3, int(len(ex) * 0.3))
        ends, mid = ex[:k] + ex[-k:], ex[k:-k]
        pe = _Poly(ends, gref, href, pol["rate_search_fraction"])
        if not pe.feasible:
            interp = {"state": "fail", "max_error_ns": None, "reason": "end segments alone are inconsistent"}
        else:
            bad = [e for e in mid if not pe.admits(e, gref, href)]
            interp = {"state": "fail" if bad else "pass", "max_error_ns": None,
                      "reason": f"{len(bad)} of {len(mid)} held-out middle exchanges violate causality under end-segment region" if bad
                      else f"all {len(mid)} held-out middle exchanges consistent with end-segment region"}
    # reliability policy
    if len(ex) < pol["min_exchanges"]:
        reasons.append("TOO_FEW_EXCHANGES")
    if span_g < pol["min_span_s"]:
        reasons.append("SPAN_TOO_SHORT")
    if max(hw) > pol["max_halfwidth_ns"]:
        reasons.append("UNCERTAINTY_TOO_LARGE")
    if interp["state"] == "fail":
        reasons.append("INTERPOLATION_FAILED")
    if (len(rejects) + missing) / max(total + missing, 1) > pol["max_reject_fraction"]:
        reasons.append("TOO_MANY_REJECTS_OR_MISSING")
    if fatal:
        reasons.append("NON_MONOTONIC_CLOCK")
    ppm = None if not nominal_cps else (a_hat * nominal_cps / 1e9 - 1) * 1e6
    rec = {"schema_version": SV, "run_id": run_id,
           "model": {"guest_domain": "GUEST_CLOCKCYCLES", "host_domain": "HOST_MONOTONIC", "guest_ref_cycles": gref,
                     "host_ref_ns": int(host_ref), "a_ns_per_cycle": a_hat, "estimate_source": src},
           "calibration": base_cal, "rate": {"a_lo": poly.a_lo, "a_hi": poly.a_hi, "ppm_vs_nominal": ppm},
           "uncertainty": {"basis": "empirical", "assumptions": ASSUMPTIONS, "halfwidth_ns_max": int(max(hw)) + 1,
                           "halfwidth_ns_at_ref": int(hw_ref) + 1, "residual_rms_ns": rms, "residual_max_ns": max(abs(r) for r in res)},
           "checks": {"causality_feasible": "yes", "interpolation": interp},
           "reliability": {"state": "unreliable" if reasons else "reliable", "reasons": reasons,
                           "thresholds": {k: float(v) for k, v in pol.items()}},
           "provenance": {"state": "derived", "source": "clock_sync.fit", "derived_from": [ex[0].sync_id, ex[-1].sync_id]}}
    return Alignment(rec, poly, gref, href, (g0, g1), pol)
