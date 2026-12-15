"""Cross-layer correlation (M5, stage 1): place guest job windows on the host timeline WITH uncertainty and measure overlaps.

Sections:
  1. host timeline (overlap queries over vcpu intervals; bisect, no scanning)
  2. guest thread timeline (state at any guest cycle; durations per state inside a window)
  3. JobView: for one job window, guest state durations (exact, guest clock) and host overlaps as [certain, possible] bounds

Bound semantics (host clock of every interval is taken as exact; only the guest->host mapping is uncertain):
  certain  = overlap inside the window that is inside it under EVERY clock mapping the alignment allows
  possible = overlap inside the window under the most generous mapping; UNKNOWN host time counts as possible, never as certain
Nothing here classifies. Missing evidence widens `possible` or marks a quantity unavailable; it never narrows anything.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Optional

from . import clock_sync as CS

HOST_STATES = ("RUNNING", "RUNNABLE", "BLOCKED", "UNKNOWN")


# --- 1. host timeline ---------------------------------------------------------------------
class HostTimeline:
    def __init__(self, intervals: list[dict]):
        iv = sorted((i for i in intervals if i["clock_domain"] == "HOST_MONOTONIC"), key=lambda i: i["start_ns"])
        self.iv = iv
        self.starts = [i["start_ns"] for i in iv]
        self.span = (iv[0]["start_ns"], iv[-1]["end_ns"]) if iv else None

    def overlap(self, a: int, b: int) -> dict[str, int]:
        """ns of each state inside [a,b). Time outside the covered span is UNKNOWN (no evidence)."""
        out = {s: 0 for s in HOST_STATES}
        if b <= a:
            return out
        if not self.iv:
            out["UNKNOWN"] = b - a
            return out
        lo, hi = self.span
        out["UNKNOWN"] += max(0, min(b, lo) - a) + max(0, b - max(a, hi))
        k = max(0, bisect.bisect_right(self.starts, a) - 1)
        while k < len(self.iv) and self.iv[k]["start_ns"] < b:
            i = self.iv[k]
            ov = min(b, i["end_ns"]) - max(a, i["start_ns"])
            if ov > 0:
                out[i["state"]] += ov
            k += 1
        return out

    def ids_overlapping(self, a: int, b: int, states: tuple[str, ...]) -> list[str]:
        k = max(0, bisect.bisect_right(self.starts, a) - 1)
        ids = []
        while k < len(self.iv) and self.iv[k]["start_ns"] < b:
            i = self.iv[k]
            if i["state"] in states and min(b, i["end_ns"]) > max(a, i["start_ns"]):
                ids.append(i["interval_id"])
            k += 1
        return ids


# --- 2. guest thread timeline -------------------------------------------------------------------
class GuestTimeline:
    """State of ONE guest thread from kernel-trace THREAD_STATE events (guest cycles). Before the first event: unknown."""

    def __init__(self, events: list[dict], pid: int, tid: int):
        ev = sorted(((e["timestamp"]["raw"]["value"], e["state"]) for e in events
                     if e["kind"] == "THREAD_STATE" and e.get("pid") == pid and e.get("tid") == tid), key=lambda x: x[0])
        # collapse consecutive identical states; drop OTHER (not informative about CPU availability)
        self.t = [c for c, s in ev]
        self.s = [s for c, s in ev]

    def segments(self, g0: int, g1: int) -> list[tuple[int, int, str]]:
        """[(start_cycles, end_cycles, state)] tiling [g0,g1]; state 'UNKNOWN' where no earlier event exists."""
        segs: list[tuple[int, int, str]] = []
        k = bisect.bisect_right(self.t, g0) - 1
        cur_t, cur_s = g0, (self.s[k] if k >= 0 else "UNKNOWN")
        j = k + 1
        while j < len(self.t) and self.t[j] < g1:
            if self.t[j] > cur_t:
                segs.append((cur_t, self.t[j], cur_s))
            cur_t, cur_s = max(self.t[j], g0), self.s[j]
            j += 1
        if g1 > cur_t:
            segs.append((cur_t, g1, cur_s))
        return segs


# --- 3. job view -----------------------------------------------------------------------------------------
@dataclass
class JobView:
    ok: bool
    why: str = ""
    window_guest_ns: int = 0
    mapping_halfwidth_ns: int = 0
    extrapolated: bool = False
    guest_ns: dict = field(default_factory=dict)            # state -> exact ns in window
    host: dict = field(default_factory=dict)                 # name -> (lower, upper) ns
    host_interval_ids: list = field(default_factory=list)


def _pair(lo: int, hi: int, cap: int) -> tuple[int, int]:
    return (max(0, min(lo, cap)), max(0, min(hi, cap)))


def job_view(al: CS.Alignment, host: HostTimeline, guest: Optional[GuestTimeline], g0: int, g1: int, cps: int) -> JobView:
    """g0,g1 = job window in guest cycles (release..completion). Everything in ns."""
    if g1 <= g0:
        return JobView(False, "empty or inverted window")
    try:
        s_lo, _, s_hi, x0 = al.to_host_bounds(g0, cps)
        e_lo, _, e_hi, x1 = al.to_host_bounds(g1, cps)
    except CS.ClockSyncError as e:
        return JobView(False, f"clock alignment unusable: {e}")
    dur = (g1 - g0) * 1_000_000_000 // cps
    v = JobView(True, window_guest_ns=dur, mapping_halfwidth_ns=max(s_hi - s_lo, e_hi - e_lo) // 2, extrapolated=x0 or x1)
    cert = (s_hi, e_lo)                                       # inside under every allowed mapping
    poss = (s_lo, e_hi)
    oc = host.overlap(*cert) if cert[1] > cert[0] else {s: 0 for s in HOST_STATES}
    op = host.overlap(*poss)
    v.host["descheduled"] = _pair(oc["RUNNABLE"], op["RUNNABLE"] + op["UNKNOWN"], dur)
    v.host["blocked"] = _pair(oc["BLOCKED"], op["BLOCKED"] + op["UNKNOWN"], dur)
    v.host["unknown_possible"] = (oc["UNKNOWN"], min(op["UNKNOWN"], dur))
    v.host_interval_ids = host.ids_overlapping(poss[0], poss[1], ("RUNNABLE", "UNKNOWN"))
    if guest is None:
        v.guest_ns = {"unavailable": True}
        return v
    gns = {"RUNNING": 0, "READY": 0, "BLOCKED": 0, "OTHER": 0, "UNKNOWN": 0}
    per = {"RUNNING": [0, 0], "READY": [0, 0], "BLOCKED": [0, 0]}      # host-descheduled (lower, upper) inside segments of each guest state
    for a, b, st in guest.segments(g0, g1):
        gns[st] = gns.get(st, 0) + (b - a) * 1_000_000_000 // cps
        if st in per:
            try:
                a_lo, _, a_hi, _ = al.to_host_bounds(a, cps)
                b_lo, _, b_hi, _ = al.to_host_bounds(b, cps)
            except CS.ClockSyncError:
                continue
            sc = host.overlap(a_hi, b_lo) if b_lo > a_hi else {s: 0 for s in HOST_STATES}
            sp = host.overlap(a_lo, b_hi)
            per[st][0] += sc["RUNNABLE"]
            per[st][1] += sp["RUNNABLE"] + sp["UNKNOWN"]
    seg_cap = {k: gns[k] for k in per}
    v.guest_ns = gns
    for k in per:
        v.host[f"desched_in_{k}"] = _pair(per[k][0], per[k][1], seg_cap[k])
    return v
