"""Independent deadline witness (M13): host-observed request/response timing of a real QNX workload.

Sections: 1. protocol + plan  2. collection (TCP + optional bounded QMP pause/resume)  3. timing contracts
          4. per-request analysis  5. pause clock analysis  6. summary  7. CLI

Three timing contracts are kept separate and never compared as the same quantity:
  internal  : exec_end - exec_start           (guest ClockCycles; worker execution inside QNX)
  guest     : guest_tx - guest_rx             (guest ClockCycles; request receipt to response send in the guest)
  external  : host_rx - host_tx               (host CLOCK_MONOTONIC; send to complete response, seen from the host)
The external interval contains the guest interval (host_tx <= guest_rx <= guest_tx <= host_rx in real time), so
external >= guest (within a stated clock-rate tolerance) is a checkable consistency property. A violation is reported
as CONTRADICTORY witness evidence; it is never resolved by declaring one clock wrong.
Injected delay values travel in the request (they are the workload input) but no verdict reads them.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import socket
import struct
import time
from pathlib import Path
from typing import Any, Optional

SV = "1.0"
MONO = getattr(time, "CLOCK_MONOTONIC", None)  # Linux capture only; None keeps offline analysis importable on Windows
MAGIC = 0x57545251
REQ = struct.Struct("<IIII")
REP = struct.Struct("<IIQQQQQQQQIIII")
TRANSPORT = "tcp-hostfwd-qemu-user-net"
BOUNDARIES = {
    "internal": "guest worker: exec_start..exec_end (ClockCycles), inside the QNX MsgReceive/MsgReply handler",
    "guest": "guest front end: guest_rx (after TCP recv) .. guest_tx (before TCP send), includes QNX MsgSend IPC",
    "external": "host client: host_tx (before send) .. host_rx (after full reply), includes QEMU user-net + host",
}
DEFAULT_CONTRACTS = {"internal_ns": 3_000_000, "guest_ns": 4_000_000, "external_ns": 6_000_000}
RATE_TOL = 1e-3           # 1000 ppm allowed between guest ClockCycles rate and host CLOCK_MONOTONIC (generous; ppm in practice)
ABS_TOL_NS = 1_000        # timestamp read granularity allowance


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def make_plan(n: int, work_us: int, delay_every: int, delays_us: list[int], pauses: list[dict]) -> list[dict]:
    """Deterministic request plan. pauses: [{"at": seq, "mode": "idle"|"inflight", "ms": int}]."""
    plan = []
    k = 0
    pmap = {p["at"]: p for p in pauses}
    for s in range(n):
        d = 0
        if delay_every and s % delay_every == delay_every - 1 and delays_us:
            d = delays_us[k % len(delays_us)]
            k += 1
        plan.append({"seq": s, "work_us": work_us, "delay_us": d, "pause": pmap.get(s)})
    return plan


# --- 2. collection ----------------------------------------------------------------------------------------
def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise ConnectionError("guest closed the connection mid-request")
        buf += c
    return buf


def _pause(q: Any, ms: int) -> dict:
    """Bounded pause of the dedicated test VM; always resumes. Returns the QMP-timed boundaries."""
    st0 = q.execute("query-status")
    if st0.get("status") != "running":
        raise RuntimeError(f"VM not running before pause: {st0}")
    t0 = time.clock_gettime_ns(MONO)
    try:
        q.execute("stop")
        t1 = time.clock_gettime_ns(MONO)
        time.sleep(ms / 1000)
    finally:
        t2 = time.clock_gettime_ns(MONO)
        q.execute("cont")
        t3 = time.clock_gettime_ns(MONO)
    st1 = q.execute("query-status")
    return {"stop_tx_ns": t0, "stop_rx_ns": t1, "cont_tx_ns": t2, "cont_rx_ns": t3, "requested_ms": ms,
            "status_before": st0.get("status"), "status_after": st1.get("status")}


def collect(host: str, port: int, plan: list[dict], run_id: str, interval_s: float, qmp_path: Optional[str] = None,
            timeout: float = 5.0) -> tuple[list[dict], list[dict], list[dict]]:
    """-> (observations, qmp command log, qmp events). Any protocol violation raises; VM is always resumed."""
    from . import qmp as Q
    q = Q.QMP(qmp_path) if qmp_path and any(p["pause"] for p in plan) else None
    obs: list[dict] = []
    try:
        if q:
            q.connect()
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.settimeout(timeout)
            nxt = time.monotonic()
            for p in plan:
                inter = None
                if p["pause"] and p["pause"]["mode"] == "idle":
                    inter = dict(_pause(q, p["pause"]["ms"]), type="qmp_pause_idle_before_request")
                req = REQ.pack(MAGIC, p["seq"], p["work_us"], p["delay_us"])
                htx = time.clock_gettime_ns(MONO)
                s.sendall(req)
                if p["pause"] and p["pause"]["mode"] == "inflight":
                    inter = dict(_pause(q, p["pause"]["ms"]), type="qmp_pause_request_in_flight")
                buf = _recv_exact(s, REP.size)
                hrx = time.clock_gettime_ns(MONO)
                f = REP.unpack(buf)
                if f[0] != MAGIC or f[1] != p["seq"]:
                    raise ValueError(f"protocol violation: magic={f[0]:#x} seq={f[1]} expected {p['seq']}")
                g = dict(zip(("cps", "guest_rx", "ipc_send", "exec_start", "exec_end", "ipc_done", "guest_tx",
                              "guest_rx_mono_ns", "pid", "worker_tid", "worker_prio"), f[2:13]))
                obs.append({"schema_version": SV, "run_id": run_id, "request_id": f"{run_id}-w{p['seq']:05d}",
                            "seq": p["seq"], "request": {"work_us": p["work_us"], "delay_us": p["delay_us"]},
                            "host_tx_ns": htx, "host_rx_ns": hrx, "guest": g, "transport": TRANSPORT,
                            "intervention": inter, "reply_hex": buf.hex()})
                nxt += interval_s
                time.sleep(max(0.0, nxt - time.monotonic()))
    finally:
        if q:
            try:
                if q.execute("query-status").get("status") != "running":
                    q.execute("cont")
            finally:
                q.close()
    return obs, (q.log if q else []), (q.events if q else [])


# --- 3. timing contracts ----------------------------------------------------------------------------------
def validate_contracts(c: dict) -> dict:
    out = {}
    for k in ("internal_ns", "guest_ns", "external_ns"):
        v = c.get(k)
        if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
            raise ValueError(f"contract {k} must be a positive integer (ns), got {v!r}")
        out[k] = v
    return out


def _ns(cycles: int, cps: int) -> int:
    return cycles * 1_000_000_000 // cps


# --- 4. per-request analysis -------------------------------------------------------------------------------
GUEST_ORDER = ("guest_rx", "ipc_send", "exec_start", "exec_end", "ipc_done", "guest_tx")


def analyse_one(o: dict, c: dict, rate_tol: float = RATE_TOL) -> dict:
    g = o.get("guest") or {}
    res: dict = {"request_id": o.get("request_id"), "seq": o.get("seq"), "problems": []}
    cps = g.get("cps")
    host_ok = isinstance(o.get("host_tx_ns"), int) and isinstance(o.get("host_rx_ns"), int) and o["host_rx_ns"] >= o["host_tx_ns"]
    guest_ok = isinstance(cps, int) and cps > 0 and all(isinstance(g.get(k), int) for k in GUEST_ORDER)
    if guest_ok and any(g[a] > g[b] for a, b in zip(GUEST_ORDER, GUEST_ORDER[1:])):
        guest_ok = False
        res["problems"].append("guest stamps not monotonic")
    if not host_ok:
        res["problems"].append("host stamps missing or reversed")
    if not guest_ok and "guest stamps not monotonic" not in res["problems"]:
        res["problems"].append("guest stamps missing")
    m = {"internal_ns": _ns(g["exec_end"] - g["exec_start"], cps) if guest_ok else None,
         "guest_ns": _ns(g["guest_tx"] - g["guest_rx"], cps) if guest_ok else None,
         "external_ns": o["host_rx_ns"] - o["host_tx_ns"] if host_ok else None}
    res["measured"] = m

    def verdict(k: str) -> str:
        return "MISSING" if m[k] is None else ("PASS" if m[k] <= c[k] else "FAIL")
    res["contracts"] = {k.removesuffix("_ns"): {"deadline_ns": c[k], "measured_ns": m[k], "outcome": verdict(k),
                                                "clock": "HOST_MONOTONIC" if k == "external_ns" else "GUEST_CLOCKCYCLES",
                                                "boundary": BOUNDARIES[k.removesuffix("_ns")]} for k in c}
    # containment consistency: the external interval contains the guest interval
    if m["guest_ns"] is not None and m["external_ns"] is not None:
        floor = m["guest_ns"] * (1 - rate_tol) - ABS_TOL_NS
        res["containment"] = "CONSISTENT" if m["external_ns"] >= floor else "CONTRADICTORY"
        res["outside_guest_ns_upper"] = max(0, m["external_ns"] - int(floor))   # transport + host-side time (upper bound)
        res["in_guest_non_exec_ns"] = m["guest_ns"] - m["internal_ns"]          # QNX IPC + scheduling in the guest
    else:
        res["containment"] = "UNKNOWN"
    gi, ex = res["contracts"]["guest"]["outcome"], res["contracts"]["external"]["outcome"]
    if res["containment"] == "CONTRADICTORY":
        cat = "CONTRADICTORY_WITNESS_EVIDENCE"
    elif "MISSING" in (gi, ex):
        cat = "MISSING_WITNESS_EVIDENCE"
    else:
        cat = {("PASS", "PASS"): "GUEST_PASS_EXTERNAL_PASS", ("FAIL", "FAIL"): "GUEST_FAIL_EXTERNAL_FAIL",
               ("PASS", "FAIL"): "GUEST_PASS_EXTERNAL_FAIL", ("FAIL", "PASS"): "GUEST_FAIL_EXTERNAL_PASS"}[(gi, ex)]
        if cat == "GUEST_FAIL_EXTERNAL_PASS" and c["external_ns"] <= c["guest_ns"]:
            cat = "CONTRADICTORY_WITNESS_EVIDENCE"   # impossible under containment with these contracts
    res["agreement"] = cat
    res["intervention"] = (o.get("intervention") or {}).get("type")
    return res


# --- 5. pause clock analysis ------------------------------------------------------------------------------
def pause_clock_analysis(obs: list[dict], rate_tol: float = RATE_TOL) -> list[dict]:
    """For each idle pause, bracket the real host time between guest_rx of the last request before the pause (i) and
    the first request after it (j), and test whether each guest clock advanced through the pause or not."""
    out = []
    by_seq = sorted(obs, key=lambda o: o["seq"])
    for idx, o in enumerate(by_seq):
        it = o.get("intervention") or {}
        if it.get("type") != "qmp_pause_idle_before_request" or idx == 0:
            continue
        i, j = by_seq[idx - 1], o
        e_lo, e_hi = j["host_tx_ns"] - i["host_rx_ns"], j["host_rx_ns"] - i["host_tx_ns"]
        p_lo, p_hi = it["cont_tx_ns"] - it["stop_rx_ns"], it["cont_rx_ns"] - it["stop_tx_ns"]
        rec = {"pause_before_seq": j["seq"], "host_elapsed_ns": [e_lo, e_hi], "pause_ns": [p_lo, p_hi], "clocks": {}}
        cps = j["guest"]["cps"]
        for name, gval in (("ClockCycles", _ns(j["guest"]["guest_rx"] - i["guest"]["guest_rx"], cps)),
                           ("CLOCK_MONOTONIC", j["guest"]["guest_rx_mono_ns"] - i["guest"]["guest_rx_mono_ns"])):
            lo, hi = e_lo * (1 - rate_tol) - ABS_TOL_NS, e_hi * (1 + rate_tol) + ABS_TOL_NS
            ran = lo <= gval <= hi                                   # clock kept running in real time
            froze = gval + p_lo <= hi and gval + p_hi >= lo          # clock lost (about) the pause duration
            v = {(True, False): "ADVANCED_THROUGH_PAUSE", (False, True): "STOPPED_DURING_PAUSE",
                 (True, True): "UNDETERMINED", (False, False): "NEITHER_MODEL_FITS"}[(ran, froze)]
            rec["clocks"][name] = {"guest_elapsed_ns": gval, "verdict": v,
                                   "missing_vs_host_ns_range": [e_lo - gval, e_hi - gval]}
        out.append(rec)
    return out


# --- 6. summary -------------------------------------------------------------------------------------------
def summarize(results: list[dict], pauses: list[dict], manifest: dict) -> dict:
    agg: dict = {}
    for r in results:
        agg[r["agreement"]] = agg.get(r["agreement"], 0) + 1
    per = {k: {o: sum(1 for r in results if r["contracts"][k]["outcome"] == o) for o in ("PASS", "FAIL", "MISSING")}
           for k in ("internal", "guest", "external")}
    return {"schema_version": SV, "run_id": manifest.get("run_id"), "requests": len(results), "per_contract": per,
            "agreement": dict(sorted(agg.items())), "pause_clock": pauses,
            "notes": ["each contract is judged only against its own boundary and clock",
                      "a disagreement does not imply that either clock is wrong",
                      "external includes QEMU user-net and the host (WSL2); the Hyper-V layer below is not observed",
                      "virtualized evidence only; says nothing about bare-metal timing"]}


def analyse_dir(d: Path, contracts: dict) -> dict:
    c = validate_contracts(contracts)
    obs = [json.loads(x) for x in (d / "observations.jsonl").read_text().splitlines() if x.strip()]
    man = json.loads((d / "manifest.json").read_text())
    res = [analyse_one(o, c) for o in obs]
    pc = pause_clock_analysis(obs)
    (d / "witness_results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in res))
    s = summarize(res, pc, man)
    s["contracts"] = c
    (d / "witness_summary.json").write_text(json.dumps(s, indent=1))
    return s


# --- 7. CLI -------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="qrt_trust.witness")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--run-id", required=True); c.add_argument("--out", required=True)
    c.add_argument("--host", default="127.0.0.1"); c.add_argument("--port", type=int, default=7070)
    c.add_argument("--n", type=int, default=300); c.add_argument("--interval-ms", type=float, default=20)
    c.add_argument("--work-us", type=int, default=2000); c.add_argument("--delay-every", type=int, default=0)
    c.add_argument("--delays-us", default=""); c.add_argument("--pause", action="append", default=[],
                                                              help="SEQ:idle|inflight:MS (bounded VM pause via QMP)")
    c.add_argument("--qmp"); c.add_argument("--binary", required=True, help="local build of qrt_witness")
    c.add_argument("--binary-from-guest", required=True, help="copy fetched back from the guest (identity check)")
    c.add_argument("--host-trace-dir", help="host_collect output dir captured during this run (reference only)")
    for k, v in DEFAULT_CONTRACTS.items():
        c.add_argument("--" + k.replace("_", "-"), type=int, default=v)
    a2 = sub.add_parser("analyse")
    a2.add_argument("--dir", required=True)
    for k, v in DEFAULT_CONTRACTS.items():
        a2.add_argument("--" + k.replace("_", "-"), type=int, default=v)
    a = ap.parse_args(argv)
    cons = {k: getattr(a, k) for k in DEFAULT_CONTRACTS}
    if a.cmd == "analyse":
        s = analyse_dir(Path(a.dir), cons)
        print(json.dumps({"agreement": s["agreement"], "per_contract": s["per_contract"],
                          "pause_clock": [{k: v["verdict"] for k, v in p["clocks"].items()} for p in s["pause_clock"]]}))
        return 0
    pauses = []
    for spec in a.pause:
        sq, mode, ms = spec.split(":")
        if mode not in ("idle", "inflight") or not 1 <= int(ms) <= 2000:
            raise SystemExit("--pause SEQ:idle|inflight:MS with 1<=MS<=2000")
        pauses.append({"at": int(sq), "mode": mode, "ms": int(ms)})
    if pauses and not a.qmp:
        raise SystemExit("--pause needs --qmp")
    delays = [int(x) for x in a.delays_us.split(",") if x]
    plan = make_plan(a.n, a.work_us, a.delay_every, delays, pauses)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    hb, hg = sha256_file(Path(a.binary)), sha256_file(Path(a.binary_from_guest))
    if hb != hg:
        raise SystemExit(f"binary identity mismatch: local {hb} guest {hg}")
    t0 = time.clock_gettime_ns(MONO)
    obs, qlog, qev = collect(a.host, a.port, plan, a.run_id, a.interval_ms / 1000, a.qmp)
    t1 = time.clock_gettime_ns(MONO)
    man = {"schema_version": SV, "run_id": a.run_id, "workload": {"name": "qrt_witness", "binary_sha256": hb,
           "guest_copy_sha256": hg, "identity": "match"}, "transport": TRANSPORT, "boundaries": BOUNDARIES,
           "contracts": validate_contracts(cons), "plan": {"n": a.n, "interval_ms": a.interval_ms, "work_us": a.work_us,
           "delay_every": a.delay_every, "delays_us": delays, "pauses": pauses}, "host_window_ns": [t0, t1],
           "references": {"host_trace_dir": a.host_trace_dir, "guest_trace": None, "qmp_socket": a.qmp},
           "requests_completed": len(obs)}
    (out / "observations.jsonl").write_text("".join(json.dumps(o) + "\n" for o in obs))
    (out / "qmp_log.jsonl").write_text("".join(json.dumps(x) + "\n" for x in qlog + [{"event": e} for e in qev]))
    (out / "manifest.json").write_text(json.dumps(man, indent=1))
    s = analyse_dir(out, cons)
    print(json.dumps({"requests": len(obs), "agreement": s["agreement"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
