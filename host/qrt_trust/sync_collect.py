"""Clock-sync exchange collector (M4): host side of target/qrt_syncd, plus trace-clock domain check.

Sections:
  1. exchanges over TCP (host_tx/host_rx = CLOCK_MONOTONIC ns around send/recv; guest_rx/guest_tx = guest ClockCycles)
  2. trace clock check: ftrace 'mono' timestamps vs CLOCK_MONOTONIC brackets around trace_marker writes
  3. CLI: python3 -m qrt_trust.sync_collect --port 7070 --n 200 --interval-ms 20 --run-id ID --out DIR
          [--trace-clock-check] [--contend N --pin-cpu C]
Raw evidence kept: sync_exchanges.jsonl (sync_marker objects), sync_raw.jsonl (reply bytes as received).
"""
from __future__ import annotations

import argparse
import json
import socket
import struct
import time
from pathlib import Path
from typing import Optional

from . import SCHEMA_VERSION as SV
from . import clock_sync as CS
from . import host_trace as HT
from .guest_normalize import sha256_file

MAGIC = 0x51525453
REQ, REP = struct.Struct("<IIQ"), struct.Struct("<IIQQQ")
MONO = getattr(time, "CLOCK_MONOTONIC", None)  # Linux capture only; None keeps offline analysis importable on Windows


# --- 1. exchanges --------------------------------------------------------------------------------
def collect_exchanges(host: str, port: int, n: int, interval_s: float, run_id: str, timeout: float = 3.0,
                      seq0: int = 0) -> tuple[list[dict], list[dict], int]:
    """-> (sync_marker objects, raw reply records, guest cycles_per_sec). Any protocol violation raises."""
    markers, raw = [], []
    cps = 0
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.settimeout(timeout)
        next_t = time.monotonic()
        for i in range(n):
            seq = seq0 + i
            req = REQ.pack(MAGIC, seq, 0)
            htx = time.clock_gettime_ns(MONO)                       # immediately before send
            s.sendall(req)
            buf = b""
            while len(buf) < REP.size:
                chunk = s.recv(REP.size - len(buf))
                if not chunk:
                    raise ConnectionError("guest closed the connection mid-exchange")
                buf += chunk
            hrx = time.clock_gettime_ns(MONO)                       # immediately after the reply was complete
            magic, rseq, cps, grx, gtx = REP.unpack(buf)
            if magic != MAGIC or rseq != seq:
                raise ValueError(f"protocol violation: magic={magic:#x} seq={rseq} expected {seq}")
            sid = f"{run_id}-s{seq:05d}"
            raw.append({"sync_id": sid, "seq": seq, "reply_hex": buf.hex(), "host_tx_ns": htx, "host_rx_ns": hrx})
            gts = lambda c: {"clock_domain": "GUEST_CLOCKCYCLES", "raw": {"value": c, "unit": "cycles"},   # noqa: E731
                             "ns": c * 1_000_000_000 // cps, "ns_state": "derived"}
            hts = lambda v: {"clock_domain": "HOST_MONOTONIC", "raw": {"value": v, "unit": "ns"}, "ns": v, "ns_state": "measured"}  # noqa: E731
            markers.append({"schema_version": SV, "run_id": run_id, "sync_id": sid, "seq": seq, "initiator": "host",
                            "channel": "tcp-hostfwd-qemu-user-net", "host_tx": hts(htx), "guest_rx": gts(grx),
                            "guest_tx": gts(gtx), "host_rx": hts(hrx),
                            "provenance": {"state": "measured", "source": "sync_collect <-> qrt_syncd", "tool": "qrt_syncd"}})
            next_t += interval_s
            time.sleep(max(0.0, next_t - time.monotonic()))
    return markers, raw, cps


# --- 2. trace clock check ---------------------------------------------------------------------------
def trace_clock_check(duration_marks: int = 40) -> dict:
    """Run a private ftrace instance (mono clock); write markers bracketed by CLOCK_MONOTONIC reads; compare."""
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="qrtclk"))
    sess = HT.TraceSession("qrt-clockcheck", tmp / "c.dat", ["sched:sched_switch"], 1024)
    sess.start()
    brackets = []
    try:
        fd = open(sess.instance_dir / "trace_marker", "w", buffering=1)
        for i in range(duration_marks):
            t0 = time.clock_gettime_ns(MONO)
            fd.write(f"qrt_clk {i}\n"); fd.flush()
            t1 = time.clock_gettime_ns(MONO)
            brackets.append((t0, t1))
            time.sleep(0.002)
        fd.close()
    finally:
        restore = sess.stop()
    ev, _ = HT.run_report(tmp / "c.dat")
    rx = HT._line_re("qrt-clockcheck")
    off_lo, off_hi, found = [], [], 0
    for line in ev.splitlines():
        m = rx.match(line)
        if not m or "qrt_clk" not in m["rest"]:
            continue
        i = int(m["rest"].split("qrt_clk")[1].split()[0])
        ts = HT._ns(m["s"], m["f"])
        t0, t1 = brackets[i]
        off_lo.append(ts - t0)     # >= 0 expected (marker stamped inside the write syscall)
        off_hi.append(t1 - ts)     # >= 0 expected
        found += 1
    ok = found == len(brackets) and min(off_lo) >= 0 and min(off_hi) >= 0
    return {"state": "consistent" if ok else ("inconsistent" if found else "unverified"), "markers_written": len(brackets),
            "markers_found": found, "trace_clock_in_effect": sess.clock_in_effect,
            "min_ts_minus_bracket_start_ns": min(off_lo) if off_lo else None,
            "min_bracket_end_minus_ts_ns": min(off_hi) if off_hi else None,
            "max_bracket_width_ns": max(b - a for a, b in brackets), "restore": restore,
            "meaning": "ftrace 'mono' timestamps fall inside CLOCK_MONOTONIC brackets: same clock domain" if ok else "NOT established"}


# --- 3. CLI -------------------------------------------------------------------------------------------------
def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="QRT-Trust clock sync collector")
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=7070)
    ap.add_argument("--n", type=int, default=200); ap.add_argument("--interval-ms", type=float, default=20.0)
    ap.add_argument("--run-id", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--trace-clock-check", action="store_true")
    ap.add_argument("--contend", type=int, default=0); ap.add_argument("--pin-cpu", type=int)
    a = ap.parse_args(argv)
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    clk = trace_clock_check() if a.trace_clock_check else None
    t0 = time.time()
    if a.contend:
        from .host_collect import Contention
        with Contention(a.pin_cpu, a.contend, a.n * a.interval_ms / 1000 + 5):
            markers, raw, cps = collect_exchanges(a.host, a.port, a.n, a.interval_ms / 1000, a.run_id)
    else:
        markers, raw, cps = collect_exchanges(a.host, a.port, a.n, a.interval_ms / 1000, a.run_id)
    (out / "sync_exchanges.jsonl").write_text("\n".join(json.dumps(m) for m in markers) + "\n", encoding="utf-8")
    (out / "sync_raw.jsonl").write_text("\n".join(json.dumps(r) for r in raw) + "\n", encoding="utf-8")
    al = CS.fit(markers, a.run_id, cps)
    (out / "alignment.json").write_text(json.dumps(al.record, indent=2) + "\n", encoding="utf-8")
    summary = {"run_id": a.run_id, "n": a.n, "interval_ms": a.interval_ms, "guest_cycles_per_sec": cps,
               "contenders": a.contend, "trace_clock_check": clk, "reliability": al.record["reliability"],
               "calibration": al.record["calibration"], "rate": al.record["rate"], "uncertainty": al.record["uncertainty"],
               "checks": al.record["checks"], "wall_s": time.time() - t0,
               "files": {n_: sha256_file(out / n_) for n_ in ("sync_exchanges.jsonl", "sync_raw.jsonl", "alignment.json")}}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"reliable": al.reliable, "reasons": al.record["reliability"]["reasons"],
                      "halfwidth_ns_max": al.record["uncertainty"]["halfwidth_ns_max"], "ppm": al.record["rate"]["ppm_vs_nominal"],
                      "min_rtt_ns": al.record["calibration"]["min_rtt_ns"], "trace_clock": clk and clk["state"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
