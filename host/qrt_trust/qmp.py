"""Minimal QMP client (stdlib). Every exchange is logged with host CLOCK_MONOTONIC send/receive boundaries.

Sections: 1. exchange log  2. client  3. helpers for vCPU / accelerator queries
"""
from __future__ import annotations

import json
import socket
import time
from typing import Any

MONO = getattr(time, "CLOCK_MONOTONIC", None)  # Linux capture only; None keeps offline analysis importable on Windows


class QMPError(Exception):
    pass


class QMP:
    def __init__(self, path: str, timeout: float = 5.0):
        self.path, self.timeout = path, timeout
        self.sock: socket.socket | None = None
        self.f = None
        self.greeting: dict = {}
        self.log: list[dict] = []          # raw evidence of every exchange
        self.events: list[dict] = []

    # --- 2. client -------------------------------------------------------------
    def __enter__(self) -> "QMP":
        self.connect()
        return self

    def __exit__(self, *a) -> None:
        self.close()

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)
        self.f = self.sock.makefile("rw", encoding="utf-8", newline="\n")
        line = self.f.readline()
        self.greeting = json.loads(line)
        if "QMP" not in self.greeting:
            raise QMPError(f"not a QMP greeting: {line[:80]!r}")
        self.execute("qmp_capabilities")      # capability negotiation (no optional caps requested)

    def close(self) -> None:
        for o in (self.f, self.sock):
            try:
                o and o.close()
            except OSError:
                pass

    def execute(self, cmd: str, args: dict | None = None) -> Any:
        assert self.f is not None
        req: dict = {"execute": cmd}
        if args:
            req["arguments"] = args
        t_send = time.clock_gettime_ns(MONO)
        self.f.write(json.dumps(req) + "\n")
        self.f.flush()
        while True:
            line = self.f.readline()
            if not line:
                raise QMPError("QMP connection closed (QEMU terminated?)")
            msg = json.loads(line)
            if "event" in msg:
                self.events.append(msg)
                continue
            t_recv = time.clock_gettime_ns(MONO)
            self.log.append({"cmd": cmd, "arguments": args, "t_send_mono_ns": t_send, "t_recv_mono_ns": t_recv,
                             "response": msg})
            if "error" in msg:
                raise QMPError(f"{cmd}: {msg['error']}")
            return msg["return"]


# --- 3. helpers ---------------------------------------------------------------------
def query_vcpus(q: QMP) -> list[dict]:
    """[{'cpu-index','thread-id',...}] via query-cpus-fast."""
    return q.execute("query-cpus-fast")


def query_accelerator(q: QMP) -> str:
    """'kvm' only if QEMU says KVM is enabled; otherwise 'unknown' (TCG is inferred from thread names later)."""
    k = q.execute("query-kvm")
    return "kvm" if k.get("enabled") else "unknown"
