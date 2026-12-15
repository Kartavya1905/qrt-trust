"""Stable module interfaces (signatures only; implementations arrive in later milestones).

Sections: 1. acquisition  2. normalization  3. alignment  4. correlation  5. qualification  6. reporting
Every stage consumes/produces dicts that validate against schemas/*.schema.json.
Raw evidence files are inputs only; no stage may modify them.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, Protocol


class GuestAcquirer(Protocol):                    # M2
    def capture(self, run_dir: Path) -> list[Path]: ...


class HostAcquirer(Protocol):                     # M3
    def capture(self, run_dir: Path) -> list[Path]: ...


class Normalizer(Protocol):                       # M2/M3: raw file -> events
    def events(self, raw_file: Path, run_id: str) -> Iterable[dict]: ...   # guest_event | host_event


class ClockAligner(Protocol):                     # M4
    def fit(self, sync_markers: list[dict]) -> dict: ...                   # transform + uncertainty, or reliable=False


class Correlator(Protocol):                       # M5: -> interval + attribution_result per job
    def attribute(self, measurement: dict, guest: list[dict], host: list[dict], alignment: dict) -> dict: ...


class Qualifier(Protocol):                        # M6: -> qualification_verdict
    def qualify(self, measurement: dict, attribution: dict, completeness: dict, config: dict) -> dict: ...


class Reporter(Protocol):                         # M8/M9
    def write(self, run_dir: Path, verdicts: list[dict]) -> Path: ...
