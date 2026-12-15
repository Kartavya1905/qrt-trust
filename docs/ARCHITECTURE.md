# Architecture
Pipeline: QNX workload+markers -> QNX kernel trace -> guest normalize | Linux host sched trace + QMP vCPU map -> host normalize
-> clock align (host=a*guest+b, with uncertainty) -> interval correlation -> deterministic attribution -> qualification -> report -> CLI/UI.
Raw evidence kept separate from derived. Integer-ns normalized timestamps; original ts/units preserved.

## M1 interfaces
Layout: target/ (QNX C), host/qrt_trust/ (python pkg), schemas/, experiments/, tests/, ui/, results/, docs/.
Stage protocols in `host/qrt_trust/interfaces.py`: GuestAcquirer, HostAcquirer, Normalizer, ClockAligner, Correlator, Qualifier, Reporter. All data crossing stages is a dict valid against `schemas/`. Raw evidence is read-only input.
Invariants: see docs/SCHEMAS.md. Run tests: `(in Ubuntu) cd <repo> && python3 -m pytest -q -p no:cacheprovider tests` (pytest only installed in Ubuntu).

## Final module map (M11)
Acquisition: `target/qrt_workload.c`, `target/qrt_syncd.c` (QNX); `qmp.py`, `host_trace.py`, `host_collect.py`, `sync_collect.py` (host).
Normalization: `guest_normalize.py` (guest), `host_trace.py` (host intervals). Alignment: `clock_sync.py` (causality feasible region, empirical bounds, reliability gate).
Correlation: `correlate.py` (job windows placed on host timeline as certain/possible overlap). Decision: `attribute.py` (ordered deterministic rules), `qualify.py` (six-item evidence basis -> qualification).
Delivery: `cli.py` (gate exit codes), `report.py` (offline HTML), `experiment.py` + `evaluate.py` (controlled experiments, ground truth, degradation study). Schemas in `schemas/` (qrt-trust/1.0), own validator in `schema.py`, invariants in `invariants.py`.
Data flow rule: raw -> normalized (schema-valid, provenance with hashes) -> derived (bounds, never point verdicts); each stage can only lower confidence.
