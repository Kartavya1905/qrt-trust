# V2 gap analysis (M12, 2026-12-13)

Baseline preserved: git tag `v1-baseline` (commit 464a1e7, = origin/main). Test run: `python3 -m pytest -q -p no:cacheprovider -rs tests` in Ubuntu WSL2 as root -> **189 passed, 0 skipped** (9 min 09 s). GitHub Actions CI on the same commit: success (live tracing tests skip there).

## Evidence provenance
- Real QNX 8.0 executions (QEMU 10.2.1/KVM, 1 vCPU pinned to host CPU 4, Ubuntu 26.04 under WSL2): results/m2, m3, m4, m5, m7. Derived: m6, m10 (offline re-analysis of m7).
- Synthetic: only tests/fixtures.py and generated test data; M10 degradations are synthetic perturbations of real evidence and labelled so.
- Ground-truth labels (truth.json) are read only by `experiment truth` / `evaluate`; attribute/qualify/correlate/report never read them (grep-checked).
- Host layer actually observed: the WSL2 Linux kernel scheduler (where QEMU vCPU threads run). The Hyper-V layer that schedules WSL2's own vCPUs is NOT observed; stated as a limitation since M3. Results never claim bare-metal behaviour.

## Original milestones
| M | Capability | Status |
|---|---|---|
| M0 | environment feasibility | IMPLEMENTED AND VERIFIED (real) |
| M1 | repo, 11 schemas, own validator, invariants | IMPLEMENTED AND VERIFIED |
| M2 | QNX periodic workload + kernel trace normalization | IMPLEMENTED AND VERIFIED (real) |
| M3 | host vCPU collector, QMP thread mapping | IMPLEMENTED AND VERIFIED (real; WSL2 kernel only) |
| M4 | clock alignment with causality bounds | IMPLEMENTED AND VERIFIED (real; bound kept local) |
| M5 | correlation + deterministic attribution | IMPLEMENTED AND VERIFIED (real; accuracy via M7 truth) |
| M6 | qualification (6 tri-state evidence items) | IMPLEMENTED AND VERIFIED |
| M7 | controlled experiments + overhead | PARTIALLY IMPLEMENTED: real, but 1 run per fault scenario, fixed order, no combined app+host scenario, no binary hash |
| M8 | CLI gate + CI | IMPLEMENTED AND VERIFIED; `validate` is schema/invariant only, no recomputation |
| M9 | offline HTML report | IMPLEMENTED AND VERIFIED (rendered, no console errors) |
| M10 | evidence-degradation evaluation | IMPLEMENTED AND VERIFIED (7 degradations, naive baseline only) |
| M11 | submission readiness | PARTIALLY IMPLEMENTED: no architecture diagram, demo video and licence review not done |

## Defects (not missing features)
1. **CRITICAL - licence (user decision):** the public repo held raw QNX kernel traces (removed from the tree 2026-12-14, D38) (results/m0/g.kev, m2/b.kev), traceprinter text (results/*/guest.txt.gz) and published timing numbers. The QNX licence / hackathon terms on publishing benchmark results and trace output were never reviewed; the licence text is not stored locally (/root/.qnx/license holds only the key).
2. Workload binary identity not recorded (export header has parameters, not a sha256 of qrt_workload); configuration fingerprint covers analysis policy only.
3. Gate semantics: `gate` returns REGRESSION for any qualified deadline miss, with no baseline comparison. A clean run with one natural miss would return REGRESSION: a true observed FAIL, but a deadline violation, not evidence of a code regression.
4. run_matrix.sh executes scenarios in a fixed order (only bare/clean alternate); n=1 run per fault scenario, so no between-run variation exists for app/host/guest.
5. Persistent state stale: PROJECT_STATE "Next: M5"; AGENTS process (auto-advance) conflicts with the V2 instruction (approval between milestones). Fixed in this milestone.

## Pending V2 capabilities (all MISSING unless noted)
- M13 external witness: DONE (2026-12-13) - target/qrt_witness.c, host/qrt_trust/witness.py, results/m13; host vCPU trace not captured during witness runs (QMP socket single-client), guest kernel trace not captured.
- M14 2x2 factorial: DONE (2026-12-13) - host/qrt_trust/factorial.py, experiments/run_factorial.sh, two real experiments (outcomes local only). Raw host_events/host_report/guest copies kept only in /root/qrt; intervals gzipped.
- M15 evidence-repair planner: DONE (2026-12-13) - host/qrt_trust/repair.py, experiments/capture_one.sh, results/m15. Auto-executes recapture/recalibration/controlled-host only; overhead study, binary comparison, isolation and witness are planned with prerequisites but not auto-run.
- M16 trust contracts: DONE (2026-12-13) - host/qrt_trust/contract.py, contracts/, CLI `contract`, report --claims. Engine policies (attribution thresholds) remain code constants; the contract governs claim acceptance.
- M17 adversarial suite: DONE (17 seeded mutations + tamper/binary/witness cases; 7 real violations found and fixed).
- M18 passport + independent verifier: DONE (passport V2, recomputing verifier, licence-aware public view, guarded package).
- M19 comparative evaluation: DONE (4 methods, 29 blinded cases incl. 7 new real captures; results local-only).
- M20 judge views: DONE (3 views + conclusion panel, one-command judge, README/codelab/reproduce/demo).
