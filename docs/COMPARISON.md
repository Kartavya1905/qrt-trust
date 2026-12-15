# Comparison with related QNX tools

**Scope and method.** This page compares QRT-Trust with seven related projects. Each entry rests on that project's
own public README at the commit listed below (read 2026-12-14), plus public documentation for Eclipse Trace Compass.
- **Not executed:** none of these tools was run here, and there is no common experimental evaluation.
- **No ranking:** this page claims no head-to-head superiority in either direction.
- **"Not stated"** means "not stated in that README", not "the tool cannot do it". Documentation can lag the code.

| project | source read | what it is (its own words, condensed) |
|---|---|---|
| qgate | swiftbotlabs/qnx-qgate @98dc889 (2026-12-12) | real-time regression gate for QNX 8.0: kernel-trace checks (priority inversion, `MsgSend` chains) that stay exact under QEMU |
| Critical Instant | duongnq2798/critical-instant @724e286 (2026-12-04) | finds which thread broke a deadline in QNX 8.0 kernel traces: budget misses, root cause, CI `compare` gate, `/dev/instant` resource manager, AI investigator |
| FaultLab | vijay-v-bhoyar/qnx-faultlab @ebe0328 (2026-11-05) | service-failure drills: detects duplicate application after a lost reply and restart; offline evidence report |
| ipcbench | kbns2000/qnx-ipcbench @42a4a7a (2026-11-27) | measures `MsgSend`, pulse and timer cost on a QNX 8.0 target |
| ChronoQNX | Kidus1343/chronoqnx @365a336 (2026-11-19) | IPC and scheduling-jitter profiler: `/proc` thread inspection, live host dashboard, CI latency gate |
| QNXtainer Studio | boshyxd/QNXtainer-Studio @c991be4 (2025-03-31) | container management UI for QNX (cuHacking 6 winner); its README marks the native QNX backend "planned" |
| Eclipse Trace Compass | Trace Compass user guide; QNX IDE docs | general trace viewer; documented kernel analyses (incl. critical path) target Linux/LTTng traces. No documented QNX .kev import was found; QNX's own viewer is the IDE System Profiler |

## Different problems
Most of these tools answer **"what happened on the target, and did it get worse?"**:
- qgate and Critical Instant gate on kernel-trace facts;
- ChronoQNX and ipcbench measure latency;
- FaultLab checks restart semantics;
- Trace Compass and System Profiler visualise traces.

QRT-Trust answers an earlier question: **"when QNX runs under QEMU, does this evidence support the conclusion at all?"**
It is not a priority-inversion detector, an IPC benchmark or a trace viewer. It could sit in front of such a gate and
qualify its timing evidence. That integration does not exist yet.

## Capability matrix (as stated in each README)
✓ = stated; "–" = not stated in the README (not "absent").

| capability | QRT-Trust | qgate | Crit. Instant | FaultLab | ipcbench | ChronoQNX | QNXtainer |
|---|---|---|---|---|---|---|---|
| QNX kernel trace (.kev / traceprinter) analysis | ✓ | ✓ | ✓ | – | – | – (`/proc`) | – |
| CI verdict with exit codes | ✓ | ✓ | ✓ | ✓ | – | ✓ | – |
| "cannot evaluate" kept distinct from pass/fail | ✓ (UNSUPPORTED, exit 3) | ✓ (exit 2, "never a pass") | – | – | – | – | – |
| QEMU-specific handling | ✓ host vCPU tracing | ✓ `-icount` virtual time, causal checks | – (VirtualBox captures) | – | ✓ flags coarse emulator clock | – | – |
| **host-side trace of the vCPU threads (ftrace + KVM)** | ✓ | – | – | – | – | – | – |
| **guest↔host clock alignment with stated uncertainty** | ✓ | – | – | – | – | – | – |
| **independent external deadline witness** | ✓ | – | – | – | – | – | – |
| **randomized 2×2 code × host-load isolation** | ✓ | – | – | – | – | – | – |
| **bounded evidence repair (planned follow-up capture)** | ✓ | – | – | – | – | – | – |
| **adversarial mutation testing of the evidence itself** | ✓ | – | – | – | – | – | – |
| capture hashing / recomputation | ✓ passport | – | ✓ AI claims recomputed | ✓ SHA-256, "not authentication" | – | – | – |
| synthetic data labelled as such | ✓ | ✓ (test traces) | ✓ | ✓ | – | – | – |
| names the thread behind a delay (inversion, wait-for or preemption) | – | ✓ inversion, wait-for | ✓ "which thread" | – | – | ✓ inversion count | – |
| on-target live component | – | – | ✓ `/dev/instant` | ✓ owned services | ✓ | ✓ | – |
| real QNX traces in repo, judge check with no SDP | – (recorded, kept local for licence reasons; synthetic judge) | ✓ 10 traces | ✓ | ✓ | ✓ logs | – | – |

**Credit where ideas overlap:**
- qgate's exit 2 ("a missing thread or metric is never a pass") and our UNSUPPORTED/INCONCLUSIVE follow the same principle.
- FaultLab states, as our passport does, that a hash detects change but does not authenticate the producer.
- Critical Instant recomputes every AI claim with its engine, and our verifier recomputes every stored verdict.
- ipcbench's coarse-clock flag is a form of evidence qualification.

None of these ideas is claimed as ours alone.

## Where QRT-Trust is different (each item has code, tests and a validation record)
| emphasis | implementation | tests | validation |
|---|---|---|---|
| independent deadline witness (guest and external outcomes judged separately, each on its own clock) | `witness.py`, `target/qrt_witness.c` | tests/test_witness.py | VALIDATION.md M13; judge view 1 |
| observed outcome separated from supported conclusion (per-claim SUPPORTED / REFUTED / UNSUPPORTED) | `contract.py`, `qualify.py` | tests/test_contract.py (`removing_evidence_never_strengthens_a_claim`) | M16; judge conclusions panel |
| host and guest evidence correlation (vCPU identity, causality-bounded clocks, cross-layer checks) | `host_collect.py`, `host_trace.py`, `clock_sync.py`, `qualify.cross_layer` | test_host_trace.py, test_clock_sync.py, test_challenge.py | M3–M7, M17 |
| code–host interaction experiments (randomized 2×2) | `factorial.py` | tests/test_factorial.py | M14; judge view 2 |
| bounded evidence repair (parent never modified) | `repair.py` | tests/test_repair.py | M15; judge view 3 |
| adversarial evidence verification (17 mutators, invariants I1–I6) | `challenge.py` | tests/test_challenge.py | M17: 43 tested, 0 failed (M22 clean clone) |
| reproducibility (passport recomputation, deterministic demo, fresh-clone check) | `passport.py`, `judge.py` | test_passport.py, test_judge.py | M18, M22, M23 |

## What others do that QRT-Trust does not
- **Naming the delaying thread:** qgate detects priority inversion and wait-for chains, ChronoQNX counts inversions, and Critical Instant names the thread that broke a deadline. QRT-Trust attributes delay to guest scheduling, host or application, but does not name the delaying thread or analyse lock and IPC chains.
- **Critical Instant, ipcbench, ChronoQNX, FaultLab:** run a live component on the target. QRT-Trust's target code is a workload, a sync responder and a witness service, not a reusable on-target monitor.
- **qgate:** reports aarch64 QEMU runs and `-icount` deterministic time. QRT-Trust has run only x86_64 under QEMU/KVM, and depends on KVM host scheduling, which it measures rather than removes.
- **Scale of validation:** qgate reports 140 traced runs across planted bugs, and runs on unmodified rt-tests and upstream software. QRT-Trust's validation is smaller. In M19, its blind evaluation still wrongly blamed the application in 5 of 21 cases (results kept local).
- **Real-world programs:** QRT-Trust has been run only on its own workloads, not on third-party QNX software.
