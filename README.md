# QRT-Trust

**Problem:** a deadline miss measured on QNX 8.0 under QEMU may come from the code, from the host pausing the
virtual CPU, or from broken evidence, and a plain timing gate cannot tell these apart.

[Quick start](#judge-it-in-one-command) · [Live demo](#live-demo-synthetic-data) · [Architecture](#architecture) ·
[QNX integration](#qnx-integration) · [Codelab](docs/CODELAB.md) · [Limitations](#limitations) ·
[Reproduce on QNX](docs/REPRODUCE.md)

**Evidence qualification for QNX 8.0 timing results measured under QEMU.** Before a deadline miss is reported as an application regression, QRT-Trust checks what the recorded evidence can actually support.

A deadline result from a virtualized QNX guest can be wrong for reasons unrelated to the code under test. The host may have descheduled the vCPU, the guest and host clocks can't be compared exactly, the trace may have lost events, or the evidence may not belong to this run. QRT-Trust:
- observes the guest and the host independently;
- aligns their clocks with an explicit uncertainty bound;
- states, for each claim separately, whether the evidence SUPPORTS it, REFUTES it or leaves it UNSUPPORTED.

It is deterministic: no LLM and no learned model. It never turns an observed FAIL into a PASS, and missing evidence never raises confidence. Every result says that virtualized evidence is not hardware certification.


## Judge it in one command
```
cd host && PYTHONPATH=. python3 -m qrt_trust judge          # ~10 s, writes ../judge_out/judge.html, exit 0 when all checks pass
```
In a public clone it runs on deterministic fixtures labelled **SYNTHETIC**, because recorded QNX evidence is not published (see [Results and licensing](#results-and-licensing)). The same views and analysis code then run on your own captures. Nothing in it needs QNX, QEMU or root. The page has four parts:
1. **Supported vs unsupported conclusions:** per-claim verdicts under a trust contract.
2. **Deadline disagreement:** guest and external deadline outcomes shown separately.
3. **Four-way regression isolation:** a 2×2 design separating code from host load.
4. **Evidence repair and verification history:** recomputation, tamper detection, adversarial cases and a repair plan. Earlier findings are kept, never deleted.

Tests: `python3 -m pytest -q -p no:cacheprovider tests` (Ubuntu/WSL, python3 and pytest; live-tracing tests skip without root and tracefs).
Platforms: the judge and all offline analysis run on Linux and on Windows (Python 3.10+, no dependencies). Live capture
(QEMU control, host tracing, repair execution) and its tests need Linux/WSL.

## Live demo (synthetic data)
**https://kartavya1905.github.io/qrt-trust/demo/**: an interactive, guided walkthrough of all three views, built only from
generated fixtures that are labelled SYNTHETIC on every section. It contains no QNX measurements. You can also open
[docs/demo/index.html](docs/demo/index.html) locally, or regenerate it with
`cd host && PYTHONPATH=. python3 -m qrt_trust judge --demo --out ../docs/demo`. A test fails if the committed page
differs from the generator's output.

![Synthetic demo: conclusions change only as evidence is added](docs/img/demo_synthetic.jpg)

## Architecture
```mermaid
flowchart LR
  W[QNX workload / witness service<br/>target/*.c] -->|export, kernel trace| G[guest_normalize]
  Q[QEMU vCPU threads] -->|ftrace sched + kvm, QMP identity| H[host_collect]
  S[qrt_syncd exchanges] --> C[clock_sync<br/>causality bounds]
  G & H & C --> X[correlate + cross-layer checks] --> A[attribute] --> QU[qualify]
  QU --> K[contract: per-claim verdicts]
  WI[witness: external deadline] --> K
  F[factorial 2x2: code vs host] --> K
  QU --> RP[repair: bounded follow-up runs]
  K & RP --> P[passport: hashes + independent recomputation]
  P --> J[judge views / report / CI exit code]
```
Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## QNX integration
| QNX 8.0 part | where | used for |
|---|---|---|
| `ClockCycles()`, `SYSPAGE_ENTRY(qtime)->cycles_per_sec` | target/qrt_workload.c, qrt_syncd.c, qrt_witness.c | guest timestamps and their rate |
| `ThreadCtl(_NTO_TCTL_RUNMASK)`, `SCHED_FIFO` priority | target/qrt_workload.c | a pinned, real-time periodic workload |
| `TraceEvent(_NTO_TRACE_INSERTSUSEREVENT)` user markers | target/qrt_workload.c | job boundaries inside the kernel trace |
| native message passing: `ChannelCreate`, `ConnectAttach`, `MsgSend`/`MsgReceive`/`MsgReply` | target/qrt_witness.c | the request/response service whose deadline the external witness checks |
| `tracelogger` / `traceprinter` kernel trace (.kev) | experiments/capture_one.sh, host/qrt_trust/guest_normalize.py | guest scheduling states (RUNNING/READY/blocked) per thread |
| `qcc -Vgcc_ntox86_64`, SDP 8.0, QEMU x86_64 image | target/build.sh, docs/REPRODUCE.md | building and running the target programs |

The host side (Linux or WSL2) runs QEMU/KVM, traces the vCPU threads with ftrace, and identifies them through QMP.

## What is different
Most timing gates compare numbers. Trace viewers show events but leave the verdict to a person. QRT-Trust combines familiar techniques (kernel tracing, ftrace, causality-bounded clock alignment, factorial designs, contracts, hashing) into one rule: **a conclusion is reported only as strongly as the weakest evidence it depends on.** None of these techniques is claimed to be new on its own.

What it adds is the evidence layer underneath a timing verdict when QNX runs under QEMU:
- an independent external deadline witness;
- observed outcomes kept apart from supported conclusions;
- host vCPU traces correlated with the guest kernel trace through causality-bounded clocks;
- randomized code × host-load experiments;
- bounded evidence repair;
- adversarial tests of the evidence itself.

[docs/COMPARISON.md](docs/COMPARISON.md) compares it with qgate, Critical Instant, FaultLab, ipcbench, ChronoQNX,
QNXtainer and Eclipse Trace Compass, using their public READMEs. Overlapping ideas are credited, and what they do that
QRT-Trust does not is listed. No tool was run head to head, so no superiority is claimed. The M19 comparison used our
own implementations of a timing-only gate and a guest-only classifier, not third-party tools.

## Verified feature inventory
| feature | module | verified by |
|---|---|---|
| guest kernel-trace + export normalization, marker clock relation, identity | `guest_normalize` | tests/test_guest_normalize.py |
| host vCPU thread identity (QMP + kvm_entry), RUNNING/RUNNABLE intervals, loss detection | `host_collect`, `host_trace` | tests/test_host_trace.py |
| guest↔host clock alignment with exact causality bounds | `clock_sync` | tests/test_clock_sync.py, tests/test_challenge.py |
| per-job attribution with bounds, qualification, CI gate | `attribute`, `qualify`, `cli` | tests/test_attribute.py, tests/test_qualify.py, tests/test_cli.py |
| independent external deadline witness (guest vs host clocks) | `witness`, `target/qrt_witness.c` | tests/test_witness.py |
| 2×2 regression isolation (code × host load) | `factorial` | tests/test_factorial.py |
| bounded evidence repair, parent never modified | `repair` | tests/test_repair.py |
| trust contracts, per-claim verdicts, CI exit codes | `contract` | tests/test_contract.py |
| adversarial evidence challenge suite, cross-layer checks | `challenge`, `qualify.cross_layer` | tests/test_challenge.py |
| Evidence Passport V2, recomputing verifier, licence-aware mode | `passport` | tests/test_passport.py |
| blind comparative evaluation (4 methods) | `m19` | tests/test_m19.py |
| judge views + one-command verification | `judge` | tests/test_judge.py |
| publication guard (pre-push) | `tools/check_publication.py` | tests/test_publication.py |

## Results and licensing
**Concrete measurements are intentionally omitted.** QNX confirmed on 2026-12-14 that public benchmarks of QNX are not permitted, and that QRT-Trust may be submitted with its source code and general findings. This repository therefore contains no QNX timing values, benchmark tables, charts, traces or evaluation reports. All benchmark tools, tests and reproduction instructions are included, so anyone with QNX SDP 8.0 can run the benchmarks internally ([docs/REPRODUCE.md](docs/REPRODUCE.md), [codelab Part B](docs/CODELAB.md)). Keep your outputs internal too.

QNX evaluation results are restricted. The QNX licence (s4.6(i)) restricts publishing performance or functional evaluation results without BlackBerry's prior written approval.
- All recorded QNX evidence (kernel traces, host traces, timing exports, verdicts, reports) and all measured values are kept **local**, following QNX's guidance that public benchmarks are not permitted. They were removed on 2026-12-14, and on 2026-12-15 the repository was recreated with a clean history that never contained them; see [docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md).
- Public examples, tests, CI and the judge use labelled SYNTHETIC fixtures. Tests that need recorded runs skip when the runs are absent.
- [docs/VALIDATION.md](docs/VALIDATION.md) lists what was validated on real QNX 8.0 without stating outcomes. The [codelab](docs/CODELAB.md) Part B produces your own.

## License
Original QRT-Trust code and documentation: [MIT](LICENSE). Not covered by it: the QNX SDP 8.0 SDK, headers, toolchain
and images (BlackBerry/QNX licence; obtain them yourself), and QNX-generated measurement evidence (not published;
restricted by the QNX licence, see
[docs/LICENSE_COMPLIANCE.md](docs/LICENSE_COMPLIANCE.md)). No QNX SDK files are redistributed here.

## Limitations
- Virtualized (QEMU/KVM) evidence only.
- WSL2/Hyper-V sits under the Linux host and is invisible to it.
- Clock bounds are empirical and rest on stated assumptions.
- Guest tracing perturbs the guest; overhead was shown acceptable only for the tested workload.
- Host RUNNING does not mean the vCPU is executing guest code.
- Overlap is not causation.
- Results come from one machine and one workload family.
- Hash agreement shows file consistency, not authenticity.

## Learn and reproduce
- [docs/CODELAB.md](docs/CODELAB.md): a 15-minute guided walk through the tool, with no QNX needed.
- [docs/REPRODUCE.md](docs/REPRODUCE.md): genuine QNX capture commands. These are separate from judge verification and need QNX SDP 8.0, QEMU and trace-cmd.
- [docs/DEMO_SCRIPT.md](docs/DEMO_SCRIPT.md): a demo under three minutes.

Zero cost: only free tools are used (QNX non-commercial SDP, QEMU, trace-cmd, the Python standard library).
