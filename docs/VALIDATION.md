# Validation (public summary)

**Concrete measurements are intentionally omitted.** QNX confirmed on 2026-12-14 that public benchmarks of QNX are not permitted, and that QRT-Trust may be submitted with its source code and general findings. This repository therefore contains no QNX timing values, benchmark tables, charts, traces or evaluation reports. All benchmark tools, tests and reproduction instructions are included, so anyone with QNX SDP 8.0 can run the benchmarks internally ([docs/REPRODUCE.md](REPRODUCE.md), [codelab Part B](CODELAB.md)). Keep your outputs internal too.
The full validation log and the recorded evidence are kept privately by the author, outside this repository.
- **What this page records:** *what* was validated and how, plus results that are not QNX measurements: tests, synthetic fixtures, clean-install runs.
- **Your own measurements:** run the codelab (Part B) on your own QNX 8.0 target.

## How the tool was validated against real QNX 8.0 (outcomes withheld)
Outcomes of these real-QNX evaluations, including qualitative ones, are withheld, following QNX's guidance (2026-12-14) that public benchmarks are not permitted.

| milestone | what was checked on a real QNX 8.0 guest (QEMU 10.2.1, KVM, WSL2) |
|---|---|
| M0–M2 | SDP 8.0 install, `mkqnximage` image, kernel trace capture and decoding |
| M3–M5 | host ftrace of the vCPU thread, identified via QMP + `kvm_entry`; guest↔host clock exchanges; joint captures |
| M6–M7 | qualification on a controlled matrix: clean ×3, bare ×3, injected application delay, guest CPU hog, host contention; tracing-overhead study |
| M8–M10 | CLI gate exit codes; HTML reports; degradation study (evidence withheld or corrupted) |
| M13 | external witness on a QNX message-passing service with QMP pauses |
| M14 | randomized 2×2 code × host-load experiment |
| M15 | bounded repair: real follow-up captures for an evidence-less run and a host-contended run |
| M19 | blind comparison of timing-only, guest-only, V1 and V2 methods |
| M25 | codelab Part B run verbatim on QNX 8.0.0 |

## Tests and checks (not QNX measurements)
| check | result |
|---|---|
| full suite, author's checkout (with recorded evidence) | all pass (count in the M25 record) |
| full suite, public checkout (no recorded evidence) | 190 passed, 100 skipped (tests that need recorded runs skip rather than pass vacuously) |
| `python3 -m qrt_trust judge`, public checkout | 8/8 synthetic checks, exit 0 (author's checkout with recorded evidence: 10/10) |
| `judge --demo` (hosted page) | 8/8; byte-identical across runs; a test pins the committed page |
| adversarial suite, 17 mutators, invariants I1–I6 | run by the author on recorded runs (outcome local); the public judge runs two SYNTHETIC adversarial cases, both held |
| clean install (M22) | Linux root and non-root, Windows Python 3.12: judge passes; 3 portability defects fixed |
| synthetic fixtures (M20/M23) | witness: in-flight pauses guest PASS / external FAIL. Factorial: the code-effect interval contains the injected +400 µs (synthetic). Tamper: detected. Repair: INCONCLUSIVE without a VM |

## Defects found and fixed during validation (kept for honesty)
- **Clock check:** a strict check false-alarmed under host interference (found with real data).
- **Clock bound:** exact vertex enumeration replaced a slow numeric search, giving identical results.
- **M19 harness:** four first-run defects (missing v1 schemas, wrong witness key, V2 mapping, denominators); the first run is kept and disclosed.
- **Windows:** imports, evidence line endings and a test guard (M22).
- **Demo fixture:** it lacked a binary identity, and the tool correctly refused decisive claims (M23).
