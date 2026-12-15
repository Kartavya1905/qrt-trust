# Devpost submission draft: QRT-Trust

Paste each section into the matching Devpost field. Measured QNX results are deliberately left out: the QNX licence
(s4.6(i)) needs BlackBerry's written approval before evaluation results are published (see LICENSE_COMPLIANCE.md).
Everything below is either a capability backed by code and tests, or comes from the labelled synthetic demo.

**Project name:** QRT-Trust
**Category:** Developer Tooling & Host Tools
**Tagline (≤ 200 chars):** Before CI blames your code for a QNX deadline miss under QEMU, QRT-Trust checks whether the
guest, host and clock evidence actually supports that conclusion.

**Links**
- Repository: https://github.com/Kartavya1905/qrt-trust (MIT licence)
- Live demo (synthetic data): https://kartavya1905.github.io/qrt-trust/demo/
- Codelab (Best Codelab/Tutorial field): https://github.com/Kartavya1905/qrt-trust/blob/main/docs/CODELAB.md
- Video: <YouTube link>

## Inspiration
Teams increasingly test QNX software in QEMU, in CI, on shared machines. A deadline miss in that setting might be the
code, the QNX scheduler, the Linux host descheduling the virtual CPU, or evidence that is incomplete, misaligned or not
from this run at all. A timing gate that blames the code for host noise wastes engineering time. A gate that waves real
slowness through is worse.

## What it does
QRT-Trust is an evidence qualification engine for QNX 8.0 timing results measured under QEMU. It answers a question
that comes before "did it get slower?": **does the evidence support any conclusion at all?**
- **Observes both layers independently.** It reads the QNX kernel trace and the workload's own export inside the guest, and an ftrace of the QEMU vCPU threads on the host. The vCPU thread's identity is verified through QMP and `kvm_entry` events.
- **Aligns the two clocks with a stated uncertainty.** It uses causality bounds from timestamped exchanges, and refuses to correlate when the alignment is unreliable.
- **Gives every job three separate answers:** the observed outcome, which is never changed; an attribution with lower and upper bounds (application, guest scheduling, host, unknown); and a qualification.
- **Judges each claim against a trust contract.** Internal deadline compliance, external deadline compliance, application regression, host interference and mixed interference each get SUPPORTED, REFUTED or UNSUPPORTED. CI exits 0, 1 or 3. An observed failure never becomes compliance, and missing evidence never raises confidence.
- **Independent deadline witness.** A host-side timer measures a QNX message-passing service from outside the VM, so a request the guest thinks was on time, but which the VM pause made late, is caught.
- **Code vs host isolation.** A randomized 2×2 experiment (baseline/candidate code × quiet/contended host) separates a code effect from host load, with confidence intervals.
- **Bounded evidence repair.** When evidence is missing, it plans the smallest follow-up capture. It never rewrites the original run, and keeps earlier findings.
- **Verification you can rerun.** An Evidence Passport recomputes every verdict from raw evidence, and an adversarial suite (17 mutators: forged traces, stale identities, clock steps) checks that tampering can only lose confidence, never gain it.

It is deterministic: no LLM and no learned model.

## How we built it (and how it uses QNX)
- **QNX 8.0 target code** (`target/`, built with `qcc -Vgcc_ntox86_64`):
  - a pinned `SCHED_FIFO` periodic workload using `ClockCycles()`, `SYSPAGE_ENTRY(qtime)->cycles_per_sec`, `ThreadCtl(_NTO_TCTL_RUNMASK)` and `TraceEvent()` user markers;
  - a clock-sync responder;
  - a request/response service built on native message passing (`ChannelCreate`, `ConnectAttach`, `MsgSend`/`MsgReceive`/`MsgReply`) for the external witness.
- **QNX kernel trace:** captured with `tracelogger`, decoded with `traceprinter`, and reconstructed into per-thread RUNNING/READY/blocked intervals (`host/qrt_trust/guest_normalize.py`).
- **Target:** QNX 8.0.0 x86_64 image from `mkqnximage`, run in QEMU with KVM on Ubuntu/WSL2.
- **Host tools:** Python standard library only. Uses QMP, trace-cmd/ftrace, JSON schemas with provenance, and static HTML/SVG reports. Free tools only.

## Challenges we ran into
- Host trace thread ids differ from QMP's ids on every boot. The vCPU thread is now matched by name plus `kvm_entry` events.
- The one-way delays of the clock exchanges are unknown, so the clock bounds had to be honest. An exact vertex-enumeration bound replaced a numeric search, which also made analysis much faster.
- A strict clock check raised false alarms under host interference. Real data exposed this and it was fixed.
- A blind comparison of our own baselines exposed defects in the first evaluation harness. They were fixed and disclosed rather than hidden.
- Licensing: the QNX licence restricts publishing evaluation results, so real results are kept local, a pre-push guard blocks them, and the public demo uses labelled synthetic data.

## Accomplishments we're proud of
- **One command for judges** (`python3 -m qrt_trust judge`): recomputed checks on labelled synthetic evidence, which pass from a fresh clone on Linux and on Windows.
- **Tested:** about 290 automated tests, an adversarial suite with invariants (an observed FAIL never becomes PASS, and removing evidence never adds a qualified job), and a codelab verified end to end on a real QNX 8.0 target.
- **Honest negatives kept:** failed and inconclusive runs, and a comparison where our own method was still wrong in some cases, are recorded, not deleted.

## What we learned
Most of the work in timing analysis under virtualization is deciding what *not* to conclude. Keeping the observed
outcome, the attribution and the qualification as separate answers made the tool both stricter and easier to trust.

## What's next
- Name the thread behind a guest-side delay.
- Native Linux hosts without WSL2, aarch64 targets, and multi-vCPU guests.
- Integration in front of existing QNX timing gates, to qualify their evidence before they decide.

## Significant work during the submission period
The repository was first published during the submission period on 2026-12-13. On 2026-12-15 it was recreated with
a single commit, to remove QNX measurements from its Git history after QNX confirmed that public benchmarks are not
permitted. The milestone-by-milestone development history (M0–M25, 2026-12-13 to 2026-12-15) is kept privately and
can be shown to the organisers on request.
**<OWNER: confirm when work on QRT-Trust started, and state that it was written for this hackathon within
2026-11-02 .. 2026-12-15.>**

## Built with
QNX SDP 8.0 · qcc · QNX Neutrino kernel tracing · QEMU · KVM · Linux ftrace / trace-cmd · QMP · Python · HTML/SVG

## Licensing note
**Concrete measurements are intentionally omitted.** QNX confirmed on 2026-12-14 that public benchmarks of QNX are not permitted, and that QRT-Trust may be submitted with its source code and general findings. This repository therefore contains no QNX timing values, benchmark tables, charts, traces or evaluation reports. All benchmark tools, tests and reproduction instructions are included, so anyone with QNX SDP 8.0 can run the benchmarks internally ([https://github.com/Kartavya1905/qrt-trust/blob/main/docs/REPRODUCE.md](https://github.com/Kartavya1905/qrt-trust/blob/main/docs/REPRODUCE.md), [codelab Part B](https://github.com/Kartavya1905/qrt-trust/blob/main/docs/CODELAB.md)). Keep your outputs internal too.

## Limitations (also in the README)
- Virtualized evidence only, never bare-metal certification.
- The WSL2/Hyper-V layer is not observed.
- Clock bounds are empirical.
- One machine and one workload family.
- Tracing overhead was shown acceptable only for the tested configuration.
