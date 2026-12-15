# Demo video script (target 2 min 45 s; the rules require < 3 min)

**Licensing.** QNX does not permit public QNX benchmarks. This video therefore shows the project *working* on
QNX 8.0 (build, boot, capture), with **no output of a real run**: no timings, counts, verdicts or tables. All results
on screen come from the labelled SYNTHETIC demo. Check every frame against the recording checklist in
SUBMISSION_CHECKLIST.md §4 before uploading.

| time | on screen | say (approx.) |
|---|---|---|
| 0:00–0:15 | README title and problem statement | "A deadline miss in QNX under QEMU might be your code, the host pausing the virtual CPU, or broken evidence. A timing gate can't tell which. QRT-Trust checks what the evidence supports before anything is called a regression." |
| 0:15–0:45 | terminal: `. ~/qnx800/qnxsdp-env.sh; bash target/build.sh /tmp/cl`; QEMU console with QNX booted; `ssh -p 2222 root@127.0.0.1 uname -a` showing `QNX … 8.0.0 … x86_64` | "QRT-Trust runs against a real QNX 8.0 target in QEMU with KVM. The workload is built with qcc: a SCHED_FIFO periodic task that timestamps jobs with ClockCycles and writes kernel-trace markers." |
| 0:45–1:10 | terminal: `capture_one.sh` running. Show only its command line and progress: tracelogger started in the guest, ftrace on the host vCPU threads, clock-sync exchanges. Cut before any result is printed. | "One capture records three layers together: the QNX kernel trace, the host's view of the virtual CPU threads, and clock exchanges that align them with a stated bound. We don't publish QNX measurements, so results here come from the synthetic demo. The codelab lets you produce your own." |
| 1:10–1:45 | live demo page (SYNTHETIC banner visible): guided tour steps 1–2, the conclusions rows, the disagreement grid | "Synthetic data, invented for illustration. A timing export alone supports nothing. The same contract changes its answer only as evidence is added. An external witness catches requests that a VM pause made late, which the guest cannot see." |
| 1:45–2:10 | demo steps 3–4: the 2×2 isolation grid, then the repair plan | "A randomized 2×2 design separates a code change from host load. When evidence is missing, the tool plans the follow-up capture instead of guessing." |
| 2:10–2:35 | demo step 5: tamper detected, adversarial cases held; then terminal `python3 -m qrt_trust judge` → all checks pass | "Every stored result is recomputed from raw evidence. Edit one, and verification fails while the earlier result stays on record. Forged evidence can only lose confidence. Judges can check this with one command." |
| 2:35–2:45 | README "Results and licensing" statement, then links (codelab, repository) | "Measurements are intentionally omitted to comply with QNX licensing. The tools, tests and codelab are all here, so you can run the benchmarks on your own QNX 8.0 target." |

**Recording notes:**
- Record the capture segment on a throwaway run, and stop the recording before the capture prints its summary.
- Keep terminal font large.
- Use no music, or royalty-free music only. Show no third-party logos.
- Do not show `results/`, `/root/qrt/`, the local judge (`--local`), `ui/reports/`, `docs/private`, or `qrt-trust-evidence-private`.
