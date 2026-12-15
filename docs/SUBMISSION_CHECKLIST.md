# Submission checklist: QNX Global Hackathon

**Deadline: 2026-12-15, 14:00 Eastern Time.** Category: Developer Tooling & Host Tools. Release candidate: v2.0.0rc1.

## 1. Official rules → state (rules read 2026-12-14)
| requirement | state | evidence / owner action |
|---|---|---|
| working project that targets QNX 8.0 (host tool category allowed) | done | host tool plus QNX target programs; codelab Part B run on QNX 8.0.0 x86_64 |
| public repo with an open-source licence shown in About | **owner** | MIT `LICENSE` committed locally; GitHub detects it only after the push |
| repo shows it genuinely builds and runs on QNX 8.0 | done | `target/*.c` (Neutrino APIs), `target/build.sh`, README "QNX integration", REPRODUCE.md |
| build/run instructions with QNX version, target, toolchain | done | REPRODUCE.md "Tested configuration": SDP 8.0, QEMU x86_64 + KVM, `qcc -Vgcc_ntox86_64` (gcc 12.2.0), mkqnximage command |
| text description of features | draft | docs/DEVPOST.md; owner confirms the start-date placeholder |
| evidence of QNX use, files named | done | DEVPOST "How we built it", README QNX integration table |
| video < 3 min, public on YouTube, project shown working on its platform | **owner** | docs/DEMO_SCRIPT.md (2:50); recording checklist in §4 |
| no third-party trademarks or copyrighted music in the video | **owner** | §4 |
| third-party SDK used under its licence | tree clean; **history pending** | QNX: no public benchmarks, source and general findings allowed. The current tree has no measurements; the GitHub history still does: run the history cleanup plan (LICENSE_COMPLIANCE.md) before or with the push |
| original work, newly created in the period | **owner** | repo starts 2026-12-13; confirm the start of work in DEVPOST |
| English | done | |
| free access for judges until the judging period ends | done | public repo, MIT, no paid dependency |
| bonus: codelab authored in the period, teaching a task on/for QNX 8.0 | done | docs/CODELAB.md Part B (build with qcc, plant a deadline bug, capture, qualify) |

## 2. Licence review of public material
| item | contains real QNX results? | state |
|---|---|---|
| docs/demo/index.html, docs/img/demo_synthetic.jpg | no: SYNTHETIC fixtures only; a test forbids m7/results/local content | ok to publish |
| README.md, DEVPOST.md, CODELAB.md, REPRODUCE.md, COMPARISON.md | no measured numbers in text written after the review | ok |
| DEMO_SCRIPT.md | real QNX shown building, booting and capturing; no real-run results on screen; verdicts on synthetic data only | ok |
| results/m0–m10, ui/reports/m7_*.html, V1 numbers in VALIDATION/EVALUATION/CODELAB | yes (published 2026-12-13) | **P2 + P4 done 2026-12-14**: removed from the current tree and docs, kept on disk; still in Git history before that commit (P3 not chosen); P1 permission request pending |
| results/m13+, m25 (codelab run), docs/private, judge --local output | yes | local only; gitignored; pre-push guard blocks them |

## 3. Screenshots (permitted)
- **The synthetic demo page:** the banner, conclusions rows, disagreement grid, isolation grid, and history. The banner must be in frame.
- **Terminal, build:** `bash target/build.sh` output and `file qrt_workload` (an x86-64 QNX ELF).
- **Terminal, target check:** `uname -a` on the guest, showing `QNX … 8.0.0 … x86_64`.
- **Terminal, judge:** `python3 -m qrt_trust judge` in a public clone, showing all checks passed with `recorded_evidence: false`, and the test summary line.
- **Not permitted:** anything from `results/`, `ui/reports/`, the `--local` judge page, or `docs/private`. No per-job timing tables from real runs.

## 4. Recording checklist
- [ ] Under 3:00 (the script times out at 2:50). The rules don't require judges to watch past 3:00.
- [ ] QNX visibly running: boot console or `uname -a`, the qcc build, and the capture in progress.
- [ ] No benchmark content: no output of a real run (no timings, counts, verdicts or tables). Real-QNX shots show only build, boot, `uname` and the capture in progress.
- [ ] Synthetic demo shown with its SYNTHETIC banner in frame.
- [ ] No music, or royalty-free music only. No third-party logos beyond plain mentions of QNX/QEMU.
- [ ] Upload to YouTube as **Public** (not unlisted) and paste the link into Devpost.

## 5. Completed vs future work
| completed and validated | future work (not claimed) |
|---|---|
| guest/host evidence correlation with clock bounds; per-job attribution and qualification; CI gate | naming the thread behind a guest-side delay |
| trust contracts with per-claim verdicts | aarch64 targets, multi-vCPU guests, TCG |
| external deadline witness (QNX message-passing service) | native Linux hosts (without WSL2/Hyper-V) |
| randomized 2×2 code × host isolation | running in front of other QNX timing gates |
| bounded evidence repair | third-party QNX workloads |
| Evidence Passport and adversarial suite | |
| judge command, synthetic demo, codelab Parts A+B | |

## 6. Owner actions, in order
1. Approve a history cleanup option (LICENSE_COMPLIANCE.md, "History cleanup plan"). QNX said no public benchmarks, so the old V1 evidence in GitHub history must go.
2. Push the cleaned `main` as the chosen option says (recreated repo, or force-push). The pre-push guard must pass.
3. GitHub → Settings → Pages: Deploy from a branch, `main`, folder `/docs`. Then open https://kartavya1905.github.io/qrt-trust/demo/.
4. GitHub → About:
   - **Description:** "Qualifies QNX 8.0 timing evidence measured under QEMU: a deadline miss is reported as a regression only when guest, host and clock evidence support it."
   - **Topics:** qnx, qnx-neutrino, real-time, rtos, qemu, kvm, timing-analysis, tracing, ftrace, performance-testing, ci, developer-tools.
   - Confirm the licence shows as MIT.
5. Record the video (§4) and upload it publicly.
6. Devpost: paste docs/DEVPOST.md (fill in the placeholders), choose the category, add the repo, video and codelab URLs, then submit before 14:00 ET on 2026-12-15.
7. Optional: push the tag `v2.0.0-rc1` (created locally).
