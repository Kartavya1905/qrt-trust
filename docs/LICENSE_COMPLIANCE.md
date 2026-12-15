# Licence compliance (QNX evaluation evidence)

Status 2026-12-13. Not legal advice; based on the public QNX Development Licence Agreement (Non-Commercial License
Class, v6, 2024-11) read by the developer's tooling. The agreement actually accepted for this SDP install should be
checked by the owner; the hackathon rules (Devpost) could not be retrieved automatically.

## Concern
- s4.6(i): the developer shall not "release, publish, and/or otherwise make available to any third party the results
  of any performance or functional evaluation of the Software without the prior written approval of BlackBerry".
- s10.1: "performance data, benchmark results" relating to the Software are BlackBerry Confidential Information.
- QRT-Trust measures QNX 8.0 timing under QEMU, so its real outputs are performance/functional evaluation results.

## Owner decision (2026-12-13)
Repository stays public for hackathon eligibility. Real QNX testing continues locally. No additional real QNX
benchmark results, kernel traces or functional-evaluation evidence are pushed. Superseded on 2026-12-14 by QNX's answer: no public
benchmarks at all (see below), so the evidence stays local permanently.
No force-push, history rewrite or deletion of existing evidence without the owner's approval.

## Audit of what is already public (origin/main, 2 commits, 290 files)
| Category | Paths | Count |
|---|---|---|
| Raw QNX kernel traces | results/m0/g.kev, results/m2/b.kev | 2 |
| Decoded kernel traces (traceprinter text) | results/m5/*/guest.txt.gz, results/m7/*/guest.txt.gz | 10 |
| Workload timing exports (per-job timestamps) | results/*/w.jsonl, results/m2/* | 15 |
| Host traces of the QNX VM (raw + derived) | results/m0/host.dat, results/m3/*/host.dat; results/m3-m7/**/host/* | 3 + 87 |
| Clock exchanges, attributions, verdicts, truth | results/m4-m7/**, results/m10 | remainder of results/ |
| HTML evidence reports (embedded measurements) | ui/reports/m7_app.html, ui/reports/m7_host.html | 2 |
| Timing numbers in prose | README.md, docs/VALIDATION.md (M0-M11), docs/EVALUATION.md, docs/DECISIONS.md, docs/DEVPOST.md | 5 files |
| QNX SDP files, headers, QNX binaries or images | none tracked (checked: no .kev other than above, no ELF, no BlackBerry/QNX copyright text) | 0 |

Own source code (target/*.c, host/qrt_trust/*, tests, schemas) is the developer's work and is not evaluation output.

## Safeguards now in place
1. `.gitignore`: results/m13 and later, docs/private/, *.kev, guest.txt(.gz) are never staged.
2. results/m13, m14, m14b were removed from the index (`git rm --cached`; files kept on disk); m15 was never staged.
3. M13-M15 numbers moved from docs/VALIDATION.md to docs/private/RESULTS_LOCAL.md (local only).
4. Publication guard: `githooks/pre-push` -> `tools/check_publication.py` blocks any push whose commits add or modify
   results/, ui/reports/, *.kev, guest.txt*, host.dat or docs/private/ (`git config core.hooksPath githooks`, set
   locally). Override `QRT_PUBLICATION_APPROVED=1` is for use only after written permission.
5. Tests needing real evidence skip when it is absent, so public CI runs on code + synthetic fixtures.
6. New public examples must be SYNTHETIC and labelled as such in file names and content.
7. M18 passports: `*.passport.json`, `*.public.json`, `*.qrtpkg.zip` are gitignored and blocked by the guard. A passport
   built from QNX evidence is `genuine_qnx` even if labelled synthetic; `passport package` refuses genuine evidence
   (exit 4) unless `QRT_PUBLICATION_APPROVED=1`, and never includes raw `.kev` traces. The public view withholds every
   measured or derived result and is marked NOT_CLEARED: redaction is a precaution, not a licence clearance.

## Known open item: unpushed local commits
Local commits 5c5b648 (M13) and 8f11ca2 (M14) still contain results/m13, results/m14, results/m14b and M13/M14 numbers
in docs. The guard therefore blocked pushing `main`. **Resolved 2026-12-13: owner chose L1.** The 13 unpushed commits
were replaced by one clean commit with an identical tree; the guard now passes. The old history is kept only in the
local branch `backup/pre-L1-squash` (never push it; delete it once no longer needed). Options were:
- L1 (recommended, local only, nothing public is rewritten): rebuild the unpushed commits without the evidence
  (e.g. `git reset --soft origin/main` then one clean commit), keeping all files on disk. Rewrites only local,
  never-published history.
- L2: keep local history as is and push only after written permission.

## Plan for previously published evidence (requires owner approval for every step)
- P1 Ask BlackBerry/QNX (hackathon organisers) for written approval covering the published results and the V2 results.
  If granted, record it here and stop.
- P2 If refused or not answered before submission: remove restricted files from the current tree in a normal commit
  (`git rm -r --cached` of the table above + .gitignore), replace them with labelled synthetic examples, and make tests
  and CI rely on synthetic fixtures. This hides nothing from history.
- P3 To remove them from history as well: `git filter-repo --invert-paths --path results/ --path ui/reports/` (+ prose
  edits), then force-push `main` and the tag `v1-baseline`. Consequences: rewritten SHAs, existing clones/forks keep the
  old data, GitHub caches may persist; GitHub support can purge cached views. Only after explicit approval.
- P4 Prose: replace concrete timing numbers in README/DEVPOST/VALIDATION with qualitative statements or synthetic examples.

## M20 note
The README no longer lists measured QNX numbers. The judge page is generated locally from evidence already in the
repository plus labelled synthetic fixtures; its output directory is gitignored and `--local` output is never to be
published.

## M21 audit (2026-12-14)
**Project licence.** `LICENSE` = MIT for original code and docs (copyright Kartavya1905). Compatible: no runtime
dependencies; tests use pytest (MIT); target C code only `#include`s QNX SDK headers, none are copied; no QNX
binaries, images, IFS or SDK files are tracked. The MIT grant does not extend to QNX SDK material or to QNX-generated
evidence (stated in README).

**Public surface (origin/main 580df34, 320 tracked files).**
| item | finding |
|---|---|
| results/m0-m10 (224 files: .kev traces, host traces, verdicts, evaluation) | genuine QNX evidence published 2026-12-13, before the licence review. Unresolved: P1-P3 below |
| ui/reports/m7_app.html, m7_host.html | generated from that evidence. Unresolved: same |
| docs/VALIDATION.md, EVALUATION.md, DEVPOST.md, CODELAB.md | quote V1 measured numbers. Unresolved: P4 |
| M13+ results, passports, packages, judge output | not tracked; none in pushed history (squash L1, guard passes) |
| README, DEMO_SCRIPT numbers | none measured; DEMO_SCRIPT values are the labelled synthetic fixture |
| releases, CI artifacts, GitHub Pages, screenshots | none exist (API 2026-12-14) |
| tags | `v1-baseline` is local only; remote has `main` only |

**Devpost rules (qnx.devpost.com/rules, read 2026-12-14).**
| requirement | state |
|---|---|
| deadline 2026-12-15 14:00 ET | open: submit before it |
| public repo with open-source licence detectable in About | LICENSE added locally; detection verified only after push |
| shows it genuinely builds/runs on QNX 8.0 | target/*.c (Neutrino APIs, qcc), build.sh, recorded m7 evidence. P2 removal would weaken this - keep in mind |
| build/run instructions: QNX version, target, toolchain | docs/REPRODUCE.md names SDP 8.0, QEMU/KVM x86_64, qcc gcc_ntox86_64; image creation and exact versions to add (M25) |
| category, text description, QNX evidence files named | docs/DEVPOST.md draft; owner submits |
| video < 3 min on public YouTube, showing it working | owner |
| third-party SDK used per its licence | **at risk** while restricted evidence is public without written approval (P1) |
| original work, newly created in period (2026-11-02 .. 12-15) | yes; history starts 2026-12-13 |
| codelab bonus: teaches a task on/for QNX 8.0 | docs/CODELAB.md exists; QNX hands-on task to add (M25) |

**Unresolved (owner decision; nothing removed, no history rewritten):** P1 written approval; otherwise P2 (remove from
tree, synthetic replacements) and optionally P3 (history rewrite + force-push); P4 prose. Real evidence stays on local
disk in every option.

## Owner decision 2026-12-14: P2 + P4, with P1 requested
- **P2 done (normal commit, no history rewrite).** `results/` (all milestones) and `ui/reports/` were removed from the index with `git rm -r --cached`. All files stay on the owner's disk. `.gitignore` now ignores both folders entirely.
- **Code changes for public clones without that evidence:**
  - `judge` falls back to the labelled SYNTHETIC checks and reports `recorded_evidence: false`.
  - Tests that need recorded runs skip.
  - Codelab Part A uses `judge --fixtures`.
  - Part B measures the learner's own tracing overhead.
- **P4 done.** Measured values and real-run outcomes were removed from public prose:
  - `docs/VALIDATION.md` is now a public summary; the full log is in `docs/private/VALIDATION_FULL.md`.
  - `docs/EVALUATION.md` and `docs/SUBMISSION.md` (V1) moved to `docs/private/`.
  - DECISIONS, V2_GAP_ANALYSIS and the codelab tamper example were reworded.
- **P3 not chosen.** Commits up to and including the M25 commit still contain the V1 evidence. Anyone can still read it from GitHub history. If BlackBerry refuses permission, the remaining step is P3, which needs a separate approval.
- **P1 answered 2026-12-14** (see below).

**Residual, disclosed.** Tests that need recorded runs skip in public clones, but their source still states the
expected behaviour of those runs (general findings, no measurements). Examples: a contended host run has far more runnable time than its baseline; a
host-contended run's failures are not qualified. Exact counts were removed from them. If permission is refused,
they can move to a local-only test file. P3 decides the history.

## QNX response and final audit (2026-12-14)
**Response (P1).** QNX's Director of Developer Ecosystem confirmed that public benchmarks are not permitted. QRT-Trust
may be submitted with its source code and general findings. Consequences:
- concrete measurements stay out of every public artefact;
- the history containing V1 evidence must be cleaned (plan below, owner approval required).

**Final audit of the public surface**
| surface | finding | state |
|---|---|---|
| current tree (HEAD) | no results/, ui/reports/, traces, exports, reports, benchmark tables or charts; numeric values in docs are design thresholds and parameters only | clean |
| README, DEVPOST, VALIDATION, REPRODUCE, CODELAB | statement that measurements are intentionally omitted; benchmarks reproducible internally | done |
| synthetic demo (docs/demo, docs/img/demo_synthetic.jpg) | invented values only; banner says not QNX measurements, not benchmarks, not representative of QNX performance | done |
| demo video script | no benchmark discussion and no real-run outputs on screen; verdicts shown on synthetic data only | done |
| tests | recorded-run tests skip; sources keep general expectations, no exact values | acceptable (general findings) |
| GitHub `main` (580df34) **history** | contains results/m0–m10, ui/reports/m7_*.html and V1 numbers in docs | **restricted: needs the history cleanup plan** |
| GitHub branches / tags / releases / Actions artifacts / Pages | `main` only; 0 tags, 0 releases, 0 artifacts; Pages not enabled; the workflow uploads nothing | clean |
| local branch `backup/pre-L1-squash`, tags `v1-baseline`, `v2.0.0-rc1` | contain or descend from the evidence history; never pushed | never push them |
| genuine evidence | copied outside the repository to `../qrt-trust-evidence-private/` (results, reports, private docs, full-history Git bundle, SHA-256 manifest); raw captures remain in WSL `/root/qrt` | preserved |

## History cleanup plan (P3); nothing here is executed without the owner's approval
The goal is a public repository whose every reachable and cached object is free of QNX measurements.
1. **Backup.** Already done: `../qrt-trust-evidence-private/qrt-trust-full-history.bundle` holds all branches and tags. Check it with `git bundle verify`.
2. **Rebuild history locally from the clean tree** (recommended; one root commit, no old blobs):
   ```
   git checkout --orphan clean-main && git add -A && git commit -m "QRT-Trust V2 (M0-M25): source, tests, docs; measurements omitted per QNX licensing"
   git branch -M clean-main main
   git tag -d v1-baseline && git tag -f -a v2.0.0-rc1 -m "QRT-Trust V2 RC1"
   git branch -D backup/pre-L1-squash
   git reflog expire --expire=now --all && git gc --prune=now
   ```
   Alternative: `git filter-repo --invert-paths --path results/ --path ui/reports/ --path docs/EVALUATION.md --path docs/SUBMISSION.md`. It keeps commit dates but leaves V1 numbers in older versions of VALIDATION/CODELAB/README, so it is not sufficient alone.
3. **Verify before publishing.**
   - `git log --all -- results ui/reports` must be empty.
   - `git grep` over `git rev-list --all` finds no measured values.
   - Tests and judge pass, and the pre-push guard passes.
4. **Replace the remote**, choosing one:
   - **(a) Recommended:** delete the GitHub repository and recreate `Kartavya1905/qrt-trust`, then push `main`. Unreferenced commits and cached views go with it. Currently 0 forks, 0 stars, 0 releases; check issues and PRs first. Afterwards set the description and topics again, and enable Pages.
   - **(b)** `git push --force origin main`, then ask GitHub Support to purge cached views and unreferenced objects. Old SHAs stay reachable by direct URL until GitHub's GC runs.
5. **Record** the date and the option used here. Clones made before the cleanup cannot be recalled; none are known (0 forks).

**Executed 2026-12-15 (owner chose step 2 + option 4a).**
- **Local rebuild:** history was rebuilt as one root commit. The backup branch, the `v1-baseline` tag, the stale remote-tracking refs and the reflog were removed, and unreachable objects were pruned. Before that, the full previous history was saved in the private bundle.
- **Remote (done 2026-12-15):** the owner deleted the GitHub repository and recreated it empty. The clean `main` (one commit) and tag `v2.0.0-rc1` were pushed the same day. Checked through the GitHub API: one branch, one commit, MIT licence detected, no restricted paths, and the old head commit no longer resolves. The previous history exists only in the private bundle.
