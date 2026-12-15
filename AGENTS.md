# QRT-Trust — persistent instructions
Uncertainty-aware evidence QUALIFICATION for QNX 8.0 timing results under QEMU. Not a profiler/dashboard/AI wrapper.
Rules: real measurements only (never fabricate); observed FAIL never becomes PASS; missing evidence never raises confidence;
correlation != causation; virtualized != bare-metal; deterministic engine (no LLM); abstain (UNKNOWN) over guessing.
Process: ONE milestone at a time, wait for user approval; read docs/PROJECT_STATE.md first; targeted patches; no full-file dumps.
Stack: C (QNX), Python3 stdlib + pytest, QMP, Linux ftrace, HTML/JS/SVG UI. No Docker/cloud/paid APIs. Zero budget.
Reply format per milestone: Milestone/Status/Implemented(<=5)/Validation/Files/Blockers/Next, <250 words.
Memory/context files: docs/PROJECT_STATE.md, ARCHITECTURE.md, DECISIONS.md, VALIDATION.md.

## Standing process update (user, 2026-12-13)
Do ONE milestone at a time, but when a milestone is COMPLETE and verified, proceed to the next WITHOUT waiting for approval.
Stop and ask only for a critical decision that is the user's to make; meanwhile work on other milestones if possible, else wait.

## V2 process (user prompt, 2026-12-13) - SUPERSEDES the standing update above
V2 milestones M12-M20: one at a time, stop after validation and WAIT for approval. Reply <=200 words: Milestone/Status/Changes(<=5)/Validation/Files/Remaining limitations/Next. Gap list: docs/V2_GAP_ANALYSIS.md. Licence review before publishing new numbers/traces.
