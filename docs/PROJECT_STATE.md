# Project state


- Current: V2 MILESTONE 20 - COMPLETE (judge views: host/qrt_trust/judge.py; README/CODELAB/REPRODUCE/DEMO). V2 plan M12-M20 done; nothing pushed since 464a1e7. Real results LOCAL ONLY (results/m13+, docs/private/); L1 done 2026-12-13: unpushed history squashed into one clean commit (guard passes); old history only in local branch backup/pre-L1-squash (never push).
- Final audit (M21-M25, prompt 2026-12-14): M21 COMPLETE (MIT LICENSE, audit + rules table in docs/LICENSE_COMPLIANCE.md); local commit, not pushed. Devpost deadline 2026-12-15 14:00 ET. M22 COMPLETE (fresh-clone verification Linux root/non-root + Windows; 3 defects fixed, see VALIDATION.md). M23 COMPLETE (judge --demo -> docs/demo/index.html, synthetic only; README problem statement, link bar, live demo, QNX integration table). Owner: enable GitHub Pages (main, /docs) after pushing. M24 COMPLETE (docs/COMPARISON.md from public READMEs at fixed commits; README 'What is different' updated). M25 COMPLETE (codelab Part B on real QNX 8.0, REPRODUCE tested configuration, DEVPOST/DEMO_SCRIPT rewritten, docs/SUBMISSION_CHECKLIST.md, v2.0.0rc1 local tag). Owner actions: docs/SUBMISSION_CHECKLIST.md section 6.
- Licence P2+P4 done 2026-12-14 (D38): results/ and ui/reports/ untracked (kept on disk), measured values out of public docs, full logs in docs/private/. P1 request drafted in docs/LICENSE_COMPLIANCE.md; P3 not chosen.
- Completed: M0, M1, M2, M3, M4, M11 (README, docs/SUBMISSION.md, .gitignore), M10 (evaluate.py, results/m10, docs/EVALUATION.md, 189 tests), M9 (report.py, ui/reports/m7_{app,host}.html, 185 tests), M8 (cli.py, __main__, .github/workflows/ci.yml, pyproject, 183 tests), M7 (experiment.py, experiments/run_matrix.sh, results/m7), M6 (qualify.py, results/m6, 160 tests), M5 (correlate.py, attribute.py, results/m5 four real scenarios, 143 tests), (M4: (clock_sync.py, sync_collect.py, target/qrt_syncd.c, schemas/clock_alignment, results/m4, 119 tests) (M3: host/qrt_trust/{qmp,host_trace,host_collect}.py, host/launch_qemu.sh, results/m3, 99 tests pass)


- Env (Ubuntu WSL2 root): SDP /root/qnx800; image /root/qrt/img; launch QEMU from a long-lived background wsl.exe: `bash /root/qrt/launch_qemu.sh /root/qrt/img/output/disk-qemu /root/qrt/run3 kvm 4` (copy of host/launch_qemu.sh, pins vCPU to host CPU 4, debug-threads); guest ssh via /root/qrt/g.sh; workload binary /root/qrt/build/qrt_workload (re-scp after guest reboot, /tmp is not persistent).


- Collector: `cd host; PYTHONPATH=. python3 -m qrt_trust.host_collect --qmp SOCK --pidfile F --run-id ID --out DIR --duration 5 [--contend 2 --pin-cpu 4] --during-cmd CMD`.


- Gotchas: WSL kills children of exited wsl.exe; ftrace tids are root-ns (offset changes per boot) -> always verify mapping; trace-cmd block-buffers stdout (readiness via tracefs); qmp tests need `-p no:cacheprovider` on /mnt/c.


- Sync: guest `/tmp/qrt_syncd -n N -T secs &` (one TCP conn, port 7070 hostfwd in launch_qemu.sh; build needs -lsocket) then `python3 -m qrt_trust.sync_collect --run-id ID --out DIR --n 500 --interval-ms 20 [--trace-clock-check] [--contend 2 --pin-cpu 4]`.


- M13: guest `/tmp/qrt_witness -n N -T S &` (port 7070, same hostfwd) then `cd host; PYTHONPATH=. python3 -m qrt_trust.witness collect --run-id ID --out D --n 600 --delay-every 10 --delays-us 2300,4000 --qmp RUN/qmp.sock --pause SEQ:idle|inflight:MS --binary /root/qrt/qrt_witness --binary-from-guest /root/qrt/qrt_witness.fromguest`; re-analyse with `witness analyse --dir D`. Build: qcc ... target/qrt_witness.c -lsocket. QEMU run7 stopped.
- M14: build qrt_workload.c twice (-DQRT_CANDIDATE_EXTRA_US=400 for cand) into /root/qrt/m14bin/qrt_wl_{base,cand}; with QEMU up: `OUT=/root/qrt/m14b RUN=/root/qrt/run8 REPS=8 SEED=1402 BIN=/root/qrt/m14bin bash experiments/run_factorial.sh`; re-analyse `python3 -m qrt_trust.factorial analyse --dir D`. QEMU run8 stopped.
- M15: `cd host; PYTHONPATH=. python3 -m qrt_trust.repair --parent RUN_DIR --out NEW_DIR --run-dir /root/qrt/runN --overhead ../results/m7/overhead.json --reference-clean ../results/m7/clean1 ... [--dry-run] [--max-runs N --max-seconds S]`; `--reevaluate` re-judges existing children (runs nothing). Executor: experiments/capture_one.sh. QEMU run9 stopped.
- M16: `cd host; PYTHONPATH=. python3 -m qrt_trust contract validate C.json` / `contract evaluate --contract C.json [--run RUN] [--witness W] [--factorial F] --out claims.json` (exit 0/1/3, 2 invalid); report `--claims claims.json` adds the claims panel.
- M17: `cd host; PYTHONPATH=. python3 -m qrt_trust.challenge --root ../results/m7 --out OUT [--seed N] [--witness DIR]` (exit 1 on any violation).
- M18: `qrt_trust passport build|verify|package` (see docs/VALIDATION.md M18).
- M19: `qrt_trust.m19 --plan ... --out ...` and `qrt_trust.m19 report` (see docs/VALIDATION.md M19). New real runs: /root/qrt/m19, copied to results/m19/runs.
- M20: `cd host && PYTHONPATH=. python3 -m qrt_trust judge [--local]`.
- Next: owner decisions - push approval, licence permission / P1-P4 for earlier published material, demo video, Devpost.





- M5 run: sync_collect (guest syncd -P 10) + host_collect --during-cmd running guest tracelogger+workload; then `python3 -m qrt_trust.attribute --run-id ID --out D --export w.jsonl --trace-text guest.txt --sync sync/sync_exchanges.jsonl --host-dir host`. QEMU run dir /root/qrt/run5 (stopped).


- M6: `python3 -m qrt_trust.qualify --run-id ID --out D --export w.jsonl --trace-text guest.txt --sync sync/sync_exchanges.jsonl --host-dir host [--overhead overhead.json]`. Without overhead.json nothing can be QUALIFIED (overhead_acceptable stays unknown) -> M7 measures it.


- M7: `OUT=/root/qrt/m7 RUN=/root/qrt/run6 bash experiments/run_matrix.sh` (QEMU already running, binaries in guest /tmp). Produces overhead.json + per-scenario qualify/ + truth.json.


- M8: `cd host; PYTHONPATH=. python3 -m qrt_trust {analyze|overhead|truth|validate|gate}`; gate exit 0 pass / 1 regression (qualified FAIL) / 3 inconclusive / 2 error. CI runs pytest + gate exit-code checks on recorded real runs. results/ is large (~200 MB incl. raw host.dat/kev): trim before any public repo (M11).


- M9: `python3 -m qrt_trust.report --run-id ID --out R.html --export w.jsonl --trace-text guest.txt --sync sync_exchanges.jsonl --host-dir HOST --verdicts qualify/verdicts.jsonl`; open the HTML offline (checked in the built-in browser, no console errors).


