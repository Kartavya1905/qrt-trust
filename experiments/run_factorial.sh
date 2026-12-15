#!/bin/bash
# QRT-Trust M14 randomized 2x2 factorial (code x host). Run inside Ubuntu (root) with the QNX guest already running:
#   bash /root/qrt/launch_qemu.sh <disk> /root/qrt/run8 kvm 4            (long-lived background process)
#   OUT=/root/qrt/m14 RUN=/root/qrt/run8 REPS=4 SEED=14 BIN=/root/qrt/m14bin bash experiments/run_factorial.sh
# BIN holds qrt_wl_base and qrt_wl_cand (qrt_workload.c built without / with -DQRT_CANDIDATE_EXTRA_US=400).
# Every run: host vCPU trace via host_collect (verifies the host intervention) + the workload export. Nothing is synthesized.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT/host"
OUT=${OUT:-/root/qrt/m14}; RUN=${RUN:-/root/qrt/run8}; REPS=${REPS:-4}; SEED=${SEED:-14}; BIN=${BIN:-/root/qrt/m14bin}
G=/root/qrt/g.sh
SCP="scp -q -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
W="-p 10000 -d 5000 -w 2000 -n 600 -P 20"              # identical workload inputs in every cell
CONTEND="--contend 2 --pin-cpu 4 --contend-delay 0.2 --contend-seconds 8.5"
rm -rf "$OUT"; mkdir -p "$OUT/guestcopy"
for v in base cand; do
  $SCP $BIN/qrt_wl_$v root@127.0.0.1:/tmp/qrt_wl_$v && $G "chmod +x /tmp/qrt_wl_$v"
  $SCP root@127.0.0.1:/tmp/qrt_wl_$v $OUT/guestcopy/qrt_wl_$v
done
PYTHONPATH=. python3 - "$OUT" "$REPS" "$SEED" "$BIN" "$RUN" "$W" "$CONTEND" <<'PY'
import hashlib, json, sys, pathlib
from qrt_trust import factorial as F
out, reps, seed, b, run, w, cont = sys.argv[1:]
h = lambda p: hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
pid = pathlib.Path(run, "qemu.pid").read_text().strip()
cmd = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
d = {"reps": int(reps), "seed": int(seed), "plan": F.make_plan(int(reps), int(seed)),
     "binary_sha256": {v: h(f"{b}/qrt_wl_{v}") for v in ("base", "cand")},
     "guest_sha256": {v: h(f"{out}/guestcopy/qrt_wl_{v}") for v in ("base", "cand")},
     "workload_args": w, "contention": cont, "qemu_cmdline_sha256": hashlib.sha256(cmd.encode()).hexdigest(),
     "launch_script_sha256": h("/root/qrt/launch_qemu.sh"), "unit": "run (one workload execution of 600 jobs)"}
pathlib.Path(out, "design.json").write_text(json.dumps(d, indent=1))
PY
PYTHONPATH=. python3 -c "import json;[print(p['order'],p['cell'],p['rep'],p['code'],p['host']) for p in json.load(open('$OUT/design.json'))['plan']]" |
while read o c r code host; do
  d=$OUT/run$(printf %02d $o)_$c$r; mkdir -p $d
  CA=""; [ "$host" = contended ] && CA="$CONTEND"
  PYTHONPATH=. python3 -m qrt_trust.host_collect --qmp $RUN/qmp.sock --pidfile $RUN/qemu.pid --run-id m14-$c$r --out $d/host \
      --duration 9 $CA --during-cmd "$G 'rm -f /tmp/w.jsonl; /tmp/qrt_wl_$code $W -o /tmp/w.jsonl'" > $d/host.out 2>&1 < /dev/null
  $SCP root@127.0.0.1:/tmp/w.jsonl $d/w.jsonl < /dev/null
  rm -f $d/host/host.dat                                # raw binary trace not kept (derived intervals + hashes kept)
  echo "== $o $c$r $(grep -o 'misses=[0-9]*' $d/host.out | head -1) $(tail -1 $d/host.out | cut -c1-80)"
done
PYTHONPATH=. python3 -m qrt_trust.factorial analyse --dir $OUT
