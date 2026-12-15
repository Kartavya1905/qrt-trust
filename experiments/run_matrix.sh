#!/bin/bash
# QRT-Trust M7 controlled experiment matrix. Run inside Ubuntu (root) with the QNX guest already running:
#   bash /root/qrt/launch_qemu.sh <disk> /root/qrt/run6 kvm 4     (long-lived background process)
#   OUT=/root/qrt/m7 RUN=/root/qrt/run6 bash experiments/run_matrix.sh
# M19: SCENARIOS="clean4 mixed1 ..." PREFIX=m19 runs only the named instrumented scenarios (name prefix selects the
#      injection: clean/app/host/guest/mixed = guest hog + host contention) and qualifies them with OVERHEAD.
# OVERHEAD_ONLY=1: stop after the bare x3 / clean x3 tracing-overhead study (codelab B4).
# Scenarios: clean x3 (also the instrumented side of the overhead study), app, host, guest. Bare x3 = workload only.
# Raw outputs are kept; nothing is fabricated: every number in results/m7 comes from these runs.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT/host"
. /root/qnx800/qnxsdp-env.sh >/dev/null
OUT=${OUT:-/root/qrt/m7}; RUN=${RUN:-/root/qrt/run6}; mkdir -p "$OUT"
G=/root/qrt/g.sh
SCP="scp -q -i /root/.ssh/id_ed25519 -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
W="-p 10000 -d 5000 -w 2000 -n 600 -P 20"      # common workload configuration (overhead study requires identical config)

bare() {   # no tracelogger, no host trace, no sync daemon
  d=$OUT/$1; rm -rf $d; mkdir -p $d
  $G "rm -f /tmp/w.jsonl; /tmp/qrt_workload $W -o /tmp/w.jsonl" > $d/run.out 2>&1
  $SCP root@127.0.0.1:/tmp/w.jsonl $d/w.jsonl; echo "== $1 (bare) $(head -1 $d/run.out)"
}

instr() {  # name, hog(0/1), contend(0/1), extra workload args
  name=$1; hog=$2; contend=$3; extra=${4:-}
  d=$OUT/$name; rm -rf $d; mkdir -p $d
  $G 'nohup /tmp/qrt_syncd -P 10 -n 5000 -T 100 >/tmp/syncd.log 2>&1 &'; sleep 1
  PYTHONPATH=. python3 -m qrt_trust.sync_collect --run-id ${PREFIX:-m7}-$name --out $d/sync --n 700 --interval-ms 20 > $d/sync.out 2>&1 &
  SP=$!; sleep 2
  GC="rm -f /tmp/j.kev /tmp/w.jsonl /tmp/hog.jsonl; /system/bin/tracelogger -s 9 -f /tmp/j.kev & sleep 1; "
  [ "$hog" = 1 ] && GC="$GC /tmp/qrt_workload -P 30 -p 100000 -d 100000 -w 15000 -n 60 -M -o /tmp/hog.jsonl & "
  GC="$GC /tmp/qrt_workload $W $extra -o /tmp/w.jsonl; wait"
  CA=""; [ "$contend" = 1 ] && CA="--contend 2 --pin-cpu 4 --contend-delay 2.5 --contend-seconds 1.5"
  PYTHONPATH=. python3 -m qrt_trust.host_collect --qmp $RUN/qmp.sock --pidfile $RUN/qemu.pid --run-id ${PREFIX:-m7}-$name --out $d/host --duration 10 $CA --during-cmd "$G '$GC'" > $d/host.out 2>&1
  wait $SP
  $SCP root@127.0.0.1:/tmp/j.kev $d/guest.kev; $SCP root@127.0.0.1:/tmp/w.jsonl $d/w.jsonl
  [ "$hog" = 1 ] && $SCP root@127.0.0.1:/tmp/hog.jsonl $d/hog.jsonl
  traceprinter -f $d/guest.kev > $d/guest.txt 2>$d/tp.err
  echo "== $name"; cat $d/sync.out $d/host.out
}

if [ -n "${SCENARIOS:-}" ]; then
  for n in $SCENARIOS; do
    case $n in clean*) instr $n 0 0;; app*) instr $n 0 0 "-D 8000 -E 20";; host*) instr $n 0 1;; guest*) instr $n 1 0;;
               mixed*) instr $n 1 1;; *) echo "unknown scenario $n"; exit 2;; esac
    d=$OUT/$n
    PYTHONPATH=. python3 -m qrt_trust.qualify --run-id ${PREFIX:-m7}-$n --out $d/qualify --export $d/w.jsonl --trace-text $d/guest.txt \
        --sync $d/sync/sync_exchanges.jsonl --host-dir $d/host --overhead "$OVERHEAD" > $d/qualify.out 2>&1
    gzip -f $d/guest.txt
  done
  exit 0
fi
for r in 1 2 3; do bare bare$r; instr clean$r 0 0; done
OV="--overhead $OUT/overhead.json"
PYTHONPATH=. python3 -m qrt_trust.experiment overhead --bare $OUT/bare{1,2,3}/w.jsonl --instr $OUT/clean{1,2,3}/w.jsonl --out $OUT/overhead.json
[ -n "${OVERHEAD_ONLY:-}" ] && { echo "overhead study: $OUT/overhead.json"; exit 0; }   # codelab: measure your own target
instr app 0 0 "-D 8000 -E 20"
instr host 0 1
instr guest 1 0
for n in clean1 clean2 clean3 app host guest; do
  d=$OUT/$n
  PYTHONPATH=. python3 -m qrt_trust.qualify --run-id m7-$n --out $d/qualify --export $d/w.jsonl --trace-text $d/guest.txt \
      --sync $d/sync/sync_exchanges.jsonl --host-dir $d/host $OV
  sc=$n; case $n in clean*) sc=clean;; esac
  PYTHONPATH=. python3 -m qrt_trust.experiment truth --scenario $sc --dir $d --out $d/truth.json
done
