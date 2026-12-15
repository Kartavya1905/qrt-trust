#!/bin/bash
# QRT-Trust single instrumented capture + qualification (M15 repair executor; same chain as run_matrix.sh instr()).
# Usage (Ubuntu root, QNX guest running, /tmp/qrt_workload and /tmp/qrt_syncd present on the guest):
#   bash experiments/capture_one.sh OUTDIR RUN_ID CONTEND(0|1) RUN_DIR OVERHEAD_JSON ["extra workload args"]
# Writes only inside OUTDIR (must not exist). Records the guest binary hash and the vCPU thread's host CPU placement.
set -u
OUT=$1; ID=$2; CONTEND=$3; RUN=$4; OV=$5; EXTRA=${6:-}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT/host"
. /root/qnx800/qnxsdp-env.sh >/dev/null
[ -e "$OUT" ] && { echo "refusing to overwrite $OUT"; exit 2; }
mkdir -p "$OUT"
G=/root/qrt/g.sh
SCP="scp -q -P 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
W="-p 10000 -d 5000 -w 2000 -n 600 -P 20"
$SCP root@127.0.0.1:/tmp/qrt_workload $OUT/qrt_workload.guest < /dev/null && sha256sum $OUT/qrt_workload.guest | cut -d' ' -f1 > $OUT/binary_sha256.txt
rm -f $OUT/qrt_workload.guest
$G 'nohup /tmp/qrt_syncd -P 10 -n 5000 -T 100 >/tmp/syncd.log 2>&1 &' < /dev/null; sleep 1
PYTHONPATH=. python3 -m qrt_trust.sync_collect --run-id $ID --out $OUT/sync --n 700 --interval-ms 20 > $OUT/sync.out 2>&1 < /dev/null &
SP=$!; sleep 2
GC="rm -f /tmp/j.kev /tmp/w.jsonl; /system/bin/tracelogger -s 9 -f /tmp/j.kev & sleep 1; /tmp/qrt_workload $W $EXTRA -o /tmp/w.jsonl; wait"
CA=""; [ "$CONTEND" = 1 ] && CA="--contend 2 --pin-cpu 4 --contend-delay 2.5 --contend-seconds 1.5"
PYTHONPATH=. python3 -m qrt_trust.host_collect --qmp $RUN/qmp.sock --pidfile $RUN/qemu.pid --run-id $ID --out $OUT/host --duration 10 $CA --during-cmd "$G '$GC'" > $OUT/host.out 2>&1 < /dev/null
wait $SP
$SCP root@127.0.0.1:/tmp/j.kev $OUT/guest.kev < /dev/null; $SCP root@127.0.0.1:/tmp/w.jsonl $OUT/w.jsonl < /dev/null
traceprinter -f $OUT/guest.kev > $OUT/guest.txt 2>$OUT/tp.err
TID=$(python3 -c "import json;print(json.load(open('$OUT/host/summary.json'))['mapping'].get('tid_qmp',''))")
QPID=$(cat $RUN/qemu.pid)
{ echo "vcpu_tid=$TID"; grep Cpus_allowed_list /proc/$QPID/task/$TID/status; } > $OUT/placement.txt 2>&1
PYTHONPATH=. python3 -m qrt_trust.qualify --run-id $ID --out $OUT/qualify --export $OUT/w.jsonl --trace-text $OUT/guest.txt \
    --sync $OUT/sync/sync_exchanges.jsonl --host-dir $OUT/host --overhead $OV > $OUT/qualify.out 2>&1
rc=$?
rm -f $OUT/host/host.dat $OUT/host/host_events.jsonl $OUT/host/host_report.txt $OUT/guest.kev; gzip -9 $OUT/guest.txt $OUT/host/vcpu_intervals.jsonl 2>/dev/null
exit $rc
