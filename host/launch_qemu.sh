#!/bin/bash
# Foreground QEMU launcher for the QNX image (run it from a long-lived process; WSL kills children of an exited wsl.exe).
# Usage: host/launch_qemu.sh <disk-image> <run-dir> [accel=kvm] [host-cpu-list]
# debug-threads=on names the vCPU thread "CPU 0/KVM" so the host trace can identify it by comm.
IMG=${1:?disk image}; RUN=${2:?run dir}; ACCEL=${3:-kvm}; CPUS=${4:-}
mkdir -p "$RUN"; rm -f "$RUN/qmp.sock" "$RUN/serial.log" "$RUN/qemu.pid"
PIN=(); [ -n "$CPUS" ] && PIN=(taskset -c "$CPUS")
exec "${PIN[@]}" qemu-system-x86_64 -name guest=qrt,debug-threads=on -accel "$ACCEL" -cpu host -smp 1 -m 1G -nographic \
  -drive file="$IMG",format=raw,if=ide \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:7070-:7070 -device virtio-net-pci,netdev=n0 \
  -qmp unix:"$RUN/qmp.sock",server=on,wait=off -serial file:"$RUN/serial.log" -pidfile "$RUN/qemu.pid"
