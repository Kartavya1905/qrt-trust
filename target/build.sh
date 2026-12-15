#!/bin/bash
# Build QNX workload for x86_64 guest. Usage: . ~/qnx800/qnxsdp-env.sh; target/build.sh [outdir]
set -e
OUT=${1:-$(dirname "$0")/../build}; mkdir -p "$OUT"
qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o "$OUT/qrt_workload" "$(dirname "$0")/qrt_workload.c"
echo "built $OUT/qrt_workload"
