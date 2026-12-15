# Reproducing genuine QNX captures

These commands are separate from judge verification (`python3 -m qrt_trust judge`), which needs no QNX.

## Running the benchmarks internally (judges and developers)
QNX does not permit public QNX benchmarks, so this repository ships the tools and no results. With QNX SDP 8.0 you
can run everything yourself: the one-time setup below, then codelab Part B (one planted-bug run), or the full
matrix and experiments in the table further down. Keep every output (`results/`, `/root/qrt/`, reports, passports)
internal. `results/` is gitignored, and the pre-push guard (`git config core.hooksPath githooks`) blocks
accidental commits.

## Tested configuration (2026-12-14)
| item | version / setting |
|---|---|
| QNX | SDP 8.0, free non-commercial licence ([QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)), installed at `/root/qnx800` |
| toolchain | `qcc -Vgcc_ntox86_64` (ntox86_64-gcc 12.2.0, QNX8.0.0 build) |
| target | QNX 8.0.0 x86_64 in QEMU, image from `mkqnximage`; 1 vCPU, 1 GB RAM |
| accelerator | KVM (`-accel kvm -cpu host`); TCG was not used for the reported runs |
| emulator | QEMU 10.2.1 |
| host | Ubuntu 26.04 on WSL2 (kernel 6.18), Windows 11; root, tracefs, trace-cmd 3.3.3 |
| Python | 3.10+ (tested 3.14 in Ubuntu, 3.12 on Windows for offline analysis); no packages needed |

## One-time setup
```
. ~/qnx800/qnxsdp-env.sh
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519            # if you have no key
mkdir -p ~/qnximg && cd ~/qnximg
mkqnximage --type=qemu --arch=x86_64 --cpu=1 --ram=1G --ssh-ident=$HOME/.ssh/id_ed25519.pub
sudo apt install qemu-system-x86 trace-cmd                    # Ubuntu packages
ls -l /dev/kvm                                                 # KVM must be available (nested virtualization on WSL2)
```
Boot with `bash host/launch_qemu.sh ~/qnximg/output/disk-qemu /root/qrt/run1 kvm` from a terminal that stays open
(WSL ends child processes of an exited `wsl.exe`). The guest listens on SSH port 2222 and on witness port 7070 through
QEMU user networking. The capture scripts expect the helper `/root/qrt/g.sh`, an SSH wrapper:
`exec ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 root@127.0.0.1 "$@"`.
They also expect the SDK at `/root/qnx800`; edit `experiments/*.sh` if yours is elsewhere.

## Known limitations of the capture setup
- **Virtualized only.** Results describe QNX under QEMU/KVM on this host, never bare-metal timing.
- **Unobserved layer.** WSL2 itself runs under Hyper-V, and that layer is not observed. Host traces cover the Linux scheduler only.
- **Host and accelerator.** Only x86_64 and only KVM were tested. TCG, aarch64 and other hosts were not.
- **Root and ftrace.** Root and ftrace are required on the host. Live-tracing tests skip without them.
- **Brittle paths.** The capture scripts use fixed paths (`/root/qnx800`, `/root/qrt/g.sh`, ports 2222/7070).
- **Timing comes from the guest.** `tracelogger` buffer settings affect overhead. The M7 overhead study measured this, and results are qualified against it.

**Licence:** keep the outputs local. Publishing QNX evaluation results needs BlackBerry's written approval (see [LICENSE_COMPLIANCE.md](LICENSE_COMPLIANCE.md)). The pre-push guard blocks `results/` and derived files.

| step | command |
|---|---|
| build target programs | `qcc -Vgcc_ntox86_64 -O2 -Wall -Wextra -o qrt_workload target/qrt_workload.c` (likewise `qrt_syncd.c`, `qrt_witness.c` with `-lsocket`) |
| start the guest (long-lived) | `bash host/launch_qemu.sh <disk-image> /root/qrt/runN kvm 4` |
| M7 scenario matrix (clean ×3, bare ×3, app, host, guest, overhead study) | `OUT=/root/qrt/m7 RUN=/root/qrt/runN bash experiments/run_matrix.sh` |
| selected scenarios, including `mixed` (guest hog + host contention) | `OUT=... RUN=... PREFIX=m19 OVERHEAD=.../overhead.json SCENARIOS="clean4 mixed1" bash experiments/run_matrix.sh` |
| external deadline witness with QMP pauses | `PYTHONPATH=. python3 -m qrt_trust.witness collect --help` (host/) |
| 2×2 factorial (code × host load) | `OUT=... RUN=... REPS=8 SEED=1402 BIN=<dir with qrt_wl_base, qrt_wl_cand> bash experiments/run_factorial.sh` |
| bounded evidence repair | `PYTHONPATH=. python3 -m qrt_trust.repair --parent RUN --out NEW_DIR --run-dir /root/qrt/runN --overhead OV [--dry-run]` |
| blind comparison | `PYTHONPATH=. python3 -m qrt_trust.m19 --plan ../experiments/m19_plan.json --out OUT --v1-path <git archive v1-baseline>/host --factorial ../results/m14b` |

Every capture records binary hashes and refuses to overwrite earlier evidence. Failed and inconclusive runs are kept.
