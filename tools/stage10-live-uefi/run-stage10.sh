#!/usr/bin/env bash
# Stage 10 Host Orchestrator: Live Two-Kernel Proof (100% Zero Host Risk).
#
# Boots LIVE Debian Linux 6.12 + `kernel/sidekernel.ko` (`dry_run=0`) on Host CPU 0 inside a
# disposable `--network=none` QEMU Q35 VT-d VM and launches the real 37-module
# `SideKernelPayload.elf` -> Authenticode-signed UEFI guest on CPUs 1 & 2 + VT-d NVMe,
# servicing live `SKCK` GetTime() and clean `SKRS` Shutdown + CPU/IOMMU reclamation!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF_PATH="${1:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage10-work"

if [[ ! -f "${ELF_PATH}" ]]; then
  echo "ERROR: missing SideKernelPayload.elf at ${ELF_PATH}" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/keys"

echo "================ [1/4] Build & Authenticode-Sign Stage 10 UEFI Guest NVMe ESP ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage5-qemu-harness:/inputs/stage5:ro" \
  -v "${REPO_ROOT}/tools/stage10-live-uefi:/inputs/stage10:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage10/prep-stage10-esp.sh

echo ""
echo "================ [2/4] Build Pre-Seeded 256 KiB Authenticated SKNV NVRAM ================"
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  "${WORK_DIR}/keys/pk.der" \
  "${WORK_DIR}/keys/kek.der" \
  "${WORK_DIR}/keys/db.der" \
  "${WORK_DIR}/nvram_256k.bin"

echo ""
echo "================ [3/4] Bundle Real SideKernelPayload.elf into KSTG v1 Image ================"
cargo run --quiet -p sidekernel-backend-native --example build_stage10_uefi_kstg -- \
  "${ELF_PATH}" \
  "${WORK_DIR}/nvram_256k.bin" \
  "${WORK_DIR}/stage10_uefi.kstg"

echo ""
echo "================ [4/4] Boot Live Two-Kernel VM (Debian Linux 6.12 + sidekernel.ko + SideKernelPayload.elf) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage10-live-uefi:/inputs/stage10:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage9-ko:trixie \
  bash /inputs/stage10/run-stage10-in-container.sh

rm -rf "${WORK_DIR}"
