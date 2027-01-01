#!/usr/bin/env bash
# Stage 12A Host Orchestrator: Real Production `sidekerneld` Live Two-Kernel Proof (100% Zero Host Risk).
#
# Builds static musl `sidekerneld` and executes it directly on LIVE Debian Linux 6.12 +
# `sidekernel.ko` (`dry_run=0`) inside a disposable `--network=none` QEMU Q35 VT-d VM!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF_PATH="${1:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
FW_SRC_DIR="$(dirname "${ELF_PATH}")"
SLOT_ADDR="${STAGE12A_SLOT_ADDR:-0x40000000}"
LOCK_PATH="${REPO_ROOT}/firmware/edk2.lock"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage12a-work"

if [[ ! -f "${ELF_PATH}" ]]; then
  echo "ERROR: missing SideKernelPayload.elf at ${ELF_PATH}" >&2
  exit 1
fi
if [[ ! -f "${LOCK_PATH}" ]]; then
  echo "ERROR: missing firmware/edk2.lock at ${LOCK_PATH}" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/keys" "${WORK_DIR}/fw"
cp "${ELF_PATH}" "${WORK_DIR}/fw/SideKernelPayload.elf"
for slot_elf in "${FW_SRC_DIR}"/SideKernelPayload-0x*.elf; do
  if [[ -f "${slot_elf}" ]]; then
    cp "${slot_elf}" "${WORK_DIR}/fw/"
  fi
done
cp "${LOCK_PATH}" "${WORK_DIR}/fw/edk2.lock"

echo "================ [1/4] Build & Authenticode-Sign UEFI Guest NVMe ESP ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage5-qemu-harness:/inputs/stage5:ro" \
  -v "${REPO_ROOT}/tools/stage10-live-uefi:/inputs/stage10:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage10/prep-stage10-esp.sh

echo ""
echo "================ [2/4] Build Pre-Seeded 256 KiB Authenticated SKNV NVRAM Seed ================"
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  "${WORK_DIR}/keys/pk.der" \
  "${WORK_DIR}/keys/kek.der" \
  "${WORK_DIR}/keys/db.der" \
  "${WORK_DIR}/nvram_seed_256k.bin"

echo ""
echo "================ [3/4] Build Static Musl Production sidekerneld ================"
cargo build --release --target x86_64-unknown-linux-musl -p sidekernel-daemon --bin sidekerneld
cp "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/sidekerneld" \
  "${WORK_DIR}/sidekerneld"

echo ""
echo "================ [4/4] Boot Live Two-Kernel VM (Debian Linux 6.12 + sidekernel.ko + REAL sidekerneld, slot=${SLOT_ADDR}) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -e "STAGE12A_SLOT_ADDR=${SLOT_ADDR}" \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage12a-daemon-live-uefi:/inputs/stage12a:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage9-ko:trixie \
  bash /inputs/stage12a/run-stage12a-in-container.sh

rm -rf "${WORK_DIR}"
