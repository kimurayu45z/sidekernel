#!/usr/bin/env bash
# Stage 11 Host Orchestrator: Production Rust Live Two-Kernel Proof (100% Zero Host Risk).
#
# Builds the static musl production Rust `stage11_rust_live_runner` binary and runs it inside a
# disposable `--network=none` Debian Linux 6.12 + `sidekernel.ko` (`dry_run=0`) QEMU Q35 VT-d VM
# to launch, service, reclaim, and persist NVRAM for the real 37-module `SideKernelPayload.elf`!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF_PATH="${1:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
LOCK_PATH="${REPO_ROOT}/firmware/edk2.lock"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage11-work"

if [[ ! -f "${ELF_PATH}" ]]; then
  echo "ERROR: missing SideKernelPayload.elf at ${ELF_PATH}" >&2
  exit 1
fi
if [[ ! -f "${LOCK_PATH}" ]]; then
  echo "ERROR: missing firmware/edk2.lock at ${LOCK_PATH}" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/keys"
cp "${ELF_PATH}" "${WORK_DIR}/SideKernelPayload.elf"
cp "${LOCK_PATH}" "${WORK_DIR}/edk2.lock"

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
echo "================ [3/4] Build Static Musl Rust stage11_rust_live_runner ================"
cargo build --release --target x86_64-unknown-linux-musl \
  -p sidekernel-backend-native --example stage11_rust_live_runner
cp "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/examples/stage11_rust_live_runner" \
  "${WORK_DIR}/stage11_rust_live_runner"

echo ""
echo "================ [4/4] Boot Live Two-Kernel VM (Debian Linux 6.12 + sidekernel.ko + Production Rust Runner) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage11-rust-live-uefi:/inputs/stage11:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage9-ko:trixie \
  bash /inputs/stage11/run-stage11-in-container.sh

rm -rf "${WORK_DIR}"
