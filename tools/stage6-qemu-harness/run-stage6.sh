#!/usr/bin/env bash
# Stage 6C Offline End-to-End Verification Orchestrator (100% zero host-crash risk).
#
# Coordinates:
#   - Offline `sidekernel-stage4-qemu:trixie` Docker runs (`--network=none --memory=4g --cpus=4`)
#   - Pure-Rust `build_preseeded_nvram` (256 KiB `"SKNV"` v1 NVRAM serialization & post-boot verification)
#   - Pure-Rust `stage_qemu_boot` (`--no-tpm` and `--nvram-file` staging)
#   - Live compiled Rust `PartitionControlPlane` (`run_control_plane_on_ram`) attached to QEMU RAM!
#
# Usage:
#   bash tools/stage6-qemu-harness/run-stage6.sh [path/to/SideKernelPayload.elf]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ELF_PATH="${1:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage6-work"
STAGED_6C1="${WORK_DIR}/staged_6c1"
STAGED_6C2="${WORK_DIR}/staged_6c2"
RAM_DIR="${WORK_DIR}/ram"
RAM_FILE="${RAM_DIR}/qemu-ram-6c2.bin"

if [[ ! -f "${ELF_PATH}" ]]; then
  echo "Missing SideKernelPayload.elf at ${ELF_PATH}" >&2
  exit 1
fi

cleanup() {
  if [[ -n "${CP_PID:-}" ]]; then
    kill "${CP_PID}" 2>/dev/null || true
  fi
  rm -f "${RAM_FILE}"
}
trap cleanup EXIT

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/keys" "${WORK_DIR}/out" "${STAGED_6C1}" "${STAGED_6C2}" "${RAM_DIR}"

echo "================ [1/5] Prep Keys, Debian Signer Cert, & ESP Images in Offline Container ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage3-qemu-harness:/inputs/stage3:ro" \
  -v "${REPO_ROOT}/tools/stage4-qemu-harness:/inputs/stage4:ro" \
  -v "${REPO_ROOT}/tools/stage5-qemu-harness:/inputs/stage5:ro" \
  -v "${REPO_ROOT}/tools/stage6-qemu-harness:/inputs/stage6:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage6/run-stage6-in-container.sh prep

echo ""
echo "================ [2/5] Pure-Rust Pre-Seeded 256 KiB NVRAM & Stage 6C Artifacts ================"
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  "${WORK_DIR}/keys/pk.der" \
  "${WORK_DIR}/keys/kek.der" \
  "${WORK_DIR}/keys/db.der" \
  "${WORK_DIR}/nvram_256k.bin" \
  "${WORK_DIR}/keys/debian_signer.der"

cargo run --quiet -p sidekernel-backend-native --example stage_qemu_boot -- \
  "${ELF_PATH}" "${STAGED_6C1}" --win11-peripherals --no-tpm

cargo run --quiet -p sidekernel-backend-native --example stage_qemu_boot -- \
  "${ELF_PATH}" "${STAGED_6C2}" --win11-peripherals --nvram-file "${WORK_DIR}/nvram_256k.bin"

cargo build --quiet -p sidekernel-backend-native --example run_control_plane_on_ram

echo ""
echo "================ [3/5] Stage 6C-1: Bare-Metal TPM Isolation Gate (--no-tpm vs LIVE swtpm) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage6-qemu-harness:/inputs/stage6:ro" \
  -v "${STAGED_6C1}:/inputs/staged_6c1:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage6/run-stage6-in-container.sh 6c1

echo ""
echo "================ [4/5] Stage 6C-2a: Negative Pre-Seeded Secure Boot Gate (Unsigned Blocked) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage6-qemu-harness:/inputs/stage6:ro" \
  -v "${STAGED_6C2}:/inputs/staged_6c2:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage6/run-stage6-in-container.sh 6c2a

echo ""
echo "================ [5/5] Stage 6C-2b: Signed Unmodified Debian 6.12 + Live Rust PartitionControlPlane ================"
truncate -s 3G "${RAM_FILE}"
chmod 0666 "${RAM_FILE}"

"${REPO_ROOT}/target/debug/examples/run_control_plane_on_ram" \
  "${RAM_FILE}" "${STAGED_6C2}/stage_manifest.json" 90 \
  > "${WORK_DIR}/out/control-plane-6c2b.log" 2>&1 &
CP_PID=$!

docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage6-qemu-harness:/inputs/stage6:ro" \
  -v "${STAGED_6C2}:/inputs/staged_6c2:ro" \
  -v "${WORK_DIR}:/work_shared" \
  -v "${RAM_DIR}:/ram" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage6/run-stage6-in-container.sh 6c2b

wait "${CP_PID}"
CP_RC=$?
CP_PID=""
echo "=== Live Rust PartitionControlPlane Log ==="
cat "${WORK_DIR}/out/control-plane-6c2b.log"
if [[ "${CP_RC}" -ne 0 ]]; then
  echo "[FAIL] Live Rust PartitionControlPlane exited with code ${CP_RC}" >&2
  exit 1
fi

echo ""
echo "================ [Post-Boot NVRAM Persistence Verification (Pure Rust Parser)] ================"
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  --verify "${WORK_DIR}/out/post_boot_nvram.bin" db dbx KEK PK Sk6cPersist

rm -f "${RAM_FILE}"
echo ""
echo "[ALL PASS] Stage 6C Complete (6C-1 TPM Isolation + 6C-2a Unsigned Block + 6C-2b Signed Unmodified Debian 6.12 + Live Rust PartitionControlPlane + Persistent SKNV NVRAM)!"
