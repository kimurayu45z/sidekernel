#!/usr/bin/env bash
# Stage 7C Host Orchestrator: Offline Unmodified Windows 11 Boot Smoke Test (100% Zero Host Risk).
#
# Usage:
#   bash tools/stage7c-win11-smoke/run-win11-smoke.sh [duration_secs] [path/to/SideKernelPayload.elf] [xapic|x2apic|x2apic-stepdown]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DURATION_SECS="${1:-90}"
ELF_PATH="${2:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
SHIM_MODE="${3:-xapic}"
WORK_DIR="${SIDEKERNEL_WIN11_WORKDIR:-/scratch/worktrees/agy/sidekernel-stage7c-work}"
STAGED_DIR="${WORK_DIR}/staged"
RAM_DIR="${WORK_DIR}/ram"
RAM_FILE="${RAM_DIR}/qemu-ram-7c.bin"

if [[ ! -d "${WORK_DIR}/iso_boot/efi" ]]; then
  echo "Missing extracted Windows 11 boot files in ${WORK_DIR}/iso_boot" >&2
  exit 1
fi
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

mkdir -p "${WORK_DIR}/build" "${WORK_DIR}/keys" "${WORK_DIR}/out" "${STAGED_DIR}" "${RAM_DIR}"

if [[ ! -f "${WORK_DIR}/build/win11_nvme.img" || ! -f "${WORK_DIR}/build/shim64_7c.elf" || ! -f "${WORK_DIR}/build/shim64_7c_x2apic.elf" || ! -f "${WORK_DIR}/build/shim64_7c_x2apic_stepdown.elf" || ! -f "${WORK_DIR}/keys/pk.der" ]]; then
  echo "================ [1/3] Prep Shim, Keys, & 1 GiB Windows 11 NVMe ESP ================"
  docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
    -v "${REPO_ROOT}/tools/stage4-qemu-harness:/inputs/stage4:ro" \
    -v "${REPO_ROOT}/tools/stage7c-win11-smoke:/inputs/stage7c:ro" \
    -v "${WORK_DIR}:/work_shared" \
    sidekernel-stage4-qemu:trixie \
    bash /inputs/stage7c/run-win11-in-container.sh prep
else
  echo "================ [1/3] Reusing Existing 1 GiB Windows 11 NVMe ESP & Keys ================"
fi

echo ""
echo "================ [2/3] Build Microsoft-Enrolled SKNV NVRAM & Stage 3 GiB Windows 11 Partition ================"
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  "${WORK_DIR}/keys/pk.der" \
  "${WORK_DIR}/keys/kek.der" \
  "${WORK_DIR}/keys/ms_cert_1.der" \
  "${WORK_DIR}/nvram_256k.bin" \
  "${WORK_DIR}/keys/ms_cert_0.der"

cargo run --quiet -p sidekernel-backend-native --example stage_qemu_boot -- \
  "${ELF_PATH}" "${STAGED_DIR}" --win11-peripherals --high-ram-gib 2 --nvram-file "${WORK_DIR}/nvram_256k.bin"

cargo build --quiet -p sidekernel-backend-native --example run_control_plane_on_ram

echo ""
echo "================ [3/3] Boot Unmodified Windows 11 in Offline QEMU Q35 TCG (${DURATION_SECS}s) ================"
rm -f "${WORK_DIR}/out"/screen_*.png
truncate -s 4G "${RAM_FILE}"
chmod 0666 "${RAM_FILE}"

"${REPO_ROOT}/target/debug/examples/run_control_plane_on_ram" \
  "${RAM_FILE}" "${STAGED_DIR}/stage_manifest.json" $((DURATION_SECS + 15)) \
  > "${WORK_DIR}/out/control-plane-7c.log" 2>&1 &
CP_PID=$!

docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=6g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage7c-win11-smoke:/inputs/stage7c:ro" \
  -v "${STAGED_DIR}:/inputs/staged:ro" \
  -v "${WORK_DIR}:/work_shared" \
  -v "${RAM_DIR}:/ram" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage7c/run-win11-in-container.sh boot "${DURATION_SECS}" "${SHIM_MODE}"

kill "${CP_PID}" 2>/dev/null || true
wait "${CP_PID}" 2>/dev/null || true
CP_PID=""
rm -f "${RAM_FILE}"

echo ""
echo "=== Post-Boot NVRAM Summary ==="
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  --verify "${WORK_DIR}/out/post_win11_nvram.bin" db dbx KEK PK || true
echo "=== Live Control Plane Log ==="
cat "${WORK_DIR}/out/control-plane-7c.log" || true
echo "=== Captured Screenshots ==="
ls -lh "${WORK_DIR}/out"/screen_*.png || true
