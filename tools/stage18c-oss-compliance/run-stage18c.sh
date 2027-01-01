#!/usr/bin/env bash
# Stage 18C Host Orchestrator: 100% Containerized OSS Compliance, VMAware, & Live ACPI S5 Proof.
# Zero host packages, zero host kernel mutation, `--network=none` execution.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
FW_DIR="${SIDEKERNEL_FIRMWARE_DIR:-/scratch/worktrees/agy/sidekernel-edk2-out}"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage18c-work"

if [[ ! -f "${FW_DIR}/SideKernelPayload.elf" ]]; then
  echo "ERROR: missing ${FW_DIR}/SideKernelPayload.elf" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/tables" "${WORK_DIR}/fw"
cp "${FW_DIR}"/SideKernelPayload*.elf "${WORK_DIR}/fw/"
cp "${REPO_ROOT}/firmware/edk2.lock" "${WORK_DIR}/fw/edk2.lock"

echo "================ [1/3] Dump Synthesized ACPI 6.4 & SMBIOS 3.0 Binary Tables ================"
cargo run --quiet -p sidekernel-backend-native --example dump_compliance_tables -- "${WORK_DIR}/tables"

echo ""
echo "================ [2/3] Build Static Musl Production sidekerneld ================"
cargo build --release --target x86_64-unknown-linux-musl -p sidekernel-daemon --bin sidekerneld
cp "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/sidekerneld" "${WORK_DIR}/sidekerneld"

echo ""
echo "================ [3/3] Run Containerized ACPICA iasl + dmidecode + Live 2-Kernel VMAware & S5 Proof ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage18c-oss-compliance:/inputs/stage18c:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage18c-audit:trixie \
  bash /inputs/stage18c/run-stage18c-in-container.sh

rm -rf "${WORK_DIR}"
