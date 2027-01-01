#!/usr/bin/env bash
# Stage 12B Host Orchestrator: Crown-Jewel Live Two-Kernel Windows 11 Proof (100% Zero Host Risk).
#
# Runs LIVE Debian Linux 6.12 + `kernel/sidekernel.ko` (`dry_run=0`) + REAL production `sidekerneld`
# on Host CPU 0 inside a disposable `--network=none --memory=6g` QEMU Q35 VT-d VM, dynamically
# booting BIT-FOR-BIT UNMODIFIED Microsoft Windows 11 Build 26300.9457 (SMP CPUs 1-2 + VT-d NVMe +
# bochs-display + qemu-xhci + TPM 2.0 CRB), capturing QMP PNG screenshots, and cleanly reclaiming
# all CPUs and PCIe hardware back to Linux 6.12!
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DURATION_SECS="${1:-120}"
ISO_PATH="${2:-/home/yu/Downloads/Windows11_Client_x64_ja-jp_26300_9457.iso}"
ELF_PATH="${3:-/scratch/worktrees/agy/sidekernel-edk2-out/SideKernelPayload.elf}"
LOCK_PATH="${REPO_ROOT}/firmware/edk2.lock"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage12b-work"
ARTIFACT_OUT="${4:-}"

if [[ ! -f "${ISO_PATH}" ]]; then
  echo "ERROR: missing Windows 11 ISO at ${ISO_PATH}" >&2
  exit 1
fi
if [[ ! -f "${ELF_PATH}" ]]; then
  echo "ERROR: missing SideKernelPayload.elf at ${ELF_PATH}" >&2
  exit 1
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/iso_boot" "${WORK_DIR}/build" "${WORK_DIR}/keys" "${WORK_DIR}/out"
cp "${ELF_PATH}" "${WORK_DIR}/SideKernelPayload.elf"
cp "${LOCK_PATH}" "${WORK_DIR}/edk2.lock"

echo "================ [1/5] Read-Only Extract Windows 11 Boot Files From ISO ================"
7z x -y "-o${WORK_DIR}/iso_boot" "${ISO_PATH}" efi boot bootmgr.efi sources/boot.wim >/dev/null
ls -lh "${WORK_DIR}/iso_boot/sources/boot.wim"

echo ""
echo "================ [2/5] Extract Microsoft Signer Certs & Build 1 GiB Win11 NVMe ESP ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage12b-daemon-live-win11:/inputs/stage12b:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage12b/prep-win11-nvme.sh

echo ""
echo "================ [3/5] Build Microsoft-Enrolled 256 KiB Authenticated SKNV NVRAM ================"
EXTRA_CERTS=()
for c in "${WORK_DIR}"/keys/ms_cert_*.der; do
  EXTRA_CERTS+=("${c}")
done
cargo run --quiet -p sidekernel-payload --example build_preseeded_nvram -- \
  "${WORK_DIR}/keys/pk.der" \
  "${WORK_DIR}/keys/kek.der" \
  "${EXTRA_CERTS[0]}" \
  "${WORK_DIR}/nvram_win11_256k.bin" \
  "${EXTRA_CERTS[@]:1}"

echo ""
echo "================ [4/5] Build Static Musl sidekerneld + Debian 6.12 sidekernel.ko + Initramfs ================"
cargo build --release --target x86_64-unknown-linux-musl -p sidekernel-daemon --bin sidekerneld
cp "${REPO_ROOT}/target/x86_64-unknown-linux-musl/release/sidekerneld" \
  "${WORK_DIR}/sidekerneld"

docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage12b-daemon-live-win11:/inputs/stage12b:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage9-ko:trixie \
  bash /inputs/stage12b/build-ko-initrd.sh "${DURATION_SECS}"

echo ""
echo "================ [5/5] Boot Live Two-Kernel VM: Debian Linux 6.12 + sidekerneld + Unmodified Windows 11 (${DURATION_SECS}s) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=6g --cpus=4 \
  -v "${REPO_ROOT}/tools/stage12b-daemon-live-win11:/inputs/stage12b:ro" \
  -v "${WORK_DIR}:/work_shared" \
  sidekernel-stage4-qemu:trixie \
  bash /inputs/stage12b/boot-stage12b-vm.sh "${DURATION_SECS}"

if [[ -n "${ARTIFACT_OUT}" && -f "${WORK_DIR}/out/best_win11_screen.png" ]]; then
  cp "${WORK_DIR}/out/best_win11_screen.png" "${ARTIFACT_OUT}"
  echo "[OK] Saved best live two-kernel Windows 11 screenshot to ${ARTIFACT_OUT}"
fi

rm -rf "${WORK_DIR}"
