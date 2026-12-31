#!/usr/bin/env bash
# Stage 9 Host Orchestrator: Disposable QEMU Linux 6.12 Live `kernel/sidekernel.ko` Verification.
#
# 100% Zero Host Risk:
# - NEVER loads `sidekernel.ko` on the host.
# - Runs exclusively inside an unprivileged `--network=none --memory=4g --cpus=4` Docker container
#   with QEMU TCG (zero `/dev/kvm`, zero `/dev/tpm*`, zero host device access).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE_NAME="sidekernel-stage9-ko:trixie"
WORK_DIR="/scratch/worktrees/agy/sidekernel-stage9-work"

if ! docker image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
  echo "================ [1/3] Building ${IMAGE_NAME} Docker Image ================"
  docker build -t "${IMAGE_NAME}" -f "${REPO_ROOT}/tools/stage9-ko-qemu/Dockerfile.stage9-ko" \
    "${REPO_ROOT}/tools/stage9-ko-qemu"
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"

echo "================ [2/3] Generating Rust KSTG v1 Staging Image ================"
cargo run --quiet -p sidekernel-backend-native --example build_kstg_smoke -- \
  "${WORK_DIR}/stage9.kstg" 1 1

echo "================ [3/3] Running Live sidekernel.ko Tests in Disposable QEMU Linux 6.12 VM ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${REPO_ROOT}/kernel:/inputs/kernel:ro" \
  -v "${REPO_ROOT}/tools/stage9-ko-qemu:/inputs/stage9:ro" \
  -v "${WORK_DIR}:/work_shared" \
  "${IMAGE_NAME}" \
  bash /inputs/stage9/run-stage9-in-container.sh

rm -rf "${WORK_DIR}"
