#!/usr/bin/env bash
# Offline Docker Kbuild compile & symbol audit for `kernel/sidekernel.ko`.
#
# Safety guarantees:
# - Compiles strictly inside an unprivileged `--network=none` container against Debian Linux headers.
# - NEVER executes `insmod`, `modprobe`, or touches `/lib/modules` on the host machine.
# - Stages a clean temporary copy of `kernel/` under `/scratch/worktrees/agy/sidekernel-kbuild-work`
#   so the git working tree stays clean of `.ko`/`.o`/`.mod.c` artifacts.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE_NAME="sidekernel-kbuild:trixie"
WORK_DIR="/scratch/worktrees/agy/sidekernel-kbuild-work"

if ! docker image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
  echo "================ [1/2] Building ${IMAGE_NAME} Docker Kbuild Image ================"
  docker build -t "${IMAGE_NAME}" -f "${REPO_ROOT}/tools/kbuild-docker/Dockerfile.kbuild" \
    "${REPO_ROOT}/tools/kbuild-docker"
fi

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}/kernel"
cp -a "${REPO_ROOT}/kernel/." "${WORK_DIR}/kernel/"

echo "================ [2/2] Compiling kernel/sidekernel.ko (offline, -Wall -Werror) ================"
docker run --rm --user "$(id -u):$(id -g)" --network=none --memory=4g --cpus=4 \
  -v "${WORK_DIR}/kernel:/work/kernel" \
  "${IMAGE_NAME}" \
  bash -c '
    set -euo pipefail
    KDIR="$(echo /lib/modules/*-amd64/build | awk "{print \$1}")"
    if [[ ! -d "${KDIR}" ]]; then
      echo "ERROR: linux-headers build dir not found under /lib/modules" >&2
      exit 1
    fi
    echo "[Kbuild] Using KDIR=${KDIR}"
    make -C "${KDIR}" M=/work/kernel KCFLAGS="-Wall -Werror" modules
    echo ""
    echo "=== modinfo sidekernel.ko ==="
    /usr/sbin/modinfo /work/kernel/sidekernel.ko
    echo ""
    echo "=== Undefined external kernel symbols (nm -u) ==="
    nm -u /work/kernel/sidekernel.ko | sort -u
    echo ""
    echo "[PASS] kernel/sidekernel.ko compiled cleanly with -Wall -Werror!"
  '

rm -rf "${WORK_DIR}"
