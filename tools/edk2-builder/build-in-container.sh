#!/usr/bin/env bash
# Hermetic M7.3c EDK II Universal Payload builder (runs INSIDE `Dockerfile.edk2-builder` with `--network=none`).
#
# Expected read-only mounts:
#   /inputs/edk2     Clean upstream checkout at 46548b1adac82211d8d11da12dd914f41e7aa775 (+ recursive submodules)
#   /inputs/firmware SideKernel `firmware/` directory (frozen `edk2.lock` + `SideKernelPkg/` + `patches/0001..0008`)
# Expected writable mount:
#   /out             Artifact output directory (`SideKernelPayload.elf`, `BuildReport.raw.txt`, `patched-tree.sha256`, `modules/`)
set -euo pipefail

export LC_ALL=C.UTF-8
export TZ=UTC
export SOURCE_DATE_EPOCH=1764547200
export PYTHONHASHSEED=0
export CLANG_BIN=/usr/lib/llvm-19/bin/

PINNED_COMMIT="46548b1adac82211d8d11da12dd914f41e7aa775"

PATCHES_DIR="${PATCHES_DIR:-/inputs/firmware/patches}"
if [[ ! -d /inputs/edk2/.git && ! -f /inputs/edk2/.git ]]; then
  echo "ERROR: /inputs/edk2 must be mounted read-only as a clean git checkout" >&2
  exit 1
fi
if [[ ! -d "${PATCHES_DIR}" ]]; then
  echo "ERROR: ${PATCHES_DIR}/0001..0008 not yet staged (complete Phase 1 patch authoring first)" >&2
  exit 1
fi

ACTUAL_HEAD="$(git --no-optional-locks -C /inputs/edk2 rev-parse HEAD)"
if [[ "${ACTUAL_HEAD}" != "${PINNED_COMMIT}" ]]; then
  echo "ERROR: /inputs/edk2 HEAD (${ACTUAL_HEAD}) != pinned ${PINNED_COMMIT}" >&2
  exit 1
fi

shopt -s nullglob
PATCHES=("${PATCHES_DIR}"/000[1-8]-*.patch)
if [[ "${#PATCHES[@]}" -ne 8 ]]; then
  echo "ERROR: expected exactly 8 ordered patches (0001..0008), found ${#PATCHES[@]}" >&2
  exit 1
fi

# 1. Reproduce exact `SKTREE-V1` patched source tree hash (matching `crates/firmware-audit` bit-for-bit).
rm -rf /work/stage_hash /work/build_ws /work/edk2_build
mkdir -p /work/stage_hash /work/build_ws /out/modules
git --no-optional-locks -C /inputs/edk2 archive --format=tar HEAD | tar -xf - -C /work/stage_hash
git -C /work/stage_hash init -q
for p in "${PATCHES[@]}"; do
  git -C /work/stage_hash apply "${p}"
done
python3 - <<'PY' > /out/patched-tree.sha256
import hashlib, os, struct

root = "/work/stage_hash"
files = []
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = sorted(d for d in dirnames if d != ".git")
    for fname in sorted(filenames):
        full = os.path.join(dirpath, fname)
        if not os.path.isfile(full):
            continue
        rel = os.path.relpath(full, root).replace("\\", "/")
        files.append((rel, full))
files.sort(key=lambda item: item[0])

# Binary framing matches `crates/firmware-audit/src/lib.rs::compute_directory_tree_sha256` bit-for-bit:
# "SKTREE-V1\n" || { u64_le(rel.len) || rel_utf8 || u64_le(file.len) || raw_sha256_32B }*
h = hashlib.sha256()
h.update(b"SKTREE-V1\n")
for rel, full in files:
    rel_b = rel.encode("utf-8")
    with open(full, "rb") as f:
        data = f.read()
    h.update(struct.pack("<Q", len(rel_b)))
    h.update(rel_b)
    h.update(struct.pack("<Q", len(data)))
    h.update(hashlib.sha256(data).digest())
print(h.hexdigest())
PY

# 2. Prepare actual build workspace (upstream + submodules) keeping `SideKernelPkg` external via PACKAGES_PATH.
cp -a /inputs/edk2/. /work/build_ws/
for p in "${PATCHES[@]}"; do
  git -C /work/build_ws apply "${p}"
done

make -C /work/build_ws/BaseTools -j4

export WORKSPACE=/work/build_ws
export PACKAGES_PATH=/work/build_ws:/inputs/firmware
export EDK_TOOLS_PATH=/work/build_ws/BaseTools
export PYTHON_COMMAND=/usr/bin/python3
# shellcheck source=/dev/null
set +u
source /work/build_ws/edksetup.sh BaseTools
set -u

# 3. Build fixed-address ET_EXEC Universal Payload + emit raw BuildReport (`-Y PCD -Y LIBRARY -Y FLASH -Y DEPEX`).
build \
  -p UefiPayloadPkg/UefiPayloadPkg.dsc \
  -a X64 \
  -b RELEASE \
  -t CLANGDWARF-NOPIE \
  -n 2 \
  -D BUILD_ARCH=X64 \
  -y /out/BuildReport.raw.txt \
  -Y PCD -Y LIBRARY -Y FLASH -Y DEPEX

# 4. Stage Multi-Slot Universal Payload ELFs covering all 3 standard `< 4 GiB` TOLUD archetypes
#    (`0x40000000` classic desktop/QEMU, `0x20000000` modern ReBAR LGA1700/AM5, `0x10000000` compact laptop)
#    plus default `SideKernelPayload.elf` and compiled X64 module `.efi` binaries into `/out`.
if [[ -n "${SIDEKERNEL_LOAD_ADDRESS:-}" ]]; then
  LOAD_ADDRESSES="${SIDEKERNEL_LOAD_ADDRESS}"
else
  LOAD_ADDRESSES="${SIDEKERNEL_LOAD_ADDRESSES:-0x40000000 0x20000000 0x10000000}"
fi

FIRST_SLOT_ELF=""
for addr in ${LOAD_ADDRESSES}; do
  slot_out="/out/SideKernelPayload-${addr}.elf"
  python3 /work/build_ws/UefiPayloadPkg/UniversalPayloadBuild.py \
    -a X64 \
    -b RELEASE \
    -t CLANGDWARF-NOPIE \
    --package-only \
    --LoadAddress "${addr}" \
    --build-dir /work/build_ws/Build/UefiPayloadPkgX64 \
    --output "${slot_out}"
  if [[ -z "${FIRST_SLOT_ELF}" ]]; then
    FIRST_SLOT_ELF="${slot_out}"
  fi
done

if [[ -f /out/SideKernelPayload-0x40000000.elf ]]; then
  cp -f /out/SideKernelPayload-0x40000000.elf /out/SideKernelPayload.elf
elif [[ -n "${FIRST_SLOT_ELF}" ]]; then
  cp -f "${FIRST_SLOT_ELF}" /out/SideKernelPayload.elf
fi

find /work/build_ws/Build/UefiPayloadPkgX64/RELEASE_CLANGDWARF-NOPIE/X64 \
  -path '*/OUTPUT/*.efi' -type f -exec cp -f {} /out/modules/ \;

echo "M7.3c container build complete. Outputs staged in /out:"
for addr in ${LOAD_ADDRESSES}; do
  echo "  - /out/SideKernelPayload-${addr}.elf"
done
echo "  - /out/SideKernelPayload.elf"
echo "  - /out/BuildReport.raw.txt"
echo "  - /out/patched-tree.sha256"
echo "  - /out/modules/*.efi"
echo "Next (on host): normalize BuildReport -> /out/build-report.toml, assemble /out/build-record.toml, and sign with sign-build-record.sh."
