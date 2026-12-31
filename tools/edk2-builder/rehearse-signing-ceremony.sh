#!/usr/bin/env bash
# Stage 4D: Offline Ed25519 Detached-Signature Ceremony Rehearsal.
#
# Exercises `tools/edk2-builder/sign-build-record.sh` end-to-end inside a scratch
# directory using an ephemeral Ed25519 keypair (NEVER touches `firmware/edk2.lock`
# in Git, NEVER writes outside `<scratch_dir>`):
#   1. Runs `audit_real_build --mint-verify` (generates ephemeral Ed25519 keypair,
#      invokes `sign-build-record.sh` -> raw 64-byte `.sig`, verifies
#      `EvidenceProvenance::ProductionVerified`).
#   2. Independently verifies the exact 64-byte `.sig` with `openssl pkeyutl -verify`.
#   3. Negative tamper test: flips 1 bit in a copied `.sig` and confirms `openssl`
#      rejects the tampered signature with non-zero exit code.
#
# Usage:
#   ./tools/edk2-builder/rehearse-signing-ceremony.sh <edk2_dir> <out_dir> <scratch_dir>
set -euo pipefail

if [[ "$#" -ne 3 ]]; then
  echo "Usage: $0 <edk2_dir> <out_dir> <scratch_dir>" >&2
  exit 2
fi

EDK2_DIR="$1"
OUT_DIR="$2"
SCRATCH_DIR="$3"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

echo "[Stage4D] Running audit_real_build --mint-verify (ephemeral Ed25519 ceremony)..."
cargo run -p sidekernel-firmware-audit --example audit_real_build -- \
  --mint-verify "${EDK2_DIR}" "${REPO_ROOT}/firmware/patches" "${OUT_DIR}" "${SCRATCH_DIR}"

REC="${SCRATCH_DIR}/out/build-record.toml"
SIG="${SCRATCH_DIR}/out/build-record.toml.sig"
PUB="${SCRATCH_DIR}/firmware/keys/builder-ed25519.pub.pem"

SIG_SIZE="$(wc -c < "${SIG}")"
if [[ "${SIG_SIZE}" -ne 64 ]]; then
  echo "[FAIL] Expected 64-byte Ed25519 signature, got ${SIG_SIZE}" >&2
  exit 1
fi

MSG="${SCRATCH_DIR}/verify.msg"
REC_SHA="$(sha256sum "${REC}" | awk '{print $1}')"
printf 'sidekernel-edk2-build-record-v1\n%s\n' "${REC_SHA}" > "${MSG}"

echo "[Stage4D] Independent OpenSSL Ed25519 verification of 64-byte detached .sig..."
openssl pkeyutl -verify -pubin -inkey "${PUB}" -rawin -in "${MSG}" -sigfile "${SIG}"

echo "[Stage4D] Negative tamper check (1-bit flip in .sig MUST fail verification)..."
BAD_SIG="${SCRATCH_DIR}/bad.sig"
python3 - "${SIG}" "${BAD_SIG}" <<'PY'
import pathlib, sys
b = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
b[0] ^= 0x01
pathlib.Path(sys.argv[2]).write_bytes(b)
PY
if openssl pkeyutl -verify -pubin -inkey "${PUB}" -rawin -in "${MSG}" -sigfile "${BAD_SIG}" >/dev/null 2>&1; then
  echo "[FAIL] Tampered Ed25519 signature unexpectedly verified!" >&2
  exit 1
fi

echo "[PASS] Stage 4D Offline Ed25519 Signing Ceremony Rehearsal SUCCEEDED (positive + tamper-reject)!"
