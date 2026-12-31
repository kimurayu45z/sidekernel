#!/usr/bin/env bash
# Host-side detached Ed25519 attestation signer for M7.3c `build-record.toml`.
# NEVER run inside Docker; keep the private key strictly outside container mounts.
#
# Usage:
#   ./tools/edk2-builder/sign-build-record.sh <build-record.toml> <ed25519-private-key.pem>
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "Usage: $0 <build-record.toml> <ed25519-private-key.pem>" >&2
  exit 2
fi

RECORD_PATH="$1"
PRIV_KEY="$2"
SIG_PATH="${RECORD_PATH}.sig"

if [[ ! -f "${RECORD_PATH}" ]]; then
  echo "ERROR: build record not found: ${RECORD_PATH}" >&2
  exit 1
fi
if [[ ! -f "${PRIV_KEY}" ]]; then
  echo "ERROR: Ed25519 private key not found: ${PRIV_KEY}" >&2
  exit 1
fi

TMP_DIR="${XDG_RUNTIME_DIR:-/tmp}"
MSG_FILE="$(mktemp "${TMP_DIR}/sk-attest-XXXXXX.msg")"
trap 'rm -f "${MSG_FILE}"' EXIT

RECORD_SHA256="$(sha256sum "${RECORD_PATH}" | awk '{print $1}')"
printf 'sidekernel-edk2-build-record-v1\n%s\n' "${RECORD_SHA256}" > "${MSG_FILE}"

openssl pkeyutl -sign \
  -inkey "${PRIV_KEY}" \
  -rawin \
  -in "${MSG_FILE}" \
  -out "${SIG_PATH}"

SIG_LEN="$(wc -c < "${SIG_PATH}")"
if [[ "${SIG_LEN}" -ne 64 ]]; then
  echo "ERROR: expected raw 64-byte Ed25519 signature, got ${SIG_LEN} bytes" >&2
  rm -f "${SIG_PATH}"
  exit 1
fi

echo "Signed ${RECORD_PATH} -> ${SIG_PATH} (SHA-256: ${RECORD_SHA256})"
