#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 MOK_PRIVATE_KEY MOK_CERT_DER [INPUT_KO] [OUTPUT_KO]" >&2
  exit 1
fi

KEY="$1"
CERT="$2"
SRC="${3:-driver/agentlens.ko}"
OUT="${4:-driver/agentlens.signed.ko}"
KVER="$(uname -r)"
SIGN_FILE="/usr/src/linux-headers-${KVER}/scripts/sign-file"

if [[ ! -x "$SIGN_FILE" ]]; then
  SIGN_FILE="/lib/modules/${KVER}/build/scripts/sign-file"
fi
if [[ ! -x "$SIGN_FILE" ]]; then
  echo "error: kernel scripts/sign-file not found for ${KVER}" >&2
  exit 1
fi
if [[ ! -f "$KEY" || ! -f "$CERT" ]]; then
  echo "error: MOK private key or certificate DER not found" >&2
  exit 1
fi
if [[ ! -f "$SRC" ]]; then
  echo "error: input module not found: $SRC" >&2
  exit 1
fi

cp "$SRC" "$OUT"
"$SIGN_FILE" sha256 "$KEY" "$CERT" "$OUT"
echo "signed module written to $OUT"
echo "enroll $(realpath "$CERT") with mokutil --import, then reboot into MOK manager"
