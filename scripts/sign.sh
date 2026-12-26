#!/usr/bin/env bash
# Sign an unsigned patched APK in an isolated job and verify the certificate pin.
# Usage: sign.sh <app-name> <unsigned.apk> <signed.apk>
# Secrets (env): KEYSTORE_BASE64 required; KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD
# default to "Morphe" (Morphe Manager's exported keystore defaults).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
APP="${1:?usage: sign.sh <app-name> <unsigned.apk> <signed.apk>}"
UNSIGNED="${2:?usage: sign.sh <app-name> <unsigned.apk> <signed.apk>}"
OUT="${3:?usage: sign.sh <app-name> <unsigned.apk> <signed.apk>}"
cd "$ROOT"

[ -f "$UNSIGNED" ] || die "unsigned APK not found: $UNSIGNED"
[ -n "${KEYSTORE_BASE64:-}" ] || die "KEYSTORE_BASE64 secret is empty - add the exported Morphe Manager keystore (base64) to repository secrets"

FP_FILE="config/keystore-fingerprint.txt"
PIN="$(grep -vE '^[[:space:]]*(#|$)' "$FP_FILE" | head -n1 | tr -d ' :' | tr '[:upper:]' '[:lower:]' || true)"
if ! [[ "$PIN" =~ ^[0-9a-f]{64}$ ]]; then
  die "config/keystore-fingerprint.txt is not configured. Run scripts/print-keystore-fingerprint.sh on your exported keystore and commit the 64-hex SHA-256 fingerprint."
fi

KEYSTORE_PASSWORD="${KEYSTORE_PASSWORD:-Morphe}"
KEY_PASSWORD="${KEY_PASSWORD:-Morphe}"
KEY_ALIAS="${KEY_ALIAS:-Morphe}"
export KEYSTORE_PASSWORD KEY_PASSWORD

APKSIGNER="$(find_android_tool apksigner || true)"
ZIPALIGN="$(find_android_tool zipalign || true)"
AAPT="$(find_android_tool aapt || true)"
[ -n "$APKSIGNER" ] || die "apksigner not found (run scripts/setup-android-tools.sh)"
[ -n "$ZIPALIGN" ] || die "zipalign not found"
[ -n "$AAPT" ] || die "aapt not found"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
KS="$TMP/keystore.p12"
printf '%s' "$KEYSTORE_BASE64" | base64 -d > "$KS"
chmod 600 "$KS"
[ -s "$KS" ] || die "decoded keystore is empty - check the KEYSTORE_BASE64 secret"

mkdir -p "$(dirname "$OUT")"
ALIGNED="$TMP/aligned.apk"
log "Aligning unsigned APK"
"$ZIPALIGN" -p -f 4 "$UNSIGNED" "$ALIGNED"

log "Signing with alias '$KEY_ALIAS' and exported Morphe keystore"
"$APKSIGNER" sign \
  --ks "$KS" \
  --ks-key-alias "$KEY_ALIAS" \
  --ks-pass "env:KEYSTORE_PASSWORD" \
  --key-pass "env:KEY_PASSWORD" \
  --out "$OUT" \
  "$ALIGNED"
rm -f "$KS"

VERIFY_OUT="$("$APKSIGNER" verify --print-certs "$OUT" 2>&1)" || die "apksigner verify failed after signing: $VERIFY_OUT"
DIGESTS="$(printf '%s\n' "$VERIFY_OUT" | grep -oiE 'certificate SHA-256 digest:[[:space:]]*[0-9a-f]{64}' | awk '{print tolower($NF)}' | sort -u || true)"
[ -n "$DIGESTS" ] || die "could not read signing certificate digest from signed APK"
BAD="$(printf '%s\n' "$DIGESTS" | grep -vxF "$PIN" || true)"
[ -z "$BAD" ] || die "signed APK certificate mismatch! expected $PIN, got: $(printf '%s' "$DIGESTS" | tr '\n' ' ')"
[ "$DIGESTS" = "$PIN" ] || die "signed APK certificate $DIGESTS does not match pinned fingerprint $PIN"

WANT_PKG="$(jq -r --arg a "$APP" '.[] | select(.name == $a) | .patched_package' config/apps.json)"
GOT_PKG="$("$AAPT" dump badging "$OUT" 2>/dev/null | grep -oE "package: name='[^']*'" | head -n1 | sed -E "s/.*name='([^']*)'.*/\1/")"
[ "$GOT_PKG" = "$WANT_PKG" ] || die "signed APK package mismatch: expected $WANT_PKG got $GOT_PKG"

log "Signed APK verified: $OUT ($(du -h "$OUT" | cut -f1)), signer SHA-256 $PIN"
