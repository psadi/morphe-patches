#!/usr/bin/env bash
# Print the SHA-256 fingerprint of an exported Morphe Manager keystore's certificate.
# Usage: print-keystore-fingerprint.sh <Morphe.keystore>
# Env: KEYSTORE_PASSWORD / KEY_ALIAS (defaults: Morphe / Morphe)
set -euo pipefail
KS="${1:?usage: print-keystore-fingerprint.sh <Morphe.keystore>}"
[ -f "$KS" ] || { echo "keystore not found: $KS" >&2; exit 1; }
PASS="${KEYSTORE_PASSWORD:-Morphe}"
ALIAS="${KEY_ALIAS:-Morphe}"
KEYTOOL="${JAVA_HOME:+$JAVA_HOME/bin/}keytool"
command -v "$KEYTOOL" >/dev/null 2>&1 || KEYTOOL=keytool
OUT="$("$KEYTOOL" -list -v -keystore "$KS" -storepass "$PASS" -alias "$ALIAS" 2>&1)" || {
  printf '%s\n' "$OUT" >&2
  echo "Failed to open keystore. If you changed the alias/password, set KEY_ALIAS and KEYSTORE_PASSWORD." >&2
  exit 1
}
FP="$(printf '%s\n' "$OUT" | awk 'tolower($0) ~ /sha256:/ {sub(/.*[Ss][Hh][Aa]256:[[:space:]]*/, ""); print; exit}' | tr -d ': ' | tr '[:upper:]' '[:lower:]')"
[[ "$FP" =~ ^[0-9a-f]{64}$ ]] || { echo "Could not parse SHA256 fingerprint" >&2; exit 1; }
echo "$FP"
echo "---" >&2
echo "Commit this fingerprint into config/keystore-fingerprint.txt:" >&2
echo "$FP" >&2
echo "Keep the keystore file and its password private. Never commit the .p12/.keystore." >&2
