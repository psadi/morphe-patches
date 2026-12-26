#!/usr/bin/env bash
# Patch a stock APK/APKM with the pinned Morphe CLI, unsigned, no secrets.
# Usage:
#   patch.sh --jar JAR --bundle MPP --options JSON --stock FILE --out APK --result JSON --tmp DIR
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
cd "$ROOT"

JAR="" BUNDLE="" OPTIONS="" STOCK="" OUT="" RESULT="" TMP=""
while [ $# -gt 0 ]; do
  case "$1" in
    --jar) JAR="$2"; shift 2;;
    --bundle) BUNDLE="$2"; shift 2;;
    --options) OPTIONS="$2"; shift 2;;
    --stock) STOCK="$2"; shift 2;;
    --out) OUT="$2"; shift 2;;
    --result) RESULT="$2"; shift 2;;
    --tmp) TMP="$2"; shift 2;;
    *) die "unknown argument: $1";;
  esac
done
for v in JAR BUNDLE OPTIONS STOCK OUT RESULT TMP; do
  [ -n "${!v}" ] || die "patch.sh: missing --${v,,}"
done
for f in "$JAR" "$BUNDLE" "$OPTIONS" "$STOCK"; do
  [ -f "$f" ] || die "patch.sh: file not found: $f"
done
mkdir -p "$(dirname "$OUT")" "$(dirname "$RESULT")" "$TMP" work/morphe-data
export MORPHE_DATA_DIR="$ROOT/work/morphe-data"

LOG="$(dirname "$OUT")/patch.log"
log "Patching $(basename "$STOCK") with $(basename "$BUNDLE") -> $OUT"
set +e
java -jar "$JAR" patch \
  -p "$BUNDLE" \
  --options-file "$OPTIONS" \
  --exclusive \
  --unsigned \
  --result-file "$RESULT" \
  --out "$OUT" \
  --temporary-files-path "$TMP" \
  "$STOCK" 2>&1 | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[ "$rc" -eq 0 ] || die "morphe-desktop patch exited $rc (see $LOG)"
[ -f "$OUT" ] || die "morphe-desktop reported success but produced no output APK"
[ -f "$RESULT" ] || die "morphe-desktop produced no result JSON"
log "Patch OK: $OUT ($(du -h "$OUT" | cut -f1))"
