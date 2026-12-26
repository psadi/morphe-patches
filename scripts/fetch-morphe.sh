#!/usr/bin/env bash
# Download and checksum-verify the pinned Morphe Desktop CLI jar.
# Usage: fetch-morphe.sh <dest-jar>
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
DEST="${1:?usage: fetch-morphe.sh <dest-jar>}"
URL="$(jq -r '.morphe_desktop.url' "$ROOT/config/tools.json")"
WANT="$(jq -r '.morphe_desktop.sha256' "$ROOT/config/tools.json")"

if [ -f "$DEST" ] && [ "$(sha256_file "$DEST")" = "$WANT" ]; then
  log "Morphe CLI jar already present and verified: $DEST"
  exit 0
fi
mkdir -p "$(dirname "$DEST")"
log "Downloading Morphe Desktop CLI com $(jq -r '.morphe_desktop.version' "$ROOT/config/tools.json")"
curl -fsSL --retry 3 --retry-delay 5 "$URL" -o "${DEST}.tmp"
GOT="$(sha256_file "${DEST}.tmp")"
if [ "$GOT" != "$WANT" ]; then
  rm -f "${DEST}.tmp"
  die "Morphe CLI sha256 mismatch: expected $WANT got $GOT"
fi
mv "${DEST}.tmp" "$DEST"
log "Morphe CLI verified sha256=$GOT"
