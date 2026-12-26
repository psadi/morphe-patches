#!/usr/bin/env bash
# Ensure aapt, apksigner and zipalign are available; export ANDROID_TOOLS_DIR/PATH.
# Uses pre-installed Android SDK build-tools when present, otherwise downloads the
# pinned build-tools zip into .tools/ and verifies its checksum.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"

# Already available via explicit env / PATH / preinstalled SDK?
if [ -n "${ANDROID_TOOLS_DIR:-}" ] && [ -x "$ANDROID_TOOLS_DIR/apksigner" ] && [ -x "$ANDROID_TOOLS_DIR/aapt" ]; then
  log "Using ANDROID_TOOLS_DIR=$ANDROID_TOOLS_DIR"
else
  found_dir=""
  for base in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}"; do
    [ -n "$base" ] || continue
    while IFS= read -r d; do
      [ -d "$d" ] || continue
      if [ -x "$d/apksigner" ] && [ -x "$d/aapt" ] && [ -x "$d/zipalign" ]; then
        found_dir="$d"
        break
      fi
    done < <(compgen -G "$base/build-tools/*" | sort -Vr)
    [ -n "$found_dir" ] && break
  done
  if [ -n "$found_dir" ]; then
    ANDROID_TOOLS_DIR="$found_dir"
    log "Found Android build-tools in SDK: $ANDROID_TOOLS_DIR"
  elif command -v apksigner >/dev/null 2>&1 && command -v aapt >/dev/null 2>&1 && command -v zipalign >/dev/null 2>&1; then
    log "Using system aapt/apksigner/zipalign from PATH"
  else
    tools_dir="$ROOT/.tools/android-build-tools"
    want="$(jq -r '.android_build_tools.sha256' "$ROOT/config/tools.json")"
    url="$(jq -r '.android_build_tools.url' "$ROOT/config/tools.json")"
    existing_signer="$(find "$ROOT/.tools/android-build-tools" -maxdepth 2 -type f -name apksigner -perm -u+x -print -quit 2>/dev/null || true)"
    if [ -z "$existing_signer" ]; then
      mkdir -p "$ROOT/.tools"
      zip="$ROOT/.tools/android-build-tools.zip"
      if [ ! -f "$zip" ] || [ "$(sha256_file "$zip")" != "$want" ]; then
        log "Downloading Android build-tools (pinned)"
        curl -fsSL --retry 3 --retry-delay 5 "$url" -o "$zip.tmp"
        got="$(sha256_file "$zip.tmp")"
        if [ "$got" != "$want" ]; then
          rm -f "$zip.tmp"
          die "build-tools sha256 mismatch: expected $want got $got"
        fi
        mv "$zip.tmp" "$zip"
      fi
      rm -rf "$tools_dir"
      mkdir -p "$tools_dir"
      unzip -q "$zip" -d "$tools_dir"
    fi
    ANDROID_TOOLS_DIR="$(dirname "$(find "$tools_dir" -maxdepth 2 -type f -name apksigner | head -n1)")"
    [ -x "$ANDROID_TOOLS_DIR/apksigner" ] || die "failed to locate apksigner after extracting build-tools"
    log "Using downloaded Android build-tools: $ANDROID_TOOLS_DIR"
  fi
fi

if [ -n "${GITHUB_ENV:-}" ] && [ -n "${ANDROID_TOOLS_DIR:-}" ]; then
  echo "ANDROID_TOOLS_DIR=$ANDROID_TOOLS_DIR" >> "$GITHUB_ENV"
  echo "ANDROID_TOOLS_DIR=$ANDROID_TOOLS_DIR" >> "$GITHUB_PATH"
fi
if [ -n "${ANDROID_TOOLS_DIR:-}" ]; then
  export PATH="$ANDROID_TOOLS_DIR:$PATH"
fi
command -v apksigner >/dev/null 2>&1 || [ -x "${ANDROID_TOOLS_DIR:-/nonexistent}/apksigner" ] || die "apksigner unavailable"
command -v aapt >/dev/null 2>&1 || [ -x "${ANDROID_TOOLS_DIR:-/nonexistent}/aapt" ] || die "aapt unavailable"
command -v zipalign >/dev/null 2>&1 || [ -x "${ANDROID_TOOLS_DIR:-/nonexistent}/zipalign" ] || die "zipalign unavailable"
echo "ANDROID_TOOLS_DIR=${ANDROID_TOOLS_DIR:-PATH}"
