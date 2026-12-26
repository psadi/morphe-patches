#!/usr/bin/env bash
# Shared shell helpers for the Morphe build pipeline.

set -euo pipefail

log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
warn() { printf '[%s] WARN: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; exit 1; }

repo_root() {
  cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd
}

sha256_file() {
  sha256sum "$1" | awk '{print $1}'
}

# Locate an Android build-tool binary (aapt, apksigner, zipalign).
find_android_tool() {
  local name="$1" d
  if [ -n "${ANDROID_TOOLS_DIR:-}" ] && [ -x "$ANDROID_TOOLS_DIR/$name" ]; then
    printf '%s\n' "$ANDROID_TOOLS_DIR/$name"
    return 0
  fi
  for base in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}"; do
    [ -n "$base" ] || continue
    while IFS= read -r d; do
      [ -d "$d" ] || continue
      if [ -x "$d/$name" ]; then printf '%s\n' "$d/$name"; return 0; fi
    done < <(compgen -G "$base/build-tools/*" | sort -Vr)
  done
  command -v "$name" 2>/dev/null && return 0
  return 1
}

# Append a KEY=VALUE line to $GITHUB_OUTPUT when running in Actions.
github_output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
  fi
  printf '%s=%s\n' "$1" "$2" >&2
}

app_field() {
  # app_field <apps.json> <app> <jq expression>
  jq -r --arg a "$2" ".[] | select(.name == \$a) | ${3}" "$1"
}
