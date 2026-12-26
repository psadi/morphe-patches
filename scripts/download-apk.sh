#!/usr/bin/env bash
# Download and verify a stock APK/APKM for an app into work/stock/.
# Usage: download-apk.sh <app-name> <version>
# Prints the stock path on stdout; writes stock_path to GITHUB_OUTPUT.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
APP="${1:?usage: download-apk.sh <app-name> <version>}"
VERSION="${2:?usage: download-apk.sh <app-name> <version>}"
cd "$ROOT"

OUT="$(python3 scripts/download_apk.py --app "$APP" --version "$VERSION")"
[ -f "$OUT" ] || die "download_apk.py returned missing path: $OUT"
github_output stock_path "$OUT"
printf '%s\n' "$OUT"
