#!/usr/bin/env bash
# Refresh the committed patches/<app>.json snapshots from the latest stable bundles
# and current config/apps.json selections. Used locally when reviewing selection changes;
# CI generates its own options file from the freshly resolved bundle on every build.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
cd "$ROOT"
JAR="work/tools/morphe-desktop.jar"
bash scripts/fetch-morphe.sh "$JAR"

for app in $(jq -r '.[].name' config/apps.json); do
  repo="$(jq -r --arg a "$app" '.[] | select(.name == $a) | .source_repo' config/apps.json)"
  pkg="$(jq -r --arg a "$app" '.[] | select(.name == $a) | .package' config/apps.json)"
  rel="$(gh api "repos/$repo/releases/latest")"
  tag="$(jq -r '.tag_name' <<<"$rel")"
  asset="$(jq -r '[.assets[] | select(.name | test("^patches-.*\\.mpp$"))][0].name // empty' <<<"$rel")"
  [ -n "$asset" ] || die "$repo@$tag has no patches-*.mpp asset"
  dir="work/snapshots/$app"
  mkdir -p "$dir" patches
  gh release download "$tag" -R "$repo" -p "$asset" -D "$dir" --clobber
  java -jar "$JAR" options-create -p "$dir/$asset" -f "$pkg" -o "$dir/options-default.json" >/dev/null
  python3 scripts/filter_options.py --default "$dir/options-default.json" --apps config/apps.json --app "$app" --out "patches/$app.json"
  echo "Refreshed patches/$app.json from $repo@$tag" >&2
done
