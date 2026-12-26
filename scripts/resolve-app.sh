#!/usr/bin/env bash
# Resolve one app's latest stable patch bundle, compatible stock version and skip decision.
# Usage: resolve-app.sh <app-name> [force]
# Writes work/resolved.json and GitHub outputs: source_repo, bundle_tag, bundle_version,
# bundle_asset, mpp_path, target_version, stock_ext, release_tag, skip, stock_package,
# patched_package, display_name.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
APP="${1:?usage: resolve-app.sh <app-name> [force]}"
FORCE="${2:-false}"
cd "$ROOT"

CFG="$(jq -c --arg a "$APP" '.[] | select(.name == $a)' config/apps.json)"
[ -n "$CFG" ] || die "unknown app '$APP' in config/apps.json"
SOURCE_REPO="$(jq -r '.source_repo' <<<"$CFG")"
STOCK_PKG="$(jq -r '.package' <<<"$CFG")"
PATCHED_PKG="$(jq -r '.patched_package' <<<"$CFG")"
DISPLAY_NAME="$(jq -r '.display_name' <<<"$CFG")"
STOCK_EXT="$(jq -r '.apkmirror.format' <<<"$CFG")"
[ "$STOCK_EXT" = "apkm" ] || STOCK_EXT="apk"

mkdir -p work/bundles work/tools work/out work/stock work/release
JAR="work/tools/morphe-desktop.jar"
bash scripts/fetch-morphe.sh "$JAR"

log "Resolving latest stable release of $SOURCE_REPO for $APP"
REL_JSON="$(gh api "repos/$SOURCE_REPO/releases/latest")"
BUNDLE_TAG="$(jq -r '.tag_name // empty' <<<"$REL_JSON")"
[ -n "$BUNDLE_TAG" ] || die "no tag_name in latest release of $SOURCE_REPO"
BUNDLE_VERSION="${BUNDLE_TAG#v}"
ASSET_NAME="$(jq -r '[.assets[] | select(.name | test("^patches-.*\\.mpp$"))][0].name // empty' <<<"$REL_JSON")"
[ -n "$ASSET_NAME" ] || die "no patches-*.mpp asset in $SOURCE_REPO release $BUNDLE_TAG"

MPP_DIR="work/bundles/$APP"
mkdir -p "$MPP_DIR"
gh release download "$BUNDLE_TAG" -R "$SOURCE_REPO" -p "$ASSET_NAME" -D "$MPP_DIR" --clobber
MPP_PATH="$MPP_DIR/$ASSET_NAME"
[ -f "$MPP_PATH" ] || die "failed to download $ASSET_NAME from $SOURCE_REPO@$BUNDLE_TAG"
log "Bundle $SOURCE_REPO@$BUNDLE_TAG -> $MPP_PATH ($(du -h "$MPP_PATH" | cut -f1))"

log "Resolving compatible stock version for $STOCK_PKG via list-versions"
LIST_OUT="$(java -jar "$JAR" list-versions --patches="$MPP_PATH" -f "$STOCK_PKG" 2>&1)"
TARGET_VERSION="$(python3 scripts/select_version.py <<<"$LIST_OUT")" || {
  printf '%s\n' "$LIST_OUT" >&2
  die "could not determine a compatible version for $STOCK_PKG from $SOURCE_REPO@$BUNDLE_TAG"
}
[ -n "$TARGET_VERSION" ] || die "empty target version"
TARGET_VERSION="$(printf '%s' "$TARGET_VERSION" | tr -d '\r\n')"
RELEASE_TAG="${APP}-v${TARGET_VERSION}-m${BUNDLE_VERSION}"

EXISTS="false"
if [ -n "${GITHUB_REPOSITORY:-}" ]; then
  if gh release view "$RELEASE_TAG" -R "$GITHUB_REPOSITORY" >/dev/null 2>&1; then
    EXISTS="true"
  fi
fi
SKIP="false"
if [ "$EXISTS" = "true" ] && [ "$FORCE" != "true" ]; then
  SKIP="true"
elif [ "$EXISTS" = "true" ] && [ "$FORCE" = "true" ]; then
  log "Release $RELEASE_TAG already exists; force=true so it will be rebuilt and replaced"
fi

cat > work/resolved.json <<EOF
{
  "app": "$APP",
  "display_name": "$DISPLAY_NAME",
  "source_repo": "$SOURCE_REPO",
  "bundle_tag": "$BUNDLE_TAG",
  "bundle_version": "$BUNDLE_VERSION",
  "bundle_asset": "$ASSET_NAME",
  "mpp_path": "$MPP_PATH",
  "stock_package": "$STOCK_PKG",
  "patched_package": "$PATCHED_PKG",
  "target_version": "$TARGET_VERSION",
  "stock_ext": "$STOCK_EXT",
  "release_tag": "$RELEASE_TAG",
  "skip": $SKIP
}
EOF

if [ "$SKIP" = "true" ]; then
  log "SKIP $APP: release $RELEASE_TAG already exists (use force=true to rebuild)"
else
  log "RESOLVED $APP: stock=$TARGET_VERSION bundle=$BUNDLE_VERSION tag=$RELEASE_TAG"
fi

for kv in \
  "source_repo=$SOURCE_REPO" \
  "bundle_tag=$BUNDLE_TAG" \
  "bundle_version=$BUNDLE_VERSION" \
  "bundle_asset=$ASSET_NAME" \
  "mpp_path=$MPP_PATH" \
  "target_version=$TARGET_VERSION" \
  "stock_ext=$STOCK_EXT" \
  "release_tag=$RELEASE_TAG" \
  "skip=$SKIP" \
  "stock_package=$STOCK_PKG" \
  "patched_package=$PATCHED_PKG" \
  "display_name=$DISPLAY_NAME"; do
  github_output "${kv%%=*}" "${kv#*=}"
done

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### $DISPLAY_NAME"
    echo "- Source: \`$SOURCE_REPO@$BUNDLE_TAG\`"
    echo "- Stock version: \`$TARGET_VERSION\`"
    echo "- Release tag: \`$RELEASE_TAG\`"
    if [ "$SKIP" = "true" ]; then
      echo "- Result: **skipped** (release already exists; use force to rebuild)"
    else
      echo "- Result: building"
    fi
    echo
  } >> "$GITHUB_STEP_SUMMARY"
fi
