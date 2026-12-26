#!/usr/bin/env bash
# Create a GitHub Release for one app and prune old releases beyond keeps_releases.
# Usage: release.sh <app-name>
# Env: GH_TOKEN (or GITHUB_TOKEN), GITHUB_REPOSITORY, FORCE (true/false), GITHUB_SHA
# Expected artifacts:
#   work/signed/<asset_name>  work/signed/metadata.json
#   work/scan/clamav.json     work/scan/virustotal.json
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
ROOT="$(repo_root)"
APP="${1:?usage: release.sh <app-name>}"
cd "$ROOT"

export GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
[ -n "$GH_TOKEN" ] || die "GH_TOKEN/GITHUB_TOKEN is not set"
REPO="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}"
FORCE="${FORCE:-false}"

META="work/signed/metadata.json"
[ -f "$META" ] || die "missing metadata: $META"
ASSET_NAME="$(jq -r '.asset_name' "$META")"
RELEASE_TAG="$(jq -r '.release_tag' "$META")"
BUNDLE_VERSION="$(jq -r '.bundle_version' "$META")"
STOCK_VERSION="$(jq -r '.stock_version' "$META")"
DISPLAY="$(jq -r '.display_name' "$META")"
KEEP="$(jq -r --arg a "$APP" '.[] | select(.name == $a) | .keeps_releases // 2' config/apps.json)"
SIGNED_APK="work/signed/$ASSET_NAME"
[ -f "$SIGNED_APK" ] || die "signed APK not found: $SIGNED_APK"
for f in work/scan/clamav.json work/scan/virustotal.json; do
  [ -f "$f" ] || die "scan report missing: $f"
done

# Defense in depth: both scan reports must say passed.
jq -e '.passed == true' work/scan/clamav.json >/dev/null || die "ClamAV report did not pass"
jq -e '.passed == true' work/scan/virustotal.json >/dev/null || die "VirusTotal report did not pass"

mkdir -p work/release
python3 scripts/build_release_notes.py \
  --metadata "$META" --apk "$SIGNED_APK" \
  --clamav work/scan/clamav.json --virustotal work/scan/virustotal.json \
  --notes-out work/release/release-notes.md \
  --build-info-out work/release/build-info.json

( cd work/signed && sha256sum "$ASSET_NAME" > ../release/SHA256SUMS )
cat work/release/SHA256SUMS

if gh release view "$RELEASE_TAG" -R "$REPO" >/dev/null 2>&1; then
  if [ "$FORCE" = "true" ]; then
    log "Force rebuild: deleting existing release/tag $RELEASE_TAG"
    gh release delete "$RELEASE_TAG" -R "$REPO" --yes --cleanup-tag
  else
    log "Release $RELEASE_TAG already exists and force=false; nothing to do"
    exit 0
  fi
fi

TITLE="${APP}-v${STOCK_VERSION} (morphe ${BUNDLE_VERSION})"
log "Creating release $RELEASE_TAG ($TITLE)"
gh release create "$RELEASE_TAG" \
  "$SIGNED_APK" \
  work/release/SHA256SUMS \
  work/release/build-info.json \
  -R "$REPO" \
  --target "${GITHUB_SHA:-main}" \
  --title "$TITLE" \
  --notes-file work/release/release-notes.md

RELEASE_URL="$(gh release view "$RELEASE_TAG" -R "$REPO" --json url -q .url)"

# Prune older releases for this app, keeping the newest $KEEP.
mapfile -t APP_TAGS < <(
  gh api --paginate "repos/$REPO/releases" | jq -sr --arg p "${APP}-v" '
      [ .[] | .[] | select(.tag_name | startswith($p)) ]
      | unique_by(.tag_name)
      | sort_by(.created_at)
      | reverse
      | .[].tag_name
    '
)
PRUNED=0
for ((i=KEEP; i<${#APP_TAGS[@]}; i++)); do
  tag="${APP_TAGS[$i]}"
  [ "$tag" = "$RELEASE_TAG" ] && continue
  log "Pruning old release $tag (keeping newest $KEEP for $APP)"
  gh release delete "$tag" -R "$REPO" --yes --cleanup-tag || warn "failed to prune $tag"
  PRUNED=$((PRUNED + 1))
done

log "Released $DISPLAY: $RELEASE_URL (pruned $PRUNED old release(s))"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### Released $DISPLAY"
    echo "- Tag: \`$RELEASE_TAG\`"
    echo "- URL: $RELEASE_URL"
    echo "- Asset: \`$ASSET_NAME\`"
    echo "- Pruned: $PRUNED old release(s); kept newest $KEEP"
    echo
  } >> "$GITHUB_STEP_SUMMARY"
fi
