# morphe-patches

Personal automation for patching Android apps with **Morphe** in GitHub Actions and
delivering the results to **ObtainX** on the phone for silent updates via Shizuku.

Repo: <https://github.com/psadi/morphe-patches>

It does **not** fork or reimplement any patch logic. Every build:

1. Resolves the latest **stable** patch bundle (`.mpp`) from the upstream patch repos.
2. Resolves the compatible stock version via the official **Morphe Desktop CLI**
   (`list-versions`).
3. Downloads the exact unmodified stock APK/APKM from APKMirror (free sources only) and
   verifies every nested APK's vendor signing certificate against pinned fingerprints.
4. Builds a deterministic Morphe options file from the patch selections exported from
   Morphe Manager.
5. Patches **unsigned** in a job with **zero secrets** using the pinned official
   `morphe-desktop` jar.
6. Signs in an **isolated job** with the keystore exported from Morphe Manager
   (`KEYSTORE_BASE64` secret), checking the signing certificate SHA-256 against a pin.
7. Runs a **ClamAV + VirusTotal** scan gate (fail-closed) before anything is published.
8. Publishes a per-app GitHub Release containing the patched APK, `SHA256SUMS` and
   `build-info.json` (with scan summaries). Old releases are pruned to the newest 2.
9. ObtainX points at this repo's GitHub Releases and silently installs updates with
   Shizuku, in place over the existing Manager-patched apps because the signing key is
   the same.

## Apps and patch sources

| App | Patched package | Patch source | Input format |
|---|---|---|---|
| Reddit | `com.reddit.frontpage` | official `MorpheApp/morphe-patches` | APKM |
| LinkedIn | `com.linkedin.android` | `amfakh/fakh-patches` | APK |
| Discord | `com.discord` | `Kevz-ozz/Bettercord-Patches` | APKM |
| GboardWu | `dev.jason.com.google.android.inputmethod.latin` | `jasonwu1994/Gboard-patches` + `Package Rename` | APKM (arm64-v8a, Android 12L+) |
| X | `com.twitter.android` | `crimera/piko` | APKM |

Selections per app are the exact patch sets from `config/manager-export.json` (exported
from the phone's Morphe Manager). Only the official bundle covers Reddit; the other four
are the same third-party sources already used on the phone. The stable channel is used
for every source; prereleases/experimental versions are disabled.

## Repository layout

```
.github/workflows/
  build.yml            cron 2x/day + workflow_dispatch + config/patch pushes; preflight check
  app-build.yml        reusable per-app pipeline: patch -> sign -> scan -> release
  keepalive.yml        weekly empty commit so GitHub does not disable scheduled workflows
  ci.yml               JSON/config/shell/Python checks, no secrets
config/
  apps.json            app matrix + selected_patches (from Manager export)
  manager-export.json  latest Morphe Manager settings export (no token)
  scan-policy.json     ClamAV/VirusTotal thresholds + allowlist
  expected-signatures.json  pinned vendor certificate SHA-256s per package
  keystore-fingerprint.txt  pinned CI signing certificate SHA-256 (fill during setup)
  tools.json           pinned morphe-desktop jar/checksum + Android build-tools zip/checksum
patches/<app>.json     options-file snapshots for review (CI regenerates per build)
scripts/               pipeline scripts (download, verify, patch, sign, scan, release, ...)
obtainium-config.json  one-tap import config for ObtainX
```

## Setup (one-time, ~10 minutes)

### 1. Export the Morphe Manager keystore and commit its fingerprint

In Morphe Manager on the phone: **Settings → Signing key → Export**. Save
`Morphe.keystore` somewhere private. Never commit this file.

From a machine with Java 21 installed and this repo checked out:

```bash
bash scripts/print-keystore-fingerprint.sh /path/to/Morphe.keystore
# prints a 64-hex SHA-256 fingerprint
```

Put that fingerprint into `config/keystore-fingerprint.txt` (replace the placeholder line),
commit and push. If you changed the Manager keystore alias/password, pass
`KEY_ALIAS=... KEYSTORE_PASSWORD=... bash scripts/print-keystore-fingerprint.sh ...`.

Using the exported Manager keystore is what makes Android accept CI-built APKs as
in-place updates over your currently installed patched apps. A different key would force
uninstall/reinstall and lose app data.

### 2. Add GitHub Actions secrets

Repo → **Settings → Secrets and variables → Actions → New repository secret**:

| Secret | Value |
|---|---|
| `KEYSTORE_BASE64` | `base64 -w0 /path/to/Morphe.keystore` (single line) |
| `VT_API_KEY` | VirusTotal API key (free account) |
| `KEYSTORE_PASSWORD` | optional; only if not `Morphe` |
| `KEY_ALIAS` | optional; only if not `Morphe` |
| `KEY_PASSWORD` | optional; only if not `Morphe` |

The keystore is only decoded in the `sign` job; the `patch` job runs with no secrets.

### 3. First run

Actions → **Build patched APKs** → **Run workflow** → set `apps` to `reddit` (or leave
blank for all five), `force` off. Start with Reddit: it is the official bundle and a small
92 MB build.

The `preflight` job skips builds and warns until both secrets and the keystore
fingerprint are configured (so the repo never silently publishes unsigned or unscanned
APKs). Once setup is complete, a normal run:

- `patch`: resolves bundle + version, downloads/verifies stock, patches unsigned, asserts
  every selected patch was applied and package/version match.
- `sign`: signs with the exported keystore and verifies the pinned certificate
  fingerprint.
- `scan`: ClamAV + VirusTotal; the job fails and no release is created on policy breach or
  any API/scan error.
- `release`: creates tag `<app>-v<version>-m<bundleVersion>` with title
  `<app>-v<version> (morphe <bundleVersion>)` and assets `<app>-v<version>.apk`,
  `SHA256SUMS`, `build-info.json`.

### 4. ObtainX on the phone

1. Copy `obtainium-config.json` to the phone and import it into ObtainX
   (Add Apps → Import / backup import, depending on the ObtainX version).
2. The config adds five entries pointing at `https://github.com/psadi/morphe-patches`,
   each filtering releases by title `^<app>-v` and matching `<app>-v*.apk`.
3. In ObtainX set the install method to **Shizuku** (or InstallerX Revived if you prefer);
   grant the needed permissions. Enable background update checks.
4. For GboardWu, after installing enable **GboardWu** in Android keyboard settings.
5. For GboardWu specifically, ObtainX tracks the renamed package
   `dev.jason.com.google.android.inputmethod.latin`.

Updates after that are fully unattended as long as Shizuku is running. Note: wireless
debugging Shizuku must be restarted after a phone reboot; root-started Shizuku survives
reboots. ObtainX still auto-downloads and prompts if Shizuku is unavailable.

## How trigger/skip logic works

- Cron runs at **05:17 and 17:17 UTC** daily; manual dispatch and pushes touching
  `config/**`, `patches/**`, or the build workflows also trigger builds.
- For each app, `resolve-app.sh` resolves the latest stable bundle release and the
  newest compatible stock version (`list-versions`, sorted numerically descending). If
  release tag `<app>-v<version>-m<bundleVersion>` already exists, the app is skipped
  (a cheap no-op for most cron runs).
- `workflow_dispatch` with `force=true` rebuilds anyway: the release tag is deleted and
  recreated, giving it a fresh release date so ObtainX registers an update.
- `workflow_dispatch` `apps` accepts a comma-separated subset (e.g. `reddit,x`).
- GitHub disables scheduled workflows after 60 days without repository activity; the
  weekly `keepalive.yml` empty commit resets that timer.

## Scan gate policy

`config/scan-policy.json` governs VirusTotal v3 results (ClamAV blocks on any detection
not matching `clamav_allow`):

- Fail on any **non-allowlisted malicious** verdict (`max_malicious: 0`).
- Fail on more than 3 **non-allowlisted suspicious** verdicts (`max_suspicious: 3`).
- Fail on any **named malware family** label (`named_threat_regex`: trojan, banker,
  spyware, dropper, joker, stealer, ransomware, backdoor, sms fraud, rat).
- Allowlisted **known repack false positives** (ignored before counting):
  - `BitDefenderFalx` `Riskware.Repack.*`
  - `Google` suspicious / `Detected`
  - `Ikarus` `Trojan-Dropper.AndroidOS.Agent` (known piko/ReVanced false positive)
  - any label starting with `PUA`, `Riskware` or `Hacktool`
- Any upload/API/timeout/analysis error **fails closed** — no release without a completed
  scan (ClamAV DB update errors likewise fail).

VirusTotal public API notes: 500 requests/day, 4 requests/minute. Files <32 MB use
`POST /files`; larger files (Discord, X, Reddit APKMs) use `GET /files/upload_url` then
upload to that one-time URL (up to 650 MB). New-file uploads and analysis polling do not
consume the daily quota. Files uploaded to VirusTotal are shared with security vendors and
searchable by hash — acceptable here because the APK is published publicly anyway.

Reports are uploaded as workflow artifacts and summarized in release notes; tune the
allowlist if a legitimate engine false-positive appears, and re-run.

## Refreshing selections after changing Morphe Manager

1. In Morphe Manager: **Settings → Morphe settings → Export** (tick *Sources* and *Patch
   selections*). Ensure "Include GitHub PAT in exports" is off (it is off in the current
   export). Save the JSON.
2. Replace `config/manager-export.json` with the new export.
3. Update `config/apps.json` selected lists:

   ```bash
   python3 scripts/convert_manager_export.py --export config/manager-export.json --apps config/apps.json --out config/apps.json
   ```

4. Optionally refresh the committed snapshots (needs `gh` + Java 21):

   ```bash
   bash scripts/refresh-patches-snapshots.sh
   ```

5. Commit and push. A push touching `config/**` or `patches/**` triggers a build.
   CI always regenerates the effective options file from `config/apps.json` selected
   patches + the freshly resolved bundle, so stale `patches/*.json` snapshots never affect
   builds. If a selected patch no longer exists in a new bundle, the build fails loudly
   (`filter_options.py`) instead of silently dropping it.

App metadata (APKMirror paths, package names, patched package names, `keeps_releases`)
lives in `config/apps.json`. `scripts/convert_manager_export.py` only rewrites
`selected_patches`.

## Local dry run

Prereqs: Java 21, Python 3.12+ with `pip install -r requirements.txt`, `gh` authenticated,
Android build-tools available (`ANDROID_TOOLS_DIR` or automatic download via
`scripts/setup-android-tools.sh`), and for Discord's Cloudflare-protected page:
`playwright install chromium`.

```bash
# Resolve latest bundle + target version (writes work/resolved.json + prints outputs)
export PATH="$(dirname "$(readlink -f "$(command -v java)")"):$PATH"
bash scripts/resolve-app.sh reddit false

# Optional: reuse a stock APK already downloaded/verified
# cp your.apkm work/stock/reddit-<version>.apkm

bash scripts/download-apk.sh reddit <target_version>
java -jar work/tools/morphe-desktop.jar options-create \
  --patches work/bundles/reddit/patches-*.mpp -f com.reddit.frontpage -o work/options-default.json
python3 scripts/filter_options.py --default work/options-default.json --apps config/apps.json --app reddit --out work/options.json
bash scripts/patch.sh --jar work/tools/morphe-desktop.jar --bundle work/bundles/reddit/patches-*.mpp \
  --options work/options.json --stock work/stock/reddit-<target_version>.apkm \
  --out work/out/reddit-unsigned.apk --result work/out/result.json --tmp work/tmp
python3 scripts/assert_patch.py --app reddit --apk work/out/reddit-unsigned.apk --result work/out/result.json \
  --version <target_version> --bundle-version <bundle_version> --bundle-tag <bundle_tag> \
  --source-repo MorpheApp/morphe-patches --stock work/stock/reddit-<target_version>.apkm \
  --metadata-out work/release/metadata.json
```

Signing and scanning are intentionally left to the CI jobs (they require the real
secrets); for a local signing test generate a throwaway PKCS12 keystore with alias/password
`Morphe` and temporarily point `config/keystore-fingerprint.txt` at its fingerprint, then
restore the placeholder.

## Security / trust notes

- **No secrets in the patch job.** The standalone `sign` job alone receives
  `KEYSTORE_*`; the standalone `scan` job alone receives `VT_API_KEY`. The patch job only
  has `contents: read`.
- **No `pull_request_target`.** `ci.yml` runs on `pull_request` without secrets.
- **Pinned inputs:** Actions pinned by commit SHA; Morphe CLI jar and Android build-tools
  zip pinned by SHA-256 (`config/tools.json`); bundle source repos fixed in
  `config/apps.json`; stock APK/APKM vendor certs pinned in
  `config/expected-signatures.json`; CI signing cert pinned in
  `config/keystore-fingerprint.txt`.
- **Signature verification is mandatory.** `verify_stock.py` rejects tampered,
  wrong-package, wrong-version, or attacker-re-signed downloads (APKPure/mirror history
  shows why this matters).
- **Never commit** the keystore, its base64, or `work/` outputs. `.gitignore`
  excludes `*.keystore`, `*.p12`, `*.jks`, `*.pfx`, `*.b64`, `.env`.
- If a third-party patch source repository is compromised or changes its signing key,
  Morphe CLI bundle signature verification fails the patch step; treat those failures as
  a stop signal.
- Committing the fingerprint is safe (it is a public certificate digest, not a secret).
- **Legal:** automated patching/signing does not grant redistribution rights for
  proprietary apps. This repo is public and hosts patched APKs; that carries takedown
  risk. It is intended for personal use with apps you already own/license. Keep the repo
  private if that matters more than ObtainX's no-token setup; note ObtainX can use a
  read-only PAT for private repos but verify that on-device first.

## Known limitations / troubleshooting

- **Shizuku** must be running for silent installs; after reboot restart it (root-started
  survives reboot).
- **ObtainX signature mismatch:** means the CI keystore cert differs from what is
  currently installed. Confirm `config/keystore-fingerprint.txt` matches the exported
  Manager keystore, and that the ObtainX entry uses the right package (GboardWu is
  `dev.jason.com.google.android.inputmethod.latin`).
- **APKMirror downloads:** curl_cffi handles most pages; Discord triggers Cloudflare and
  uses headless Chromium via Playwright (installed automatically only when a patch job
  runs). If APKMirror changes markup, `apkmirror-dl.py` logs available rows and fails the
  app without blocking others (`fail-fast: false`).
- **GboardWu:** builds the exact `18.8.3.1022711984-release-arm64-v8a` from the bundle's
  compatibility list with the "Android 12L+" APKM variant; stock version, ABI, package
  rename and signing are asserted after building. Options default from the patch bundle
  keep the package `dev.jason.com.google.android.inputmethod.latin` and app name
  `GboardWu`.
- **Discord/X/Runtime bundle caveat:** Discord's in-app OTA JS bundle updates can silently
  revert patched features until the next CI rebuild; this is inherent to Discord patching
  (same as the on-device Manager setup).
- **Scan false positives:** patched+re-signed APKs routinely trip `Riskware.Repack` /
  `PUA` / Google "Detected" engines. The allowlist is deliberate; inspect the scan report
  artifact if a build fails and adjust `config/scan-policy.json` only for trusted labels.
- **ClamAV DB freshclam errors:** check the scan job log; DB is cached under
  `.cache/clamav` with weekly cache keys; apt installs ClamAV on the runner each scan.
- **No selected patch in bundle:** `filter_options.py` fails the app with the list of
  missing patch names. Re-export your Manager selections after a patch source renames
  patches.
- **APKMirror version naming:** target versions come from the bundle's `list-versions`;
  Stock URLs/row selection are per-app in `config/apps.json` (`version_transform` handles
  Gboard's numeric prefix and Discord's `-stable` suffix).
- **Keepalive:** if Actions schedules stop after ~60 days of no commits, run the
  `Weekly keepalive` workflow manually once; it will resume weekly after that.

## Reference projects consulted

- [Morphe Desktop CLI docs](https://github.com/MorpheApp/morphe-desktop/blob/main/docs/documentation.md)
- [Morphe Manager docs](https://github.com/MorpheApp/morphe-manager/tree/main/docs)
- [Morphe official patches](https://github.com/MorpheApp/morphe-patches)
- [nxn94/AutoMorpheBuilder](https://github.com/nxn94/AutoMorpheBuilder),
  [pmaxhogan/vantage](https://github.com/pmaxhogan/vantage) — pipeline patterns
- [EFForg/apkeep](https://github.com/EFForg/apkeep) — APKPure research tool reference
- [bikram-agarwal/ObtainX](https://github.com/bikram-agarwal/ObtainX) — Obtainium fork
