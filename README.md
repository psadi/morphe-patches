# morphe-patches

Personal automation for patching Android apps with **Morphe** in GitHub Actions and
delivering the results to **ObtainX** on the phone for silent updates via Shizuku.

Repo: <https://github.com/psadi/morphe-patches>

It does **not** fork or reimplement any patch logic. Every build:

1. Resolves the latest **stable** patch bundle (`.mpp`) from the upstream patch repos.
2. Resolves the compatible stock version via the official **Morphe Desktop CLI**
   (`list-versions`).
3. Downloads the exact unmodified stock APK/APKM from APKMirror (free sources only; direct
   APKPure exact-build fallback when APKMirror blocks) and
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
  ci.yml               Python tests + config validation (no secrets)
  codeql.yml           CodeQL Python SAST (security-extended queries)
  security.yml         pip-audit, actionlint, zizmor, gitleaks
config/
  apps.json            app matrix + selected_patches (from Manager export)
  manager-export.json  latest Morphe Manager settings export (no token)
  scan-policy.json     ClamAV/VirusTotal thresholds + allowlist
  expected-signatures.json  pinned vendor certificate SHA-256s per package
  tools.json           pinned morphe-desktop jar/checksum + Android build-tools zip/checksum
patches/<app>.json     options-file snapshots for review (CI regenerates per build)
scripts/
  morphe.py            thin Python CLI entrypoint (same subcommands as before)
  morphe_ci/           internal package with focused modules (resolve, download, build, scan, release, ...)
tests/                 pytest unit tests for pure logic (no network/SDK required)
AGENTS.md              instructions/conventions for agents working on this repo
obtainium-config.json  one-tap import config for ObtainX
requirements.txt       runtime Python dependencies for the pipeline
requirements-dev.txt   test dependencies (pytest)
```

All automation logic lives in **one Python package** (`scripts/morphe_ci/`) behind one
CLI (`python3 scripts/morphe.py ...`); the GitHub Actions workflows are thin YAML wrappers
around its subcommands. A separate custom GitHub Action is not needed for this personal
repo — `workflow_dispatch` + the reusable `app-build.yml` already call the utility, and a
composite action would only add another indirection layer without removing the per-job
secret isolation. See `AGENTS.md` for the full module map, runbooks and guardrails.

## Tests and free security scanning

CI runs on every push/PR:

- **Unit tests:** `python3 -m pytest -q tests/` (version selection, VirusTotal policy,
  APKMirror row/slug parsing, Manager export conversion, Obtainium config, release notes).
- **Config validation:** `python3 scripts/morphe.py validate-config` (JSON schemas,
  expected signatures, converter round-trip, generated Obtainium config freshness).
- **CodeQL (SAST):** `.github/workflows/codeql.yml`, Python `security-extended` queries,
  uploaded to GitHub code scanning (free for public repos).
- **Dependency audit:** `pip-audit -r requirements.txt -r requirements-dev.txt`.
- **Workflow lint/security:** `actionlint` + `zizmor` on `.github/workflows/`.
- **Secret scanning:** GitHub secret scanning + push protection (enabled on this repo) plus
  a gitleaks job (`gitleaks dir`, checksum-verified binary, no secrets uploaded).
- **Dependabot:** weekly updates for `github-actions` and `pip`, with security updates
  enabled.
- **Built APK scanning (release gate):** ClamAV + VirusTotal policy gate described below.

## Setup (one-time, ~10 minutes)

### 1. Export the Morphe Manager keystore and compute its fingerprint

In Morphe Manager on the phone: **Settings → Signing key → Export**. Save
`Morphe.keystore` somewhere private. Never commit this file.

From a machine with Java 21 installed and this repo checked out:

```bash
python3 scripts/morphe.py fingerprint /path/to/Morphe.keystore
# prints a 64-hex SHA-256 fingerprint
```

If you changed the Manager keystore alias/password, pass
`KEY_ALIAS=... KEYSTORE_PASSWORD=... python3 scripts/morphe.py fingerprint ...`.

Using the exported Manager keystore is what makes Android accept CI-built APKs as
in-place updates over your currently installed patched apps. A different key would force
uninstall/reinstall and lose app data.

### 2. Add the repository variable and GitHub Actions secrets

Repo → **Settings → Secrets and variables → Actions → Variables** → **New repository
variable**:

| Variable | Value |
|---|---|
| `KEYSTORE_CERT_SHA256` | the 64-hex fingerprint printed above (no colons) |

Then, under **Secrets** → **New repository secret**:

| Secret | Value |
|---|---|
| `KEYSTORE_BASE64` | `base64 -w0 /path/to/Morphe.keystore` (single line) |
| `VT_API_KEY` | VirusTotal API key (free account) |
| `KEYSTORE_PASSWORD` | optional; only if not `Morphe` |
| `KEY_ALIAS` | optional; only if not `Morphe` |
| `KEY_PASSWORD` | optional; only if not `Morphe` |

The fingerprint is a public certificate digest, so a repository **variable** is enough
(no commit needed). The keystore itself stays a secret and is only decoded in the isolated
`sign` job; the `patch` job runs with no secrets.

### 3. First run

Actions → **Build patched APKs** → **Run workflow** → set `apps` to `reddit` (or leave
blank for all five), `force` off. Start with Reddit: it is the official bundle and a small
92 MB build.

The `preflight` job skips builds and warns until both secrets and the
`KEYSTORE_CERT_SHA256` repository variable are configured (so the repo never silently
publishes unsigned or unscanned APKs). Once setup is complete, a normal run:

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
- For each app, `morphe.py resolve` resolves the latest stable bundle release and the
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
   python3 scripts/morphe.py convert-export --export config/manager-export.json --apps config/apps.json --out config/apps.json
   ```

4. Optionally refresh the committed snapshots (needs `gh` + Java 21):

   ```bash
   python3 scripts/morphe.py refresh-snapshots
   ```

5. Commit and push. A push touching `config/**` or `patches/**` triggers a build.
   CI always regenerates the effective options file from `config/apps.json` selected
   patches + the freshly resolved bundle, so stale `patches/*.json` snapshots never affect
   builds. If a selected patch no longer exists in a new bundle, the build fails loudly
   (`morphe.py build-options`) instead of silently dropping it.

App metadata (APKMirror paths, package names, patched package names, `keeps_releases`)
lives in `config/apps.json`. `morphe.py convert-export` only rewrites
`selected_patches`.

## Local dry run

Prereqs: Python 3.12+ with `pip install -r requirements.txt`, `gh` authenticated, Java 21,
and Android build-tools (`python3 scripts/morphe.py setup-android-tools` uses the SDK or
downloads a pinned copy). No browser/Playwright is needed — APKMirror downloads use
`curl_cffi`, with an exact-versionCode APKPure fallback for Cloudflare-blocked pages.
Signing/scanning secrets are only needed in CI, but every pipeline utility works locally:

```bash
# Resolve latest bundle + target version (writes work/resolved.json + prints outputs)
python3 scripts/morphe.py resolve --app reddit --force false

# Download/verify stock (or copy a verified APK to work/stock/reddit-<version>.apkm)
python3 scripts/morphe.py download --app reddit --version <target_version>

# Generate deterministic options + patch
python3 scripts/morphe.py build-options --app reddit \
  --bundle "work/bundles/reddit/patches-2.8.0.mpp" --out work/options.json
python3 scripts/morphe.py patch \
  --bundle "work/bundles/reddit/patches-2.8.0.mpp" --options work/options.json \
  --stock "work/stock/reddit-<target_version>.apkm" \
  --out work/out/reddit-unsigned.apk --result work/out/result.json --tmp work/tmp
python3 scripts/morphe.py assert \
  --app reddit --apk work/out/reddit-unsigned.apk --result work/out/result.json \
  --version <target_version> --bundle-version <bundle_version> --bundle-tag <bundle_tag> \
  --source-repo MorpheApp/morphe-patches --stock "work/stock/reddit-<target_version>.apkm" \
  --staging-dir work/artifact-unsigned
```

Signing and scanning are intentionally left to the CI jobs (they require the real
secrets). To exercise them locally, export a throwaway keystore to `KEYSTORE_BASE64` /
`KEYSTORE_CERT_SHA256` and call `morphe.py sign`, `morphe.py scan-clamav`,
`morphe.py scan-virustotal`, `morphe.py enforce-scans`.

## Security / trust notes

- **No secrets in the patch job.** The standalone `sign` job alone receives
  `KEYSTORE_*`; the standalone `scan` job alone receives `VT_API_KEY`. The patch job only
  has `contents: read`.
- **No `pull_request_target`.** `ci.yml` runs on `pull_request` without secrets.
- **Pinned inputs:** Actions pinned by commit SHA; Morphe CLI jar and Android build-tools
  zip pinned by SHA-256 (`config/tools.json`); bundle source repos fixed in
  `config/apps.json`; stock APK/APKM vendor certs pinned in
  `config/expected-signatures.json`; CI signing cert pinned in the
  `KEYSTORE_CERT_SHA256` repository variable.
- **Signature verification is mandatory.** `morphe.py download` rejects tampered,
  wrong-package, wrong-version, or attacker-re-signed downloads (APKPure/mirror history
  shows why this matters).
- **Never commit** the keystore, its base64, or `work/` outputs. `.gitignore`
  excludes `*.keystore`, `*.p12`, `*.jks`, `*.pfx`, `*.b64`, `.env`.
- If a third-party patch source repository is compromised or changes its signing key,
  Morphe CLI bundle signature verification fails the patch step; treat those failures as
  a stop signal.
- The certificate fingerprint is public information (a digest, not key material) and
  lives in a repository variable; only the keystore and its passwords are secrets.
- **Legal:** automated patching/signing does not grant redistribution rights for
  proprietary apps. This repo is public and hosts patched APKs; that carries takedown
  risk. It is intended for personal use with apps you already own/license. Keep the repo
  private if that matters more than ObtainX's no-token setup; note ObtainX can use a
  read-only PAT for private repos but verify that on-device first.

## Known limitations / troubleshooting

- **Shizuku** must be running for silent installs; after reboot restart it (root-started
  survives reboot).
- **ObtainX signature mismatch:** means the CI keystore cert differs from what is
  currently installed. Confirm the `KEYSTORE_CERT_SHA256` repository variable matches the
  exported Manager keystore, and that the ObtainX entry uses the right package (GboardWu
  is `dev.jason.com.google.android.inputmethod.latin`).
- **APKMirror downloads:** curl_cffi handles most pages. Discord's page triggers Cloudflare;
  `morphe.py download` automatically falls back to direct APKPure download by exact
  `versionCode` (`https://d.apkpure.net/b/XAPK/<package>?versionCode=...`) and still applies
  the same vendor-signature verification. No browser automation is involved. If both
  providers fail or markup changes, logs list the errors/available rows.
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
- **ClamAV DB freshclam errors:** check the scan job log. On GitHub Actions ClamAV uses
  Ubuntu's system config/database (`sudo freshclam`, `/var/lib/clamav`) because AppArmor
  confines freshclam away from workspace paths; local runs use `.cache/clamav`.
- **No selected patch in bundle:** `morphe.py build-options` fails the app with the list of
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
