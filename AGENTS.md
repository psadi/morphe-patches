# AGENTS.md — working on `morphe-patches`

Instructions and guardrails for any coding agent working in this repository.

## 1. Project purpose

Automate Android APK patching with Morphe and publish patched APKs as GitHub Releases so
**ObtainX** on the owner's phone can auto-download and silently install updates via
**Shizuku** (in place over builds signed with the same keystore).

The repository does **not** contain or fork patch logic. It is a harness:

1. Resolve the latest **stable** patch bundle (`.mpp`) from pinned upstream repositories
   and the compatible stock version via the official **Morphe Desktop CLI**
   (`list-versions`).
2. Download the exact unmodified stock APK/APKM from APKMirror (direct APKPure exact-build
   fallback for Cloudflare-blocked pages) and verify every nested
   APK's vendor signing certificate against pinned SHA-256 fingerprints.
3. Generate a deterministic Morphe options file from the owner's Morphe Manager export
   (selected patch names are the source of truth).
4. Patch **unsigned** in a job with **no secrets**, using the pinned `morphe-desktop` jar.
5. Sign in an **isolated job** with the exported Morphe Manager keystore and assert the
   signing certificate matches the `KEYSTORE_CERT_SHA256` repository variable.
6. Run **ClamAV + VirusTotal** scan gates (policy-based, fail-closed) and publish a GitHub
   Release only if both pass.
7. Publish per-app releases named for ObtainX title/asset filters and prune old releases.

Owner context: apps are **Reddit** (official patches), **LinkedIn**, **Discord**,
**GboardWu** (renamed package), and **X** (Piko patches). The phone installs updates with
ObtainX + Shizuku. See `README.md` for the user-facing setup and ObtainX wiring.

## 2. Non-negotiable guardrails

These are security/integrity invariants. Do not weaken them without explicit owner approval:

- **Never commit or log secrets.** No keystore (`*.p12`, `*.keystore`, `*.jks`), no
  base64 keystore, no passwords, no VirusTotal API key. `.gitignore` excludes common
  forms; leak detection runs in CI (GitHub secret scanning + gitleaks).
- **Patch job must receive no secrets.** `app-build.yml`'s `patch` job must stay limited
  to `contents: read` and must never reference `secrets.*` or `vars.KEYSTORE_CERT_SHA256`.
- **Signing isolation.** Only the `sign` job decodes `KEYSTORE_BASE64`. It must verify the
  resulting certificate digest equals `KEYSTORE_CERT_SHA256` and verify the patched
  package name. Never skip this assertion.
- **Scan isolation and fail-closed policy.** Only the `scan` job receives `VT_API_KEY`.
  A release must be blocked if ClamAV or VirusTotal reports `passed: false`, if a report
  is missing, or if any scan/API/timeout error occurs (`enforce-scans` + checks in
  `release`). Do not add `continue-on-error` that releases despite scan failure.
- **Do not broaden the VirusTotal/ClamAV allowlist casually.** Patched+re-signed APKs
  legitimately trip repack/PUA engines; existing allow rules are deliberate and narrow.
  Never allowlist a named malware family from an arbitrary engine; never allowlist by
  category alone without an engine/label constraint. Any change to
  `config/scan-policy.json` requires a concrete false-positive report and a test update.
- **Vendor signature verification is mandatory.** `stock.verify_stock` must reject any
  APK/APKM whose nested APK certificates are not pinned in
  `config/expected-signatures.json`. Never bypass it or disable downloads verification.
- **Deterministic patch selection.** Patch with `--exclusive` and the generated options
  file; never pass `--force`, `--continue-on-error`, or `--striplibs`. After patching,
  `build.assert_cmd` must confirm: `result.success == true`, `failedPatches` empty,
  applied set equals selected set, package/version match, and APK zip sanity.
- **Actions must be pinned by full commit SHA.** Use `owner/action@<40-hex> # vX`
  comments. No floating tags (`@v4`, `@main`). Dependabot updates pinned SHAs.
- **No `pull_request_target`.** PR workflows run without secrets (`ci.yml`,
  `security.yml`, `codeql.yml`).
- **Do not embed `${{ ... }}` expressions inside `run:` scripts.** Pass values through
  `env:` and quote them in shell/Python to avoid template injection (zizmor enforces
  this; `build.yml` has one documented `zizmor: ignore[self-repository]` because
  actionlint does not yet accept the `$/` syntax).
- **Checkout uses `persist-credentials: false`** everywhere except no exceptions — the
  keepalive workflow uses `gh auth setup-git` with `GH_TOKEN` instead.
- **Third-party patch sources are trusted as-is by the owner.** Do not add new patch
  sources or switch an app's source without explicit instruction; record any change in
  `config/apps.json` `source_repo` and update `README.md`.
- **Keep it Python-only.** No new shell scripts. All automation logic belongs in
  `scripts/morphe_ci/`, exposed through `scripts/morphe.py` subcommands; workflows should
  stay thin wrappers. External binaries (`java`, `gh`, `apt-get`, `curl`)
  are invoked through Python subprocesses or minimal setup steps.
- **Keep runtime dependencies small.** `requirements.txt` is the runtime dependency set;
  prefer the standard library. Add packages only when necessary and keep versions
  compatible with Python 3.12 on `ubuntu-latest`.

## 3. Repository layout

```
.github/workflows/
  build.yml            caller workflow: plan matrix + preflight setup check + per-app matrix
  app-build.yml        reusable per-app workflow: patch -> sign -> scan -> release
  keepalive.yml        weekly empty commit; GitHub disables cron after 60 idle days
  ci.yml               unit tests (pytest) + config validation on push/PR (no secrets)
  codeql.yml           CodeQL Python SAST (security-extended), SARIF upload to code scanning
  security.yml         pip-audit, actionlint, zizmor, gitleaks (checksum-verified)
config/
  apps.json            per-app matrix, source repos, APKMirror metadata, selected_patches
  manager-export.json  latest Morphe Manager export (seed for selected_patches; no token)
  scan-policy.json     ClamAV/VirusTotal thresholds and allowlist
  expected-signatures.json  per-package vendor APK signing cert SHA-256 allowlist
  tools.json           pinned morphe-desktop jar + Android build-tools URL/version/sha256
patches/<app>.json     committed options-file snapshots (review aid; CI regenerates fresh)
scripts/
  morphe.py            thin CLI entrypoint; adds scripts/ to sys.path, calls morphe_ci.cli
  morphe_ci/
    __init__.py
    common.py          ROOT/CONFIG_DIR, CliError, logging, JSON, sha256, GHA outputs, run()
    tooling.py         Android build-tools discovery/pinned download, java_env, Morphe jar,
                       aapt badging / apksigner cert parsing
    resolve.py         plan/preflight/fingerprint, bundle release resolution + version select
    apkmirror.py       curl_cffi APKMirror downloader + direct APKPure fallback,
                       APKMirror row selection/slugs/version-code parsing
    stock.py           stock download cache + vendor-signature verification
    build.py           options generation, morphe-desktop patch, assertions, signing,
                       snapshot refresh
    scan.py            ClamAV scan, VirusTotal API v3 upload/poll, policy evaluation,
                       enforce-scans
    release.py         release notes/build-info, SHA256SUMS, gh release create/delete, prune
    config.py          Manager export conversion, Obtainium config generation, validation
    cli.py             argparse subcommands + main()
tests/
  conftest.py          puts scripts/ on sys.path
  test_core.py         pure-logic tests (no network, no Android SDK)
requirements.txt       curl_cffi, beautifulsoup4, requests
requirements-dev.txt   pytest
README.md              user setup, ObtainX configuration, security/scanning docs
AGENTS.md              this file
```

### Module dependency direction

`common.py` has no internal imports. `tooling.py` imports `common`. Feature modules
import `common` and their documented dependencies:

- `resolve` → `common`, `tooling`
- `apkmirror` → `common` (+ optional `curl_cffi`, `bs4` imported lazily)
- `stock` → `common`, `tooling`, `apkmirror`
- `build` → `common`, `tooling`
- `scan` → `common` (+ optional `requests`)
- `release` → `common`
- `config` → `common`
- `cli` → all feature modules + `tooling.setup_android_tools_cmd`

Avoid circular imports. `cli.main()` runs `os.chdir(ROOT)` before dispatch; `common.ROOT`
is the repo root (`Path(__file__).resolve().parents[2]`). All code should use
`common.ROOT` / `CONFIG_DIR` and relative paths from the repo root.

## 4. CLI reference (`python3 scripts/morphe.py ...`)

Run `python3 scripts/morphe.py --help` for argparse help. Subcommands:

| Subcommand | Purpose / key args |
|---|---|
| `setup-android-tools` | Ensure `aapt`, `apksigner`, `zipalign`: use `ANDROID_TOOLS_DIR`, SDK `build-tools`, PATH, or download pinned zip to `.tools/` and write `GITHUB_ENV`/`GITHUB_PATH`. |
| `fingerprint <keystore>` | Print SHA-256 cert fingerprint via `keytool` for the `KEYSTORE_CERT_SHA256` repo variable. Env: `KEYSTORE_PASSWORD`/`KEY_ALIAS` (defaults `Morphe`). |
| `plan` | Read `config/apps.json` (+ `APPS_INPUT` env CSV filter) → writes `matrix` JSON and `has_apps` to `GITHUB_OUTPUT`. |
| `preflight` | Check required secrets/variable from env; write `ready=true/false`; emits `::warning` if setup incomplete. Never fails the job. |
| `resolve --app NAME [--force true|false]` | Latest stable release of `source_repo` → download `patches-*.mpp`, run `list-versions`, pick newest compatible version, compute release tag, check existing release, write `GITHUB_OUTPUT` fields + `work/resolved.json` + step summary. |
| `download --app NAME --version VER [--version-code CODE]` | Cache-or-download stock APK/APKM from APKMirror; on failure (or verification failure) falls back to APKPure exact `versionCode` when `--version-code` and `apkpure_format` are present. Verify, write `work/stock/<app>-<version>.<ext>`, output `stock_path`. |
| `build-options --app NAME --bundle PATH --out PATH` | Run `options-create` with pinned jar, then enable only `selected_patches`; fail if any selected patch is missing. |
| `patch --bundle PATH --options PATH --stock PATH --out PATH --result PATH [--tmp DIR] [--jar PATH]` | Run pinned `morphe-desktop patch --exclusive --unsigned --result-file ...`. No secrets. |
| `assert --app NAME --apk PATH --result PATH --version ... --bundle-version ... --bundle-tag ... --source-repo ... --stock PATH [--staging-dir DIR] [--metadata-out PATH]` | Assert result + package/version + selected patches; write `metadata.json`; with `--staging-dir`, copy `unsigned.apk`, `result.json`, `metadata.json`. |
| `sign --app NAME --unsigned PATH --metadata PATH --result PATH --staging-dir DIR` | Env: `KEYSTORE_BASE64` (required), `KEYSTORE_CERT_SHA256` (required pin), optional password/alias overrides. zipalign + apksigner sign → staging dir as `metadata.asset_name`; verify cert pin + package; update `signed_sha256`. |
| `scan-clamav --dir DIR --metadata PATH --policy PATH --report PATH` | Update ClamAV DB in `CLAMAV_DB_DIR` (default `.cache/clamav`), scan resolved asset, apply `clamav_allow`; always writes report (exit 0; gate enforced separately). |
| `scan-virustotal --dir DIR --metadata PATH --policy PATH --report PATH` | Env: `VT_API_KEY`. Upload (<32MB `/files`, ≥32MB `/files/upload_url`), poll `/analyses/{id}`, evaluate policy; always writes report. |
| `enforce-scans --scan-dir DIR` | Fail (exit 1) if either report missing or not `passed`; writes step summary. |
| `release --app NAME --signed-dir DIR --scan-dir DIR [--force true|false]` | Env: `GH_TOKEN` (`github.token`), `GITHUB_REPOSITORY`, `GITHUB_SHA`. Verify scan reports; create release + notes + `SHA256SUMS` + `build-info.json`; force deletes old tag first; prune to `keeps_releases`. |
| `convert-export [--export PATH] [--apps PATH] [--out PATH]` | Update `selected_patches` in apps config from a Manager export; only rewrites selections. |
| `gen-obtainium [--apps PATH] [--repo OWNER/NAME] [--out PATH]` | Regenerate `obtainium-config.json`. |
| `validate-config` | Validate JSON/config invariants, expected signatures, tools pins, Manager export round-trip, Obtainium config freshness. Used by CI. |
| `refresh-snapshots` | Download latest bundles for every app and regenerate committed `patches/<app>.json` snapshots. Needs `gh` + Java 21. |

`--force` accepts explicit `true`/`false` (workflow inputs are booleans rendered as such).

## 5. Configuration schemas

### `config/apps.json`

Array of app objects. Fields:

- `name`: lowercase slug (`reddit`, `linkedin`, `discord`, `gboard`, `x`) — used for
  tags, filters, asset prefixes, directories.
- `display_name`: human label for release notes/logs.
- `package`: **stock** Android package; used for stock APK/APKM verification,
  `options-create -f`, and expected-signature lookup.
- `patched_package`: package installed by the patched APK (differs only for GboardWu,
  renamed by the `Package Rename` patch to `dev.jason.com.google.android.inputmethod.latin`).
- `source_repo`: `owner/repo` upstream patch bundle repo.
- `source_kind`: `official` or `github` (documentation metadata).
- `bundle_name`: Manager display name (metadata).
- `arch`: target phone ABI (all `arm64-v8a`).
- `download_kind`: `apk` or `apkm` metadata.
- `apkpure_format`: APKPure container for fallback (`XAPK` for split bundles, `APK` for
  single base APK); used with exact `versionCode` from `list-versions`.
- `apkmirror`:
  - `owner`: first APKMirror path segment (`redditinc`, `linkedin`, `discord`, `google-inc`, `x-corp`).
  - `app_path`: second segment (`reddit`, `linkedin-linkedin`, `discord-chat-for-gamers`, `gboard`, `x`).
  - `app_slug`: release page prefix (`reddit`, `linkedin-community-network`, `discord-talk-play-hang-out`, `gboard-the-google-keyboard`, `x`).
  - `format`: `apk` (single base APK) or `apkm` (bundle with splits).
  - `arch`: APKMirror row ABI selector (`arm64-v8a` or `universal`).
  - `version_transform`: `full` (dots→dashes, preserve suffix hyphens) or
    `numeric_prefix` (e.g. Gboard strips `-release-arm64-v8a` for the URL; the target
    version itself keeps the full suffix for assertions).
  - `version_suffix`: append to version slug (Discord `-stable`).
- `keeps_releases`: number of newest releases kept per app (currently 2).
- `selected_patches`: exact patch names from Manager; the source of truth for options
  generation. Populated/updated by `convert-export`; do not silently add/drop patches.

APKMirror row selection (`apkmirror._select_apkm_row`): require the exact target version
in the row text, filter by format + arch, prefer exact arch over `arch + other`, then
highest minimum Android version, then highest versionCode. Exact-version filtering is why
Gboard picks the `-release-arm64-v8a` row rather than the higher-versionCode `-beta-`
row, and X picks the exact arm64-v8a row. If APKMirror changes markup, logs list available
rows; fix parser and add/update tests. `_download_from_apkpure` uses APKPure's direct
`https://d.apkpure.net/b/<XAPK|APK>/<package>?versionCode=<code>` endpoint as fallback
(curl_cffi, same vendor-signature verification; no browser).

### `config/manager-export.json`

Raw `morphe_manager_settings.json` export. No token should be present
(`includeGitHubPatInExports: false`). `config._convert_apps` maps packages via
`PKG_TO_APP` and joins bundle source repos (`api` → `MorpheApp/morphe-patches`,
GitHub/raw URLs → `owner/repo`). Only selection lists are extracted; muted/known packages
are ignored. Unmapped packages are intentionally ignored (muted apps). If a selected
package's source repo differs from `apps.json`, conversion warns and ignores it.

### `config/scan-policy.json`

- `max_malicious`: 0 — after allowlist, no malicious verdicts allowed.
- `max_suspicious`: 3 — after allowlist.
- `fail_on_named_threat`: true + `named_threat_regex` (trojan/banker/spyware/dropper/joker/
  stealer/ransom/backdoor/sms fraud/rat). Named hits outside allowlist are always fatal.
- `fail_closed_on_scan_error`: true — errors/timeouts/missing reports fail the gate.
- `allow`: list of rules matched against VT results. A rule can constrain `engine`
  (VT engine key or engine_name, case-insensitive), `category` (exact), and/or
  `label_regex` (Python regex on result label). All specified constraints must match.
  Current rules: BitDefenderFalx generic repack/agent/testkey riskware; Google
  suspicious / `Detected`; Ikarus exact `Trojan-Dropper.AndroidOS.Agent`; generic labels
  starting `PUA|Riskware|Hacktool`. Keep every rule as narrow as possible.
- `clamav_allow`: optional regex list for ClamAV signatures (currently empty). Prefer
  fixing false-positive causes; adding entries needs evidence.

VT mechanics: public API 500 req/day, 4 req/min; new uploads + analysis polling do not
consume daily quota; files ≥32MB use `/files/upload_url` (≤650MB); analysis polling
default timeout 900s / interval 20s; allowlist matching runs before thresholds; report
includes raw stats, effective counts, violations, allowlisted items, GUI URL.
ClamAV scans with `--max-filesize=700M --max-scansize=1000M` because built APKs are ~90–300MB.
On GitHub Actions it updates Ubuntu's system ClamAV database via `sudo freshclam`
(`/var/lib/clamav`, AppArmor-compatible); local runs use a private config under `.cache/clamav`.

### `config/expected-signatures.json`

Map `package` → list of lowercase SHA-256 certificate digests (multiple entries support
Google key rotation; e.g. Gboard has two). `verify_stock` runs `apksigner verify --print-certs`
on the base and every nested split APK, ignores `Source Stamp Signer` lines, requires at
least one permitted cert per APK, checks base versionName/versionCode/package/ABI, and
rejects unsafe zip entries. To add/rotate an app, obtain genuine stock APK, run
`apksigner verify --print-certs`, verify against a trusted source, and add digests.

### `config/tools.json`

Pins:
- `morphe_desktop`: `version`, `url`, `sha256` (jar downloaded by `fetch_morphe_jar`, verified).
- `android_build_tools`: `version` (`37.0`), `url` (`build-tools_r37_linux.zip`), `sha256`
  (downloaded only if no preinstalled SDK build-tools with apksigner/aapt/zipalign).
When updating: pick official release, update URL/version/sha256 together, test
`setup-android-tools`, `patch`, `assert`, `sign`.

## 6. Workflows and runtime flow

### `build.yml` (caller)

Triggers: cron `17 5,17 * * *` UTC; `workflow_dispatch` with `apps` CSV + `force` bool;
push touching `config/**`, `patches/**`, `.github/workflows/build.yml`,
`.github/workflows/app-build.yml`. Concurrency group `morphe-build`, no cancel.

1. `plan`: runs `morphe.py plan`; reads `APPS_INPUT` for dispatch, otherwise all apps;
   outputs compressed JSON matrix + `has_apps`.
2. `preflight`: runs `morphe.py preflight`; checks `KEYSTORE_BASE64`, `VT_API_KEY`,
   64-hex `KEYSTORE_CERT_SHA256` variable. If missing, warning + `ready=false`; apps job
   skipped. This prevents wasted builds before owner setup and avoids failed noisy runs.
3. `apps`: if ready and matrix non-empty, matrix `fail-fast: false` calls reusable
   `./.github/workflows/app-build.yml` with app_name/force; explicit secrets mapping
   (no `secrets: inherit`); job permissions `contents: write` for release.

### `app-build.yml` (reusable per app)

Jobs run on separate runners; artifacts bridge them (`retention-days: 1`; they are only needed within the same run, and daily cleanup saves Actions storage):

1. **patch** (contents: read, zero secrets):
   - checkout (persist-credentials false), Java 21, Python 3.12, pip install requirements,
     `setup-android-tools`, `resolve` (needs GH_TOKEN for `gh api` release lookup),
     cache stock APK
     (`work/stock`, key `stock-<OS>-<app>-<target_version>`), `download`, `build-options`,
     `patch`, `assert --staging-dir work/artifact-unsigned`, upload artifact
     `unsigned-<app>` (contains `unsigned.apk`, `result.json`, `metadata.json`).
   - If `resolve` outputs `skip=true`, all build steps skipped and artifact not uploaded.
2. **sign** (needs patch, skip if skip=true; contents: read): checkout, Java 21,
   setup-android-tools, download `unsigned-<app>` to `work/unsigned`, run `sign` with
   `KEYSTORE_*` secrets + `KEYSTORE_CERT_SHA256` variable, upload `signed-<app>` containing
   `<asset_name>`, `metadata.json`, `result.json`. apksigner may also emit `.idsig`
   (harmless, not uploaded as release asset).
3. **scan** (needs patch+sign; contents: read): checkout, Python, pip requests, install
   ClamAV apt, download `signed-<app>` to `work/signed`, cache `.cache/clamav`, run
   `scan-clamav` (env `CLAMAV_DB_DIR`), `scan-virustotal` (secret `VT_API_KEY`), upload
   `scan-<app>` (`work/scan/{clamav,virustotal}.json`, `if: always()`), then
   `enforce-scans` fails the job on any failure.
4. **release** (needs patch+sign+scan; `if skip != true && needs.scan.result == 'success'`;
   contents: write): checkout, Python, download signed + scan artifacts, run `release`
   with `GH_TOKEN: ${{ github.token }}`. Creates tag/release or skips; force deletes and
   recreates; prunes to `keeps_releases` newest app releases.

### Release scheme (ObtainX contract)

- Tag: `<app>-v<stock_version>-m<bundle_version>` (e.g. `reddit-v2026.40.0-m2.8.0`).
- Title: `<app>-v<stock_version> (morphe <bundle_version>)`.
- Assets: `<app>-v<stock_version>.apk`, `SHA256SUMS`, `build-info.json`.
- Notes: build details, stock/unsigned/built SHA-256, scan table + allowlisted labels,
  policy summary, ObtainX pointer.
- Pruning: per app tag prefix `<app>-v`, newest `keeps_releases` kept; old releases and
  tags deleted via `gh release delete --cleanup-tag`.
- ObtainX: source `https://github.com/psadi/morphe-patches`, title regex `^<app>-v`,
  asset regex `^<app>-v.*\.apk$`, date sort, `releaseDateAsVersion: true`,
  `fallbackToOlderReleases: true`, `autoApkFilterByArch: true`, include prereleases false.
  `obtainium-config.json` generated from apps; IDs are **patched_package** (GboardWu is
  `dev.jason.com.google.android.inputmethod.latin`).

### Other workflows

- `ci.yml`: on push main/PR; checkout, Python 3.12, pip install requirements + dev,
  `py_compile`, `pytest -q tests/`, `validate-config`.
- `codeql.yml`: Python CodeQL (`init` + `analyze` with `security-extended`), permissions
  job-level `security-events: write`, `actions: read`, `contents: read`; triggers push/PR
  main + weekly + dispatch.
- `security.yml`: `pip-audit`, `actionlint`, `zizmor --format plain .github/workflows`
  and gitleaks (downloads v8.30.1 tar.gz + checksums, verifies checksum, `gitleaks dir
  --no-banner --redact --exit-code 1 .`). All checkouts persist-credentials false.
- `keepalive.yml`: weekly empty commit; uses `gh auth setup-git` with `GH_TOKEN` to push
  so it works with `persist-credentials: false`; GITHUB_TOKEN pushes don't trigger other
  workflows.

## 7. Common tasks / runbooks

### Update patch selections from Morphe Manager

1. Phone: Morphe Manager → Settings → Morphe settings → Export (tick Sources + Patch
   selections; ensure "Include GitHub PAT in exports" is off). Redact any token.
2. Replace `config/manager-export.json`.
3. Run:
   ```bash
   python3 scripts/morphe.py convert-export --export config/manager-export.json --apps config/apps.json --out config/apps.json
   python3 scripts/morphe.py refresh-snapshots   # optional; needs gh + Java 21
   python3 scripts/morphe.py validate-config
   python3 -m pytest -q tests/
   ```
4. Review diff of `config/apps.json` and `patches/*.json`; commit/push. Push touching
   `config/**` triggers build (preflight will skip until setup complete).

### Force rebuild same version/bundle

`workflow_dispatch` with `force: true` (all or selected apps via `apps` CSV). Resolve does
not skip; release deletes existing release/tag and recreates with a fresh date so ObtainX
with `releaseDateAsVersion` sees an update. `force=false` skips if tag exists.

### Add or change an app

1. Add config object to `config/apps.json` with name/slug, packages, source_repo,
   APKMirror owner/app_path/app_slug/format/arch/version_transform/version_suffix,
   apkpure_format (XAPK/APK), keeps_releases=2, selected_patches from Manager export.
   Selection mapping is derived from each app's `package` field automatically —
   no code change needed in `config.py`. Update `tests/test_core.py` if needed.
2. Determine APKMirror URL/slug by checking the live release page; verify row selection
   with logs from `morphe.py download` (or add fixture test).
3. Pin stock vendor signatures in `config/expected-signatures.json`: download genuine
   stock package via `apkmirror-dl`/`morphe.py download` (temporarily bypass expected
   entry only in a scratch checkout), run `apksigner verify --print-certs` on base+splits,
   confirm against trusted source, add SHA-256 digests.
4. Regenerate `obtainium-config.json` with `python3 scripts/morphe.py gen-obtainium`
   (repo default `psadi/morphe-patches` or `GITHUB_REPOSITORY`).
5. Update README app table, ObtainX wiring table, and validation/tests; run all checks.

### Update pinned tools

- Morphe CLI: `config/tools.json` `morphe_desktop` (version, url, sha256). Download jar,
  compute sha256 (`sha256sum`), update. Ensure upstream release includes `-all.jar`.
- Android build-tools: update `android_build_tools` (version, url, sha256) from
  `https://dl.google.com/android/repository/`; verify checksum.
- GitHub Actions: prefer merging Dependabot PRs; keep full SHA + version comment. Never
  use floating tags.

### Update generated snapshots

`python3 scripts/morphe.py refresh-snapshots` downloads latest stable `.mpp` per app,
runs `options-create`, filters to `selected_patches`, writes `patches/<app>.json`. CI
does not depend on snapshots; they're for review/diffs. If upstream removed a selected
patch, the command fails; update selections from Manager export and rerun.

### Local testing without real secrets

Use a throwaway PKCS12 keystore (`keytool -genkeypair -keystore /tmp/test.p12
-storetype PKCS12 -alias Morphe -storepass Morphe -keypass Morphe ...`). Export
`KEYSTORE_BASE64` and `KEYSTORE_CERT_SHA256` from it; run `morphe.py sign ...` to a scratch
`--staging-dir`. Never point tests at the owner's real keystore or commit test outputs.
Full local dry run in `README.md`; use `work/` (gitignored) for all outputs and `.cache/`
for ClamAV DB. No browser/Playwright dependency: APKMirror uses curl_cffi and falls back to
direct APKPure download by versionCode (`d.apkpure.net`).

## 8. Testing and verification requirements

Before committing/pushing, run what applies:

```bash
python3 -m py_compile scripts/morphe.py scripts/morphe_ci/*.py
python3 -m pytest -q tests/
python3 scripts/morphe.py validate-config
actionlint .github/workflows/*.yml
zizmor --format plain .github/workflows          # must report no findings (one ignored self-ref)
pip-audit -r requirements.txt -r requirements-dev.txt
```

- Add/extend pytest tests for every pure logic change (version selection, APK row/slug
  parsing, VT policy, export conversion, Obtainium config, release notes). Prefer testing
  pure functions directly; avoid tests requiring network or Android SDK.
- If changing signing/patching/download/scan/assert flows, run a real local dry run for at
  least one app (Reddit is fastest/official) using cached stock APK, test keystore, and
  mock/fake scan binaries where needed, and verify `enforce-scans` fails closed on failed
  reports.
- `validate-config` also verifies Manager export round-trip and Obtainium config freshness;
  run `gen-obtainium`/`convert-export` if it complains.
- Workflows: run `actionlint` and `zizmor`; fix template-injection/permission warnings
  rather than ignoring them (only the allowed `self-repository` ignore comment is
  accepted until actionlint supports `$/`).
- Never test against the repo's real secrets; GitHub Actions secrets/vars are only
  configured by the owner.

## 9. Debugging guide

- **Preflight skips builds:** missing `KEYSTORE_BASE64` secret, `VT_API_KEY` secret, or
  64-hex `KEYSTORE_CERT_SHA256` variable. Check Actions run summary/warning annotation;
  add values and rerun `workflow_dispatch`.
- **Sign fails "KEYSTORE_CERT_SHA256 not set":** create the repository variable (not
  secret) under Settings → Secrets and variables → Actions → Variables.
- **Sign fails fingerprint mismatch:** exported keystore differs from variable value; run
  `fingerprint` again on the exact keystore. Android would reject updates if mismatched.
- **Download fails / Cloudflare:** curl_cffi APKMirror fetch blocked → direct APKPure
  exact-`versionCode` fallback (Discord currently uses this). Check APKMirror markup/row
  logs; update `apkmirror.py` parser + tests. Stock cache hit can mask download issues;
  clear cache key by changing version or delete cache entry.
- **Stock verification fails:** inspect reason (package/versionName/ABI/cert allowed list,
  zip safety). Do not bypass; verify APKMirror row/version. Gboard version includes
  `-release-arm64-v8a`; Discord `- Stable` is normalized.
- **Build-options fails missing patches:** upstream bundle renamed/removed selected patch.
  Re-export Manager selections, `convert-export`, rerun; or deliberately update
  `selected_patches`.
- **Assert fails:** result.json mismatch (failed patches, extra/missing patches,
  wrong package/version) or output sanity. Do not use `--force`/`--continue-on-error`;
  diagnose bundle compatibility or options file.
- **Scan gate fails:** open `scan-<app>` artifact (`clamav.json`, `virustotal.json`);
  check violations/allowlist; only tighten/shape `config/scan-policy.json` with evidence.
  Failures in API/key/ClamAV DB are fail-closed by design; fix environment, don't bypass.
- **Release skipped/fails:** tag already exists? check `skip` output; force=true recreates.
  Missing scan artifacts/reports block release by design. Pruning only deletes tags with
  app prefix and keeps newest `keeps_releases`.
- **ObtainX doesn't offer update:** local version vs release tag/title; title filter
  `^<app>-v`; asset name `<app>-v<ver>.apk`; `releaseDateAsVersion` uses release publish
  time; forced rebuild needed for same version. Package ID must match installed patched
  package (GboardWu renamed).
- **Scheduled build stops after ~60 days:** run keepalive workflow manually; weekly
  keepalive commit resets GitHub's 60-day idle cron disable.
- **GitGuardian alert on `--key-pass` / `--ks-pass`:** false positive. Those are
  `apksigner` CLI flag names; actual password values come from env vars
  (`env:KEYSTORE_PASSWORD` / `env:KEY_PASSWORD`), never literals. The lines carry
  `# ggignore`; historical commit `995388b` has the same non-secret line and can be
  ignored as a false positive in GitGuardian. Never "fix" this by inserting a real
  password literal.
- **Shizuku/ObtainX on phone:** Shizuku wireless debugging needs restart after reboot;
  ObtainX install method Shizuku/InstallerX; first CI APK must match existing Manager
  keystore to install in place.

## 10. Style and contribution conventions

- Target Python 3.12 (`from __future__ import annotations` used; type hints welcome).
- Raise `CliError`/`die()` for user-facing failures; `cli.main` prints `ERROR: ...` and
  returns 1. Do not `sys.exit` deep in modules.
- Logs go to stderr via `log()`; `download` intentionally prints the stock path to stdout
  and writes `stock_path` to GITHUB_OUTPUT. Preserve GITHUB_OUTPUT single-line values.
- Keep secrets out of argv/logs. Prefer env `env:KEYSTORE_PASSWORD` for apksigner.
- Use `run()` helper (captures text, cwd repo root) and explicit `check=False` when
  inspecting return codes. Timeout long network/scan commands.
- Use `json` not manual string building for JSON; `write_json` ensures trailing newline.
  Avoid `read_bytes()` on large APKs; stream sha256 with `sha256_file` / chunked reads.
- Keep YAML workflows minimal and readable; comments explain non-obvious security choices.
- Commit messages: imperative, concise; mention security-relevant changes. Do not commit
  `work/`, `.cache/`, `.tools/`, `__pycache__/`, `.pytest_cache/`, virtualenvs, or keystore
  files. `.gitignore` covers these; check `git status` before committing.
- If a new tool/dependency is introduced: update requirements (runtime vs dev), pin
  versions/checksums where applicable, add to CI/security scans, and document in README +
  AGENTS.md.
