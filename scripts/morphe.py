#!/usr/bin/env python3
"""morphe.py — single CLI for the morphe-patches build automation.

Subcommands:
  setup-android-tools     ensure aapt/apksigner/zipalign (preinstalled SDK or pinned download)
  resolve                 resolve latest patch bundle + compatible stock version + skip decision
  download                download and vendor-signature-verify the exact stock APK/APKM
  build-options           generate deterministic Morphe options file from Manager selections
  patch                   run morphe-desktop patch (unsigned, no secrets)
  assert                  verify patch result + package/version + stage unsigned artifact
  sign                    zipalign + apksigner sign with exported keystore + verify cert pin
  scan-clamav             ClamAV scan gate report
  scan-virustotal         VirusTotal API v3 scan gate report
  enforce-scans           fail if either scan report did not pass (release gate)
  release                 create GitHub Release + notes + checksums + prune old releases
  convert-export          update config/apps.json selections from a Morphe Manager export
  gen-obtainium           regenerate obtainium-config.json
  validate-config         validate all configs and derived files (used by CI)
  fingerprint             print keystore certificate SHA-256 for the repository variable
  preflight               preflight setup check for build.yml
  plan                    plan app matrix for build.yml
  refresh-snapshots       refresh committed patches/<app>.json snapshots from upstream bundles
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = ROOT / "config"
DEFAULT_REPO = "psadi/morphe-patches"

try:
    from curl_cffi import requests as creq
except Exception:  # pragma: no cover
    creq = None
try:
    from bs4 import BeautifulSoup
except Exception:  # pragma: no cover
    BeautifulSoup = None
try:
    import requests
except Exception:  # pragma: no cover
    requests = None

SUFFIX_RE = re.compile(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", re.I)
CHALLENGE_RE = re.compile(r"just a moment|attention required|checking your browser", re.I)
APKM_BASE = "https://www.apkmirror.com"
APKM_MONTHS = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
PKG_TO_APP = {
    "com.reddit.frontpage": "reddit",
    "com.linkedin.android": "linkedin",
    "com.discord": "discord",
    "com.google.android.inputmethod.latin": "gboard",
    "com.twitter.android": "x",
}


class CliError(Exception):
    pass


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def die(msg: str) -> None:
    raise CliError(msg)


def load_json(path: str | Path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: str | Path, data, *, compact: bool = False) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        if compact:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        else:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_bool(value: str) -> bool:
    v = str(value).lower()
    if v in ("true", "1", "yes", "on"):
        return True
    if v in ("false", "0", "no", "off"):
        return False
    raise argparse.ArgumentTypeError(f"expected true/false, got {value!r}")


def env_repo() -> str:
    return os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO)


def github_output(**kv) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            for k, v in kv.items():
                s = str(v)
                if "\n" in s:
                    raise CliError(f"multiline GITHUB_OUTPUT value for {k}")
                fh.write(f"{k}={s}\n")
    for k, v in kv.items():
        log(f"{k}={v}")


def append_step_summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)


def run(cmd: list[str], *, check: bool = True, capture: bool = True, env: dict | None = None, timeout: int | None = None):
    r = subprocess.run(
        cmd,
        text=True,
        capture_output=capture,
        env=env,
        timeout=timeout,
        cwd=ROOT,
    )
    if check and r.returncode != 0:
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        die(f"command failed ({r.returncode}): {' '.join(cmd)}\n{out[-2000:]}")
    return r


def load_apps() -> list[dict]:
    return load_json(CONFIG_DIR / "apps.json")


def get_app(name: str) -> dict:
    for app in load_apps():
        if app["name"] == name:
            return app
    raise CliError(f"unknown app {name!r} in config/apps.json")


def sha256_cached(path: Path) -> str:
    return sha256_file(path)


# ---------------------------------------------------------------------------
# Tooling
# ---------------------------------------------------------------------------

def _tool_candidates() -> list[Path]:
    dirs: list[Path] = []
    env_dir = os.environ.get("ANDROID_TOOLS_DIR")
    if env_dir:
        dirs.append(Path(env_dir))
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        base = os.environ.get(var)
        if base:
            bt = Path(base) / "build-tools"
            if bt.is_dir():
                dirs.extend(sorted([d for d in bt.iterdir() if d.is_dir()], reverse=True))
    return dirs


def find_android_tool(name: str) -> str | None:
    for d in _tool_candidates():
        p = d / name
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which(name)


def setup_android_tools_cmd() -> int:
    def ok_dir(d: Path) -> bool:
        return all((d / t).is_file() and os.access(d / t, os.X_OK) for t in ("apksigner", "aapt", "zipalign"))

    chosen: Path | None = None
    for d in _tool_candidates():
        if ok_dir(d):
            chosen = d
            break
    if chosen is None and all(shutil.which(t) for t in ("apksigner", "aapt", "zipalign")):
        log("Using system aapt/apksigner/zipalign from PATH")
        return 0
    if chosen is None:
        tools = load_json(CONFIG_DIR / "tools.json")["android_build_tools"]
        tools_dir = ROOT / ".tools" / "android-build-tools"
        existing = next(tools_dir.glob("*/apksigner"), None) if tools_dir.is_dir() else None
        if not (existing and os.access(existing, os.X_OK)):
            zip_path = ROOT / ".tools" / "android-build-tools.zip"
            if not zip_path.is_file() or sha256_file(zip_path) != tools["sha256"]:
                log(f"Downloading Android build-tools {tools['version']} (pinned)")
                zip_path.parent.mkdir(parents=True, exist_ok=True)
                run(["curl", "-fsSL", "--retry", "3", "--retry-delay", "5", tools["url"], "-o", str(zip_path) + ".tmp"])
                got = sha256_file(str(zip_path) + ".tmp")
                if got != tools["sha256"]:
                    Path(str(zip_path) + ".tmp").unlink(missing_ok=True)
                    die(f"build-tools sha256 mismatch: expected {tools['sha256']} got {got}")
                os.replace(str(zip_path) + ".tmp", zip_path)
            if tools_dir.exists():
                shutil.rmtree(tools_dir)
            tools_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(tools_dir)
            existing = next(tools_dir.glob("*/apksigner"), None)
        if not existing:
            die("could not locate apksigner after extracting build-tools")
        chosen = existing.parent
    os.environ["ANDROID_TOOLS_DIR"] = str(chosen)
    for var, line in (("GITHUB_ENV", f"ANDROID_TOOLS_DIR={chosen}\n"), ("GITHUB_PATH", f"{chosen}\n")):
        path = os.environ.get(var)
        if path:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
    if not (shutil.which("apksigner") or (chosen / "apksigner").is_file()):
        die("apksigner unavailable")
    log(f"ANDROID_TOOLS_DIR={chosen}")
    return 0


def java_env() -> dict:
    env = os.environ.copy()
    data_dir = ROOT / "work" / "morphe-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    env["MORPHE_DATA_DIR"] = str(data_dir)
    return env


def fetch_morphe_jar(dest: Path | str = "work/tools/morphe-desktop.jar") -> Path:
    dest = Path(dest)
    if not dest.is_absolute():
        dest = ROOT / dest
    tools = load_json(CONFIG_DIR / "tools.json")["morphe_desktop"]
    want = tools["sha256"]
    if dest.is_file() and sha256_file(dest) == want:
        log(f"Morphe CLI jar already present and verified: {dest.relative_to(ROOT)}")
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"Downloading Morphe Desktop CLI {tools['version']}")
    run(["curl", "-fsSL", "--retry", "3", "--retry-delay", "5", tools["url"], "-o", str(dest) + ".tmp"])
    got = sha256_file(str(dest) + ".tmp")
    if got != want:
        Path(str(dest) + ".tmp").unlink(missing_ok=True)
        die(f"Morphe CLI sha256 mismatch: expected {want} got {got}")
    os.replace(str(dest) + ".tmp", dest)
    log(f"Morphe CLI verified sha256={got}")
    return dest


def rel(path: Path | str) -> str:
    p = Path(path)
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return str(p)


# ---------------------------------------------------------------------------
# Version selection + plan/preflight
# ---------------------------------------------------------------------------

def select_version_from_output(text: str) -> str:
    line_re = re.compile(r"^\s+(.+?)\s*(?:\[versionCodes:.*?\])?\s*\(\d+ patches?\)\s*$")
    versions: list[str] = []
    for raw in text.splitlines():
        m = line_re.match(raw.rstrip("\r\n"))
        if not m:
            continue
        v = SUFFIX_RE.sub("", m.group(1).strip())
        if v and v not in versions:
            versions.append(v)
    if not versions:
        raise CliError("no compatible versions found in list-versions output")
    versions.sort(key=lambda s: [(1, int(p), "") if p.isdigit() else (0, 0, p.lower()) for p in re.findall(r"\d+|\D+", s)])
    log("Candidates: " + ", ".join(versions))
    return versions[-1]


def plan_cmd(args) -> int:
    apps = [a["name"] for a in load_apps()]
    apps_input = (args.apps if args.apps is not None else os.environ.get("APPS_INPUT", "")).strip()
    if apps_input:
        matrix = []
        for name in [x.strip() for x in apps_input.split(",") if x.strip()]:
            if name not in apps:
                die(f"Unknown app {name!r} requested. Configured apps: {', '.join(apps)}")
            if name not in matrix:
                matrix.append(name)
    else:
        matrix = apps
    log(f"Apps: {json.dumps(matrix)}")
    github_output(matrix=json.dumps(matrix, separators=(",", ":")), has_apps="true" if matrix else "false")
    return 0


def preflight_cmd(args) -> int:
    missing = []
    if not os.environ.get("KEYSTORE_BASE64", "").strip():
        missing.append("secret:KEYSTORE_BASE64")
    if not os.environ.get("VT_API_KEY", "").strip():
        missing.append("secret:VT_API_KEY")
    fp = (os.environ.get("KEYSTORE_CERT_SHA256", "") or "").replace(":", "").replace(" ", "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        missing.append("variable:KEYSTORE_CERT_SHA256")
    if missing:
        print(
            "::warning title=Setup incomplete::Missing setup: "
            + " ".join(missing)
            + ". Add the secrets and repository variable (see README.md), then re-run. Builds are skipped."
        )
        github_output(ready="false")
    else:
        github_output(ready="true")
    return 0


def fingerprint_cmd(args) -> int:
    ks = Path(args.keystore)
    if not ks.is_file():
        die(f"keystore not found: {ks}")
    password = os.environ.get("KEYSTORE_PASSWORD", "Morphe")
    alias = os.environ.get("KEY_ALIAS", "Morphe")
    java_home = os.environ.get("JAVA_HOME")
    keytool = str(Path(java_home) / "bin" / "keytool") if java_home else (shutil.which("keytool") or "keytool")
    r = run([keytool, "-list", "-v", "-keystore", str(ks), "-storepass", password, "-alias", alias], check=False)
    if r.returncode != 0:
        out = (r.stdout + r.stderr).strip()
        die(f"Failed to open keystore (set KEY_ALIAS/KEYSTORE_PASSWORD if custom).\n{out[-1000:]}")
    fp = ""
    for line in (r.stdout + r.stderr).splitlines():
        if "SHA256:" in line.upper():
            fp = re.sub(r".*SHA256:\s*", "", line, flags=re.I).replace(":", "").replace(" ", "").lower()
            break
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        die("Could not parse SHA256 fingerprint from keytool output")
    print(fp)
    print(
        "---\nCreate a GitHub Actions repository VARIABLE (not a secret):\n"
        "  Settings -> Secrets and variables -> Actions -> Variables -> New repository variable\n"
        "  Name:  KEYSTORE_CERT_SHA256\n"
        f"  Value: {fp}\n"
        "Keep the keystore file and its password private. Never commit the .p12/.keystore.",
        file=sys.stderr,
    )
    return 0


# ---------------------------------------------------------------------------
# Resolve latest bundle + target version
# ---------------------------------------------------------------------------

def resolve_cmd(args) -> int:
    app_name = args.app
    force = args.force
    app = get_app(app_name)
    source_repo = app["source_repo"]
    stock_pkg = app["package"]
    patched_pkg = app["patched_package"]
    display_name = app["display_name"]
    stock_ext = "apkm" if app["apkmirror"]["format"] == "apkm" else "apk"
    for d in ("work/bundles", "work/tools", "work/out", "work/stock", "work/release"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)

    jar = fetch_morphe_jar("work/tools/morphe-desktop.jar")
    log(f"Resolving latest stable release of {source_repo} for {app_name}")
    rel_json = load_json_text(run(["gh", "api", f"repos/{source_repo}/releases/latest"]).stdout)
    bundle_tag = rel_json.get("tag_name") or ""
    if not bundle_tag:
        die(f"no tag_name in latest release of {source_repo}")
    bundle_version = bundle_tag[1:] if bundle_tag.startswith("v") else bundle_tag
    asset_name = ""
    for asset in rel_json.get("assets", []):
        if re.match(r"^patches-.*\.mpp$", asset.get("name", "")):
            asset_name = asset["name"]
            break
    if not asset_name:
        die(f"no patches-*.mpp asset in {source_repo} release {bundle_tag}")
    mpp_dir = ROOT / "work" / "bundles" / app_name
    mpp_dir.mkdir(parents=True, exist_ok=True)
    run(["gh", "release", "download", bundle_tag, "-R", source_repo, "-p", asset_name, "-D", str(mpp_dir), "--clobber"])
    mpp_path = mpp_dir / asset_name
    if not mpp_path.is_file():
        die(f"failed to download {asset_name} from {source_repo}@{bundle_tag}")
    log(f"Bundle {source_repo}@{bundle_tag} -> {rel(mpp_path)} ({mpp_path.stat().st_size} bytes)")

    log(f"Resolving compatible stock version for {stock_pkg} via list-versions")
    r = run(
        ["java", "-jar", str(jar), "list-versions", f"--patches={mpp_path}", "-f", stock_pkg],
        check=False,
        env=java_env(),
    )
    list_out = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        die(f"list-versions failed: {list_out[-1500:]}")
    target_version = select_version_from_output(list_out).strip()

    release_tag = f"{app_name}-v{target_version}-m{bundle_version}"
    exists = False
    repo = os.environ.get("GITHUB_REPOSITORY")
    if repo:
        vr = run(["gh", "release", "view", release_tag, "-R", repo], check=False)
        exists = vr.returncode == 0
    skip = exists and not force
    if exists and force:
        log(f"Release {release_tag} already exists; force=true so it will be rebuilt and replaced")
    elif skip:
        log(f"SKIP {app_name}: release {release_tag} already exists (use --force true to rebuild)")
    else:
        log(f"RESOLVED {app_name}: stock={target_version} bundle={bundle_version} tag={release_tag}")

    resolved = {
        "app": app_name,
        "display_name": display_name,
        "source_repo": source_repo,
        "bundle_tag": bundle_tag,
        "bundle_version": bundle_version,
        "bundle_asset": asset_name,
        "mpp_path": rel(mpp_path),
        "stock_package": stock_pkg,
        "patched_package": patched_pkg,
        "target_version": target_version,
        "stock_ext": stock_ext,
        "release_tag": release_tag,
        "skip": skip,
    }
    write_json(ROOT / "work" / "resolved.json", resolved)
    github_output(
        source_repo=source_repo,
        bundle_tag=bundle_tag,
        bundle_version=bundle_version,
        bundle_asset=asset_name,
        mpp_path=rel(mpp_path),
        target_version=target_version,
        stock_ext=stock_ext,
        release_tag=release_tag,
        skip="true" if skip else "false",
        stock_package=stock_pkg,
        patched_package=patched_pkg,
        display_name=display_name,
    )
    result_line = "- Result: **skipped** (release already exists; use force to rebuild)" if skip else "- Result: building"
    append_step_summary(
        f"### {display_name}\n- Source: `{source_repo}@{bundle_tag}`\n- Stock version: `{target_version}`\n"
        f"- Release tag: `{release_tag}`\n{result_line}\n\n"
    )
    return 0


def load_json_text(text: str):
    try:
        return json.loads(text)
    except Exception as e:
        raise CliError(f"invalid JSON: {e}: {text[:300]}")


# ---------------------------------------------------------------------------
# APKMirror stock download + verification
# ---------------------------------------------------------------------------

class CurlGetter:
    def __init__(self):
        if creq is None:
            raise CliError("curl_cffi is not installed")
        self.session = creq.Session(impersonate="chrome", timeout=120)

    def get_html(self, url: str, referer: str | None = None) -> str:
        r = self.session.get(url, headers={"Referer": referer or APKM_BASE + "/"})
        if r.status_code != 200 or CHALLENGE_RE.search(r.text[:4000]):
            raise RuntimeError(f"blocked/failed HTTP {r.status_code} for {url}")
        return r.text

    def download(self, url: str, referer: str, out: Path) -> None:
        r = self.session.get(url, headers={"Referer": referer}, stream=True)
        if r.status_code != 200:
            raise RuntimeError(f"file fetch HTTP {r.status_code}")
        ctype = (r.headers.get("content-type") or "").lower()
        if "html" in ctype or "text/" in ctype:
            raise RuntimeError(f"file fetch returned HTML/content-type {ctype!r}")
        wrote = _write_stream(r.iter_content(1 << 16), out)
        log(f"  [apkmirror] wrote {wrote} bytes -> {out}")
        if wrote <= 0:
            raise RuntimeError("downloaded file is empty")

    def close(self):
        pass


class PlaywrightGetter:
    def __init__(self):
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch(
            headless=True,
            channel="chromium",
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        self.context = self.browser.new_context(
            user_agent=(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{self.browser.version} Safari/537.36"
            ),
            locale="en-US",
            accept_downloads=True,
        )
        self.page = self.context.new_page()
        self.ua = self.page.evaluate("navigator.userAgent")

    def _wait_clear(self, secs: int) -> bool:
        deadline = time.time() + secs
        while True:
            try:
                title = self.page.title()
            except Exception:
                title = ""
            if title and not CHALLENGE_RE.search(title):
                try:
                    html = self.page.content()
                    if "table-row" in html or "download" in html.lower():
                        return True
                except Exception:
                    pass
            if time.time() > deadline:
                return False
            self.page.wait_for_timeout(4000)

    def get_html(self, url: str, referer: str | None = None) -> str:
        for attempt in range(2):
            try:
                self.page.goto(url, wait_until="domcontentloaded", timeout=60000)
            except Exception as e:
                if attempt == 1:
                    raise RuntimeError(f"browser navigation failed for {url}: {e}")
                continue
            if self._wait_clear(45 if attempt == 0 else 30):
                return self.page.content()
        raise RuntimeError(f"Cloudflare challenge did not clear for {url}")

    def download(self, url: str, referer: str, out: Path) -> None:
        cookies = {c["name"]: c["value"] for c in self.context.cookies()}
        if creq is None:
            raise RuntimeError("curl_cffi is required to stream the file")
        s = creq.Session(impersonate="chrome", timeout=180)
        for k, v in cookies.items():
            s.cookies.set(k, v, domain=".apkmirror.com")
        r = s.get(url, headers={"Referer": referer, "User-Agent": self.ua}, stream=True)
        if r.status_code == 200:
            ctype = (r.headers.get("content-type") or "").lower()
            if "html" not in ctype and "text/" not in ctype:
                wrote = _write_stream(r.iter_content(1 << 16), out)
                log(f"  [apkmirror] wrote {wrote} bytes -> {out}")
                if wrote > 0:
                    return
        log(f"  [apkmirror] curl_cffi file fetch returned HTTP {r.status_code}; retrying via browser request")
        resp = self.context.request.get(url, headers={"Referer": referer}, timeout=300_000)
        if resp.status != 200:
            raise RuntimeError(f"browser file fetch HTTP {resp.status}")
        out.write_bytes(resp.body())

    def close(self):
        try:
            self.browser.close()
        finally:
            self._pw.stop()


def _write_stream(chunks, out: Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "wb") as fh:
        for chunk in chunks:
            if chunk:
                fh.write(chunk)
                n += len(chunk)
    return n


def _apkm_version_slug(app: dict, version: str) -> str:
    m = app["apkmirror"]
    transform = m.get("version_transform", "full")
    if transform == "numeric_prefix":
        match = re.match(r"^(\d+(?:\.\d+)*)", version)
        if not match:
            raise CliError(f"cannot derive numeric version prefix from {version!r}")
        base = match.group(1)
    else:
        base = version
    return base.replace(".", "-") + m.get("version_suffix", "")


def _apkm_release_url(app: dict, version: str) -> str:
    m = app["apkmirror"]
    return (
        f"{APKM_BASE}/apk/{m['owner']}/{m['app_path']}/"
        f"{m['app_slug']}-{_apkm_version_slug(app, version)}-release/"
    )


def _min_android_score(text: str) -> float:
    m = re.search(r"android\s*(\d+)(?:\.(\d+))?\s*(l)?", text or "", re.I)
    if not m:
        return 0.0
    score = float(m.group(1))
    if m.group(2):
        score += int(m.group(2)) / 10.0
    if m.group(3):
        score += 0.05
    return score


def _parse_apkm_version_code(text: str) -> int:
    m = re.search(r"\b(?:BUNDLE|APK)\b(.*)$", text)
    tail = m.group(1) if m else text
    head = re.split(APKM_MONTHS, tail, maxsplit=1)[0]
    nums = [int(x) for x in re.findall(r"\b(\d{4,})\b", head)]
    return nums[-1] if nums else 0


def _parse_apkm_rows(html: str) -> list[dict]:
    if BeautifulSoup is None:
        raise CliError("beautifulsoup4 is not installed")
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    for row in soup.select("div.table-row"):
        cells = row.select(".table-cell")
        if len(cells) < 4:
            continue
        link = cells[0].find("a", href=True)
        if not link:
            continue
        href = link["href"]
        if "/apk/" not in href or "android-apk-download" not in href:
            continue
        text = " ".join(cells[0].get_text(" ", strip=True).split())
        upper = text.upper()
        if "BUNDLE" in upper:
            fmt = "apkm"
        elif re.search(r"\bAPK\b", upper):
            fmt = "apk"
        else:
            continue
        rows.append(
            {
                "text": text,
                "href": href,
                "format": fmt,
                "arch": " ".join(cells[1].get_text(" ", strip=True).split()).lower(),
                "min_android": " ".join(cells[2].get_text(" ", strip=True).split()),
                "min_score": _min_android_score(cells[2].get_text(" ", strip=True)),
                "dpi": " ".join(cells[3].get_text(" ", strip=True).split()),
                "version_code": _parse_apkm_version_code(text),
            }
        )
    return rows


def _select_apkm_row(html: str, app: dict, fmt: str) -> dict:
    arch_want = app["apkmirror"].get("arch", app.get("arch", "arm64-v8a")).lower()
    rows = _parse_apkm_rows(html)
    matching = []
    for row in rows:
        if row["format"] != fmt:
            continue
        parts = [p.strip() for p in row["arch"].split("+")]
        arch_ok = ("universal" in parts) if arch_want == "universal" else (arch_want in row["arch"])
        if arch_ok:
            matching.append((parts == [arch_want], row))
    if not matching:
        available = ", ".join(f"{r['format']}/{r['arch']}/{r['min_android']}" for r in rows) or "none"
        raise CliError(
            f"no APKMirror row matching format={fmt} arch={arch_want}; available: {available}"
        )
    matching.sort(key=lambda x: (x[0], x[1]["min_score"], x[1]["version_code"]), reverse=True)
    best = matching[0][1]
    log(
        f"  [apkmirror] selected row: {best['text'][:120]} | arch={best['arch']} "
        f"min={best['min_android']} code={best['version_code']}"
    )
    return best


def _download_from_apkmirror(app: dict, version: str, out: Path) -> None:
    fmt = app["apkmirror"]["format"]
    rel_url = _apkm_release_url(app, version)
    log(f"  [apkmirror] release page {rel_url}")
    getter = None
    try:
        try:
            getter = CurlGetter()
            html = getter.get_html(rel_url)
            log("  [apkmirror] fetched release page via curl_cffi")
        except Exception as e:
            log(f"  [apkmirror] curl_cffi path unavailable ({e}); falling back to headless Chromium")
            if getter is not None:
                getter.close()
            getter = PlaywrightGetter()
            html = getter.get_html(rel_url)
            log("  [apkmirror] fetched release page via Playwright Chromium")
        row = _select_apkm_row(html, app, fmt)
        variant_url = APKM_BASE + row["href"]
        variant_html = getter.get_html(variant_url, referer=rel_url)
        dl = re.search(r'href="(/apk/[^"]*/download/\?key=[^"]+)"', variant_html)
        if not dl:
            raise RuntimeError("no /download/?key= link on variant page")
        download_page = APKM_BASE + dl.group(1).replace("&amp;", "&")
        dl_html = getter.get_html(download_page, referer=variant_url)
        f = re.search(r'href="(/wp-content/[^"]*download\.php\?[^"]+)"', dl_html)
        if not f:
            raise RuntimeError("no download.php link on download page")
        file_url = APKM_BASE + f.group(1).replace("&amp;", "&")
        tmp = out.with_name(out.name + ".part")
        tmp.unlink(missing_ok=True)
        getter.download(file_url, referer=download_page, out=tmp)
        if not tmp.is_file() or tmp.stat().st_size < 1_000_000:
            raise RuntimeError("downloaded file is missing or too small")
        with open(tmp, "rb") as fh:
            if fh.read(2) != b"PK":
                raise RuntimeError("downloaded file is not a valid APK/APKM zip")
        os.replace(tmp, out)
        log(f"  [apkmirror] downloaded {app['name']} {version} -> {out} ({out.stat().st_size} bytes)")
    except Exception as e:
        out.with_name(out.name + ".part").unlink(missing_ok=True)
        raise CliError(f"APKMirror download failed for {app['name']} {version}: {e}")
    finally:
        if getter is not None:
            getter.close()


def _aapt_badging(aapt: str, apk: Path) -> dict:
    r = run([aapt, "dump", "badging", str(apk)], check=False, timeout=180)
    if r.returncode != 0:
        raise CliError(f"aapt failed on {apk.name}: {r.stderr[:300]}")
    attrs: dict = {}
    for line in r.stdout.splitlines():
        if line.startswith("package:"):
            attrs.update(dict(re.findall(r"(\w+)='([^']*)'", line)))
            break
    m = re.search(r"^native-code:\s*(.+)$", r.stdout, re.M)
    if m:
        attrs["native_code"] = re.findall(r"'([^']+)'", m.group(1))
    m = re.search(r"^application-label:'([^']*)'", r.stdout, re.M)
    if m:
        attrs["label"] = m.group(1)
    return attrs


def _apksigner_certs(apksigner: str, apk: Path) -> set[str]:
    r = run([apksigner, "verify", "--print-certs", str(apk)], check=False, timeout=300)
    if r.returncode != 0:
        raise CliError(f"apksigner verify failed on {apk.name}: {(r.stdout + r.stderr)[:500]}")
    digests = set()
    for line in (r.stdout + r.stderr).splitlines():
        if "Source Stamp Signer" in line:
            continue
        m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", line)
        if m:
            digests.add(m.group(1).lower())
    return digests


def verify_stock(app: dict, version: str, path: Path) -> None:
    pkg = app["package"]
    sigs = load_json(CONFIG_DIR / "expected-signatures.json")
    expected = [v.lower() for k, v in sigs.items() if not k.startswith("_") and k.lower() == pkg.lower() for v in v]
    if not expected:
        raise CliError(f"no expected vendor signatures for {pkg}; refusing to trust an unpinned package")
    if not path.is_file() or path.stat().st_size < 1_000_000:
        raise CliError(f"file missing or too small: {path}")
    with open(path, "rb") as fh:
        if fh.read(2) != b"PK":
            raise CliError(f"not a zip/APK (no PK magic): {path}")
    aapt = find_android_tool("aapt")
    apksigner = find_android_tool("apksigner")
    if not aapt or not apksigner:
        raise CliError(f"missing Android tools (aapt={aapt}, apksigner={apksigner})")

    tmp = Path(tempfile.mkdtemp(prefix="verify-stock-"))
    try:
        try:
            zf = zipfile.ZipFile(path)
        except zipfile.BadZipFile as e:
            raise CliError(f"bad zip: {e}")
        with zf:
            names = zf.namelist()
            apk_entries = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
            if apk_entries:
                for name in names:
                    p = Path(name)
                    if p.is_absolute() or ".." in p.parts:
                        raise CliError(f"unsafe zip entry {name!r}")
                for name in apk_entries:
                    zf.extract(name, tmp)
                candidates = sorted(tmp.rglob("*.apk"))
                log(f"  [verify-stock] bundle: {len(candidates)} nested APK(s)")
            else:
                candidates = [path]
                log("  [verify-stock] single APK input")
        if not candidates:
            raise CliError("no APK files found in bundle")
        bases = []
        for cand in candidates:
            info = _aapt_badging(aapt, cand)
            got_pkg = info.get("name", "")
            if got_pkg != pkg:
                raise CliError(f"{cand.name}: package mismatch expected {pkg} got {got_pkg or '<none>'}")
            digests = _apksigner_certs(apksigner, cand)
            if not digests:
                raise CliError(f"{cand.name}: apksigner reported no signing certificate")
            if not any(d in expected for d in digests):
                raise CliError(
                    f"{cand.name}: SIGNING CERT NOT ALLOWED for {pkg} "
                    f"(got {sorted(digests)}; expected one of {expected})"
                )
            split = info.get("split", "")
            if not split:
                bases.append((cand, info))
            log(f"  [verify-stock]   {cand.name}: OK package={pkg} split={split or '<base>'} cert={sorted(digests)[0]}")
        if len(bases) != 1:
            raise CliError(f"expected exactly one base APK, found {len(bases)}")
        base_path, base_info = bases[0]
        got_ver = SUFFIX_RE.sub("", base_info.get("versionName", ""))
        want_ver = SUFFIX_RE.sub("", version)
        if got_ver != want_ver:
            raise CliError(f"versionName mismatch: expected {want_ver!r} got {got_ver!r}")
        if not base_info.get("versionCode"):
            raise CliError("base APK has no versionCode")
        want_arch = app["apkmirror"].get("arch", app.get("arch", ""))
        native = base_info.get("native_code") or []
        if want_arch and want_arch != "universal" and native and want_arch not in native:
            raise CliError(f"ABI mismatch: expected {want_arch} in {native}")
        log(
            f"  [verify-stock] OK {pkg} version={got_ver} code={base_info.get('versionCode')} "
            f"base={base_path.name} label={base_info.get('label', '')!r}"
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def download_cmd(args) -> int:
    app = get_app(args.app)
    version = args.version
    ext = "apkm" if app["apkmirror"]["format"] == "apkm" else "apk"
    out_dir = ROOT / "work" / "stock"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{args.app}-{version}.{ext}"
    if out.is_file():
        log(f"  [download] stock cache hit: {rel(out)}")
        try:
            verify_stock(app, version, out)
            github_output(stock_path=rel(out))
            print(rel(out))
            return 0
        except CliError as e:
            log(f"  [download] cached stock file failed verification ({e}); re-downloading")
            out.unlink(missing_ok=True)
    tmp = out_dir / f".{args.app}-{version}.{ext}.part"
    tmp.unlink(missing_ok=True)
    log(f"  [download] downloading stock {app['package']} {version} from APKMirror")
    _download_from_apkmirror(app, version, tmp)
    try:
        verify_stock(app, version, tmp)
    except CliError as e:
        tmp.unlink(missing_ok=True)
        raise CliError(f"stock verification FAILED; refusing the file: {e}")
    os.replace(tmp, out)
    log(f"  [download] verified stock -> {rel(out)} sha256={sha256_file(out)}")
    github_output(stock_path=rel(out))
    print(rel(out))
    return 0


# ---------------------------------------------------------------------------
# Options + patch + assert + sign
# ---------------------------------------------------------------------------

def build_options_cmd(args) -> int:
    app = get_app(args.app)
    jar = Path(args.jar)
    if not jar.is_file():
        die(f"Morphe CLI jar not found: {jar}")
    selected = list(dict.fromkeys(app.get("selected_patches", [])))
    if not selected:
        die(f"{args.app} has no selected_patches")
    selected_set = set(selected)
    default_file = ROOT / "work" / "out" / "options-default.json"
    default_file.parent.mkdir(parents=True, exist_ok=True)
    run(
        [
            "java", "-jar", str(jar), "options-create",
            f"--patches={args.bundle}",
            "-f", app["package"],
            "-o", str(default_file),
        ],
        env=java_env(),
    )
    data = load_json(default_file)
    if not isinstance(data, list) or not data:
        die("options-create output is not a non-empty JSON list")
    found: set[str] = set()
    enabled = 0
    for bundle in data:
        for name, cfg in bundle.get("patches", {}).items():
            if name in selected_set:
                found.add(name)
                cfg["enabled"] = True
                enabled += 1
            else:
                cfg["enabled"] = False
    missing = [p for p in selected if p not in found]
    if missing:
        die("selected patches not present in this bundle/compat set: " + ", ".join(repr(p) for p in missing))
    write_json(args.out, data)
    log(f"Options for {args.app}: {enabled} patches enabled (of {len(selected)} selected)")
    return 0


def patch_cmd(args) -> int:
    jar = Path(args.jar)
    for p in (jar, Path(args.bundle), Path(args.options), Path(args.stock)):
        if not p.is_file():
            die(f"patch: file not found: {p}")
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.result).parent.mkdir(parents=True, exist_ok=True)
    Path(args.tmp).mkdir(parents=True, exist_ok=True)
    (ROOT / "work" / "morphe-data").mkdir(parents=True, exist_ok=True)
    log(f"Patching {Path(args.stock).name} with {Path(args.bundle).name} -> {args.out}")
    cmd = [
        "java", "-jar", str(jar), "patch",
        "-p", str(args.bundle),
        "--options-file", str(args.options),
        "--exclusive",
        "--unsigned",
        "--result-file", str(args.result),
        "--out", str(args.out),
        "--temporary-files-path", str(args.tmp),
        str(args.stock),
    ]
    r = subprocess.run(cmd, text=True, env=java_env(), cwd=ROOT)
    if r.returncode != 0:
        die(f"morphe-desktop patch exited {r.returncode}")
    if not Path(args.out).is_file():
        die("morphe-desktop reported success but produced no output APK")
    if not Path(args.result).is_file():
        die("morphe-desktop produced no result JSON")
    log(f"Patch OK: {args.out} ({Path(args.out).stat().st_size} bytes)")
    return 0


def assert_cmd(args) -> int:
    app = get_app(args.app)
    selected = set(app.get("selected_patches", []))
    if not selected:
        die(f"{args.app} has no selected_patches in apps.json")
    apk = Path(args.apk)
    result_path = Path(args.result)
    stock = Path(args.stock)
    if not apk.is_file() or apk.stat().st_size < 1_000_000:
        die(f"patched APK missing/too small: {apk}")
    if not result_path.is_file():
        die(f"result file missing: {result_path}")
    if not stock.is_file():
        die(f"stock file missing: {stock}")
    with open(apk, "rb") as fh:
        if fh.read(2) != b"PK":
            die("patched APK has no PK magic")
    try:
        with zipfile.ZipFile(apk) as z:
            names = set(z.namelist())
    except zipfile.BadZipFile as e:
        die(f"patched APK is not a valid zip: {e}")
    if "AndroidManifest.xml" not in names:
        die("patched APK has no AndroidManifest.xml")
    if apk.stat().st_size < 5_000_000:
        die(f"patched APK suspiciously small: {apk.stat().st_size} bytes")
    result = load_json(result_path)
    if result.get("success") is not True:
        die(f"result.success is not true: {result.get('success')!r}")
    if result.get("isMount") not in (False, None):
        die("result reports a mount install")
    if result.get("failedPatches"):
        die(f"failedPatches not empty: {result['failedPatches']}")
    applied = list(result.get("appliedPatches") or [])
    applied_set = set(applied)
    missing = sorted(selected - applied_set)
    extra = sorted(applied_set - selected)
    if missing:
        die(f"selected patches NOT applied: {missing}")
    if extra:
        die(f"unexpected patches applied (not in selected_patches): {extra}")
    res_ver = SUFFIX_RE.sub("", str(result.get("packageVersion", "")))
    want_norm = SUFFIX_RE.sub("", args.version)
    if res_ver and res_ver != want_norm:
        die(f"result.packageVersion mismatch: expected {want_norm!r} got {res_ver!r}")
    if result.get("packageName") and result["packageName"] != app["package"]:
        die(f"result.packageName mismatch: expected {app['package']!r} got {result['packageName']!r}")
    aapt = find_android_tool("aapt")
    if not aapt:
        die("aapt not found")
    info = _aapt_badging(aapt, apk)
    got_pkg = info.get("name", "")
    got_ver = SUFFIX_RE.sub("", info.get("versionName", ""))
    if got_pkg != app["patched_package"]:
        die(f"patched APK package mismatch: expected {app['patched_package']!r} got {got_pkg!r}")
    if got_ver != want_norm:
        die(f"patched APK versionName mismatch: expected {want_norm!r} got {got_ver!r}")
    stock_sha = sha256_file(stock)
    out_sha = sha256_file(apk)
    if stock_sha == out_sha:
        die("patched APK is byte-identical to stock input")

    asset_name = f"{args.app}-v{args.version}.apk"
    metadata = {
        "app": args.app,
        "display_name": app.get("display_name", args.app),
        "stock_package": app["package"],
        "patched_package": app["patched_package"],
        "stock_version": args.version,
        "bundle_source": args.source_repo,
        "bundle_version": args.bundle_version,
        "bundle_tag": args.bundle_tag,
        "selected_patches_count": len(selected),
        "applied_patches_count": len(applied_set),
        "stock_sha256": stock_sha,
        "unsigned_sha256": out_sha,
        "asset_name": asset_name,
        "release_tag": f"{args.app}-v{args.version}-m{args.bundle_version}",
    }
    metadata_out = args.metadata_out
    if args.staging_dir:
        staging = Path(args.staging_dir)
        staging.mkdir(parents=True, exist_ok=True)
        shutil.copy2(apk, staging / "unsigned.apk")
        shutil.copy2(result_path, staging / "result.json")
        metadata_out = str(staging / "metadata.json")
    if not metadata_out:
        metadata_out = "work/release/metadata.json"
    write_json(metadata_out, metadata)
    print(
        f"ASSERT OK {args.app}: {len(applied_set)}/{len(selected)} patches applied, "
        f"package={got_pkg} version={got_ver} sha256={out_sha[:16]}..."
    )
    return 0


def sign_cmd(args) -> int:
    app = get_app(args.app)
    unsigned = Path(args.unsigned)
    if not unsigned.is_file():
        die(f"unsigned APK not found: {unsigned}")
    b64 = os.environ.get("KEYSTORE_BASE64", "").strip()
    if not b64:
        die("KEYSTORE_BASE64 secret is empty - add the exported Morphe Manager keystore (base64) to repository secrets")
    pin = re.sub(r"[\s:]", "", os.environ.get("KEYSTORE_CERT_SHA256", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        die(
            "KEYSTORE_CERT_SHA256 repository variable is not set. In GitHub: Settings -> Secrets and variables -> "
            "Actions -> Variables -> New repository variable KEYSTORE_CERT_SHA256 = output of "
            "`python3 scripts/morphe.py fingerprint <keystore>`."
        )
    store_password = os.environ.get("KEYSTORE_PASSWORD") or "Morphe"
    key_password = os.environ.get("KEY_PASSWORD") or "Morphe"
    alias = os.environ.get("KEY_ALIAS") or "Morphe"
    apksigner = find_android_tool("apksigner")
    zipalign = find_android_tool("zipalign")
    aapt = find_android_tool("aapt")
    if not apksigner or not zipalign or not aapt:
        die(f"missing Android tools (apksigner={apksigner}, zipalign={zipalign}, aapt={aapt})")
    try:
        ks_bytes = base64.b64decode(re.sub(r"\s+", "", b64), validate=True)
    except Exception as e:
        die(f"KEYSTORE_BASE64 is not valid base64: {e}")
    staging = Path(args.staging_dir)
    staging.mkdir(parents=True, exist_ok=True)
    meta = load_json(args.metadata)
    asset_name = meta["asset_name"]
    out = staging / asset_name
    tmp = Path(tempfile.mkdtemp(prefix="morphe-sign-"))
    try:
        ks = tmp / "keystore.p12"
        ks.write_bytes(ks_bytes)
        os.chmod(ks, 0o600)
        aligned = tmp / "aligned.apk"
        log("Aligning unsigned APK")
        run([zipalign, "-p", "-f", "4", str(unsigned), str(aligned)])
        log(f"Signing with alias '{alias}' and exported Morphe keystore")
        env = os.environ.copy()
        env["KEYSTORE_PASSWORD"] = store_password
        env["KEY_PASSWORD"] = key_password
        run(
            [
                apksigner, "sign", "--ks", str(ks), "--ks-key-alias", alias,
                "--ks-pass", "env:KEYSTORE_PASSWORD", "--key-pass", "env:KEY_PASSWORD",
                "--out", str(out), str(aligned),
            ],
            env=env,
        )
        ks.unlink(missing_ok=True)
        vr = run([apksigner, "verify", "--print-certs", str(out)], check=False)
        if vr.returncode != 0:
            die(f"apksigner verify failed after signing: {(vr.stdout + vr.stderr)[-1000:]}")
        digests = sorted(
            {
                m.group(1).lower()
                for line in (vr.stdout + vr.stderr).splitlines()
                for m in [re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", line)]
                if m
            }
        )
        if not digests:
            die("could not read signing certificate digest from signed APK")
        bad = [d for d in digests if d != pin]
        if bad or pin not in digests:
            die(f"signed APK certificate mismatch! expected {pin}, got: {' '.join(digests)}")
        info = _aapt_badging(aapt, out)
        got_pkg = info.get("name", "")
        if got_pkg != app["patched_package"]:
            die(f"signed APK package mismatch: expected {app['patched_package']} got {got_pkg}")
        meta["signed_sha256"] = sha256_file(out)
        write_json(staging / "metadata.json", meta)
        shutil.copy2(args.result, staging / "result.json")
        log(f"Signed APK verified: {rel(out)} ({out.stat().st_size} bytes), signer SHA-256 {pin}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


# ---------------------------------------------------------------------------
# Scan gates
# ---------------------------------------------------------------------------

def _resolve_asset(apk: str | None, directory: str | None, metadata: str | None) -> Path:
    if apk:
        p = Path(apk)
    else:
        meta = load_json(metadata or "work/signed/metadata.json")
        p = Path(directory or "work/signed") / meta["asset_name"]
    if not p.is_file():
        die(f"APK not found for scan: {p}")
    return p


def _write_report(path: Path, report: dict) -> None:
    write_json(path, report)


def scan_clamav_cmd(args) -> int:
    report_path = Path(args.report)
    apk = _resolve_asset(args.apk, args.dir, args.metadata)
    policy = load_json(args.policy)
    report: dict = {
        "tool": "clamav",
        "file": apk.name,
        "path": rel(apk),
        "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": False,
        "detections": [],
        "allowed": [],
        "errors": [],
    }
    try:
        report["sha256"] = sha256_file(apk)
        report["size"] = apk.stat().st_size
        db_dir = Path(os.environ.get("CLAMAV_DB_DIR", ".cache/clamav")).resolve()
        db_dir.mkdir(parents=True, exist_ok=True)
        freshclam = shutil.which("freshclam")
        clamscan = shutil.which("clamscan")
        if not clamscan:
            raise CliError("clamscan not installed")
        if freshclam:
            conf = db_dir / "freshclam.conf"
            conf.write_text(
                f"DatabaseDirectory {db_dir}\nUpdateLogFile {db_dir / 'freshclam.log'}\n"
                "DatabaseMirror database.clamav.net\nLogTime yes\nNotifyClamd no\n",
                encoding="utf-8",
            )
            log("  [clamav] updating ClamAV signature database")
            fr = run([freshclam, f"--config-file={conf}", "--quiet"], check=False, timeout=900)
            if fr.returncode != 0:
                raise CliError(f"freshclam failed rc={fr.returncode}: {(fr.stderr or fr.stdout)[-800:]}")
        vr = run([clamscan, "--version"], check=False, timeout=60)
        version = ((vr.stdout or vr.stderr).strip().splitlines() or ["unknown"])[0]
        report["engine_version"] = version
        log(f"  [clamav] scanning {apk.name}")
        r = run(
            [
                clamscan, f"--database={db_dir}", "--no-summary", "--infected",
                "--max-filesize=700M", "--max-scansize=1000M", str(apk),
            ],
            check=False,
            timeout=1800,
        )
        report["exit_code"] = r.returncode
        out = (r.stdout or "") + (r.stderr or "")
        report["raw_output"] = out.strip()[-4000:]
        if r.returncode not in (0, 1):
            raise CliError(f"clamscan error rc={r.returncode}: {out.strip()[-600:]}")
        allow_res = [re.compile(p) for p in policy.get("clamav_allow", [])]
        detections = []
        for line in out.splitlines():
            m = re.match(r"^.*?:\s*(.+?)\s+FOUND\s*$", line)
            if m:
                detections.append(m.group(1).strip())
        for sig in detections:
            allowed = any(rx.search(sig) for rx in allow_res)
            report["detections"].append({"signature": sig, "allowed": allowed})
            if allowed:
                report["allowed"].append(sig)
        unallowed = [d for d in report["detections"] if not d["allowed"]]
        report["passed"] = (r.returncode == 0 and not detections) or (r.returncode == 1 and not unallowed)
        if not report["passed"]:
            if unallowed:
                report["errors"].append("malware detection(s): " + ", ".join(d["signature"] for d in unallowed))
            elif r.returncode != 0:
                report["errors"].append(f"clamscan exit {r.returncode}")
        report["summary"] = {
            "detections": len(detections),
            "allowed": len(report["allowed"]),
            "blocking": len(unallowed),
        }
        log(f"  [clamav] result: {'PASS' if report['passed'] else 'FAIL'} detections={len(detections)} blocking={len(unallowed)}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        report.setdefault("summary", {"detections": 0, "allowed": 0, "blocking": 0})
        log(f"  [clamav] ERROR: {e}")
    _write_report(report_path, report)
    return 0


def _allow_matches(rule: dict, engine_key: str, engine_name: str, res: dict) -> bool:
    if "engine" in rule:
        want = str(rule["engine"]).lower()
        if want not in (engine_key.lower(), str(engine_name or "").lower()):
            return False
    if "category" in rule:
        if str(rule["category"]).lower() != str(res.get("category", "")).lower():
            return False
    if "label_regex" in rule:
        label = res.get("result") or ""
        try:
            if not re.search(rule["label_regex"], str(label)):
                return False
        except re.error:
            return False
    return True


def _evaluate_vt(results: dict, policy: dict):
    allow_rules = policy.get("allow", [])
    named_re = re.compile(policy["named_threat_regex"]) if policy.get("named_threat_regex") else None
    eff = {"malicious": 0, "suspicious": 0}
    violations = []
    allowed = []
    for engine_key, res in results.items():
        cat = str(res.get("category", "undetected")).lower()
        label = str(res.get("result") or "")
        if cat not in ("malicious", "suspicious"):
            continue
        engine_name = res.get("engine_name") or engine_key
        matched = next((ru for ru in allow_rules if _allow_matches(ru, engine_key, engine_name, res)), None)
        if matched is not None:
            allowed.append({"engine": engine_name, "category": cat, "label": label, "rule": matched})
            continue
        eff[cat] = eff.get(cat, 0) + 1
        violation = {"engine": engine_name, "category": cat, "label": label}
        if policy.get("fail_on_named_threat", True) and named_re and named_re.search(label):
            violation["reason"] = "named threat"
        violations.append(violation)
    blocking = []
    if eff.get("malicious", 0) > int(policy.get("max_malicious", 0)):
        blocking.append(f"malicious={eff['malicious']} > max_malicious={policy.get('max_malicious', 0)}")
    if eff.get("suspicious", 0) > int(policy.get("max_suspicious", 3)):
        blocking.append(f"suspicious={eff['suspicious']} > max_suspicious={policy.get('max_suspicious', 3)}")
    named = [v for v in violations if v.get("reason") == "named threat"]
    if named:
        blocking.append("named threats: " + ", ".join(f"{v['engine']}:{v['label']}" for v in named))
    return (len(blocking) == 0), eff, violations, allowed, blocking


def _vt_request(method: str, url: str, headers: dict, **kw):
    if requests is None:
        raise CliError("requests is not installed")
    last = None
    for _ in range(4):
        try:
            r = requests.request(method, url, headers=headers, timeout=kw.pop("timeout", (30, 600)), **kw)
        except Exception as e:
            last = e
            log(f"  [virustotal] request error ({e}); retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code == 429:
            ra = r.headers.get("Retry-After")
            wait = int(ra) if (ra and ra.isdigit()) else 60
            log(f"  [virustotal] HTTP 429 rate limit; sleeping {min(max(wait, 15), 120)}s")
            time.sleep(min(max(wait, 15), 120))
            last = CliError(f"HTTP 429: {r.text[:300]}")
            continue
        if r.status_code in (500, 502, 503, 504):
            last = CliError(f"HTTP {r.status_code}: {r.text[:300]}")
            log(f"  [virustotal] {last}; retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code >= 400:
            raise CliError(f"HTTP {r.status_code} from {url}: {r.text[:500]}")
        return r
    raise CliError(f"request failed after retries: {last}")


def _vt_upload(apk: Path, key: str) -> str:
    headers = {"x-apikey": key, "accept": "application/json"}
    size = apk.stat().st_size
    if size < 32 * 1024 * 1024:
        url = "https://www.virustotal.com/api/v3/files"
        log(f"  [virustotal] uploading {apk.name} ({size} bytes, small path)")
    else:
        log(f"  [virustotal] requesting large-file upload URL for {apk.name} ({size} bytes)")
        r = _vt_request("GET", "https://www.virustotal.com/api/v3/files/upload_url", headers, timeout=(30, 120))
        url = r.json().get("data")
        if not url or not isinstance(url, str):
            raise CliError("VT upload_url response has no data URL")
        log("  [virustotal] uploading via one-time upload URL")
    for attempt in range(1, 4):
        try:
            with open(apk, "rb") as fh:
                r = requests.post(url, headers=headers, files={"file": (apk.name, fh, "application/octet-stream")}, timeout=(60, 900))
            if r.status_code == 429:
                wait = int(r.headers.get("Retry-After", "60"))
                log(f"  [virustotal] upload rate-limited; sleeping {min(max(wait, 15), 120)}s")
                time.sleep(min(max(wait, 15), 120))
                continue
            if r.status_code >= 500:
                raise CliError(f"VT HTTP {r.status_code}: {r.text[:300]}")
            if r.status_code >= 400:
                raise CliError(f"VT HTTP {r.status_code}: {r.text[:500]}")
            aid = r.json().get("data", {}).get("id")
            if not aid:
                raise CliError(f"VT upload returned no analysis id: {r.text[:300]}")
            return aid
        except Exception as e:
            log(f"  [virustotal] upload error ({e}); retry {attempt}/3")
            if attempt >= 3:
                raise
            time.sleep(20)
    raise CliError("upload failed after retries")


def scan_virustotal_cmd(args) -> int:
    report_path = Path(args.report)
    apk = _resolve_asset(args.apk, args.dir, args.metadata)
    policy = load_json(args.policy)
    report: dict = {
        "tool": "virustotal",
        "file": apk.name,
        "path": rel(apk),
        "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": False,
        "violations": [],
        "allowed": [],
        "blocking_reasons": [],
        "errors": [],
    }
    try:
        key = os.environ.get("VT_API_KEY", "").strip()
        if not key:
            raise CliError("VT_API_KEY secret is empty")
        report["size"] = apk.stat().st_size
        report["sha256"] = sha256_file(apk)
        report["gui_url"] = f"https://www.virustotal.com/gui/file/{report['sha256']}"
        aid = _vt_upload(apk, key)
        report["analysis_id"] = aid
        report["analysis_url"] = f"https://www.virustotal.com/gui/analysis/{aid}"
        headers = {"x-apikey": key, "accept": "application/json"}
        deadline = time.time() + int(os.environ.get("VT_TIMEOUT", "900"))
        interval = int(os.environ.get("VT_POLL_INTERVAL", "20"))
        attrs = {}
        last_status = None
        while True:
            r = _vt_request("GET", f"https://www.virustotal.com/api/v3/analyses/{aid}", headers, timeout=(30, 120))
            attrs = r.json().get("data", {}).get("attributes", {})
            status = attrs.get("status", "unknown")
            if status != last_status:
                log(f"  [virustotal] analysis {aid}: {status}")
                last_status = status
            if status == "completed":
                break
            if status in ("queued", "in-progress", "running"):
                if time.time() > deadline:
                    raise CliError(f"VT analysis did not complete within {int(os.environ.get('VT_TIMEOUT', '900'))}s (status={status})")
                time.sleep(interval)
                continue
            raise CliError(f"VT analysis ended with status={status}")
        report["stats"] = attrs.get("stats", {})
        results = attrs.get("results") or {}
        if not results:
            log("  [virustotal] analysis response had no results map; fetching file report")
            fr = _vt_request("GET", f"https://www.virustotal.com/api/v3/files/{report['sha256']}", headers, timeout=(30, 120))
            results = fr.json().get("data", {}).get("attributes", {}).get("last_analysis_results", {})
        if not results:
            raise CliError("VT returned no engine results")
        report["engine_results_count"] = len(results)
        ok, eff, violations, allowed, blocking = _evaluate_vt(results, policy)
        report["effective"] = eff
        report["violations"] = violations
        report["allowed"] = allowed
        report["blocking_reasons"] = blocking
        report["passed"] = ok and policy.get("fail_closed_on_scan_error", True)
        log(f"  [virustotal] raw stats: {report.get('stats')}")
        log(
            f"  [virustotal] effective after allowlist: malicious={eff.get('malicious',0)} "
            f"suspicious={eff.get('suspicious',0)} allowed={len(allowed)}"
        )
        for v in violations[:20]:
            log(f"  [virustotal] violation: {v['engine']} [{v['category']}] {v['label']} {v.get('reason','')}")
        log(f"  [virustotal] result: {'PASS' if report['passed'] else 'FAIL'} {blocking}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        report["blocking_reasons"].append("scan error: " + str(e))
        log(f"  [virustotal] ERROR: {e}")
    _write_report(report_path, report)
    return 0


def enforce_scans_cmd(args) -> int:
    scan_dir = Path(args.scan_dir)
    summary = ["### Scan gate"]
    ok = True
    for tool in ("clamav", "virustotal"):
        p = scan_dir / f"{tool}.json"
        if not p.is_file():
            summary.append(f"- {tool}: **MISSING** report")
            ok = False
            continue
        r = load_json(p)
        passed = bool(r.get("passed"))
        ok = ok and passed
        if tool == "clamav":
            summary.append(
                f"- ClamAV: passed={passed} blocking={r.get('summary', {}).get('blocking', 'n/a')} "
                f"detections={len(r.get('detections', []))} allowed={len(r.get('allowed', []))}"
            )
        else:
            eff = r.get("effective", {})
            summary.append(
                f"- VirusTotal: passed={passed} malicious={eff.get('malicious', 'n/a')} "
                f"suspicious={eff.get('suspicious', 'n/a')} allowed={len(r.get('allowed', []))}"
            )
        if not passed:
            reasons = r.get("blocking_reasons") or r.get("errors") or []
            if reasons:
                summary.append("  - " + "; ".join(str(x) for x in reasons))
    append_step_summary("\n".join(summary) + "\n\n")
    print("\n".join(summary))
    if not ok:
        print("::error::Scan gate failed - release blocked")
        return 1
    log("Scan gate passed")
    return 0


# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------

def build_release_notes(meta: dict, apk: Path, clam: dict, vt: dict) -> tuple[str, dict]:
    apk_sha = sha256_file(apk)
    build_info = {
        "app": meta["app"],
        "display_name": meta["display_name"],
        "stock_package": meta["stock_package"],
        "patched_package": meta["patched_package"],
        "stock_version": meta["stock_version"],
        "bundle_source": meta["bundle_source"],
        "bundle_version": meta["bundle_version"],
        "bundle_tag": meta["bundle_tag"],
        "selected_patches_count": meta["selected_patches_count"],
        "applied_patches_count": meta["applied_patches_count"],
        "asset_name": meta["asset_name"],
        "release_tag": meta["release_tag"],
        "apk_sha256": apk_sha,
        "apk_size": apk.stat().st_size,
        "stock_sha256": meta.get("stock_sha256"),
        "unsigned_sha256": meta.get("unsigned_sha256"),
        "scan": {
            "clamav_passed": bool(clam.get("passed")),
            "clamav_version": clam.get("engine_version"),
            "clamav_summary": clam.get("summary"),
            "virustotal_passed": bool(vt.get("passed")),
            "virustotal_sha256": vt.get("sha256"),
            "virustotal_stats": vt.get("stats"),
            "virustotal_effective": vt.get("effective"),
            "virustotal_allowed": vt.get("allowed", []),
            "virustotal_gui_url": vt.get("gui_url"),
        },
    }
    vt_eff = vt.get("effective") or {}
    vt_stats = vt.get("stats") or {}
    allowed = vt.get("allowed") or []
    repo = env_repo()
    lines = [
        f"# {meta['display_name']} {meta['stock_version']} (Morphe {meta['bundle_version']})",
        "",
        "Automated build by GitHub Actions using the upstream Morphe patch bundle and the official Morphe Desktop CLI.",
        "",
        "## Build",
        "",
        f"- **App:** {meta['display_name']} (`{meta['patched_package']}`)",
        f"- **Stock package / version:** `{meta['stock_package']}` / `{meta['stock_version']}`",
        f"- **Patch source:** `{meta['bundle_source']}@{meta['bundle_tag']}` (stable)",
        f"- **Patches applied:** {meta['applied_patches_count']} / {meta['selected_patches_count']} selected",
        f"- **Output asset:** `{meta['asset_name']}` ({apk.stat().st_size / (1024*1024):.1f} MiB)",
        f"- **Built APK SHA-256:** `{apk_sha}`",
        f"- **Stock APK SHA-256:** `{meta.get('stock_sha256')}`",
        "",
        "## Scan gate",
        "",
        "| Tool | Result | Details |",
        "|---|---|---|",
        f"| ClamAV | {'PASS' if clam.get('passed') else 'FAIL'} | `{clam.get('engine_version','unknown')}`; detections={len(clam.get('detections', []))} allowed={len(clam.get('allowed', []))} |",
        f"| VirusTotal | {'PASS' if vt.get('passed') else 'FAIL'} | malicious={vt_eff.get('malicious', 0)} suspicious={vt_eff.get('suspicious', 0)} after allowlist; raw malicious={vt_stats.get('malicious', 0)} suspicious={vt_stats.get('suspicious', 0)}; [report]({vt.get('gui_url','')}) |",
        "",
    ]
    if allowed:
        lines += ["### VirusTotal allowlisted detections", ""]
        for a in allowed:
            lines.append(f"- `{a.get('engine')}` [{a.get('category')}]: `{a.get('label')}`")
        lines.append("")
    lines += [
        "Policy: fail on any non-allowlisted malicious verdict, more than 3 non-allowlisted suspicious verdicts, any named malware-family label, or any scan/API error (fail-closed). See `config/scan-policy.json`.",
        "",
        "## ObtainX",
        "",
        f"Install/update this app through ObtainX pointing at `https://github.com/{repo}` with the generated `obtainium-config.json`. Use Shizuku (or InstallerX Revived) for silent installs.",
        "",
        "> Note: this is an unofficial patched build. Automated signing does not grant redistribution rights for proprietary apps; use for personal purposes.",
        "",
    ]
    return "\n".join(lines), build_info


def release_cmd(args) -> int:
    app_name = args.app
    app = get_app(app_name)
    signed_dir = Path(args.signed_dir)
    scan_dir = Path(args.scan_dir)
    meta_path = signed_dir / "metadata.json"
    if not meta_path.is_file():
        die(f"missing metadata: {meta_path}")
    meta = load_json(meta_path)
    apk = signed_dir / meta["asset_name"]
    if not apk.is_file():
        die(f"signed APK not found: {apk}")
    clam_p = scan_dir / "clamav.json"
    vt_p = scan_dir / "virustotal.json"
    for p in (clam_p, vt_p):
        if not p.is_file():
            die(f"scan report missing: {p}")
    clam = load_json(clam_p)
    vt = load_json(vt_p)
    if not clam.get("passed"):
        die("ClamAV report did not pass")
    if not vt.get("passed"):
        die("VirusTotal report did not pass")
    notes, build_info = build_release_notes(meta, apk, clam, vt)
    release_dir = ROOT / "work" / "release"
    release_dir.mkdir(parents=True, exist_ok=True)
    notes_path = release_dir / "release-notes.md"
    notes_path.write_text(notes, encoding="utf-8")
    info_path = release_dir / "build-info.json"
    write_json(info_path, build_info)
    sums_path = release_dir / "SHA256SUMS"
    sums_path.write_text(f"{sha256_file(apk)}  {apk.name}\n", encoding="utf-8")
    print(sums_path.read_text().strip())

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        die("GH_TOKEN/GITHUB_TOKEN is not set")
    env = os.environ.copy()
    env["GH_TOKEN"] = token
    repo = env.get("GITHUB_REPOSITORY") or env_repo()
    tag = meta["release_tag"]
    title = f"{app_name}-v{meta['stock_version']} (morphe {meta['bundle_version']})"
    exists = run(["gh", "release", "view", tag, "-R", repo], check=False, env=env).returncode == 0
    if exists:
        if args.force:
            log(f"Force rebuild: deleting existing release/tag {tag}")
            run(["gh", "release", "delete", tag, "-R", repo, "--yes", "--cleanup-tag"], env=env)
        else:
            log(f"Release {tag} already exists and force=false; nothing to do")
            return 0
    log(f"Creating release {tag} ({title})")
    run(
        [
            "gh", "release", "create", tag, str(apk), str(sums_path), str(info_path),
            "-R", repo, "--target", env.get("GITHUB_SHA", "main"), "--title", title,
            "--notes-file", str(notes_path),
        ],
        env=env,
    )
    url_r = run(["gh", "release", "view", tag, "-R", repo, "--json", "url", "-q", ".url"], env=env)
    release_url = url_r.stdout.strip()

    keep = int(app.get("keeps_releases", 2))
    lr = run(
        ["gh", "api", "--paginate", f"repos/{repo}/releases", "--jq", ".[] | [.tag_name, .created_at] | @tsv"],
        env=env,
    )
    rows = []
    seen = set()
    for line in lr.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        tag_name, created = parts[0], parts[1]
        if tag_name.startswith(app_name + "-v") and tag_name not in seen:
            seen.add(tag_name)
            rows.append((created, tag_name))
    rows.sort(reverse=True)
    pruned = 0
    for _, old_tag in rows[keep:]:
        if old_tag == tag:
            continue
        log(f"Pruning old release {old_tag} (keeping newest {keep} for {app_name})")
        dr = run(["gh", "release", "delete", old_tag, "-R", repo, "--yes", "--cleanup-tag"], check=False, env=env)
        if dr.returncode == 0:
            pruned += 1
        else:
            log(f"WARN: failed to prune {old_tag}: {dr.stderr.strip()}")
    log(f"Released {meta['display_name']}: {release_url} (pruned {pruned} old release(s))")
    append_step_summary(
        f"### Released {meta['display_name']}\n- Tag: `{tag}`\n- URL: {release_url}\n"
        f"- Asset: `{meta['asset_name']}`\n- Pruned: {pruned} old release(s); kept newest {keep}\n\n"
    )
    return 0


# ---------------------------------------------------------------------------
# Morphe Manager export conversion + Obtainium config + validation
# ---------------------------------------------------------------------------

def _source_repo_of(bundle: dict) -> str:
    src = (bundle.get("bundleSource") or "").strip()
    if not src or src.lower() == "api":
        return "MorpheApp/morphe-patches"
    m = re.search(r"(?:github(?:usercontent)?|gitlab)\.com/([^/]+/[^/]+)", src)
    if m:
        repo = m.group(1)
        return repo[:-4] if repo.endswith(".git") else repo
    return src


def _bundles_of(doc) -> list[dict]:
    if isinstance(doc, dict) and isinstance(doc.get("selections"), dict):
        return doc["selections"].get("bundles", [])
    if isinstance(doc, dict) and isinstance(doc.get("bundles"), list):
        return doc["bundles"]
    if isinstance(doc, list):
        return doc
    return []


def _convert_apps(export_doc, apps: list[dict]):
    out = json.loads(json.dumps(apps))
    by_app = {a["name"]: a for a in out}
    updated: set[str] = set()
    warnings: list[str] = []
    for bundle in _bundles_of(export_doc):
        repo = _source_repo_of(bundle).lower()
        for pkg, patches in (bundle.get("selections") or {}).items():
            app_name = PKG_TO_APP.get(pkg)
            if not app_name:
                continue
            app = by_app[app_name]
            if app["source_repo"].lower() != repo:
                warnings.append(
                    f"package {pkg} selection is from {repo}, but {app_name} is configured for {app['source_repo']}; ignoring"
                )
                continue
            if not isinstance(patches, list):
                continue
            app["selected_patches"] = list(dict.fromkeys(str(p) for p in patches))
            updated.add(app_name)
    for app_name, app in by_app.items():
        if app_name not in updated:
            warnings.append(
                f"no selection found for {app_name} ({app['package']} / {app['source_repo']}); keeping previous list ({len(app.get('selected_patches', []))})"
            )
    return out, updated, warnings


def convert_export_cmd(args) -> int:
    export = load_json(args.export)
    apps = load_json(args.apps)
    out, updated, warnings = _convert_apps(export, apps)
    for w in warnings:
        log(f"WARN: {w}")
    for name, app in {a["name"]: a for a in out}.items():
        if name in updated:
            log(f"{name}: {len(app['selected_patches'])} selected patches from {app['source_repo']}")
    for app in out:
        if not app.get("selected_patches"):
            die(f"{app['name']} has no selected_patches")
    out_path = args.out or args.apps
    write_json(out_path, out)
    log(f"Updated {out_path}: {', '.join(sorted(updated))}")
    return 0


def _obtainium_settings(app_name: str) -> dict:
    return {
        "includePrereleases": False,
        "fallbackToOlderReleases": True,
        "filterReleaseTitlesByRegEx": f"^{app_name}-v",
        "filterReleaseNotesByRegEx": "",
        "verifyLatestTag": False,
        "sortMethodChoice": "date",
        "useLatestAssetDateAsReleaseDate": False,
        "trackOnly": False,
        "versionExtractionRegEx": "",
        "matchGroupToUse": "",
        "versionDetection": False,
        "releaseDateAsVersion": True,
        "useVersionCodeAsOSVersion": False,
        "apkFilterRegEx": f"^{app_name}-v.*\\.apk$",
        "invertAPKFilter": False,
        "autoApkFilterByArch": True,
        "appName": "",
        "appAuthor": "",
    }


def _gen_obtainium_config(apps: list[dict], repo: str) -> dict:
    author = repo.split("/")[0]
    url = f"https://github.com/{repo}"
    out_apps = []
    for a in apps:
        out_apps.append(
            {
                "id": a["patched_package"],
                "url": url,
                "author": author,
                "name": f"{a['display_name']} (Morphe)",
                "installedVersion": None,
                "latestVersion": None,
                "apkUrls": "[]",
                "otherAssetUrls": "[]",
                "preferredApkIndex": 0,
                "additionalSettings": json.dumps(_obtainium_settings(a["name"]), ensure_ascii=False),
                "lastUpdateCheck": None,
                "pinned": False,
                "categories": [],
                "releaseDate": None,
                "changeLog": None,
                "overrideSource": None,
                "allowIdChange": True,
                "pendingRepoRenameUrl": None,
            }
        )
    return {"apps": out_apps}


def gen_obtainium_cmd(args) -> int:
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO
    config = _gen_obtainium_config(load_apps(), repo)
    write_json(args.out, config)
    print(f"Wrote {args.out} with {len(config['apps'])} apps for https://github.com/{repo}")
    return 0


def validate_config_cmd(args) -> int:
    errors: list[str] = []
    warnings: list[str] = []
    try:
        apps = load_json(CONFIG_DIR / "apps.json")
        policy = load_json(CONFIG_DIR / "scan-policy.json")
        tools = load_json(CONFIG_DIR / "tools.json")
        sigs = load_json(CONFIG_DIR / "expected-signatures.json")
        obt = load_json(ROOT / "obtainium-config.json")
        export = load_json(CONFIG_DIR / "manager-export.json")
    except Exception as e:
        die(f"JSON parse error: {e}")

    names = set()
    for a in apps:
        name = a.get("name")
        if not name or name in names:
            errors.append(f"bad/duplicate app name: {name!r}")
            continue
        names.add(name)
        for field in ("display_name", "package", "patched_package", "source_repo", "arch", "apkmirror"):
            if not a.get(field):
                errors.append(f"{name}: missing field {field}")
        sel = a.get("selected_patches")
        if not isinstance(sel, list) or not sel:
            errors.append(f"{name}: selected_patches must be a non-empty list")
        elif len(sel) != len(set(sel)):
            errors.append(f"{name}: selected_patches contains duplicates")
        am = a.get("apkmirror", {})
        if am.get("format") not in ("apk", "apkm"):
            errors.append(f"{name}: apkmirror.format must be apk or apkm")
        for f in ("owner", "app_path", "app_slug"):
            if not am.get(f):
                errors.append(f"{name}: missing apkmirror.{f}")
        if a["package"] not in sigs or not sigs[a["package"]]:
            errors.append(f"{name}: no expected signatures pinned for {a['package']} in expected-signatures.json")
        else:
            for fp in sigs[a["package"]]:
                if not re.fullmatch(r"[0-9a-f]{64}", fp):
                    errors.append(f"{name}: invalid signature fingerprint {fp!r}")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name):
            errors.append(f"{name}: app name must be a lowercase slug")

    if policy.get("max_malicious") != 0:
        errors.append("scan-policy max_malicious should be 0")
    if "named_threat_regex" not in policy:
        errors.append("scan-policy missing named_threat_regex")
    if not tools.get("morphe_desktop", {}).get("sha256") or not tools.get("android_build_tools", {}).get("sha256"):
        errors.append("tools.json must pin sha256 for morphe_desktop and android_build_tools")
    if not isinstance(obt.get("apps"), list) or len(obt["apps"]) != len(apps):
        errors.append("obtainium-config.json app count does not match apps.json")
    else:
        for entry in obt["apps"]:
            try:
                json.loads(entry["additionalSettings"])
            except Exception as e:
                errors.append(f"bad additionalSettings JSON for {entry.get('id')}: {e}")

    converted, _, conv_warnings = _convert_apps(export, apps)
    for w in conv_warnings:
        warnings.append(w)
    if converted != apps:
        errors.append("Manager export conversion does not round-trip config/apps.json; run `python3 scripts/morphe.py convert-export` and commit")
    repo = os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO
    expected_obt = _gen_obtainium_config(apps, repo)
    if obt != expected_obt:
        errors.append(f"obtainium-config.json is out of date for {repo}; run `python3 scripts/morphe.py gen-obtainium`")

    for w in warnings:
        log(f"WARN: {w}")
    for e in errors:
        print(f"validate-config: ERROR: {e}", file=sys.stderr)
    print(f"validate-config: {'OK' if not errors else 'FAILED'} ({len(apps)} apps)")
    return 0 if not errors else 1


# ---------------------------------------------------------------------------
# Refresh committed patches/<app>.json snapshots
# ---------------------------------------------------------------------------

def refresh_snapshots_cmd(args) -> int:
    jar = fetch_morphe_jar("work/tools/morphe-desktop.jar")
    apps = load_apps()
    for app in apps:
        name = app["name"]
        repo = app["source_repo"]
        rel_json = load_json_text(run(["gh", "api", f"repos/{repo}/releases/latest"]).stdout)
        tag = rel_json.get("tag_name") or ""
        asset = next((a["name"] for a in rel_json.get("assets", []) if re.match(r"^patches-.*\.mpp$", a.get("name", ""))), "")
        if not asset:
            die(f"{repo}@{tag} has no patches-*.mpp asset")
        d = ROOT / "work" / "snapshots" / name
        d.mkdir(parents=True, exist_ok=True)
        run(["gh", "release", "download", tag, "-R", repo, "-p", asset, "-D", str(d), "--clobber"])
        default_file = d / "options-default.json"
        run(
            ["java", "-jar", str(jar), "options-create", "-p", str(d / asset), "-f", app["package"], "-o", str(default_file)],
            env=java_env(),
        )
        build_options_file(app, default_file, ROOT / "patches" / f"{name}.json")
        log(f"Refreshed patches/{name}.json from {repo}@{tag}")
    return 0


def build_options_file(app: dict, default_file: Path, out: Path) -> None:
    selected = list(dict.fromkeys(app.get("selected_patches", [])))
    if not selected:
        die(f"{app['name']} has no selected_patches")
    selected_set = set(selected)
    data = load_json(default_file)
    found: set[str] = set()
    enabled = 0
    for bundle in data:
        for name, cfg in bundle.get("patches", {}).items():
            if name in selected_set:
                found.add(name)
                cfg["enabled"] = True
                enabled += 1
            else:
                cfg["enabled"] = False
    missing = [p for p in selected if p not in found]
    if missing:
        die(f"{app['name']}: selected patches not present in bundle/compat set: " + ", ".join(repr(p) for p in missing))
    write_json(out, data)
    log(f"Options for {app['name']}: {enabled} patches enabled (of {len(selected)} selected)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="morphe.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("setup-android-tools")
    sp.set_defaults(func=lambda a: setup_android_tools_cmd())

    sp = sub.add_parser("resolve")
    sp.add_argument("--app", required=True)
    sp.add_argument("--force", type=parse_bool, default=False)
    sp.set_defaults(func=resolve_cmd)

    sp = sub.add_parser("download")
    sp.add_argument("--app", required=True)
    sp.add_argument("--version", required=True)
    sp.set_defaults(func=download_cmd)

    sp = sub.add_parser("build-options")
    sp.add_argument("--app", required=True)
    sp.add_argument("--bundle", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--jar", default="work/tools/morphe-desktop.jar")
    sp.set_defaults(func=build_options_cmd)

    sp = sub.add_parser("patch")
    sp.add_argument("--jar", default="work/tools/morphe-desktop.jar")
    sp.add_argument("--bundle", required=True)
    sp.add_argument("--options", required=True)
    sp.add_argument("--stock", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--tmp", default="work/tmp")
    sp.set_defaults(func=patch_cmd)

    sp = sub.add_parser("assert")
    sp.add_argument("--app", required=True)
    sp.add_argument("--apk", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--version", required=True)
    sp.add_argument("--bundle-version", required=True)
    sp.add_argument("--bundle-tag", required=True)
    sp.add_argument("--source-repo", required=True)
    sp.add_argument("--stock", required=True)
    sp.add_argument("--staging-dir")
    sp.add_argument("--metadata-out")
    sp.set_defaults(func=assert_cmd)

    sp = sub.add_parser("sign")
    sp.add_argument("--app", required=True)
    sp.add_argument("--unsigned", required=True)
    sp.add_argument("--metadata", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--staging-dir", required=True)
    sp.set_defaults(func=sign_cmd)

    for name, fn in (("scan-clamav", scan_clamav_cmd), ("scan-virustotal", scan_virustotal_cmd)):
        sp = sub.add_parser(name)
        sp.add_argument("--apk")
        sp.add_argument("--dir", default="work/signed")
        sp.add_argument("--metadata", default="work/signed/metadata.json")
        sp.add_argument("--policy", default="config/scan-policy.json")
        sp.add_argument("--report", required=True)
        sp.set_defaults(func=fn)

    sp = sub.add_parser("enforce-scans")
    sp.add_argument("--scan-dir", default="work/scan")
    sp.set_defaults(func=enforce_scans_cmd)

    sp = sub.add_parser("release")
    sp.add_argument("--app", required=True)
    sp.add_argument("--signed-dir", default="work/signed")
    sp.add_argument("--scan-dir", default="work/scan")
    sp.add_argument("--force", type=parse_bool, default=False)
    sp.set_defaults(func=release_cmd)

    sp = sub.add_parser("convert-export")
    sp.add_argument("--export", default="config/manager-export.json")
    sp.add_argument("--apps", default="config/apps.json")
    sp.add_argument("--out")
    sp.set_defaults(func=convert_export_cmd)

    sp = sub.add_parser("gen-obtainium")
    sp.add_argument("--apps", default="config/apps.json")
    sp.add_argument("--repo")
    sp.add_argument("--out", default="obtainium-config.json")
    sp.set_defaults(func=gen_obtainium_cmd)

    sp = sub.add_parser("validate-config")
    sp.set_defaults(func=validate_config_cmd)

    sp = sub.add_parser("fingerprint")
    sp.add_argument("keystore")
    sp.set_defaults(func=fingerprint_cmd)

    sp = sub.add_parser("preflight")
    sp.set_defaults(func=preflight_cmd)

    sp = sub.add_parser("plan")
    sp.add_argument("--apps")
    sp.set_defaults(func=plan_cmd)

    sp = sub.add_parser("refresh-snapshots")
    sp.set_defaults(func=refresh_snapshots_cmd)
    return p


def main(argv: list[str] | None = None) -> int:
    os.chdir(ROOT)
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except CliError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
