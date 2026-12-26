"""Plan/preflight/fingerprint and resolving latest patch bundle + compatible stock version."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from .common import (
    ROOT, CliError, append_step_summary, die, get_app, github_output,
    load_apps, load_json_text, log, rel, run, write_json,
)
from .tooling import fetch_morphe_jar, java_env
SUFFIX_RE = re.compile(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", re.I)


LINE_RE = re.compile(r"^\s+(.+?)\s*(?:\[versionCodes:\s*(.*?)\])?\s*\(\d+ patches?\)\s*$")
CODE_RE = re.compile(r"([A-Z0-9_]+)=(\d+)")
ARCH_CODE_KEYS = {"arm64-v8a": "ARM64_V8A", "armeabi-v7a": "ARMEABI_V7A", "x86_64": "X86_64", "x86": "X86"}


def _natural_key(s: str):
    return [(1, int(p), "") if p.isdigit() else (0, 0, p.lower()) for p in re.findall(r"\d+|\D+", s)]


def select_version_target(text: str) -> tuple[str, dict[str, int]]:
    entries: dict[str, dict[str, int]] = {}
    for raw in text.splitlines():
        m = LINE_RE.match(raw.rstrip("\r\n"))
        if not m:
            continue
        v = SUFFIX_RE.sub("", m.group(1).strip())
        if not v:
            continue
        codes = {k: int(val) for k, val in CODE_RE.findall(m.group(2) or "")}
        entries.setdefault(v, codes)
    if not entries:
        raise CliError("no compatible versions found in list-versions output")
    versions = sorted(entries, key=_natural_key)
    log("Candidates: " + ", ".join(versions))
    best = versions[-1]
    return best, entries[best]


def select_version_from_output(text: str) -> str:
    return select_version_target(text)[0]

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
    target_version, version_codes = select_version_target(list_out)
    target_version = target_version.strip()
    arch_key = ARCH_CODE_KEYS.get(str(app.get("arch", "")).lower())
    version_code = version_codes.get(arch_key) if arch_key else None
    if version_code is None and version_codes:
        version_code = max(version_codes.values())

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
        "target_version_code": version_code or "",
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
        target_version_code=version_code or "",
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
