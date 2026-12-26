"""Morphe Manager export conversion, Obtainium config generation and config validation."""
from __future__ import annotations

import json
import os
import re
import sys

from .common import CONFIG_DIR, DEFAULT_REPO, ROOT, die, load_apps, load_json, log, write_json

PKG_TO_APP = {
    "com.reddit.frontpage": "reddit",
    "com.linkedin.android": "linkedin",
    "com.discord": "discord",
    "com.google.android.inputmethod.latin": "gboard",
    "com.twitter.android": "x",
}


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
    by_pkg = {a["package"].lower(): a["name"] for a in out}
    updated: set[str] = set()
    warnings: list[str] = []
    for bundle in _bundles_of(export_doc):
        repo = _source_repo_of(bundle).lower()
        for pkg, patches in (bundle.get("selections") or {}).items():
            app_name = by_pkg.get(pkg.lower()) or PKG_TO_APP.get(pkg)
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
