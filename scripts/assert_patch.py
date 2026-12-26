#!/usr/bin/env python3
"""Assert the unsigned patched APK matches the requested selection and metadata.

Usage:
  assert_patch.py --app reddit --apk work/out/reddit-unsigned.apk --result work/out/result.json
                  --version 2026.40.0 --bundle-version 2.8.0 --bundle-tag v2.8.0
                  --source-repo MorpheApp/morphe-patches --stock work/stock/reddit-...apkm
                  --metadata-out work/release/metadata.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


def fail(msg: str) -> int:
    print(f"assert_patch: FAIL: {msg}", file=sys.stderr)
    return 1


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def find_tool(name: str) -> str | None:
    env_dir = os.environ.get("ANDROID_TOOLS_DIR")
    if env_dir and (Path(env_dir) / name).is_file():
        return str(Path(env_dir) / name)
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        base = os.environ.get(var)
        if not base:
            continue
        bt = Path(base) / "build-tools"
        if bt.is_dir():
            for d in sorted(bt.iterdir(), reverse=True):
                p = d / name
                if p.is_file() and os.access(p, os.X_OK):
                    return str(p)
    return shutil.which(name)


def aapt_package(aapt: str, apk: Path) -> dict:
    r = subprocess.run([aapt, "dump", "badging", str(apk)], text=True, capture_output=True, timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"aapt failed: {r.stderr[:300]}")
    for line in r.stdout.splitlines():
        if line.startswith("package:"):
            return dict(re.findall(r"(\w+)='([^']*)'", line))
    raise RuntimeError("aapt output has no package line")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--result", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--bundle-version", required=True)
    ap.add_argument("--bundle-tag", required=True)
    ap.add_argument("--source-repo", required=True)
    ap.add_argument("--stock", required=True)
    ap.add_argument("--metadata-out", required=True)
    ap.add_argument("--apps", default="config/apps.json")
    args = ap.parse_args()

    apps = json.load(open(args.apps, encoding="utf-8"))
    app = next((a for a in apps if a["name"] == args.app), None)
    if app is None:
        return fail(f"unknown app {args.app}")
    selected = set(app.get("selected_patches", []))
    if not selected:
        return fail(f"{args.app} has no selected_patches in apps.json")

    apk = Path(args.apk)
    result_path = Path(args.result)
    stock = Path(args.stock)
    if not apk.is_file() or apk.stat().st_size < 1_000_000:
        return fail(f"patched APK missing/too small: {apk}")
    if not result_path.is_file():
        return fail(f"result file missing: {result_path}")
    if not stock.is_file():
        return fail(f"stock file missing: {stock}")
    if apk.open("rb").read(2) != b"PK":
        return fail("patched APK has no PK magic")
    try:
        with zipfile.ZipFile(apk) as z:
            names = set(z.namelist())
    except zipfile.BadZipFile as e:
        return fail(f"patched APK is not a valid zip: {e}")
    if "AndroidManifest.xml" not in names:
        return fail("patched APK has no AndroidManifest.xml")
    if apk.stat().st_size < 5_000_000:
        return fail(f"patched APK suspiciously small: {apk.stat().st_size} bytes")

    try:
        result = json.load(open(result_path, encoding="utf-8"))
    except Exception as e:
        return fail(f"cannot parse result JSON: {e}")
    if result.get("success") is not True:
        return fail(f"result.success is not true: {result.get('success')!r}")
    if result.get("isMount") not in (False, None):
        return fail("result reports a mount install")
    failed = result.get("failedPatches") or []
    if failed:
        return fail(f"failedPatches not empty: {failed}")
    applied = list(result.get("appliedPatches") or [])
    applied_set = set(applied)
    missing = sorted(selected - applied_set)
    extra = sorted(applied_set - selected)
    if missing:
        return fail(f"selected patches NOT applied: {missing}")
    if extra:
        return fail(f"unexpected patches applied (not in selected_patches): {extra}")
    res_ver = re.sub(
        r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", "", str(result.get("packageVersion", "")), flags=re.I
    )
    want_norm = re.sub(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", "", args.version, flags=re.I)
    if res_ver and res_ver != want_norm:
        return fail(
            f"result.packageVersion mismatch: expected {want_norm!r} got {res_ver!r}"
        )
    if result.get("packageName") and result["packageName"] != app["package"]:
        return fail(
            f"result.packageName mismatch: expected {app['package']!r} got {result['packageName']!r}"
        )

    aapt = find_tool("aapt")
    if not aapt:
        return fail("aapt not found")
    try:
        info = aapt_package(aapt, apk)
    except Exception as e:
        return fail(str(e))
    got_pkg = info.get("name", "")
    got_ver = re.sub(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", "", info.get("versionName", ""), flags=re.I)
    want_ver = re.sub(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", "", args.version, flags=re.I)
    if got_pkg != app["patched_package"]:
        return fail(f"patched APK package mismatch: expected {app['patched_package']!r} got {got_pkg!r}")
    if got_ver != want_ver:
        return fail(f"patched APK versionName mismatch: expected {want_ver!r} got {got_ver!r}")

    stock_sha = sha256(stock)
    out_sha = sha256(apk)
    if stock_sha == out_sha:
        return fail("patched APK is byte-identical to stock input")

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
        "selected_patches_count": len(set(selected)),
        "applied_patches_count": len(set(applied)),
        "stock_sha256": stock_sha,
        "unsigned_sha256": out_sha,
        "asset_name": asset_name,
        "release_tag": f"{args.app}-v{args.version}-m{args.bundle_version}",
    }
    out = Path(args.metadata_out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(metadata, fh, indent=2)
        fh.write("\n")
    print(
        f"ASSERT OK {args.app}: {len(applied_set)}/{len(set(selected))} patches applied, "
        f"package={got_pkg} version={got_ver} sha256={out_sha[:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
