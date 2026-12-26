#!/usr/bin/env python3
"""Download (or reuse cached) stock APK/APKM for an app and verify it before use.

Usage: download-apk.sh style wrapper calls this through scripts/download-apk.sh.
Output path: work/stock/<app>-<version>.<ext>
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


def log(*a):
    print("  [download-apk]", *a, file=sys.stderr)


def run(cmd: list[str], **kw):
    return subprocess.run(cmd, text=True, capture_output=True, **kw)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--apps", default="config/apps.json")
    args = ap.parse_args()

    apps = json.load(open(args.apps, encoding="utf-8"))
    app = next((a for a in apps if a["name"] == args.app), None)
    if app is None:
        log(f"unknown app {args.app}")
        return 1
    ext = "apkm" if app["apkmirror"]["format"] == "apkm" else "apk"
    out_dir = Path("work/stock")
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{args.app}-{args.version}.{ext}"

    if out.exists():
        log(f"stock cache hit: {out}")
        res = run(["python3", "scripts/verify_stock.py", "--app", args.app, "--version", args.version, "--file", str(out)])
        if res.returncode == 0:
            print(str(out))
            return 0
        log("cached stock file failed verification; re-downloading")
        log((res.stderr or res.stdout).strip()[:1500])
        out.unlink()

    tmp = out_dir / f".{args.app}-{args.version}.{ext}.part"
    if tmp.exists():
        tmp.unlink()
    log(f"downloading stock {app['package']} {args.version} from APKMirror")
    res = subprocess.run(
        ["python3", "scripts/apkmirror-dl.py", "--app", args.app, "--version", args.version, "--out", str(tmp), "--apps", args.apps]
    )
    if res.returncode != 0 or not tmp.exists():
        log("APKMirror download failed")
        if tmp.exists():
            tmp.unlink()
        return 1
    check = run(["python3", "scripts/verify_stock.py", "--app", args.app, "--version", args.version, "--file", str(tmp)])
    if check.returncode != 0:
        log("stock verification FAILED; refusing the file")
        print(check.stdout, file=sys.stderr)
        print(check.stderr, file=sys.stderr)
        tmp.unlink(missing_ok=True)
        return 1
    tmp.replace(out)
    h = hashlib.sha256()
    with open(out, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    log(f"verified stock -> {out} sha256={h.hexdigest()}")
    print(str(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
