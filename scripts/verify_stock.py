#!/usr/bin/env python3
"""Verify a downloaded stock APK/APKM against the pinned vendor signatures.

Checks:
  * valid top-level zip and safe nested APK entries
  * every APK's package name matches the configured stock package
  * the base APK's versionName matches the target version
  * every APK (base + splits) passes `apksigner verify` and carries a signing
    certificate listed in config/expected-signatures.json for that package
  * if the base reports native-code, the configured ABI is present

Exit 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

SUFFIX_RE = re.compile(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", re.I)


def log(*a):
    print("  [verify-stock]", *a, file=sys.stderr, flush=True)


def fail(msg: str) -> int:
    print(f"verify_stock: FAIL: {msg}", file=sys.stderr)
    return 1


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


def run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def badging(aapt: str, apk: Path) -> dict:
    r = run([aapt, "dump", "badging", str(apk)], timeout=180)
    if r.returncode != 0:
        raise RuntimeError(f"aapt failed on {apk.name}: {r.stderr[:300]}")
    attrs: dict = {"_raw": r.stdout}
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


def cert_digests(apksigner: str, apk: Path) -> set[str]:
    r = run([apksigner, "verify", "--print-certs", str(apk)], timeout=300)
    if r.returncode != 0:
        raise RuntimeError(f"apksigner verify failed on {apk.name}: {(r.stdout + r.stderr)[:500]}")
    digests = set()
    for line in (r.stdout + r.stderr).splitlines():
        if "Source Stamp Signer" in line:
            continue
        m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", line)
        if m:
            digests.add(m.group(1).lower())
    return digests


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--file", required=True, dest="file_path")
    ap.add_argument("--apps", default="config/apps.json")
    ap.add_argument("--signatures", default="config/expected-signatures.json")
    args = ap.parse_args()

    apps = json.load(open(args.apps, encoding="utf-8"))
    app = next((a for a in apps if a["name"] == args.app), None)
    if app is None:
        return fail(f"unknown app {args.app}")
    pkg = app["package"]
    expected = {
        k.lower(): [v.lower() for v in vals]
        for k, vals in json.load(open(args.signatures, encoding="utf-8")).items()
        if not k.startswith("_") and isinstance(vals, list)
    }.get(pkg.lower(), [])
    if not expected:
        return fail(
            f"no expected vendor signatures for {pkg} in {args.signatures}; "
            "refusing to trust an unpinned package"
        )

    path = Path(args.file_path)
    if not path.is_file() or path.stat().st_size < 1_000_000:
        return fail(f"file missing or too small: {path}")
    if path.open("rb").read(2) != b"PK":
        return fail(f"not a zip/APK (no PK magic): {path}")

    aapt = find_tool("aapt")
    apksigner = find_tool("apksigner")
    if not aapt or not apksigner:
        return fail(f"missing Android tools (aapt={aapt}, apksigner={apksigner})")

    tmp = Path(tempfile.mkdtemp(prefix="verify-stock-"))
    try:
        try:
            zf = zipfile.ZipFile(path)
        except zipfile.BadZipFile as e:
            return fail(f"bad zip: {e}")
        with zf:
            names = zf.namelist()
            apk_entries = [n for n in names if n.lower().endswith(".apk") and not n.endswith("/")]
            candidates: list[Path]
            if apk_entries:
                for name in names:
                    p = Path(name)
                    if p.is_absolute() or ".." in p.parts:
                        return fail(f"unsafe zip entry {name!r}")
                for name in apk_entries:
                    zf.extract(name, tmp)
                candidates = sorted(tmp.rglob("*.apk"))
                log(f"bundle: {len(candidates)} nested APK(s)")
            else:
                candidates = [path]
                log("single APK input")

        if not candidates:
            return fail("no APK files found in bundle")

        bases = []
        for cand in candidates:
            try:
                info = badging(aapt, cand)
            except Exception as e:
                return fail(str(e))
            got_pkg = info.get("name", "")
            if got_pkg != pkg:
                return fail(f"{cand.name}: package mismatch expected {pkg} got {got_pkg or '<none>'}")
            digests = cert_digests(apksigner, cand)
            if not digests:
                return fail(f"{cand.name}: apksigner reported no signing certificate")
            if not any(d in expected for d in digests):
                return fail(
                    f"{cand.name}: SIGNING CERT NOT ALLOWED for {pkg} "
                    f"(got {sorted(digests)}; expected one of {expected})"
                )
            split = info.get("split", "")
            if not split:
                bases.append((cand, info))
            log(f"  {cand.name}: OK package={pkg} split={split or '<base>'} cert={sorted(digests)[0]}")

        if len(bases) != 1:
            return fail(f"expected exactly one base APK, found {len(bases)}")
        base_path, base_info = bases[0]
        got_ver = SUFFIX_RE.sub("", base_info.get("versionName", ""))
        want_ver = SUFFIX_RE.sub("", args.version)
        if got_ver != want_ver:
            return fail(f"versionName mismatch: expected {want_ver!r} got {got_ver!r}")
        if not base_info.get("versionCode"):
            return fail("base APK has no versionCode")

        want_arch = app["apkmirror"].get("arch", app.get("arch", ""))
        native = base_info.get("native_code") or []
        if want_arch and want_arch != "universal" and native and want_arch not in native:
            return fail(f"ABI mismatch: expected {want_arch} in {native}")
        log(
            f"OK {pkg} version={got_ver} code={base_info.get('versionCode')} "
            f"base={base_path.name} label={base_info.get('label','')!r}"
        )
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
