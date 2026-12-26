"""Stock APK/APKM download and vendor-signature verification."""
from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from pathlib import Path

from .apkmirror import _download_from_apkpure, _download_from_apkmirror
from .common import (
    CONFIG_DIR, ROOT, SUFFIX_RE, CliError, get_app, github_output, load_json, log, rel,
    sha256_file,
)
from .tooling import _aapt_badging, _apksigner_certs, find_android_tool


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
    providers = [("APKMirror", lambda: _download_from_apkmirror(app, version, tmp))]
    version_code = getattr(args, "version_code", "") or ""
    if version_code and app.get("apkpure_format"):
        providers.append(("APKPure", lambda: _download_from_apkpure(app, version, version_code, tmp)))
    errors: list[str] = []
    for source_name, fetch in providers:
        tmp.unlink(missing_ok=True)
        log(f"  [download] downloading stock {app['package']} {version} via {source_name}")
        try:
            fetch()
            verify_stock(app, version, tmp)
        except Exception as e:
            tmp.unlink(missing_ok=True)
            errors.append(f"{source_name}: {e}")
            log(f"  [download] {source_name} failed: {e}")
            continue
        os.replace(tmp, out)
        log(f"  [download] verified stock -> {rel(out)} sha256={sha256_file(out)}")
        github_output(stock_path=rel(out))
        print(rel(out))
        return 0
    raise CliError("could not obtain a verified stock APK: " + "; ".join(errors))
