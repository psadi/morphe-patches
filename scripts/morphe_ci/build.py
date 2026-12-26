"""Options generation, Morphe CLI patching, result assertions, signing, and snapshot refresh."""
from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .common import (
    ROOT, SUFFIX_RE, die, get_app, load_apps, load_json, load_json_text, log, rel, run,
    sha256_file, write_json,
)
from .tooling import _aapt_badging, fetch_morphe_jar, find_android_tool, java_env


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
                # CLI flag names only; password values are read from env vars, never literals.
                "--ks-pass", "env:KEYSTORE_PASSWORD",  # ggignore
                "--key-pass", "env:KEY_PASSWORD",  # ggignore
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
