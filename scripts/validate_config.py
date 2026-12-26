#!/usr/bin/env python3
"""Validate config files, scripts layout and generated Obtainium config."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def fail(msg: str) -> None:
    print(f"validate_config: ERROR: {msg}", file=sys.stderr)


def main() -> int:
    ok = True
    try:
        apps = json.loads((ROOT / "config/apps.json").read_text())
        policy = json.loads((ROOT / "config/scan-policy.json").read_text())
        tools = json.loads((ROOT / "config/tools.json").read_text())
        sigs = json.loads((ROOT / "config/expected-signatures.json").read_text())
        obt = json.loads((ROOT / "obtainium-config.json").read_text())
        json.loads((ROOT / "config/manager-export.json").read_text())
    except Exception as e:
        fail(f"JSON parse error: {e}")
        return 1

    names = set()
    for a in apps:
        name = a.get("name")
        if not name or name in names:
            fail(f"bad/duplicate app name: {name!r}")
            ok = False
            continue
        names.add(name)
        for field in ("display_name", "package", "patched_package", "source_repo", "arch", "apkmirror"):
            if not a.get(field):
                fail(f"{name}: missing field {field}")
                ok = False
        sel = a.get("selected_patches")
        if not isinstance(sel, list) or not sel:
            fail(f"{name}: selected_patches must be a non-empty list")
            ok = False
        else:
            if len(sel) != len(set(sel)):
                fail(f"{name}: selected_patches contains duplicates")
                ok = False
        am = a.get("apkmirror", {})
        if am.get("format") not in ("apk", "apkm"):
            fail(f"{name}: apkmirror.format must be apk or apkm")
            ok = False
        for f in ("owner", "app_path", "app_slug"):
            if not am.get(f):
                fail(f"{name}: missing apkmirror.{f}")
                ok = False
        if a["package"] not in sigs or not sigs[a["package"]]:
            fail(f"{name}: no expected signatures pinned for {a['package']} in expected-signatures.json")
            ok = False
        else:
            for fp in sigs[a["package"]]:
                if not re.fullmatch(r"[0-9a-f]{64}", fp):
                    fail(f"{name}: invalid signature fingerprint {fp!r}")
                    ok = False
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name):
            fail(f"{name}: app name must be a lowercase slug")
            ok = False

    if policy.get("max_malicious") != 0:
        fail("scan-policy max_malicious should be 0")
        ok = False
    if "named_threat_regex" not in policy:
        fail("scan-policy missing named_threat_regex")
        ok = False
    if not isinstance(obt.get("apps"), list) or len(obt["apps"]) != len(apps):
        fail("obtainium-config.json app count does not match apps.json")
        ok = False
    else:
        for entry in obt["apps"]:
            try:
                json.loads(entry["additionalSettings"])
            except Exception as e:
                fail(f"bad additionalSettings JSON for {entry.get('id')}: {e}")
                ok = False

    fp_path = ROOT / "config/keystore-fingerprint.txt"
    fp = ""
    if fp_path.is_file():
        for line in fp_path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                fp = line.lower()
                break
    if not re.fullmatch(r"[0-9a-f]{64}", fp):
        print(
            "validate_config: WARN: config/keystore-fingerprint.txt is not set yet; signing will fail "
            "until you export the Morphe Manager keystore and commit its SHA-256 fingerprint.",
            file=sys.stderr,
        )

    if not tools.get("morphe_desktop", {}).get("sha256") or not tools.get("android_build_tools", {}).get("sha256"):
        fail("tools.json must pin sha256 for morphe_desktop and android_build_tools")
        ok = False

    print(f"validate_config: {'OK' if ok else 'FAILED'} ({len(apps)} apps)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
