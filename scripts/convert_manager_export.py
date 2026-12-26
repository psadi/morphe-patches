#!/usr/bin/env python3
"""Update watch-list selected_patches in config/apps.json from a Morphe Manager export.

Supports the full settings export (top-level "selections" -> "bundles") and the
selections-only export (top-level "bundles"). Each bundle is matched to an app by
its patch source repo and each package selection key.

Usage:
  convert_manager_export.py [--export config/manager-export.json] [--apps config/apps.json] [--out config/apps.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

PKG_TO_APP = {
    "com.reddit.frontpage": "reddit",
    "com.linkedin.android": "linkedin",
    "com.discord": "discord",
    "com.google.android.inputmethod.latin": "gboard",
    "com.twitter.android": "x",
}


def source_repo_of(bundle: dict) -> str:
    src = (bundle.get("bundleSource") or "").strip()
    if not src or src.lower() == "api":
        return "MorpheApp/morphe-patches"
    m = re.search(r"(?:github(?:usercontent)?|gitlab)\.com/([^/]+/[^/]+)", src)
    if m:
        repo = m.group(1)
        if repo.endswith(".git"):
            repo = repo[:-4]
        return repo
    return src


def bundles_of(doc: dict) -> list[dict]:
    if isinstance(doc, dict) and isinstance(doc.get("selections"), dict):
        return doc["selections"].get("bundles", [])
    if isinstance(doc, dict) and isinstance(doc.get("bundles"), list):
        return doc["bundles"]
    if isinstance(doc, list):
        return doc
    return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--export", default="config/manager-export.json")
    ap.add_argument("--apps", default="config/apps.json")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    export = json.load(open(args.export, encoding="utf-8"))
    apps = json.load(open(args.apps, encoding="utf-8"))
    out_path = Path(args.out or args.apps)

    by_app = {a["name"]: a for a in apps}
    updated = set()
    for bundle in bundles_of(export):
        repo = source_repo_of(bundle).lower()
        selections = bundle.get("selections") or {}
        for pkg, patches in selections.items():
            app_name = PKG_TO_APP.get(pkg)
            if not app_name:
                continue
            app = by_app[app_name]
            if app["source_repo"].lower() != repo:
                print(
                    f"WARN: package {pkg} selection is from {repo}, but {app_name} is configured "
                    f"for {app['source_repo']}; ignoring",
                    file=sys.stderr,
                )
                continue
            if not isinstance(patches, list):
                continue
            app["selected_patches"] = list(dict.fromkeys(str(p) for p in patches))
            updated.add(app_name)
            print(f"{app_name}: {len(app['selected_patches'])} selected patches from {repo}", file=sys.stderr)

    for app_name, app in by_app.items():
        if app_name not in updated:
            print(
                f"WARN: no selection found for {app_name} ({app['package']} / {app['source_repo']}); keeping previous list ({len(app.get('selected_patches', []))})",
                file=sys.stderr,
            )
        if not app.get("selected_patches"):
            print(f"ERROR: {app_name} has no selected_patches", file=sys.stderr)
            return 1

    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(apps, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"Updated {out_path}: {', '.join(sorted(updated))}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
