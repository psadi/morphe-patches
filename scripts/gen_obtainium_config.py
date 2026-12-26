#!/usr/bin/env python3
"""Generate an Obtainium/ObtainX import config for all configured apps.

Usage: gen_obtainium_config.py [--apps config/apps.json] [--repo owner/name] [--out obtainium-config.json]
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def additional_settings(app_name: str) -> dict:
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apps", default="config/apps.json")
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "psadi/morphe-patches"))
    ap.add_argument("--out", default="obtainium-config.json")
    args = ap.parse_args()
    apps = json.load(open(args.apps, encoding="utf-8"))
    author = args.repo.split("/")[0]
    url = f"https://github.com/{args.repo}"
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
                "additionalSettings": json.dumps(additional_settings(a["name"]), ensure_ascii=False),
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
    config = {"apps": out_apps}
    Path(args.out).write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {args.out} with {len(out_apps)} apps for {url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
