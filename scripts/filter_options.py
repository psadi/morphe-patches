#!/usr/bin/env python3
"""Build a deterministic morphe-desktop options file from options-create defaults + selected patches.

Usage:
  filter_options.py --default default-options.json --apps config/apps.json --app reddit --out options.json
"""
from __future__ import annotations

import argparse
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--default", required=True, dest="default_file")
    ap.add_argument("--apps", required=True, dest="apps_file")
    ap.add_argument("--app", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    apps = json.load(open(args.apps_file, encoding="utf-8"))
    app = next((a for a in apps if a["name"] == args.app), None)
    if app is None:
        print(f"ERROR: unknown app {args.app}", file=sys.stderr)
        return 1
    selected = list(dict.fromkeys(app.get("selected_patches", [])))
    if not selected:
        print(f"ERROR: {args.app} has no selected_patches", file=sys.stderr)
        return 1
    selected_set = set(selected)

    data = json.load(open(args.default_file, encoding="utf-8"))
    if not isinstance(data, list) or not data:
        print("ERROR: options-create output is not a non-empty JSON list", file=sys.stderr)
        return 1

    found: set[str] = set()
    enabled = 0
    for bundle in data:
        patches = bundle.get("patches", {})
        for name, cfg in patches.items():
            if name in selected_set:
                found.add(name)
                cfg["enabled"] = True
                enabled += 1
            else:
                cfg["enabled"] = False

    missing = [p for p in selected if p not in found]
    if missing:
        print(
            "ERROR: selected patches not present in this bundle/compat set: "
            + ", ".join(repr(p) for p in missing),
            file=sys.stderr,
        )
        return 1

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"Options for {args.app}: {enabled} patches enabled (of {len(selected)} selected)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
