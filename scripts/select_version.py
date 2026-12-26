#!/usr/bin/env python3
"""Pick the newest compatible stock version from `morphe-desktop list-versions` output.

Reads the CLI output on stdin and prints the target version on stdout. The CLI does
not guarantee latest-first ordering (it sorts by how many default patches match), so
we parse every line and sort numerically descending ourselves.

Examples of accepted lines:
    2026.40.0 (101 patches)
    4.1.1288 [versionCodes: ARM64_V8A=218800, ...] (54 patches)
    359.24 - Stable [versionCodes: ...] (126 patches)
    18.8.3.1022711984-release-arm64-v8a (47 patches)
"""
from __future__ import annotations

import re
import sys

LINE_RE = re.compile(r"^\s+(.+?)\s*(?:\[versionCodes:.*?\])?\s*\(\d+ patches?\)\s*$")
SUFFIX_RE = re.compile(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly|Canary|Pre-release)$", re.I)


def natural_key(text: str):
    parts = re.findall(r"\d+|\D+", text)
    key = []
    for part in parts:
        if part.isdigit():
            key.append((1, int(part), ""))
        else:
            key.append((0, 0, part.lower()))
    return key


def main() -> int:
    versions: list[str] = []
    for raw in sys.stdin:
        line = raw.rstrip("\r\n")
        m = LINE_RE.match(line)
        if not m:
            continue
        version = m.group(1).strip()
        version = SUFFIX_RE.sub("", version)
        if version and version not in versions:
            versions.append(version)
    if not versions:
        print("ERROR: no compatible versions found in list-versions output", file=sys.stderr)
        return 1
    versions.sort(key=natural_key)
    print("Candidates: " + ", ".join(versions), file=sys.stderr)
    print(versions[-1])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
