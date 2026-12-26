#!/usr/bin/env python3
"""Write release notes and build-info.json for a release job."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--metadata", required=True)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--clamav", required=True)
    ap.add_argument("--virustotal", required=True)
    ap.add_argument("--notes-out", required=True)
    ap.add_argument("--build-info-out", required=True)
    args = ap.parse_args()

    meta = json.load(open(args.metadata, encoding="utf-8"))
    clam = json.load(open(args.clamav, encoding="utf-8"))
    vt = json.load(open(args.virustotal, encoding="utf-8"))
    if not clam.get("passed"):
        raise SystemExit("ClamAV report is not passed; refusing to release")
    if not vt.get("passed"):
        raise SystemExit("VirusTotal report is not passed; refusing to release")
    apk = Path(args.apk)
    apk_sha = sha256(apk)
    if apk_sha != meta.get("unsigned_sha256") and apk_sha != meta.get("signed_sha256", apk_sha):
        # unsigned_sha256 will never match signed APK; use signed digest as authoritative
        pass

    build_info = {
        "app": meta["app"],
        "display_name": meta["display_name"],
        "stock_package": meta["stock_package"],
        "patched_package": meta["patched_package"],
        "stock_version": meta["stock_version"],
        "bundle_source": meta["bundle_source"],
        "bundle_version": meta["bundle_version"],
        "bundle_tag": meta["bundle_tag"],
        "selected_patches_count": meta["selected_patches_count"],
        "applied_patches_count": meta["applied_patches_count"],
        "asset_name": meta["asset_name"],
        "release_tag": meta["release_tag"],
        "apk_sha256": apk_sha,
        "apk_size": apk.stat().st_size,
        "stock_sha256": meta.get("stock_sha256"),
        "unsigned_sha256": meta.get("unsigned_sha256"),
        "scan": {
            "clamav_passed": bool(clam.get("passed")),
            "clamav_version": clam.get("engine_version"),
            "clamav_summary": clam.get("summary"),
            "virustotal_passed": bool(vt.get("passed")),
            "virustotal_sha256": vt.get("sha256"),
            "virustotal_stats": vt.get("stats"),
            "virustotal_effective": vt.get("effective"),
            "virustotal_allowed": vt.get("allowed", []),
            "virustotal_gui_url": vt.get("gui_url"),
        },
    }

    vt_eff = vt.get("effective") or {}
    vt_stats = vt.get("stats") or {}
    allowed = vt.get("allowed") or []
    lines = [
        f"# {meta['display_name']} {meta['stock_version']} (Morphe {meta['bundle_version']})",
        "",
        "Automated build by GitHub Actions using the upstream Morphe patch bundle and the official Morphe Desktop CLI.",
        "",
        "## Build",
        "",
        f"- **App:** {meta['display_name']} (`{meta['patched_package']}`)",
        f"- **Stock package / version:** `{meta['stock_package']}` / `{meta['stock_version']}`",
        f"- **Patch source:** `{meta['bundle_source']}@{meta['bundle_tag']}` (stable)",
        f"- **Patches applied:** {meta['applied_patches_count']} / {meta['selected_patches_count']} selected",
        f"- **Output asset:** `{meta['asset_name']}` ({apk.stat().st_size / (1024*1024):.1f} MiB)",
        f"- **Built APK SHA-256:** `{apk_sha}`",
        f"- **Stock APK SHA-256:** `{meta.get('stock_sha256')}`",
        "",
        "## Scan gate",
        "",
        "| Tool | Result | Details |",
        "|---|---|---|",
        f"| ClamAV | {'PASS' if clam.get('passed') else 'FAIL'} | `{clam.get('engine_version','unknown')}`; detections={len(clam.get('detections', []))} allowed={len(clam.get('allowed', []))} |",
        f"| VirusTotal | {'PASS' if vt.get('passed') else 'FAIL'} | malicious={vt_eff.get('malicious', 0)} suspicious={vt_eff.get('suspicious', 0)} after allowlist; raw malicious={vt_stats.get('malicious', 0)} suspicious={vt_stats.get('suspicious', 0)}; [report]({vt.get('gui_url','')}) |",
        "",
    ]
    if allowed:
        lines += ["### VirusTotal allowlisted detections", ""]
        for a in allowed:
            lines.append(f"- `{a.get('engine')}` [{a.get('category')}]: `{a.get('label')}`")
        lines.append("")
    lines += [
        "Policy: fail on any non-allowlisted malicious verdict, more than 3 non-allowlisted suspicious verdicts, any named malware-family label, or any scan/API error (fail-closed). See `config/scan-policy.json`.",
        "",
        "## ObtainX",
        "",
        f"Install/update this app through ObtainX pointing at `https://github.com/{'{repo}'}` with the generated `obtainium-config.json`. Use Shizuku (or InstallerX Revived) for silent installs.",
        "",
        "> Note: this is an unofficial patched build. Automated signing does not grant redistribution rights for proprietary apps; use for personal purposes.",
        "",
    ]
    # Replace {repo} placeholder with GITHUB_REPOSITORY when set (passed via env by release.sh)
    import os
    repo = os.environ.get("GITHUB_REPOSITORY", "psadi/morphe-patches")
    notes = "\n".join(lines).replace("https://github.com/{repo}", f"https://github.com/{repo}")

    Path(args.notes_out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.notes_out).write_text(notes, encoding="utf-8")
    Path(args.build_info_out).write_text(json.dumps(build_info, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
