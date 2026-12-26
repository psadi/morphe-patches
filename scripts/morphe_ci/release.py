"""GitHub Release creation, release notes, checksums and pruning."""
from __future__ import annotations

import os
from pathlib import Path

from .common import (
    ROOT, append_step_summary, die, env_repo, get_app, load_json, log, run,
    sha256_file, write_json,
)


def build_release_notes(meta: dict, apk: Path, clam: dict, vt: dict) -> tuple[str, dict]:
    apk_sha = sha256_file(apk)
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
    repo = env_repo()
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
        f"Install/update this app through ObtainX pointing at `https://github.com/{repo}` with the generated `obtainium-config.json`. Use Shizuku (or InstallerX Revived) for silent installs.",
        "",
        "> Note: this is an unofficial patched build. Automated signing does not grant redistribution rights for proprietary apps; use for personal purposes.",
        "",
    ]
    return "\n".join(lines), build_info

def release_cmd(args) -> int:
    app_name = args.app
    app = get_app(app_name)
    signed_dir = Path(args.signed_dir)
    scan_dir = Path(args.scan_dir)
    meta_path = signed_dir / "metadata.json"
    if not meta_path.is_file():
        die(f"missing metadata: {meta_path}")
    meta = load_json(meta_path)
    apk = signed_dir / meta["asset_name"]
    if not apk.is_file():
        die(f"signed APK not found: {apk}")
    clam_p = scan_dir / "clamav.json"
    vt_p = scan_dir / "virustotal.json"
    for p in (clam_p, vt_p):
        if not p.is_file():
            die(f"scan report missing: {p}")
    clam = load_json(clam_p)
    vt = load_json(vt_p)
    if not clam.get("passed"):
        die("ClamAV report did not pass")
    if not vt.get("passed"):
        die("VirusTotal report did not pass")
    notes, build_info = build_release_notes(meta, apk, clam, vt)
    release_dir = ROOT / "work" / "release"
    release_dir.mkdir(parents=True, exist_ok=True)
    notes_path = release_dir / "release-notes.md"
    notes_path.write_text(notes, encoding="utf-8")
    info_path = release_dir / "build-info.json"
    write_json(info_path, build_info)
    sums_path = release_dir / "SHA256SUMS"
    sums_path.write_text(f"{sha256_file(apk)}  {apk.name}\n", encoding="utf-8")
    print(sums_path.read_text().strip())

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        die("GH_TOKEN/GITHUB_TOKEN is not set")
    env = os.environ.copy()
    env["GH_TOKEN"] = token
    repo = env.get("GITHUB_REPOSITORY") or env_repo()
    tag = meta["release_tag"]
    title = f"{app_name}-v{meta['stock_version']} (morphe {meta['bundle_version']})"
    exists = run(["gh", "release", "view", tag, "-R", repo], check=False, env=env).returncode == 0
    if exists:
        if args.force:
            log(f"Force rebuild: deleting existing release/tag {tag}")
            run(["gh", "release", "delete", tag, "-R", repo, "--yes", "--cleanup-tag"], env=env)
        else:
            log(f"Release {tag} already exists and force=false; nothing to do")
            return 0
    log(f"Creating release {tag} ({title})")
    run(
        [
            "gh", "release", "create", tag, str(apk), str(sums_path), str(info_path),
            "-R", repo, "--target", env.get("GITHUB_SHA", "main"), "--title", title,
            "--notes-file", str(notes_path),
        ],
        env=env,
    )
    url_r = run(["gh", "release", "view", tag, "-R", repo, "--json", "url", "-q", ".url"], env=env)
    release_url = url_r.stdout.strip()

    keep = int(app.get("keeps_releases", 2))
    lr = run(
        ["gh", "api", "--paginate", f"repos/{repo}/releases", "--jq", ".[] | [.tag_name, .created_at] | @tsv"],
        env=env,
    )
    rows = []
    seen = set()
    for line in lr.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        tag_name, created = parts[0], parts[1]
        if tag_name.startswith(app_name + "-v") and tag_name not in seen:
            seen.add(tag_name)
            rows.append((created, tag_name))
    rows.sort(reverse=True)
    pruned = 0
    for _, old_tag in rows[keep:]:
        if old_tag == tag:
            continue
        log(f"Pruning old release {old_tag} (keeping newest {keep} for {app_name})")
        dr = run(["gh", "release", "delete", old_tag, "-R", repo, "--yes", "--cleanup-tag"], check=False, env=env)
        if dr.returncode == 0:
            pruned += 1
        else:
            log(f"WARN: failed to prune {old_tag}: {dr.stderr.strip()}")
    log(f"Released {meta['display_name']}: {release_url} (pruned {pruned} old release(s))")
    append_step_summary(
        f"### Released {meta['display_name']}\n- Tag: `{tag}`\n- URL: {release_url}\n"
        f"- Asset: `{meta['asset_name']}`\n- Pruned: {pruned} old release(s); kept newest {keep}\n\n"
    )
    return 0
