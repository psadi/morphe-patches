#!/usr/bin/env python3
"""ClamAV scan gate for a built APK (fail-closed unless every detection is allowlisted).

Usage: scan_clamav.py <apk> <policy.json> <report.json>
Env: CLAMAV_DB_DIR (default .cache/clamav)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def log(*a):
    print("  [clamav]", *a, file=sys.stderr, flush=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def write_report(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")


def prepare_db(db_dir: Path) -> tuple[str, str]:
    freshclam = shutil.which("freshclam")
    clamscan = shutil.which("clamscan")
    if not clamscan:
        raise RuntimeError("clamscan not installed")
    db_dir.mkdir(parents=True, exist_ok=True)
    if freshclam:
        conf = db_dir / "freshclam.conf"
        conf.write_text(
            f"DatabaseDirectory {db_dir.resolve()}\n"
            f"UpdateLogFile {db_dir.resolve()}/freshclam.log\n"
            "DatabaseMirror database.clamav.net\n"
            "LogTime yes\n"
            "NotifyClamd no\n",
            encoding="utf-8",
        )
        log("updating ClamAV signature database")
        r = subprocess.run([freshclam, f"--config-file={conf}", "--quiet"], text=True, capture_output=True, timeout=900)
        if r.returncode != 0:
            raise RuntimeError(f"freshclam failed rc={r.returncode}: {(r.stderr or r.stdout)[-800:]}")
    else:
        log("freshclam not found; using existing clamscan database")
    v = subprocess.run([clamscan, "--version"], text=True, capture_output=True, timeout=60)
    version = (v.stdout or v.stderr).strip().splitlines()[0] if (v.stdout or v.stderr) else "unknown"
    return clamscan, version


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: scan_clamav.py <apk> <policy.json> <report.json>", file=sys.stderr)
        return 2
    apk = Path(sys.argv[1])
    policy = json.load(open(sys.argv[2], encoding="utf-8"))
    report_path = Path(sys.argv[3])
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    report: dict = {
        "tool": "clamav",
        "file": apk.name,
        "path": str(apk),
        "scanned_at": started,
        "passed": False,
        "detections": [],
        "allowed": [],
        "errors": [],
    }
    try:
        if not apk.is_file():
            raise RuntimeError(f"file not found: {apk}")
        report["sha256"] = sha256(apk)
        report["size"] = apk.stat().st_size
        db_dir = Path(os.environ.get("CLAMAV_DB_DIR", ".cache/clamav"))
        clamscan, version = prepare_db(db_dir)
        report["engine_version"] = version
        cmd = [
            clamscan,
            f"--database={db_dir}",
            "--no-summary",
            "--infected",
            "--max-filesize=700M",
            "--max-scansize=1000M",
            str(apk),
        ]
        log("scanning " + apk.name)
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=1800)
        report["exit_code"] = r.returncode
        out = (r.stdout or "") + (r.stderr or "")
        report["raw_output"] = out.strip()[-4000:]
        if r.returncode not in (0, 1):
            raise RuntimeError(f"clamscan error rc={r.returncode}: {out.strip()[-600:]}")
        allow_res = [re.compile(p) for p in policy.get("clamav_allow", [])]
        detections = []
        for line in out.splitlines():
            m = re.match(r"^.*?:\s*(.+?)\s+FOUND\s*$", line)
            if m:
                detections.append(m.group(1).strip())
        for sig in detections:
            allowed = any(rx.search(sig) for rx in allow_res)
            entry = {"signature": sig, "allowed": allowed}
            report["detections"].append(entry)
            if allowed:
                report["allowed"].append(sig)
        unallowed = [d for d in report["detections"] if not d["allowed"]]
        if r.returncode == 1 and not unallowed:
            report["passed"] = True
        elif r.returncode == 0 and not detections:
            report["passed"] = True
        else:
            report["passed"] = False
            if unallowed:
                report["errors"].append("malware detection(s): " + ", ".join(d["signature"] for d in unallowed))
        report["summary"] = {
            "detections": len(detections),
            "allowed": len(report["allowed"]),
            "blocking": len(unallowed),
        }
        log(f"result: {'PASS' if report['passed'] else 'FAIL'} detections={len(detections)} blocking={len(unallowed)}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        log(f"ERROR: {e}")
    write_report(report_path, report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
