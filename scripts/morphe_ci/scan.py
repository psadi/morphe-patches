"""ClamAV and VirusTotal scan gates and policy evaluation."""
from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import time
from pathlib import Path

from .common import (
    CliError, append_step_summary, die, load_json, log, rel, run, sha256_file, write_json,
)

try:
    import requests
except Exception:  # pragma: no cover
    requests = None


def _resolve_asset(apk: str | None, directory: str | None, metadata: str | None) -> Path:
    if apk:
        p = Path(apk)
    else:
        meta = load_json(metadata or "work/signed/metadata.json")
        p = Path(directory or "work/signed") / meta["asset_name"]
    if not p.is_file():
        die(f"APK not found for scan: {p}")
    return p

def _write_report(path: Path, report: dict) -> None:
    write_json(path, report)

def _ensure_freshclam_conf(db_dir: Path) -> Path:
    conf = db_dir / "freshclam.conf"
    conf.write_text(
        f"DatabaseDirectory {db_dir}\nUpdateLogFile {db_dir / 'freshclam.log'}\n"
        "DatabaseMirror database.clamav.net\nLogTime yes\n",
        encoding="utf-8",
    )
    # freshclam refuses config files readable by group/others (requires 0600/0700).
    os.chmod(conf, 0o600)
    return conf


def scan_clamav_cmd(args) -> int:
    report_path = Path(args.report)
    apk = _resolve_asset(args.apk, args.dir, args.metadata)
    policy = load_json(args.policy)
    report: dict = {
        "tool": "clamav",
        "file": apk.name,
        "path": rel(apk),
        "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": False,
        "detections": [],
        "allowed": [],
        "errors": [],
    }
    try:
        report["sha256"] = sha256_file(apk)
        report["size"] = apk.stat().st_size
        db_dir = Path(os.environ.get("CLAMAV_DB_DIR", ".cache/clamav")).resolve()
        db_dir.mkdir(parents=True, exist_ok=True)
        freshclam = shutil.which("freshclam")
        clamscan = shutil.which("clamscan")
        if not clamscan:
            raise CliError("clamscan not installed")
        scan_db = db_dir
        if freshclam:
            # On GitHub-hosted runners freshclam is confined by AppArmor to its system
            # DatabaseDirectory (/var/lib/clamav), so use the Ubuntu default config via
            # sudo there. Local runs use an isolated cache dir and private config file.
            use_system_db = os.environ.get("GITHUB_ACTIONS") == "true" and bool(shutil.which("sudo"))
            log("  [clamav] updating ClamAV signature database")
            if use_system_db:
                scan_db = Path("/var/lib/clamav")
                fr = run(["sudo", "-n", "freshclam", "--quiet"], check=False, timeout=900)
                if fr.returncode != 0:
                    raise CliError(
                        "system freshclam failed rc=%d: %s"
                        % (fr.returncode, ((fr.stdout or "") + (fr.stderr or ""))[-800:])
                    )
            else:
                conf = _ensure_freshclam_conf(db_dir)
                fr = run([freshclam, f"--config-file={conf}", "--no-warnings"], check=False, timeout=900)
                if fr.returncode != 0:
                    raise CliError(
                        "freshclam failed rc=%d: %s"
                        % (fr.returncode, ((fr.stdout or "") + (fr.stderr or ""))[-800:])
                    )
        vr = run([clamscan, "--version"], check=False, timeout=60)
        version = ((vr.stdout or vr.stderr).strip().splitlines() or ["unknown"])[0]
        report["engine_version"] = version
        log(f"  [clamav] scanning {apk.name} (db={scan_db})")
        r = run(
            [
                clamscan, f"--database={scan_db}", "--no-summary", "--infected",
                "--max-filesize=700M", "--max-scansize=1000M", str(apk),
            ],
            check=False,
            timeout=1800,
        )
        report["exit_code"] = r.returncode
        out = (r.stdout or "") + (r.stderr or "")
        report["raw_output"] = out.strip()[-4000:]
        if r.returncode not in (0, 1):
            raise CliError(f"clamscan error rc={r.returncode}: {out.strip()[-600:]}")
        allow_res = [re.compile(p) for p in policy.get("clamav_allow", [])]
        detections = []
        for line in out.splitlines():
            m = re.match(r"^.*?:\s*(.+?)\s+FOUND\s*$", line)
            if m:
                detections.append(m.group(1).strip())
        for sig in detections:
            allowed = any(rx.search(sig) for rx in allow_res)
            report["detections"].append({"signature": sig, "allowed": allowed})
            if allowed:
                report["allowed"].append(sig)
        unallowed = [d for d in report["detections"] if not d["allowed"]]
        report["passed"] = (r.returncode == 0 and not detections) or (r.returncode == 1 and not unallowed)
        if not report["passed"]:
            if unallowed:
                report["errors"].append("malware detection(s): " + ", ".join(d["signature"] for d in unallowed))
            elif r.returncode != 0:
                report["errors"].append(f"clamscan exit {r.returncode}")
        report["summary"] = {
            "detections": len(detections),
            "allowed": len(report["allowed"]),
            "blocking": len(unallowed),
        }
        log(f"  [clamav] result: {'PASS' if report['passed'] else 'FAIL'} detections={len(detections)} blocking={len(unallowed)}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        report.setdefault("summary", {"detections": 0, "allowed": 0, "blocking": 0})
        log(f"  [clamav] ERROR: {e}")
    _write_report(report_path, report)
    return 0

def _allow_matches(rule: dict, engine_key: str, engine_name: str, res: dict) -> bool:
    if "engine" in rule:
        want = str(rule["engine"]).lower()
        if want not in (engine_key.lower(), str(engine_name or "").lower()):
            return False
    if "category" in rule:
        if str(rule["category"]).lower() != str(res.get("category", "")).lower():
            return False
    if "label_regex" in rule:
        label = res.get("result") or ""
        try:
            if not re.search(rule["label_regex"], str(label)):
                return False
        except re.error:
            return False
    return True

def _evaluate_vt(results: dict, policy: dict):
    allow_rules = policy.get("allow", [])
    named_re = re.compile(policy["named_threat_regex"]) if policy.get("named_threat_regex") else None
    eff = {"malicious": 0, "suspicious": 0}
    violations = []
    allowed = []
    for engine_key, res in results.items():
        cat = str(res.get("category", "undetected")).lower()
        label = str(res.get("result") or "")
        if cat not in ("malicious", "suspicious"):
            continue
        engine_name = res.get("engine_name") or engine_key
        matched = next((ru for ru in allow_rules if _allow_matches(ru, engine_key, engine_name, res)), None)
        if matched is not None:
            allowed.append({"engine": engine_name, "category": cat, "label": label, "rule": matched})
            continue
        eff[cat] = eff.get(cat, 0) + 1
        violation = {"engine": engine_name, "category": cat, "label": label}
        if policy.get("fail_on_named_threat", True) and named_re and named_re.search(label):
            violation["reason"] = "named threat"
        violations.append(violation)
    blocking = []
    if eff.get("malicious", 0) > int(policy.get("max_malicious", 0)):
        blocking.append(f"malicious={eff['malicious']} > max_malicious={policy.get('max_malicious', 0)}")
    if eff.get("suspicious", 0) > int(policy.get("max_suspicious", 3)):
        blocking.append(f"suspicious={eff['suspicious']} > max_suspicious={policy.get('max_suspicious', 3)}")
    named = [v for v in violations if v.get("reason") == "named threat"]
    if named:
        blocking.append("named threats: " + ", ".join(f"{v['engine']}:{v['label']}" for v in named))
    return (len(blocking) == 0), eff, violations, allowed, blocking

def _vt_request(method: str, url: str, headers: dict, **kw):
    if requests is None:
        raise CliError("requests is not installed")
    last = None
    for _ in range(4):
        try:
            r = requests.request(method, url, headers=headers, timeout=kw.pop("timeout", (30, 600)), **kw)
        except Exception as e:
            last = e
            log(f"  [virustotal] request error ({e}); retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code == 429:
            ra = r.headers.get("Retry-After")
            wait = int(ra) if (ra and ra.isdigit()) else 60
            log(f"  [virustotal] HTTP 429 rate limit; sleeping {min(max(wait, 15), 120)}s")
            time.sleep(min(max(wait, 15), 120))
            last = CliError(f"HTTP 429: {r.text[:300]}")
            continue
        if r.status_code in (500, 502, 503, 504):
            last = CliError(f"HTTP {r.status_code}: {r.text[:300]}")
            log(f"  [virustotal] {last}; retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code >= 400:
            raise CliError(f"HTTP {r.status_code} from {url}: {r.text[:500]}")
        return r
    raise CliError(f"request failed after retries: {last}")

def _vt_upload(apk: Path, key: str) -> str:
    headers = {"x-apikey": key, "accept": "application/json"}
    size = apk.stat().st_size
    if size < 32 * 1024 * 1024:
        url = "https://www.virustotal.com/api/v3/files"
        log(f"  [virustotal] uploading {apk.name} ({size} bytes, small path)")
    else:
        log(f"  [virustotal] requesting large-file upload URL for {apk.name} ({size} bytes)")
        r = _vt_request("GET", "https://www.virustotal.com/api/v3/files/upload_url", headers, timeout=(30, 120))
        url = r.json().get("data")
        if not url or not isinstance(url, str):
            raise CliError("VT upload_url response has no data URL")
        log("  [virustotal] uploading via one-time upload URL")
    for attempt in range(1, 4):
        try:
            with open(apk, "rb") as fh:
                r = requests.post(url, headers=headers, files={"file": (apk.name, fh, "application/octet-stream")}, timeout=(60, 900))
            if r.status_code == 429:
                wait = int(r.headers.get("Retry-After", "60"))
                log(f"  [virustotal] upload rate-limited; sleeping {min(max(wait, 15), 120)}s")
                time.sleep(min(max(wait, 15), 120))
                continue
            if r.status_code >= 500:
                raise CliError(f"VT HTTP {r.status_code}: {r.text[:300]}")
            if r.status_code >= 400:
                raise CliError(f"VT HTTP {r.status_code}: {r.text[:500]}")
            aid = r.json().get("data", {}).get("id")
            if not aid:
                raise CliError(f"VT upload returned no analysis id: {r.text[:300]}")
            return aid
        except Exception as e:
            log(f"  [virustotal] upload error ({e}); retry {attempt}/3")
            if attempt >= 3:
                raise
            time.sleep(20)
    raise CliError("upload failed after retries")

def scan_virustotal_cmd(args) -> int:
    report_path = Path(args.report)
    apk = _resolve_asset(args.apk, args.dir, args.metadata)
    policy = load_json(args.policy)
    report: dict = {
        "tool": "virustotal",
        "file": apk.name,
        "path": rel(apk),
        "scanned_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": False,
        "violations": [],
        "allowed": [],
        "blocking_reasons": [],
        "errors": [],
    }
    try:
        key = os.environ.get("VT_API_KEY", "").strip()
        if not key:
            raise CliError("VT_API_KEY secret is empty")
        report["size"] = apk.stat().st_size
        report["sha256"] = sha256_file(apk)
        report["gui_url"] = f"https://www.virustotal.com/gui/file/{report['sha256']}"
        aid = _vt_upload(apk, key)
        report["analysis_id"] = aid
        report["analysis_url"] = f"https://www.virustotal.com/gui/analysis/{aid}"
        headers = {"x-apikey": key, "accept": "application/json"}
        deadline = time.time() + int(os.environ.get("VT_TIMEOUT", "900"))
        interval = int(os.environ.get("VT_POLL_INTERVAL", "20"))
        attrs = {}
        last_status = None
        while True:
            r = _vt_request("GET", f"https://www.virustotal.com/api/v3/analyses/{aid}", headers, timeout=(30, 120))
            attrs = r.json().get("data", {}).get("attributes", {})
            status = attrs.get("status", "unknown")
            if status != last_status:
                log(f"  [virustotal] analysis {aid}: {status}")
                last_status = status
            if status == "completed":
                break
            if status in ("queued", "in-progress", "running"):
                if time.time() > deadline:
                    raise CliError(f"VT analysis did not complete within {int(os.environ.get('VT_TIMEOUT', '900'))}s (status={status})")
                time.sleep(interval)
                continue
            raise CliError(f"VT analysis ended with status={status}")
        report["stats"] = attrs.get("stats", {})
        results = attrs.get("results") or {}
        if not results:
            log("  [virustotal] analysis response had no results map; fetching file report")
            fr = _vt_request("GET", f"https://www.virustotal.com/api/v3/files/{report['sha256']}", headers, timeout=(30, 120))
            results = fr.json().get("data", {}).get("attributes", {}).get("last_analysis_results", {})
        if not results:
            raise CliError("VT returned no engine results")
        report["engine_results_count"] = len(results)
        ok, eff, violations, allowed, blocking = _evaluate_vt(results, policy)
        report["effective"] = eff
        report["violations"] = violations
        report["allowed"] = allowed
        report["blocking_reasons"] = blocking
        report["passed"] = ok and policy.get("fail_closed_on_scan_error", True)
        log(f"  [virustotal] raw stats: {report.get('stats')}")
        log(
            f"  [virustotal] effective after allowlist: malicious={eff.get('malicious',0)} "
            f"suspicious={eff.get('suspicious',0)} allowed={len(allowed)}"
        )
        for v in violations[:20]:
            log(f"  [virustotal] violation: {v['engine']} [{v['category']}] {v['label']} {v.get('reason','')}")
        log(f"  [virustotal] result: {'PASS' if report['passed'] else 'FAIL'} {blocking}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        report["blocking_reasons"].append("scan error: " + str(e))
        log(f"  [virustotal] ERROR: {e}")
    _write_report(report_path, report)
    return 0

def enforce_scans_cmd(args) -> int:
    scan_dir = Path(args.scan_dir)
    summary = ["### Scan gate"]
    ok = True
    for tool in ("clamav", "virustotal"):
        p = scan_dir / f"{tool}.json"
        if not p.is_file():
            summary.append(f"- {tool}: **MISSING** report")
            ok = False
            continue
        r = load_json(p)
        passed = bool(r.get("passed"))
        ok = ok and passed
        if tool == "clamav":
            summary.append(
                f"- ClamAV: passed={passed} blocking={r.get('summary', {}).get('blocking', 'n/a')} "
                f"detections={len(r.get('detections', []))} allowed={len(r.get('allowed', []))}"
            )
        else:
            eff = r.get("effective", {})
            summary.append(
                f"- VirusTotal: passed={passed} malicious={eff.get('malicious', 'n/a')} "
                f"suspicious={eff.get('suspicious', 'n/a')} allowed={len(r.get('allowed', []))}"
            )
        if not passed:
            reasons = r.get("blocking_reasons") or r.get("errors") or []
            if reasons:
                summary.append("  - " + "; ".join(str(x) for x in reasons))
    append_step_summary("\n".join(summary) + "\n\n")
    print("\n".join(summary))
    if not ok:
        print("::error::Scan gate failed - release blocked")
        return 1
    log("Scan gate passed")
    return 0
