#!/usr/bin/env python3
"""VirusTotal scan gate using the free public API v3 (fail-closed verdict policy).

Usage: scan_virustotal.py <apk> <policy.json> <report.json>
Env: VT_API_KEY (required), VT_TIMEOUT (seconds, default 900), VT_POLL_INTERVAL (default 20)

Upload mechanics:
  * files < 32 MB: POST /api/v3/files
  * files >= 32 MB: GET /api/v3/files/upload_url then POST the one-time URL (up to 650 MB)
Then polls GET /api/v3/analyses/{id} until status=completed, and applies the policy:
  * allowlisted engine/label/category results are ignored
  * non-allowlisted "malicious" count must be <= max_malicious
  * non-allowlisted "suspicious" count must be <= max_suspicious
  * non-allowlisted results matching named_threat_regex always fail
  * any API/upload/timeout error fails (no release without a completed scan)
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

import requests

BASE = "https://www.virustotal.com/api/v3"
SMALL_LIMIT = 32 * 1024 * 1024


def log(*a):
    print("  [virustotal]", *a, file=sys.stderr, flush=True)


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


def request_with_retry(method: str, url: str, headers: dict, *, timeout=(30, 600), **kw):
    last = None
    for attempt in range(4):
        try:
            r = requests.request(method, url, headers=headers, timeout=timeout, **kw)
        except requests.RequestException as e:
            last = e
            log(f"request error ({e}); retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code == 429:
            retry_after = r.headers.get("Retry-After")
            wait = int(retry_after) if (retry_after and retry_after.isdigit()) else 60
            log(f"HTTP 429 rate limit; sleeping {wait}s")
            time.sleep(min(max(wait, 15), 120))
            last = RuntimeError(f"HTTP 429: {r.text[:300]}")
            continue
        if r.status_code in (500, 502, 503, 504):
            last = RuntimeError(f"HTTP {r.status_code}: {r.text[:300]}")
            log(f"{last}; retrying in 15s")
            time.sleep(15)
            continue
        if r.status_code >= 400:
            raise RuntimeError(f"HTTP {r.status_code} from {url}: {r.text[:500]}")
        return r
    raise RuntimeError(f"request failed after retries: {last}")


def upload_file(apk: Path, key: str) -> str:
    headers = {"x-apikey": key, "accept": "application/json"}
    size = apk.stat().st_size
    if size < SMALL_LIMIT:
        url = f"{BASE}/files"
        log(f"uploading {apk.name} ({size} bytes, small path)")
    else:
        log(f"requesting large-file upload URL for {apk.name} ({size} bytes)")
        r = request_with_retry("GET", f"{BASE}/files/upload_url", headers, timeout=(30, 120))
        url = r.json().get("data")
        if not url or not isinstance(url, str):
            raise RuntimeError("VT upload_url response has no data URL")
        log("uploading via one-time upload URL")
    attempts = 0
    while attempts < 3:
        attempts += 1
        try:
            with open(apk, "rb") as fh:
                r = requests.post(
                    url,
                    headers=headers,
                    files={"file": (apk.name, fh, "application/octet-stream")},
                    timeout=(60, 900),
                )
            if r.status_code == 429:
                wait = int(r.headers.get("Retry-After", "60"))
                log(f"upload rate-limited; sleeping {wait}s")
                time.sleep(min(max(wait, 15), 120))
                continue
            if r.status_code >= 500:
                raise RuntimeError(f"VT HTTP {r.status_code}: {r.text[:300]}")
            if r.status_code >= 400:
                raise RuntimeError(f"VT HTTP {r.status_code}: {r.text[:500]}")
            data = r.json().get("data", {})
            aid = data.get("id")
            if not aid:
                raise RuntimeError(f"VT upload returned no analysis id: {r.text[:300]}")
            return aid
        except requests.RequestException as e:
            log(f"upload error ({e}); retry {attempts}/3")
            if attempts >= 3:
                raise
            time.sleep(20)
    raise RuntimeError("upload failed after retries")


def wait_analysis(aid: str, key: str, timeout_s: int, interval_s: int) -> dict:
    headers = {"x-apikey": key, "accept": "application/json"}
    deadline = time.time() + timeout_s
    last_status = None
    while True:
        r = request_with_retry("GET", f"{BASE}/analyses/{aid}", headers, timeout=(30, 120))
        body = r.json()
        attrs = body.get("data", {}).get("attributes", {})
        status = attrs.get("status", "unknown")
        if status != last_status:
            log(f"analysis {aid}: {status}")
            last_status = status
        if status == "completed":
            return attrs
        if status in ("queued", "in-progress", "running"):
            if time.time() > deadline:
                raise TimeoutError(f"VT analysis did not complete within {timeout_s}s (status={status})")
            time.sleep(interval_s)
            continue
        raise RuntimeError(f"VT analysis ended with status={status}")


def get_file_results(sha: str, key: str) -> dict:
    headers = {"x-apikey": key, "accept": "application/json"}
    r = request_with_retry("GET", f"{BASE}/files/{sha}", headers, timeout=(30, 120))
    attrs = r.json().get("data", {}).get("attributes", {})
    return attrs.get("last_analysis_results", {})


def allow_matches(rule: dict, engine_key: str, engine_name: str, res: dict) -> bool:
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


def evaluate(results: dict, policy: dict) -> tuple[bool, dict, list, list]:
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
        matched = next((ru for ru in allow_rules if allow_matches(ru, engine_key, engine_name, res)), None)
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
        blocking.append(
            "named threats: " + ", ".join(f"{v['engine']}:{v['label']}" for v in named)
        )
    return (len(blocking) == 0), eff, violations, allowed, blocking


def main() -> int:
    if len(sys.argv) != 4:
        print("usage: scan_virustotal.py <apk> <policy.json> <report.json>", file=sys.stderr)
        return 2
    apk = Path(sys.argv[1])
    policy = json.load(open(sys.argv[2], encoding="utf-8"))
    report_path = Path(sys.argv[3])
    report: dict = {
        "tool": "virustotal",
        "file": apk.name,
        "path": str(apk),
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
            raise RuntimeError("VT_API_KEY secret is empty")
        if not apk.is_file():
            raise RuntimeError(f"file not found: {apk}")
        report["size"] = apk.stat().st_size
        report["sha256"] = sha256(apk)
        report["gui_url"] = f"https://www.virustotal.com/gui/file/{report['sha256']}"
        aid = upload_file(apk, key)
        report["analysis_id"] = aid
        report["analysis_url"] = f"https://www.virustotal.com/gui/analysis/{aid}"
        attrs = wait_analysis(
            aid,
            key,
            int(os.environ.get("VT_TIMEOUT", "900")),
            int(os.environ.get("VT_POLL_INTERVAL", "20")),
        )
        report["stats"] = attrs.get("stats", {})
        results = attrs.get("results") or {}
        if not results:
            log("analysis response had no results map; fetching file report")
            results = get_file_results(report["sha256"], key)
        if not results:
            raise RuntimeError("VT returned no engine results")
        report["engine_results_count"] = len(results)
        ok, eff, violations, allowed, blocking = evaluate(results, policy)
        report["effective"] = eff
        report["violations"] = violations
        report["allowed"] = allowed
        report["blocking_reasons"] = blocking
        report["passed"] = ok and policy.get("fail_closed_on_scan_error", True)
        report["raw_stats"] = report.get("stats", {})
        log(f"raw stats: {report.get('stats')}")
        log(
            f"effective after allowlist: malicious={eff.get('malicious',0)} "
            f"suspicious={eff.get('suspicious',0)} allowed={len(allowed)}"
        )
        if violations:
            for v in violations[:20]:
                log(f"violation: {v['engine']} [{v['category']}] {v['label']} {v.get('reason','')}")
        log(f"result: {'PASS' if report['passed'] else 'FAIL'} {blocking}")
    except Exception as e:
        report["passed"] = False
        report["errors"].append(str(e))
        report["blocking_reasons"].append("scan error: " + str(e))
        log(f"ERROR: {e}")
    write_report(report_path, report)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
