#!/usr/bin/env python3
"""Download an exact stock APK/APKM/APK bundle from APKMirror (free, no account).

Uses curl_cffi with Chrome TLS impersonation first; if Cloudflare serves a JS
challenge (403 / "Just a moment..."), falls back to headless Chromium via
Playwright (if installed), reusing the browser's cookies to stream the file.

Usage:
  apkmirror-dl.py --app <name> --version <version> --out <path> [--apps config/apps.json]
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from urllib.parse import urljoin

try:
    from bs4 import BeautifulSoup
except Exception:  # pragma: no cover
    BeautifulSoup = None

try:
    from curl_cffi import requests as creq
except Exception:  # pragma: no cover
    creq = None

BASE = "https://www.apkmirror.com"
MONTHS = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
CHALLENGE_RE = re.compile(r"just a moment|attention required|checking your browser", re.I)


def log(*a):
    print("  [apkmirror]", *a, file=sys.stderr)


def min_android_score(text: str) -> float:
    m = re.search(r"android\s*(\d+)(?:\.(\d+))?\s*(l)?", text or "", re.I)
    if not m:
        return 0.0
    score = float(m.group(1))
    if m.group(2):
        score += int(m.group(2)) / 10.0
    if m.group(3):
        score += 0.05
    return score


def parse_version_code(text: str) -> int:
    m = re.search(r"\b(?:BUNDLE|APK)\b(.*)$", text)
    tail = m.group(1) if m else text
    head = re.split(MONTHS, tail, maxsplit=1)[0]
    nums = [int(x) for x in re.findall(r"\b(\d{4,})\b", head)]
    return nums[-1] if nums else 0


def version_slug(app: dict, version: str) -> str:
    apkm = app["apkmirror"]
    transform = apkm.get("version_transform", "full")
    if transform == "numeric_prefix":
        m = re.match(r"^(\d+(?:\.\d+)*)", version)
        if not m:
            raise ValueError(f"cannot derive numeric version prefix from {version!r}")
        base = m.group(1)
    else:
        base = version
    slug = base.replace(".", "-")
    slug += apkm.get("version_suffix", "")
    return slug


def release_url(app: dict, version: str) -> str:
    m = app["apkmirror"]
    return (
        f"{BASE}/apk/{m['owner']}/{m['app_path']}/"
        f"{m['app_slug']}-{version_slug(app, version)}-release/"
    )


def parse_rows(html: str) -> list[dict]:
    if BeautifulSoup is None:
        raise RuntimeError("beautifulsoup4 is not installed")
    soup = BeautifulSoup(html, "html.parser")
    rows = []
    for row in soup.select("div.table-row"):
        cells = row.select(".table-cell")
        if len(cells) < 4:
            continue
        link = cells[0].find("a", href=True)
        if not link:
            continue
        href = link["href"]
        if "/apk/" not in href or "android-apk-download" not in href:
            continue
        text = " ".join(cells[0].get_text(" ", strip=True).split())
        upper = text.upper()
        if "BUNDLE" in upper:
            fmt = "apkm"
        elif re.search(r"\bAPK\b", upper):
            fmt = "apk"
        else:
            continue
        arch_cell = " ".join(cells[1].get_text(" ", strip=True).split()).lower()
        min_cell = " ".join(cells[2].get_text(" ", strip=True).split())
        dpi_cell = " ".join(cells[3].get_text(" ", strip=True).split())
        rows.append(
            {
                "text": text,
                "href": href,
                "format": fmt,
                "arch": arch_cell,
                "min_android": min_cell,
                "min_score": min_android_score(min_cell),
                "dpi": dpi_cell,
                "version_code": parse_version_code(text),
            }
        )
    return rows


def select_row(html: str, app: dict, fmt: str) -> dict:
    arch_want = app["apkmirror"].get("arch", app.get("arch", "arm64-v8a")).lower()
    rows = parse_rows(html)
    matching = []
    for row in rows:
        if row["format"] != fmt:
            continue
        parts = [p.strip() for p in row["arch"].split("+")]
        if arch_want == "universal":
            arch_ok = "universal" in parts
        else:
            arch_ok = arch_want in row["arch"]
        if not arch_ok:
            continue
        exact_arch = (parts == [arch_want])
        matching.append((exact_arch, row))
    if not matching:
        available = ", ".join(
            f"{r['format']}/{r['arch']}/{r['min_android']}" for r in rows
        ) or "none"
        raise RuntimeError(
            f"no APKMirror row matching format={fmt} arch={arch_want}; available: {available}"
        )
    # Prefer exact arch match, then the highest minimum Android version (current build),
    # then highest versionCode.
    matching.sort(
        key=lambda x: (x[0], x[1]["min_score"], x[1]["version_code"]),
        reverse=True,
    )
    best = matching[0][1]
    log(
        f"selected row: {best['text'][:120]} | arch={best['arch']} "
        f"min={best['min_android']} code={best['version_code']}"
    )
    return best


class CurlGetter:
    def __init__(self):
        if creq is None:
            raise RuntimeError("curl_cffi is not installed")
        self.session = creq.Session(impersonate="chrome", timeout=120)

    def get_html(self, url: str, referer: str | None = None) -> str:
        headers = {"Referer": referer or BASE + "/"}
        r = self.session.get(url, headers=headers)
        if r.status_code != 200 or CHALLENGE_RE.search(r.text[:4000]):
            raise RuntimeError(f"blocked/failed HTTP {r.status_code} for {url}")
        return r.text

    def download(self, url: str, referer: str, out: Path) -> None:
        r = self.session.get(url, headers={"Referer": referer}, stream=True)
        if r.status_code != 200:
            raise RuntimeError(f"file fetch HTTP {r.status_code}")
        ctype = (r.headers.get("content-type") or "").lower()
        if "html" in ctype or "text/" in ctype:
            raise RuntimeError(f"file fetch returned HTML/content-type {ctype!r}")
        wrote = write_stream(r.iter_content(1 << 16), out)
        log(f"wrote {wrote} bytes -> {out}")
        if wrote <= 0:
            raise RuntimeError("downloaded file is empty")

    def close(self):
        pass


class PlaywrightGetter:
    """Headless full Chromium (new headless) with Cloudflare challenge wait/retry."""

    def __init__(self):
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch(
            headless=True,
            channel="chromium",
            args=[
                "--no-sandbox",
                "--disable-setuid-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
            ],
        )
        self.context = self.browser.new_context(
            user_agent=(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                f"(KHTML, like Gecko) Chrome/{self.browser.version} Safari/537.36"
            ),
            locale="en-US",
            accept_downloads=True,
        )
        self.page = self.context.new_page()
        self.ua = self.page.evaluate("navigator.userAgent")

    def _wait_clear(self, secs: int = 45) -> bool:
        deadline = time.time() + secs
        while True:
            try:
                title = self.page.title()
            except Exception:
                title = ""
            if title and not CHALLENGE_RE.search(title):
                try:
                    html = self.page.content()
                    if "table-row" in html or "download" in html.lower():
                        return True
                except Exception:
                    pass
            if time.time() > deadline:
                return False
            self.page.wait_for_timeout(4000)

    def get_html(self, url: str, referer: str | None = None) -> str:
        for attempt in range(2):
            try:
                self.page.goto(url, wait_until="domcontentloaded", timeout=60000)
            except Exception as e:
                if attempt == 1:
                    raise RuntimeError(f"browser navigation failed for {url}: {e}")
                continue
            if self._wait_clear(45 if attempt == 0 else 30):
                return self.page.content()
        raise RuntimeError(f"Cloudflare challenge did not clear for {url}")

    def download(self, url: str, referer: str, out: Path) -> None:
        cookies = {c["name"]: c["value"] for c in self.context.cookies()}
        if creq is None:
            raise RuntimeError("curl_cffi is required to stream the file")
        s = creq.Session(impersonate="chrome", timeout=180)
        for k, v in cookies.items():
            s.cookies.set(k, v, domain=".apkmirror.com")
        r = s.get(url, headers={"Referer": referer, "User-Agent": self.ua}, stream=True)
        if r.status_code == 200:
            ctype = (r.headers.get("content-type") or "").lower()
            if "html" not in ctype and "text/" not in ctype:
                wrote = write_stream(r.iter_content(1 << 16), out)
                log(f"wrote {wrote} bytes -> {out}")
                if wrote > 0:
                    return
        # Last resort: let the browser context fetch the file bytes.
        log(f"curl_cffi file fetch returned HTTP {r.status_code}; retrying via browser request")
        resp = self.context.request.get(
            url, headers={"Referer": referer}, timeout=300_000
        )
        if resp.status != 200:
            raise RuntimeError(f"browser file fetch HTTP {resp.status}")
        out.write_bytes(resp.body())

    def close(self):
        try:
            self.browser.close()
        finally:
            self._pw.stop()


def write_stream(chunks, out: Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "wb") as fh:
        for chunk in chunks:
            if chunk:
                fh.write(chunk)
                n += len(chunk)
    return n


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--apps", default="config/apps.json")
    args = ap.parse_args()

    apps = json.load(open(args.apps, encoding="utf-8"))
    app = next((a for a in apps if a["name"] == args.app), None)
    if app is None:
        log(f"unknown app {args.app}")
        return 1
    fmt = app["apkmirror"]["format"]
    out = Path(args.out)
    rel = release_url(app, args.version)
    log(f"release page {rel}")

    getter = None
    try:
        try:
            getter = CurlGetter()
            html = getter.get_html(rel)
            log("fetched release page via curl_cffi")
        except Exception as e:
            log(f"curl_cffi path unavailable ({e}); falling back to headless Chromium")
            if getter is not None:
                getter.close()
            getter = PlaywrightGetter()
            html = getter.get_html(rel)
            log("fetched release page via Playwright Chromium")

        row = select_row(html, app, fmt)
        variant_url = urljoin(BASE, row["href"])
        variant_html = getter.get_html(variant_url, referer=rel)
        dl = re.search(r'href="(/apk/[^"]*/download/\?key=[^"]+)"', variant_html)
        if not dl:
            raise RuntimeError("no /download/?key= link on variant page")
        download_page = urljoin(BASE, dl.group(1).replace("&amp;", "&"))

        dl_html = getter.get_html(download_page, referer=variant_url)
        f = re.search(r'href="(/wp-content/[^"]*download\.php\?[^"]+)"', dl_html)
        if not f:
            raise RuntimeError("no download.php link on download page")
        file_url = urljoin(BASE, f.group(1).replace("&amp;", "&"))

        tmp = out.with_suffix(out.suffix + ".part")
        if tmp.exists():
            tmp.unlink()
        getter.download(file_url, referer=download_page, out=tmp)
        if not tmp.exists() or tmp.stat().st_size < 1_000_000:
            raise RuntimeError("downloaded file is missing or too small")
        with tmp.open("rb") as fh:
            if fh.read(2) != b"PK":
                raise RuntimeError("downloaded file is not a valid APK/APKM zip")
        tmp.replace(out)
        log(f"downloaded {args.app} {args.version} -> {out} ({out.stat().st_size} bytes)")
        return 0
    except Exception as e:
        print(f"ERROR: APKMirror download failed for {args.app} {args.version}: {e}", file=sys.stderr)
        try:
            if out.with_suffix(out.suffix + ".part").exists():
                out.with_suffix(out.suffix + ".part").unlink()
        except Exception:
            pass
        return 1
    finally:
        if getter is not None:
            getter.close()


if __name__ == "__main__":
    raise SystemExit(main())
