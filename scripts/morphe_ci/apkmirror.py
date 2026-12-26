"""Stock download providers: APKMirror (curl_cffi) and direct APKPure exact-build fallback."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .common import CliError, log

CHALLENGE_RE = re.compile(r"just a moment|attention required|checking your browser", re.I)
APKM_BASE = "https://www.apkmirror.com"
APKM_MONTHS = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"

try:
    from curl_cffi import requests as creq
except Exception:  # pragma: no cover
    creq = None
try:
    from bs4 import BeautifulSoup
except Exception:  # pragma: no cover
    BeautifulSoup = None


class CurlGetter:
    def __init__(self):
        if creq is None:
            raise CliError("curl_cffi is not installed")
        self.session = creq.Session(impersonate="chrome", timeout=120)

    def get_html(self, url: str, referer: str | None = None) -> str:
        r = self.session.get(url, headers={"Referer": referer or APKM_BASE + "/"})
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
        wrote = _write_stream(r.iter_content(1 << 16), out)
        log(f"  [apkmirror] wrote {wrote} bytes -> {out}")
        if wrote <= 0:
            raise RuntimeError("downloaded file is empty")

    def close(self):
        pass

def _write_stream(chunks, out: Path) -> int:
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "wb") as fh:
        for chunk in chunks:
            if chunk:
                fh.write(chunk)
                n += len(chunk)
    return n

def _apkm_version_slug(app: dict, version: str) -> str:
    m = app["apkmirror"]
    transform = m.get("version_transform", "full")
    if transform == "numeric_prefix":
        match = re.match(r"^(\d+(?:\.\d+)*)", version)
        if not match:
            raise CliError(f"cannot derive numeric version prefix from {version!r}")
        base = match.group(1)
    else:
        base = version
    return base.replace(".", "-") + m.get("version_suffix", "")

def _apkm_release_url(app: dict, version: str) -> str:
    m = app["apkmirror"]
    return (
        f"{APKM_BASE}/apk/{m['owner']}/{m['app_path']}/"
        f"{m['app_slug']}-{_apkm_version_slug(app, version)}-release/"
    )

def _min_android_score(text: str) -> float:
    m = re.search(r"android\s*(\d+)(?:\.(\d+))?\s*(l)?", text or "", re.I)
    if not m:
        return 0.0
    score = float(m.group(1))
    if m.group(2):
        score += int(m.group(2)) / 10.0
    if m.group(3):
        score += 0.05
    return score

def _parse_apkm_version_code(text: str) -> int:
    m = re.search(r"\b(?:BUNDLE|APK)\b(.*)$", text)
    tail = m.group(1) if m else text
    head = re.split(APKM_MONTHS, tail, maxsplit=1)[0]
    nums = [int(x) for x in re.findall(r"\b(\d{4,})\b", head)]
    return nums[-1] if nums else 0

def _parse_apkm_rows(html: str) -> list[dict]:
    if BeautifulSoup is None:
        raise CliError("beautifulsoup4 is not installed")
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
        rows.append(
            {
                "text": text,
                "href": href,
                "format": fmt,
                "arch": " ".join(cells[1].get_text(" ", strip=True).split()).lower(),
                "min_android": " ".join(cells[2].get_text(" ", strip=True).split()),
                "min_score": _min_android_score(cells[2].get_text(" ", strip=True)),
                "dpi": " ".join(cells[3].get_text(" ", strip=True).split()),
                "version_code": _parse_apkm_version_code(text),
            }
        )
    return rows

def _select_apkm_row(html: str, app: dict, fmt: str, version: str) -> dict:
    arch_want = app["apkmirror"].get("arch", app.get("arch", "arm64-v8a")).lower()
    rows = _parse_apkm_rows(html)
    matching = []
    for row in rows:
        if row["format"] != fmt:
            continue
        # Exact target version must appear in the row text (e.g. rejects
        # Gboard "18.8.3...-beta-arm64-v8a" when target is "-release-arm64-v8a").
        if version.lower() not in row["text"].lower():
            continue
        parts = [p.strip() for p in row["arch"].split("+")]
        arch_ok = ("universal" in parts) if arch_want == "universal" else (arch_want in row["arch"])
        if arch_ok:
            matching.append((parts == [arch_want], row))
    if not matching:
        available = ", ".join(f"{r['format']}/{r['arch']}/{r['min_android']}" for r in rows) or "none"
        raise CliError(
            f"no APKMirror row matching version={version} format={fmt} arch={arch_want}; available: {available}"
        )
    matching.sort(key=lambda x: (x[0], x[1]["min_score"], x[1]["version_code"]), reverse=True)
    best = matching[0][1]
    log(
        f"  [apkmirror] selected row: {best['text'][:120]} | arch={best['arch']} "
        f"min={best['min_android']} code={best['version_code']}"
    )
    return best


def _download_from_apkpure(app: dict, version: str, version_code: str, out: Path) -> None:
    """Direct APKPure mirror download by exact versionCode (fallback when APKMirror blocks)."""
    if creq is None:
        raise CliError("curl_cffi is not installed")
    fmt = app.get("apkpure_format", "APK")
    url = f"https://d.apkpure.net/b/{fmt}/{app['package']}?versionCode={version_code}"
    log(f"  [apkpure] downloading {url}")
    session = creq.Session(impersonate="chrome", timeout=180)
    r = session.get(
        url,
        headers={
            "Referer": "https://apkpure.net/",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        },
        stream=True,
    )
    if r.status_code != 200:
        raise RuntimeError(f"APKPure HTTP {r.status_code}")
    ctype = (r.headers.get("content-type") or "").lower()
    if "html" in ctype or "text/" in ctype:
        raise RuntimeError(f"APKPure returned HTML/content-type {ctype!r}")
    tmp = out.with_name(out.name + ".part")
    tmp.unlink(missing_ok=True)
    wrote = _write_stream(r.iter_content(1 << 16), tmp)
    if wrote < 1_000_000:
        tmp.unlink(missing_ok=True)
        raise RuntimeError(f"APKPure file too small ({wrote} bytes)")
    with open(tmp, "rb") as fh:
        if fh.read(2) != b"PK":
            tmp.unlink(missing_ok=True)
            raise RuntimeError("APKPure file is not a zip/APK")
    os.replace(tmp, out)
    log(f"  [apkpure] downloaded {app['name']} {version} -> {out} ({wrote} bytes)")

def _download_from_apkmirror(app: dict, version: str, out: Path) -> None:
    fmt = app["apkmirror"]["format"]
    rel_url = _apkm_release_url(app, version)
    log(f"  [apkmirror] release page {rel_url}")
    getter = None
    try:
        getter = CurlGetter()
        html = getter.get_html(rel_url)
        log("  [apkmirror] fetched release page via curl_cffi")
        row = _select_apkm_row(html, app, fmt, version)
        variant_url = APKM_BASE + row["href"]
        variant_html = getter.get_html(variant_url, referer=rel_url)
        dl = re.search(r'href="(/apk/[^"]*/download/\?key=[^"]+)"', variant_html)
        if not dl:
            raise RuntimeError("no /download/?key= link on variant page")
        download_page = APKM_BASE + dl.group(1).replace("&amp;", "&")
        dl_html = getter.get_html(download_page, referer=variant_url)
        f = re.search(r'href="(/wp-content/[^"]*download\.php\?[^"]+)"', dl_html)
        if not f:
            raise RuntimeError("no download.php link on download page")
        file_url = APKM_BASE + f.group(1).replace("&amp;", "&")
        tmp = out.with_name(out.name + ".part")
        tmp.unlink(missing_ok=True)
        getter.download(file_url, referer=download_page, out=tmp)
        if not tmp.is_file() or tmp.stat().st_size < 1_000_000:
            raise RuntimeError("downloaded file is missing or too small")
        with open(tmp, "rb") as fh:
            if fh.read(2) != b"PK":
                raise RuntimeError("downloaded file is not a valid APK/APKM zip")
        os.replace(tmp, out)
        log(f"  [apkmirror] downloaded {app['name']} {version} -> {out} ({out.stat().st_size} bytes)")
    except Exception as e:
        out.with_name(out.name + ".part").unlink(missing_ok=True)
        raise CliError(f"APKMirror download failed for {app['name']} {version}: {e}")
    finally:
        if getter is not None:
            getter.close()
