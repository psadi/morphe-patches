"""External tooling: Android build-tools discovery/download, Java env, aapt/apksigner helpers."""
from __future__ import annotations

import os
import re
import shutil
import zipfile
from pathlib import Path

from .common import CONFIG_DIR, ROOT, CliError, die, load_json, log, run, sha256_file


def _tool_candidates() -> list[Path]:
    dirs: list[Path] = []
    env_dir = os.environ.get("ANDROID_TOOLS_DIR")
    if env_dir:
        dirs.append(Path(env_dir))
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        base = os.environ.get(var)
        if base:
            bt = Path(base) / "build-tools"
            if bt.is_dir():
                dirs.extend(sorted([d for d in bt.iterdir() if d.is_dir()], reverse=True))
    return dirs

def find_android_tool(name: str) -> str | None:
    for d in _tool_candidates():
        p = d / name
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    return shutil.which(name)

def setup_android_tools_cmd() -> int:
    def ok_dir(d: Path) -> bool:
        return all((d / t).is_file() and os.access(d / t, os.X_OK) for t in ("apksigner", "aapt", "zipalign"))

    chosen: Path | None = None
    for d in _tool_candidates():
        if ok_dir(d):
            chosen = d
            break
    if chosen is None and all(shutil.which(t) for t in ("apksigner", "aapt", "zipalign")):
        log("Using system aapt/apksigner/zipalign from PATH")
        return 0
    if chosen is None:
        tools = load_json(CONFIG_DIR / "tools.json")["android_build_tools"]
        tools_dir = ROOT / ".tools" / "android-build-tools"
        existing = next(tools_dir.glob("*/apksigner"), None) if tools_dir.is_dir() else None
        if not (existing and os.access(existing, os.X_OK)):
            zip_path = ROOT / ".tools" / "android-build-tools.zip"
            if not zip_path.is_file() or sha256_file(zip_path) != tools["sha256"]:
                log(f"Downloading Android build-tools {tools['version']} (pinned)")
                zip_path.parent.mkdir(parents=True, exist_ok=True)
                run(["curl", "-fsSL", "--retry", "3", "--retry-delay", "5", tools["url"], "-o", str(zip_path) + ".tmp"])
                got = sha256_file(str(zip_path) + ".tmp")
                if got != tools["sha256"]:
                    Path(str(zip_path) + ".tmp").unlink(missing_ok=True)
                    die(f"build-tools sha256 mismatch: expected {tools['sha256']} got {got}")
                os.replace(str(zip_path) + ".tmp", zip_path)
            if tools_dir.exists():
                shutil.rmtree(tools_dir)
            tools_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zip_path) as zf:
                zf.extractall(tools_dir)
            existing = next(tools_dir.glob("*/apksigner"), None)
        if not existing:
            die("could not locate apksigner after extracting build-tools")
        chosen = existing.parent
    os.environ["ANDROID_TOOLS_DIR"] = str(chosen)
    for var, line in (("GITHUB_ENV", f"ANDROID_TOOLS_DIR={chosen}\n"), ("GITHUB_PATH", f"{chosen}\n")):
        path = os.environ.get(var)
        if path:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
    if not (shutil.which("apksigner") or (chosen / "apksigner").is_file()):
        die("apksigner unavailable")
    log(f"ANDROID_TOOLS_DIR={chosen}")
    return 0

def java_env() -> dict:
    env = os.environ.copy()
    data_dir = ROOT / "work" / "morphe-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    env["MORPHE_DATA_DIR"] = str(data_dir)
    return env

def fetch_morphe_jar(dest: Path | str = "work/tools/morphe-desktop.jar") -> Path:
    dest = Path(dest)
    if not dest.is_absolute():
        dest = ROOT / dest
    tools = load_json(CONFIG_DIR / "tools.json")["morphe_desktop"]
    want = tools["sha256"]
    if dest.is_file() and sha256_file(dest) == want:
        log(f"Morphe CLI jar already present and verified: {dest.relative_to(ROOT)}")
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"Downloading Morphe Desktop CLI {tools['version']}")
    run(["curl", "-fsSL", "--retry", "3", "--retry-delay", "5", tools["url"], "-o", str(dest) + ".tmp"])
    got = sha256_file(str(dest) + ".tmp")
    if got != want:
        Path(str(dest) + ".tmp").unlink(missing_ok=True)
        die(f"Morphe CLI sha256 mismatch: expected {want} got {got}")
    os.replace(str(dest) + ".tmp", dest)
    log(f"Morphe CLI verified sha256={got}")
    return dest

def _aapt_badging(aapt: str, apk: Path) -> dict:
    r = run([aapt, "dump", "badging", str(apk)], check=False, timeout=180)
    if r.returncode != 0:
        raise CliError(f"aapt failed on {apk.name}: {r.stderr[:300]}")
    attrs: dict = {}
    for line in r.stdout.splitlines():
        if line.startswith("package:"):
            attrs.update(dict(re.findall(r"(\w+)='([^']*)'", line)))
            break
    m = re.search(r"^native-code:\s*(.+)$", r.stdout, re.M)
    if m:
        attrs["native_code"] = re.findall(r"'([^']+)'", m.group(1))
    m = re.search(r"^application-label:'([^']*)'", r.stdout, re.M)
    if m:
        attrs["label"] = m.group(1)
    return attrs

def _apksigner_certs(apksigner: str, apk: Path) -> set[str]:
    r = run([apksigner, "verify", "--print-certs", str(apk)], check=False, timeout=300)
    if r.returncode != 0:
        raise CliError(f"apksigner verify failed on {apk.name}: {(r.stdout + r.stderr)[:500]}")
    digests = set()
    for line in (r.stdout + r.stderr).splitlines():
        if "Source Stamp Signer" in line:
            continue
        m = re.search(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", line)
        if m:
            digests.add(m.group(1).lower())
    return digests
