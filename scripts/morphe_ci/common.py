"""Shared helpers: paths, JSON I/O, hashing, logging, subprocess, GitHub outputs."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT / "config"
DEFAULT_REPO = "psadi/morphe-patches"
SUFFIX_RE = re.compile(r"\s+-\s+(?:Stable|Beta|Alpha|Nightly)$", re.I)
import re


class CliError(Exception):
    pass

def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)

def die(msg: str) -> None:
    raise CliError(msg)

def load_json(path: str | Path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

def write_json(path: str | Path, data, *, compact: bool = False) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        if compact:
            json.dump(data, fh, ensure_ascii=False, separators=(",", ":"))
        else:
            json.dump(data, fh, indent=2, ensure_ascii=False)
            fh.write("\n")

def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def parse_bool(value: str) -> bool:
    v = str(value).lower()
    if v in ("true", "1", "yes", "on"):
        return True
    if v in ("false", "0", "no", "off"):
        return False
    raise argparse.ArgumentTypeError(f"expected true/false, got {value!r}")

def env_repo() -> str:
    return os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO)

def github_output(**kv) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            for k, v in kv.items():
                s = str(v)
                if "\n" in s:
                    raise CliError(f"multiline GITHUB_OUTPUT value for {k}")
                fh.write(f"{k}={s}\n")
    for k, v in kv.items():
        log(f"{k}={v}")

def append_step_summary(text: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)

def run(cmd: list[str], *, check: bool = True, capture: bool = True, env: dict | None = None, timeout: int | None = None):
    r = subprocess.run(
        cmd,
        text=True,
        capture_output=capture,
        env=env,
        timeout=timeout,
        cwd=ROOT,
    )
    if check and r.returncode != 0:
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        die(f"command failed ({r.returncode}): {' '.join(cmd)}\n{out[-2000:]}")
    return r

def load_apps() -> list[dict]:
    return load_json(CONFIG_DIR / "apps.json")

def get_app(name: str) -> dict:
    for app in load_apps():
        if app["name"] == name:
            return app
    raise CliError(f"unknown app {name!r} in config/apps.json")

def load_json_text(text: str):
    try:
        return json.loads(text)
    except Exception as e:
        raise CliError(f"invalid JSON: {e}: {text[:300]}")

def rel(path: Path | str) -> str:
    p = Path(path)
    try:
        return str(p.relative_to(ROOT))
    except ValueError:
        return str(p)
