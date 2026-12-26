#!/usr/bin/env python3
"""morphe.py — CLI entrypoint for the morphe-patches build automation.

Run `python3 scripts/morphe.py --help` for subcommands. Implementation lives in
scripts/morphe_ci/.
"""
from __future__ import annotations

import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from morphe_ci.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
