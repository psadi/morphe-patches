"""CLI parser and entrypoint for the morphe_ci utility."""
from __future__ import annotations

import argparse
import os
import sys

from .build import assert_cmd, build_options_cmd, patch_cmd, refresh_snapshots_cmd, sign_cmd
from .common import ROOT, CliError, parse_bool
from .tooling import setup_android_tools_cmd
from .config import convert_export_cmd, gen_obtainium_cmd, validate_config_cmd
from .release import release_cmd
from .resolve import fingerprint_cmd, plan_cmd, preflight_cmd, resolve_cmd
from .scan import enforce_scans_cmd, scan_clamav_cmd, scan_virustotal_cmd
from .stock import download_cmd


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="morphe.py", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("setup-android-tools")
    sp.set_defaults(func=lambda a: setup_android_tools_cmd())

    sp = sub.add_parser("resolve")
    sp.add_argument("--app", required=True)
    sp.add_argument("--force", type=parse_bool, default=False)
    sp.set_defaults(func=resolve_cmd)

    sp = sub.add_parser("download")
    sp.add_argument("--app", required=True)
    sp.add_argument("--version", required=True)
    sp.add_argument("--version-code", default="", help="stock versionCode for APKPure fallback")
    sp.set_defaults(func=download_cmd)

    sp = sub.add_parser("build-options")
    sp.add_argument("--app", required=True)
    sp.add_argument("--bundle", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--jar", default="work/tools/morphe-desktop.jar")
    sp.set_defaults(func=build_options_cmd)

    sp = sub.add_parser("patch")
    sp.add_argument("--jar", default="work/tools/morphe-desktop.jar")
    sp.add_argument("--bundle", required=True)
    sp.add_argument("--options", required=True)
    sp.add_argument("--stock", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--tmp", default="work/tmp")
    sp.set_defaults(func=patch_cmd)

    sp = sub.add_parser("assert")
    sp.add_argument("--app", required=True)
    sp.add_argument("--apk", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--version", required=True)
    sp.add_argument("--bundle-version", required=True)
    sp.add_argument("--bundle-tag", required=True)
    sp.add_argument("--source-repo", required=True)
    sp.add_argument("--stock", required=True)
    sp.add_argument("--staging-dir")
    sp.add_argument("--metadata-out")
    sp.set_defaults(func=assert_cmd)

    sp = sub.add_parser("sign")
    sp.add_argument("--app", required=True)
    sp.add_argument("--unsigned", required=True)
    sp.add_argument("--metadata", required=True)
    sp.add_argument("--result", required=True)
    sp.add_argument("--staging-dir", required=True)
    sp.set_defaults(func=sign_cmd)

    for name, fn in (("scan-clamav", scan_clamav_cmd), ("scan-virustotal", scan_virustotal_cmd)):
        sp = sub.add_parser(name)
        sp.add_argument("--apk")
        sp.add_argument("--dir", default="work/signed")
        sp.add_argument("--metadata", default="work/signed/metadata.json")
        sp.add_argument("--policy", default="config/scan-policy.json")
        sp.add_argument("--report", required=True)
        sp.set_defaults(func=fn)

    sp = sub.add_parser("enforce-scans")
    sp.add_argument("--scan-dir", default="work/scan")
    sp.set_defaults(func=enforce_scans_cmd)

    sp = sub.add_parser("release")
    sp.add_argument("--app", required=True)
    sp.add_argument("--signed-dir", default="work/signed")
    sp.add_argument("--scan-dir", default="work/scan")
    sp.add_argument("--force", type=parse_bool, default=False)
    sp.set_defaults(func=release_cmd)

    sp = sub.add_parser("convert-export")
    sp.add_argument("--export", default="config/manager-export.json")
    sp.add_argument("--apps", default="config/apps.json")
    sp.add_argument("--out")
    sp.set_defaults(func=convert_export_cmd)

    sp = sub.add_parser("gen-obtainium")
    sp.add_argument("--apps", default="config/apps.json")
    sp.add_argument("--repo")
    sp.add_argument("--out", default="obtainium-config.json")
    sp.set_defaults(func=gen_obtainium_cmd)

    sp = sub.add_parser("validate-config")
    sp.set_defaults(func=validate_config_cmd)

    sp = sub.add_parser("fingerprint")
    sp.add_argument("keystore")
    sp.set_defaults(func=fingerprint_cmd)

    sp = sub.add_parser("preflight")
    sp.set_defaults(func=preflight_cmd)

    sp = sub.add_parser("plan")
    sp.add_argument("--apps")
    sp.set_defaults(func=plan_cmd)

    sp = sub.add_parser("refresh-snapshots")
    sp.set_defaults(func=refresh_snapshots_cmd)
    return p

def main(argv: list[str] | None = None) -> int:
    os.chdir(ROOT)
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except CliError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
