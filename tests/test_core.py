"""Unit tests for the pure logic of morphe_ci (no network, no Android SDK needed)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from morphe_ci.apkmirror import (
    _apkm_release_url,
    _apkm_version_slug,
    _parse_apkm_version_code,
    _select_apkm_row,
)
from morphe_ci.common import ROOT, load_json, parse_bool
from morphe_ci.config import _convert_apps, _gen_obtainium_config
from morphe_ci.release import build_release_notes
from morphe_ci.resolve import select_version_from_output, select_version_target
from morphe_ci.scan import _ensure_freshclam_conf, _evaluate_vt


def test_parse_bool_accepts_common_values():
    for truthy in ("true", "True", "1", "yes", "on"):
        assert parse_bool(truthy) is True
    for falsy in ("false", "False", "0", "no", "off"):
        assert parse_bool(falsy) is False
    with pytest.raises(Exception):
        parse_bool("maybe")


def test_select_version_picks_newest_piko_not_highest_patch_count():
    out = (
        "INFO: Morphe data root: /tmp/x\n"
        "Most common compatible versions:\n"
        "\t12.19.1-release.0 (74 patches)\n"
        "\t12.48.1-prod.01 (51 patches)\n"
        "\t12.53.0-prod.01 (51 patches)\n"
    )
    assert select_version_from_output(out) == "12.53.0-prod.01"


def test_select_version_normalizes_discord_stable_suffix():
    out = "\t359.24 - Stable [versionCodes: ARM64_V8A=359024, ARMEABI_V7A=359024] (126 patches)\n"
    assert select_version_from_output(out) == "359.24"
    version, codes = select_version_target(out)
    assert version == "359.24"
    assert codes["ARM64_V8A"] == 359024


def test_select_version_keeps_gboard_arch_suffix_and_sorts_versions():
    out = (
        "\t4.1.1282.1 [versionCodes: ARM64_V8A=219001] (54 patches)\n"
        "\t4.1.1288 [versionCodes: ARM64_V8A=219600] (54 patches)\n"
        "\t4.1.1287 [versionCodes: ARM64_V8A=219500] (54 patches)\n"
    )
    assert select_version_from_output(out) == "4.1.1288"
    gboard = "\t18.8.3.1022711984-release-arm64-v8a (47 patches)\n"
    assert select_version_from_output(gboard) == "18.8.3.1022711984-release-arm64-v8a"


def test_select_version_errors_on_empty_output():
    with pytest.raises(Exception):
        select_version_from_output("INFO: nothing compatible\n")


def test_vt_policy_allows_known_repack_false_positives():
    policy = load_json(ROOT / "config/scan-policy.json")
    results = {
        "BitDefenderFalx": {"category": "malicious", "result": "Android.Riskware.Repack.rHLRI", "engine_name": "BitDefenderFalx"},
        "BitDefenderFalxAgent": {"category": "malicious", "result": "Android.Riskware.Agent.aGLEO", "engine_name": "BitDefenderFalx"},
        "Google": {"category": "suspicious", "result": "Detected", "engine_name": "Google"},
        "Ikarus": {"category": "malicious", "result": "Trojan-Dropper.AndroidOS.Agent", "engine_name": "Ikarus"},
        "SomeAV": {"category": "suspicious", "result": "PUA.Repack", "engine_name": "SomeAV"},
        "Kaspersky": {"category": "undetected", "result": None, "engine_name": "Kaspersky"},
    }
    ok, eff, violations, allowed, blocking = _evaluate_vt(results, policy)
    assert ok is True
    assert eff == {"malicious": 0, "suspicious": 0}
    assert violations == []
    assert blocking == []
    assert len(allowed) == 5


def test_vt_policy_blocks_named_threat_from_non_allowlisted_engine():
    policy = load_json(ROOT / "config/scan-policy.json")
    results = {
        "ESET": {"category": "malicious", "result": "Android/Spy.Banker.A", "engine_name": "ESET"},
    }
    ok, eff, violations, allowed, blocking = _evaluate_vt(results, policy)
    assert ok is False
    assert eff["malicious"] == 1
    assert any(v["engine"] == "ESET" and v.get("reason") == "named threat" for v in violations)
    assert any("named threats" in b for b in blocking)


def test_vt_policy_max_suspicious_and_malicious():
    policy = load_json(ROOT / "config/scan-policy.json")
    three = {f"AV{i}": {"category": "suspicious", "result": "Generic heuristic", "engine_name": f"AV{i}"} for i in range(3)}
    four = {**three, "AV4": {"category": "suspicious", "result": "Generic heuristic", "engine_name": "AV4"}}
    assert _evaluate_vt(three, policy)[0] is True
    assert _evaluate_vt(four, policy)[0] is False
    assert policy["max_malicious"] == 0
    one_mal = {"AV": {"category": "malicious", "result": "Generic.Malware", "engine_name": "AV"}}
    assert _evaluate_vt(one_mal, policy)[0] is False


def test_apkmirror_version_slugs_and_release_urls():
    gboard = {a["name"]: a for a in load_json(ROOT / "config/apps.json")}["gboard"]
    def stub(owner, app_path, app_slug, suffix=""):
        return {"apkmirror": {"owner": owner, "app_path": app_path, "app_slug": app_slug, "version_transform": "full", "version_suffix": suffix}}
    reddit = stub("redditinc", "reddit", "reddit")
    linkedin = stub("linkedin", "linkedin-linkedin", "linkedin-community-network")
    discord = stub("discord", "discord-chat-for-gamers", "discord-talk-play-hang-out", "-stable")
    x = stub("x-corp", "x", "x")
    assert _apkm_version_slug(reddit, "2026.40.0") == "2026-40-0"
    assert _apkm_version_slug(linkedin, "4.1.1288") == "4-1-1288"
    assert _apkm_version_slug(discord, "359.24") == "359-24-stable"
    assert _apkm_version_slug(gboard, "18.8.3.1022711984-release-arm64-v8a") == "18-8-3-1022711984"
    assert _apkm_version_slug(x, "12.53.0-prod.01") == "12-53-0-prod-01"
    assert (
        _apkm_release_url(gboard, "18.8.3.1022711984-release-arm64-v8a")
        == "https://www.apkmirror.com/apk/google-inc/gboard/gboard-the-google-keyboard-18-8-3-1022711984-release/"
    )
    assert (
        _apkm_release_url(discord, "359.24")
        == "https://www.apkmirror.com/apk/discord/discord-chat-for-gamers/discord-talk-play-hang-out-359-24-stable-release/"
    )


def test_apkmirror_version_code_parsing_uses_build_code():
    assert _parse_apkm_version_code("18.8.3.1022711984-release-arm64-v8a BUNDLE 2 S 3891 176125038 December 4, 2026") == 176125038
    assert _parse_apkm_version_code("2026.40.0 BUNDLE 26 S 2640091 October 7, 2026") == 2640091
    assert _parse_apkm_version_code("4.1.1288 APK 219600 December 20, 2026") == 219600


def test_freshclam_conf_is_private(tmp_path: Path):
    db_dir = tmp_path / ".cache" / "clamav"
    db_dir.mkdir(parents=True)
    conf = _ensure_freshclam_conf(db_dir)
    mode = conf.stat().st_mode & 0o777
    assert mode == 0o600
    text = conf.read_text()
    assert f"DatabaseDirectory {db_dir}" in text
    assert "DatabaseMirror database.clamav.net" in text
    assert "NotifyClamd" not in text


def _row_html(cells):
    return '<div class="table-row">' + "".join(f'<div class="table-cell">{c}</div>' for c in cells) + "</div>"


def test_apkmirror_selects_arm64_bundle_with_newest_min_android():
    apps = {a["name"]: a for a in load_json(ROOT / "config/apps.json")}
    href10 = "/apk/google-inc/gboard/foo/gboard-arm64-10-android-apk-download/"
    href12 = "/apk/google-inc/gboard/foo/gboard-arm64-12-android-apk-download/"
    href_apk = "/apk/google-inc/gboard/foo/gboard-arm64-apk-android-apk-download/"
    href_beta = "/apk/google-inc/gboard/foo/gboard-arm64-beta-android-apk-download/"
    html = "\n".join(
        [
            _row_html(["Variant", "Arch", "Version Minimum", "DPI"]),
            _row_html(["18.8.3.1022711984-release-arm64-v8a BUNDLE 3 S 3891 176125038 December 6, 2026", "arm64-v8a", "Android 10+", "480-640dpi"]).replace(
                '<div class="table-cell">18.8.3.1022711984-release-arm64-v8a BUNDLE 3 S 3891 176125038 December 6, 2026</div>',
                f'<div class="table-cell"><a href="{href10}">18.8.3.1022711984-release-arm64-v8a BUNDLE 3 S 3891 176125038 December 6, 2026</a></div>',
            ),
            _row_html(["18.8.3.1022711984-release-arm64-v8a BUNDLE 2 S 3891 176125038 December 4, 2026", "arm64-v8a", "Android 12L+", "480dpi"]).replace(
                '<div class="table-cell">18.8.3.1022711984-release-arm64-v8a BUNDLE 2 S 3891 176125038 December 4, 2026</div>',
                f'<div class="table-cell"><a href="{href12}">18.8.3.1022711984-release-arm64-v8a BUNDLE 2 S 3891 176125038 December 4, 2026</a></div>',
            ),
            _row_html(["18.8.3.1022711984-release-arm64-v8a APK 3891 176125038 December 4, 2026", "arm64-v8a", "Android 8.0+", "nodpi"]).replace(
                '<div class="table-cell">18.8.3.1022711984-release-arm64-v8a APK 3891 176125038 December 4, 2026</div>',
                f'<div class="table-cell"><a href="{href_apk}">18.8.3.1022711984-release-arm64-v8a APK 3891 176125038 December 4, 2026</a></div>',
            ),
            _row_html(["18.8.3.1022711984-beta-arm64-v8a BUNDLE 10 S 3891 176125046 December 10, 2026", "arm64-v8a", "Android 12L+", "480-640dpi"]).replace(
                '<div class="table-cell">18.8.3.1022711984-beta-arm64-v8a BUNDLE 10 S 3891 176125046 December 10, 2026</div>',
                f'<div class="table-cell"><a href="{href_beta}">18.8.3.1022711984-beta-arm64-v8a BUNDLE 10 S 3891 176125046 December 10, 2026</a></div>',
            ),
        ]
    )
    row = _select_apkm_row(html, apps["gboard"], "apkm", "18.8.3.1022711984-release-arm64-v8a")
    assert row["href"] == href12
    assert row["format"] == "apkm"


def test_apkmirror_prefers_exact_arch_over_plus_arch():
    x = {"apkmirror": {"arch": "arm64-v8a"}}
    href_plus = "/apk/x-corp/x/x/x-plus-android-apk-download/"
    href_exact = "/apk/x-corp/x/x/x-exact-android-apk-download/"
    html = "\n".join(
        [
            _row_html(["Variant", "Arch", "Version Minimum", "DPI"]),
            _row_html(["12.53.0-prod.01 BUNDLE 32 S 312530001 December 19, 2026", "arm64-v8a + armeabi-v7a", "Android 12L+", "120-480dpi"]).replace(
                '<div class="table-cell">12.53.0-prod.01 BUNDLE 32 S 312530001 December 19, 2026</div>',
                f'<div class="table-cell"><a href="{href_plus}">12.53.0-prod.01 BUNDLE 32 S 312530001 December 19, 2026</a></div>',
            ),
            _row_html(["12.53.0-prod.01 BUNDLE 27 S 312530001 December 19, 2026", "arm64-v8a", "Android 10+", "480-640dpi"]).replace(
                '<div class="table-cell">12.53.0-prod.01 BUNDLE 27 S 312530001 December 19, 2026</div>',
                f'<div class="table-cell"><a href="{href_exact}">12.53.0-prod.01 BUNDLE 27 S 312530001 December 19, 2026</a></div>',
            ),
        ]
    )
    row = _select_apkm_row(html, x, "apkm", "12.53.0-prod.01")
    assert row["href"] == href_exact


def test_manager_export_conversion_updates_selected_patches_only():
    apps = [
        {"name": "reddit", "package": "com.reddit.frontpage", "source_repo": "MorpheApp/morphe-patches", "selected_patches": ["old"]},
        {"name": "x", "package": "com.twitter.android", "source_repo": "crimera/piko", "selected_patches": ["old"]},
        {"name": "linkedin", "package": "com.linkedin.android", "source_repo": "amfakh/fakh-patches", "selected_patches": ["Keep"]},
    ]
    original = json.loads(json.dumps(apps))
    export = {
        "selections": {
            "bundles": [
                {
                    "bundleSource": "api",
                    "selections": {"com.reddit.frontpage": ["Hide ads", "Spoof signature"]},
                },
                {
                    "bundleSource": "https://raw.githubusercontent.com/crimera/piko/main/patches-bundle.json",
                    "selections": {
                        "com.twitter.android": ["NewX: Remove ads"],
                        "com.instagram.android": ["should be ignored"],
                    },
                },
            ]
        }
    }
    converted, updated, warnings = _convert_apps(export, apps)
    assert {"reddit", "x"} <= updated
    by_name = {a["name"]: a for a in converted}
    assert by_name["reddit"]["selected_patches"] == ["Hide ads", "Spoof signature"]
    assert by_name["x"]["selected_patches"] == ["NewX: Remove ads"]
    assert by_name["linkedin"]["selected_patches"] == {a["name"]: a for a in original}["linkedin"]["selected_patches"]
    assert not any("instagram" in w for w in warnings)
    assert apps == original  # input not mutated


def test_obtainium_config_matches_apps_and_filters():
    apps = load_json(ROOT / "config/apps.json")
    cfg = _gen_obtainium_config(apps, "psadi/morphe-patches")
    assert len(cfg["apps"]) == len(apps)
    by_id = {a["id"]: a for a in cfg["apps"]}
    assert "dev.jason.com.google.android.inputmethod.latin" in by_id
    for entry in cfg["apps"]:
        assert entry["url"] == "https://github.com/psadi/morphe-patches"
        settings = json.loads(entry["additionalSettings"])
        assert settings["releaseDateAsVersion"] is True
        assert settings["fallbackToOlderReleases"] is True
        assert settings["autoApkFilterByArch"] is True
        assert settings["includePrereleases"] is False
        assert settings["filterReleaseTitlesByRegEx"].endswith("-v")
        assert settings["apkFilterRegEx"].endswith(r"-v.*\.apk$")
    # every patched package is a unique app id
    ids = [e["id"] for e in cfg["apps"]]
    assert len(ids) == len(set(ids))


def test_build_release_notes_contains_scan_summary(tmp_path: Path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"fake-apk")
    meta = {
        "app": "reddit",
        "display_name": "Reddit",
        "stock_package": "com.reddit.frontpage",
        "patched_package": "com.reddit.frontpage",
        "stock_version": "2026.40.0",
        "bundle_source": "MorpheApp/morphe-patches",
        "bundle_version": "2.8.0",
        "bundle_tag": "v2.8.0",
        "selected_patches_count": 2,
        "applied_patches_count": 2,
        "asset_name": "reddit-v2026.40.0.apk",
        "release_tag": "reddit-v2026.40.0-m2.8.0",
        "stock_sha256": "0" * 64,
        "unsigned_sha256": "1" * 64,
    }
    clam = {"passed": True, "engine_version": "ClamAV test", "detections": [], "allowed": []}
    vt = {
        "passed": True,
        "sha256": "2" * 64,
        "stats": {"malicious": 1, "suspicious": 0},
        "effective": {"malicious": 0, "suspicious": 0},
        "allowed": [{"engine": "BitDefenderFalx", "category": "malicious", "label": "Android.Riskware.Repack.x"}],
        "gui_url": "https://www.virustotal.com/gui/file/" + "2" * 64,
    }
    notes, info = build_release_notes(meta, apk, clam, vt)
    assert "# Reddit 2026.40.0 (Morphe 2.8.0)" in notes
    assert "BitDefenderFalx" in notes
    assert "ClamAV test" in notes
    assert info["apk_sha256"] == __import__("hashlib").sha256(b"fake-apk").hexdigest()
    assert info["scan"]["virustotal_passed"] is True
