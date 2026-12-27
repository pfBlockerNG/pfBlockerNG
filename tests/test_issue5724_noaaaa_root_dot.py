"""Issue #5724: a DNSBL row with its root dot, or an invisible character after it, does what the row without them does.

The No-AAAA rows run through the real writer (``pfb_unbound_python()`` in PHP) and the real loader
(``init_standard()``), and the match is asked of ``evaluate_noaaaa()`` with a query name as the resolver
passes it, without its trailing dot.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import unboundmodule

import pfb_unbound as P

REPO_ROOT = Path(__file__).resolve().parents[1]

EMIT_PROBE = r"""
require 'tests/php/bootstrap.php';
$tmp = getenv('PFB_NOAAAA_DIR');
$GLOBALS['config'] = [];
$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
	'logdir' => $tmp, 'unbound_py_conf' => "{$tmp}/pfb_unbound.ini",
	'unbound_py_wh' => "{$tmp}/pfb_whitelist.txt", 'unbound_py_sources' => "{$tmp}/pfb_sources.json",
]);
PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0',
	['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0']);
PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
	'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
	'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
]);
config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
PfbConfig::writeSectionSystem('installedpackages/pfblockerngdnsblsettings/config/0', [
	'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
	'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
	'pfb_cname' => '', 'tld_allow' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => 'on',
	'pfb_noaaaa_list' => base64_encode((string) getenv('PFB_NOAAAA_LIST')),
	'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'tld_wildcard' => '',
	'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
]);
$GLOBALS['pfb']['dnsbl_tld_wildcard'] = '';
$GLOBALS['pfb']['dnsbl_control'] = PfbToggle::Off;
$GLOBALS['pfb']['dnsbl_control_legacy'] = PfbToggle::Off;
pfb_unbound_python('enabled');
echo file_get_contents("{$tmp}/pfb_unbound.ini");
"""


def _emit_ini(tmp_path: Path, noaaaa_list: str) -> str:
    out = tmp_path / "php"
    out.mkdir()
    env = dict(os.environ, PFB_NOAAAA_DIR=str(out), PFB_NOAAAA_LIST=noaaaa_list)
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", "-r", EMIT_PROBE],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        check=True,
        text=True,
        timeout=120,
    )
    assert "[noAAAA]" in result.stdout, f"the writer emitted no No-AAAA section: {result.stdout!r} {result.stderr!r}"
    return result.stdout


def _load(tmp_path: Path, monkeypatch: Any, ini: str) -> None:
    run = tmp_path / "run"
    run.mkdir()
    (run / "pfb_unbound.ini").write_text(ini, encoding="utf-8")
    (run / "pfb_py_sources.json").write_text('{"version": 1, "config": {}, "feeds": []}\n', encoding="utf-8")
    monkeypatch.chdir(run)
    P.pfb["mod_maxminddb_e"] = "stub"
    P.pfb["mod_threading_e"] = "stub"
    P.pfb["mod_sqlite3_e"] = "stub"
    P.pfb["mod_sqlite3"] = False
    P.pfb["mod_threading"] = False
    assert P.init_standard(0, unboundmodule.module_env()) is True


NOAAAA_ROWS = "\n".join(
    [
        "example.com.",
        ".wild.example.org.",
        "example.info.\ufe00",
        ".wild.example.net.\ufe00",
        "plain.example.edu",
        "",
    ]
)


@pytest.mark.parametrize(
    "q_name",
    [
        "example.com",
        "wild.example.org",
        "sub.wild.example.org",
        "example.info",
        "sub.wild.example.net",
        "plain.example.edu",
    ],
)
def test_a_no_aaaa_row_with_its_root_dot_matches_the_query_name(tmp_path: Path, monkeypatch: Any, q_name: str) -> None:
    ini = _emit_ini(tmp_path, NOAAAA_ROWS)
    try:
        _load(tmp_path, monkeypatch, ini)
        assert P.pfb["noAAAADB"] is True
        assert P.evaluate_noaaaa(q_name, P.noAAAADB) is True, f"{q_name} not covered by {dict(P.noAAAADB)!r}"
    finally:
        P.deinit(0)


def test_a_no_aaaa_row_covers_no_other_name(tmp_path: Path, monkeypatch: Any) -> None:
    ini = _emit_ini(tmp_path, NOAAAA_ROWS)
    try:
        _load(tmp_path, monkeypatch, ini)
        for q_name in ("sub.example.com", "other.example.org", "sub.plain.example.edu", "com"):
            assert P.evaluate_noaaaa(q_name, P.noAAAADB) is False, q_name
    finally:
        P.deinit(0)


def test_a_no_aaaa_row_of_one_label_covers_every_name_below_it(tmp_path: Path, monkeypatch: Any) -> None:
    """Issue #4094: ".lan" does what ".example.com" does; a name that only ends in the same letters is not covered."""
    ini = _emit_ini(tmp_path, ".lan\n.wild.example.org\n")
    try:
        _load(tmp_path, monkeypatch, ini)
        covered = {
            q_name: P.evaluate_noaaaa(q_name, P.noAAAADB)
            for q_name in ("nas.lan", "a.b.lan", "lan", "x.wild.example.org", "vlan", "nas.vlan", "lan.example", "org")
        }
        assert [q_name for q_name, hit in covered.items() if hit] == ["nas.lan", "a.b.lan", "lan", "x.wild.example.org"]
    finally:
        P.deinit(0)


def test_a_percent_sign_in_a_no_aaaa_row_does_not_stop_the_module(tmp_path: Path, monkeypatch: Any) -> None:
    """Issue #4108: such a row comes by sync or a restored backup. The module starts, the rows around it work."""
    ini = _emit_ini(tmp_path, "first.example.com\n100%.example.com\n.%(name)s.example.com\nlast.example.com\n")
    assert "= 100%.example.com,0" in ini, f"the writer changed the row: {ini!r}"
    try:
        _load(tmp_path, monkeypatch, ini)
        assert dict(P.noAAAADB) == {
            "first.example.com": False,
            "100%.example.com": False,
            "%(name)s.example.com": True,
            "last.example.com": False,
        }
    finally:
        P.deinit(0)


def test_a_percent_sign_in_tld_allow_does_not_stop_the_module(tmp_path: Path, monkeypatch: Any) -> None:
    """Issue #4108: an ini written before the writer checked the TLD Allow values still loads."""
    try:
        _load(tmp_path, monkeypatch, "[MAIN]\npython_enable = on\ntld_allow = on\ntld_allow_list = com,%,net\n")
        assert P.pfb["tld_allow_list"] == ["com", "%", "net"]
    finally:
        P.deinit(0)


def _php_root_dot_code_points() -> list[str]:
    """The code points pfb_idn_root_dot() drops after a root dot, read from its pattern."""
    src = (REPO_ROOT / "src/usr/local/pkg/pfblockerng/pfblockerng.inc").read_text(encoding="utf-8")
    m = re.search(r"function pfb_idn_root_dot\(.*?preg_replace\('/\\\.\[(.*?)\]\+\$/uD'", src, re.S)
    assert m, "pfb_idn_root_dot() pattern not found"
    points: list[str] = []
    for lo, hi in re.findall(r"\\x\{([0-9A-F]+)\}(?:-\\x\{([0-9A-F]+)\})?", m.group(1)):
        points += [chr(c) for c in range(int(lo, 16), int(hi or lo, 16) + 1)]
    assert len(points) > 200
    return points


def test_an_adblock_rule_with_a_removed_code_point_after_its_root_dot_reads_as_the_root_dot_alone() -> None:
    plain = P.parse_abp("||example.com.^")
    assert plain is not None and plain.key_or_pattern == "example.com"
    for mark in [*_php_root_dot_code_points(), "\ufe00\u034f"]:
        for rule in (f"||example.com.{mark}^", f"@@||example.com.{mark}^", f"||example.com.{mark}^$important"):
            parsed = P.parse_abp(rule)
            assert parsed is not None, f"{rule!r} dropped"
            assert parsed.key_or_pattern == "example.com", f"{rule!r} -> {parsed.key_or_pattern!r}"


def test_an_adblock_rule_that_is_no_name_stays_dropped() -> None:
    for rule in ("||.\ufe00^", "||example..com.\ufe00^", "||exa mple.com.\ufe00^", "||example.com\ufe00x^"):
        assert P.parse_abp(rule) is None, rule
