"""The answer to a blocked name and its logging: the global settings, Default/Override, and the groups' own choices.

Exercise real rendered controls and persisted choices across current and legacy
configurations. Global policy changes must not erase saved group choices.
"""

from __future__ import annotations

import html
import re
import subprocess
from typing import TYPE_CHECKING, Iterator

import pytest

from .. import helpers
from .render_oracle import evaluate_render
from .test_category import DNSBL_GROUPS, _page_url, _restore_node, _seed_three_rows, _snapshot_node
from .test_category_edit import CFG_DNSBL, _del_rowid, _dnsbl_payload, _free_rowid, _post_form
from .test_category_edit_new_group_logging_default import (
    _SETTINGS,
    FORMER_GLOBAL_CFG,
    GLOBAL_LOG_MODE_CFG,
    _legacy_no_override_system,
    _seed_raw_legacy_dnsbl_group,
    block_fields,
    dnsbl_policy,
    selected_block,
    stored_block,
)
from .test_dns_stats_review import _stats_data
from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
CATEGORY_EDIT_DNSBL_PAGE = "/pfblockerng/pfblockerng_category_edit.php?type=dnsbl"

# The answers of **Block Response** and their labels (issue #6583; #4053 removed the block page `enabled`).
_RESPONSES = {"null": "Null address", "nxdomain": "NXDOMAIN", "nodata": "NODATA"}

POST_TIMEOUT = 120.0

_SELECT_RE = r'<select\b[^>]*\bname=["\']{name}["\'][^>]*>(.*?)</select>'
_OPTION_VALUE_RE = re.compile(r'<option\b[^>]*\bvalue=["\']([^"\']*)["\']')


def _select_block(body: str, name: str) -> str:
    match = re.search(_SELECT_RE.format(name=re.escape(name)), body, re.IGNORECASE | re.DOTALL)
    assert match is not None, f"<select name={name!r}> not found in the rendered page"
    return match.group(0)


def _option_values(select_block: str) -> set[str]:
    return set(_OPTION_VALUE_RE.findall(select_block))


def _selected_value(select_block: str) -> str | None:
    """The single option value carrying a `selected` boolean attribute, if any."""
    for opt_attrs, _opt_body in re.findall(r"<option\b([^>]*)>(.*?)</option>", select_block, re.IGNORECASE | re.DOTALL):
        if re.search(r"(?:^|\s)selected(?=\s|=|/|>|$)", opt_attrs, re.IGNORECASE):
            match = re.search(r'\bvalue=["\']([^"\']*)["\']', opt_attrs)
            if match:
                return match.group(1)
    return None


# --------------------------------------------------------------------------- #
# Tier A -- render-smoke: the option vocabulary itself
# --------------------------------------------------------------------------- #


@pytest.mark.ui_render
def test_the_dnsbl_page_offers_the_three_answers_and_a_log_switch(webui: WebUI) -> None:
    """**Block Response** offers the three answers alone, and **Log Blocks** is a checkbox (issue #6583)."""
    resp = webui.get(DNSBL_PAGE)
    result = evaluate_render(DNSBL_PAGE, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL page: {result.detail}"
    assert _option_labels(_select_block(resp.text, "block_response")) == _RESPONSES
    box = re.search(r'<input\b[^>]*\bname="block_log"[^>]*>', resp.text)
    assert box is not None and 'type="checkbox"' in box.group(0), "Log Blocks must be a checkbox"


@pytest.mark.ui_render
def test_global_log_mode_select_exposes_default_and_override(webui: WebUI) -> None:
    """issue #3288: the new Default/Override application selector."""
    resp = webui.get(DNSBL_PAGE)
    result = evaluate_render(DNSBL_PAGE, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL page: {result.detail}"

    values = _option_values(_select_block(resp.text, "global_log_mode"))
    assert values == {"default", "override"}, (
        f"global_log_mode select must expose exactly Default/Override, got {sorted(values)!r}"
    )


@pytest.mark.ui_render
def test_the_group_editor_offers_default_beside_each_choice(webui: WebUI) -> None:
    """A DNSBL group can take each global setting (``default``) or has its own choice (issues #3288, #6583)."""
    resp = webui.get(CATEGORY_EDIT_DNSBL_PAGE)
    result = evaluate_render(CATEGORY_EDIT_DNSBL_PAGE, resp.status_code, resp.text, ("Entries",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL category-edit page: {result.detail}"
    assert _option_values(_select_block(resp.text, "block_response")) == {"default", *_RESPONSES}
    assert _option_values(_select_block(resp.text, "block_log")) == {"default", "on", "off"}


# --------------------------------------------------------------------------- #
# Tier B -- real POST persistence + choice preservation across a reload
# --------------------------------------------------------------------------- #


@pytest.mark.ui_e2e
def test_global_log_mode_persists_and_renders_selected(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """POSTing global_log_mode=override/default is ACCEPTED and a reload renders
    the stored choice back as selected."""
    vm = smoke_vm
    original = helpers.config_get_state(vm, GLOBAL_LOG_MODE_CFG)
    try:
        for token in ("override", "default"):
            resp = webui.post(DNSBL_PAGE, {"global_log_mode": token}, timeout=POST_TIMEOUT)
            assert not looks_like_login_page(resp.text), f"global_log_mode={token} POST returned the login form"
            stored = helpers.config_get(vm, GLOBAL_LOG_MODE_CFG)
            assert stored == token, f"global_log_mode must store {token!r} verbatim, got {stored!r} (coerced away)"

            reload = webui.get(DNSBL_PAGE)
            selected = _selected_value(_select_block(reload.text, "global_log_mode"))
            assert selected == token, f"reload must render {token!r} selected, got {selected!r}"
    finally:
        helpers.config_restore_state(vm, GLOBAL_LOG_MODE_CFG, original)


@pytest.mark.ui_e2e
def test_each_answer_is_saved_with_and_without_logging(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Every answer is stored and shown again, and the log switch does not change it (issue #6583)."""
    vm = smoke_vm
    with dnsbl_policy(vm, mode="default", block=("null", "on")):
        for response, log in ((r, x) for r in ("nxdomain", "nodata", "null") for x in ("off", "on")):
            # A checkbox that is off posts nothing, which the page reads as an empty value
            posted = {"block_response": response, "block_log": "on" if log == "on" else ""}
            resp = webui.post(DNSBL_PAGE, posted, timeout=POST_TIMEOUT)
            assert not looks_like_login_page(resp.text), f"{response}/{log} POST returned the login form"
            assert stored_block(vm, _SETTINGS) == (response, log)
            assert selected_block(webui.get(DNSBL_PAGE).text) == (response, "on" if log == "on" else None)


@pytest.mark.ui_e2e
def test_changing_the_global_settings_never_touches_the_groups_choices(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """What counts for a group is worked out when it is read, so a change of the global settings writes no group."""
    vm = smoke_vm
    own_rowid = _free_rowid(vm, CFG_DNSBL)
    try:
        _post_form(webui, _dnsbl_payload(own_rowid, "smoke3288untouched", **block_fields("nxdomain", "on")))
        default_rowid = _free_rowid(vm, CFG_DNSBL)
        try:
            default = block_fields("default", "default")
            _post_form(webui, _dnsbl_payload(default_rowid, "smoke3288defaultuntouched", **default))
            with dnsbl_policy(vm, mode="default", block=("null", "on")):
                for mode, response in (("override", "nodata"), ("default", "null"), ("override", "nxdomain")):
                    posted = {"global_log_mode": mode, "block_response": response, "block_log": ""}
                    resp = webui.post(DNSBL_PAGE, posted, timeout=POST_TIMEOUT)
                    assert not looks_like_login_page(resp.text), f"{posted} POST failed"
                    assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == mode
                    assert stored_block(vm, _SETTINGS) == (response, "off")
                    assert stored_block(vm, f"{CFG_DNSBL}/{own_rowid}") == ("nxdomain", "on"), posted
                    assert stored_block(vm, f"{CFG_DNSBL}/{default_rowid}") == ("default", "default"), posted
        finally:
            _del_rowid(vm, CFG_DNSBL, default_rowid)
    finally:
        _del_rowid(vm, CFG_DNSBL, own_rowid)


@pytest.mark.ui_e2e
def test_dnsbl_page_renders_registered_defaults_when_absent(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A genuinely empty DNSBL domain uses the fresh Null/Default policy."""
    vm = smoke_vm
    snapshots = {path: _snapshot_node(vm, path) for path in (_SETTINGS, CFG_DNSBL)}
    try:
        result = helpers.php_eval(
            vm,
            f"config_del_path({helpers._php_str(_SETTINGS)}); "
            f"config_del_path({helpers._php_str(CFG_DNSBL)}); "
            "write_config('pfBlockerNG smoke: empty DNSBL domain'); echo 'OK';",
        )
        assert result.returncode == 0 and "OK" in result.stdout, "fresh DNSBL setup failed"
        resp = webui.get(DNSBL_PAGE)
        rendered = evaluate_render(DNSBL_PAGE, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
        assert rendered.ok, f"fresh DNSBL page failed to render: {rendered.detail}"
        assert selected_block(resp.text) == ("null", "on")
        assert _selected_value(_select_block(resp.text, "global_log_mode")) == "default"
        assert helpers.config_get_state(vm, f"{_SETTINGS}/block_response") == (False, ""), "GET must not store settings"
        assert helpers.config_get_state(vm, GLOBAL_LOG_MODE_CFG) == (False, ""), "GET must not write the marker"
    finally:
        for path, snapshot in snapshots.items():
            _restore_node(vm, path, snapshot)


@pytest.mark.ui_e2e
def test_dnsbl_page_legacy_prefill_get_and_unchanged_save_migrates_groups(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """A save of the DNSBL page on a box from before #3288 converts the settings and every group.

    1. A GET shows the null address, logged, and **Default**, and stores nothing.
    2. A save without a change stores those, and ``default`` for a group that had no choice of its own.
    """
    vm = smoke_vm
    with _legacy_no_override_system(vm):
        rowid = _free_rowid(vm, CFG_DNSBL)
        try:
            _seed_raw_legacy_dnsbl_group(vm, rowid, "smoke3288dnsblprefill")
            before = _snapshot_node(vm, _SETTINGS)

            resp = webui.get(DNSBL_PAGE)
            result = evaluate_render(DNSBL_PAGE, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
            assert result.ok, f"Tier-A render oracle failed for the DNSBL page: {result.detail}"
            assert selected_block(resp.text) == ("null", "on")
            assert _selected_value(_select_block(resp.text, "global_log_mode")) == "default"
            assert _snapshot_node(vm, _SETTINGS) == before, "a GET must never store anything"

            resp = webui.post(DNSBL_PAGE, {}, timeout=POST_TIMEOUT)
            assert not looks_like_login_page(resp.text), "unchanged DNSBL settings Save returned the login form"
            assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == "default"
            assert stored_block(vm, _SETTINGS) == ("null", "on")
            assert not helpers.config_get_state(vm, FORMER_GLOBAL_CFG)[0], "the former global cell must go"
            assert stored_block(vm, f"{CFG_DNSBL}/{rowid}") == ("default", "default"), (
                "the save must convert every group, not only the settings that this page edits"
            )
        finally:
            _del_rowid(vm, CFG_DNSBL, rowid)


# --------------------------------------------------------------------------- #
# Issue #4053 -- the WebServer/VIP response is removed from every surface that
# offered it.
# --------------------------------------------------------------------------- #

_OPTION_RE = re.compile(r"<option\b([^>]*)>(.*?)</option>", re.IGNORECASE | re.DOTALL)
_WIZARD_DNSBL_STEP = "/wizard.php?xml=pfblockerng_wizard.xml&stepid=3"
ALERTS_DNSBL_STAT_PAGE = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat"
DNSBL_LOG = "/var/log/pfblockerng/core/dnsbl.log"


def _option_labels(select_block: str) -> dict[str, str]:
    """Option value -> its visible, HTML-unescaped label."""
    labels: dict[str, str] = {}
    for attrs, label in _OPTION_RE.findall(select_block):
        value = re.search(r'\bvalue=["\']([^"\']*)["\']', attrs)
        if value:
            labels[value.group(1)] = html.unescape(label).strip()
    return labels


@pytest.mark.ui_render
def test_dnsbl_page_offers_no_vip_mechanism_or_webserver_section(webui: WebUI) -> None:
    """issue #4053: the DNSBL page has no VIP choice, no VIP help and no web server settings."""
    resp = webui.get(DNSBL_PAGE)
    result = evaluate_render(DNSBL_PAGE, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL page: {result.detail}"
    assert "WebServer/VIP" not in resp.text, "the DNSBL page still names the WebServer/VIP response"
    assert "DNSBL Webserver Configuration" not in resp.text, "the web server section is still rendered"
    for name in ("dnsbl_interface", "pfb_dnsvip4", "pfb_dnsvip6", "pfb_dnsport", "dnsbl_webpage", "pfb_dnsvip_auto"):
        assert f'name="{name}"' not in resp.text, f"the DNSBL page still renders the {name} field"
    # issue #4053 slice 3: the HSTS list went with the block page.
    assert 'name="pfb_hsts"' not in resp.text, "the DNSBL page still renders the HSTS mode field"


@pytest.mark.ui_render
def test_category_edit_names_no_vip_response(webui: WebUI) -> None:
    """issue #4053: the group editor no longer names the VIP response."""
    resp = webui.get(CATEGORY_EDIT_DNSBL_PAGE)
    result = evaluate_render(CATEGORY_EDIT_DNSBL_PAGE, resp.status_code, resp.text, ("Entries",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL category-edit page: {result.detail}"
    assert "WebServer/VIP" not in resp.text, "the group editor still names the WebServer/VIP response"


@pytest.mark.ui_render
def test_wizard_dnsbl_step_names_no_vip(webui: WebUI) -> None:
    """issue #4053: the setup wizard's DNSBL step no longer mentions the WebServer/VIP response."""
    resp = webui.get(_WIZARD_DNSBL_STEP)
    result = evaluate_render(_WIZARD_DNSBL_STEP, resp.status_code, resp.text, ("DNSBL Settings",))
    assert result.ok, f"wizard DNSBL-step render oracle failed: {result.detail}"
    assert "WebServer/VIP" not in resp.text, "the wizard DNSBL step still names the WebServer/VIP response"


@pytest.fixture
def _seeded_unknown_agent_rows(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """Append two dnsbl.log rows with no blocking-type: one EMPTY agent field and one literal
    `Unknown`. Restores the DNSBL toggle and removes ONLY the rows it appended."""
    vm = smoke_vm
    toggle = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
    prior = helpers.config_get_state(vm, toggle)

    domains = (helpers.unique_domain("pfb4053a"), helpers.unique_domain("pfb4053b"))
    # dnsbl.log CSV: l_type,ts,domain,src_ip,agent,block_mode,group,final_domain,feed,dup,qtype
    lines = "".join(
        f"DNSBL-python,2030-01-15 09:00:0{n},{dom},127.0.0.1,{agent},DNSBL_TLD,G4053,{dom},F4053,+,A\n"
        for n, (dom, agent) in enumerate(zip(domains, ("", "Unknown"), strict=True), 5)
    )
    try:
        helpers.set_dnsbl_enabled(vm, True)
        helpers.ensure_core_log(vm, DNSBL_LOG)
        append = subprocess.run(
            vm.ssh_argv("tee", "-a", DNSBL_LOG), input=lines, capture_output=True, text=True, timeout=30, check=False
        )
        assert append.returncode == 0, f"failed to append the fixture rows to {DNSBL_LOG}: stderr={append.stderr!r}"
        yield
    finally:
        # Drop only our rows (by their unique domains); never truncate, live rows may follow ours.
        patterns = " ".join(f"-e {dom}" for dom in domains)
        tmp = f"{DNSBL_LOG}.pfb4053.tmp"
        vm.ssh(
            f"{{ grep -vF {patterns} {DNSBL_LOG} || true; }} > {tmp} && cat {tmp} > {DNSBL_LOG}; rm -f {tmp}",
            timeout=30,
        )
        leftover = vm.ssh(f"grep -cF {patterns} {DNSBL_LOG} || true", timeout=15)
        helpers.config_restore_state(vm, toggle, prior)
        assert leftover.stdout.strip() == "0", f"fixture rows were not removed from {DNSBL_LOG}: {leftover.stdout!r}"


@pytest.mark.ui_render
def test_alerts_dnsbl_stat_unknown_blocking_type_rows_are_labelled_unknown(
    webui: WebUI, _seeded_unknown_agent_rows: None
) -> None:
    """issue #4053: rows without a blocking type are `Unknown`, never the removed WebServer/VIP label."""
    resp = webui.get(ALERTS_DNSBL_STAT_PAGE)
    result = evaluate_render(ALERTS_DNSBL_STAT_PAGE, resp.status_code, resp.text, ("Alert Settings",))
    assert result.ok, f"Tier-A render oracle failed for the DNSBL stats page: {result.detail}"
    # Since #2cdd83fe10 the stats panels arrive progressively as JSON, not in the plain page.
    body = "".join(panel["html"] for panel in _stats_data(webui, "dnsbl_stat")["panels"])
    assert not re.search(r"Web ?Server/VIP", body, re.IGNORECASE), "Alerts still renders the WebServer/VIP label"
    assert "Unknown" in body, "the seeded rows without a blocking type did not render as Unknown"


@pytest.mark.ui_e2e
def test_the_groups_page_names_what_default_is_now(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Each row offers the choices of the group editor and names the global setting beside **Default** (#6583)."""
    vm = smoke_vm
    dnsbl_snap = _snapshot_node(vm, DNSBL_GROUPS)
    try:
        with dnsbl_policy(vm, mode="default", block=("nodata", "off")):
            _seed_three_rows(vm, DNSBL_GROUPS, "dnsbl", ["pfb4053label"])
            resp = webui.get(_page_url("dnsbl"))
            assert not looks_like_login_page(resp.text), "category GET returned the login form (session lost)"
            responses = _option_labels(_select_block(resp.text, "block_response-0"))
            assert responses == {"default": "Default (NODATA)", **_RESPONSES}
            for field, label in (("block_response", "Block Response"), ("block_log", "Log Blocks")):
                assert f'aria-label="{label}: pfb4053label"' in _select_block(resp.text, f"{field}-0")
            assert _option_labels(_select_block(resp.text, "block_log-0")) == {
                "default": "Default (Off)",
                "on": "On",
                "off": "Off",
            }
    finally:
        _restore_node(vm, DNSBL_GROUPS, dnsbl_snap)
