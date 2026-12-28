"""Tier-B functional WebUI flows over CSRF POST (ADR-14 Phase 3).

Marker ``ui_e2e`` -- daily / on-demand, NOT in the default run nor the PR gate
(the whole ``tests/smoke`` tree is ``--ignore``d in the default
``python -m pytest``; this tier is run with
``pytest tests/smoke -m ui_e2e --override-ini="addopts="``).

What this tier establishes (ADR §1 fact 3, §2 "Tier B functional"): the oracle
is the box's EFFECTIVE state -- ``config.xml`` (read via
:func:`tests.smoke.helpers.config_get`), and where a setting drives runtime,
``pfctl`` / ``unbound`` -- NEVER the HTTP response body. A 200 (or a clean
post-redirect page) does not prove the save took; re-reading config.xml does.

Every flow is a TRUE transition test (CLAUDE.md transition-test rule): it reads
and asserts the ORIGINAL config value FIRST, drives the form to flip it, asserts
the NEW value, then drives the form again to restore the original (asserting the
reverse transition) so the box is left clean for Tier A and the other flows on
the session-scoped VM. A green therefore proves the POST CAUSED the change, not
that the expected end-state happened to hold already; and the restore proves the
reverse direction too (both branches of the toggle exercised).

CSRF-per-POST: :meth:`tests.smoke.ui.webui.WebUI.post` re-GETs the form, scrapes
its current fields + the freshly-injected ``__csrf_magic`` token, applies the one
override, and POSTs back -- so every POST carries a current token and re-posts
the page's own state (the field-omission ``?:`` resets the save handler would
otherwise apply can't touch the box). See RESULTS/01 (the token is injected by
the output filter per render -- it must be re-extracted, never cached).
"""

from __future__ import annotations

import base64
import contextlib
import json
import re
import shlex
import subprocess
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import NO_INPUT_ERRORS, PhpErrorLogGuard, input_errors_block
from .test_render_smoke import (
    software_panel_forced,
)
from .webui import looks_like_login_page, scrape_form_fields, selected_options

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e


@dataclass(frozen=True)
class ToggleFlow:
    """A functional flow that flips ONE on/off WebUI setting and reads it back.

    ``page`` is the form path; ``field`` the POST field name (a pfBlockerNG
    ``PFB_FILTER_ON_OFF`` checkbox: present+``on`` when set, absent when clear);
    ``config_path`` the ``config.xml`` node the save handler writes (the oracle
    reads THIS, not the response). ``on``/``off`` are the two stored values
    (``'on'`` and ``''`` -- an unchecked checkbox stores empty).
    """

    name: str
    page: str
    field: str
    config_path: str
    on: str = "on"
    off: str = ""
    # What an unchecked box SENDS over the wire: a browser submits ''/nothing for a
    # cleared checkbox, and every save handler is designed around 'on'/empty input —
    # PFB_FILTER_ON_OFF rejects a literal 'off' (logs "Invalid on/off" and only lands the
    # right value via its fallback), and the #1887 ternaries treat any non-'on' as Off.
    # `off` above stays the STORAGE oracle token; this is the wire representation only.
    post_off: str = ""
    # The stored token the ABSENT key is behaviourally equivalent to (issue #1887: an
    # absent registered field reads as its registry default). Default-on fields set "on"
    # so the before-state/restore never converts an unconfigured box into an explicit
    # Off — that would CHANGE the effective state the test promises to preserve.
    absent: str = ""
    # POST timeout: the General save calls sync_package_pfblockerng() (a full
    # config-rebuild pass) AFTER write_config, so its round-trip can run long;
    # the IP/DNSBL settings saves only write_config(). Generous default covers
    # the heavy one without hanging the job (pytest-timeout caps the test).
    post_timeout: float = 300.0


# The three Tier-B flows -- one per major settings page. Each toggles a pure-
# persistence on/off flag (no heavy reload / no egress side effect in the save
# handler) so the flow is fast, observable, and reversible:
#
#   general  pfb_keep       installedpackages/pfblockerng/config/0
#            "Keep Settings" -- run-state retention on install/upgrade. The
#            General save calls sync_package_pfblockerng() AFTER write_config, so
#            the config node is persisted synchronously before that pass; the
#            POST round-trip blocks until the post-redirect, so config.xml holds
#            the new value on return.
#   ip       enable_log     installedpackages/pfblockerngipsettings/config/0
#            "Enable Global Logging". The IP save validates ip_placeholder +
#            maxmind_locale and fires a MaxMind conversion ONLY on a locale
#            CHANGE -- re-posting the page's own (unchanged) locale avoids it, so
#            the toggle is hermetic under the egress block.
#   dnsbl    pfb_dnsbl_rule installedpackages/pfblockerngdnsblsettings/config/0
#            "Create Floating Pass rule". The DNSBL save validates the sinkhole
#            VIP (pfb_validate_vips, always in manual mode) and the lighttpd
#            ports, so the box MUST have a valid VIP first -- the fixture calls
#            helpers.ensure_dnsbl_vip(). The DNSBL settings save only
#            write_config()s (no reload), so config.xml is the oracle.
# Page URLs (DRY -- the validator tests below reuse them).
GENERAL_PAGE = "/pfblockerng/pfblockerng_general.php"
IP_PAGE = "/pfblockerng/pfblockerng_ip.php"
SAFESEARCH_PAGE = "/pfblockerng/pfblockerng_safesearch.php"
UPDATE_PAGE = "/pfblockerng/pfblockerng_update.php"
WIDGET_PAGE = "/widgets/widgets/pfblockerng.widget.php"
# DNSBL_PAGE is defined further down (used by the auto-VIP test too).

FLOWS: tuple[ToggleFlow, ...] = (
    # ---- General settings (installedpackages/pfblockerng/config/0) ------------
    # PFB_FILTER_ON_OFF checkboxes. The General save runs sync_package_pfblockerng()
    # AFTER write_config -- a full config-rebuild pass that is SLOW but hermetic for
    # these flags (no feed download / MaxMind conversion is triggered by toggling
    # enable_cb / pfb_keep; feeds fetch only on a Force Update/CRON). The generous
    # post_timeout default (300s) covers that sync pass.
    ToggleFlow(
        name="general_enable_cb",
        page=GENERAL_PAGE,
        field="enable_cb",
        config_path="installedpackages/pfblockerng/config/0/enable_cb",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    ToggleFlow(
        name="general_keep_settings",
        page=GENERAL_PAGE,
        field="pfb_keep",
        config_path="installedpackages/pfblockerng/config/0/pfb_keep",
        # A present empty token preserves a deliberate Off.
        # Registry default 'on': an absent key means the feature is ON.
        absent="on",
    ),
    # ---- IP settings (installedpackages/pfblockerngipsettings/config/0) -------
    # The IP save validates ip_placeholder + maxmind_locale and fires a MaxMind
    # conversion ONLY on a locale CHANGE -- WebUI.post re-posts the page's own
    # (unchanged) locale, so every toggle here is hermetic under the egress block.
    # The save only write_config()s (no reload), so config.xml is the oracle.
    ToggleFlow(
        name="ip_dedup",
        page=IP_PAGE,
        field="enable_dup",
        config_path="installedpackages/pfblockerngipsettings/config/0/enable_dup",
    ),
    ToggleFlow(
        name="ip_cidr_aggregation",
        page=IP_PAGE,
        field="enable_agg",
        config_path="installedpackages/pfblockerngipsettings/config/0/enable_agg",
    ),
    ToggleFlow(
        name="ip_suppression",
        page=IP_PAGE,
        field="suppression",
        config_path="installedpackages/pfblockerngipsettings/config/0/suppression",
        # Adapter-backed unchecked saves use the canonical empty Off token.
        # Registry default 'on': an absent key means the feature is ON.
        absent="on",
    ),
    ToggleFlow(
        name="ip_global_logging",
        page=IP_PAGE,
        field="enable_log",
        config_path="installedpackages/pfblockerngipsettings/config/0/enable_log",
    ),
    ToggleFlow(
        name="ip_database_cc",
        page=IP_PAGE,
        field="database_cc",
        config_path="installedpackages/pfblockerngipsettings/config/0/database_cc",
    ),
    ToggleFlow(
        name="ip_floating_rules",
        page=IP_PAGE,
        field="enable_float",
        config_path="installedpackages/pfblockerngipsettings/config/0/enable_float",
    ),
    ToggleFlow(
        name="ip_killstates",
        page=IP_PAGE,
        field="killstates",
        config_path="installedpackages/pfblockerngipsettings/config/0/killstates",
    ),
    # ---- DNSBL settings (installedpackages/pfblockerngdnsblsettings/config/0) -
    # The DNSBL save validates the sinkhole VIP (pfb_validate_vips, always in manual
    # mode) and the lighttpd ports, so the box MUST have a valid VIP first -- the
    # dnsbl_vip_ready fixture calls helpers.ensure_dnsbl_vip(). The save only
    # write_config()s (no reload), so config.xml is the oracle.
    ToggleFlow(
        name="dnsbl_floating_pass_rule",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_dnsbl_rule",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl_rule",
    ),
    ToggleFlow(
        name="dnsbl_enable",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_dnsbl",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    ToggleFlow(
        name="dnsbl_tld_wildcard",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="tld_wildcard",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/tld_wildcard",
    ),
    ToggleFlow(
        name="dnsbl_hsts_mode",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_hsts",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_hsts",
        # Adapter-backed unchecked saves use the canonical empty Off token.
        # Registry default 'on' since issue #1907: an absent key means the feature is ON.
        absent="on",
    ),
    ToggleFlow(
        name="dnsbl_regex",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_regex",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_regex",
    ),
    ToggleFlow(
        name="dnsbl_noaaaa",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_noaaaa",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_noaaaa",
    ),
    ToggleFlow(
        name="dnsbl_global_bypass",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_gp",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_gp",
    ),
    ToggleFlow(
        name="dnsbl_cache_flush",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_cache_flush",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_cache_flush",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    # issue #3515: pfB-DNS, the experimental DNS proxy (own tab and section, default '' = off).
    ToggleFlow(
        name="pfb_dns",
        page="/pfblockerng/pfblockerng_dns.php",
        field="pfb_dns",
        config_path="installedpackages/pfblockerngdns/config/0/pfb_dns",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    # DNS Reply Logging is edited on DNS General but stored in the DNSBL section (default on).
    ToggleFlow(
        name="pfb_py_reply",
        page="/pfblockerng/pfblockerng_dns_general.php",
        field="pfb_py_reply",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_reply",
        # Registry default 'on': an absent key means the feature is ON.
        absent="on",
    ),
    ToggleFlow(
        name="dnsbl_py_nolog",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_py_nolog",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_nolog",
    ),
    # ADR-08 Confusable sub-toggles (on/off checkboxes). The DNSBL save only
    # write_config()s, so config.xml is the oracle. block_malicious defaults 'on',
    # escalate_suspicious defaults '' -- the flow flips from whatever is stored.
    ToggleFlow(
        name="dnsbl_idn_block_malicious",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_idn_block_malicious",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_idn_block_malicious",
        # Adapter-backed unchecked saves use the canonical empty Off token.
        # Registry default 'on': an absent key means the feature is ON.
        absent="on",
    ),
    ToggleFlow(
        name="dnsbl_idn_escalate_suspicious",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_idn_escalate_suspicious",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_idn_escalate_suspicious",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    # issue #381: opt out of automatic DNSBL NAT-rule creation (default '' = NAT on).
    # The form POST exercises the new save handler; config.xml is the oracle.
    ToggleFlow(
        name="dnsbl_nonat",
        page="/pfblockerng/pfblockerng_dnsbl.php",
        field="pfb_dnsbl_nonat",
        config_path="installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl_nonat",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
    # ---- Reputation settings (installedpackages/pfblockerngreputation/config/0) -
    # issue #1896: enable_dedup ("dMAX") joined the toggle-adapter registry
    # alongside enable_rep/enable_pdup. The Reputation save only write_config()s +
    # pfb_mark_pending_changes() (no reload, no egress), so it is as hermetic as
    # the DNSBL group above; the save re-validates the page's select/multi-select
    # fields (p24_*_var, ccwhite/ccblack, ccexclude/etblock/etmatch), which
    # WebUI.post's re-scraped current-value POST satisfies without an override.
    ToggleFlow(
        name="reputation_dedup",
        page="/pfblockerng/pfblockerng_reputation.php",
        field="enable_dedup",
        config_path="installedpackages/pfblockerngreputation/config/0/enable_dedup",
        # Adapter-backed unchecked saves use the canonical empty Off token.
    ),
)


@pytest.fixture(scope="module")
def dnsbl_vip_ready(smoke_vm: helpers.SmokeVM) -> None:
    """Ensure the DNSBL sinkhole VIP exists so the DNSBL settings save validates.

    The DNSBL save runs ``pfb_validate_vips`` in manual mode on EVERY save (and
    ``is_port`` on the lighttpd ports). Without a valid VIP the save fails with
    an input error and config.xml is never written -- the flow would false-fail.
    ``ensure_dnsbl_vip`` injects the lo0 IP-Alias VIP + the default ports exactly
    as the matrix does (the default ``pfb_dnsvip_auto`` is OFF, so the manual VIP
    is required). Idempotent on the uniqid; module-scoped so it runs once.
    """
    helpers.ensure_dnsbl_vip(smoke_vm)


def _set_and_confirm(webui: WebUI, vm: helpers.SmokeVM, flow: ToggleFlow, target: str) -> None:
    """Drive ``flow``'s form to store ``target`` and assert config.xml landed it.

    ``target`` is ``flow.on`` or ``flow.off``. A checkbox set ON sends
    ``{field: 'on'}``; set OFF sends nothing for that field (a browser omits an
    unchecked box) -- :meth:`WebUI.post` re-posts every OTHER field at its
    current value, so only this flag changes. The oracle then re-reads the
    config node over SSH (effective state), never the POST response body.
    """
    # ON: send the checkbox value flow.on ('on'). OFF: send flow.post_off ('') -- the
    # form had it checked, so scrape_form_fields would otherwise re-submit it as 'on';
    # the empty override models the browser's cleared checkbox, which every handler is
    # designed for. The STORED outcome is asserted against flow.on/flow.off below.
    overrides = {flow.field: flow.on} if target == flow.on else {flow.field: flow.post_off}
    resp = webui.post(flow.page, overrides, timeout=flow.post_timeout)
    # Sanity only: the POST must not bounce to the login form (a dropped session
    # would otherwise read as "no change" against config). NOT the pass oracle.
    assert not looks_like_login_page(resp.text), f"{flow.name}: POST returned the login form (session lost)"
    got = helpers.config_get(vm, flow.config_path)
    assert got == target, (
        f"{flow.name}: config node {flow.config_path} is {got!r} after POSTing target {target!r} "
        f"(effective-state oracle: config.xml, not the HTTP body)"
    )


@pytest.mark.parametrize("flow", FLOWS, ids=lambda f: f.name)
def test_toggle_flow_changes_effective_config(
    flow: ToggleFlow,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """A CSRF-POST form toggle changes the EFFECTIVE config.xml value, both ways.

    True transition (CLAUDE.md): assert the ORIGINAL value, flip it via the form
    and assert the NEW value, then flip it back via the form and assert the
    ORIGINAL again -- so the green proves each POST CAUSED its change (not a
    pre-existing end-state) AND both branches of the toggle are exercised. The
    final restore leaves the box clean for Tier A / the sibling flows on the
    session VM. The oracle is config.xml read over SSH, never the POST response.
    """
    # Capture exact presence/raw state. Effective state resolves absent to the
    # registered default, while an explicit empty token remains Off.
    original_state = helpers.config_get_state(smoke_vm, flow.config_path)
    stored_original = original_state[1]
    original = (
        flow.absent
        if not original_state[0]
        else (flow.off if stored_original.casefold() in {"", "off", "disabled"} else stored_original)
    )
    # The toggle's "other" value -- we drive AWAY from original, then BACK.
    flipped = flow.off if original == flow.on else flow.on

    try:
        # 1) BEFORE-state: assert the original value as the box currently holds it.
        assert original in (flow.on, flow.off), (
            f"{flow.name}: unexpected starting value {original!r} for {flow.config_path} "
            f"(expected {flow.on!r} or {flow.off!r})"
        )
        # 2) Flip via the form; assert config.xml moved to the flipped value.
        _set_and_confirm(webui, smoke_vm, flow, flipped)
        # 3) Flip back via the form; assert config.xml returned to the original
        #    effective state (the reverse transition -- proves the change is the POST's doing).
        _set_and_confirm(webui, smoke_vm, flow, original)
        # A POST cannot recreate an originally absent key; restore exact raw
        # presence after the transition and assert the snapshot is byte-identical.
        helpers.config_restore_state(smoke_vm, flow.config_path, original_state)
        assert helpers.config_get_state(smoke_vm, flow.config_path) == original_state
    finally:
        # Belt-and-suspenders: if an assertion above aborted mid-flip, force the
        # box back to its original value so a failure here can't poison Tier A or
        # the next flow on the session-scoped VM.
        if helpers.config_get_state(smoke_vm, flow.config_path) != original_state:
            helpers.config_restore_state(smoke_vm, flow.config_path, original_state)


def _pin_posted_value(rendered: dict[str, str], flow: ToggleFlow) -> bool:
    """Assert a CHECKED box submits the token its save path accepts; report whether it ran."""
    if flow.field not in rendered:
        return False
    assert rendered[flow.field] == flow.on, (
        f"{flow.name}: the rendered checkbox posts {rendered[flow.field]!r}; the save path "
        f"accepts only {flow.on!r}, so a ticked Save would persist disabled"
    )
    return True


def _software_page_checkbox_roundtrip(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    flow: ToggleFlow,
) -> None:
    """Drive one Software-page checkbox through off/on/off and read config.xml back.

    Shared by the two Software-page flows below: same page, same ``on``/``''``
    token shape, same posted-value pin (issue #2367). The oracle is config.xml
    over SSH; the final restore leaves the exact original raw state.
    """
    original_state = helpers.config_get_state(smoke_vm, flow.config_path)
    original = flow.absent if not original_state[0] else (flow.off if original_state[1] != flow.on else flow.on)
    flipped = flow.off if original == flow.on else flow.on
    try:
        with software_panel_forced(smoke_vm, "on"):
            page = webui.get(flow.page)
            assert "pfb-software-panel" in page.text, "Software panel override must expose reachable POST form"
            rendered = scrape_form_fields(page.text)
            assert (flow.field in rendered) is (original == flow.on)
            # What the RENDERED box posts, not what this test would like it to post: the
            # checkbox carried pfSense's default 'yes' for a release, which the save path
            # rejects, so every Save persisted disabled while a hardcoded 'on' POST here
            # kept passing (issue #2367). A checkbox submits nothing while unchecked, so the
            # pin runs on whichever GET below finds it checked -- and `pinned` makes "never
            # checked, never asserted" a failure instead of a silent pass.
            pinned = _pin_posted_value(rendered, flow)
            _set_and_confirm(webui, smoke_vm, flow, flipped)
            page = webui.get(flow.page)
            assert "pfb-software-panel" in page.text
            rendered = scrape_form_fields(page.text)
            assert (flow.field in rendered) is (flipped == flow.on)
            pinned = _pin_posted_value(rendered, flow) or pinned
            _set_and_confirm(webui, smoke_vm, flow, original)
            page = webui.get(flow.page)
            assert "pfb-software-panel" in page.text
            rendered = scrape_form_fields(page.text)
            assert (flow.field in rendered) is (original == flow.on)
            pinned = _pin_posted_value(rendered, flow) or pinned
            assert pinned, (
                "no GET rendered the checkbox checked, so the posted-value pin never ran "
                "(issue #2367's whole point is the value a checked box submits)"
            )
        helpers.config_restore_state(smoke_vm, flow.config_path, original_state)
        assert helpers.config_get_state(smoke_vm, flow.config_path) == original_state
    finally:
        if helpers.config_get_state(smoke_vm, flow.config_path) != original_state:
            helpers.config_restore_state(smoke_vm, flow.config_path, original_state)


def test_software_page_toggle_post_roundtrip(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Software-page "New version check" checkbox stores ``on``/``''`` tokens."""
    _software_page_checkbox_roundtrip(
        webui,
        smoke_vm,
        ToggleFlow(
            name="software_update_check",
            page="/pfblockerng/pfblockerng_software.php",
            field="pfb_software_check",
            config_path="installedpackages/pfblockerng/config/0/pfb_software_check",
            absent="on",
        ),
    )


def test_software_page_check_now_keeps_the_setting_and_reports_the_check(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """**Check now** stores a changed "New version check", and a failed check is not "Up to date" (issue #4613)."""
    page = "/pfblockerng/pfblockerng_software.php"
    path = "installedpackages/pfblockerng/config/0/pfb_software_check"
    original = helpers.config_get_state(smoke_vm, path)
    try:
        helpers.config_set(smoke_vm, path, "on")
        with software_panel_forced(smoke_vm, "on"):
            resp = webui.post(page, {"pfb_software_check": ""}, submit=("pfb_sw_action", "check"), timeout=180)
            assert not looks_like_login_page(resp.text), "Check now returned the login form (session lost)"
            assert helpers.config_get(smoke_vm, path) == "", "Check now dropped the changed setting"
            status = re.search(r'id="pfb-sw-status">(.*?)</span>\s*(?:</|$)', resp.text, re.DOTALL)
            assert status, "the Software page has no status"
            if "could not read the pfBlockerNG repository catalogue" in resp.text:
                assert "Up to date" not in status.group(1), "a failed check is shown as current"
                assert "pfb-sw-check-failed" in resp.text
    finally:
        helpers.config_restore_state(smoke_vm, path, original)


def test_reply_logging_off_survives_unrelated_dnsbl_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """DNS Reply Logging stored Off on DNS General survives an unrelated DNSBL save and a reload.

    issue #3515: ``dnsbl/pfb_py_reply`` is stored in the DNSBL section but edited on the
    DNS General page, and the DNSBL form no longer posts it. An absent key reads as On (the
    registry default), so a DNSBL save that rebuilt the section without the key would revive
    logging. The oracle is the raw stored token (presence included) and the checkbox a fresh
    GET of DNS General renders; the original state is restored in ``finally``.
    """
    reply = next(flow for flow in FLOWS if flow.name == "pfb_py_reply")
    unrelated = next(flow for flow in FLOWS if flow.name == "dnsbl_tld_wildcard")
    reply_original = helpers.config_get_state(smoke_vm, reply.config_path)
    unrelated_original = helpers.config_get_state(smoke_vm, unrelated.config_path)
    try:
        # UI save 1: Off on DNS General (_set_and_confirm asserts the stored value).
        _set_and_confirm(webui, smoke_vm, reply, reply.off)
        # UI save 2: an unrelated DNSBL field, flipped away from its stored value.
        unrelated_now = helpers.config_get(smoke_vm, unrelated.config_path)
        unrelated_target = unrelated.off if unrelated_now == unrelated.on else unrelated.on
        _set_and_confirm(webui, smoke_vm, unrelated, unrelated_target)
        # Raw presence and token: a dropped key reads as On, so only (True, '') proves Off persisted.
        assert helpers.config_get_state(smoke_vm, reply.config_path) == (True, reply.off), (
            "the unrelated DNSBL save changed the stored DNS Reply Logging preference"
        )
        # Reload: the stored Off must render an unchecked box on DNS General.
        page = webui.get(reply.page)
        assert not looks_like_login_page(page.text), "DNS General GET returned the login form (session lost)"
        assert "Resolver addresses" in page.text, "DNS General did not render its settings section"
        assert reply.field not in scrape_form_fields(page.text), (
            "DNS General renders DNS Reply Logging checked after the stored Off"
        )
    finally:
        helpers.config_restore_state(smoke_vm, reply.config_path, reply_original)
        helpers.config_restore_state(smoke_vm, unrelated.config_path, unrelated_original)


# --------------------------------------------------------------------------- #
# VALIDATOR / SELECT-COERCION FLOWS (Batch 1)
#
# Beyond the on/off toggles above, each settings page validates or coerces
# scalar/textarea/select fields. These tests follow the SAME transition rule as
# the toggle test (assert BEFORE, drive VALID, assert stored, drive BOGUS, assert
# the reject outcome, restore the original) but exercise the non-checkbox save
# arms. The oracle is always config.xml over SSH, never the HTTP body.
#
# Two distinct reject behaviours coexist in the save handlers (load-bearing for
# the assertions):
#
#   * HARD-ABORT validators -- a bad value appends to $input_errors and the
#     `if (!$input_errors)` guard skips the ENTIRE config_set_path/write_config
#     block, so config.xml is UNCHANGED (the bad POST does NOT coerce to a
#     default; it simply does not persist). Covered by `_assert_reject_unchanged`.
#   * SOFT-COERCE selects -- a value that is an array or not a key of its
#     options_* whitelist is silently replaced with that field's DEFAULT and the
#     save SUCCEEDS, so config holds the DEFAULT (not the bogus value, not the
#     prior value). Covered by `_assert_reject_coerces_to`.
#
# Every flow here is HERMETIC: each save only write_config()s (the General page
# also runs sync_package_pfblockerng(), slow but no egress); none triggers a feed
# download / MaxMind conversion (no test OVERRIDES maxmind_locale, so WebUI.post
# re-posts the unchanged locale and no ugc conversion fires). The non-hermetic
# maxmind_locale change case is EXCLUDED from this batch.
# --------------------------------------------------------------------------- #

# Generous POST timeout matching the General save's sync_package_pfblockerng() pass.
SAVE_TIMEOUT = 300.0


def _post_and_get(
    webui: WebUI,
    vm: helpers.SmokeVM,
    page: str,
    overrides: dict[str, str],
    config_path: str,
) -> str:
    """POST ``overrides`` to ``page``'s form and return the EFFECTIVE config value.

    One browser-faithful CSRF round-trip (WebUI.post re-GETs the form, re-scrapes
    its current fields + the fresh ``__csrf_magic`` token, applies ``overrides``,
    POSTs back), with a login-bounce sanity check, then reads ``config_path`` over
    SSH as the oracle.
    """
    resp = webui.post(page, overrides, timeout=SAVE_TIMEOUT)
    assert not looks_like_login_page(resp.text), (
        f"POST to {page} returned the login form (session lost) -- not a real save result"
    )
    return helpers.config_get(vm, config_path)


# --------------------------------------------------------------------------- #
# DNSBL settings — the ADR-08 "IDN Blocking" selector (a 3-value select, not the
# on/off ToggleFlow shape, so it round-trips here explicitly).
# --------------------------------------------------------------------------- #


def test_dnsbl_idn_mode_select_round_trips_all_modes(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """The 'IDN Blocking' select (``pfb_idn``) round-trips all three modes via config.xml.

    Off (``'off'``) / Confusable (``'confusable'``) / Always (``'on'``) are the form options
    (ADR-08 reuses the legacy ``'on'`` token to back the "Always"/block-all-IDN mode, so it
    round-trips with no migration); storage canonicalises Off to ``''`` while preserving
    Confusable and Always. The 4.0.0-alpha ``'all'`` token no longer
    exists. Drives EACH mode and asserts the effective config node (branch coverage: every
    selectable value, not just one), restoring the original at the end. The DNSBL save only
    write_config()s (config.xml is the oracle) and needs the sinkhole VIP -- supplied by
    ``dnsbl_vip_ready``.
    """
    page = "/pfblockerng/pfblockerng_dnsbl.php"
    cfg = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_idn"
    original_state = helpers.config_get_state(smoke_vm, cfg)
    try:
        for posted, expected in (("confusable", "confusable"), ("on", "on"), ("off", "")):
            got = _post_and_get(webui, smoke_vm, page, {"pfb_idn": posted}, cfg)
            assert got == expected, f"pfb_idn select: POSTing {posted!r} stored {got!r} (expected {expected!r})"
    finally:
        helpers.config_restore_state(smoke_vm, cfg, original_state)


def test_dnsbl_top1m_token_masked_field_persists_and_is_never_echoed(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """The masked ``top1m_token`` field (ADR-59 P5) persists via config.xml -- the
    HTTP body is never proof of a save (ADR §1 fact 3) -- and is a WRITE-ONLY field
    with a "blank preserves" contract distinct from every ToggleFlow above:

    * a real-looking token POSTed is stored verbatim in config.xml (transition 1);
    * the very next GET's raw HTML never echoes it back (masked, write-only);
    * a BLANK top1m_token POSTed afterwards -- simulating an ordinary settings save
      that didn't touch this field, since the form always renders it blank -- must
      PRESERVE the already-stored token rather than clearing it (transition 2, the
      safe-on-missing-token contract: a user saving unrelated settings must never
      silently wipe their Cloudflare Radar token).

    The web form cannot blank/clear this field by design, so the original value is
    restored directly via the config API in `finally` (mirrors the `pfSsh.php`
    restore idiom already used by ``test_alerts_render_verify.py``), leaving the
    box clean for the other flows on this session-scoped VM.
    """
    page = "/pfblockerng/pfblockerng_dnsbl.php"
    cfg = "installedpackages/pfblockerngdnsblsettings/config/0/top1m_token"
    token = "cf-test-token.ABC123~_+/=-9"
    original = helpers.config_get(smoke_vm, cfg)
    try:
        # WHEN: a real-looking token is posted -- THEN: it persists verbatim.
        got = _post_and_get(webui, smoke_vm, page, {"top1m_token": token}, cfg)
        assert got == token, f"top1m_token should persist the posted value, got {got!r}"

        # THEN: the very next GET never echoes it back in the raw HTML (write-only).
        resp = webui.get(page)
        assert token not in resp.text, "top1m_token must never be echoed back on GET (write-only masked field)"

        # WHEN: a blank top1m_token rides a save (the form always renders this field
        # blank, so this is what EVERY unrelated settings save actually posts).
        got_after_blank = _post_and_get(webui, smoke_vm, page, {"top1m_token": ""}, cfg)
        # THEN: unchanged -- a blank submit must never clear an already-stored token.
        assert got_after_blank == token, (
            f"a blank top1m_token POST must preserve the existing stored token, got {got_after_blank!r}"
        )
    finally:
        # Restore directly via the config API -- the web form cannot blank this field
        # by design (proven above), so a normal POST can't be used for cleanup.
        restore = helpers.php_eval(
            smoke_vm,
            f"config_set_path({helpers._php_str(cfg)}, {helpers._php_str(original)});\n"
            "write_config('ADR-59 P5 smoke: restore top1m_token');\necho 'OK';",
        )
        assert "OK" in restore.stdout, f"failed to restore top1m_token: {restore.stdout!r}"


MAXMIND_KEY_CFG = "installedpackages/pfblockerngipsettings/config/0/maxmind_key"


def test_ip_maxmind_key_masked_field_persists_and_is_never_echoed(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The masked ``maxmind_key`` field (issue #924) persists via config.xml -- the
    HTTP body is never proof of a save (ADR §1 fact 3) -- and is a WRITE-ONLY field
    with the same "blank preserves" contract as ``top1m_token`` (ADR-59 P5) above,
    mirrored here for the MaxMind GeoIP license key on the IP-settings page.

    Scenario: masked/write-only maxmind_key on the IP-settings page (issue #924).
      Background: pfBlockerNG deployed; webConfigurator authenticated.

    Given an inert MaxMind license key is already stored (seeded directly via the
      config API -- the BEFORE state, independent of the save path under test),
    When the IP page is fetched, Then the raw HTML never echoes the stored key
      (write-only, masked field);
    When a BLANK maxmind_key rides a save (the form always renders this field
      blank, so this is what EVERY unrelated IP-settings save actually posts),
      Then the stored key is PRESERVED -- this is the red->green core of #924:
      pre-change, the save unconditionally wrote
      ``pfb_filter($_POST['maxmind_key'], PFB_FILTER_WORD, 'ip') ?: ''``, so a
      blank POST cleared the key (this assertion FAILS on that code); post-change,
      the blank-keeps guard skips the assignment entirely (this assertion PASSES);
    When a NEW inert key is posted, Then it REPLACES the stored key (branch
      coverage: a non-empty submission still writes through);
    When a non-word BOGUS key is posted, Then the WHOLE save aborts and the stored
      key is UNCHANGED (the shared ``PFB_FILTER_WORD`` reject branch also covered
      for maxmind_account/asn_token in test_ip_word_filter_field_valid_and_reject_
      unchanged -- maxmind_key keeps that reject behaviour, only its BLANK handling
      differs, so it is asserted here instead of in that shared parametrization).

    The web form cannot blank/clear this field by design (proven above), so the
    original value is restored directly via the config API in `finally` (mirrors
    the `pfSsh.php` restore idiom already used for top1m_token), leaving the box
    clean for the other flows on this session-scoped VM.
    """
    page = IP_PAGE
    cfg = MAXMIND_KEY_CFG
    seed_token = "PFBTESTKEY000001"
    new_token = "PFBTESTKEY000002"
    original = helpers.config_get(smoke_vm, cfg)
    try:
        # GIVEN: an inert key is already stored -- seeded directly (not via the form
        # under test), so the BEFORE state is established independently.
        seed = helpers.php_eval(
            smoke_vm,
            f"config_set_path({helpers._php_str(cfg)}, {helpers._php_str(seed_token)});\n"
            "write_config('#924 smoke: seed maxmind_key');\necho 'OK';",
        )
        assert "OK" in seed.stdout, f"failed to seed maxmind_key: {seed.stdout!r}"
        assert helpers.config_get(smoke_vm, cfg) == seed_token, "seed did not take before the GET/POST assertions"

        # THEN: a GET never echoes the stored key in the raw HTML (write-only, masked).
        # Guard against a false pass first: a redirect/login/error page also lacks the
        # token, so prove this is the real IP page (200 + the maxmind_key field present)
        # before trusting the absence check below.
        resp = webui.get(page)
        assert resp.status_code == 200, f"GET {page} -> HTTP {resp.status_code} (expected 200)"
        assert 'name="maxmind_key"' in resp.text, (
            f"{page} did not render the maxmind_key field -- not the expected IP page "
            f"(redirect/login/error?), which would make the never-leak check vacuous"
        )
        assert seed_token not in resp.text, (
            f"maxmind_key must never be echoed back on GET (write-only masked field) -- "
            f"searched for {seed_token!r} in the {page} response body"
        )

        # WHEN: a blank maxmind_key rides a save. THEN: unchanged (the red->green core).
        got_after_blank = _post_and_get(webui, smoke_vm, page, {"maxmind_key": ""}, cfg)
        assert got_after_blank == seed_token, (
            f"a blank maxmind_key POST must preserve the existing stored key: "
            f"expected {seed_token!r}, got {got_after_blank!r}"
        )

        # WHEN: a NEW key is posted. THEN: it replaces the stored key.
        got_after_new = _post_and_get(webui, smoke_vm, page, {"maxmind_key": new_token}, cfg)
        assert got_after_new == new_token, (
            f"maxmind_key should persist a new posted value: expected {new_token!r}, got {got_after_new!r}"
        )

        # WHEN: a non-word BOGUS key is posted. THEN: the whole save aborts -- config
        # UNCHANGED at new_token (not the bogus value, not blanked). Same
        # PFB_FILTER_WORD reject branch as maxmind_account/asn_token, unaffected by
        # this fix (only the blank-handling above changed).
        got_after_bogus = _post_and_get(webui, smoke_vm, page, {"maxmind_key": "bad/key"}, cfg)
        assert got_after_bogus == new_token, (
            f"a non-word maxmind_key must abort the save, leaving config unchanged: "
            f"expected {new_token!r}, got {got_after_bogus!r}"
        )
    finally:
        # Restore directly via the config API -- the web form cannot blank this field
        # by design (proven above), so a normal POST can't be used for cleanup.
        restore = helpers.php_eval(
            smoke_vm,
            f"config_set_path({helpers._php_str(cfg)}, {helpers._php_str(original)});\n"
            "write_config('#924 smoke: restore maxmind_key');\necho 'OK';",
        )
        assert "OK" in restore.stdout, f"failed to restore maxmind_key: {restore.stdout!r}"


ASN_TOKEN_CFG = "installedpackages/pfblockerngipsettings/config/0/asn_token"
AUTORULE_SUFFIX_CFG = "installedpackages/pfblockerngipsettings/config/0/autorule_suffix"


def test_ip_asn_token_blank_preserves_new_value_replaces_and_bogus_rejects(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """ASN token blank Save succeeds and preserves; valid replaces; bogus aborts."""
    seed_token = "PFBASNTESTTOKEN0001"
    new_token = "PFBASNTESTTOKEN0002"
    original_token = helpers.config_get_state(smoke_vm, ASN_TOKEN_CFG)
    original_suffix = helpers.config_get_state(smoke_vm, AUTORULE_SUFFIX_CFG)
    sentinel_suffix = "standard" if original_suffix[1] != "standard" else "autorule"
    try:
        helpers.config_set(smoke_vm, ASN_TOKEN_CFG, seed_token)
        assert helpers.config_get(smoke_vm, ASN_TOKEN_CFG) == seed_token, (
            "seed did not take before ASN token save assertions"
        )

        blank = webui.post(
            IP_PAGE,
            {"asn_token": "", "autorule_suffix": sentinel_suffix},
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(blank.text), "blank ASN token Save lost its authenticated session"
        assert helpers.config_get(smoke_vm, ASN_TOKEN_CFG) == seed_token, (
            "a blank asn_token POST must preserve the existing token"
        )
        assert helpers.config_get(smoke_vm, AUTORULE_SUFFIX_CFG) == sentinel_suffix, (
            "blank asn_token must not abort the rest of the IP settings Save"
        )

        got_after_new = _post_and_get(webui, smoke_vm, IP_PAGE, {"asn_token": new_token}, ASN_TOKEN_CFG)
        assert got_after_new == new_token, (
            f"asn_token should persist a new posted value: expected {new_token!r}, got {got_after_new!r}"
        )

        got_after_bogus = _post_and_get(webui, smoke_vm, IP_PAGE, {"asn_token": "bad/token"}, ASN_TOKEN_CFG)
        assert got_after_bogus == new_token, (
            f"a non-word asn_token must abort the save: expected {new_token!r}, got {got_after_bogus!r}"
        )
    finally:
        helpers.config_restore_state(smoke_vm, AUTORULE_SUFFIX_CFG, original_suffix)
        helpers.config_restore_state(smoke_vm, ASN_TOKEN_CFG, original_token)


# --------------------------------------------------------------------------- #
# General settings (installedpackages/pfblockerng/config/0)
# --------------------------------------------------------------------------- #


def test_general_schedule_valid_save_and_invalid_visible_reject(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """General schedule persists valid W/H/M and visibly rejects an invalid minute."""
    vm = smoke_vm
    base = "installedpackages/pfblockerng/config/0"
    paths = {
        name: f"{base}/{name}"
        for name in ("pfb_scheduled_feed_updates", "pfb_schedule_weekday", "pfb_schedule_hour", "pfb_schedule_minute")
    }
    original = {name: helpers.config_get_state(vm, path) for name, path in paths.items()}
    try:
        valid = {
            "pfb_scheduled_feed_updates": "on",
            "pfb_schedule_weekday": "2",
            "pfb_schedule_hour": "5",
            "pfb_schedule_minute": "45",
        }
        resp = webui.post(GENERAL_PAGE, valid, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp.text)
        for name, value in valid.items():
            assert helpers.config_get(vm, paths[name]) == value

        before_invalid = helpers.config_get(vm, paths["pfb_schedule_minute"])
        rejected = webui.post(GENERAL_PAGE, {"pfb_schedule_minute": "5"}, timeout=SAVE_TIMEOUT)
        assert "Schedule minute is invalid" in rejected.text
        assert helpers.config_get(vm, paths["pfb_schedule_minute"]) == before_invalid
    finally:
        for name, state in original.items():
            helpers.config_restore_state(vm, paths[name], state)


def test_general_log_max_select_coerces_bogus_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A ``log_max_*`` select takes a valid key, coerces a bogus value to default 20000.

    Representative ``log_max_log`` (pfBlockerNG General log, max lines). Save loop:
    ``strpos('log_max_', …)`` validates against ``$options_log_types`` (keys
    100,1000,2000,4000,6000,8000,10000,20000,40000,…,'nolimit'). Valid '40000' is a
    key -> stored verbatim (truthy, distinct from the 20000 default); bogus '12345'
    is not a key -> coerced to default 20000, save SUCCEEDS. Same coercion path
    covers all ten log_max_* fields.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerng/config/0/log_max_log"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "40000", f"log_max_log already '40000' before the valid POST (original={original!r})"
        assert _post_and_confirm_general(webui, vm, {"log_max_log": "40000"}, cfg) == "40000"
        assert _post_and_confirm_general(webui, vm, {"log_max_log": original or "20000"}, cfg) == (original or "20000")
        got = _post_and_confirm_general(webui, vm, {"log_max_log": "12345"}, cfg)
        assert got == "20000", f"bogus log_max_log should coerce to default 20000, got {got!r}"
    finally:
        webui.post(GENERAL_PAGE, {"log_max_log": original or "20000"}, timeout=SAVE_TIMEOUT)


def test_general_skipfeed_bogus_scalar_resets_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``skipfeed`` keeps a valid key and resets a non-key value to the default 0.

    The select-RESET negative exercising the is_array()/!array_key_exists arms.
    Save loop: ``if (is_array($_POST[$s_option])) $_POST[$s_option] = $s_default;``
    AND an ``elseif (!array_key_exists(...))`` that also coerces to the default 0.
    The valid scalar probe is a key of ``$options_skipfeed`` (0..6) and differs
    from the stored value.

    HARNESS CAVEAT: ``WebUI.post`` overrides a single scalar field (dict[str,str]);
    it cannot emit the array-bracket form (``skipfeed[]=x``) that PHP parses as an
    array, so the is_array arm cannot be hit through this client. We therefore use
    the equivalent bogus SCALAR '99' (not a key 0..6), which hits the
    ``!array_key_exists`` arm and also coerces to the default 0 -- same observable
    reset to 0 (NOT '99'). The valid probe differs from the stored value and is
    nonzero because the default 0 is falsy via the trailing ``?:0``.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerng/config/0/skipfeed"
    original = helpers.config_get(vm, cfg)
    valid = "2" if original == "3" else "3"
    try:
        assert _post_and_confirm_general(webui, vm, {"skipfeed": valid}, cfg) == valid
        # Restore (the default 0 is the safe baseline; original may be '' on a fresh box).
        _post_and_confirm_general(webui, vm, {"skipfeed": original or "0"}, cfg)
        # BOGUS scalar '99' is not a key -> coerced to the default 0.
        got = _post_and_confirm_general(webui, vm, {"skipfeed": "99"}, cfg)
        assert got == "0", f"bogus skipfeed should reset to default 0, got {got!r}"
    finally:
        webui.post(GENERAL_PAGE, {"skipfeed": original or "0"}, timeout=SAVE_TIMEOUT)


MARGIN_CFG = "installedpackages/pfblockerng/config/0/pfb_log_trim_margin_pct"


@pytest.fixture
def margin_pct_original(webui: WebUI, smoke_vm: helpers.SmokeVM) -> Iterator[str]:
    """Yield ``pfb_log_trim_margin_pct``'s pre-test value, then restore it and PROVE it took.

    A silent restore is the order-dependency trap: a save that quietly fails leaks a stale
    margin (say 999999999) into whatever runs next, and the leak surfaces as an unrelated
    test's mystery failure. The post-yield re-read fails HERE instead, naming both values.
    """
    original = helpers.config_get(smoke_vm, MARGIN_CFG) or "0"
    yield original
    webui.post(GENERAL_PAGE, {"pfb_log_trim_margin_pct": original}, timeout=SAVE_TIMEOUT)
    restored = helpers.config_get(smoke_vm, MARGIN_CFG) or "0"
    assert restored == original, (
        f"pfb_log_trim_margin_pct restore did not take: expected {original!r}, got {restored!r} "
        f"-- a sibling test would inherit the stale value"
    )


def test_general_log_trim_margin_pct_valid_and_bogus_coerces_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    margin_pct_original: str,
) -> None:
    """issue #1109: ``pfb_log_trim_margin_pct`` persists a valid percent, coerces garbage to 0.

    Save loop mirrors ``log_max_days_*``'s ``is_array()``/``!ctype_digit`` guard (a plain
    number input, not a select -- no ``array_key_exists``). BEFORE: the registered default
    is '0' on config/0, asserted first (transition-test rule). VALID '50' stores verbatim,
    restored (asserted), THEN bogus 'abc' fails ``ctype_digit`` -> coerced to default '0'
    (the save still SUCCEEDS -- soft coerce, not an abort).
    """
    vm = smoke_vm
    assert margin_pct_original == "0", (
        f"pfb_log_trim_margin_pct already non-default before the save (original={margin_pct_original!r})"
    )
    assert _post_and_confirm_general(webui, vm, {"pfb_log_trim_margin_pct": "50"}, MARGIN_CFG) == "50"
    assert (
        _post_and_confirm_general(webui, vm, {"pfb_log_trim_margin_pct": margin_pct_original}, MARGIN_CFG)
        == margin_pct_original
    )
    got = _post_and_confirm_general(webui, vm, {"pfb_log_trim_margin_pct": "abc"}, MARGIN_CFG)
    assert got == "0", f"bogus pfb_log_trim_margin_pct should coerce to default 0, got {got!r}"


@pytest.mark.parametrize("bogus", ["-5", "1.5", "  50 ", ""])
def test_general_log_trim_margin_pct_hostile_digit_guard_coerces_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    margin_pct_original: str,  # noqa: ARG001 -- restore-and-prove fixture
    bogus: str,
) -> None:
    """issue #1109: every ``ctype_digit``-rejected shape (sign, decimal, padding, empty)
    coerces to the default '0' -- same guard, same outcome as the 'abc' case above.
    """
    got = _post_and_confirm_general(webui, smoke_vm, {"pfb_log_trim_margin_pct": bogus}, MARGIN_CFG)
    assert got == "0", f"bogus pfb_log_trim_margin_pct={bogus!r} should coerce to default 0, got {got!r}"


def test_general_log_trim_margin_pct_oversized_value_is_canonicalized_on_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    margin_pct_original: str,  # noqa: ARG001 -- restore-and-prove fixture
) -> None:
    """issue #1109: an out-of-range margin is clamped when SAVED, not just when read.

    Storing it raw would leave config.xml claiming 999999999 while the runtime parser
    clamps to 1000 -- and the field would re-render the raw value, so the page shows a
    number the system does not actually use. The save canonicalizes through the same
    ``pfb_log_trim_margin_pct()`` parser the backend reads with, so the stored value IS
    the effective value.
    """
    got = _post_and_confirm_general(webui, smoke_vm, {"pfb_log_trim_margin_pct": "999999999"}, MARGIN_CFG)
    assert got == "1000", f"an oversized margin must be clamped to the 1000 bound on save, got {got!r}"


NESTED_TIMEOUT_CFG = "installedpackages/pfblockerng/config/0/pfb_reentry_timeout"


@pytest.fixture
def nested_timeout_original(smoke_vm: helpers.SmokeVM) -> Iterator[str]:
    """Yield the effective pre-test timeout, then restore exact presence and raw value."""
    original_state = helpers.config_get_state(smoke_vm, NESTED_TIMEOUT_CFG)
    original = original_state[1] if original_state[0] and original_state[1] else "1800"
    try:
        yield original
    finally:
        helpers.config_restore_state(smoke_vm, NESTED_TIMEOUT_CFG, original_state)
        restored = helpers.config_get_state(smoke_vm, NESTED_TIMEOUT_CFG)
        assert restored == original_state, (
            f"pfb_reentry_timeout restore did not take: expected {original_state!r}, got {restored!r} "
            f"-- a sibling test would inherit the stale budget"
        )


def test_general_nested_pass_timeout_accepted_bounds_persist(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    nested_timeout_original: str,
) -> None:
    """issue #2851: both accepted bounds persist verbatim through the GUI save.

    BEFORE: the registered default '1800' (asserted first -- transition-test rule). Then the
    owner-ruled minimum 60 and maximum 7200 each store verbatim, and the default restores.
    """
    vm = smoke_vm
    assert nested_timeout_original == "1800", (
        f"pfb_reentry_timeout already non-default before the save (original={nested_timeout_original!r})"
    )
    assert _post_and_confirm_general(webui, vm, {"pfb_reentry_timeout": "60"}, NESTED_TIMEOUT_CFG) == "60"
    assert _post_and_confirm_general(webui, vm, {"pfb_reentry_timeout": "7200"}, NESTED_TIMEOUT_CFG) == "7200"
    assert (
        _post_and_confirm_general(webui, vm, {"pfb_reentry_timeout": nested_timeout_original}, NESTED_TIMEOUT_CFG)
        == nested_timeout_original
    )


@pytest.mark.parametrize("bogus", ["", "abc", "1.5", "-5", "0", "59", "7201", "99999999999999999999", "  900 "])
def test_general_nested_pass_timeout_degraded_value_canonicalizes_to_the_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    nested_timeout_original: str,  # noqa: ARG001 -- restore-and-prove fixture
    bogus: str,
) -> None:
    """issue #2851: no submitted value can weaken the nested-pass bound.

    Every shape outside the accepted 60..7200 window -- empty, non-numeric, decimal,
    negative, zero, below-minimum, above-maximum, 64-bit overflow, padded -- is
    canonicalized on SAVE to the finite 1800-second default, so config.xml never claims a
    budget the two seams would not actually use, and the field never re-renders one.
    """
    got = _post_and_confirm_general(webui, smoke_vm, {"pfb_reentry_timeout": bogus}, NESTED_TIMEOUT_CFG)
    assert got == "1800", f"degraded pfb_reentry_timeout={bogus!r} must canonicalize to 1800, got {got!r}"


def test_general_log_trim_margin_pct_save_preserves_log_max_days_sibling(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    margin_pct_original: str,  # noqa: ARG001 -- restore-and-prove fixture
) -> None:
    """The margin save must not disturb a sibling ``log_max_days_*`` value in the same POST
    (persist-loop ordering, #1109), and raises no new ``php_error.log`` line across the POST.
    """
    vm = smoke_vm
    days_cfg = "installedpackages/pfblockerng/config/0/log_max_days_log"
    days_original = helpers.config_get(vm, days_cfg) or "0"
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()
    try:
        resp = webui.post(
            GENERAL_PAGE,
            {"pfb_log_trim_margin_pct": "25", "log_max_days_log": "7"},
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "POST to General page bounced to the login form"
        assert helpers.config_get(vm, MARGIN_CFG) == "25"
        assert helpers.config_get(vm, days_cfg) == "7", "log_max_days_log sibling was disturbed by the margin save"
        guard.assert_no_growth()
    finally:
        webui.post(GENERAL_PAGE, {"log_max_days_log": days_original}, timeout=SAVE_TIMEOUT)
        days_restored = helpers.config_get(vm, days_cfg) or "0"
        assert days_restored == days_original, (
            f"log_max_days_log restore did not take: expected {days_original!r}, got {days_restored!r}"
        )


def _post_and_confirm_general(
    webui: WebUI,
    vm: helpers.SmokeVM,
    overrides: dict[str, str],
    config_path: str,
) -> str:
    """:func:`_post_and_get` for the General page (its own slow sync save)."""
    return _post_and_get(webui, vm, GENERAL_PAGE, overrides, config_path)


# --------------------------------------------------------------------------- #
# IP settings (installedpackages/pfblockerngipsettings/config/0)
#
# Two reject behaviours on this page: HARD-ABORT validators (ip_placeholder,
# maxmind_account, maxmind_key, asn_token, v4suppression) leave config UNCHANGED;
# the SOFT-COERCE select (asn_reporting) coerces to its default. The interface
# multiselects are unvalidated (implode comma-join). No test overrides
# maxmind_locale, so the ugc conversion never fires -- every flow is hermetic.
#
# maxmind_key and asn_token are masked/write-only HARD-ABORT fields: blank means
# "keep the stored credential", while a non-word value aborts the whole save.
# Their dedicated tests above cover valid replacement, blank preservation, and
# rejection. maxmind_account retains the ordinary blank-clears word-field contract.
# --------------------------------------------------------------------------- #

IP_PLACEHOLDER_CFG = "installedpackages/pfblockerngipsettings/config/0/ip_placeholder"


def test_ip_placeholder_valid_isolated_ipv4_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``ip_placeholder`` stores a valid isolated IPv4; a bogus value aborts the save.

    Save validates the POSTed value directly: ``is_ipaddrv4`` then
    ``where_is_ipaddr_configured(..., '')`` must return EMPTY (IP not configured on
    any iface). 127.1.7.8 is loopback-range, isolated -> passes both (pure config
    check, NO egress) and is written verbatim. A bogus '999.999.999.999' fails
    ``is_ipaddrv4`` -> ``$input_errors`` -> the ENTIRE save aborts at
    ``if (!$input_errors)`` -> config.xml is UNCHANGED (NOT coerced to the
    127.1.7.7 default -- that default applies only on the empty-config READ path).

    KEEP a valid placeholder in config afterward: the ip_global_logging toggle and
    every other IP save re-validate ip_placeholder, so a missing/invalid value
    would abort sibling flows. Restore to the captured original (a valid IP).
    """
    vm = smoke_vm
    cfg = IP_PLACEHOLDER_CFG
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "127.1.7.8", f"ip_placeholder already 127.1.7.8 before the valid POST ({original!r})"
        # VALID isolated loopback IPv4 -> stored verbatim.
        assert _post_and_get(webui, vm, IP_PAGE, {"ip_placeholder": "127.1.7.8"}, cfg) == "127.1.7.8"
        # Restore the original valid placeholder (fall back to the page default).
        restore = original or "127.1.7.7"
        assert _post_and_get(webui, vm, IP_PAGE, {"ip_placeholder": restore}, cfg) == restore
        # REJECT: a bogus IP aborts the whole save -> config UNCHANGED (stays `restore`).
        got = _post_and_get(webui, vm, IP_PAGE, {"ip_placeholder": "999.999.999.999"}, cfg)
        assert got == restore, f"bogus ip_placeholder must leave config unchanged at {restore!r}, got {got!r}"
    finally:
        webui.post(IP_PAGE, {"ip_placeholder": original or "127.1.7.7"}, timeout=SAVE_TIMEOUT)


def test_ip_maxmind_account_valid_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """MaxMind account stores a clean word; a non-word value aborts the save."""
    field = "maxmind_account"
    valid = "Test_123"
    bogus = "bad-chars!"
    cfg = f"installedpackages/pfblockerngipsettings/config/0/{field}"
    original = helpers.config_get(smoke_vm, cfg)
    try:
        assert original != valid, f"{field} already {valid!r} before the valid POST"
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {field: valid}, cfg) == valid
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {field: original}, cfg) == original
        got = _post_and_get(webui, smoke_vm, IP_PAGE, {field: bogus}, cfg)
        assert got == original, f"bogus {field} must leave config unchanged at {original!r}, got {got!r}"
    finally:
        webui.post(IP_PAGE, {field: original}, timeout=SAVE_TIMEOUT)


def test_ip_v4suppression_mask_validation_base64_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``v4suppression`` accepts v4 masks /8-/32 (ADR-53 P4); out-of-range masks abort.

    Textarea, one subnet per line. Validation (``pfb_validate_suppression_line()``,
    ADR-53 P4): per non-comment line, the mask must fall in [/8, /32] AND
    ``is_subnetv4`` must pass; either failure -> ``$input_errors`` -> the WHOLE save
    aborts -> config UNCHANGED. STORAGE IS BASE64 (``base64_encode`` on save,
    ``base64_decode`` on read), so the oracle compares config_get against base64 of
    the expected textarea content. A valid '10.20.30.0/24' stores
    base64('10.20.30.0/24'); a '/16' ('10.20.0.0/16') is now ALSO valid -- Phase 3's
    iprange --except engine swap made suppression mask-agnostic, so Phase 4 lifted
    the UI ceiling from /24 to /8, wider than the old /32-or-/24-only rule -- and
    stores base64 of its own textarea; a '/7' ('10.20.0.0/7') is below the /8 floor
    -> rejected -> config unchanged. An empty textarea stores base64('') = '' so
    clearing/restoring to empty is clean. NO egress, NO reload.
    """
    import base64

    vm = smoke_vm
    cfg = "installedpackages/pfblockerngipsettings/config/0/v4suppression"
    valid_text = "10.20.30.0/24"
    valid_b64 = base64.b64encode(valid_text.encode()).decode()
    original = helpers.config_get(vm, cfg)
    try:
        assert original != valid_b64, f"v4suppression already holds {valid_text!r} (base64) before the valid POST"
        # VALID /24 (the legacy-accepted shape) -> base64 of the textarea is stored.
        assert _post_and_get(webui, vm, IP_PAGE, {"v4suppression": valid_text}, cfg) == valid_b64
        # VALID /16 -- NEW in ADR-53 P4: the widened /8-/32 range now accepts a
        # containing-block mask that the pre-Phase-4 /32-or-/24-only rule rejected.
        wide_text = "10.20.0.0/16"
        wide_b64 = base64.b64encode(wide_text.encode()).decode()
        assert _post_and_get(webui, vm, IP_PAGE, {"v4suppression": wide_text}, cfg) == wide_b64
        # Restore: an empty textarea stores base64('') = '' (clean clear).
        got_clear = _post_and_get(webui, vm, IP_PAGE, {"v4suppression": ""}, cfg)
        assert got_clear == "", f"clearing v4suppression should store '' (base64 of empty), got {got_clear!r}"
        # REJECT: a /7 is below the /8 floor -> aborts the whole save -> config UNCHANGED (stays '').
        got = _post_and_get(webui, vm, IP_PAGE, {"v4suppression": "10.20.0.0/7"}, cfg)
        assert got == "", f"below-floor /7 mask must leave v4suppression unchanged at '', got {got!r}"
    finally:
        # Restore whatever was there originally (re-encode if it was a plain capture
        # -- config_get returns the stored base64 verbatim, so re-post that decoded).
        restore = ""
        if original:
            try:
                restore = base64.b64decode(original).decode()
            except Exception:
                restore = ""
        webui.post(IP_PAGE, {"v4suppression": restore}, timeout=SAVE_TIMEOUT)


def test_ip_v6suppression_mask_validation_base64_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``v6suppression`` accepts v6 masks /32-/128 (ADR-53 P6); out-of-range masks abort.

    Textarea, one subnet per line -- the v6 sibling of v4suppression's Tier B just
    above (this is the multi-step save->persist flow ADR-53 requires for the NEW v6
    textarea -- CLAUDE.md's "front-end changes require Tier B" for a new field).
    Validation (``pfb_validate_suppression_line()``, family='ipv6', ADR-53 P6): per
    non-comment line, the mask must fall in [/32, /128] AND ``is_subnetv6`` must
    pass; either failure -> ``$input_errors`` -> the WHOLE save aborts -> config
    UNCHANGED. STORAGE IS BASE64, so the oracle compares config_get against base64
    of the expected textarea content. A valid host mask '2001:db8::1/128' stores
    base64('2001:db8::1/128'); a containing '2001:db8::/64' is ALSO valid (any mask
    in the accepted range, not just /128) and stores base64 of its own textarea; a
    '2001:db8::/31' is below the /32 floor -> rejected -> config unchanged. An empty
    textarea stores base64('') = '' so clearing/restoring to empty is clean. NO
    egress, NO reload.
    """
    import base64

    vm = smoke_vm
    cfg = "installedpackages/pfblockerngipsettings/config/0/v6suppression"
    valid_text = "2001:db8::1/128"
    valid_b64 = base64.b64encode(valid_text.encode()).decode()
    original = helpers.config_get(vm, cfg)
    try:
        assert original != valid_b64, f"v6suppression already holds {valid_text!r} (base64) before the valid POST"
        # VALID /128 host mask -> base64 of the textarea is stored.
        assert _post_and_get(webui, vm, IP_PAGE, {"v6suppression": valid_text}, cfg) == valid_b64
        # VALID /64 -- a containing block within the accepted /32-/128 range.
        wide_text = "2001:db8::/64"
        wide_b64 = base64.b64encode(wide_text.encode()).decode()
        assert _post_and_get(webui, vm, IP_PAGE, {"v6suppression": wide_text}, cfg) == wide_b64
        # Restore: an empty textarea stores base64('') = '' (clean clear).
        got_clear = _post_and_get(webui, vm, IP_PAGE, {"v6suppression": ""}, cfg)
        assert got_clear == "", f"clearing v6suppression should store '' (base64 of empty), got {got_clear!r}"
        # REJECT: a /31 is below the /32 floor -> aborts the whole save -> config UNCHANGED (stays '').
        got = _post_and_get(webui, vm, IP_PAGE, {"v6suppression": "2001:db8::/31"}, cfg)
        assert got == "", f"below-floor /31 mask must leave v6suppression unchanged at '', got {got!r}"
    finally:
        restore = ""
        if original:
            try:
                restore = base64.b64decode(original).decode()
            except Exception:
                restore = ""
        webui.post(IP_PAGE, {"v6suppression": restore}, timeout=SAVE_TIMEOUT)


def _widget_suppression_count(webui: WebUI) -> int:
    """GET the widget's AJAX refresh endpoint and parse the ``Suppression||<n>||-`` line.

    ``pfBlockerNG_get_header('js')`` (hit via ``?getNewWidget=1``, the same AJAX
    path the dashboard widget's own JS polls) prints one ``<Type>||<value>||-``
    line per stat -- plain text, no HTML markup to scrape, the cheapest way to
    read the widget's Suppression count (ADR-53 P8: v4+v6 folded into one total,
    ``pfblockerng.widget.php`` ~:720).
    """
    resp = webui.get(WIDGET_PAGE, params={"getNewWidget": "1"})
    assert not looks_like_login_page(resp.text), "widget AJAX GET returned the login form (session lost)"
    for line in resp.text.splitlines():
        parts = line.split("||")
        if parts and parts[0] == "Suppression":
            return int(parts[1].replace(",", ""))
    raise AssertionError(f"no 'Suppression||<n>||-' line in widget AJAX response: {resp.text!r}")


def test_widget_suppression_count_folds_v4_and_v6(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The widget's Suppression stat is a v4+v6 TOTAL, not v4-only (ADR-53 P8).

    Before ADR-53 P8, the widget read only v4suppression; a v6-only entry was
    invisible in the stat. True transition test (CLAUDE.md before/after rule):
    given ONE v4 entry seeded (count == 1, matching even the OLD v4-only
    reader), THEN a v6 entry is ALSO seeded alongside it (v4 untouched) and the
    count becomes 2 -- provable only if the widget folds v6suppression in too.
    """
    import base64

    vm = smoke_vm
    v4_cfg = "installedpackages/pfblockerngipsettings/config/0/v4suppression"
    v6_cfg = "installedpackages/pfblockerngipsettings/config/0/v6suppression"
    original_v4 = helpers.config_get(vm, v4_cfg)
    original_v6 = helpers.config_get(vm, v6_cfg)
    try:
        # GIVEN: both families start empty.
        webui.post(IP_PAGE, {"v4suppression": ""}, timeout=SAVE_TIMEOUT)
        webui.post(IP_PAGE, {"v6suppression": ""}, timeout=SAVE_TIMEOUT)

        # WHEN: one v4 entry is seeded -- BEFORE state.
        webui.post(IP_PAGE, {"v4suppression": "203.0.113.9/32"}, timeout=SAVE_TIMEOUT)
        count_v4_only = _widget_suppression_count(webui)
        assert count_v4_only == 1, (
            f"expected Suppression=1 with one v4 entry seeded (v6 still empty); widget reported {count_v4_only}"
        )

        # THEN: a v6 entry is ALSO seeded (v4 untouched -- webui.post() scrapes
        # + re-posts the form's current fields, so the v4 textarea round-trips
        # unchanged) -- the count must rise to 2, provable only if v6suppression
        # is folded into the same stat.
        webui.post(IP_PAGE, {"v6suppression": "2001:db8:53::9/128"}, timeout=SAVE_TIMEOUT)
        count_v4_v6 = _widget_suppression_count(webui)
        assert count_v4_v6 == 2, (
            f"expected Suppression=2 after adding one v6 entry alongside the existing v4 one "
            f"(ADR-53 P8 v4+v6 fold-in); widget reported {count_v4_v6} -- stayed v4-only if this held at 1"
        )
    finally:
        restore_v4 = ""
        if original_v4:
            try:
                restore_v4 = base64.b64decode(original_v4).decode()
            except Exception:
                restore_v4 = ""
        restore_v6 = ""
        if original_v6:
            try:
                restore_v6 = base64.b64decode(original_v6).decode()
            except Exception:
                restore_v6 = ""
        webui.post(IP_PAGE, {"v4suppression": restore_v4}, timeout=SAVE_TIMEOUT)
        webui.post(IP_PAGE, {"v6suppression": restore_v6}, timeout=SAVE_TIMEOUT)


def test_ip_asn_reporting_select_coerces_bogus_to_disabled(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``asn_reporting`` takes a valid key; a bogus value coerces to the default 'disabled'.

    Select-validator: for each ``$select_options`` key, a POST value that is an
    array OR not a key of its ``$options_*`` array is COERCED to the default (the
    save still SUCCEEDS and writes the coerced value -- NOT an abort). asn_reporting
    default = 'disabled'; valid keys = disabled/week/24hour/12hour/4hour/1hour.
    Valid 'week' stores 'week'; bogus 'bogus_option' coerces to 'disabled' (the
    DEFAULT, NOT the bogus value, NOT unchanged). This differs from the hard-abort
    validators above. NO egress.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngipsettings/config/0/asn_reporting"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "week", f"asn_reporting already 'week' before the valid POST (original={original!r})"
        # VALID 'week' -> stored verbatim.
        assert _post_and_get(webui, vm, IP_PAGE, {"asn_reporting": "week"}, cfg) == "week"
        # Restore to 'disabled' (the default baseline).
        assert _post_and_get(webui, vm, IP_PAGE, {"asn_reporting": "disabled"}, cfg) == "disabled"
        # BOGUS -> coerced to the default 'disabled' (save succeeds, value != bogus).
        got = _post_and_get(webui, vm, IP_PAGE, {"asn_reporting": "bogus_option"}, cfg)
        assert got == "disabled", f"bogus asn_reporting should coerce to default 'disabled', got {got!r}"
    finally:
        webui.post(IP_PAGE, {"asn_reporting": "disabled"}, timeout=SAVE_TIMEOUT)


@pytest.mark.parametrize(
    ("field", "valid", "top", "above"),
    [
        ("suppression_cidr", "12", "17", "18"),
        ("suppression_cidr_v6", "48", "64", "65"),
    ],
    ids=["suppression_cidr", "suppression_cidr_v6"],
)
def test_ip_global_suppression_cidr_limit_round_trips_and_coerces_out_of_range(
    field: str,
    valid: str,
    top: str,
    above: str,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The IP tab's global 'Suppression CIDR Limit' selects persist a value and coerce out-of-range ones.

    Scenario (issue #3413): one limit for every IP list and DNSBLIP, so it must reach config.xml.
      Given the key holds neither probe value,
      When ``valid`` is POSTed Then it is stored verbatim, and the range's top (17 for IPv4, 64 for
      IPv6) is stored too -- the boundary is a real option, not just a mid-range value,
      When a value above the range, ``0`` or junk is POSTed Then the select whitelist coerces it to
      the default ``Disabled`` (the save succeeds; the bogus value is never stored).
    The IP save write_config()s, so config.xml is the oracle; the original (including genuine
    absence) is restored at the end.
    """
    cfg = f"installedpackages/pfblockerngipsettings/config/0/{field}"
    original_state = helpers.config_get_state(smoke_vm, cfg)
    try:
        before = helpers.config_get(smoke_vm, cfg)
        assert before not in (valid, top), f"{field} already {before!r} before the valid POST"
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {field: valid}, cfg) == valid
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {field: top}, cfg) == top
        for bogus in (above, "0", "abc"):
            got = _post_and_get(webui, smoke_vm, IP_PAGE, {field: bogus}, cfg)
            assert got == "Disabled", f"{field}: POSTing {bogus!r} must coerce to 'Disabled', stored {got!r}"
    finally:
        helpers.config_restore_state(smoke_vm, cfg, original_state)


def test_ip_global_suppression_cidr_limits_are_independent_per_family(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Saving one family's limit never changes the other's.

    Scenario (issue #3413): the IPv4 and IPv6 selects are separate fields with separate keys.
      Given both limits are Disabled,
      When IPv4 is saved as 8 Then IPv6 is still Disabled,
      When IPv6 is then saved as 48 Then IPv4 is still 8.
    """
    base = "installedpackages/pfblockerngipsettings/config/0"
    v4, v6 = f"{base}/suppression_cidr", f"{base}/suppression_cidr_v6"
    saved = {path: helpers.config_get_state(smoke_vm, path) for path in (v4, v6)}
    both_disabled = {"suppression_cidr": "Disabled", "suppression_cidr_v6": "Disabled"}
    try:
        assert _post_and_get(webui, smoke_vm, IP_PAGE, both_disabled, v4) == "Disabled"
        assert helpers.config_get(smoke_vm, v6) == "Disabled"
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {"suppression_cidr": "8"}, v4) == "8"
        assert helpers.config_get(smoke_vm, v6) == "Disabled"
        assert _post_and_get(webui, smoke_vm, IP_PAGE, {"suppression_cidr_v6": "48"}, v6) == "48"
        assert helpers.config_get(smoke_vm, v4) == "8"
    finally:
        for path, state in saved.items():
            helpers.config_restore_state(smoke_vm, path, state)


def test_ip_inbound_interface_multiselect_comma_join_and_empty_clear(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``inbound_interface`` stores the selection comma-joined; an empty selection stores ''.

    Multiselect, NOT validated against the options list: the save unconditionally
    does ``implode(',', (array)$_POST['inbound_interface']) ?: ''`` and the page
    READ does ``explode(',', …)``. A single selection 'lan' stores 'lan' (PHP casts
    the scalar POST to a 1-element array, so the implode yields 'lan'); an
    EMPTY/omitted selection stores '' (implode of empty -> '' then ``?:''``). 'lan'
    is the reliably-present interface key on the smoke image. The only "reject"
    branch is the empty selection -> '' store (the field is unvalidated -- any
    string passes implode). NO reload, NO egress.

    A two-key comma-join is only deterministic on a VM with >=2 selectable
    interfaces, so this asserts the single-key store + the empty-clear store; the
    same mechanism applies to ``outbound_interface``.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngipsettings/config/0/inbound_interface"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "lan", f"inbound_interface already 'lan' before the valid POST (original={original!r})"
        # VALID single key -> stored as 'lan'.
        assert _post_and_get(webui, vm, IP_PAGE, {"inbound_interface": "lan"}, cfg) == "lan"
        # CLEAR: empty selection -> implode of empty -> '' stored.
        got_clear = _post_and_get(webui, vm, IP_PAGE, {"inbound_interface": ""}, cfg)
        assert got_clear == "", f"empty inbound_interface selection should store '', got {got_clear!r}"
    finally:
        webui.post(IP_PAGE, {"inbound_interface": original}, timeout=SAVE_TIMEOUT)


FW_SELF_CFG = "installedpackages/pfblockerngipsettings/config/0/fw_self_outbound"
FW_SELF_NEEDS_INBOUND = "Apply outbound rules to firewall traffic requires at least one Inbound interface."


def test_ip_fw_self_outbound_requires_an_inbound_interface(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """'Apply outbound rules to firewall traffic' needs an Inbound interface (issue #3382).

    Given the toggle is stored Off and no Inbound interface is stored (before-state, seeded
      directly so it does not depend on the save path under test).
    When it is ticked with NO Inbound interface selected, Then the page shows the input error
      and the toggle is NOT saved.
    When it is ticked with an Inbound interface selected, Then the toggle persists On together
      with that interface (the twin rules ride the Inbound interfaces).
    """
    inbound_cfg = "installedpackages/pfblockerngipsettings/config/0/inbound_interface"
    original_toggle = helpers.config_get_state(smoke_vm, FW_SELF_CFG)
    original_inbound = helpers.config_get_state(smoke_vm, inbound_cfg)
    try:
        helpers.config_set(smoke_vm, FW_SELF_CFG, "")
        helpers.config_set(smoke_vm, inbound_cfg, "")
        assert helpers.config_get(smoke_vm, FW_SELF_CFG) == "", "seed did not take: toggle must start Off"

        rejected = webui.post(IP_PAGE, {"fw_self_outbound": "on", "inbound_interface": ""}, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(rejected.text), "the rejected Save lost its authenticated session"
        assert FW_SELF_NEEDS_INBOUND in rejected.text, (
            "ticking the toggle with no Inbound interface must show the input error"
        )
        assert helpers.config_get(smoke_vm, FW_SELF_CFG) == "", "a rejected Save must not persist the toggle"

        # A name that is not a selectable interface cannot satisfy the requirement either.
        bogus = webui.post(IP_PAGE, {"fw_self_outbound": "on", "inbound_interface": "bogus"}, timeout=SAVE_TIMEOUT)
        assert FW_SELF_NEEDS_INBOUND in bogus.text, "an unknown Inbound interface must not satisfy the toggle"
        assert helpers.config_get(smoke_vm, FW_SELF_CFG) == "", "a rejected Save must not persist the toggle"

        accepted = webui.post(IP_PAGE, {"fw_self_outbound": "on", "inbound_interface": "lan"}, timeout=SAVE_TIMEOUT)
        assert FW_SELF_NEEDS_INBOUND not in accepted.text, "an Inbound interface is selected: no input error expected"
        assert helpers.config_get(smoke_vm, FW_SELF_CFG) == "on", (
            "the toggle must persist once an Inbound interface is selected"
        )
        assert helpers.config_get(smoke_vm, inbound_cfg) == "lan"
    finally:
        helpers.config_restore_state(smoke_vm, inbound_cfg, original_inbound)
        helpers.config_restore_state(smoke_vm, FW_SELF_CFG, original_toggle)


# --------------------------------------------------------------------------- #
# SafeSearch settings (installedpackages/pfblockerngsafesearch -- BARE node, no
# /config/0 array). safesearch_enable / safesearch_youtube are <select>s rendered
# and SAVED ON THE SAFESEARCH PAGE; a bogus value coerces via ``$s_default='' ?:
# 'Disable'``. write_config() only -- hermetic.
#
# The DoH/DoT/DoQ fields (safesearch_doh / safesearch_doh_list) live in the SAME
# bare section but are rendered and SAVED ON THE DNSBL PAGE (ADR-29 foreign-section
# write via PfbConfig::write) -- so their tests POST to DNSBL_PAGE and need the
# sinkhole VIP (dnsbl_vip_ready), exactly like the other DNSBL-page saves. That save
# is ALL-OR-NOTHING: the doh-Enable-needs-a-list guard aborts the ENTIRE save (no
# field written); a non-key safesearch_doh coerces to 'Disable', a bogus doh_list key
# is an input error (nothing written). write_config() only -- hermetic.
# --------------------------------------------------------------------------- #


def test_safesearch_enable_select_valid_and_bogus_coerces_to_disable(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``safesearch_enable`` stores a valid option; a bogus value coerces to 'Disable'.

    Select opts {Disable, Enable}; node default 'Disable'. Save validator coerces a
    non-key value to ``$s_default=''`` then ``?: 'Disable'`` rewrites '' to
    'Disable' -> a bogus POST stores 'Disable' (NOT the bogus token). Valid 'Enable'
    stores 'Enable'. CONFIG BASE is the BARE node (no /config/0). write_config()
    only -- hermetic.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_enable"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "Enable", f"safesearch_enable already 'Enable' before the valid POST (original={original!r})"
        # VALID 'Enable' -> stored.
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_enable": "Enable"}, cfg) == "Enable"
        # Restore to 'Disable' (the default baseline).
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_enable": "Disable"}, cfg) == "Disable"
        # BOGUS -> coerced to 'Disable'.
        got = _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_enable": "Bogus"}, cfg)
        assert got == "Disable", f"bogus safesearch_enable should coerce to 'Disable', got {got!r}"
    finally:
        webui.post(SAFESEARCH_PAGE, {"safesearch_enable": "Disable"}, timeout=SAVE_TIMEOUT)


def test_safesearch_enable_array_value_is_refused(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A select posted as a list is refused: the stored value stays, never the list.

    Transition: store 'Enable' through the form, then POST ``safesearch_enable[]=Disable``
    (appended after the scraped scalar, so PHP reads the list) and require the node to still
    hold the scalar 'Enable'.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_enable"
    try:
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_enable": "Enable"}, cfg) == "Enable"
        got = _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_enable[]": "Disable"}, cfg)
        assert got == "Enable", f"a select posted as a list must be refused, stored {got!r}"
    finally:
        webui.post(SAFESEARCH_PAGE, {"safesearch_enable": "Disable"}, timeout=SAVE_TIMEOUT)


def test_safesearch_youtube_select_three_branches_and_bogus(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``safesearch_youtube`` covers all three options + the bogus coercion.

    Select opts {Disable, Strict, Moderate} -- branch coverage drives EACH valid
    option: 'Strict' stores 'Strict', 'Moderate' stores 'Moderate' (the third
    branch), and a bogus value coerces via ``$s_default=''`` then ``?: 'Disable'``
    to 'Disable'. write_config() only -- hermetic.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_youtube"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "Strict", f"safesearch_youtube already 'Strict' before the valid POST ({original!r})"
        # VALID 'Strict'.
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_youtube": "Strict"}, cfg) == "Strict"
        # VALID 'Moderate' -- the third option branch.
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_youtube": "Moderate"}, cfg) == "Moderate"
        # Restore to 'Disable'.
        assert _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_youtube": "Disable"}, cfg) == "Disable"
        # BOGUS -> 'Disable'.
        got = _post_and_get(webui, vm, SAFESEARCH_PAGE, {"safesearch_youtube": "Bogus"}, cfg)
        assert got == "Disable", f"bogus safesearch_youtube should coerce to 'Disable', got {got!r}"
    finally:
        webui.post(SAFESEARCH_PAGE, {"safesearch_youtube": "Disable"}, timeout=SAVE_TIMEOUT)


def test_safesearch_doh_select_valid_needs_list_and_bogus_coerces(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """``safesearch_doh`` stores 'Enable' (with a list) and coerces a bogus value to 'Disable'.

    Rendered and saved on the DNSBL page (ADR-29 foreign-section write into the bare
    pfblockerngsafesearch node). Select opts {Disable, Enable}. CAVEAT: 'Enable' with an
    EMPTY safesearch_doh_list raises an input_error that aborts the WHOLE save, so the
    valid branch MUST also supply a valid list (overrides include
    ``safesearch_doh_list='dns.google'``) -> node == 'Enable'. The BOGUS branch ('Bogus')
    is not a key of $options_safesearch_doh -> coerced to 'Disable' (the empty-list guard
    compares to the literal 'Enable', so a bogus value does not trip it). Needs the sinkhole
    VIP (``dnsbl_vip_ready``) -- every DNSBL save runs pfb_validate_vips. write_config()
    only -- hermetic.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "Enable", f"safesearch_doh already 'Enable' before the valid POST (original={original!r})"
        # VALID 'Enable' REQUIRES a non-empty list (else the guard aborts the save).
        got = _post_and_get(
            webui, vm, DNSBL_PAGE, {"safesearch_doh": "Enable", "safesearch_doh_list": "dns.google"}, cfg
        )
        assert got == "Enable", f"safesearch_doh should store 'Enable' with a valid list, got {got!r}"
        # Restore: doh back to 'Disable' and clear the list.
        assert (
            _post_and_get(webui, vm, DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, cfg)
            == "Disable"
        )
        # BOGUS doh -> coerced to 'Disable' (the empty-list guard only fires for literal 'Enable').
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"safesearch_doh": "Bogus", "safesearch_doh_list": ""}, cfg)
        assert got == "Disable", f"bogus safesearch_doh should coerce to 'Disable', got {got!r}"
    finally:
        webui.post(DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, timeout=SAVE_TIMEOUT)


def test_safesearch_doh_list_multiselect_valid_stores_and_bogus_is_refused(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """``safesearch_doh_list`` stores a valid key (CSV); a bogus key is refused and nothing is saved.

    Rendered and saved on the DNSBL page (ADR-29 foreign-section write); needs the
    sinkhole VIP (``dnsbl_vip_ready``) since every DNSBL save runs pfb_validate_vips.
    Multi-select, valid keys are the ~180 entries of ``$options_safesearch_doh_list``
    (e.g. 'dns.google', 'cloudflare-dns.com'), stored as a CSV via
    ``implode(',', (array)$_POST[...])``. A submitted key that is NOT in the opts map is
    an input error: the save is refused and the stored List stays as it was (never
    silently cleared). We pair the list save with ``safesearch_doh='Disable'`` so the
    doh-Enable-needs-a-list guard never fires while exercising the list validator in
    isolation. An explicit override is required (scrape_form_fields harvests only the
    first <selected>/first option of the multi-select). write_config() only -- hermetic.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh_list"
    original = helpers.config_get(vm, cfg)
    try:
        assert original != "dns.google", (
            f"safesearch_doh_list already 'dns.google' before the valid POST (original={original!r})"
        )
        # VALID single key -> stored verbatim (doh kept Disable so the guard is inert).
        got = _post_and_get(
            webui, vm, DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": "dns.google"}, cfg
        )
        assert got == "dns.google", f"safesearch_doh_list should store 'dns.google', got {got!r}"
        # BOGUS key -> refused with an input error; the stored 'dns.google' is kept.
        resp = webui.post(
            DNSBL_PAGE,
            {"safesearch_doh": "Disable", "safesearch_doh_list": "evil.example.invalid"},
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "bogus safesearch_doh_list save lost the session"
        assert "safesearch_doh_list selection is invalid" in resp.text, "a bogus List key must be an input error"
        got = helpers.config_get(vm, cfg)
        assert got == "dns.google", f"a refused save must keep the stored List 'dns.google', got {got!r}"
    finally:
        webui.post(DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, timeout=SAVE_TIMEOUT)


@pytest.mark.parametrize(
    ("field", "before", "unknown"),
    [
        ("dnsbl_allow_int", "lan", "pfbgone9"),
        ("top1m_inclusion", "ae", "nope"),
        ("tld_allow_cctld", "uk", "not-a-tld"),
    ],
)
def test_dnsbl_multiselect_unknown_entry_is_refused_and_stored_value_kept(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
    field: str,
    before: str,
    unknown: str,
) -> None:
    """An unknown entry in a DNSBL multi-select is an input error and nothing is saved.

    Example: an interface removed between page load and Save must not silently empty
    Allowed interfaces. Given a stored value that differs from the field's default,
    when a save posts that value plus an unknown entry, then the page shows the
    "<field> selection is invalid" input error and the stored value is unchanged.
    And when the refused form is saved again as re-rendered, the stored value is still
    unchanged: the refused field re-renders the stored value, never its default.
    The exact prior stored state is restored in ``finally``.
    """
    vm = smoke_vm
    cfg = f"installedpackages/pfblockerngdnsblsettings/config/0/{field}"
    prior = helpers.config_get_state(vm, cfg)
    try:
        helpers.config_set(vm, cfg, before)
        assert helpers.config_get(vm, cfg) == before, f"before-state: {field} must be {before!r}"
        fields = scrape_form_fields(webui.get(DNSBL_PAGE).text)
        fields.pop(field, None)
        fields.pop(f"{field}[]", None)  # the multi-select renders with the [] suffix
        fields["save"] = "save"
        data = list(fields.items()) + [(f"{field}[]", before), (f"{field}[]", unknown)]
        resp = webui.session.post(webui.url(DNSBL_PAGE), data=data, verify=webui._verify, timeout=SAVE_TIMEOUT)
        assert resp.status_code == 200, f"DNSBL save returned HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "DNSBL save lost the session"
        assert f"{field} selection is invalid" in resp.text, f"an unknown {field} entry must be an input error"
        got = helpers.config_get(vm, cfg)
        assert got == before, f"a refused save must keep the stored {field} {before!r}, got {got!r}"
        # Save the re-rendered form again, untouched: it must not store the field's default.
        again = scrape_form_fields(resp.text)
        again.pop(f"{field}[]", None)
        again["save"] = "save"
        rendered = selected_options(resp.text, f"{field}[]")
        resave = list(again.items()) + [(f"{field}[]", v) for v in rendered]
        resp2 = webui.session.post(webui.url(DNSBL_PAGE), data=resave, verify=webui._verify, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp2.text), "DNSBL re-save lost the session"
        refused_again = input_errors_block(resp2.text)
        assert refused_again is None, f"re-saving the re-rendered form must be accepted, got: {refused_again}"
        got = helpers.config_get(vm, cfg)
        assert got == before, f"re-saving the refused form must keep the stored {field} {before!r}, got {got!r}"
    finally:
        helpers.config_restore_state(vm, cfg, prior)


def test_safesearch_doh_array_select_and_nested_list_member_are_refused(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """An array ``safesearch_doh`` and a nested ``safesearch_doh_list`` member never fatal.

    POSTs the DNSBL save with ``safesearch_doh[]=Enable`` and a list holding one valid
    key plus a nested-array member and an unknown key. Expect HTTP 200 (the page
    re-renders), the "selection is invalid" input error, no new PHP diagnostic, and
    NO write: the stored DoH state is the one set up before the refused post.
    State is restored in ``finally``.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh"
    list_cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh_list"
    prior_doh = helpers.config_get(vm, cfg) or "Disable"
    prior_list = helpers.config_get(vm, list_cfg) or ""
    if prior_doh == "Enable" and not prior_list:
        # The page refuses to save this pair, so the cleanup could not put it back.
        pytest.skip("box starts with DoH enabled and an empty List: the page cannot restore that state")
    guard = PhpErrorLogGuard(vm)
    try:
        # Before-state that the refused post would change in BOTH fields if it were saved.
        webui.post(
            DNSBL_PAGE, {"safesearch_doh": "Enable", "safesearch_doh_list": "cloudflare-dns.com"}, timeout=SAVE_TIMEOUT
        )
        assert helpers.config_get(vm, cfg) == "Enable", "before-state: safesearch_doh must be 'Enable'"
        assert helpers.config_get(vm, list_cfg) == "cloudflare-dns.com", "before-state: list must be cloudflare-dns.com"
        guard.snapshot()
        form = webui.get(DNSBL_PAGE)
        fields = scrape_form_fields(form.text)
        fields.pop("safesearch_doh", None)
        fields.pop("safesearch_doh_list", None)
        fields.pop("safesearch_doh_list[]", None)  # the multi-select renders with the [] suffix
        fields["save"] = "save"
        data = list(fields.items()) + [
            ("safesearch_doh[]", "Enable"),
            ("safesearch_doh_list[]", "dns.google"),
            ("safesearch_doh_list[1][]", "nested"),
            ("safesearch_doh_list[]", "unknown.example.invalid"),
        ]
        resp = webui.session.post(webui.url(DNSBL_PAGE), data=data, verify=webui._verify, timeout=SAVE_TIMEOUT)
        assert resp.status_code == 200, f"refused DNSBL save returned HTTP {resp.status_code}"
        assert not looks_like_login_page(resp.text), "refused DNSBL save lost the session"
        assert "safesearch_doh_list selection is invalid" in resp.text, "the nested member must be an input error"
        assert helpers.config_get(vm, cfg) == "Enable", "a refused save must not change safesearch_doh"
        assert helpers.config_get(vm, list_cfg) == "cloudflare-dns.com", "a refused save must not change the List"
        guard.assert_no_growth()
    finally:
        restore = scrape_form_fields(webui.get(DNSBL_PAGE).text)
        restore.pop("safesearch_doh_list", None)
        restore.pop("safesearch_doh_list[]", None)
        restore["safesearch_doh"] = prior_doh
        restore["save"] = "save"
        members = [m for m in prior_list.split(",") if m]
        webui.session.post(
            webui.url(DNSBL_PAGE),
            data=list(restore.items()) + [("safesearch_doh_list[]", m) for m in members],
            verify=webui._verify,
            timeout=SAVE_TIMEOUT,
        )
        # The restore is judged: a refused or failed restore must be reported, not silent.
        assert (helpers.config_get(vm, cfg) or "Disable") == prior_doh, "cleanup did not restore safesearch_doh"
        assert (helpers.config_get(vm, list_cfg) or "") == prior_list, "cleanup did not restore the List"


def test_safesearch_doh_enable_requires_list_guard(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """Enabling DoH with an EMPTY list aborts the whole save (config unchanged).

    Rendered and saved on the DNSBL page (ADR-29 foreign-section write); needs the
    sinkhole VIP (``dnsbl_vip_ready``) since every DNSBL save runs pfb_validate_vips.
    The input_error guard: ``$_POST['safesearch_doh']=='Enable' &&
    $_POST['safesearch_doh_list'] === ''`` (checked after the select loops clean the list) -> ``$input_errors`` -> the
    ``if (!$input_errors)`` save block is skipped -> NO write_config, config
    UNCHANGED. Two sub-cases on field safesearch_doh:

    * PASS: ``{safesearch_doh:'Enable', safesearch_doh_list:'dns.google'}`` -> guard
      NOT tripped -> node == 'Enable' AND the list == 'dns.google'.
    * REJECT: ``{safesearch_doh:'Enable', safesearch_doh_list:''}`` (explicit empty,
      defeating the scraped first-option default) -> guard fires -> the ENTIRE save
      aborts -> safesearch_doh stays at its prior value (the captured before-state),
      NOT 'Enable'.

    Because the save is all-or-nothing, the reject assertion is "config == its
    pre-POST value". write_config() only on the pass path; no write on reject.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh"
    list_cfg = "installedpackages/pfblockerngsafesearch/safesearch_doh_list"
    # Establish a known before-state: doh Disable, no list.
    webui.post(DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, timeout=SAVE_TIMEOUT)
    before = helpers.config_get(vm, cfg)
    try:
        # BEFORE: doh is 'Disable' (not 'Enable').
        assert before == "Disable", f"expected safesearch_doh 'Disable' baseline, got {before!r}"
        # PASS path: Enable WITH a valid list -> persists both fields.
        got = _post_and_get(
            webui, vm, DNSBL_PAGE, {"safesearch_doh": "Enable", "safesearch_doh_list": "dns.google"}, cfg
        )
        assert got == "Enable", f"safesearch_doh should persist 'Enable' with a valid list, got {got!r}"
        assert helpers.config_get(vm, list_cfg) == "dns.google", "safesearch_doh_list not persisted on the pass path"
        # Reset to the Disable baseline before the reject leg.
        assert (
            _post_and_get(webui, vm, DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, cfg)
            == "Disable"
        )
        # REJECT path: Enable WITHOUT a list -> the whole save aborts -> UNCHANGED.
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"safesearch_doh": "Enable", "safesearch_doh_list": ""}, cfg)
        assert got == "Disable", f"DoH-Enable-with-empty-list must abort the save (config unchanged), got {got!r}"
    finally:
        webui.post(DNSBL_PAGE, {"safesearch_doh": "Disable", "safesearch_doh_list": ""}, timeout=SAVE_TIMEOUT)


# --------------------------------------------------------------------------- #
# DNSBL settings (installedpackages/pfblockerngdnsblsettings/config/0). Save is
# ALL-OR-NOTHING: any validation failure aborts the ENTIRE save -> config
# UNCHANGED (so each reject_result is 'unchanged'). PRECONDITION: dnsbl_vip_ready
# (the lo0 VIP + ports) -- every save runs pfb_validate_vips + is_port, else an
# unrelated input_error aborts every save. write_config() only -- hermetic.
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("field", "valid", "current_default", "bogus", "errlabel"),
    [
        ("pfb_dnsport", "8082", "8081", "99999", "DNSBL Port"),
        ("pfb_dnsport_ssl", "8444", "8443", "abc", "DNSBL SSL Port"),
    ],
    ids=["pfb_dnsport", "pfb_dnsport_ssl"],
)
def test_dnsbl_port_is_port_valid_and_reject_unchanged(
    field: str,
    valid: str,
    current_default: str,
    bogus: str,
    errlabel: str,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """A DNSBL port field accepts a valid port; a bad port aborts the whole save.

    ``is_port($_POST[field])``: a bogus value (99999 > 65535, or non-numeric 'abc')
    -> is_port FALSE -> ``$input_errors`` ('<label> is invalid!') -> the WHOLE save
    aborts -> node UNCHANGED. A valid port is stored verbatim. The fixture default
    is the listed ``current_default`` (8081/8443), so the VALID probe is a DIFFERENT
    valid port (8082/8444) to satisfy the before/after transition rule (prove the
    POST CAUSED the change). Restore to the fixture default afterward.
    """
    vm = smoke_vm
    cfg = f"installedpackages/pfblockerngdnsblsettings/config/0/{field}"
    original = helpers.config_get(vm, cfg)
    # Restore target: whatever was there, else the documented default.
    restore = original or current_default
    try:
        assert original != valid, f"{field} already {valid!r} before the valid POST (original={original!r})"
        # VALID port distinct from the current value -> stored verbatim.
        assert _post_and_get(webui, vm, DNSBL_PAGE, {field: valid}, cfg) == valid
        # Restore the original valid port.
        assert _post_and_get(webui, vm, DNSBL_PAGE, {field: restore}, cfg) == restore
        # REJECT: a bad port aborts the whole save -> config UNCHANGED.
        got = _post_and_get(webui, vm, DNSBL_PAGE, {field: bogus}, cfg)
        assert got == restore, f"bogus {field} must leave config unchanged at {restore!r}, got {got!r}"
    finally:
        webui.post(DNSBL_PAGE, {field: restore}, timeout=SAVE_TIMEOUT)


def test_dnsbl_ports_are_optional_only_without_vip_demand(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """issue #3539: empty web server ports save without VIP demand and are rejected with it.

    The posted Regex List is a built-in block, so it answers with the global mechanism:
    under Override WebServer/VIP it demands the web server and an empty port aborts the
    whole save; under Override Null Blocking nothing answers with the VIP, so the same
    empty port is accepted and the save stores the 8081 default.
    """
    vm = smoke_vm
    settings = "installedpackages/pfblockerngdnsblsettings/config/0"
    cfg = f"{settings}/pfb_dnsport"
    keys = ("global_log_mode", "global_log", "pfb_regex", "pfb_regex_list")
    saved = {path: helpers.config_get_state(vm, path) for path in [cfg, *(f"{settings}/{key}" for key in keys)]}
    regex = {"global_log_mode": "override", "pfb_regex": "on", "pfb_regex_list": "pfb3539inert", "pfb_dnsport": ""}
    try:
        assert _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_dnsport": "8082"}, cfg) == "8082"

        got = _post_and_get(webui, vm, DNSBL_PAGE, {**regex, "global_log": "enabled"}, cfg)
        assert got == "8082", f"with VIP demand an empty port must abort the save, got {got!r}"

        got = _post_and_get(webui, vm, DNSBL_PAGE, {**regex, "global_log": "disabled_log"}, cfg)
        assert got == "8081", f"without VIP demand an empty port must save as the 8081 default, got {got!r}"
    finally:
        for path, state in saved.items():
            helpers.config_restore_state(vm, path, state)


def test_dnsbl_py_cache_max_range_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """``pfb_py_cache_max`` accepts 1000..5_000_000; 0, 999 and >5M abort the whole save (issue #4607).

    Validation: non-empty AND (NOT ctype_digit OR int < 1000 OR int > 5_000_000) ->
    input_error -> the WHOLE save aborts -> node UNCHANGED. So a valid in-range
    value is stored verbatim, and 0 (formerly "unlimited"), 999 and 9999999 then
    leave it in place. The original stored state (absent included) is restored.
    """
    vm = smoke_vm
    cfg = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_cache_max"
    original = helpers.config_get_state(vm, cfg)
    valid = "2001" if original == (True, "2000") else "2000"
    try:
        # VALID in-range value, different from the stored one -> stored verbatim.
        assert _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_py_cache_max": valid}, cfg) == valid
        # REJECT: 0, below the minimum and above the maximum abort the whole save -> config UNCHANGED.
        for bogus in ("0", "999", "9999999"):
            got = _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_py_cache_max": bogus}, cfg)
            assert got == valid, f"bogus pfb_py_cache_max {bogus!r} must leave config at {valid!r}, got {got!r}"
    finally:
        helpers.config_restore_state(vm, cfg, original)


DNS_PAGE = "/pfblockerng/pfblockerng_dns.php"
DNS_PROXY_CFG = "installedpackages/pfblockerngdns/config/0/"
DNS_PROXY_LISTENER_KEYS = (
    "pfb_dns_doh",
    "pfb_dns_doh_port",
    "pfb_dns_doh_interface",
    "pfb_dns_doh_trusted",
    "pfb_dns_doq",
    "pfb_dns_doq_port",
    "pfb_dns_doq_interface",
)
# issue #3538: the plain DNS, DoT and certificate settings the same save writes, restored with the seven above
DNS_PROXY_OWN_KEYS = (
    "pfb_dns_interface",
    "pfb_dns_dot",
    "pfb_dns_dot_port",
    "pfb_dns_dot_interface",
    "pfb_dns_name",
    "pfb_dns_ddr_doh_443_interfaces",
)
DNS_PROXY_V6_KEYS = ("pfb_dns_dot_port6", "pfb_dns_doh_port6", "pfb_dns_doq_port6")
CERT_CFG = DNS_PROXY_CFG + "pfb_dns_sslcertref"


def test_pfb_dns_doh_doq_settings_persist_and_invalid_input_aborts_the_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """issues #3513, #3538: pfB-DNS's DoH/DoQ settings persist canonically; invalid input aborts the whole save.

    Given DoH and DoQ are stored Off with the default ports (before-state, seeded directly so it does not depend on
      the save path under test) and the box offers a certificate (the form posts the first one it lists).
    When a valid DoH/DoQ configuration is saved, Then all seven values persist (the trusted list
      space-joined) -- none was stored before the POST -- and so does the certificate.
    When one value is invalid (a port outside 1-65535, an unknown interface, a trusted entry that is
      not an IP or CIDR), Then the page shows that input error and config.xml is unchanged.
    When no certificate is selected, Then DoH/DoQ cannot be saved On: the page names the
      certificate and config.xml is unchanged.
    """
    vm = smoke_vm
    originals = {
        key: helpers.config_get_state(vm, helpers.dns_config_path(key))
        for key in (*DNS_PROXY_LISTENER_KEYS, *DNS_PROXY_OWN_KEYS, *DNS_PROXY_V6_KEYS)
    }
    original_cert = helpers.config_get_state(vm, CERT_CFG)
    seeded = {
        "pfb_dns_doh": "",
        "pfb_dns_doh_port": "4443",
        "pfb_dns_doh_interface": "",
        "pfb_dns_doh_trusted": "",
        "pfb_dns_doq": "",
        "pfb_dns_doq_port": "853",
        "pfb_dns_doq_interface": "",
    }
    valid = {
        "pfb_dns_doh": "on",
        "pfb_dns_doh_port": "8443",
        "pfb_dns_doh_interface": "lan",
        "pfb_dns_doh_trusted": "192.0.2.10, 2001:db8::/32",
        "pfb_dns_doq": "on",
        "pfb_dns_doq_port": "8853",
        "pfb_dns_doq_interface": "lan",
    }
    # a multi-select posts as name[]: a bare scalar is not a list and the page rejects it
    posted = {f"{key}[]" if key.endswith("_interface") else key: value for key, value in valid.items()}
    # Select the offered LAN explicitly: the form scraper otherwise carries "all" into the changed DoH list.
    posted["pfb_dns_ddr_doh_443_interfaces[]"] = "lan"
    expected = {**valid, "pfb_dns_doh_trusted": "192.0.2.10 2001:db8::/32"}

    def stored() -> dict[str, str]:
        return {key: helpers.config_get(vm, helpers.dns_config_path(key)) for key in DNS_PROXY_LISTENER_KEYS}

    try:
        helpers.config_set(vm, CERT_CFG, "")
        helpers.config_set(vm, DDR_443_CFG, "lan")
        assert helpers.config_get(vm, DDR_443_CFG) == "lan", "seed did not take: LAN must be advertised on 443"
        for key, value in seeded.items():
            helpers.config_set(vm, helpers.dns_config_path(key), value)
        assert stored() == seeded, "seed did not take: DoH/DoQ must start Off with the default ports"

        accepted = webui.post(DNS_PAGE, posted, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(accepted.text), "the Save lost its authenticated session"
        assert stored() == expected, (
            f"a valid DoH/DoQ configuration must persist, canonically: {_input_errors_text(accepted.text)}"
        )
        assert helpers.config_get(vm, CERT_CFG), (
            "the save must store the certificate the form offered (the box needs one)"
        )

        for override, error in (
            ({"pfb_dns_doh_port": "65536"}, "DoH Port must be a whole number from 1 to 65535."),
            ({"pfb_dns_doq_port": "0"}, "DoQ Port must be a whole number from 1 to 65535."),
            ({"pfb_dns_doh_interface[]": "opt99"}, "DoH: Invalid interface selection: opt99"),
            (
                {"pfb_dns_doh_trusted": "1.2.3.4;rm -rf /"},
                "DoH: Trusted front ends must be IP addresses or CIDR prefixes",
            ),
        ):
            rejected = webui.post(DNS_PAGE, override, timeout=SAVE_TIMEOUT)
            assert error in rejected.text, f"{override}: the page must show {error!r}"
            assert stored() == expected, f"{override}: a rejected Save must leave config.xml unchanged"

        no_cert = webui.post(DNS_PAGE, {"pfb_dns_sslcertref": ""}, timeout=SAVE_TIMEOUT)
        assert "DoT, DoH and DoQ need a certificate: select one in SSL/TLS Certificate." in no_cert.text, (
            "DoH/DoQ on with no certificate selected must show the certificate input error"
        )
        assert stored() == expected, "a rejected Save must leave config.xml unchanged"
    finally:
        for key, state in originals.items():
            helpers.config_restore_state(vm, helpers.dns_config_path(key), state)
        helpers.config_restore_state(vm, CERT_CFG, original_cert)


# issue #3583: DDR, saved like the other pfB-DNS toggles: posted `on` is stored `on`, posted `''` is stored as the empty
# Off token. DDR needs a DNS Name (issue #3694), which every save of it posts. The two DoH-on-443 checkboxes are one
# selection of interfaces since issue #3694.
DDR_CFG = helpers.dns_config_path("pfb_dns_ddr")
DDR_443_CFG = helpers.dns_config_path("pfb_dns_ddr_doh_443_interfaces")
DOH_INTERFACE_CFG = helpers.dns_config_path("pfb_dns_doh_interface")
DNS_NAME_CFG = helpers.dns_config_path("pfb_dns_name")
DDR_NAME = "fw.example.lan"


@contextlib.contextmanager
def _dns_page_settings_restored(vm: helpers.SmokeVM) -> Iterator[None]:
    """Every pfB-DNS setting the page's Save writes, put back (presence included) on the way out."""
    paths = [
        helpers.dns_config_path(key) for key in (*DNS_PROXY_LISTENER_KEYS, *DNS_PROXY_OWN_KEYS, *DNS_PROXY_V6_KEYS)
    ]
    paths += [CERT_CFG, DDR_CFG, helpers.dns_config_path("pfb_dns")]
    originals = {path: helpers.config_get_state(vm, path) for path in paths}
    try:
        yield
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(vm, path, state)


def _input_errors_text(body: str) -> str:
    """The page's input-errors box as one line of text, for a failure message; NO_INPUT_ERRORS when it has none."""
    block = input_errors_block(body)
    return " ".join(re.sub(r"<[^>]+>", " ", block).split()) if block else NO_INPUT_ERRORS


def test_pfb_dns_ddr_toggle_saves_on_and_clearing_it_stores_the_off_token(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """issue #3583: DDR persists `on`; clearing it persists the empty Off token.

    Given DDR stored Off (seeded directly, so the before-state does not depend on the save path under test),
    When Save posts it on with a DNS Name, Then `dns_shared/pfb_dns_ddr` is stored `on`;
    When it posts it as `''` (WebUI.post cannot omit a key, so an absent key is not exercised here), Then it is
      stored `''`.
    """
    vm = smoke_vm

    with _dns_page_settings_restored(vm):
        helpers.config_set(vm, DDR_CFG, "")
        assert helpers.config_get(vm, DDR_CFG) == "", "seed did not take: DDR must start Off"
        for posted, expected in (("on", "on"), ("", "")):
            saved = webui.post(DNS_PAGE, {"pfb_dns_ddr": posted, "pfb_dns_name": DDR_NAME}, timeout=SAVE_TIMEOUT)
            assert not looks_like_login_page(saved.text), "the Save lost its authenticated session"
            now = helpers.config_get(vm, DDR_CFG)
            assert now == expected, (
                f"Save posting DDR as {posted!r}: stored dns_shared/pfb_dns_ddr expected {expected!r}, got {now!r}; "
                f"the page's input errors: {_input_errors_text(saved.text)}"
            )


def test_pfb_dns_doh_443_interfaces_persist_and_a_choice_that_is_no_option_aborts_the_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """issue #3694: the interfaces DDR advertises DoH on port 443 for persist; Localhost or an unknown one is refused.

    Given the stored DoH interface list `lan` and no choice (seeded directly),
    When Save posts `lan` under "Advertise DoH on port 443", Then `dns/pfb_dns_ddr_doh_443_interfaces` is stored `lan`;
    When it posts `lo0` (Localhost) or `opt99` (no interface), Then the page names the entry and the stored choice
      is unchanged.
    """
    vm = smoke_vm

    with _dns_page_settings_restored(vm):
        helpers.config_set(vm, DOH_INTERFACE_CFG, "lan")
        helpers.config_set(vm, DDR_443_CFG, "")
        assert helpers.config_get(vm, DDR_443_CFG) == "", "seed did not take: nothing is advertised on 443"

        saved = webui.post(DNS_PAGE, {"pfb_dns_ddr_doh_443_interfaces[]": "lan"}, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(saved.text), "the Save lost its authenticated session"
        now = helpers.config_get(vm, DDR_443_CFG)
        assert now == "lan", (
            f"expected lan stored, got {now!r}; the page's input errors: {_input_errors_text(saved.text)}"
        )

        for token in ("lo0", "opt99"):
            refused = webui.post(DNS_PAGE, {"pfb_dns_ddr_doh_443_interfaces[]": token}, timeout=SAVE_TIMEOUT)
            error = f"Advertise DoH on port 443: Invalid selection: {token}"
            assert error in refused.text, (
                f"{token!r} must be refused with {error!r}: {_input_errors_text(refused.text)}"
            )
            assert helpers.config_get(vm, DDR_443_CFG) == "lan", (
                f"{token!r}: a refused Save must leave config.xml unchanged"
            )


def test_pfb_dns_name_is_saved_without_its_trailing_dot_and_ddr_needs_one(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Active pfB-DNS with DDR needs a DNS Name; valid names persist without the trailing dot, case kept.

    Missing and malformed names produce DNS Name field errors without changing config.xml.
    Disabled-service acceptance is covered by test_dns_settings_policy's browser transition test.
    """
    from .test_dns_readonly_save import _write_state

    vm = smoke_vm

    def stored() -> tuple[str, str]:
        return helpers.config_get(vm, DNS_NAME_CFG), helpers.config_get(vm, DDR_CFG)

    with _dns_page_settings_restored(vm):
        seeded = {
            "pfb_dns": "on",
            "pfb_dns_name": "",
            "pfb_dns_ddr": "",
            "pfb_dns_dot": "",
            "pfb_dns_doh": "",
            "pfb_dns_doq": "",
            "pfb_dns_sslcertref": "",
            "pfb_dns_doh_trusted": "",
            "pfb_dns_ddr_doh_443_interfaces": "",
            "pfb_dns_interface": "lo0",
            "pfb_dns_dot_interface": "lo0",
            "pfb_dns_doh_interface": "lo0",
            "pfb_dns_doq_interface": "lo0",
            "pfb_dns_dot_port": "853",
            "pfb_dns_doh_port": "443",
            "pfb_dns_doq_port": "853",
            "pfb_dns_dot_port6": "",
            "pfb_dns_doh_port6": "",
            "pfb_dns_doq_port6": "",
        }
        for key, value in seeded.items():
            helpers.config_set(vm, helpers.dns_config_path(key), value)
        assert {key: helpers.config_get(vm, helpers.dns_config_path(key)) for key in seeded} == seeded, (
            "seed did not take: active pfB-DNS must have valid sibling controls, no Name and DDR Off"
        )
        before = _write_state(vm)

        refused = webui.post(DNS_PAGE, {"pfb_dns_ddr": "on", "pfb_dns_name": ""}, timeout=SAVE_TIMEOUT)
        assert input_errors_block(refused.text) and "DNS Name" in _input_errors_text(refused.text), (
            f"DDR on with no name must be refused; the page's input errors: {_input_errors_text(refused.text)}"
        )
        assert stored() == ("", ""), "a refused Save must leave config.xml unchanged"
        assert _write_state(vm) == before, "missing DNS Name: a refused Save changed config.xml or apply markers"

        for bad in ("fw", "10.0.0.1", "fw.resolver.arpa", "*.example.lan"):
            rejected = webui.post(DNS_PAGE, {"pfb_dns_ddr": "", "pfb_dns_name": bad}, timeout=SAVE_TIMEOUT)
            assert input_errors_block(rejected.text) and "DNS Name" in _input_errors_text(rejected.text), (
                f"{bad!r} must be refused naming the field; the page's input errors: "
                f"{_input_errors_text(rejected.text)}"
            )
            assert stored() == ("", ""), f"{bad!r}: a refused Save must leave config.xml unchanged"
            assert _write_state(vm) == before, f"{bad!r}: a refused Save changed config.xml or apply markers"

        saved = webui.post(DNS_PAGE, {"pfb_dns_ddr": "on", "pfb_dns_name": " FW.Example.LAN. "}, timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(saved.text), "the Save lost its authenticated session"
        assert stored() == ("FW.Example.LAN", "on"), (
            f"expected ('FW.Example.LAN', 'on'), got {stored()}; "
            f"the page's input errors: {_input_errors_text(saved.text)}"
        )


def test_dnsbl_regex_list_ascii_base64_and_reject_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """``pfb_regex_list`` accepts ASCII (stored base64); a non-ASCII value aborts the save.

    Non-ASCII guard: ``!mb_detect_encoding($_POST['pfb_regex_list'], 'ASCII', TRUE)``
    -> input_error -> the WHOLE save aborts -> node UNCHANGED. STORED AS BASE64
    (``base64_encode`` on save, ``base64_decode`` on render), so the oracle compares
    config_get against base64 of the posted text. A valid ASCII '^ads\\.' stores
    base64('^ads\\.'); a 'café' (non-ASCII byte) is rejected -> config unchanged.
    NO egress.
    """
    import base64

    vm = smoke_vm
    cfg = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_regex_list"
    valid_text = "^ads\\."
    valid_b64 = base64.b64encode(valid_text.encode()).decode()
    original = helpers.config_get(vm, cfg)
    try:
        assert original != valid_b64, f"pfb_regex_list already holds {valid_text!r} (base64) before the valid POST"
        # VALID ASCII regex -> base64 of the text is stored.
        assert _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": valid_text}, cfg) == valid_b64
        # Restore/clear to '' (empty textarea -> base64('') -> '').
        got_clear = _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": ""}, cfg)
        assert got_clear == "", f"clearing pfb_regex_list should store '', got {got_clear!r}"
        # REJECT: a non-ASCII value aborts the whole save -> config UNCHANGED (stays '').
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": "café"}, cfg)
        assert got == "", f"non-ASCII pfb_regex_list must leave config unchanged at '', got {got!r}"
    finally:
        restore = ""
        if original:
            try:
                restore = base64.b64decode(original).decode()
            except Exception:
                restore = ""
        webui.post(DNSBL_PAGE, {"pfb_regex_list": restore}, timeout=SAVE_TIMEOUT)


@pytest.mark.parametrize(
    ("bad", "why"),
    [
        ("(a+)+$", "outside the bounded grammar (quantified group)"),
        ("(unclosed", "malformed (unbalanced group)"),
    ],
    ids=["unsupported-shape", "malformed"],
)
def test_dnsbl_regex_list_runtime_dropped_entry_rejected_on_save(
    bad: str,
    why: str,
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """A regex entry the resolver would DROP at load is REJECTED at save (issue #1656).

    The DNSBL resolver (``pfb_unbound.py``) silently drops a user regex that falls
    outside the bounded admission grammar (``pfb_regex_admission``)
    or that fails ``re.compile``. The save handler mirrors those load-time guards:
    such an entry -> ``$input_errors`` -> the WHOLE save aborts -> the
    ``pfb_regex_list`` node is UNCHANGED (the same hard-abort contract the sibling
    custom-list formats already have), so the user gets feedback instead of an
    entry that vanishes at reload.

    BEFORE-state: a benign regex saves (proves the field itself accepts regex
    entries, so the reject leg fails only because of the validation). STORED
    AS BASE64 (same oracle as the non-ASCII test above). NO egress.
    """
    import base64

    vm = smoke_vm
    cfg = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_regex_list"
    benign = "^ads\\."
    benign_b64 = base64.b64encode(benign.encode()).decode()
    original = helpers.config_get(vm, cfg)
    # Decode the restore text BEFORE mutating anything: an undecodable nonempty
    # original fails the test up front instead of silently leaking a mutated
    # pfb_regex_list into later tests via a swallowed cleanup error.
    restore_text = base64.b64decode(original).decode() if original else ""
    try:
        # BEFORE: the benign save below is a real transition.
        assert original != benign_b64, f"pfb_regex_list already holds {benign!r} (base64) before the valid POST"
        # BASELINE: a benign regex is ACCEPTED -> base64 of the text is stored.
        assert _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": benign}, cfg) == benign_b64
        # REJECT: a runtime-dropped pattern aborts the whole save -> config UNCHANGED.
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": bad}, cfg)
        assert got == benign_b64, (
            f"{bad!r} ({why}) is dropped by the resolver at load, so the save must reject it "
            f"(config unchanged at base64({benign!r})), got {got!r}"
        )
    finally:
        got_restored = _post_and_get(webui, vm, DNSBL_PAGE, {"pfb_regex_list": restore_text}, cfg)
        assert got_restored == original, (
            f"cleanup must restore pfb_regex_list to its original value {original!r}, got {got_restored!r}"
        )


def test_dnsbl_adv_inbound_proto_any_guard(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """Advanced inbound rules with protocol 'Any' abort the save; a real proto persists.

    Guard: IF ``autoports_in`` OR ``autoaddr_in`` is set AND ``autoproto_in`` is
    empty or 'any' -> input_error ("Protocol setting cannot be set to 'Any' with
    Advanced Inbound firewall rule settings.") -> the WHOLE save aborts -> config
    UNCHANGED. REQUIRES TWO FIELDS in the same POST:

    * PASS: ``autoports_in='on'`` + ``autoproto_in='tcp'`` -> save SUCCEEDS,
      autoproto_in stores 'tcp' ('tcp' is a key of get_ipprotocols() so it survives
      the select-coercion).
    * REJECT: ``autoports_in='on'`` + ``autoproto_in='any'`` -> guard fires -> save
      aborts -> autoproto_in UNCHANGED (its prior value).

    CLEANUP restores autoports_in='' and autoproto_in to its prior value so the box
    is not left with adv-inbound enabled. NO egress.
    """
    vm = smoke_vm
    proto_cfg = "installedpackages/pfblockerngdnsblsettings/config/0/autoproto_in"
    ports_cfg = "installedpackages/pfblockerngdnsblsettings/config/0/autoports_in"
    proto_orig = helpers.config_get(vm, proto_cfg)
    ports_orig = helpers.config_get(vm, ports_cfg)
    try:
        # BEFORE: autoproto_in is not 'tcp' (so the PASS leg is a real transition).
        assert proto_orig != "tcp", f"autoproto_in already 'tcp' before the valid POST (original={proto_orig!r})"
        # PASS: adv-inbound ports ON + a concrete protocol -> save succeeds, stores 'tcp'.
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"autoports_in": "on", "autoproto_in": "tcp"}, proto_cfg)
        assert got == "tcp", f"autoproto_in should store 'tcp' with adv-inbound ports on, got {got!r}"
        assert helpers.config_get(vm, ports_cfg) == "on", "autoports_in not persisted on the pass path"
        # Reset autoproto_in to a concrete value baseline before the reject leg
        # (clear adv-inbound first so this intermediate save is itself valid).
        _post_and_get(webui, vm, DNSBL_PAGE, {"autoports_in": "", "autoproto_in": proto_orig or "any"}, proto_cfg)
        proto_baseline = helpers.config_get(vm, proto_cfg)
        # REJECT: adv-inbound ports ON + proto 'any' -> guard fires -> save aborts,
        # config UNCHANGED (autoproto_in stays at proto_baseline; ports stays cleared).
        got = _post_and_get(webui, vm, DNSBL_PAGE, {"autoports_in": "on", "autoproto_in": "any"}, proto_cfg)
        assert got == proto_baseline, (
            f"adv-inbound 'Any' guard must abort the save (autoproto_in unchanged at {proto_baseline!r}), got {got!r}"
        )
        assert helpers.config_get(vm, ports_cfg) != "on", "the rejected save must not have enabled autoports_in"
    finally:
        # Leave adv-inbound OFF and autoproto_in at its original value.
        webui.post(DNSBL_PAGE, {"autoports_in": ports_orig, "autoproto_in": proto_orig or "any"}, timeout=SAVE_TIMEOUT)


# --------------------------------------------------------------------------- #
# ADR-13 "Create VIPs automatically" (pfb_dnsvip_auto) -- driven via the DNSBL FORM
#
# The auto-VIP LIFECYCLE (config toggle -> VIP created/removed -> DNS sinks) is
# already covered by the smoke matrix (test_smoke_matrix.py) via the config helper
# `set_dnsvip_auto`. The UI tier's DISTINCT value is proving the DNSBL settings
# PAGE persists pfb_dnsvip_auto through a real CSRF form POST, with the same
# package machinery (pfb_create_dnsbl -> pfb_manage_dnsbl_vip) then provisioning
# the marked VIP end-to-end. Auto picks 172.16.53.1 (issue #473's first Class-B
# candidate, free in this topology), distinct from the manual VIP at 10.10.10.1
# (dnsbl_vip_ready), so the two coexist on one VM.
#
# TODO(ADR-12): add update-hooks UI coverage (add/toggle/remove a hook row + its
# config persistence) once ADR-12 lands on devel -- it is not merged there yet.
# --------------------------------------------------------------------------- #

DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
AUTO_VIP_CFG = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip_auto"


def test_dnsvip_auto_form_provisions_and_removes_marked_vip(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    dnsbl_vip_ready: None,
) -> None:
    """Ticking 'Create VIPs automatically' in the DNSBL FORM provisions the marked VIP.

    UI-faithful end-to-end with the CLAUDE.md transition rule (assert before-state,
    then prove the form POST caused the change):

    * BEFORE: pfb_dnsvip_auto is off in config and no package-owned pfB_AUTO_VIP_v4
      exists.
    * ENABLE via the form: the CSRF POST must PERSIST pfb_dnsvip_auto=on (the
      UI-specific assertion -- config.xml, not the HTTP body); the next Force
      Update runs pfb_create_dnsbl('enabled') -> pfb_manage_dnsbl_vip, which
      creates the marked VIP at 172.16.53.1 and brings it up live on lo0.
    * DISABLE via the form: the POST persists it off; a Force Update removes the
      marked VIP from config AND lo0.

    Oracle = effective box state (marked_vip_subnet / ifconfig), never the HTTP
    response. The manual VIP at 10.10.10.1 (dnsbl_vip_ready) is untouched. Left
    clean (auto off, marked VIP gone) for the sibling flows in `finally`.

    A DNSBL alias must be configured (write_local_feed + inject) for the Force
    Update to actually run pfb_create_dnsbl('enabled') -> pfb_manage_dnsbl_vip: a
    bare `update` with no DNSBL list does NOT reach the VIP-provisioning pass (the
    same setup the smoke matrix uses via CaseContext). The feed is a LOCAL file
    under /var/db/pfblockerng, so the update needs no egress. reload uses the full
    `update` scope (not the targeted `updatednsbl`, which skips the VIP pass), with
    egress open -- so this drives inject()+reload() directly rather than via
    CaseContext (whose body runs with egress BLOCKED).
    """
    vm = smoke_vm
    # A DNSBL list so the Force Update has work and runs the VIP-provisioning pass.
    domain = helpers.unique_domain("uiautovip")
    feed_path = helpers.write_local_feed(vm, "ui_autovip.txt", f"{domain}\n")
    spec = helpers.DnsblCase(aliasname="uiautovip", feed_url=feed_path, header="uiautovip", mode=helpers.DnsblMode.VIP)
    # DNSBL must be enabled so the Force Update runs pfb_create_dnsbl in 'enabled'
    # mode; configure the alias; start from a known baseline (auto off).
    helpers.set_dnsbl_enabled(vm, True)
    helpers.set_dnsvip_auto(vm, False)
    helpers.inject(vm, spec)
    try:
        # BEFORE.
        assert helpers.config_get(vm, AUTO_VIP_CFG) != "on", "pfb_dnsvip_auto already on before the form POST"
        assert helpers.marked_vip_subnet(vm, helpers.AUTO_VIP_DESCR_V4) == "", (
            "pfB_AUTO_VIP_v4 present before auto-create was enabled via the form"
        )

        # ENABLE through the real DNSBL form; the PAGE must persist the setting.
        resp = webui.post(DNSBL_PAGE, {"pfb_dnsvip_auto": "on"}, timeout=300.0)
        assert not looks_like_login_page(resp.text), "DNSBL POST returned the login form (session lost)"
        assert helpers.config_get(vm, AUTO_VIP_CFG) == "on", (
            "the DNSBL form POST did not persist pfb_dnsvip_auto=on to config.xml"
        )
        # The next full Force Update provisions the marked VIP (same path as the matrix).
        helpers.reload(vm, "update")
        assert helpers.marked_vip_subnet(vm, helpers.AUTO_VIP_DESCR_V4) == helpers.AUTO_VIP_IP4, (
            f"auto VIP not created at {helpers.AUTO_VIP_IP4} after the form enabled it: "
            f"got {helpers.marked_vip_subnet(vm, helpers.AUTO_VIP_DESCR_V4)!r}"
        )
        assert helpers.vip_alias_live(vm, helpers.AUTO_VIP_IP4), (
            f"auto VIP {helpers.AUTO_VIP_IP4} not live on lo0 (ifconfig) after the form enabled it"
        )

        # DISABLE through the form; persisted off, then the Force Update removes it.
        resp = webui.post(DNSBL_PAGE, {"pfb_dnsvip_auto": ""}, timeout=300.0)
        assert not looks_like_login_page(resp.text), "DNSBL un-POST returned the login form"
        assert helpers.config_get(vm, AUTO_VIP_CFG) != "on", "the DNSBL form POST did not clear pfb_dnsvip_auto"
        helpers.reload(vm, "update")
        assert helpers.marked_vip_subnet(vm, helpers.AUTO_VIP_DESCR_V4) == "", (
            "auto VIP not removed from config after unticking the form setting"
        )
        assert not helpers.vip_alias_live(vm, helpers.AUTO_VIP_IP4), (
            f"auto VIP {helpers.AUTO_VIP_IP4} still live on lo0 after the form disabled it"
        )
    finally:
        # Leave the box clean for the sibling flows: auto off + drop the derived
        # state (reset = clearip/cleardnsbl + a blocking filter sync).
        helpers.set_dnsvip_auto(vm, False)
        helpers.reset(vm)


# ---------------------------------------------------------------------------
# Issue #2308 — Update page Run Now leaves the scheduled tick's last_run alone
# ---------------------------------------------------------------------------

_ENABLE_CB_CFG = "installedpackages/pfblockerng/config/0/enable_cb"
_LEDGER_PATH = f"{helpers.PFB_DBDIR}/pfb_due_ledger.json"


def _cron_last_run(vm: helpers.SmokeVM) -> int | None:
    """The one ledger field a Run Now must never advance.

    Not byte-identity, and not the whole document. Every pass ends in
    pfb_schedule_cache_refresh_locked() (pfblockerng_apply.inc), which rewrites
    pfb_due_ledger.json in full -- _meta, the cron row, every extra row -- and sets
    next_due to wall-clock time whenever the plan is due. That republication is the
    pass's own, so comparing it is comparing something Run Now is entitled to change.

    last_run is different: it moves only through pfb_schedule_state_record_outcome(), whose
    feed-pass call sites are gated on the $pfb flag scheduled_runtime_cron (pfblockerng_apply.inc)
    or on the local $scheduled_runtime of pfblockerng_sync_cron() (pfblockerng_cron.inc), and
    which pfblockerng_tick() calls for its own Extras. Only pfblockerng_sync_cron(FALSE, ...) sets
    those; the pfb_trigger pass a manual Run Now dispatches never does. That is the ownership
    boundary this test holds.
    """
    result = vm.ssh("/bin/cat", _LEDGER_PATH, timeout=30.0)
    assert result.returncode == 0, (
        f"{_LEDGER_PATH} is missing, so this test would assert nothing -- "
        "pfBlockerNG must be enabled and have published a ledger before Run Now is exercised"
    )
    try:
        document = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{_LEDGER_PATH} is not valid JSON: {exc}") from exc
    cron = document.get("cron")
    if not isinstance(cron, dict):
        # No cron row: the box has no schedule configured, so the tick has never recorded a
        # run. That is a state to hold, not an error -- a Run Now must not create one.
        return None
    return int(cron.get("last_run", 0))


def _assert_tick_run_not_claimed(before: int | None, after: int | None, scope: str) -> None:
    """A Run Now must not record the tick's run, whether or not one exists yet.

    On a box with no schedule configured the ledger carries no cron row at all, so the
    strongest available statement is that a manual pass does not invent one. Where a row
    does exist, last_run must not move. The off-appliance
    UpdateRunNowScheduleOwnershipTest holds the dispatch-level version (the ledger bytes are
    identical across the Run Now dispatch, with no pass executed), and DueLedgerTest pins
    both branches of the deferral write.

    Removal is treated as a failure only because the callers sample ``before`` from a cache
    rebuilt for the current config (_regenerate_schedule_cache) and read ``after`` once the
    pass has ended. The pass tail republishes the cache from config, so a row that belonged
    to a config since replaced legitimately disappears -- that is the pass tidying a stale
    file, not an ownership breach, and it is why an unreconciled baseline cannot be compared.
    Against a coherent baseline nothing in this harness turns the schedule off mid-test --
    each lane boots its own VM and runs one test stream, and a General save never reaches
    the pass tail that rewrites this file -- so a vanished row is a real change. In
    production a concurrent admin disabling the schedule would drop the row legitimately, so
    this is a fact about the harness rather than a product invariant.
    """
    assert not (after is None and before is not None), (
        f"{scope} Run Now removed the cron entry, and nothing in this test disables the schedule"
    )
    if after is None:
        return
    if before is None:
        assert after == 0, (
            f"{scope} Run Now created a cron entry claiming last_run={after} -- "
            "the next locked tick owns recording its own run"
        )
        return
    assert after <= before, (
        f"{scope} Run Now advanced cron.last_run from {before} to {after} -- the next locked tick owns that"
    )


def _regenerate_schedule_cache(vm: helpers.SmokeVM) -> None:
    """Rebuild the derived due ledger from the config this test starts with.

    The per-test isolation restore (conftest ``_ui_pfb_isolation``) puts config.xml back but
    not the ledger derived from it: a sibling that added a scheduled group and ran a pass
    leaves a cron row for a config that no longer exists. Sampling that row as the baseline
    would blame Run Now for the pass tail's republication.
    """
    helpers.wait_no_active_pfb_task(vm)  # regeneration skips while a pass holds the scheduler locks
    result = helpers.php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "pfb_global();\n"
        "echo pfb_schedule_cache_regenerate() ? 'REGEN_OK' : 'REGEN_FAILED';",
    )
    assert result.returncode == 0 and "REGEN_OK" in result.stdout, (
        "pfb_schedule_cache_regenerate() did not rebuild the due ledger from the restored config:\n"
        f"  rc={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
    )


_PASS_END_MARKER = "UPDATE PROCESS ENDED"


def _run_now_to_completion(webui: WebUI, vm: helpers.SmokeVM, scope: str) -> None:
    """Submit Run Now for ``scope`` and return once its detached pass has ended.

    pfb_runnow() answers before the pass exists, so neither the POST response nor ps(1)
    says anything about completion: "no process" is true before the child spawns as well as
    after it exits. The pass logs its end marker after its publication attempt for the
    schedule cache, so a marker beyond the pre-POST count means the ledger read next is the
    one this pass left behind. The child outlives its marker, and the next dispatch is
    skipped while it lives, hence the final drain. Expiry of the watchdog is a stuck run,
    never a verdict.
    """
    helpers.wait_no_active_pfb_task(vm)  # a live task makes the page skip the dispatch
    ended_before = helpers.count_log_marker(vm, helpers.PFB_LOG, _PASS_END_MARKER)
    resp = webui.post(
        UPDATE_PAGE,
        overrides={"pfb_scope": scope},
        submit=("run", "Run Now"),
        timeout=SAVE_TIMEOUT,
    )
    assert not looks_like_login_page(resp.text), f"scope={scope} POST returned the login form (session lost)"
    assert f"Running: scope={scope}" in resp.text, (
        f"scope={scope} Run Now did not dispatch: no 'Running:' status in the POST response "
        "(skipped by the active-task guard, or the POST never reached the handler)"
    )
    try:
        helpers.wait_until(
            lambda: helpers.count_log_marker(vm, helpers.PFB_LOG, _PASS_END_MARKER) > ended_before,
            timeout=120.0,
            interval=1.0,
        )
    except RuntimeError as exc:
        raise RuntimeError(
            f"{exc}; scope={scope} Run Now never logged {_PASS_END_MARKER!r} past its {ended_before} earlier ones"
        ) from exc
    helpers.wait_no_active_pfb_task(vm)


def _assert_run_now_leaves_tick_run_alone(
    webui: WebUI, vm: helpers.SmokeVM, *, row_required: bool, own_list: tuple[str, str] | None = None
) -> None:
    """Hold the ownership boundary across Run Now for scope=ip, then scope=both.

    ``row_required`` says the fixture schedules something, so the rebuilt ledger must carry the
    tick's cron row; without one the assertions below could only prove that no row is invented.

    A row alone does not make an advance visible: the outcome is recorded inside a pass's
    fresh-download branch. A pass skips that branch when the list's published file exists, and
    can republish the list without fetching when its ``.orig`` copy exists (a reload, or a
    failed download that restores it). ``own_list`` is that pair, (published file, ``.orig``
    copy), for the test's own list. Both are removed and shown gone before each act, so the list
    can only come back by a fetch, and the published file must be back after it.
    """

    def drop_list() -> None:
        if own_list is not None:
            vm.ssh("/bin/rm", "-f", *own_list)
            for path in own_list:
                assert vm.ssh("/bin/test", "-f", path).returncode == 1, (
                    f"{path} survived its removal, so the next pass could skip fetching the list"
                )

    def assert_fetched(scope: str) -> None:
        if own_list is not None:
            assert vm.ssh("/bin/test", "-f", own_list[0]).returncode == 0, (
                f"scope={scope} Run Now did not republish {own_list[0]}: the pass never fetched the list, "
                "so the branch that records a scheduled outcome was not exercised"
            )

    _regenerate_schedule_cache(vm)
    before_ip = _cron_last_run(vm)
    assert before_ip is not None or not row_required, (
        "the rebuilt ledger has no cron row for a scheduled baseline, so a last_run advance could not be seen"
    )

    # ACT 1: scope=ip — a partial run must not claim the tick's run.
    drop_list()
    _run_now_to_completion(webui, vm, "ip")
    assert_fetched("ip")
    _assert_tick_run_not_claimed(before_ip, _cron_last_run(vm), "scope=ip")

    # ACT 2: a full pass must leave the same ownership boundary intact.
    before_both = _cron_last_run(vm)
    drop_list()
    _run_now_to_completion(webui, vm, "both")
    assert_fetched("both")
    _assert_tick_run_not_claimed(before_both, _cron_last_run(vm), "scope=both")


def test_update_runnow_does_not_publish_schedule_cache(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Run Now never claims the scheduled tick's ``cron.last_run``, nor invents a cron row.

    Scenario: scope-guard — partial scope=ip must NOT advance cron.last_run.
      Background: pfBlockerNG deployed and enabled; no feeds configured (fast run).

    Given pfBlockerNG is enabled and the derived schedule cache matches the current config,
    When Run Now is submitted for partial and full scopes and each pass has ended,
    Then no cron row has appeared claiming a run (and ``cron.last_run`` never advances).

    Every pass republishes the whole cache from config in its tail, so the file itself
    legitimately changes; only the tick's durable last_run belongs to the scheduled tick. A
    sibling's config restore leaves a ledger for the config it replaced, which is why the
    baseline is rebuilt first and why the samples bracket a completed pass. With nothing
    scheduled there is no row to advance: the sibling below holds that branch.
    """
    vm = smoke_vm
    # Ensure pfBlockerNG is enabled; restore the original state at the end.
    original_enabled = helpers.config_get(vm, _ENABLE_CB_CFG)
    if original_enabled != "on":
        helpers.set_package_enabled(vm, True)

    try:
        _assert_run_now_leaves_tick_run_alone(webui, vm, row_required=False)

        # Re-render the Update page and confirm the Schedule section is present.
        page_resp = webui.get(UPDATE_PAGE)
        assert "Schedule" in page_resp.text, (
            "Schedule section missing after Run Now re-render — ledger section not rendered"
        )

    finally:
        if original_enabled != "on":
            helpers.set_package_enabled(vm, False)


def test_update_runnow_does_not_advance_a_scheduled_ticks_last_run(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Run Now never claims the ``cron.last_run`` of a schedule that exists.

    Scenario: scope-guard on a scheduled box — a manual pass must NOT record the tick's run.
      Background: pfBlockerNG enabled with one IPv4 list on the EveryDay schedule, fed from a
      local file so the pass needs no egress.

    Given the rebuilt ledger carries the tick's cron row for that list,
    And the list's published file and its ``.orig`` copy are removed before each pass, so the
    list can only come back by a fetch,
    When Run Now is submitted for scope=ip and scope=both and each pass has ended,
    Then the list was republished, the cron row is still there and its ``last_run`` has not
      advanced.

    The unscheduled sibling above has no row to compare, so a pass that wrongly recorded the
    tick's outcome would go unseen there. Here the same boundary has a row to move, and a
    pass that fetches, which is where that outcome is recorded.
    """
    vm = smoke_vm
    feed_path = helpers.write_local_feed(vm, "ui_runnow_sched.txt", "198.51.100.7\n")
    # What a fetch of this list leaves behind; the config restore does not own either file.
    own_list = (f"{helpers.PFB_DBDIR}/deny/uirunnowsched_v4.txt", f"{_IP_ORIG_DIR}/uirunnowsched_v4.orig")
    helpers.inject(vm, helpers.IpCase(aliasname="uirunnowsched", feed_url=feed_path, header="uirunnowsched"))
    try:
        _assert_run_now_leaves_tick_run_alone(webui, vm, row_required=True, own_list=own_list)
    finally:
        vm.ssh("/bin/rm", "-f", *own_list)
        helpers.reset(vm)  # drop the derived tables; the isolation fixture restores the config


def test_update_page_cron_status_reports_permanent_suppression_with_tick_installed(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Cron Status reports permanent smoke suppression with the fixed tick installed.

    ADR-43 installs one fixed ``*/15`` cron tick whenever pfBlockerNG is enabled.
    Issue #1204 added the harness's always-on ``.pfb_cron_disable`` sentinel. The
    no-sentinel healthy-cron status is pinned off-appliance by
    UpdateRunNowScheduleOwnershipTest.

    Scenario:
      Given pfBlockerNG is enabled and a full reload has installed the cron-tick cron,
      And /etc/crontab actually contains the ``pfblockerng.php cron-tick`` entry
        (precondition, so "not Missing" is meaningful and not a false pass from a
        disabled box),
      When the Update page is rendered,
      Then the Cron Status reports the permanent smoke suppression.

    """
    vm = smoke_vm
    flag = helpers.PFB_CRON_DISABLE_PATH
    original_enabled = helpers.config_get(vm, _ENABLE_CB_CFG)
    if original_enabled != "on":
        helpers.set_package_enabled(vm, True)
    try:
        # Install/refresh the cron-tick cron via a full reload (no feeds configured => no egress).
        helpers.reload(vm, "update")

        # PRECONDITION (effective state, not the HTTP body): the cron-tick IS in the crontab.
        crontab = vm.ssh("/usr/bin/grep", "pfblockerng.php cron-tick", "/etc/crontab")
        assert crontab.returncode == 0 and "cron-tick" in crontab.stdout, (
            "cron-tick cron absent from /etc/crontab after an enabled reload "
            f"(rc={crontab.returncode} stdout={crontab.stdout!r}) — "
            "cannot assert the page reports a scheduled tick"
        )

        body = webui.get(UPDATE_PAGE).text
        assert not looks_like_login_page(body), "Update page GET returned the login form (session lost)"
        assert f"[ Disabled by {flag} ]" in body, "Cron Status must report the permanent smoke suppression"
    finally:
        if original_enabled != "on":
            helpers.set_package_enabled(vm, False)


# ---------------------------------------------------------------------------
# Force mode — Download / Both sidecar-clear wiring (ADR-43)
#
# These tests prove that pfb_force_clear_validators() is called by the handler
# and clears the right sidecar files before dispatching forcecheck.
#
# Full re-fetch / reload-if-changed / reload-all behaviour requires configured
# feeds and is validated on a maintainer live-VM run; the hermetic harness has
# no feeds, so these tests pin the side-effect (sidecar removal) only.
# ---------------------------------------------------------------------------

_IP_ORIG_DIR = f"{helpers.PFB_DBDIR}/original"
_DNSBL_ORIG_DIR = f"{helpers.PFB_DBDIR}/dnsblorig"


def test_force_mode_download_clears_validators(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Force=Download clears .orig.etag before dispatching forcecheck.

    Scenario: Download mode removes validator sidecars for in-scope feeds.
      Background: pfBlockerNG deployed and enabled.

    Given a synthetic feedA.orig.etag sidecar planted in the IP orig dir,
    And the .orig.etag file EXISTS (pre-state confirmed),

    When the Update page Run Now form is submitted with pfb_force_mode=download
      and pfb_scope=ip,

    Then the .orig.etag sidecar is GONE (the handler cleared it before dispatch) —
      proving pfb_force_clear_validators() was called with the correct dir and
      clear_hashes=FALSE.

    Red→green: before this change, force=download did not exist and no sidecar
    was cleared; the test would fail on the assertFileDoesNotExist equivalent.
    """
    vm = smoke_vm
    original_enabled = helpers.config_get(vm, _ENABLE_CB_CFG)
    if original_enabled != "on":
        helpers.set_package_enabled(vm, True)

    # Plant a synthetic validator sidecar under the IP orig dir.
    sidecar_etag = f"{_IP_ORIG_DIR}/pfbtest.orig.etag"
    try:
        # Ensure the orig dir exists and plant the sidecar.
        mk = subprocess.run(
            vm.ssh_argv("/bin/mkdir", "-p", _IP_ORIG_DIR),
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        assert mk.returncode == 0, f"mkdir {_IP_ORIG_DIR} failed: {mk.stderr!r}"

        plant = subprocess.run(
            vm.ssh_argv("tee", sidecar_etag),
            input='"test-etag-download"',
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        assert plant.returncode == 0, f"plant {sidecar_etag} failed: {plant.stderr!r}"

        # BEFORE: confirm the sidecar exists.
        before = vm.ssh("/bin/test", "-f", sidecar_etag)
        assert before.returncode == 0, f"{sidecar_etag} not found after planting — cannot prove the POST caused removal"

        # ACT: POST force_mode=download, scope=ip. Wait for a quiescent box first — the page's
        # guard skips Run Now (and the sidecar clear) if a prior test's run is still alive.
        helpers.wait_no_active_pfb_task(vm)
        resp = webui.post(
            UPDATE_PAGE,
            overrides={"pfb_scope": "ip", "pfb_force_mode": "download"},
            submit=("run", "Run Now"),
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "force=download POST returned the login form (session lost)"

        # AFTER: forcecheck is detached, so consume the sidecar-removal event instead of
        # racing the child immediately after the POST returns.
        assert helpers.wait_until(
            lambda: vm.ssh("/bin/test", "-f", sidecar_etag).returncode == 1,
            timeout=25.0,
        ), (
            f"{sidecar_etag} still exists after force=download POST — "
            "pfb_force_clear_validators(clear_hashes=FALSE) was not called for scope=ip"
        )

    finally:
        # Clean up: remove any leftover sidecar; restore enable state.
        vm.ssh("/bin/rm", "-f", sidecar_etag)
        if original_enabled != "on":
            helpers.set_package_enabled(vm, False)


def test_force_mode_both_clears_hash_sidecars(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Force=Both clears .orig.etag AND .orig.xxhash128 before dispatching forcecheck.

    Scenario: Both mode removes validator AND hash sidecars in EVERY in-scope orig dir.

    Given synthetic pfbtest.orig.etag AND pfbtest.orig.xxhash128 planted in BOTH the IP
      orig dir and the DNSBL orig dir,
    And all four files EXIST (pre-state confirmed),

    When the Update page is submitted with pfb_force_mode=both and pfb_scope=both,

    Then all four sidecars are GONE — proving pfb_force_clear_validators(clear_hashes=TRUE)
      ran over the scope=both dir set (both $pfb['origdir'] and $pfb['dnsorigdir']).

    scope=both is used deliberately so this covers the both-branch of the handler's
    scope→dirs map (both dirs at once); scope=dnsbl-alone is symmetric to the scope=ip
    download test and is the one documented out-of-CI gap.

    Red→green: before this change, force=both did not exist; no sidecar was cleared.
    """
    vm = smoke_vm
    original_enabled = helpers.config_get(vm, _ENABLE_CB_CFG)
    if original_enabled != "on":
        helpers.set_package_enabled(vm, True)

    # One etag + one hash sidecar in EACH in-scope orig dir (IP + DNSBL).
    planted = [
        (f"{_IP_ORIG_DIR}/pfbtest.orig.etag", '"test-etag-both"'),
        (f"{_IP_ORIG_DIR}/pfbtest.orig.xxhash128", "deadbeef"),
        (f"{_DNSBL_ORIG_DIR}/pfbtest.orig.etag", '"test-etag-both"'),
        (f"{_DNSBL_ORIG_DIR}/pfbtest.orig.xxhash128", "deadbeef"),
    ]
    try:
        for orig_dir in (_IP_ORIG_DIR, _DNSBL_ORIG_DIR):
            mk = subprocess.run(
                vm.ssh_argv("/bin/mkdir", "-p", orig_dir),
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            assert mk.returncode == 0, f"mkdir {orig_dir} failed: {mk.stderr!r}"

        for path, content in planted:
            p = subprocess.run(
                vm.ssh_argv("tee", path),
                input=content,
                capture_output=True,
                text=True,
                timeout=30.0,
                check=False,
            )
            assert p.returncode == 0, f"plant {path} failed: {p.stderr!r}"

        # BEFORE: every planted sidecar must exist.
        for path, _ in planted:
            r = vm.ssh("/bin/test", "-f", path)
            assert r.returncode == 0, f"{path} not found before POST — cannot prove the POST caused removal"

        # ACT: scope=both exercises both orig dirs. Wait for a quiescent box first — the page's
        # guard skips Run Now (and the sidecar clear) if a prior test's run is still alive.
        helpers.wait_no_active_pfb_task(vm)
        resp = webui.post(
            UPDATE_PAGE,
            overrides={"pfb_scope": "both", "pfb_force_mode": "both"},
            submit=("run", "Run Now"),
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "force=both POST returned the login form (session lost)"

        # AFTER: forcecheck is detached, so consume the removal event instead of racing
        # the child immediately after the POST returns.
        assert helpers.wait_until(
            lambda: all(vm.ssh("/bin/test", "-f", path).returncode == 1 for path, _ in planted),
            timeout=25.0,
        ), (
            "sidecars still exist after force=both/scope=both POST — "
            "pfb_force_clear_validators(clear_hashes=TRUE) did not clear every in-scope orig dir"
        )

    finally:
        for path, _ in planted:
            vm.ssh("/bin/rm", "-f", path)
        if original_enabled != "on":
            helpers.set_package_enabled(vm, False)


def test_force_mode_parse_keeps_sidecars(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Force=Parse reparses cached lists (reuse=on) and does NOT clear any sidecars.

    Scenario: Parse is the one Force mode that takes the reuse=on path — reparse cached,
      no re-download — so it must NOT touch the conditional-GET sidecars (unlike
      Download/Both, which clear them to force a re-fetch).

    Given a synthetic pfbtest.orig.etag in the IP orig dir,
    And the .orig.etag EXISTS (pre-state confirmed),

    When the Update page is submitted with pfb_force_mode=parse and pfb_scope=ip,

    Then the .orig.etag sidecar STILL EXISTS afterwards — proving Parse routes to
      pfb_runnow(force=TRUE) and does NOT call pfb_force_clear_validators.

    Red→green: before this change there was no pfb_force_mode dispatch split; this pins
    that Parse and Download/Both take different paths (the former never clears sidecars).
    """
    vm = smoke_vm
    original_enabled = helpers.config_get(vm, _ENABLE_CB_CFG)
    if original_enabled != "on":
        helpers.set_package_enabled(vm, True)

    sidecar_etag = f"{_IP_ORIG_DIR}/pfbtest.orig.etag"
    try:
        mk = subprocess.run(
            vm.ssh_argv("/bin/mkdir", "-p", _IP_ORIG_DIR),
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        assert mk.returncode == 0, f"mkdir {_IP_ORIG_DIR} failed: {mk.stderr!r}"

        plant = subprocess.run(
            vm.ssh_argv("tee", sidecar_etag),
            input='"test-etag-parse"',
            capture_output=True,
            text=True,
            timeout=30.0,
            check=False,
        )
        assert plant.returncode == 0, f"plant {sidecar_etag} failed: {plant.stderr!r}"

        # BEFORE: the sidecar exists.
        before = vm.ssh("/bin/test", "-f", sidecar_etag)
        assert before.returncode == 0, f"{sidecar_etag} not found after planting — cannot prove non-removal"

        # ACT: Parse. Wait for quiescence first (the page skips Run Now if a task runs).
        helpers.wait_no_active_pfb_task(vm)
        resp = webui.post(
            UPDATE_PAGE,
            overrides={"pfb_scope": "ip", "pfb_force_mode": "parse"},
            submit=("run", "Run Now"),
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "force=parse POST returned the login form (session lost)"

        # AFTER: Parse must NOT clear the sidecar (reuse=on path, not the forcecheck clear).
        after = vm.ssh("/bin/test", "-f", sidecar_etag)
        assert after.returncode == 0, (
            f"{sidecar_etag} was removed after force=parse POST — Parse must take the reuse=on "
            "path (reparse cached, no sidecar clear), NOT the Download/Both clear path"
        )
    finally:
        vm.ssh("/bin/rm", "-f", sidecar_etag)
        if original_enabled != "on":
            helpers.set_package_enabled(vm, False)


# --------------------------------------------------------------------------- #
# Setup wizard Finish refused (issue #3515): a stored Resolver marker that is no snapshot, a missing feeds
# catalog, or a valid snapshot whose Resolver restore the config lock blocks. Finish refuses before the sweep,
# so the marker, the package config and the masterfile stay as stored, and the Finalize step (index 4, the
# <id>5</id> step) renders with its Finish and Skip controls.
# --------------------------------------------------------------------------- #

WIZARD_FINISH_PATH = "/wizard.php?xml=pfblockerng_wizard.xml&stepid=4"
PFB_INC_PATH = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
PFB_FEEDS_JSON = "/usr/local/www/pfblockerng/pfblockerng_feeds.json"
PFB_DNS_SAVED_CFG = "installedpackages/pfblockerngdns/config/0/pfb_dns_saved"
PFB_MASTERFILE = "/var/db/pfblockerng/masterfile"
WIZARD_CONFIG_BACKUP = "/root/pfb_wizard_finish_config.xml"
WIZARD_MASTERFILE_BACKUP = "/root/pfb_wizard_finish_masterfile.bak"
WIZARD_FEEDS_BACKUP = "/root/pfb_wizard_finish_feeds.json.bak"
WIZARD_LOCK_DIR = "/tmp/pfb3517_wizard_lock"
RECOVERY_REFUSAL = "so what the Resolver was before cannot be confirmed and pfBlockerNG was not reset"
OWNED_REFUSAL = "the DNS Resolver could not be put back"
FEEDS_REFUSAL = "Feeds database missing"
REFUSALS = (RECOVERY_REFUSAL, OWNED_REFUSAL, FEEDS_REFUSAL)
_RESOLVER_SNAPSHOT = json.dumps(
    {
        "active_interface": {"present": True, "value": "lan"},
        "enablessl": {"present": False, "value": None},
        "custom_options": {"present": True, "value": ""},
    }
).encode()
_VALID_SNAPSHOT = base64.b64encode(_RESOLVER_SNAPSHOT).decode("ascii")
_PROBE_LOCK_PHP = (
    'require_once("globals.inc"); umask(077); $x = fopen("{$g["varrun_path"]}/pfb_dns_config.lock", "c"); '
    'echo ($x !== FALSE && flock($x, LOCK_EX | LOCK_NB)) ? "ACQUIRED" : "NULL";'
)


def _truncated_snapshot() -> str:
    """A real snapshot's base64 cut short: strict base64 still decodes the cut string, but its JSON does not parse."""
    return _VALID_SNAPSHOT[: len(_VALID_SNAPSHOT) // 2]


@dataclass(frozen=True)
class _FinishCase:
    """A refused Finish: the stored marker, the guard branch it takes ('10' owned, '01' raw-only recovery), the
    refusal it must render, and the hold the box keeps for it ('feeds', 'lock', or '' for none)."""

    marker: str
    guard: str
    refusal: str
    holds: str = ""


FINISH_CASES = {
    # Markers that are no snapshot and have no block in Custom Options: the raw-only recovery branch.
    "zero": _FinishCase("0", "01", RECOVERY_REFUSAL),
    "truncated-snapshot": _FinishCase(_truncated_snapshot(), "01", RECOVERY_REFUSAL),
    "non-json": _FinishCase(base64.b64encode(b"not a Resolver snapshot").decode("ascii"), "01", RECOVERY_REFUSAL),
    # A valid snapshot: the feeds catalog is checked before any Resolver work, so the marker is never touched.
    "feeds-missing": _FinishCase(_VALID_SNAPSHOT, "10", FEEDS_REFUSAL, holds="feeds"),
    # A valid snapshot whose Resolver restore the held config lock blocks: owned, so the refusal names the Resolver.
    "resolver-locked": _FinishCase(_VALID_SNAPSHOT, "10", OWNED_REFUSAL, holds="lock"),
}


def _guest_ok(vm: helpers.SmokeVM, *argv: str, timeout: float = 60.0) -> None:
    result = vm.ssh(*argv, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"guest command {argv!r} failed: rc={result.returncode} stderr={result.stderr!r}")


def _guard_branch(vm: helpers.SmokeVM) -> str:
    """The Finish guard's view of the stored marker: owns the Resolver, then recovery required ('10', '01', ...)."""
    pre = f"require_once({helpers._php_str(PFB_INC_PATH)});\nglobal $pfb; pfb_global();"
    expr = "(pfb_dns_proxy_owns_resolver() ? '1' : '0') . (pfb_dns_proxy_recovery_required() ? '1' : '0')"
    return helpers._php_read_scalar(vm, pre, expr, timeout=120.0)


@contextlib.contextmanager
def _feeds_catalog_removed(vm: helpers.SmokeVM) -> Iterator[None]:
    """Move the packaged feeds catalog aside for the body; put it back from a backup and verify it after."""
    _guest_ok(vm, "/bin/cp", "-p", PFB_FEEDS_JSON, WIZARD_FEEDS_BACKUP)
    try:
        _guest_ok(vm, "/bin/rm", "-f", PFB_FEEDS_JSON)
        yield
    finally:
        _guest_ok(vm, "/bin/cp", "-p", WIZARD_FEEDS_BACKUP, PFB_FEEDS_JSON)
        _guest_ok(vm, "/usr/bin/cmp", "-s", WIZARD_FEEDS_BACKUP, PFB_FEEDS_JSON)


@contextlib.contextmanager
def _config_lock_held(vm: helpers.SmokeVM) -> Iterator[None]:
    """Hold the pfB-DNS settings lock (pfb_dns_config.lock) in another process for the body, as a concurrent save does.

    The holder is the aborted-removal case's holder (test_smoke_dns_proxy.py): it touches the ready file once it holds
    the lock, then waits for the go file under a bound and unlocks. The body runs only once the holder is observed
    either holding the lock (ready file) or ending before it did (failed file, written by its shutdown function).
    The finally releases the holder and kills it if it is still running.
    """
    ready, go = f"{WIZARD_LOCK_DIR}/ready", f"{WIZARD_LOCK_DIR}/go"
    failed = f"{WIZARD_LOCK_DIR}/failed"
    _guest_ok(vm, "/bin/rm", "-rf", WIZARD_LOCK_DIR)
    _guest_ok(vm, "/bin/mkdir", "-p", WIZARD_LOCK_DIR)
    holder = (
        # Whatever ends the holder before it holds the lock (a refused lock, a fatal error) leaves the failed file
        "/* pfb_ui_wizard_lock_holder */ "
        f'register_shutdown_function(function () {{ if (!file_exists("{ready}")) {{ touch("{failed}"); }} }}); '
        'require_once("globals.inc"); umask(077); $k = fopen("{$g["varrun_path"]}/pfb_dns_config.lock", "c"); '
        "if ($k === FALSE || !flock($k, LOCK_EX)) { exit(1); } "
        f'touch("{ready}"); $i = 0; while (!file_exists("{go}") && $i++ < 1800) {{ usleep(100000); }} '
        "flock($k, LOCK_UN); fclose($k);"
    )
    vm.ssh(f"nohup {helpers.PHP_BIN} -r '{holder}' >/dev/null 2>&1 &")
    try:
        helpers.wait_until(
            lambda: helpers.hook_marker_exists(vm, ready) or helpers.hook_marker_exists(vm, failed),
            timeout=60.0,
            interval=1.0,
        )
        assert helpers.hook_marker_exists(vm, ready), (
            "the config-lock holder did not take pfb_dns_config.lock: expected the ready marker, the holder ended "
            f"first (failed marker present: {helpers.hook_marker_exists(vm, failed)}); holder: {holder}"
        )
        probe = vm.ssh(f"{helpers.PHP_BIN} -r '{_PROBE_LOCK_PHP}'").stdout.strip()
        assert probe == "NULL", f"a fresh process got pfb_dns_config.lock while the holder has it: {probe!r}"
        yield
    finally:
        vm.ssh(f"touch {go}")
        vm.ssh("/usr/bin/pkill", "-9", "-f", "pfb_ui_wizard_lock_hold[e]r")
        vm.ssh("/bin/rm", "-rf", WIZARD_LOCK_DIR)


def _assert_finalize_page(text: str, case: _FinishCase) -> None:
    """A refused Finish renders the Finalize step, not a step past the last one: its progress, title and controls."""
    progress = re.findall(r"Step \d+ of \d+", text)
    assert case.refusal in text, f"the refusal {case.refusal!r} is not on the refused page; progress {progress}"
    for other in REFUSALS:
        assert other == case.refusal or other not in text, f"a different refusal {other!r} is on the refused page"
    assert "Step 4 of 4" in text, f"Finish was refused, but the page is not the Finalize step; progress {progress}"
    assert re.search(r"<h2[^>]*>\s*pfBlockerNG Finalize\s*<", text), (
        f"the refused page has no Finalize title; progress {progress}"
    )
    for header in ("Project-Id-Version", "PACKAGE VERSION"):
        assert header not in text, f"the refused page shows gettext's PO header {header!r} as its title"
    for control in ("finish", "skip"):
        assert re.search(rf'<button\b[^>]*\bname="{control}"', text), (
            f"the refused Finalize page has no usable {control!r} button"
        )


@pytest.mark.parametrize("name", list(FINISH_CASES))
def test_a_refused_wizard_finish_keeps_the_data_and_renders_the_finalize_step(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    name: str,
) -> None:
    """A Finish refused for one reason keeps the stored data and renders the Finalize step with usable controls.

    Given a stored Resolver marker, the package config and the masterfile, and a box that refuses Finish for one reason
      (a marker that is no snapshot, a missing feeds catalog, or a valid snapshot whose restore the config lock blocks),
    When Finish is posted through the wizard form,
    Then the page is the Finalize step ("Step 4 of 4", its title, its Finish and Skip buttons, no PO header) and names
      that refusal only, and the marker, the package config, config.xml and the masterfile are exactly as stored.
    """
    case = FINISH_CASES[name]
    vm = smoke_vm
    token = uuid.uuid4().hex
    payload = f"uitest-3517-{token}"
    sentinel_cfg = "installedpackages/pfblockerngwizardsentinel/config/0/uitest"
    had_masterfile = vm.ssh("/bin/test", "-f", PFB_MASTERFILE).returncode == 0
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    if had_masterfile:
        _guest_ok(vm, "/bin/cp", "-p", PFB_MASTERFILE, WIZARD_MASTERFILE_BACKUP)
    try:
        assert vm.ssh("/bin/test", "-s", PFB_FEEDS_JSON).returncode == 0, "precondition: packaged feeds JSON is missing"
        _guest_ok(vm, f"printf '%s' {shlex.quote(payload)} > {shlex.quote(PFB_MASTERFILE)}")
        helpers.config_set(vm, sentinel_cfg, token)
        helpers.config_set(vm, PFB_DNS_SAVED_CFG, case.marker)
        marker_before = helpers.config_get_state(vm, PFB_DNS_SAVED_CFG)
        assert marker_before == (True, case.marker), f"precondition: marker not stored verbatim: {marker_before!r}"
        branch = _guard_branch(vm)
        assert branch == case.guard, f"precondition: guard branch is {branch!r}, expected {case.guard!r}"
        digest_before = helpers.pfb_config_digest(vm)

        with contextlib.ExitStack() as held:
            if case.holds == "feeds":
                held.enter_context(_feeds_catalog_removed(vm))
            elif case.holds == "lock":
                held.enter_context(_config_lock_held(vm))
            resp = webui.post(WIZARD_FINISH_PATH, {}, submit=("finish", "Finish"), timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp.text), "Finish POST returned the login form (session lost)"

        # The data first: a reset that wipes these fails here, for the reason that matters.
        marker_after = helpers.config_get_state(vm, PFB_DNS_SAVED_CFG)
        assert marker_after == (True, case.marker), f"Finish changed or swept the stored marker: {marker_after!r}"
        sentinel_after = helpers.config_get_state(vm, sentinel_cfg)
        assert sentinel_after == (True, token), f"Finish swept the pfBlockerNG config section: {sentinel_after!r}"
        assert helpers.pfb_config_digest(vm) == digest_before, "config.xml changed across the refused Finish"
        masterfile = vm.ssh("/bin/cat", PFB_MASTERFILE)
        assert masterfile.returncode == 0 and masterfile.stdout == payload, (
            f"Finish swept or changed the masterfile: rc={masterfile.returncode} stdout={masterfile.stdout!r}"
        )
        _assert_finalize_page(resp.text, case)
    finally:
        try:
            helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)
        finally:
            if had_masterfile:
                _guest_ok(vm, "/bin/cp", "-p", WIZARD_MASTERFILE_BACKUP, PFB_MASTERFILE)
            else:
                _guest_ok(vm, "/bin/rm", "-f", PFB_MASTERFILE)


WIZARD_DB_BACKUP = "/root/pfb_wizard_finish_db.tar"


def test_a_wizard_finish_with_no_concurrent_save_writes_the_reset_and_sweeps_the_files(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """issue #3558: Finish writes its reset under the pfB-DNS config lock and sweeps the package files once it let go.

    Given a Resolver pfB-DNS never moved (pfb_dns_saved empty), a pfBlockerNG config section and a masterfile,
    When Finish is posted through the wizard form and no other save runs,
    Then Finish hands over to the update page, the old section is gone, the wizard's defaults are in config.xml, the
      masterfile is swept, and pfb_dns_saved is still empty.
    """
    vm = smoke_vm
    token = uuid.uuid4().hex
    sentinel_cfg = "installedpackages/pfblockerngwizardsentinel/config/0/uitest"
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    _guest_ok(vm, "/usr/bin/tar", "-cf", WIZARD_DB_BACKUP, "-C", "/var/db", "pfblockerng", timeout=SAVE_TIMEOUT)
    try:
        assert vm.ssh("/bin/test", "-s", PFB_FEEDS_JSON).returncode == 0, "precondition: packaged feeds JSON is missing"
        _guest_ok(vm, f"printf '%s' {shlex.quote(token)} > {shlex.quote(PFB_MASTERFILE)}")
        helpers.config_set(vm, sentinel_cfg, token)
        helpers.config_set(vm, PFB_DNS_SAVED_CFG, "")
        assert _guard_branch(vm) == "00", "precondition: the Finish guard sees a Resolver pfB-DNS never moved"

        resp = webui.post(
            WIZARD_FINISH_PATH, {}, submit=("finish", "Finish"), timeout=SAVE_TIMEOUT, allow_redirects=False
        )
        assert not looks_like_login_page(resp.text), "Finish POST returned the login form (session lost)"

        location = resp.headers.get("Location", "")
        assert resp.status_code in (302, 303) and "pfblockerng_update.php?wizard=reload" in location, (
            f"Finish did not hand over to the update page: status {resp.status_code}, Location {location!r}, "
            f"refusals on the page: {[r for r in REFUSALS if r in resp.text]}"
        )
        sentinel_after = helpers.config_get_state(vm, sentinel_cfg)
        assert sentinel_after == (False, ""), f"Finish kept the old pfBlockerNG section: {sentinel_after!r}"
        enable = helpers.config_get_state(vm, "installedpackages/pfblockerng/config/0/enable_cb")
        assert enable == (True, "on"), f"the wizard's defaults are not in config.xml: enable_cb {enable!r}"
        group = helpers.config_get_state(vm, "installedpackages/pfblockerngdnsbl/config/0/aliasname")
        assert group == (True, "ADs_Basic"), f"the wizard's default DNSBL group is not in config.xml: {group!r}"
        # pfblockerng.sh touches an empty masterfile when it finds none, so the oracle is the content, not the path
        masterfile = vm.ssh("/bin/cat", PFB_MASTERFILE)
        assert token not in masterfile.stdout, f"Finish left the masterfile's content behind: {masterfile.stdout!r}"
        saved = helpers.config_get_state(vm, PFB_DNS_SAVED_CFG)
        assert saved[1] == "", f"Finish stored a Resolver snapshot no save made: {saved!r}"
    finally:
        try:
            helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)
        finally:
            _guest_ok(vm, "/bin/rm", "-rf", "/var/db/pfblockerng")
            _guest_ok(vm, "/usr/bin/tar", "-xf", WIZARD_DB_BACKUP, "-C", "/var/db", timeout=SAVE_TIMEOUT)
            _guest_ok(vm, "/bin/rm", "-f", WIZARD_DB_BACKUP)


WIZARD_DNSBL_STEP = "/wizard.php?xml=pfblockerng_wizard.xml&stepid=3"


def test_wizard_dnsbl_step_needs_no_vip_or_ports(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """issue #3539: the wizard's setup blocks with Null Blocking, so its DNSBL step needs no VIP and no ports.

    A manual-mode DNSBL step with neither a VIP nor ports moves on to the Finalize step; a port that is given
    must still be valid, so an invalid one keeps the step.
    """
    vm = smoke_vm
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    fields = {
        "pfb_dnsvip_auto": "",
        "pfb_dnsvip4": "none",
        "pfb_dnsvip6": "none",
        "pfb_dnsport": "",
        "pfb_dnsport_ssl": "",
    }
    try:
        resp = webui.post(WIZARD_DNSBL_STEP, fields, submit=("next", "Next"), timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp.text), "DNSBL step POST returned the login form (session lost)"
        assert re.search(r"<h2[^>]*>\s*pfBlockerNG Finalize\s*<", resp.text), (
            "without a VIP or ports the DNSBL step must move on to Finalize; "
            f"no VIP error shown={'no VIP configured' in resp.text}"
        )

        resp = webui.post(
            WIZARD_DNSBL_STEP, {**fields, "pfb_dnsport": "abc"}, submit=("next", "Next"), timeout=SAVE_TIMEOUT
        )
        assert "DNSBL Ports: A valid port must be defined." in resp.text, (
            "an invalid given port must keep the DNSBL step"
        )
    finally:
        helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)


def test_wizard_dnsbl_step_back_checks_the_ports_too(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The DNSBL step's Back button refuses a value that is not a port, like Next does.

    wizard.php stores the posted fields before the step's own check runs; Back used to leave ahead of
    that check, so a bad port was kept and later written into the DNSBL settings.
    """
    vm = smoke_vm
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    fields = {
        "pfb_dnsvip_auto": "",
        "pfb_dnsvip4": "none",
        "pfb_dnsvip6": "none",
        "pfb_dnsport": "",
        "pfb_dnsport_ssl": "",
    }
    try:
        resp = webui.post(
            WIZARD_DNSBL_STEP,
            {**fields, "pfb_dnsport": '"><img src=x title=t>'},
            submit=("back", "Back"),
            timeout=SAVE_TIMEOUT,
        )
        assert not looks_like_login_page(resp.text), "DNSBL step Back returned the login form (session lost)"
        assert "DNSBL Ports: A valid port must be defined." in resp.text, "Back must refuse a value that is not a port"
        assert '"><img src=x' not in resp.text, "the refused value must not be echoed back as markup"

        resp = webui.post(
            WIZARD_DNSBL_STEP,
            {**fields, "pfb_dnsport": "8081", "pfb_dnsport_ssl": "8443"},
            submit=("back", "Back"),
            timeout=SAVE_TIMEOUT,
        )
        assert "DNSBL Ports: A valid port must be defined." not in resp.text, "Back must still leave with valid ports"
    finally:
        helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)


_IPV6_VIP_ALONE = "an IPv4 VIP is required, an IPv6 VIP alone cannot serve the block page"


def test_wizard_dnsbl_step_refuses_an_ipv6_vip_alone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An IPv6 VIP with no IPv4 VIP stays on the DNSBL step, with the DNSBL page's message (issue #6255).

    Auto VIP is off. The IPv6 VIP is a real Localhost address, so the check is the missing-IPv4
    message and not "VIP not found". The pair is not written into the wizard's stored fields.
    """
    vm = smoke_vm
    vip6 = f"_vip{helpers.SMOKE_VIP6_UNIQID}"
    wizard_vip6 = "pfblockerng_wizard/step3/pfb_dnsvip6"
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    try:
        assert helpers.config_get_state(vm, wizard_vip6) == (False, ""), "the wizard has no IPv6 VIP stored yet"
        helpers.set_dnsbl_vip6(vm, True)
        fields = {
            "pfb_dnsvip_auto": "",
            "pfb_dnsvip4": "none",
            "pfb_dnsvip6": vip6,
            "pfb_dnsport": "8081",
            "pfb_dnsport_ssl": "8443",
        }
        digest = helpers.pfb_config_digest(vm)
        resp = webui.post(WIZARD_DNSBL_STEP, fields, submit=("next", "Next"), timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp.text), "DNSBL step POST returned the login form (session lost)"
        assert _IPV6_VIP_ALONE in resp.text, "the DNSBL step must refuse an IPv6 VIP with no IPv4 VIP"
        assert not re.search(r"<h2[^>]*>\s*pfBlockerNG Finalize\s*<", resp.text), (
            "the DNSBL step must stay put when only an IPv6 VIP is chosen"
        )
        assert helpers.config_get_state(vm, wizard_vip6) == (False, ""), "the refused IPv6 VIP must not be stored"
        assert helpers.pfb_config_digest(vm) == digest, "the refused DNSBL step must not write config.xml"
    finally:
        try:
            helpers.set_dnsbl_vip6(vm, False)
        finally:
            helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)


def test_wizard_finish_does_not_store_an_ipv6_vip_alone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Finish refuses an IPv6 VIP already stored with no IPv4 VIP, and does not rebuild the package (issue #6255)."""
    vm = smoke_vm
    vip6 = f"_vip{helpers.SMOKE_VIP6_UNIQID}"
    _guest_ok(vm, "/bin/cp", "/conf/config.xml", WIZARD_CONFIG_BACKUP)
    try:
        helpers.set_dnsbl_vip6(vm, True)
        helpers.config_set(vm, "pfblockerng_wizard/step3/pfb_dnsvip_auto", "")
        helpers.config_set(vm, "pfblockerng_wizard/step3/pfb_dnsvip4", "none")
        helpers.config_set(vm, "pfblockerng_wizard/step3/pfb_dnsvip6", vip6)
        digest = helpers.pfb_config_digest(vm)
        resp = webui.post(WIZARD_FINISH_PATH, {}, submit=("finish", "Finish"), timeout=SAVE_TIMEOUT)
        assert not looks_like_login_page(resp.text), "Finish POST returned the login form (session lost)"
        assert _IPV6_VIP_ALONE in resp.text, "Finish must refuse a stored IPv6 VIP with no IPv4 VIP"
        assert 'name="pfb_dnsvip6"' in resp.text, "Finish must show the DNSBL step, where the VIP can be changed"
        assert helpers.pfb_config_digest(vm) == digest, "the refused Finish must not write config.xml"
    finally:
        try:
            helpers.set_dnsbl_vip6(vm, False)
        finally:
            helpers.restore_pfb_config_baseline(vm, snapshot_path=WIZARD_CONFIG_BACKUP)
