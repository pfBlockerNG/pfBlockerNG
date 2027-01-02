"""Tier-B browser regression (#3517, #3538, #3555, #3557, #3583, #3771): the pfB-DNS settings on DNS General.

Drives a headless Chromium on the live ADR-04 smoke VM against DNS General (``pfblockerng_dns_general.php``), which
holds the pfB-DNS settings since issue #3771, and measures the live DOM, not the markup:

* the DNS, DoT, DoH and DoQ interface multi-selects resolve by role ``listbox`` under their visible
  "... Interface(s)" label, and stay operable through that name;
* saving with a DNS interface list empty shows the input error and leaves config.xml alone, saving
  Localhost with DoT on and a certificate persists them, and stored virtual IP and gone-interface
  tokens render selected and survive a save that leaves the lists alone;
* the pfB-DNS settings and DNS General's reply logging and Resolver Addresses are one form with one "Save DNS Settings"
  button: one click stores a changed field of each part, and an invalid value in one part saves neither;
* the retired ``pfblockerng_dns.php`` address ends on DNS General with the pfB-DNS enable visible;
* DNS General's Resolver Addresses save off with no listener VIP;
* DDR's checkbox resolves by ``DDR`` and its interfaces multi-select by ``Advertise DoH on Port 443``;
  the select offers the configured DoH interfaces without Localhost;
* the status panel is a collapsible section per transport holding a table of Interface | Address | State rows, each
  state an icon with a hover title and a screen-reader text, and an off transport's table is empty; on a phone the
  tables scroll inside their sections.
* a Normal custom server row hides its Hostname: on load, when its transport changes, and on a row "Add Server"
  adds; a typed row gets its live check inline after the debounce, and a stale reply never replaces a newer one
  (issue #4410);
* the DNS top tab opens DNS General from the package General page and from the keyboard;
  each of the five second-row tabs (General, DNSBL, DNSBL Groups, DNSBL Category, DNSBL SafeSearch) opens its page
  with DNS selected, its own tab selected and the DNS breadcrumb, and the DNSBL group editor stays under DNSBL Groups.

Scope is the controls on this page only: no whole-page axe claim, since the header breadcrumb and other shared
framework markup are outside it. The screenshots are artifacts in ``screenshot_dir``, not asserted baselines.
"""

from __future__ import annotations

import base64
import json
import re
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest

from .. import helpers
from .test_browser_feeds import JS_TIMEOUT_MS, _open, _shot
from .test_dns_general_forms import PFB_DNS_DOT_PORT, REPLY_LOGGING, _both_parts_seeded, _stored
from .test_dns_settings_order import PFB_DNS_SECTIONS
from .test_render_smoke import RESOLVER_ADDRESS_KEYS, _read_config_paths, _write_config_paths

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Locator, Page, Route, ViewportSize

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

# The retired pfB-DNS page: it redirects to DNS General (issue #3771).
RETIRED_PFB_DNS_PAGE = "/pfblockerng/pfblockerng_dns.php"
DNS_GENERAL_PAGE = "/pfblockerng/pfblockerng_dns_general.php"
# issue #4410: the pfB-DNS status, the upstream state and the server check
DNS_STATUS_PAGE = "/pfblockerng/pfblockerng_dns_status.php"
DNS_CFG = "installedpackages/pfblockerngdns/config/0/"
# Everything the pfB-DNS settings' Save writes.
DNS_SAVED_KEYS = (
    "pfb_dns",
    "pfb_dns_interface",
    "pfb_dns_sslcertref",
    "pfb_dns_name",
    "pfb_dns_dot",
    "pfb_dns_dot_port",
    "pfb_dns_dot_port6",
    "pfb_dns_dot_interface",
    "pfb_dns_doh",
    "pfb_dns_doh_port",
    "pfb_dns_doh_port6",
    "pfb_dns_doh_interface",
    "pfb_dns_doh_trusted",
    "pfb_dns_doq",
    "pfb_dns_doq_port",
    "pfb_dns_doq_port6",
    "pfb_dns_doq_interface",
    "pfb_dns_ddr",
    "pfb_dns_ddr_doh_443_interfaces",
)
REPLY_CFG = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_reply"
# What a whole-form save rewrites and a test must put back: pfB-DNS keys, reply logging, Resolver Addresses.
SAVE_RESTORED = [*(helpers.dns_config_path(key) for key in DNS_SAVED_KEYS), REPLY_CFG, *RESOLVER_ADDRESS_KEYS]
INTERFACE_LABELS = ("DNS Interface(s)", "DoT Interface(s)", "DoH Interface(s)", "DoQ Interface(s)")

_SELECTED_VALUES_JS = "el => [...el.selectedOptions].map(option => option.value)"


@pytest.mark.parametrize("label", INTERFACE_LABELS, ids=["dns", "dot", "doh", "doq"])
def test_interface_listbox_resolves_by_its_visible_label(browser_page: Page, webui: WebUI, label: str) -> None:
    """The interface multi-select's accessible name is its visible label."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    found = page.get_by_role("listbox", name=label, exact=True).count()
    assert found == 1, f"expected exactly one listbox named {label!r} on {DNS_GENERAL_PAGE}, got {found}"


@pytest.mark.parametrize("label", INTERFACE_LABELS, ids=["dns", "dot", "doh", "doq"])
def test_interface_listbox_selection_works_through_its_name(browser_page: Page, webui: WebUI, label: str) -> None:
    """Selecting an interface through the named listbox selects exactly that interface."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    listbox = page.get_by_role("listbox", name=label, exact=True)
    found = listbox.count()
    assert found == 1, f"expected exactly one listbox named {label!r} on {DNS_GENERAL_PAGE}, got {found}"
    values = listbox.locator("option").evaluate_all("options => options.map(option => option.value)")
    assert values, f"{label!r} lists no interfaces to select"
    before = listbox.evaluate(_SELECTED_VALUES_JS)
    target = next((value for value in values if value not in before), None)
    assert target is not None, f"{label!r} already selects every option {values}: nothing left to select"
    listbox.select_option(target)
    after = listbox.evaluate(_SELECTED_VALUES_JS)
    assert after == [target], f"{label!r} selected {after}, expected [{target!r}]"


def _save(page: Page) -> None:
    """Click Save DNS Settings (button ``save``) and wait for the page the POST answers with."""
    with page.expect_navigation(wait_until="networkidle", timeout=JS_TIMEOUT_MS * 3):
        page.locator('button[type="submit"][name="save"]').click()


def test_saving_with_no_dns_interface_selected_shows_the_input_error_and_leaves_config_unchanged(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """issue #3538: every interface list needs an entry. Deselecting each DNS Interface(s) option and saving shows the
    input error, keeps the empty selection in the form and leaves the stored list as it was."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)  # the first load seeds the list
    stored = helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_interface")
    assert stored, "the first page load must have seeded the DNS interface list"
    listbox = page.get_by_role("listbox", name="DNS Interface(s)", exact=True)
    listbox.evaluate("el => { for (const option of el.options) option.selected = false; }")
    assert listbox.evaluate(_SELECTED_VALUES_JS) == [], "the test could not deselect every option"

    _save(page)

    errors = page.locator(".input-errors")
    assert errors.count() == 1, "the empty list must show the input errors box"
    assert "DNS: select at least one interface." in errors.inner_text()
    assert listbox.evaluate(_SELECTED_VALUES_JS) == [], "the form must come back as submitted"
    assert helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_interface") == stored, "a rejected save changed config.xml"


def test_saving_localhost_with_dot_on_and_a_certificate_persists_them(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """issue #3538: Localhost for plain DNS and DoT, DoT on, a certificate: the save persists all of it.

    The save rewrites every setting of the page and the first load seeds the unset ones, so each one is read before the
    page is opened and put back, presence included, afterwards.
    """
    page = browser_page
    paths = SAVE_RESTORED
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    try:
        _open(page, webui, DNS_GENERAL_PAGE)
        cert = page.locator('select[name="pfb_dns_sslcertref"]')
        assert cert.count() == 1, "the box offers no certificate with a private key: nothing to select"
        cert_ref = cert.locator('option:not([value=""])').first.get_attribute("value")
        assert cert_ref, "the box offers no certificate option besides None"
        cert.select_option(cert_ref)
        page.get_by_role("listbox", name="DNS Interface(s)", exact=True).select_option("lo0")
        page.get_by_role("listbox", name="DoT Interface(s)", exact=True).select_option("lo0")
        page.locator('input[name="pfb_dns_dot"]').check()

        _save(page)

        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        assert helpers.config_get(smoke_vm, helpers.dns_config_path("pfb_dns_dot")) == "on"
        assert helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_interface") == "lo0"
        assert helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_dot_interface") == "lo0"
        assert helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_sslcertref") == cert_ref
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)


# The DDR section's accessible checkbox names, in display order.
DDR_SECTION = "Discovery of Designated Resolvers (DDR)"
DDR_TOGGLES = (("DDR", "pfb_dns_ddr"),)
# issue #3694: one multi-select replaced the two per-family DoH-on-443 checkboxes
DOH_443_LABEL = "Advertise DoH on Port 443"
DOH_443_CFG = helpers.dns_config_path("pfb_dns_ddr_doh_443_interfaces")
DOH_INTERFACE_CFG = helpers.dns_config_path("pfb_dns_doh_interface")


def test_dns_general_holds_the_pfb_dns_enable_and_reply_logging_in_one_form_with_one_save_button(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """DNS General shows the pfB-DNS enable and the shared reply logging, both operable in the one form of its Save."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    _assert_dns_navigation(page, "General")
    titles = [title.strip() for title in page.locator(".panel-title").all_inner_texts()]
    expected = [
        *PFB_DNS_SECTIONS,
        "DNS Reply Logging",
        "Resolver Addresses",
        "Zero Trust (pfB-ZTA)",
        "Advanced Settings",
    ]
    assert titles[: len(expected)] == expected, f"expected the first panels {expected}, got {titles}"
    reply = page.locator('input[name="pfb_py_reply"]')
    assert reply.is_visible() and reply.is_enabled()
    before = reply.is_checked()
    reply.set_checked(not before)
    assert reply.is_checked() is not before
    reply.set_checked(before)
    _shot(page, screenshot_dir, "dns_general_reply_logging")
    enable = page.locator('input[name="pfb_dns"]')
    assert enable.is_visible() and enable.is_enabled(), "the pfB-DNS enable is not operable on DNS General"
    forms = page.locator('form:has(button[name="save"])')
    assert forms.count() == 1, f"expected one form with the save button, got {forms.count()}"
    form = forms.first
    assert form.locator('input[name="pfb_dns"]').count() == 1, "the pfB-DNS enable is not in the form"
    assert form.locator('input[name="pfb_py_reply"]').count() == 1, "reply logging is not in the form"
    assert form.locator('button[type="submit"]').count() == 1, "the form has more than one submit button"
    label = form.locator('button[type="submit"][name="save"]').inner_text().strip()
    assert label == "Save DNS Settings", f"the save button reads {label!r}"
    assert page.locator('button[name="save_pfb_dns"]').count() == 0, "the retired pfB-DNS save button is on the page"


# The Resolver Addresses controls on DNS General, as stored after a save with the option off and both VIPs at none.
RESOLVER_SAVED = {
    "pfb_dns_listen_vip": "",
    "pfb_dns_listen_vip4": "",
    "pfb_dns_listen_vip6": "",
    "pfb_dns_listen_interface": "lo0",
}


def _listener_vip_rows(vm: helpers.SmokeVM) -> int:
    """How many virtual IP rows carry a Resolver Addresses marker (``pfB_DNS_LISTEN_VIP_v4`` or ``_v6``)."""
    snippet = (
        "$n = 0;\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        "  if (strpos($v['descr'] ?? '', 'pfB_DNS_LISTEN_VIP') === 0) { $n++; }\n"
        "}\n"
        "echo 'LISTENER_VIPS=' . $n . ';';"
    )
    result = helpers.php_eval(vm, snippet)
    match = re.search(r"LISTENER_VIPS=(\d+);", result.stdout)
    assert result.returncode == 0 and match, f"counting the listener VIPs failed: {result.stdout!r} {result.stderr!r}"
    return int(match.group(1))


def test_resolver_addresses_off_saves_with_no_listener_vip(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """DNS General: Resolver Addresses off, both VIP selects at none and Automatic VIP Interface Localhost, then Save.

    The stored option stays off and the save creates no listener VIP. "Create VIP automatically" is never selected:
    on the shared box it would create a live VIP.
    """
    page = browser_page
    paths = [*RESOLVER_ADDRESS_KEYS, f"{helpers.CFG_GLOBAL}/pfb_dns_listen_added", REPLY_CFG]
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    vips_before = _listener_vip_rows(smoke_vm)
    try:
        _open(page, webui, DNS_GENERAL_PAGE)
        page.locator('input[name="pfb_dns_listen_vip"]').set_checked(False)
        page.locator('select[name="pfb_dns_listen_vip4"]').select_option("none")
        page.locator('select[name="pfb_dns_listen_vip6"]').select_option("none")
        page.locator('select[name="pfb_dns_listen_interface"]').select_option("lo0")

        _save(page)

        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        stored = {key: helpers.config_get(smoke_vm, f"{helpers.CFG_GLOBAL}/{key}") for key in RESOLVER_SAVED}
        assert stored == RESOLVER_SAVED, f"the Off save stored {stored}, expected {RESOLVER_SAVED}"
        assert _listener_vip_rows(smoke_vm) == vips_before, "the Off save created or removed a listener VIP"
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)


def test_ddr_controls_resolve_by_their_visible_labels_inside_the_ddr_section(browser_page: Page, webui: WebUI) -> None:
    """The DDR checkbox and the DoH-on-443 select have distinct accessible names within the DDR panel."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    section = page.locator(".panel").filter(has=page.locator(".panel-title", has_text=DDR_SECTION)).last
    assert section.count() == 1, f"no panel on {DNS_GENERAL_PAGE} has the title {DDR_SECTION!r}"
    for label, name in DDR_TOGGLES:
        control = section.get_by_label(label, exact=True)
        found = control.count()
        assert found == 1, f"expected exactly one control labelled {label!r} in the DDR section, got {found}"
        assert control.get_attribute("type") == "checkbox" and control.get_attribute("name") == name, (
            f"{label!r}: expected the checkbox named {name!r}, got {control.evaluate('el => el.outerHTML')}"
        )
    select = section.get_by_role("listbox", name=DOH_443_LABEL, exact=True)
    assert select.count() == 1, f"expected exactly one listbox named {DOH_443_LABEL!r} in the DDR section"
    assert select.get_attribute("multiple") is not None, "the DoH-on-443 control must be a multi-select"
    for gone in ("pfb_dns_ddr_doh_443", "pfb_dns_ddr_doh_443_6"):
        assert page.locator(f'input[name="{gone}"]').count() == 0, f"the retired checkbox {gone} is still on the page"


def test_doh_on_port_443_select_offers_the_doh_interfaces_without_localhost_and_shows_its_choice(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issue #3694: the select offers the stored DoH interfaces but not Localhost, with the stored choice selected.

    Given the stored DoH interface list `lo0,lan` and the stored choice `lan`, Then the select offers `lan` alone and
    has it selected. One screenshot is an artifact, not an asserted baseline.
    """
    page = browser_page
    paths = [helpers.dns_config_path(key) for key in DNS_SAVED_KEYS] + [REPLY_CFG]
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    try:
        helpers.config_set(smoke_vm, DOH_INTERFACE_CFG, "lo0,lan")
        helpers.config_set(smoke_vm, DOH_443_CFG, "lan")
        _open(page, webui, DNS_GENERAL_PAGE)
        select = page.get_by_role("listbox", name=DOH_443_LABEL, exact=True)
        _shot(page, screenshot_dir, "pfb_dns_ddr_doh_443_interfaces")
        offered = select.locator("option").evaluate_all("options => options.map(option => option.value)")
        assert offered == ["lan"], f"expected the DoH interfaces without Localhost, got {offered}"
        assert select.evaluate(_SELECTED_VALUES_JS) == ["lan"], "the stored choice must be selected"
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)


def test_saving_ddr_and_a_doh_on_port_443_choice_persists_both(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issues #3583, #3694: saving DDR and a choice under "Advertise DoH on Port 443" stores both.

    DDR needs a DNS Name (issue #3694): the test types one into the DNS Name input and expects it stored.

    Given DDR and the choice stored empty and the DoH interface list `lan` (before-state, seeded directly), the save
    rewrites every setting of the page and the first load seeds the unset ones, so each one is read before the page is
    opened and put back.
    """
    page = browser_page
    paths = SAVE_RESTORED
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    ddr_path = helpers.dns_config_path("pfb_dns_ddr")
    try:
        helpers.config_set(smoke_vm, ddr_path, "")
        helpers.config_set(smoke_vm, DOH_443_CFG, "")
        helpers.config_set(smoke_vm, DOH_INTERFACE_CFG, "lan")
        before = (helpers.config_get(smoke_vm, ddr_path), helpers.config_get(smoke_vm, DOH_443_CFG))
        assert before == ("", ""), f"seed did not take: DDR and the choice must start empty, got {before}"
        _open(page, webui, DNS_GENERAL_PAGE)
        dns_name = page.locator('input[name="pfb_dns_name"]')
        named = page.get_by_label("DNS Name", exact=True)
        if named.count() != 1:
            _shot(page, screenshot_dir, "pfb_dns_name_accessible_name_failure")
            dom = dns_name.evaluate_all(
                "els => els.map(el => ({html: el.outerHTML, labels: [...el.labels].map(label => label.outerHTML), "
                "visible: !!el.getClientRects().length, disabled: el.disabled}))"
            )
            pytest.fail(
                f"DNS Name label resolves {named.count()} inputs; input count={dns_name.count()}; "
                f"DOM={dom}; "
                f"accessible snapshot={page.locator('form', has=dns_name).aria_snapshot()}"
            )
        page.get_by_label("DNS Name", exact=True).fill("fw.example.lan")
        page.locator('input[name="pfb_dns_ddr"]').check()
        page.get_by_role("listbox", name=DOH_443_LABEL, exact=True).select_option("lan")

        _save(page)

        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        stored = (helpers.config_get(smoke_vm, ddr_path), helpers.config_get(smoke_vm, DOH_443_CFG))
        assert stored == ("on", "lan"), f"DDR must store on and the choice lan, got {stored}"
        assert helpers.config_get(smoke_vm, f"{DNS_CFG}pfb_dns_name") == "fw.example.lan", "the DNS Name must persist"
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)


# issue #3557: an IP-alias VIP only this test configures (config only: the page offers what config.xml lists) and a
# stored interface token that names no interface on the box.
_VIP_UNIQID = "pfb3557vip"
_VIP_ADDR = "198.51.100.57"
_GONE = "opt99"


def test_a_stored_vip_and_a_gone_interface_render_selected_and_an_unchanged_save_keeps_them(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """issue #3557: with every interface list stored as Localhost, a virtual IP and an interface that is gone, each list
    renders all three selected (the VIP under its address, the gone one labelled not currently available) and a Save
    that leaves the lists alone stores all three again."""
    page = browser_page
    vip = f"_vip{_VIP_UNIQID}"
    stored = f"lo0,{vip},{_GONE}"
    paths = SAVE_RESTORED
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    entry = {"mode": "ipalias", "interface": "lo0", "type": "single", "subnet": _VIP_ADDR, "subnet_bits": "32"}
    lists = [f"{DNS_CFG}pfb_dns{kind}_interface" for kind in ("", "_dot", "_doh", "_doq")]
    setup = (
        "$vips = config_get_path('virtualip/vip', array());\n"
        f"$vips[] = {helpers._php_kv_array(entry | {'descr': 'pfB-DNS issue 3557', 'uniqid': _VIP_UNIQID})};\n"
        "config_set_path('virtualip/vip', $vips);\n"
        + "".join(f"config_set_path({helpers._php_str(path)}, {helpers._php_str(stored)});\n" for path in lists)
        + "".join(
            f"config_set_path({helpers._php_str(helpers.dns_config_path(f'pfb_dns_{kind}'))}, '');\n"
            for kind in ("dot", "doh", "doq")
        )
        + "write_config('pfBlockerNG smoke: issue 3557 stored listener tokens');\n"
        "echo 'OK';"
    )
    try:
        result = helpers.php_eval(smoke_vm, setup)
        assert result.returncode == 0 and "OK" in result.stdout, f"setup failed: {result.stdout!r} {result.stderr!r}"
        _open(page, webui, DNS_GENERAL_PAGE)
        for label in INTERFACE_LABELS:
            listbox = page.get_by_role("listbox", name=label, exact=True)
            selected = listbox.evaluate(_SELECTED_VALUES_JS)
            assert selected == ["lo0", vip, _GONE], (
                f"{label!r} renders {selected}, expected every stored token selected"
            )
            vip_text = listbox.locator(f'option[value="{vip}"]').inner_text()
            assert _VIP_ADDR in vip_text, f"{label!r}: the VIP option reads {vip_text!r}, expected its address"
            gone_text = listbox.locator(f'option[value="{_GONE}"]').inner_text()
            assert gone_text == f"{_GONE} (not currently available)", f"{label!r}: the gone option reads {gone_text!r}"

        _save(page)

        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        for path in lists:
            assert helpers.config_get(smoke_vm, path) == stored, f"{path}: the unchanged save dropped a token"
    finally:
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)
        cleanup = helpers.php_eval(
            smoke_vm,
            "$keep = array();\n"
            "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
            f"  if (($v['uniqid'] ?? '') !== {helpers._php_str(_VIP_UNIQID)}) {{ $keep[] = $v; }}\n"
            "}\n"
            "config_set_path('virtualip/vip', $keep);\n"
            "write_config('pfBlockerNG smoke: issue 3557 VIP removed');\n"
            "echo 'OK';",
        )
        assert cleanup.returncode == 0 and "OK" in cleanup.stdout, f"VIP cleanup failed: {cleanup.stdout!r}"


# pfB-DNS running (issue #4303: Core lists a transport's listeners only from its applied status), with DNSBL off.
STATUS_SETTINGS = {
    f"{helpers.CFG_GLOBAL}/enable_cb": "on",
    helpers.dns_config_path("pfb_dns"): "on",
    f"{helpers.CFG_DNSBL_SETTINGS}/pfb_dnsbl": "",
    helpers.dns_config_path("pfb_dns_interface"): "lan",
    helpers.dns_config_path("pfb_dns_dot"): "",
    helpers.dns_config_path("pfb_dns_doh"): "",
    helpers.dns_config_path("pfb_dns_doq"): "",
}
STATUS_TRANSPORTS = {"plain": "Plain DNS", "dot": "DNS over TLS", "doh": "DNS over HTTPS", "doq": "DNS over QUIC"}
PHONE: ViewportSize = {"width": 390, "height": 844}
# A row wider than a phone: a long interface description, the longest IPv6 listener and a refusal reason, put into the
# live table by the test, so the State cell (and its screen-reader text) starts beyond the screen's right edge.
WIDE_INTERFACE = "OPT12_GUEST_VLAN_4094_UPLINK_DESCRIPTION"
WIDE_ADDRESS = "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:853"
WIDE_REASON = "listen tcp [2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:853: bind: address already in use"


def test_status_panel_is_a_section_per_transport_with_a_titled_icon_for_each_state(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issue #3555: on a box where pfB-DNS runs with plain DNS on and DoT, DoH and DoQ off, the status panel has the
    four transport sections in order, each a table headed Interface, Address, State; plain DNS lists a Localhost row
    whose state is a visible icon titled "Listening" with the same word for a screen reader, and each of the three off
    transports is its header alone: no body and no row in the live DOM.

    issue #3586: each section collapses and reopens from the toggle in its title, like pfSense's collapsible panels,
    and on a phone a row wider than the screen scrolls inside its section while the page stays as wide as the screen.

    issue #4424: the Resolver is given back and the settings are put back afterwards, presence included, whether the
    test passes or fails.
    """
    page = browser_page
    originals = {path: helpers.config_get_state(smoke_vm, path) for path in STATUS_SETTINGS}
    try:
        for path, value in STATUS_SETTINGS.items():
            helpers.config_set(smoke_vm, path, value)
        # The Settings page's apply: it moves the Resolver and returns once Core's pfB-DNS serves (#4303)
        helpers.reload(smoke_vm, "updatednsbl")
        _open(page, webui, DNS_STATUS_PAGE)  # issue #4410: the status is on DNS > Status

        panel = page.locator("#pfb-dns-status")
        assert panel.count() == 1, "the page has no pfB-DNS status panel"
        service = panel.locator("#pfb-dns-status-service td").inner_text()
        assert service == "Running", f"pfB-DNS runs after the apply; the Service row says {service!r}"
        titles = [
            panel.locator(f"#pfb-dns-status-{key} .panel-title").inner_text().strip() for key in STATUS_TRANSPORTS
        ]
        assert titles == [f"{title} Listeners" for title in STATUS_TRANSPORTS.values()]
        for key in STATUS_TRANSPORTS:
            columns = panel.locator(f"#pfb-dns-status-{key} thead th").all_inner_texts()
            assert columns == ["Interface", "Address", "State"], f"{key}: the table's columns are {columns}"

        rows = panel.locator("#pfb-dns-status-plain tbody tr")
        assert rows.count() >= 2, "plain DNS lists Localhost and the LAN address at least"
        loopback = rows.nth(0).locator("td")
        assert loopback.nth(0).inner_text() == "Localhost", "loopback comes first"
        hosts = [line.rsplit(":", 1)[0] for line in loopback.nth(1).inner_text().split("\n")]
        assert hosts == ["127.0.0.1", "[::1]"], f"Localhost lists {hosts}, one address per line"
        icon = loopback.nth(2).locator("i.fa-check-circle")
        assert icon.count() == 1, f"a bound address shows the check icon: {loopback.nth(2).inner_html()}"
        assert icon.get_attribute("title") == "Listening"
        assert icon.is_visible(), "the icon takes room on the page"
        assert loopback.nth(2).locator(".sr-only").text_content() == "Listening"

        for key in ("dot", "doh", "doq"):
            block = panel.locator(f"#pfb-dns-status-{key}")
            assert block.locator("table").count() == 1, f"{key}: an off transport keeps its table"
            bodies, rows_shown = block.locator("tbody").count(), block.locator("tbody tr").count()
            if bodies or rows_shown:
                stored = helpers.config_get(smoke_vm, helpers.dns_config_path(f"pfb_dns_{key}"))
                pytest.fail(
                    f"{key} is off ({stored!r} stored): its table must be a header alone, it has {bodies} tbody and "
                    f"{rows_shown} rows: {block.inner_html()}"
                )

        _shot(page, screenshot_dir, "dns_status_tables")
        # issue #3586: the title's toggle collapses and reopens its section, its icon following (pfSenseHelpers.js)
        body = panel.locator("#pfb-dns-status-plain_panel-body")
        toggle = panel.locator('#pfb-dns-status-plain .panel-title a[data-toggle="collapse"]')
        assert "fa-minus-circle" in (toggle.locator("i").get_attribute("class") or ""), "an open one offers to close"
        toggle.click()
        body.wait_for(state="hidden", timeout=JS_TIMEOUT_MS)
        toggle.click()
        body.wait_for(state="visible", timeout=JS_TIMEOUT_MS)

        page.set_viewport_size(PHONE)
        cells = rows.nth(0).locator("td")
        cells.nth(0).evaluate("(el, text) => { el.textContent = text; }", WIDE_INTERFACE)
        cells.nth(1).evaluate("(el, text) => { el.textContent = text; }", WIDE_ADDRESS)
        cells.nth(2).evaluate("(el, text) => el.append(' ' + text)", WIDE_REASON)
        # the precondition: the row is laid out past the screen's right edge
        right = cells.nth(2).evaluate("el => el.getBoundingClientRect().right")
        assert right > PHONE["width"], f"the wide row must reach past the screen, it ends at {right}"
        # Content wider than the screen is drawn past its edge, unreachable, unless something scrolls it sideways: the
        # nearest ancestor of the table that does must be inside the table's own section, and that section on screen
        scrolled_in = cells.nth(2).evaluate(
            """el => { for (let a = el.closest('table').parentElement; a; a = a.parentElement) {
                const x = getComputedStyle(a).overflowX;
                if ((x === 'auto' || x === 'scroll') && a.scrollWidth > a.clientWidth) {
                    const section = a.closest('.panel'); return section ? section.id : a.tagName; } }
                return null; }"""
        )
        section = panel.locator("#pfb-dns-status-plain").bounding_box()
        _shot(page, screenshot_dir, "dns_status_tables_phone")
        assert scrolled_in == "pfb-dns-status-plain", f"on a phone the wide table is scrolled by {scrolled_in!r}"
        assert section is not None and section["x"] + section["width"] <= PHONE["width"], f"the section is {section}"
    finally:
        # The Resolver back first: restoring settings under a running pfB-DNS leaves Unbound colliding with it on :53
        helpers.release_pfb_dns(smoke_vm)
        for path, state in originals.items():
            helpers.config_restore_state(smoke_vm, path, state)


# DNS General is the DNS landing page and holds the pfB-DNS settings; the DNSBL pages are its sub-tabs.
GENERAL_PAGE = "/pfblockerng/pfblockerng_general.php"
UPDATE_PAGE = "/pfblockerng/pfblockerng_update.php"
DNSBL_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
GROUPS_PAGE = "/pfblockerng/pfblockerng_category.php?type=dnsbl"
BLACKLIST_PAGE = "/pfblockerng/pfblockerng_blacklist.php"
SAFESEARCH_PAGE = "/pfblockerng/pfblockerng_safesearch.php"
USER_GROUPS_PAGE = "/pfblockerng/pfblockerng_user_groups.php"
GROUP_POLICIES_PAGE = "/pfblockerng/pfblockerng_group_policies.php"
GROUP_EDITOR = "/pfblockerng/pfblockerng_category_edit.php"
DNS_SUBTABS = (
    ("General", DNS_GENERAL_PAGE),
    ("Status", DNS_STATUS_PAGE),
    ("DNSBL", DNSBL_PAGE),
    ("DNSBL Groups", GROUPS_PAGE),
    ("DNSBL Category", BLACKLIST_PAGE),
    ("DNSBL SafeSearch", SAFESEARCH_PAGE),
    ("User Groups", USER_GROUPS_PAGE),
    ("Group Policies", GROUP_POLICIES_PAGE),
)
# A tab row is a ``ul.nav``; the breadcrumb is not, so its crumbs are the matches outside every tab row.
_OUTSIDE_TAB_ROWS = '[not(ancestor::ul[contains(concat(" ", normalize-space(@class), " "), " nav ")])]'
_DNS_CRUMB = f'xpath=//a[normalize-space(.)="DNS"]{_OUTSIDE_TAB_ROWS}'
# (label, href, active) for each tab of a row, in order.
_TABS_JS = """row => [...row.querySelectorAll(':scope > li')].map(li => {
    const a = li.querySelector('a');
    return [(a && a.textContent.trim()) || '', a && a.getAttribute('href'), li.classList.contains('active')];
})"""


def _nav_row(page: Page, *hrefs: str) -> Locator:
    """The one tab row holding a link to each of ``hrefs``."""
    row = page.locator("ul.nav")
    for href in hrefs:
        row = row.filter(has=page.locator(f'a[href="{href}"]'))
    assert row.count() == 1, f"expected one tab row with links to {list(hrefs)}, found {row.count()}"
    return row


def _tabs(row: Locator) -> list[tuple[str, str | None, bool]]:
    return [(tab[0], tab[1], tab[2]) for tab in row.evaluate(_TABS_JS)]


def _target(url: str) -> str:
    """The path and query of ``url``, in the form a tab's ``href`` takes."""
    parts = urlsplit(url)
    return parts.path + (f"?{parts.query}" if parts.query else "")


def _follow(page: Page, link: Locator) -> None:
    """Click ``link`` and wait for the page it loads to settle."""
    with page.expect_navigation(wait_until="networkidle", timeout=JS_TIMEOUT_MS * 3):
        link.click()


def _assert_single_dns_top(top: list[tuple[str, str | None, bool]]) -> None:
    labels = [label for label, _, _ in top]
    assert labels.count("DNS") == 1 and "DNSBL" not in labels and "pfB-DNS" not in labels, (
        f"the top tabs are {labels}, expected one DNS tab and no separate DNSBL or pfB-DNS tab"
    )


def _assert_dns_navigation(page: Page, subtab: str) -> None:
    """DNS is the one selected top tab; the second row reads as approved, with ``subtab`` selected."""
    top = _tabs(_nav_row(page, UPDATE_PAGE))
    _assert_single_dns_top(top)
    selected = [(label, href) for label, href, active in top if active]
    assert selected == [("DNS", DNS_GENERAL_PAGE)], f"the selected top tab is {selected}, expected DNS -> General"
    row = _tabs(_nav_row(page, SAFESEARCH_PAGE, GROUPS_PAGE))
    shown = [(label, href) for label, href, _ in row]
    assert shown == list(DNS_SUBTABS), f"the DNS sub-tabs are {shown}, expected {list(DNS_SUBTABS)}"
    selected_subtabs = [label for label, _, active in row if active]
    assert selected_subtabs == [subtab], f"the selected DNS sub-tab is {selected_subtabs}, expected [{subtab!r}]"


def _assert_dns_crumb(page: Page) -> None:
    """The breadcrumb's DNS parent links to DNS General."""
    hrefs = page.locator(_DNS_CRUMB).evaluate_all("crumbs => crumbs.map(a => a.getAttribute('href'))")
    assert hrefs == [DNS_GENERAL_PAGE], f"the breadcrumb's DNS parent links {hrefs}, expected DNS General"


def test_dns_navigation_general_top_tab_opens_dns_general(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """The package General page's DNS top tab opens DNS General."""
    page = browser_page
    _open(page, webui, GENERAL_PAGE)
    top = _tabs(_nav_row(page, UPDATE_PAGE))
    _assert_single_dns_top(top)
    assert ("DNS", DNS_GENERAL_PAGE, False) in top, f"General's top tabs are {top}, expected an unselected DNS tab"
    _follow(page, _nav_row(page, UPDATE_PAGE).locator(f'a[href="{DNS_GENERAL_PAGE}"]'))
    assert _target(page.url) == DNS_GENERAL_PAGE, f"the DNS tab opened {_target(page.url)}, expected DNS General"
    _assert_dns_navigation(page, "General")
    _assert_dns_crumb(page)
    _shot(page, screenshot_dir, "dns_navigation_from_general")


def test_dns_navigation_top_tab_opens_from_the_keyboard(browser_page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    """Focusing the package General page's DNS top tab and pressing Enter opens DNS General."""
    page = browser_page
    _open(page, webui, GENERAL_PAGE)
    link = _nav_row(page, UPDATE_PAGE).locator(f'a[href="{DNS_GENERAL_PAGE}"]')
    assert link.count() == 1, f"General has {link.count()} DNS top-tab links, expected one"
    link.focus()
    with page.expect_navigation(wait_until="networkidle", timeout=JS_TIMEOUT_MS * 3):
        page.keyboard.press("Enter")
    assert _target(page.url) == DNS_GENERAL_PAGE, (
        f"Enter on the DNS tab opened {_target(page.url)}, expected DNS General"
    )
    _assert_dns_navigation(page, "General")
    _shot(page, screenshot_dir, "dns_navigation_keyboard_top_tab")


@pytest.mark.parametrize(
    ("label", "target", "shot"),
    [
        ("General", DNS_GENERAL_PAGE, "dns_navigation_dns_general"),
        ("DNSBL", DNSBL_PAGE, "dns_navigation_dnsbl"),
        ("DNSBL Groups", GROUPS_PAGE, "dns_navigation_dnsbl_groups"),
        ("DNSBL Category", BLACKLIST_PAGE, "dns_navigation_dnsbl_category"),
        ("DNSBL SafeSearch", SAFESEARCH_PAGE, "dns_navigation_dnsbl_safesearch"),
        ("User Groups", USER_GROUPS_PAGE, "dns_navigation_user_groups"),
        ("Group Policies", GROUP_POLICIES_PAGE, "dns_navigation_group_policies"),
    ],
    ids=["general", "dnsbl", "dnsbl-groups", "dnsbl-category", "dnsbl-safesearch", "user-groups", "group-policies"],
)
def test_dns_navigation_subtab_opens_its_page_under_dns(
    browser_page: Page, webui: WebUI, screenshot_dir: Path, label: str, target: str, shot: str
) -> None:
    """Each second-row tab under DNS opens its own page, which keeps DNS selected and selects that tab."""
    page = browser_page
    # General is reached from a sibling page, so the click moves the browser; every other tab from General.
    start, selected = (DNSBL_PAGE, "DNSBL") if target == DNS_GENERAL_PAGE else (DNS_GENERAL_PAGE, "General")
    _open(page, webui, start)
    _assert_dns_navigation(page, selected)
    _follow(page, _nav_row(page, SAFESEARCH_PAGE, GROUPS_PAGE).get_by_role("link", name=label, exact=True))
    assert _target(page.url) == target, f"{label!r} opened {_target(page.url)}, expected {target}"
    _assert_dns_navigation(page, label)
    _assert_dns_crumb(page)
    _shot(page, screenshot_dir, shot)


def test_dns_navigation_group_editor_stays_under_dnsbl_groups(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """Add on DNSBL Groups opens the DNSBL group editor, which stays under DNS with DNSBL Groups selected."""
    page = browser_page
    _open(page, webui, GROUPS_PAGE)
    _assert_dns_navigation(page, "DNSBL Groups")
    add = page.locator(f'nav.action-buttons a[href*="{GROUP_EDITOR}?type=dnsbl"]')
    assert add.count() == 1, f"the DNSBL Groups page has {add.count()} Add links, expected one"
    _follow(page, add)
    assert _target(page.url).startswith(f"{GROUP_EDITOR}?type=dnsbl&rowid="), (
        f"Add opened {_target(page.url)}, expected the DNSBL group editor"
    )
    _assert_dns_navigation(page, "DNSBL Groups")
    _assert_dns_crumb(page)
    crumb = page.locator("ol.breadcrumb").get_by_role("link", name="DNSBL Groups", exact=True)
    assert crumb.count() == 1, "the editor's breadcrumb does not contain DNSBL Groups"
    _shot(page, screenshot_dir, "dns_navigation_dnsbl_group_editor")


def test_the_retired_pfb_dns_address_ends_on_dns_general_with_the_pfb_dns_enable_visible(
    browser_page: Page, webui: WebUI, screenshot_dir: Path
) -> None:
    """issue #3771: opening pfblockerng_dns.php in the browser ends on DNS General, which shows the pfB-DNS enable."""
    page = browser_page
    _open(page, webui, RETIRED_PFB_DNS_PAGE)
    ended = _target(page.url)
    assert ended == DNS_GENERAL_PAGE, f"{RETIRED_PFB_DNS_PAGE} ended on {ended}, expected {DNS_GENERAL_PAGE}"
    enable = page.locator('input[name="pfb_dns"]')
    assert enable.count() == 1 and enable.is_visible(), "the pfB-DNS enable is not visible after the redirect"
    _assert_dns_navigation(page, "General")
    _shot(page, screenshot_dir, "dns_retired_pfb_dns_address")


def test_clicking_save_dns_settings_stores_the_changed_pfb_dns_field_and_the_changed_reply_logging(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Given both parts stored, When the DoT port and the reply logging are changed and Save DNS Settings is clicked,
    Then the DoT port and the reply logging are both stored: one form, one save.
    """
    page = browser_page
    with _both_parts_seeded(smoke_vm):
        cert = helpers.dns_config_path("pfb_dns_sslcertref")
        before = _stored(smoke_vm, [PFB_DNS_DOT_PORT, REPLY_LOGGING, cert])
        assert before == {PFB_DNS_DOT_PORT: "853", REPLY_LOGGING: "on", cert: ""}, f"before-state: got {before}"
        _open(page, webui, DNS_GENERAL_PAGE)
        page.locator('input[name="pfb_dns_dot_port"]').fill("8853")
        page.locator('input[name="pfb_py_reply"]').set_checked(False)
        label = page.locator('button[type="submit"][name="save"]').inner_text().strip()
        assert label == "Save DNS Settings", f"the save button reads {label!r}"

        _save(page)

        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        after = _stored(smoke_vm, [PFB_DNS_DOT_PORT, REPLY_LOGGING, cert])
        assert after == {PFB_DNS_DOT_PORT: "8853", REPLY_LOGGING: "", cert: ""}, (
            f"expected the DoT port stored as 8853, the reply logging off and the certificate still unset, got {after}"
        )


def test_second_server_delay_saves_and_reloads(browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The named control shows the default and saves the chosen delay in the DNS form."""
    path = helpers.dns_config_path("pfb_dns_second_server_delay")
    previous = _read_config_paths(smoke_vm, [path])
    with _both_parts_seeded(smoke_vm):
        try:
            _write_config_paths(smoke_vm, {path: None})
            _open(browser_page, webui, DNS_GENERAL_PAGE)
            delay = browser_page.get_by_role("spinbutton", name="Second Server Minimum Delay (ms)", exact=True)
            assert delay.count() == 1, "the second-server delay should be reachable in the DNS form"
            assert delay.input_value() == "100", "the delay should default to 100 ms"
            delay.fill("50")

            _save(browser_page)

            assert _stored(smoke_vm, [path]) == {path: "50"}, "the configured delay was not saved"
            _open(browser_page, webui, DNS_GENERAL_PAGE)
            assert delay.input_value() == "50", "the saved delay was not shown on reload"
        finally:
            _write_config_paths(smoke_vm, previous)


def test_an_invalid_pfb_dns_value_beside_a_changed_reply_logging_saves_neither_and_keeps_both_as_posted(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Given both parts stored, When no DNS interface is selected and the reply logging is unticked and Save DNS
    Settings is clicked, Then one input-errors box shows, neither stored key changes and both fields keep the posted
    values.
    """
    page = browser_page
    interface_cfg = helpers.dns_config_path("pfb_dns_interface")
    with _both_parts_seeded(smoke_vm):
        before = _stored(smoke_vm, [interface_cfg, REPLY_LOGGING])
        assert before == {interface_cfg: "lo0", REPLY_LOGGING: "on"}, f"before-state: got {before}"
        _open(page, webui, DNS_GENERAL_PAGE)
        listbox = page.get_by_role("listbox", name="DNS Interface(s)", exact=True)
        listbox.evaluate("el => { for (const option of el.options) option.selected = false; }")
        assert listbox.evaluate(_SELECTED_VALUES_JS) == [], "the test could not deselect every option"
        page.locator('input[name="pfb_py_reply"]').set_checked(False)

        _save(page)

        errors = page.locator(".input-errors")
        assert errors.count() == 1, f"expected one input-errors box, got {errors.count()}"
        assert "DNS: select at least one interface." in errors.inner_text()
        after = _stored(smoke_vm, [interface_cfg, REPLY_LOGGING])
        assert after == before, f"a rejected save changed config.xml: expected {before}, got {after}"
        shown = listbox.evaluate(_SELECTED_VALUES_JS)
        assert shown == [], f"the DNS Interface(s) list must come back as posted (empty), got {shown}"
        assert not page.locator('input[name="pfb_py_reply"]').is_checked(), "the reply logging must come back unticked"


CUSTOM_ROWS_CFG = helpers.dns_config_path("pfb_dns_custom_servers")
# What a row test must put back: the rows, and the listener settings DNS General's first load seeds.
ROWS_RESTORED = [CUSTOM_ROWS_CFG, *(helpers.dns_config_path(key) for key in DNS_SAVED_KEYS)]


def _rows_value(rows: list[dict[str, str]]) -> str:
    return base64.b64encode(json.dumps(rows).encode()).decode()


def _host_shown(page: Page, row: int) -> bool:
    return page.locator(f"#pfb_dns_server_host-{row}").is_visible()


def _row_check(page: Page, row: int) -> Locator:
    """The inline live-check result of custom server row ``row``."""
    group = page.locator(f"#pfb_dns_server_transport-{row}").locator(
        "xpath=ancestor::div[contains(@class, 'form-group')][1]"
    )
    return group.locator(".pfb-dns-row-check")


def test_oblivious_dns_row_checks_its_target_and_relay(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """The existing Custom Servers row exposes a target and a relay only for ODoH."""
    page = browser_page
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)
    check_url = "**/pfblockerng_dns_general.php?ajax=dnsrow"
    try:
        rows = [{"transport": "normal", "host": "", "address": "192.0.2.53", "descr": ""}]
        helpers.config_set(smoke_vm, CUSTOM_ROWS_CFG, _rows_value(rows))
        _open(page, webui, DNS_GENERAL_PAGE)
        transport = page.get_by_label("Server 1 transport", exact=True)
        assert "odoh" in transport.locator("option").evaluate_all("options => options.map(o => o.value)")
        page.clock.install()
        transport.select_option("odoh")
        target = page.get_by_label("Server 1 DNS server hostname", exact=True)
        relay = page.get_by_label("Server 1 relay URL", exact=True)
        assert target.is_visible() and relay.is_visible()
        assert not page.locator("#pfb_dns_server_address-0").is_visible()
        page.clock.run_for(750)
        assert _row_check(page, 0).evaluate("(el) => el.getAttribute('aria-busy') !== 'true' && !el.children.length")

        with page.expect_response(check_url, timeout=JS_TIMEOUT_MS):
            target.fill("target.example")
            page.clock.run_for(750)
        _row_check(page, 0).get_by_text("Enter the relay’s full HTTPS URL", exact=False).wait_for(timeout=JS_TIMEOUT_MS)

        # Assert the browser sends the pair. The loopback Core test exercises the HTTPS exchange.
        page.route(
            check_url,
            lambda route: route.fulfill(status=200, json={"ok": True, "errors": [], "html": ""}),
        )
        with page.expect_request(check_url, timeout=JS_TIMEOUT_MS) as sent:
            relay.fill("https://relay.example/proxy")
            page.clock.run_for(750)
        fields = parse_qs(sent.value.post_data or "")
        assert fields["transport"] == ["odoh"]
        assert fields["host"] == ["target.example"]
        assert fields["relay"] == ["https://relay.example/proxy"]
        assert "address" not in fields
        group = transport.locator("xpath=ancestor::div[contains(@class, 'form-group')][1]")
        group.screenshot(path=screenshot_dir / "odoh-row-desktop.png")
        page.set_viewport_size(PHONE)
        group.screenshot(path=screenshot_dir / "odoh-row-phone.png")
        transport.select_option("dot")
        assert not relay.is_visible()
        assert page.locator("#pfb_dns_server_address-0").is_visible()
    finally:
        _write_config_paths(smoke_vm, prior)


def test_a_normal_custom_server_row_shows_a_dash_for_its_hostname_and_each_row_follows_its_transport(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issue #4410: a Normal row is an IP Address alone, so its Hostname is a muted dash in the same slot.

    Given a stored Normal row and a stored Encrypted (DoT) row
    When  DNS General loads, each row's transport changes to the other kind, and "Add Server" adds a row
    Then  the Normal row shows a dash for its Hostname and the encrypted one the field, each time, the columns aligned;
          the placeholders follow each row's transport; no saved row is checked on load; every control is labelled;
          the added row carries no check result and no error of the row it was cloned from. One screenshot is an
          artifact, not an asserted baseline.
    """
    page = browser_page
    rows = [
        {"transport": "normal", "host": "", "address": "192.0.2.53", "descr": ""},
        {"transport": "dot", "host": "dns.example", "address": "", "descr": ""},
    ]
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)
    checks: list[str] = []
    try:
        helpers.config_set(smoke_vm, CUSTOM_ROWS_CFG, _rows_value(rows))
        page.on("request", lambda request: checks.append(request.url) if "ajax=dnsrow" in request.url else None)
        _open(page, webui, DNS_GENERAL_PAGE)
        assert (_host_shown(page, 0), _host_shown(page, 1)) == (False, True), "on load: Normal hides, DoT shows"
        assert checks == [], f"a saved row was checked on load: {checks}"
        dash = _row_check(page, 0).locator("xpath=..").locator(".pfb-dns-host-none")
        assert dash.is_visible() and dash.inner_text() == "—", "the Normal row shows a dash in the Hostname's slot"
        columns = page.evaluate(
            """() => [0, 1].map(i =>
                document.getElementById('pfb_dns_server_address-' + i).getBoundingClientRect().left)"""
        )
        assert columns[0] == columns[1], f"the IP Address columns are not aligned: {columns}"
        placeholders = page.evaluate(
            """() => [0, 1].map(i => ['host', 'address', 'descr'].map(f =>
                document.getElementById('pfb_dns_server_' + f + '-' + i).getAttribute('placeholder')))"""
        )
        assert placeholders == [
            ["dns.quad9.net", "9.9.9.9", "Description"],
            ["dns.quad9.net", "9.9.9.9 (optional)", "Description"],
        ], placeholders
        labels = page.evaluate(
            """() => ['transport', 'host', 'address', 'descr'].map(f =>
                document.getElementById('pfb_dns_server_' + f + '-0').getAttribute('aria-label'))
                .concat([document.getElementById('deleterow0').getAttribute('aria-label')])"""
        )
        assert all(labels), f"a row control has no aria-label: {labels}"

        page.locator("#pfb_dns_server_transport-0").select_option("doh")
        page.locator("#pfb_dns_server_transport-1").select_option("normal")
        assert (_host_shown(page, 0), _host_shown(page, 1)) == (True, False), (
            "after the change: DoH shows, Normal hides"
        )
        assert page.locator("#pfb_dns_server_host-0").get_attribute("placeholder") == "dns.quad9.net or host:port"
        assert page.locator("#pfb_dns_server_address-1").get_attribute("placeholder") == "9.9.9.9"

        _row_check(page, 1).evaluate("el => el.innerHTML = '<p>old</p>'")
        page.locator("#pfb_dns_server_transport-1").evaluate(
            "el => el.closest('.form-group').classList.add('has-error')"
        )
        page.locator("#addrow").click()
        added = page.locator("#pfb_dns_server_transport-2")
        added.wait_for(state="attached", timeout=JS_TIMEOUT_MS)
        want = added.input_value() != "normal"
        page.wait_for_function(
            "want => !document.getElementById('pfb_dns_server_host-2').classList.contains('hidden') === want",
            arg=want,
            timeout=JS_TIMEOUT_MS,
        )
        group = added.locator("xpath=ancestor::div[contains(@class, 'form-group')][1]")
        assert group.locator(".pfb-dns-row-check").inner_html() == "", "the added row carries the cloned row's result"
        assert "has-error" not in (group.get_attribute("class") or ""), "the added row carries the cloned row's error"
        _shot(page, screenshot_dir, "pfb_dns_custom_server_rows")
    finally:
        _write_config_paths(smoke_vm, prior)


def test_a_typed_row_gets_its_live_check_after_the_debounce_and_a_stale_reply_never_replaces_a_newer_one(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """issue #4410: DNS General checks a custom server row as it is typed.

    Given a stored Encrypted (DoT) row
    When  an unreachable IP Address is typed
    Then  after the debounce the row shows Core's check inline: DNS > Status's table, the address failing over DoT
    When  the next check is held
    Then  the previous result stays where it was, dimmed, with no line pushed above it
    When  the Hostname is then typed wrong, and the held one answers last
    Then  the row shows the newer answer, the Hostname's format error, and never the held one
    When  the row is switched to Normal
    Then  the encrypted result is cleared at once
    """
    page = browser_page
    rows = [{"transport": "dot", "host": "dns.example", "address": "", "descr": ""}]
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)
    try:
        helpers.config_set(smoke_vm, CUSTOM_ROWS_CFG, _rows_value(rows))
        _open(page, webui, DNS_GENERAL_PAGE)
        check = _row_check(page, 0)

        page.locator("#pfb_dns_server_address-0").fill("192.0.2.9")  # RFC 5737 TEST-NET-1: no route, so no reply
        check.locator("tr", has_text="192.0.2.9").locator("td", has_text="dot: ").wait_for(timeout=JS_TIMEOUT_MS * 3)

        held: list[Route] = []

        def hold_first(route: Route) -> None:
            if held:
                route.continue_()
            else:
                held.append(route)  # answered only once the newer check has

        page.route("**/pfblockerng_dns_general.php?ajax=dnsrow", hold_first)
        with page.expect_request("**/pfblockerng_dns_general.php?ajax=dnsrow", timeout=JS_TIMEOUT_MS):
            page.locator("#pfb_dns_server_address-0").fill("192.0.2.10")
        assert check.locator("table").count() == 1, "the previous result is gone while the next check runs"
        assert check.get_attribute("aria-busy") == "true" and "Checking…" not in check.inner_text(), check.inner_html()
        assert (
            float(check.locator("table").evaluate("el => getComputedStyle(el.closest('.table-responsive')).opacity"))
            < 1
        )
        with page.expect_response("**/pfblockerng_dns_general.php?ajax=dnsrow", timeout=JS_TIMEOUT_MS):
            page.locator("#pfb_dns_server_host-0").fill("not a name")
        check.filter(has_text="is not valid. Enter a full DNS name").wait_for(timeout=JS_TIMEOUT_MS)

        try:
            held[0].fulfill(
                status=200, content_type="application/json", body=json.dumps({"errors": [], "html": "stale"})
            )
        except sync_api.Error:
            pass  # the page dropped the stale request: it cannot answer at all
        # jQuery counts a request done only after its handlers ran; an aborted one was counted done when aborted
        page.wait_for_function("() => window.jQuery.active === 0", timeout=JS_TIMEOUT_MS)
        shown = check.inner_text()
        assert "is not valid. Enter a full DNS name" in shown and "stale" not in shown, (
            f"the row shows {shown!r}; want the newer answer"
        )
        check.evaluate("el => el.innerHTML = '<div class=\"table-responsive\"><table></table></div>'")
        page.locator("#pfb_dns_server_transport-0").select_option("normal")
        assert check.locator("table").count() == 0, "switching to Normal kept the encrypted result"
    finally:
        _write_config_paths(smoke_vm, prior)


CHECK = "**/pfblockerng_dns_status.php?ajax=check"


def test_dns_status_loads_the_server_check_after_the_page_and_check_again_asks_again(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issue #4410: DNS > Status never waits on the server check.

    Given pfB-DNS on
    When  DNS > Status renders
    Then  its panels are in order (pfB-DNS status, upstream servers, the check), and the check is asked by AJAX
          afterwards: its answer fills the panel, with the time it was checked at
    When  Check Again is clicked and the check is held
    Then  the button is disabled and the previous answer stays, dimmed
    When  the held check fails
    Then  a warning shows above the kept answer, and the button works again
    When  Check Again is clicked once more
    Then  the new answer replaces the panel's
    """
    page = browser_page
    enable = helpers.dns_config_path("pfb_dns")
    original = helpers.config_get_state(smoke_vm, enable)
    helpers.config_set(smoke_vm, enable, "on")  # the page reads the setting; Core need not serve for the check
    try:
        _check_again(page, webui, screenshot_dir)
    finally:
        helpers.config_restore_state(smoke_vm, enable, original)


def _check_again(page: Page, webui: WebUI, screenshot_dir: Path) -> None:
    body = page.locator("#pfb-dns-servercheck-body")
    again = page.locator("#pfb-dns-servercheck-again")
    with page.expect_response(CHECK, timeout=JS_TIMEOUT_MS * 3):
        _open(page, webui, DNS_STATUS_PAGE)
    order = page.evaluate(
        """() => ['pfb-dns-status', 'pfb-dns-clear-cache', 'pfb-dns-upstreams', 'pfb-dns-servercheck']
            .map(id => document.getElementById(id)).map((el, i, all) => el && (i === 0 ||
                (all[i - 1].compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0))"""
    )
    assert order == [True] * 4, f"the panels are missing or out of order: {order}"
    page.wait_for_function(
        "() => document.getElementById('pfb-dns-servercheck-body').getAttribute('aria-busy') === 'false'"
    )
    result = body.locator(".pfb-dns-servercheck-result")
    assert result.locator("table, #pfb-dns-servercheck-none").count() == 1, body.inner_html()
    assert re.fullmatch(r"Checked at \d\d:\d\d:\d\d", page.locator("#pfb-dns-servercheck-at").inner_text().strip())
    kept = result.inner_html()

    held: list[Route] = []
    page.route(CHECK, lambda route: held.append(route))
    with page.expect_request(CHECK, timeout=JS_TIMEOUT_MS):
        again.click()
    assert again.is_disabled() and body.get_attribute("aria-busy") == "true", body.inner_html()
    assert float(result.evaluate("el => getComputedStyle(el).opacity")) < 1, "the previous answer is not dimmed"
    assert result.inner_html() == kept

    held[0].fulfill(status=500, body="")
    page.locator("#pfb-dns-servercheck .alert-warning").wait_for(timeout=JS_TIMEOUT_MS)
    assert result.inner_html() == kept and not again.is_disabled(), "a failed check lost the answer or the button"

    page.unroute(CHECK)
    page.route(
        CHECK,
        lambda route: route.fulfill(
            content_type="application/json", body=json.dumps({"html": '<p id="again">again</p>'})
        ),
    )
    again.click()
    result.locator("#again").wait_for(timeout=JS_TIMEOUT_MS)
    warnings = page.locator("#pfb-dns-servercheck .alert-warning").count()
    assert warnings == 0, "the warning outlived a check that answered"
    _shot(page, screenshot_dir, "pfb_dns_status")


UDP_QUERIES = "pfb_dns_max_udp_queries"


def test_the_advanced_settings_save_a_limit_and_open_for_one_out_of_range_when_their_section_is_closed(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path
) -> None:
    """issue #5728: the concurrency limits are in a section that starts closed.

    Given a hand edit of config.xml over the range of a limit, Then the field shows the value pfB-DNS serves with, the
    most of the range.
    When a value under the range is typed, the section closed again and the page saved, Then the section opens at that
    field and nothing is stored: a browser's own check of a field it cannot show would stop the save without a word.
    When a value in the range is saved, Then it is stored and shown.
    """
    page = browser_page
    limit_cfg = helpers.dns_config_path(UDP_QUERIES)
    restored = _read_config_paths(smoke_vm, [*SAVE_RESTORED, limit_cfg])
    field = page.locator(f'input[name="{UDP_QUERIES}"]')
    toggle = page.locator('a[data-toggle="collapse"][href="#dns_advanced_panel-body"]')
    # Bootstrap ignores a click on the toggle while the section still opens, when its fields are visible already
    section = sync_api.expect(page.locator("#dns_advanced_panel-body"))
    opened = re.compile(r"\bcollapse in\b")
    try:
        _write_config_paths(smoke_vm, {limit_cfg: "99999"})
        _open(page, webui, DNS_GENERAL_PAGE)
        assert not field.is_visible(), "the Advanced Settings section must start closed"
        toggle.click()
        section.to_have_class(opened, timeout=JS_TIMEOUT_MS)
        assert field.input_value() == "4096", "a stored value over the range must show as the most pfB-DNS serves with"
        _shot(page, screenshot_dir, "dns_general_advanced_settings")

        # the last field of the section, which the opening section moves furthest
        refused = page.locator('input[name="pfb_dns_idle_timeout"]')
        refused.fill("14")
        toggle.click()
        refused.wait_for(state="hidden", timeout=JS_TIMEOUT_MS)
        page.locator('button[type="submit"][name="save"]').click()
        section.to_have_class(opened, timeout=JS_TIMEOUT_MS)
        sync_api.expect(refused).to_be_in_viewport(timeout=JS_TIMEOUT_MS)
        focused = page.evaluate("document.activeElement.name")
        assert focused == "pfb_dns_idle_timeout", f"the browser must point at the refused field, not {focused!r}"
        assert refused.input_value() == "14", "the page must still hold what was typed"
        assert helpers.config_get(smoke_vm, limit_cfg) == "99999", "a refused save changed config.xml"

        refused.fill("30")

        field.fill("1024")
        _save(page)
        assert page.locator(".input-errors").count() == 0, page.locator(".input-errors").inner_text()
        assert helpers.config_get(smoke_vm, limit_cfg) == "1024"
        assert field.input_value() == "1024"
    finally:
        _write_config_paths(smoke_vm, restored)


def test_a_mistyped_ipv6_port_is_never_saved_as_an_empty_one(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """issue #5728: Given a stored IPv6 DoT port, When text that is no number is typed in its field and the page saved,
    Then nothing is posted and the port stays stored. A browser posts such text as "", which stands for the IPv4 port,
    so only its own check of the form can tell the two apart.
    """
    page = browser_page
    port_cfg = helpers.dns_config_path("pfb_dns_dot_port6")
    restored = _read_config_paths(smoke_vm, list(dict.fromkeys([*SAVE_RESTORED, port_cfg])))
    posts: list[str] = []
    try:
        _write_config_paths(smoke_vm, {port_cfg: "8853"})
        _open(page, webui, DNS_GENERAL_PAGE)
        page.on("request", lambda request: posts.append(request.url) if request.method == "POST" else None)
        field = page.locator('input[name="pfb_dns_dot_port6"]')
        assert field.input_value() == "8853", "before: the form shows the stored port"
        field.click()
        page.keyboard.press("Control+a")
        page.keyboard.type("885e")
        assert field.evaluate("el => el.validity.badInput"), "the browser must hold text that is no number"

        page.locator('button[type="submit"][name="save"]').click()
        page.wait_for_load_state("networkidle", timeout=JS_TIMEOUT_MS * 3)

        focused = page.evaluate("document.activeElement.name")
        assert focused == "pfb_dns_dot_port6", f"the browser must refuse the port, not {focused!r}"
        saves = [url for url in posts if urlsplit(url).path == DNS_GENERAL_PAGE]
        assert saves == [], "the browser posted a form with a port that is no number"
        assert helpers.config_get(smoke_vm, port_cfg) == "8853", "the stored IPv6 port was lost"
    finally:
        _write_config_paths(smoke_vm, restored)
