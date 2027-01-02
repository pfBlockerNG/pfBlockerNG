"""Tier-B functional WebUI flows for the group editor and the feed editor (issue #6119).

Marker ``ui_e2e`` -- NOT in the default run; on a PR only with the ``ui-tests`` label.

``pfblockerng_category_edit.php`` edits a group: its settings, and the feeds, countries, AS numbers and categories that
it has. ``pfblockerng_feed_edit.php`` edits a feed, or a Custom Source, which any number of groups can have. The oracle
is the box's EFFECTIVE state, ``config.xml`` read back, never only the response. What each field accepts is tested off
the box (``tests/php/FeedPagesTest.php``); here the forms go through pfSense and a running Core.

Each POST is the form as the page renders it, with the changes of the test, as a browser sends it.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed
from .render_oracle import body_has_php_error, input_errors_block, rejection_verdict
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

CATEGORY_PAGE = "/pfblockerng/pfblockerng_category_edit.php"
FEED_PAGE = "/pfblockerng/pfblockerng_feed_edit.php"
FEEDS_PAGE = "/pfblockerng/pfblockerng_feeds.php"

CFG_DNSBL = helpers.CFG_DNSBL_GROUPS
CFG_IPV4 = helpers.CFG_IP_V4_GROUPS
CFG_IPV6 = helpers.CFG_IP_V6_GROUPS
CFG_FEEDS = {"ipv4": helpers.CFG_IP_V4_FEEDS, "ipv6": helpers.CFG_IP_V6_FEEDS, "dnsbl": helpers.CFG_DNSBL_FEEDS}

# Generous POST timeout: the save only write_config()s (no reload / no egress),
# but pfSsh.php-backed config reads around it can run long on a busy box.
SAVE_TIMEOUT = 120.0


def _free_rowid(vm: helpers.SmokeVM, cfg_root: str) -> int:
    """Return an index under ``cfg_root`` that does NOT clobber an existing alias.

    The save handler writes ``{cfg_root}/{rowid}/...`` straight from
    ``$_POST['rowid']``. Other suites (and prior cases) may have left aliases in
    ``cfg_root``, so picking ``rowid=0`` blindly could overwrite a real one.
    Compute ``max(existing numeric keys) + 1`` (or 0 when the list is empty) via
    the pfSense config API -- a fresh, guaranteed-free slot we own and delete.
    """
    pre = (
        f"$c = config_get_path({helpers._php_str(cfg_root)}, array());\n"
        "$max = -1;\n"
        "foreach (array_keys($c) as $k) { if (is_numeric($k) && (int)$k > $max) { $max = (int)$k; } }\n"
        "$free = $max + 1;"
    )
    return int(helpers._php_read_scalar(vm, pre, "$free", timeout=SAVE_TIMEOUT))


def _del_rowid(vm: helpers.SmokeVM, cfg_root: str, rowid: int) -> None:
    """Delete ``{cfg_root}/{rowid}`` (cleanup of an alias slot this test created)."""
    snippet = (
        f"config_del_path({helpers._php_str(f'{cfg_root}/{rowid}')});\n"
        "write_config('pfBlockerNG smoke: drop test alias');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_del_rowid({cfg_root}/{rowid}) failed: rc={result.returncode} {result.stdout!r}")


def _stored(vm: helpers.SmokeVM, path: str) -> Any:
    """The configuration at ``path``, None when there is none."""
    return json.loads(helpers._php_read_scalar(vm, "", f"json_encode(config_get_path({helpers._php_str(path)}))"))


def _form(webui: WebUI, page: str, params: dict[str, str]) -> dict[str, str | list[str]]:
    """What a browser sends for the form that ``page`` renders: its templates are no part of it."""
    get = webui.get(page, params=params)
    assert not looks_like_login_page(get.text), f"{page} GET returned the login form (session lost)"
    return scrape_form_fields(re.sub(r"<template\b.*?</template>", "", get.text, flags=re.DOTALL))


def _post(webui: WebUI, page: str, data: dict[str, str | list[str]], *, expect_rejection: bool | str = False) -> None:
    """POST ``data``, and check that the page saved it, or refused it for the expected reason (issue #2954)."""
    resp = webui.session.post(webui.url(page), data=data, verify=webui._verify, timeout=SAVE_TIMEOUT)
    assert not looks_like_login_page(resp.text), f"{page} POST returned the login form (session lost)"
    assert resp.ok, f"{page} POST returned HTTP {resp.status_code}"
    verdict = rejection_verdict(input_errors_block(resp.text), expect_rejection)
    assert verdict is None, verdict


def _post_form(webui: WebUI, payload: dict[str, str], *, expect_rejection: bool | str = False) -> None:
    """Save the group form with the fields of ``payload`` in place of its own; ``type`` and ``rowid`` say which form."""
    form = _form(webui, CATEGORY_PAGE, {"type": payload.get("type", "dnsbl"), "rowid": payload.get("rowid", "0")})
    _post(webui, CATEGORY_PAGE, form | payload | {"save": "save"}, expect_rejection=expect_rejection)


def _save_feed(
    webui: WebUI,
    gtype: str,
    feed_id: str = "",
    *,
    query: Any = None,
    expect_rejection: bool | str = False,
    groups: Any = None,
    **cells: str,
) -> None:
    """Save the feed form: of the feed ``feed_id``, or of a new one, with ``cells`` in place of what it shows."""
    form = _form(webui, FEED_PAGE, {"type": gtype} | ({"id": feed_id} if feed_id else {}) | (query or {}))
    if groups is not None:
        form["groups[]"] = groups
    _post(webui, FEED_PAGE, form | cells | {"save": "Save"}, expect_rejection=expect_rejection)


def new_source(text: str, name: str, *, row: int = 0, state: str = "Enabled") -> dict[str, str]:
    """The cells of a group form's row ``row`` that add a Custom Source with ``text``, stored with the group."""
    value = "new|domains|" + base64.b64encode(text.encode()).decode()
    return {f"entry-{row}": value, f"name-{row}": name, f"state-{row}": state}


def _drop_feeds(vm: helpers.SmokeVM, gtype: str, *names: str) -> None:
    """Remove the feeds of these names, whoever uses them."""
    path = helpers._php_str(CFG_FEEDS[gtype])
    result = helpers.php_eval(
        vm,
        f"$names = json_decode({helpers._php_str(json.dumps(names))}, TRUE);\n"
        f"$feeds = array_filter(config_get_path({path}, []), fn($f) => !in_array($f['name'] ?? '', $names, TRUE));\n"
        f"config_set_path({path}, array_values($feeds));\n"
        "write_config('pfBlockerNG smoke: drop test feeds');\necho 'OK';",
        timeout=SAVE_TIMEOUT,
    )
    assert result.returncode == 0 and "OK" in result.stdout, f"feeds not dropped: {result.stdout!r}"


def _dnsbl_payload(rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """The fields of a DNSBL group named ``aliasname``, on; the rest is as the form has it."""
    return {
        "type": "dnsbl",
        "rowid": str(rowid),
        "aliasname": aliasname,
        "description": "smoke group editor",
        "action": "unbound",
        "block_response": "null",
        "block_log": "on",
    } | overrides


def _ip_payload(gtype: str, rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """The fields of an IP group named ``aliasname`` (at most 24 characters), denied both ways."""
    return {
        "type": gtype,
        "rowid": str(rowid),
        "aliasname": aliasname,
        "description": "smoke group editor",
        "action": "Deny_Both",
    } | overrides


def _ipv4_payload(rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """:func:`_ip_payload` of IPv4."""
    return _ip_payload("ipv4", rowid, aliasname, **overrides)


def _mk_alias(vm: helpers.SmokeVM, name: str, alias_type: str, address: str) -> None:
    """Append a pfSense firewall alias via the config API.

    Writes a single entry to ``aliases/alias`` and calls ``write_config``.
    ``alias_type`` must be ``'port'`` or ``'network'`` (the values
    ``pfb_alias_type()`` returns and the category-edit validation checks).
    """
    row = {
        "name": name,
        "type": alias_type,
        "address": address,
        "descr": "pfBlockerNG smoke alias",
        "detail": "",
    }
    snippet = (
        "$aliases = config_get_path('aliases/alias', array());\n"
        f"$aliases[] = {helpers._php_kv_array(row)};\n"
        "config_set_path('aliases/alias', $aliases);\n"
        "write_config('pfBlockerNG smoke: create test alias');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_mk_alias({name!r}) failed: rc={result.returncode} {result.stdout!r}")


def _rm_alias(vm: helpers.SmokeVM, name: str) -> None:
    """Remove the first firewall alias whose name matches ``name`` from the config."""
    snippet = (
        "$aliases = config_get_path('aliases/alias', array());\n"
        "$out = array();\n"
        "foreach ($aliases as $a) {\n"
        f"  if (($a['name'] ?? '') !== {helpers._php_str(name)}) {{ $out[] = $a; }}\n"
        "}\n"
        "config_set_path('aliases/alias', $out);\n"
        "write_config('pfBlockerNG smoke: delete test alias');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_rm_alias({name!r}) failed: rc={result.returncode} {result.stdout!r}")


def test_a_group_keeps_all_that_is_set_on_its_form(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An IPv4 group with each kind of entry and its own rules is stored as posted, and saving the shown form keeps it.

    Given: a port alias, a network alias and a free place for a group
    When:  the form is saved with an AS number that the data does not have; then with a new Custom Source, a country
           and an AS number that are off, and rules both ways; then opened and saved again as it is
    Then:  the first save is refused, config.xml holds the entries in their order and every setting, and the last save
           changes nothing
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    rules = {
        f"{field}_{way}": value
        for way, protocol in (("in", "tcp"), ("out", "udp"))
        for field, value in {
            "autoproto": protocol,
            "autoports": "on",
            "aliasports": "smkadvport",
            "autoaddr": "on",
            "aliasaddr": "smkadvnet",
            "autonot": "on",
        }.items()
    }
    entries = {
        **new_source("192.0.2.1\n198.51.100.0/24 # a network", "smkadv_typed"),
        **{"entry-1": "country|NL", "name-1": "smk_NL", "state-1": "Disabled"},
        **{"entry-2": "asn|AS3320", "name-2": "smk_AS3320", "state-2": "Disabled"},
    }
    try:
        _mk_alias(vm, "smkadvport", "port", "8080")
        _mk_alias(vm, "smkadvnet", "network", "192.0.2.0/24")
        payload = _ipv4_payload(rowid, "smkadv", sort="no-sort", **rules, **entries)
        # Issue #6638: AS64500 is for documentation, so no ASN data has it.
        _post_form(webui, payload | {"entry-2": "asn|AS64500"}, expect_rejection="AS64500 is not in the ASN data")
        _post_form(webui, payload)

        group = _stored(vm, f"{CFG_IPV4}/{rowid}")
        assert {key: group.get(key) for key in rules} == rules
        source = helpers.stored_feed(vm, "v4", "smkadv_typed")
        assert base64.b64decode(source["text"]).decode().splitlines() == ["192.0.2.1", "198.51.100.0/24 # a network"]
        assert [(e["kind"], e["state"], e.get("feed", e.get("code", e.get("asn")))) for e in group["item"]] == [
            ("feed", "Enabled", source["id"]),
            ("country", "Disabled", "NL"),
            ("asn", "Disabled", "AS3320"),
        ]

        # Issue #6700: the user's own name of an entry does not say which country or AS number it is
        shown = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text
        refs = re.findall(r'<small class="pfb-entry-ref[^"]*">([^<]*)</small>', shown)
        assert [ref for ref in refs if ref] == ["Netherlands (NL)", "AS3320"]

        _post_form(webui, {"type": "ipv4", "rowid": str(rowid)})
        assert _stored(vm, f"{CFG_IPV4}/{rowid}") == group
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _drop_feeds(vm, "ipv4", "smkadv_typed")
        _rm_alias(vm, "smkadvport")
        _rm_alias(vm, "smkadvnet")


@pytest.mark.parametrize(
    ("gtype", "wide", "entry"), [("ipv4", "10.0.0.0/7", "10.0.0.0/8"), ("ipv6", "2001:db8::/31", "2001:db8::/32")]
)
def test_an_exempt_group_takes_entries_of_its_sizes(
    webui: WebUI, smoke_vm: helpers.SmokeVM, gtype: str, wide: str, entry: str
) -> None:
    """An Exempt group refuses a typed network that is too wide, and takes one that fits (issue #6162)."""
    root = helpers.CFG_IP_V6_GROUPS if gtype == "ipv6" else CFG_IPV4
    rowid = _free_rowid(smoke_vm, root)
    payload = _ip_payload(gtype, rowid, "smkexempt", action="Exempt")
    try:
        _post_form(webui, payload | new_source(wide, "smkexempt_typed"), expect_rejection="outside the size")
        assert _stored(smoke_vm, f"{root}/{rowid}") is None
        _post_form(webui, payload | new_source(entry, "smkexempt_typed"))
        assert _stored(smoke_vm, f"{root}/{rowid}")["action"] == "Exempt"
        assert _form(webui, CATEGORY_PAGE, {"type": gtype, "rowid": str(rowid)})["action"] == "Exempt"
    finally:
        _del_rowid(smoke_vm, root, rowid)
        _drop_feeds(smoke_vm, gtype, "smkexempt_typed")


def test_a_dnsbl_group_blocks_by_its_source_and_a_category(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A DNSBL group stores its entries with their own Deny or Permit, and Core reads the same group."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    entries = new_source("smk-one.example", "smkdnsbl_typed") | {
        "action-0": "Permit",
        "entry-1": "category|ut1/adult",
        "state-1": "Disabled",
        "action-1": "Deny",
    }
    try:
        settings = {"order": "primary", "block_response": "nxdomain", "block_log": "off", "filter_top1m": "on"}
        _post_form(webui, _dnsbl_payload(rowid, "smkdnsbl", sort="no-sort", **settings, **entries))
        group = _stored(vm, f"{CFG_DNSBL}/{rowid}")
        assert {key: group.get(key) for key in settings} == settings
        source = helpers.stored_feed(vm, "dnsbl", "smkdnsbl_typed")["id"]
        assert [(e["kind"], e["action"], e.get("feed", e.get("category"))) for e in group["item"]] == [
            ("feed", "Permit", source),
            ("category", "Deny", "adult"),
        ]
        reply = helpers.core_calls(vm, [("GetSettings", {"projectionIds": ["feeds/dnsbl"]})])[0]
        assert reply["status"] == 200, reply
        held = {g["name"]: g for g in reply["body"]["projections"][0]["value"]["groups"]}
        assert held["smkdnsbl"]["entries"][0]["ref"] == source, held
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", "smkdnsbl_typed")


def test_no_aaaa_is_an_action_of_a_custom_source_alone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A Custom Source of domains takes No AAAA, and Core reads it; a category and other lines do not."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    category = {"entry-1": "category|ut1/adult", "state-1": "Disabled", "action-1": "NoAAAA"}
    source = new_source(".smk-noaaaa.example", "smknoaaaa_typed") | {"action-0": "NoAAAA"}
    rule = new_source("||smk-noaaaa.example^", "smknoaaaa_typed") | {"action-0": "NoAAAA"}
    payload = _dnsbl_payload(rowid, "smknoaaaa")
    try:
        _post_form(webui, payload | source | category, expect_rejection="Only a Custom List")
        _post_form(webui, payload | rule, expect_rejection="is not a single domain")
        assert _stored(vm, f"{CFG_DNSBL}/{rowid}") is None

        _post_form(webui, payload | source)
        assert [e["action"] for e in _stored(vm, f"{CFG_DNSBL}/{rowid}/item")] == ["NoAAAA"]
        reply = helpers.core_calls(vm, [("GetSettings", {"projectionIds": ["feeds/dnsbl"]})])[0]
        assert reply["status"] == 200, reply
        held = {g["name"]: g for g in reply["body"]["projections"][0]["value"]["groups"]}
        assert held["smknoaaaa"]["entries"][0]["action"] == "noaaaa", held
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", "smknoaaaa_typed")


def _store(vm: helpers.SmokeVM, path: str, value: Any) -> None:
    """Write ``value`` at ``path`` of the configuration; None takes the path away, as a test found it."""
    stored = helpers._php_str(json.dumps(value))
    snippet = f"config_set_path({helpers._php_str(path)}, json_decode({stored}, TRUE));\n"
    if value is None:
        snippet = f"config_del_path({helpers._php_str(path)});\n"
    snippet += "write_config('pfBlockerNG smoke: rule settings');\necho 'OK';"
    assert "OK" in helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT).stdout


STANDING = "Invert is on for"  # the warning that depends on the settings only (issue #6588)


def test_an_inverted_alias_without_the_groups_family(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #6588: "not in the alias" is every IPv6 address when the alias holds IPv4 only, and the editor says so.

    Given: a network alias of IPv4 addresses, a port alias and a free place for an IPv6 group
    When:  the group is saved with that alias as an inverted Custom Destination, as Permit Inbound, then as Deny Inbound
    Then:  both are stored; the permit's editor shows the standing warning and what the rule permits now, the deny's
           editor what it blocks, and the field carries its warning either way
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV6)
    rules = {"autoproto_in": "tcp", "autoaddr_in": "on", "aliasaddr_in": "smkinvnet", "autonot_in": "on"}
    rules |= {"autoports_in": "on", "aliasports_in": "smkinvport"}
    try:
        _mk_alias(vm, "smkinvnet", "network", "192.0.2.0/24")
        _mk_alias(vm, "smkinvport", "port", "443")
        permit = _ip_payload("ipv6", rowid, "smkinv", action="Permit_Inbound", **rules)
        _post_form(webui, permit)
        assert _stored(vm, f"{CFG_IPV6}/{rowid}")["action"] == "Permit_Inbound"
        shown = webui.get(CATEGORY_PAGE, params={"type": "ipv6", "rowid": str(rowid)}).text
        assert STANDING in shown
        danger = re.search(r'<div class="alert alert-danger[^>]*>(.*?)</div>', shown, re.S)
        assert danger and "the Permit rule applies to every IPv6 address" in danger.group(1), "what is open now is red"
        assert STANDING not in danger.group(1)
        assert shown.count('href="#aliasaddr_in"') == 2 and 'id="aliasaddr_in"' in shown, "each line leads to its field"
        assert "cannot check the addresses of a URL" in shown
        assert "If the alias has no IPv6 address" in shown and "If the alias has no IPv4 address" not in shown
        assert re.search(r'id="advinboundsettings_panel-body" class="[^"]*\bcollapse in\b', shown), "open"
        assert re.search(r'id="advoutboundsettings_panel-body" class="[^"]*\bcollapse(?! in\b)', shown), "closed"
        assert not body_has_php_error(shown)

        _post_form(webui, permit | {"action": "Deny_Inbound"})
        assert _stored(vm, f"{CFG_IPV6}/{rowid}")["action"] == "Deny_Inbound"
        shown = webui.get(CATEGORY_PAGE, params={"type": "ipv6", "rowid": str(rowid)}).text
        assert "the Deny rule applies to every IPv6 address" in shown
        assert STANDING not in shown
        assert not body_has_php_error(shown)
    finally:
        _del_rowid(vm, CFG_IPV6, rowid)
        _rm_alias(vm, "smkinvnet")
        _rm_alias(vm, "smkinvport")


def test_a_continent_warns_about_an_inverted_alias_without_a_family(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #6588: the continent editor says what a stored rule does with an alias of IPv4 addresses only.

    Given: Africa stored with a country of each family, Deny Inbound and an inverted Custom Destination of IPv4 only
    When:  its page is opened, and again once the alias is not inverted
    Then:  the page says that the Deny rule applies to every IPv6 address, then that the IPv6 rule has no effect
    """
    vm = smoke_vm
    path = "installedpackages/pfblockerngafrica/config/0"
    before = _stored(vm, path)
    row = {"action": "Deny_Inbound", "countries4": "DZ", "countries6": "DZ", "autoproto_in": "tcp", "autoaddr_in": "on"}
    row |= {"aliasaddr_in": "smkinvnet", "autonot_in": "on"}
    try:
        _mk_alias(vm, "smkinvnet", "network", "192.0.2.0/24")
        _store(vm, path, row)
        shown = webui.get("/pfblockerng/pfblockerng_Africa.php").text
        assert "the Deny rule applies to every IPv6 address" in shown
        assert "cannot check the addresses of a URL" in shown
        assert not body_has_php_error(shown)

        _store(vm, path, row | {"autonot_in": ""})
        shown = webui.get("/pfblockerng/pfblockerng_Africa.php").text
        assert "the Deny rule applies to every" not in shown
        note = re.search(r'<div class="alert alert-info[^>]*>(?:(?!</div>).)*the IPv6 rule has no effect', shown, re.S)
        assert note, "a rule without effect is a note, not a warning"
    finally:
        _store(vm, path, before)
        _rm_alias(vm, "smkinvnet")


def test_the_dnsbl_page_warns_about_an_inverted_alias_without_a_family(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #6588: the rules of the DNSBL IPs take both families, so the DNSBL page warns as the editors do.

    Given: the DNSBL settings stored with Deny Both, the widest action of that page, and an inverted Custom Source
           of IPv4 addresses only
    When:  the DNSBL page is opened
    Then:  it shows what the IPv6 rule blocks now, with a link to the field, and the warning at the field
    """
    vm = smoke_vm
    path = "installedpackages/pfblockerngdnsblsettings/config/0"
    before = _stored(vm, path)
    rules = {"action": "Deny_Both", "autoaddr_out": "on", "aliasaddr_out": "smkinvnet", "autonot_out": "on"}
    try:
        _mk_alias(vm, "smkinvnet", "network", "192.0.2.0/24")
        _store(vm, path, (before or {}) | rules)
        shown = webui.get("/pfblockerng/pfblockerng_dnsbl.php").text
        assert "the Deny rule applies to every IPv6 address" in shown
        assert "the Deny rule applies to every IPv4 address" not in shown
        assert STANDING not in shown  # a Deny can only block more
        assert 'href="#aliasaddr_out"' in shown
        assert "cannot check the addresses of a URL" in shown
        assert not body_has_php_error(shown)
    finally:
        _store(vm, path, before)
        _rm_alias(vm, "smkinvnet")


def test_a_refused_group_is_shown_as_it_was_posted(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A name that no group can have stops the save: nothing is stored, neither the group nor its new source."""
    vm = smoke_vm
    before = [_stored(vm, path) for path in (CFG_DNSBL, CFG_FEEDS["dnsbl"])]
    rowid = _free_rowid(vm, CFG_DNSBL)
    payload = _dnsbl_payload(rowid, "bad-name") | new_source("smk-two.example", "smkrefused")
    _post_form(webui, payload, expect_rejection="letters without accents, digits")
    assert [_stored(vm, path) for path in (CFG_DNSBL, CFG_FEEDS["dnsbl"])] == before


@pytest.mark.parametrize("name", ["DoT_Block", "DNS_Redirect_test"])
def test_ip_group_rejects_reserved_rule_names(webui: WebUI, smoke_vm: helpers.SmokeVM, name: str) -> None:
    """Issue #5532: a rule name reserved by the package cannot be stored as a new group."""
    rowid = _free_rowid(smoke_vm, CFG_IPV4)
    row = f"{CFG_IPV4}/{rowid}"
    try:
        _post_form(webui, _ip_payload("ipv4", rowid, name), expect_rejection="is reserved by pfBlockerNG")
        assert _stored(smoke_vm, row) is None
    finally:
        if _stored(smoke_vm, row) is not None:
            _del_rowid(smoke_vm, CFG_IPV4, rowid)


@pytest.mark.parametrize(("gtype", "family"), [("ipv4", "v4"), ("ipv6", "v6"), ("dnsbl", "dnsbl")])
def test_a_feed_is_added_to_a_group_changed_and_deleted(
    webui: WebUI, smoke_vm: helpers.SmokeVM, gtype: str, family: str
) -> None:
    """A feed joins the group chosen on its form, keeps its ID through a rename, and is deleted once no group has it."""
    vm = smoke_vm
    root = {"ipv4": CFG_IPV4, "ipv6": CFG_IPV6, "dnsbl": CFG_DNSBL}[gtype]
    rowid = _free_rowid(vm, root)
    payload = _dnsbl_payload(rowid, "smkfeedgrp") if gtype == "dnsbl" else _ip_payload(gtype, rowid, "smkfeedgrp")
    own_time = {"schedule_override": "on", "schedule_weekday": "3", "schedule_hour": "4", "schedule_minute": "15"}
    try:
        _post_form(webui, payload)
        _save_feed(webui, gtype, name="smkfeed", url="https://192.0.2.1/list.txt", groups=["smkfeedgrp"])
        feed = helpers.stored_feed(vm, family, "smkfeed")
        assert (feed["url"], feed["state"], feed["cron"]) == ("https://192.0.2.1/list.txt", "Enabled", "EveryDay")
        assert [e["feed"] for e in _stored(vm, f"{root}/{rowid}/item")] == [feed["id"]]

        _save_feed(webui, gtype, feed["id"], name="smkfeed2", cron="Weekly", **own_time)
        renamed = helpers.stored_feed(vm, family, "smkfeed2")
        assert renamed["id"] == feed["id"]
        assert {key: renamed[key] for key in own_time} == own_time
        shown = _form(webui, FEED_PAGE, {"type": gtype, "id": feed["id"]})
        assert {key: shown[key] for key in own_time} == own_time

        delete = {"type": gtype, "delete": feed["id"]}
        page = _form(webui, FEEDS_PAGE, {"type": gtype})
        token = {"__csrf_magic": page["__csrf_magic"]}
        _post(webui, FEEDS_PAGE, delete | token, expect_rejection="smkfeedgrp")
        _del_rowid(vm, root, rowid)
        _post(webui, FEEDS_PAGE, delete | token)
        assert feed["id"] not in [f["id"] for f in _stored(vm, CFG_FEEDS[gtype]) or []]
    finally:
        _del_rowid(vm, root, rowid)
        _drop_feeds(vm, gtype, "smkfeed", "smkfeed2")


def test_a_new_feed_takes_the_action_of_its_dnsbl_group(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Issue #6571: a feed joins a group whose entries all have Permit with Permit."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    source = new_source("smk-permit.example", "smkpermit_typed") | {"action-0": "Permit"}
    try:
        _post_form(webui, _dnsbl_payload(rowid, "smkpermit") | source)
        _save_feed(webui, "dnsbl", name="smkfeed", url="https://192.0.2.1/list.txt", groups=["smkpermit"])
        assert [e["action"] for e in _stored(vm, f"{CFG_DNSBL}/{rowid}/item")] == ["Permit", "Permit"]
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _drop_feeds(vm, "dnsbl", "smkfeed", "smkpermit_typed")


def test_an_address_that_core_refuses_is_not_saved(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Core's reason is shown for an address inside the network, and nothing is stored (issue #4510)."""
    vm = smoke_vm
    before = _stored(vm, CFG_FEEDS["dnsbl"])
    reason = "the host has a private or internal address"
    _save_feed(webui, "dnsbl", name="smkrefused", url="http://10.255.0.1/list.txt", expect_rejection=reason)
    assert _stored(vm, CFG_FEEDS["dnsbl"]) == before


@pytest.mark.parametrize(
    ("content", "bad", "reason", "good"),
    [
        ("regex", "^ads[0-9]+\\.\n(ads", "Line 2 is not a regular expression", "^ads[0-9]+\\. # Ad servers"),
        ("regex", "(?=x)y", "Line 1 is not a regular expression", "^ads\\."),  # a lookahead, which RE2 has not
        ("tlds", "xyz\n||lan^", "is not a top-level domain", "xyz # spam"),
    ],
)
def test_a_custom_source_of_another_content(
    webui: WebUI, smoke_vm: helpers.SmokeVM, content: str, bad: str, reason: str, good: str
) -> None:
    """A line is checked by Core as what the source is a list of, and the choice is stored with it (issue #6162)."""
    vm = smoke_vm
    name = f"smk{content}"
    before = _stored(vm, CFG_FEEDS["dnsbl"])
    try:
        typed = {"new": "typed"}
        _save_feed(webui, "dnsbl", query=typed, name=name, contentkind=content, text=bad, expect_rejection=reason)
        assert _stored(vm, CFG_FEEDS["dnsbl"]) == before
        _save_feed(webui, "dnsbl", query=typed, name=name, contentkind=content, text=good)
        feed = next(f for f in _stored(vm, CFG_FEEDS["dnsbl"]) if f["name"] == name)
        assert (feed["content"], base64.b64decode(feed["text"]).decode()) == (content, good)
        _save_feed(webui, "dnsbl", feed["id"])  # the form shows what is stored
        assert next(f for f in _stored(vm, CFG_FEEDS["dnsbl"]) if f["name"] == name) == feed
    finally:
        _drop_feeds(vm, "dnsbl", name)


def test_a_custom_list_over_one_mebibyte_is_checked_and_saved(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Core reads a list of more than 1 MiB: it refuses a wrong line, and stores the list without it (issue #6793)."""
    vm = smoke_vm
    before = _stored(vm, CFG_FEEDS["dnsbl"])
    good = "\n".join(f"host{n:05}.example.com" for n in range(60_000))
    assert len(good) > 1 << 20
    typed = {"new": "typed"}
    try:
        _save_feed(
            webui,
            "dnsbl",
            query=typed,
            name="smklarge",
            text=f"{good}\nbad name",
            expect_rejection="is not a domain name",
        )
        assert _stored(vm, CFG_FEEDS["dnsbl"]) == before
        _save_feed(webui, "dnsbl", query=typed, name="smklarge", text=good)
        feed = next(f for f in _stored(vm, CFG_FEEDS["dnsbl"]) if f["name"] == "smklarge")
        assert base64.b64decode(feed["text"]).decode().split() == good.split()
        reply = helpers.core_call(vm, "GetSettings", {"projectionIds": ["feeds/dnsbl"]})
        assert feed["id"] in json.dumps(reply["body"]), reply.get("error")  # Core has read the settings that hold it
    finally:
        _drop_feeds(vm, "dnsbl", "smklarge")


def test_an_own_version_takes_the_place_of_a_catalog_feed(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A feed of the catalog has the catalog's address; its own version is another feed, in the chosen groups."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    predefined = catalog_feed("ipv4", "abuse_feodo_c2")
    try:
        _post_form(webui, _ipv4_payload(rowid, "smkvariant", **{"entry-0": f"feed|{predefined['id']}"}))
        feed = next(f for f in _stored(vm, CFG_FEEDS["ipv4"]) if f["id"] == predefined["id"])
        _save_feed(webui, "ipv4", feed["id"], url="https://192.0.2.1/other.txt")
        assert _form(webui, FEED_PAGE, {"type": "ipv4", "id": feed["id"]})["url"] == predefined["url"]

        _save_feed(webui, "ipv4", feed["id"], query={"variant": "1"}, name="smkown", url="https://192.0.2.1/other.txt")
        own = helpers.stored_feed(vm, "v4", "smkown")
        assert (own["catalog_feed"], own["url"]) == (feed["id"], "https://192.0.2.1/other.txt")
        assert [e["feed"] for e in _stored(vm, f"{CFG_IPV4}/{rowid}/item")] == [own["id"]]
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _drop_feeds(vm, "ipv4", predefined["header"], "smkown")


_ASN_CACHE = "/usr/local/share/pfb_core/pfblockerng_asn.txt"


def _seed_file(vm: helpers.SmokeVM, path: str, content: str, *, timeout: float = 30.0) -> None:
    """Overwrite (not append) ``path`` on the guest with ``content`` via ``tee``."""
    result = subprocess.run(
        vm.ssh_argv("tee", path), input=content, capture_output=True, text=True, timeout=timeout, check=False
    )
    assert result.returncode == 0, f"_seed_file({path!r}) failed: rc={result.returncode} {result.stderr!r}"


def _search(webui: WebUI, gtype: str, kind: str, term: str) -> dict[str, dict[str, str]]:
    """What the group form's panel finds for ``term`` among the entries of ``kind``, by the value of each."""
    resp = webui.get(
        CATEGORY_PAGE,
        params={"type": gtype, "kind": kind, "term": term},
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    assert resp.status_code == 200 and not looks_like_login_page(resp.text)
    return {entry["value"]: entry for entry in json.loads(resp.text)}


def test_the_search_offers_what_core_and_the_catalog_have(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The search finds AS numbers in Core's table (issue #4453), feeds of the catalog, and categories."""
    vm = smoke_vm
    had_file = vm.ssh("test", "-f", _ASN_CACHE).returncode == 0
    original = helpers.read_log_file(vm, _ASN_CACHE) if had_file else ""
    try:
        _seed_file(vm, _ASN_CACHE, "AS3320  Deutsche Telekom AG\nAS16509 Amazon.com, Inc.\n")
        assert "Deutsche Telekom AG" in _search(webui, "ipv4", "asn", "telekom")["asn|AS3320"]["ref"]
        assert _search(webui, "dnsbl", "asn", "telekom") == {}
    finally:
        if had_file:
            _seed_file(vm, _ASN_CACHE, original)
        else:
            vm.ssh("rm", "-f", _ASN_CACHE)
    predefined = catalog_feed("ipv4", "abuse_feodo_c2")
    assert f"feed|{predefined['id']}" in _search(webui, "ipv4", "feed", predefined["header"])
    assert "category|ut1/adult" in _search(webui, "dnsbl", "category", "adult")


_ASN_LINK_TARGET = "/var/db/pfblockerng/pfb_ui_asn_link_target.txt"


def test_asn_search_is_read_by_core_never_by_the_page(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A link in place of the ASN table is not followed: Core opens no link, where the page's own file() would have."""
    vm = smoke_vm
    moved = f"{_ASN_CACHE}.pfb-ui-moved"
    had_file = vm.ssh("test", "-e", _ASN_CACHE).returncode == 0
    if had_file:
        mv = vm.ssh("/bin/mv", _ASN_CACHE, moved)
        assert mv.returncode == 0, f"mv failed: {mv.stderr!r}"
    try:
        _seed_file(vm, _ASN_LINK_TARGET, "AS64512 pfb-ui-asn-link-target\n")
        ln = vm.ssh("/bin/ln", "-s", _ASN_LINK_TARGET, _ASN_CACHE)
        assert ln.returncode == 0, f"ln failed: {ln.stderr!r}"
        # a plain GET first: a page that keeps the table in the session drops its copy there, and reads the file again
        plain = webui.get(CATEGORY_PAGE, params={"type": "ipv4"})
        assert not looks_like_login_page(plain.text), "plain GET returned the login form (session lost)"

        resp = webui.get(
            CATEGORY_PAGE,
            params={"type": "ipv4", "kind": "asn", "term": "pfb-ui-asn-link"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert resp.status_code == 200, f"ASN autocomplete -> HTTP {resp.status_code} (expected 200)"
        assert json.loads(resp.text) == [], f"the link's target was searched: {resp.text!r}"
    finally:
        vm.ssh("rm", "-f", _ASN_CACHE, _ASN_LINK_TARGET)
        if had_file:
            back = vm.ssh("/bin/mv", moved, _ASN_CACHE)
            assert back.returncode == 0, f"the ASN table was not put back: {back.stderr!r}"


def test_ipv4_category_edit_renders_clean_with_a_pending_system_notice(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A pending pfSense system notice must not fail the category-edit render tests.

    Scenario: issue #1856 -- a box carrying a pending system notice renders the
    Notices bell chrome and the notice text into EVERY page (release run
    30424647767: the mislabeled 26.07 box held a "Boot verification failed"
    notice, and a naive ``'Notice' not in body`` assert tripped on the chrome
    with zero PHP diagnostics on the page). This pins the fixed oracle: with a
    notice pending, the page still renders clean under the SHAPE check.

    Given:
        A pfSense system notice is filed on the box (``file_notice``).
    When:
        GET ``pfblockerng_category_edit.php?type=ipv4``.
    Then:
        - The notice text is IN the body (the collision condition is real,
          not vacuously absent).
        - HTTP 200, page marker present, and no rendered PHP-diagnostic shape
          (:func:`body_has_php_error`) -- the chrome must not read as an error.
    """
    vm = smoke_vm
    notice_text = "pfBlockerNG smoke notice fixture (#1856)"
    try:
        res = helpers.php_eval(
            vm,
            "require_once('notices.inc');\n"
            f"file_notice('pfb-smoke-1856', {helpers._php_str(notice_text)}, 'pfBlockerNG');\n"
            "echo 'OK';",
        )
        assert res.returncode == 0 and "OK" in res.stdout, (
            f"file_notice fixture failed: rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}"
        )

        resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4"})
        assert resp.status_code == 200, f"IPv4 category-edit GET returned HTTP {resp.status_code} (expected 200)"
        body = resp.text
        assert not looks_like_login_page(body), "IPv4 category-edit GET returned the login form (session lost)"

        # BEFORE-state: the pending notice actually reached the page chrome --
        # otherwise the oracle assertion below would pass vacuously.
        assert notice_text in body, "pending system notice did not surface in the page chrome"

        diag = body_has_php_error(body)
        assert diag is None, f"notice-bearing category-edit page reads as a PHP diagnostic: {diag!r}"
        assert "Must be a port alias." in body, "category-edit page marker missing with a notice pending"
    finally:
        # Scope the teardown to OUR notice id -- 'all' would also erase any genuine
        # pre-existing system notice on the shared session VM.
        clear = helpers.php_eval(vm, "require_once('notices.inc');\nclose_notice('pfb-smoke-1856');\necho 'OK';")
        assert clear.returncode == 0 and "OK" in clear.stdout, (
            f"close_notice teardown failed: rc={clear.returncode} stdout={clear.stdout!r} stderr={clear.stderr!r}"
        )
