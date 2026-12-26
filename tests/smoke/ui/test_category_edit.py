"""Tier-B functional WebUI flows for the alias CRUD page (ADR-14 Phase 3).

Marker ``ui_e2e`` -- NOT in the default run; on a PR only with the ``ui-tests`` label
(the whole ``tests/smoke`` tree is ``--ignore``d in the default
``python -m pytest``; this tier is run with
``pytest tests/smoke -m ui_e2e --override-ini="addopts="``).

This file drives ``pfblockerng_category_edit.php`` -- the alias add/edit form
that is the CRUD heart of pfBlockerNG. Its save handler (gated on
``isset($_POST['save'])``) dispatches on ``$_POST['type']`` (``ipv4`` / ``ipv6``
/ ``dnsbl`` -> ``$conf_type`` ``pfblockernglistsv4`` / ``pfblockernglistsv6`` /
``pfblockerngdnsbl``) and ``$_POST['rowid']``, and writes the alias under
``installedpackages/{conf_type}/config/{rowid}/...`` (aliasname, action, the
source ``row/<n>`` table, plus the DNSBL scalars logging/order/filter_top1m).

As in ``test_functional.py`` the oracle is ALWAYS the box's EFFECTIVE state --
``config.xml`` read via :func:`tests.smoke.helpers.config_get` -- never the HTTP
response body. Every flow is a TRUE transition test (CLAUDE.md): it asserts the
BEFORE-state, drives the POST, asserts the AFTER-state, and restores in a
``finally`` so a mid-test failure cannot poison the session-scoped VM.

POST strategy (Batch-2 learning): the page's source table is a JS rowhelper whose
multi-row ``state-<n>`` / ``url-<n>`` / ``header-<n>`` collision the form-scrape
cannot faithfully reproduce, so these flows do NOT route through
:meth:`WebUI.post` (the scrape "save" helper). Instead -- like
``test_alerts.py``'s ``act=`` pattern -- each GETs the page to harvest a fresh
``__csrf_magic`` token, then POSTs a FULLY-enumerated payload via
``webui.session.post`` (every field the handler reads is supplied a valid value,
so no select coerces and no rowhelper row is dropped). The single placeholder
source row is posted ``state-0='Disabled'`` with an empty header/url, so the
non-empty-gated format checks skip (nothing to check) and the state-gated
checks skip too (``$value != 'Disabled'``) -- a clean, hermetic save with no
feed download.
"""

from __future__ import annotations

import html
import json
import re
import subprocess
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import body_has_php_error, input_errors_block, rejection_verdict
from .webui import extract_csrf_token, looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

CATEGORY_PAGE = "/pfblockerng/pfblockerng_category_edit.php"

# config roots the save handler writes (mirrors $conf_type in the PHP).
CFG_DNSBL = "installedpackages/pfblockerngdnsbl/config"
CFG_IPV4 = "installedpackages/pfblockernglistsv4/config"
CFG_IPV6 = "installedpackages/pfblockernglistsv6/config"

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


def _loaded_name(page_body: str) -> str:
    """The group name a rendered edit form carries in its hidden ``aliasname_loaded`` field (empty for a new group).

    Decoded as a browser decodes the attribute, so it is what the form's own Save would post back (issue #3955).
    """
    tag = _input_tag(page_body, "aliasname_loaded")
    assert tag, "the edit form must carry the hidden aliasname_loaded field"
    value = re.search(r'\bvalue="([^"]*)"', tag)
    assert value is not None, f"the aliasname_loaded field must carry a value attribute: {tag}"
    return html.unescape(value.group(1))


def _post_form(
    webui: WebUI,
    payload: dict[str, str],
    *,
    expect_rejection: bool | str = False,
) -> None:
    """POST a fully-enumerated category-edit payload (token harvested fresh).

    GETs the page for the payload's group to obtain a current ``__csrf_magic`` (the csrf-magic output
    filter rotates it per render) and the loaded name its form carries (``aliasname_loaded``, sent unless
    the payload sets it), injects them + the ``save`` submit button into
    ``payload``, and POSTs directly via the raw session -- NOT the form-scrape
    (the rowhelper table cannot be reproduced by the scrape). Mirrors the
    ``test_alerts.py`` direct-post pattern.
    """
    get = webui.get(CATEGORY_PAGE, params={"type": payload.get("type", "dnsbl"), "rowid": payload.get("rowid", "0")})
    assert not looks_like_login_page(get.text), "category GET returned the login form (session lost)"
    token = extract_csrf_token(get.text)
    data = dict(payload)
    data.setdefault("aliasname_loaded", _loaded_name(get.text))
    data["__csrf_magic"] = token
    data["save"] = "save"
    resp = webui.session.post(webui.url(CATEGORY_PAGE), data=data, verify=webui._verify, timeout=SAVE_TIMEOUT)
    assert not looks_like_login_page(resp.text), "category POST returned the login form (session lost)"
    # A REJECTED save renders its reason and aborts the whole write, so the response
    # already says which layer failed. Asserting on it here names the rejection;
    # leaving it to the caller's next assertion names the config path (issue #2954).
    #
    # BOTH directions are asserted, because several callers POST payloads the page
    # MUST reject and prove it only by reading config back afterwards -- which an
    # unrelated no-op write would satisfy just as well. expect_rejection pins the
    # rejection itself, so those cases assert the thing they are actually testing.
    # A 500 is not an accepted save and not a rejection; without this it passes the
    # accept branch silently, and on the reject branch prints the actively wrong
    # "the page ACCEPTED a save this case requires it to reject".
    assert resp.ok, f"category POST returned HTTP {resp.status_code}"
    # A REJECTED save renders its reason and aborts the whole write, so the response
    # already says which layer failed. Asserting on it here names the rejection;
    # leaving it to the caller's next assertion names the config path (issue #2954).
    # Pass the expected reason as a STRING to pin which rejection, not merely that one
    # happened -- several validators append to $input_errors on this page.
    verdict = rejection_verdict(input_errors_block(resp.text), expect_rejection)
    assert verdict is None, verdict


def _dnsbl_payload(rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """A complete, valid DNSBL alias save payload (one Disabled placeholder row).

    Every <select> the validator inspects (action/cron/dow/sort/order/logging +
    the ip-only ones) is given a value that is a KEY of its options map, so the
    select-coercion loop (lines 478-488) never rewrites it; the lone source row is
    ``state-0='Disabled'`` with an empty header/url, so every header/url check
    skips (empty -> the non-empty-gated ones; Disabled -> the state-gated ones).
    ``custom`` is empty so the custom-list validator is skipped and
    ``pfb_determine_list_detail`` is NOT triggered (the base64('')=='' "unchanged" branch).
    """
    payload = {
        "type": "dnsbl",
        "rowid": str(rowid),
        "aliasname": aliasname,
        "description": "smoke category-edit",
        "action": "unbound",
        "cron": "Never",
        "schedule_override": "",
        "schedule_weekday": "7",
        "schedule_hour": "0",
        "schedule_minute": "0",
        "sort": "sort",
        "order": "default",
        "logging": "disabled_log",
        "filter_top1m": "",
        "srcint": "",
        "custom": "",
        # Single placeholder source row: Disabled -> source validation skipped.
        "format-0": "auto",
        "state-0": "Disabled",
        "url-0": "",
        "header-0": "",
    }
    payload.update(overrides)
    return payload


# --------------------------------------------------------------------------- #
# Representative full SAVE: create a DNSBL alias, assert the KEY persisted nodes.
# --------------------------------------------------------------------------- #


def test_dnsbl_alias_full_save_persists_key_nodes(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A DNSBL alias save persists aliasname + action + one source row + logging.

    The CRUD heart: drive a complete CSRF form POST for a brand-new DNSBL alias at
    a free rowid and assert the handler wrote the key config nodes
    (``aliasname`` / ``action`` / ``row/0/state`` / ``logging``) under
    ``installedpackages/pfblockerngdnsbl/config/{rowid}``. Transition rule: the
    rowid is FREE first (every target node reads '' before the POST), then the
    POST creates them. Oracle = config.xml over SSH; the slot is deleted in
    ``finally`` so the box is left clean.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    aliasname = "smokecatedit"
    try:
        # BEFORE: the free slot is empty (the POST must CAUSE every node below).
        assert helpers.config_get(vm, f"{base}/aliasname") == "", f"rowid {rowid} not free (aliasname already set)"
        assert helpers.config_get(vm, f"{base}/action") == "", f"rowid {rowid} not free (action already set)"

        _post_form(webui, _dnsbl_payload(rowid, aliasname))

        # AFTER: the key alias nodes landed in config.xml.
        assert helpers.config_get(vm, f"{base}/aliasname") == aliasname, "aliasname not persisted by the save"
        assert helpers.config_get(vm, f"{base}/action") == "unbound", "action not persisted by the save"
        assert helpers.config_get(vm, f"{base}/logging") == "disabled_log", "logging not persisted by the save"
        assert helpers.config_get(vm, f"{base}/row/0/state") == "Disabled", "source row state not persisted"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_schedule_override_saves_and_reloads_canonical_values(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A Weekly feed-group override persists all components and round-trips in the form."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    payload = _dnsbl_payload(
        rowid,
        "smokeschedule",
        cron="Weekly",
        schedule_override="on",
        schedule_weekday="3",
        schedule_hour="6",
        schedule_minute="15",
    )
    try:
        _post_form(webui, payload)
        assert helpers.config_get(vm, f"{base}/schedule_override") == "on"
        assert helpers.config_get(vm, f"{base}/schedule_weekday") == "3"
        assert helpers.config_get(vm, f"{base}/schedule_hour") == "6"
        assert helpers.config_get(vm, f"{base}/schedule_minute") == "15"

        reload_resp = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
        assert not looks_like_login_page(reload_resp.text), "category reload returned the login form"
        body = reload_resp.text
        override_tag = _input_tag(body, "schedule_override")
        assert "checked" in override_tag, "reloaded schedule override did not render checked"
        assert _option_selected(body, "3"), "reloaded schedule weekday did not render selected"
        assert _option_selected(body, "6"), "reloaded schedule hour did not render selected"
        assert _option_selected(body, "15"), "reloaded schedule minute did not render selected"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.parametrize("gtype", ["ipv4", "ipv6", "dnsbl"])
def test_schedule_override_persists_for_every_group_family(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    gtype: str,
) -> None:
    """Canonical schedule override fields round-trip for IPv4, IPv6, and DNSBL groups."""
    vm = smoke_vm
    roots = {"ipv4": CFG_IPV4, "ipv6": CFG_IPV6, "dnsbl": CFG_DNSBL}
    builders = {"ipv4": _ipv4_payload, "ipv6": _ipv6_payload, "dnsbl": _dnsbl_payload}
    root = roots[gtype]
    rowid = _free_rowid(vm, root)
    payload = builders[gtype](
        rowid,
        f"smokesched{gtype}",
        cron="Weekly",
        schedule_override="on",
        schedule_weekday="3",
        schedule_hour="6",
        schedule_minute="15",
    )
    base = f"{root}/{rowid}"
    try:
        _post_form(webui, payload)
        for key, expected in {
            "schedule_override": "on",
            "schedule_weekday": "3",
            "schedule_hour": "6",
            "schedule_minute": "15",
        }.items():
            assert helpers.config_get(vm, f"{base}/{key}") == expected, f"{gtype} {key} did not persist"
    finally:
        _del_rowid(vm, root, rowid)


# --------------------------------------------------------------------------- #
# Negative SAVE: a bad aliasname aborts the whole save (config UNCHANGED).
# --------------------------------------------------------------------------- #


def test_dnsbl_alias_bad_name_rejected_leaves_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """An aliasname with a non-word char aborts the save -> the alias is UNCHANGED.

    ``preg_match("/\\W/", $_POST['aliasname'])`` (and the empty-name guard) append
    to ``$input_errors``; the ``if (!$input_errors)`` block is then skipped, so NO
    config node is written. Transition: first establish a KNOWN-GOOD alias at the
    rowid (a valid save, aliasname asserted), THEN POST a bad name (a space ->
    ``\\W``) to the SAME rowid and assert the aliasname is UNCHANGED (the save
    aborted) -- proving the reject is a real branch, not an always-unchanged path.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    good = "smokecatok"
    try:
        # Seed a valid alias through the form so the rowid holds a known good name.
        _post_form(webui, _dnsbl_payload(rowid, good))
        assert helpers.config_get(vm, f"{base}/aliasname") == good, "precondition: valid alias did not persist"

        # REJECT: a space makes aliasname match /\W/ -> the whole save aborts.
        _post_form(
            webui,
            _dnsbl_payload(rowid, "bad name"),
            expect_rejection="Name field cannot contain spaces",
        )
        assert helpers.config_get(vm, f"{base}/aliasname") == good, (
            "a bad aliasname must abort the save (alias unchanged), but it changed"
        )
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_foreign_row_field_rejected_leaves_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A dashed field the form never renders aborts the save; nothing is stored.

    Transition: seed a known-good alias, then POST the same alias with an extra
    ``notes-0`` field and a different description. The page names the field, and
    neither the description nor the extra column reaches config.xml.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    try:
        _post_form(webui, _dnsbl_payload(rowid, "smokecatrow"))
        assert helpers.config_get(vm, f"{base}/description") == "smoke category-edit"

        _post_form(
            webui,
            _dnsbl_payload(rowid, "smokecatrow", description="changed", **{"notes-0": "x"}),
            expect_rejection="Invalid field submitted: notes-0",
        )
        assert helpers.config_get(vm, f"{base}/description") == "smoke category-edit", "a rejected save changed config"
        assert helpers.config_get(vm, f"{base}/row/0/notes") == "", "the foreign column was stored"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_disabled_row_reserved_header_rejected_leaves_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A Disabled row's Header='DNSBLIP' aborts the save -> config UNCHANGED (issue #1270).

    Tier B only: this is save-time POST behaviour, invisible to a GET-only
    Tier-A ``ui_render`` check.

    Given:
        A known-good DNSBL alias with one Disabled placeholder row (header
        empty) is saved at a free rowid (the precondition asserted).
    When:
        The SAME rowid is re-posted with the still-Disabled row's
        header-0 = 'DNSBLIP'.
    Then:
        The reserved-header guard aborts the whole save, so ``row/0/header``
        in config.xml stays empty -- UNCHANGED.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    good = "smokereservedok"
    try:
        # Seed a valid alias with an empty Disabled placeholder row (precondition).
        _post_form(webui, _dnsbl_payload(rowid, good))
        assert helpers.config_get(vm, f"{base}/aliasname") == good, "precondition: valid alias did not persist"
        assert helpers.config_get(vm, f"{base}/row/0/header") == "", "precondition: placeholder header not empty"

        # REJECT: a reserved Header on a Disabled row must abort the save (header UNCHANGED).
        _post_form(
            webui,
            _dnsbl_payload(rowid, good, **{"header-0": "DNSBLIP"}),
            expect_rejection="is reserved by pfBlockerNG",
        )
        assert helpers.config_get(vm, f"{base}/row/0/header") == "", (
            "a Disabled row's reserved Header ('DNSBLIP') must abort the save (row/0/header unchanged), but it changed"
        )
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_feeds_that_share_a_header_are_all_shown_and_saved_only_with_their_own(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A stored feed whose header another feed of its group has is shown, and no save deletes it (issue #5823)."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    urls = [f"https://{helpers.unique_domain('pfbdup')}/{i}" for i in range(2)]
    rows = {"header-0": "SmokeDup", "header-1": "SmokeDupB"}
    for i, url in enumerate(urls):
        rows |= {f"format-{i}": "auto", f"state-{i}": "Disabled", f"url-{i}": url}

    def stored(field: str) -> list[str]:
        return [helpers.config_get(vm, f"{base}/row/{i}/{field}") for i in range(2)]

    try:
        _post_form(webui, _dnsbl_payload(rowid, "smokedup", **rows))
        # the pair as an earlier version saved it
        helpers.config_set(vm, f"{base}/row/1/header", "SmokeDup")

        form = scrape_form_fields(webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)}).text)
        assert [form.get(f"url-{i}") for i in range(2)] == urls, "a stored feed is not shown"

        shown = {k: v for k, v in form.items() if k[-2:] in ("-0", "-1") and isinstance(v, str)}
        refused = _dnsbl_payload(rowid, "smokedup", **(shown | {"url-1": f"{urls[1]}/new"}))
        _post_form(webui, refused, expect_rejection="[ SmokeDup ] is already used by another feed")
        assert stored("url") == urls, "a refused save changed config"

        _post_form(webui, _dnsbl_payload(rowid, "smokedup", **(shown | {"header-1": "SmokeDupC"})))
        assert stored("url") == urls
        assert stored("header") == ["SmokeDup", "SmokeDupC"]
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_a_header_of_another_group_is_refused_by_that_groups_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Core downloads one feed for each header of a type, so a header of another group is refused (issue #5832)."""
    vm = smoke_vm
    rowids: list[int] = []

    def feed(header: str) -> dict[str, str]:
        return {"header-0": header, "url-0": f"https://{helpers.unique_domain('pfbdup')}/x"}

    try:
        rowids.append(_free_rowid(vm, CFG_DNSBL))
        _post_form(webui, _dnsbl_payload(rowids[0], "smokedupone", **feed("SmokeShared")))
        rowids.append(_free_rowid(vm, CFG_DNSBL))
        _post_form(
            webui,
            _dnsbl_payload(rowids[1], "smokeduptwo", **feed("SmokeShared")),
            expect_rejection="[ SmokeShared ] is already used by another feed of the group [ smokedupone ]",
        )
        assert helpers.config_get(vm, f"{CFG_DNSBL}/{rowids[1]}/aliasname") == "", "a refused save stored the group"

        _post_form(webui, _dnsbl_payload(rowids[1], "smokeduptwo", **feed("SmokeSharedB")))
        assert helpers.config_get(vm, f"{CFG_DNSBL}/{rowids[1]}/row/0/header") == "SmokeSharedB"
        _post_form(webui, _dnsbl_payload(rowids[0], "smokedupone", **feed("SmokeShared")))

        # a form opened before its group moved to another row: its own header is not another group's
        moved = _dnsbl_payload(rowids[0], "smokeduptwo", aliasname_loaded="smokeduptwo", **feed("SmokeSharedB"))
        _post_form(webui, moved, expect_rejection="this group was changed by another save")
    finally:
        for rowid in reversed(rowids):
            _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_source_core_refuses_shows_its_reason_and_saves_nothing(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """An enabled source whose host Core refuses aborts the save with Core's reason (issue #4510).

    Tier B only: this is save-time POST behaviour, invisible to a GET-only
    Tier-A ``ui_render`` check.

    Given:
        A known-good DNSBL alias with one Disabled placeholder row is saved at
        a free rowid, and the feed-host filter is on (its default) with no
        allowlist entry covering 10.255.0.0/16.
    When:
        The SAME rowid is re-posted with an enabled auto row whose host is the
        internal literal 10.255.0.1, then with the public literal 1.1.1.1.
    Then:
        The first save is refused with the reason Core's CheckFeedURL gives,
        and ``row/0/url`` stays empty; the second saves its URL.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    good = "smokecorefeedok"
    enabled = {"state-0": "Enabled", "header-0": "smokecorefeed", "format-0": "auto"}
    try:
        _post_form(webui, _dnsbl_payload(rowid, good))
        assert helpers.config_get(vm, f"{base}/aliasname") == good, "precondition: valid alias did not persist"

        _post_form(
            webui,
            _dnsbl_payload(rowid, good, **enabled, **{"url-0": "http://10.255.0.1/list.txt"}),
            expect_rejection="the source is not allowed: feed host resolves to a non-permitted address",
        )
        url = helpers.config_get(vm, f"{base}/row/0/url")
        assert url == "", f"a source Core refuses must abort the save, but row/0/url is {url!r}"

        _post_form(webui, _dnsbl_payload(rowid, good, **enabled, **{"url-0": "https://1.1.1.1/list.txt"}))
        url = helpers.config_get(vm, f"{base}/row/0/url")
        assert url == "https://1.1.1.1/list.txt", f"a source Core allows must save, but row/0/url is {url!r}"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


# --------------------------------------------------------------------------- #
# issue #1104: the save-time url-N character guard, end-to-end through a real
# CSRF POST + config.xml round-trip. format=geoip is deliberate -- its OWN
# validation reads only the space-delimited PREFIX (PFB_FILTER_ALNUM), leaving
# a crafted SUFFIX gated solely by the new guard (auto/regex/rsync additionally
# send the whole value to Core's CheckFeedURL, which could
# reject a hostile RFC 5737 literal for an unrelated reason and manufacture a
# false-red test). Every geoip-format row ALSO trips an unrelated MaxMind
# credential-notice check (pfblockerng.inc:pfb_maxmind_credential_notice,
# called unconditionally for format=geoip) that aborts the save when the box
# has no MaxMind key/account configured -- placeholder creds are seeded around
# each test so that check never fires and the guard is the sole variable.
# --------------------------------------------------------------------------- #

_IPSETTINGS_CFG = "installedpackages/pfblockerngipsettings/config/0"


def _capture_maxmind_creds(vm: helpers.SmokeVM) -> tuple[str, str]:
    """Read the current MaxMind (key, account) so a test can restore them (read-only).

    Called BEFORE the test's ``try:`` so the values are captured without any
    write; the placeholder seed (:func:`_seed_maxmind_test_creds`) then runs
    INSIDE the ``try:`` whose ``finally`` restores these -- so even a seed that
    writes then fails its confirmation cannot leak placeholder creds onto the box
    (mirrors the ``_mk_alias`` inside-try convention below).
    """
    return (
        helpers.config_get(vm, f"{_IPSETTINGS_CFG}/maxmind_key"),
        helpers.config_get(vm, f"{_IPSETTINGS_CFG}/maxmind_account"),
    )


def _seed_maxmind_test_creds(vm: helpers.SmokeVM) -> None:
    """Seed placeholder MaxMind key/account (write only; capture originals first).

    A geoip-format row unconditionally runs pfb_maxmind_credential_notice()
    (category_edit.php ~line 604) regardless of url-N content; on a box with
    no MaxMind credentials configured that check alone aborts the save, which
    would confound the url-N guard tests below. The values need not be real --
    the check only tests non-emptiness, never calls the MaxMind API.
    """
    snippet = (
        f"config_set_path({helpers._php_str(f'{_IPSETTINGS_CFG}/maxmind_key')}, 'smoketestkey');\n"
        f"config_set_path({helpers._php_str(f'{_IPSETTINGS_CFG}/maxmind_account')}, 'smoketestaccount');\n"
        "write_config('pfBlockerNG smoke: seed test MaxMind credentials');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_maxmind_test_creds failed: rc={result.returncode} {result.stdout!r}")


def _restore_maxmind_creds(vm: helpers.SmokeVM, key: str, account: str) -> None:
    """Restore the MaxMind key/account values captured by :func:`_capture_maxmind_creds`."""
    snippet = (
        f"config_set_path({helpers._php_str(f'{_IPSETTINGS_CFG}/maxmind_key')}, {helpers._php_str(key)});\n"
        f"config_set_path({helpers._php_str(f'{_IPSETTINGS_CFG}/maxmind_account')}, {helpers._php_str(account)});\n"
        "write_config('pfBlockerNG smoke: restore MaxMind credentials');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=SAVE_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_restore_maxmind_creds failed: rc={result.returncode} {result.stdout!r}")


def test_dnsbl_url_geoip_breakout_char_rejected_leaves_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A '<script>' suffix on a geoip url-N aborts the save -> config UNCHANGED.

    Scenario: the save-time character guard (pfblockerng_category_edit.php,
    issue #1104) rejects control/HTML-breakout chars in url-N for every
    format; geoip's own validation only checks the prefix before the first
    space, so the suffix is gated SOLELY by this guard.

    Given:
        A known-good geoip row ``'US CA'`` is saved at a free rowid (the
        precondition asserted).
    When:
        The SAME rowid is re-posted with url-0 = ``'US <script>alert(1)</script>'``
        (every other field identical).
    Then:
        The guard's ``$input_errors`` aborts the whole save, so
        ``row/0/url`` in config.xml stays ``'US CA'`` -- UNCHANGED.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    cfg = f"{CFG_DNSBL}/{rowid}/row/0/url"
    orig_key, orig_account = _capture_maxmind_creds(vm)
    try:
        _seed_maxmind_test_creds(vm)
        # GOOD: a valid geoip row persists (precondition).
        _post_form(
            webui,
            _dnsbl_payload(
                rowid, "smokeurlok", **{"state-0": "Enabled", "header-0": "hdr", "format-0": "geoip", "url-0": "US CA"}
            ),
        )
        assert helpers.config_get(vm, cfg) == "US CA", "precondition: valid geoip url-0 did not persist"

        # REJECT: a '<script>' suffix must abort the save (url UNCHANGED at 'US CA').
        _post_form(
            webui,
            _dnsbl_payload(
                rowid,
                "smokeurlok",
                **{
                    "state-0": "Enabled",
                    "header-0": "hdr",
                    "format-0": "geoip",
                    "url-0": "US <script>alert(1)</script>",
                },
            ),
            expect_rejection="Source field contains a disallowed character",
        )
        assert helpers.config_get(vm, cfg) == "US CA", (
            "a '<script>' breakout in url-0 must abort the save (row/0/url unchanged), but it changed"
        )
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _restore_maxmind_creds(vm, orig_key, orig_account)


def test_dnsbl_url_geoip_value_persists_byte_identical(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A legitimate multi-country geoip url-N persists byte-identical (issue #1104).

    Scenario: the save-time character guard must accept a well-formed geoip
    value and never transform it -- proves the guard neither false-rejects a
    legitimate value nor mangles it end-to-end through
    ``config_set_path``/``write_config``.

    Given:
        A free DNSBL rowid (``row/0/url`` reads '').
    When:
        A geoip row is saved with url-0 = ``'US CA MX GB'``.
    Then:
        ``row/0/url`` in config.xml reads ``'US CA MX GB'`` -- byte-identical
        to the posted value.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    cfg = f"{CFG_DNSBL}/{rowid}/row/0/url"
    orig_key, orig_account = _capture_maxmind_creds(vm)
    try:
        _seed_maxmind_test_creds(vm)
        # BEFORE: free slot, no source row url stored (the save must CAUSE it).
        assert helpers.config_get(vm, cfg) == "", f"rowid {rowid} not free (row/0/url already set)"

        _post_form(
            webui,
            _dnsbl_payload(
                rowid,
                "smokeurlpersist",
                **{"state-0": "Enabled", "header-0": "hdr", "format-0": "geoip", "url-0": "US CA MX GB"},
            ),
        )
        assert helpers.config_get(vm, cfg) == "US CA MX GB", "geoip url-0 not persisted byte-identical"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)
        _restore_maxmind_creds(vm, orig_key, orig_account)


# --------------------------------------------------------------------------- #
# DNSBL scalar selects/toggle: logging (valid + bogus-coerce), order, filter_top1m.
# --------------------------------------------------------------------------- #


def test_dnsbl_logging_select_valid_and_bogus_coerces_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``logging`` stores its valid keys, and a bogus value coerces to the default.

    The select-coercion loop replaces a non-key value with ``$select_options['logging']``
    -- for an existing group ``'disabled_log'`` (issue #4053: never the retired VIP
    marker) -- and the save SUCCEEDS storing that default. Branch coverage: drive the
    valid keys in turn, then a bogus 'bogus' that coerces to 'disabled_log'. Transition:
    each step asserts the value differs before it is driven.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    cfg = f"{base}/logging"
    try:
        # Create the alias with logging=disabled_log.
        _post_form(webui, _dnsbl_payload(rowid, "smokelog", logging="disabled_log"))
        assert helpers.config_get(vm, cfg) == "disabled_log", "logging not stored as 'disabled_log'"
        # The remaining valid keys, each a real transition from the previous value.
        for key in ("disabled", "nxdomain_log", "nxdomain", "nodata_log", "nodata"):
            _post_form(webui, _dnsbl_payload(rowid, "smokelog", logging=key))
            got = helpers.config_get(vm, cfg)
            assert got == key, f"logging not stored as {key!r}, got {got!r}"
        # BOGUS -> coerced to the default 'disabled_log' (save SUCCEEDS, value != bogus).
        _post_form(webui, _dnsbl_payload(rowid, "smokelog", logging="bogus"))
        got = helpers.config_get(vm, cfg)
        assert got == "disabled_log", f"bogus logging should coerce to default 'disabled_log', got {got!r}"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_order_select_transition(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``order`` stores both option keys (default / primary) across a transition.

    ``$options_order`` = {default, primary}. Branch coverage drives each key:
    create with 'default' (assert), then flip to 'primary' (assert), then back to
    'default' (assert) -- proving the POST causes each change.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    cfg = f"{CFG_DNSBL}/{rowid}/order"
    try:
        _post_form(webui, _dnsbl_payload(rowid, "smokeord", order="default"))
        assert helpers.config_get(vm, cfg) == "default", "order not stored as 'default'"
        _post_form(webui, _dnsbl_payload(rowid, "smokeord", order="primary"))
        assert helpers.config_get(vm, cfg) == "primary", "order not stored as 'primary'"
        _post_form(webui, _dnsbl_payload(rowid, "smokeord", order="default"))
        assert helpers.config_get(vm, cfg) == "default", "order not restored to 'default'"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


def test_dnsbl_filter_top1m_checkbox_both_ways(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``filter_top1m`` (TOP1M Whitelist checkbox) stores 'on' when set, '' when clear.

    Written via ``pfb_filter($_POST['filter_top1m'], PFB_FILTER_ON_OFF, ...)`` ->
    'on' iff the POST value is 'on', else ''. Branch coverage: create with it ON
    (assert 'on'), then save with it cleared (assert ''), then ON again. A browser
    omits an unchecked box; the cleared POST sends the empty value, which the
    PFB_FILTER_ON_OFF filter stores as ''.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    cfg = f"{CFG_DNSBL}/{rowid}/filter_top1m"
    try:
        _post_form(webui, _dnsbl_payload(rowid, "smokealexa", filter_top1m="on"))
        assert helpers.config_get(vm, cfg) == "on", "filter_top1m not stored 'on'"
        _post_form(webui, _dnsbl_payload(rowid, "smokealexa", filter_top1m=""))
        assert helpers.config_get(vm, cfg) == "", "filter_top1m not cleared to ''"
        _post_form(webui, _dnsbl_payload(rowid, "smokealexa", filter_top1m="on"))
        assert helpers.config_get(vm, cfg) == "on", "filter_top1m not re-set 'on'"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


# --------------------------------------------------------------------------- #
# IPv4 alias: a valid Deny_Both save persists, and the Permit_Inbound + 'Any'
# protocol guard aborts the save (config UNCHANGED).
# --------------------------------------------------------------------------- #


def _ipv4_payload(rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """A complete IPv4 alias save payload (one Disabled placeholder row).

    IPv4 ($conf_type pfblockernglistsv4) carries the advanced-firewall fields the
    Permit guard inspects (autoproto_in / aliasports_in / aliasaddr_in). Defaults
    here keep adv-inbound OFF and a concrete-but-unused protocol so a plain
    Deny_Both save is clean; tests override ``action`` / ``autoproto_in`` to drive
    the guard. aliasname stays <= 24 chars (the PF length cap).
    """
    payload = {
        "type": "ipv4",
        "rowid": str(rowid),
        "aliasname": aliasname,
        "description": "smoke ipv4 category-edit",
        "action": "Deny_Both",
        "cron": "Never",
        "schedule_override": "",
        "schedule_weekday": "7",
        "schedule_hour": "0",
        "schedule_minute": "0",
        "sort": "sort",
        "aliaslog": "enabled",
        "stateremoval": "enabled",
        "autoproto_in": "any",
        "agateway_in": "default",
        "autoproto_out": "any",
        "agateway_out": "default",
        "suppression_cidr": "Disabled",
        "srcint": "",
        "custom": "",
        "format-0": "auto",
        "state-0": "Disabled",
        "url-0": "",
        "header-0": "",
    }
    payload.update(overrides)
    return payload


def test_ipv4_alias_permit_any_guard_rejects_and_valid_persists(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Permit_Inbound with protocol 'Any' aborts the IPv4 save; Deny_Both persists.

    The guard (lines 623-640): ``action`` in {Permit_Inbound, Permit_Both} AND
    (``autoproto_in`` empty or 'any') OR (no custom port/dest) -> ``$input_errors``
    -> the whole save aborts -> config UNCHANGED. Transition: first a VALID
    Deny_Both save establishes ``action='Deny_Both'`` at the rowid (asserted), then
    a Permit_Inbound + autoproto_in='any' POST (with no custom port/dest) is
    REJECTED, leaving ``action`` UNCHANGED at 'Deny_Both' -- proving the guard is a
    real reject branch, not an always-unchanged path.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    cfg = f"{CFG_IPV4}/{rowid}/action"
    try:
        # BEFORE: free slot, no action stored.
        assert helpers.config_get(vm, cfg) == "", f"ipv4 rowid {rowid} not free (action already set)"
        # VALID Deny_Both -> persisted.
        _post_form(webui, _ipv4_payload(rowid, "smokeip4", action="Deny_Both"))
        assert helpers.config_get(vm, cfg) == "Deny_Both", "valid Deny_Both action did not persist"
        # REJECT: Permit_Inbound + proto 'Any' + no custom port/dest -> save aborts.
        _post_form(
            webui,
            _ipv4_payload(rowid, "smokeip4", action="Permit_Inbound", autoproto_in="any"),
            expect_rejection="Advanced Inbound Custom Protocol",
        )
        assert helpers.config_get(vm, cfg) == "Deny_Both", (
            "Permit_Inbound + 'Any' must abort the save (action unchanged at Deny_Both)"
        )
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"cron": "EveryDay", "state-0": "Hold"}, "State cannot be &#039;HOLD&#039; for a GeoIP feed."),
        ({"cron": "Never", "state-0": "Enabled"}, "Update Frequency cannot be &#039;Never&#039; for a group"),
    ],
    ids=["hold", "never"],
)
def test_ipv4_geoip_choices_that_keep_old_data_are_rejected(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
    overrides: dict[str, str],
    reason: str,
) -> None:
    """A GeoIP feed on HOLD, and Never for a group of GeoIP feeds alone, abort the save (issue #5907)."""
    vm = smoke_vm
    orig_key, orig_account = _capture_maxmind_creds(vm)
    rowid = _free_rowid(vm, CFG_IPV4)
    base = f"{CFG_IPV4}/{rowid}"
    try:
        _seed_maxmind_test_creds(vm)
        feed = {"format-0": "geoip", "url-0": "NL Netherlands", "header-0": "smokegeoip"}
        _post_form(webui, _ipv4_payload(rowid, "smokegeoip", **feed, **overrides), expect_rejection=reason)
        assert helpers.config_get(vm, f"{base}/aliasname") == "", "the rejected save created the group"
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _restore_maxmind_creds(vm, orig_key, orig_account)


def test_ipv4_group_named_dnsblip_is_rejected_leaves_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """An IPv4 group cannot take the name DNSBLIP (issue #4593).

    pfB_DNSBLIP_v4 is the alias pfBlockerNG builds from the DNSBL feeds' IP addresses, so a
    group of that name would share its alias and alias file. Transition: a valid save
    establishes a known name at the rowid, then renaming it to DNSBLIP is refused and the
    stored name stays as it was.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    cfg = f"{CFG_IPV4}/{rowid}/aliasname"
    good = "smokeip4name"
    try:
        _post_form(webui, _ipv4_payload(rowid, good))
        assert helpers.config_get(vm, cfg) == good, "precondition: the valid IPv4 group name did not persist"
        _post_form(webui, _ipv4_payload(rowid, "DNSBLIP"), expect_rejection="is reserved by pfBlockerNG")
        assert helpers.config_get(vm, cfg) == good, (
            "the refused name DNSBLIP must leave the stored group name unchanged"
        )
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_header_that_meets_a_custom_list_is_refused(webui: WebUI, smoke_vm: helpers.SmokeVM, gtype: str) -> None:
    """A source cannot take the name of a group's Custom List, from any side (issue #5237).

    Given: a group with a Custom List, stored under the name ``<group>_custom``, and a second group,
    When:  the second group is saved with a source of that Header,
    Then:  the save is refused, naming both, and the stored Header stays as it was.

    When:  the first group's Custom List is emptied, the second group takes that Header, and the Custom List is
           filled again,
    Then:  the last save is refused, and the Custom List stays empty.

    When:  the first group is given another name with its Custom List, and then its old name again,
    Then:  the first rename is saved, and the second is refused and leaves the name as it was.
    """
    vm = smoke_vm
    root, make = (CFG_IPV4, _ipv4_payload) if gtype == "ipv4" else (CFG_DNSBL, _dnsbl_payload)
    entry = "192.0.2.9" if gtype == "ipv4" else helpers.unique_domain("pfbcustom")
    owner, other = f"smokeown{gtype}", f"smokeoth{gtype}"
    refused = (  # pfSense escapes the quotes
        f"The Header &#039;{owner}_custom&#039; of the group &#039;{other}&#039;"
        f" and the Custom List of the group &#039;{owner}&#039;"
    )
    first = _free_rowid(vm, root)
    second = first + 1
    try:
        _post_form(webui, make(first, owner, custom=entry))
        _post_form(webui, make(second, other, **{"header-0": "smoke_free"}))
        assert helpers.config_get(vm, f"{root}/{second}/row/0/header") == "smoke_free", (
            "precondition: Header not stored"
        )

        _post_form(webui, make(second, other, **{"header-0": f"{owner}_custom"}), expect_rejection=refused)
        assert helpers.config_get(vm, f"{root}/{second}/row/0/header") == "smoke_free", "the refused Header was stored"

        _post_form(webui, make(first, owner))
        _post_form(webui, make(second, other, **{"header-0": f"{owner}_custom"}))
        assert helpers.config_get(vm, f"{root}/{second}/row/0/header") == f"{owner}_custom", "nothing meets it now"
        _post_form(webui, make(first, owner, custom=entry), expect_rejection=refused)
        assert helpers.config_get(vm, f"{root}/{first}/custom") == "", "the refused Custom List was stored"

        _post_form(webui, make(first, f"{owner}2", custom=entry))
        assert helpers.config_get(vm, f"{root}/{first}/aliasname") == f"{owner}2", "nothing meets the new name"
        assert helpers.config_get(vm, f"{root}/{first}/custom") != "", "the Custom List was lost in the rename"
        _post_form(webui, make(first, owner, custom=entry), expect_rejection=refused)
        assert helpers.config_get(vm, f"{root}/{first}/aliasname") == f"{owner}2", "the refused name was stored"
    finally:
        _del_rowid(vm, root, second)
        _del_rowid(vm, root, first)


@pytest.mark.parametrize("gtype", ["ipv4", "dnsbl"])
def test_name_of_another_group_is_refused(webui: WebUI, smoke_vm: helpers.SmokeVM, gtype: str) -> None:
    """A group cannot take the name of another group of its type (issue #4111).

    Given: a stored group,
    When:  a new group is saved under its name,
    Then:  the save is refused and stores nothing.

    When:  the new group is saved under a free name, and then renamed to the first one's,
    Then:  the rename is refused and leaves the name as it was, and the first group still saves under its own.
    """
    vm = smoke_vm
    root, make = (CFG_IPV4, _ipv4_payload) if gtype == "ipv4" else (CFG_DNSBL, _dnsbl_payload)
    taken, free = f"smoketaken{gtype}", f"smokefree{gtype}"
    refused = f"Name field [ {taken} ] is already used by another group of this type"
    first = _free_rowid(vm, root)
    second = first + 1
    other_header = {"header-0": "smoke_unique_name"}
    try:
        _post_form(webui, make(first, taken))
        assert helpers.config_get(vm, f"{root}/{first}/aliasname") == taken, "precondition: the first group is stored"

        _post_form(webui, make(second, taken, **other_header), expect_rejection=refused)
        assert helpers.config_get(vm, f"{root}/{second}/aliasname") == "", "a refused save stored the group"

        _post_form(webui, make(second, free, **other_header))
        assert helpers.config_get(vm, f"{root}/{second}/aliasname") == free, "a free name was not stored"
        _post_form(webui, make(second, taken, **other_header), expect_rejection=refused)
        assert helpers.config_get(vm, f"{root}/{second}/aliasname") == free, "the refused name was stored"

        _post_form(webui, make(first, taken, description="saved again"))
        assert helpers.config_get(vm, f"{root}/{first}/description") == "saved again", "its own name was refused"
    finally:
        _del_rowid(vm, root, second)
        _del_rowid(vm, root, first)


# --------------------------------------------------------------------------- #
# ASN autocomplete JSON endpoint (?term=...) -- read-only GET, assert JSON shape.
# --------------------------------------------------------------------------- #


_ASN_CACHE = "/usr/local/share/pfb_core/pfblockerng_asn.txt"


def _seed_file(vm: helpers.SmokeVM, path: str, content: str, *, timeout: float = 30.0) -> None:
    """Overwrite (not append) ``path`` on the guest with ``content`` via ``tee``."""
    result = subprocess.run(
        vm.ssh_argv("tee", path),
        input=content,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    assert result.returncode == 0, f"_seed_file({path!r}) failed: rc={result.returncode} {result.stderr!r}"


def test_asn_autocomplete_term_returns_json_list(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The ASN autocomplete (``isAjax`` + ``?term=...``) returns the ASN table rows that match.

    The page's top branch serves an AJAX JSON list when ``isAjax()`` AND
    ``$_GET['term']`` has length > 2: Core searches the ASN table
    (``pfblockerng_asn.txt``, issue #4453) and the page echoes the list.
    Without seeding the table, "returns a JSON list" is vacuously true on the
    empty ``[]`` fallback -- this seeds the file with real rows and asserts a
    matching ``?term=`` returns the seeded entry, and separately proves the
    length gate: a 1-char term must NOT hit the AJAX branch at all (falls through
    to the normal HTML page render, the ``mb_strlen(...) > 2`` guard).
    """
    vm = smoke_vm
    had_file = vm.ssh("test", "-f", _ASN_CACHE).returncode == 0
    original = helpers.read_log_file(vm, _ASN_CACHE) if had_file else ""
    try:
        _seed_file(vm, _ASN_CACHE, "AS3320  Deutsche Telekom AG\nAS16509 Amazon.com, Inc.\n")

        resp = webui.get(
            CATEGORY_PAGE,
            params={"term": "AS3320"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert resp.status_code == 200, f"ASN autocomplete -> HTTP {resp.status_code} (expected 200)"
        assert not looks_like_login_page(resp.text), "ASN autocomplete returned the login form (session lost)"
        parsed = json.loads(resp.text)
        assert isinstance(parsed, list), f"ASN autocomplete must return a JSON list, got {type(parsed).__name__}"
        assert all(isinstance(item, str) for item in parsed), "ASN autocomplete list entries must be strings"
        assert any("AS3320" in item for item in parsed), (
            f"expected the seeded 'AS3320' row in the ?term= result, got {parsed!r}"
        )

        # BRANCH: a term of length <= 2 must NOT hit the AJAX JSON branch (line 34's
        # `mb_strlen($_GET['term']) > 2` gate) -- it renders the normal HTML page instead.
        short = webui.get(
            CATEGORY_PAGE,
            params={"type": "ipv4", "term": "A"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert not looks_like_login_page(short.text), "short-term GET returned the login form (session lost)"
        short_is_json = True
        try:
            json.loads(short.text)
        except json.JSONDecodeError:
            short_is_json = False
        assert not short_is_json, (
            f"a 1-char ?term= must NOT return the JSON autocomplete list, got: {short.text[:200]!r}"
        )
    finally:
        if had_file:
            _seed_file(vm, _ASN_CACHE, original)
        else:
            vm.ssh("rm", "-f", _ASN_CACHE)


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
            params={"term": "pfb-ui-asn-link"},
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        assert resp.status_code == 200, f"ASN autocomplete -> HTTP {resp.status_code} (expected 200)"
        assert json.loads(resp.text) == [], f"the link's target was searched: {resp.text!r}"
    finally:
        vm.ssh("rm", "-f", _ASN_CACHE, _ASN_LINK_TARGET)
        if had_file:
            back = vm.ssh("/bin/mv", moved, _ASN_CACHE)
            assert back.returncode == 0, f"the ASN table was not put back: {back.stderr!r}"


_GEOIP_CC = "/usr/local/share/pfb_core/geoip/cc"
_GEOIP_ISOS = f"{_GEOIP_CC}/.geoip_isos"


def test_geoip_iso_list_comes_from_core_as_a_javascript_string(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The Source field's GeoIP autocomplete list is Core's ISO list (GetGeoISOs, issue #4453), written into the page
    as a JSON string literal: a quote or ``</script>`` in it stays data and never ends the string or the script.
    """
    vm = smoke_vm
    isos = 'ZZ [ Pfb "UI" </script> <!--<script> ],ZZ_rep [ Pfb "UI" & </script> ]'
    backup = "/tmp/pfb-ui-geoip-isos.bak"
    # the first folder this test creates, removed after it; None when the country folder (or a link to it) exists
    made = None
    for d in (_GEOIP_CC.rsplit("/", 1)[0], _GEOIP_CC):
        found = vm.ssh("sh", "-c", f"test -e {d} || test -L {d}")
        assert found.returncode in (0, 1), f"cannot tell whether {d} exists: {found.stderr!r}"
        if found.returncode == 1:
            made = d
            break
    if made:
        mk = vm.ssh("/bin/mkdir", "-p", _GEOIP_CC)
        if mk.returncode != 0:
            vm.ssh("rm", "-rf", made)
        assert mk.returncode == 0, f"mkdir failed: {mk.stderr!r}"
    probe = vm.ssh("test", "-e", _GEOIP_ISOS)
    assert probe.returncode in (0, 1), f"cannot tell whether the ISO list exists: {probe.stderr!r}"
    had_file = probe.returncode == 0
    if had_file:
        cp = vm.ssh("/bin/cp", "-p", _GEOIP_ISOS, backup)
        assert cp.returncode == 0, f"cp failed: {cp.stderr!r}"
    try:
        _seed_file(vm, _GEOIP_ISOS, isos + "\n")

        page = webui.get(CATEGORY_PAGE, params={"type": "ipv4"})
        assert not looks_like_login_page(page.text), "GET returned the login form (session lost)"
        # PHP's json_encode() with JSON_HEX_TAG | JSON_HEX_AMP: the slash escaped, < > & as \u escapes
        literal = (
            json.dumps(isos).replace("/", "\\/").replace("<", "\\u003C").replace(">", "\\u003E").replace("&", "\\u0026")
        )
        assert f"var geoip = {literal};" in page.text, (
            f"the ISO list is not the page's JavaScript string: {page.text[page.text.find('var geoip') :][:200]!r}"
        )
    finally:
        if made:
            vm.ssh("rm", "-rf", made)
        elif had_file:
            back = vm.ssh("/bin/mv", backup, _GEOIP_ISOS)
            assert back.returncode == 0, f"the ISO list was not put back: {back.stderr!r}"
        else:
            vm.ssh("rm", "-f", _GEOIP_ISOS)


# --------------------------------------------------------------------------- #
# Helpers: create / delete a firewall alias via the pfSense config API.
# --------------------------------------------------------------------------- #

_PORT_ALIAS_ADDR = "8080"
_NET_ALIAS_CIDR = "192.0.2.0/24"  # RFC 5737 — safe, never routed


def _input_tag(body: str, name: str) -> str:
    """Return the single ``<input ... name="<name>" ...>`` tag from a form body.

    Used to assert the RELOADED edit page rendered a field's saved state on the
    field ITSELF (not merely that the attribute exists somewhere on the page) --
    a bare ``'checked' in body`` would pass on any page that has any checked box.
    Returns '' when no such input is present.
    """
    m = re.search(r'<input\b[^>]*\bname="' + re.escape(name) + r'"[^>]*>', body)
    return m.group(0) if m else ""


def _option_selected(body: str, value: str) -> bool:
    """True when a ``<option value="<value>" ... selected ...>`` is rendered."""
    return re.search(r'<option\b[^>]*\bvalue="' + re.escape(value) + r'"[^>]*\bselected\b', body) is not None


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


# --------------------------------------------------------------------------- #
# Advanced Inbound/Outbound: full field save + reload persistence.
# --------------------------------------------------------------------------- #


def test_ipv4_advanced_inout_full_save_persists_and_reloads(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Advanced Inbound and Outbound firewall settings persist in config.xml and
    are reflected in the reloaded form.

    Scenario: saving a Deny_Both alias with all Advanced In/Out toggles and
    custom aliases stores the values, and reloading the edit page renders them.

    Background:
        The save handler (lines 741-764) writes each advanced field via
        ``config_set_path`` only when ``$gtype == 'ipv4'``. ``autoproto_*`` /
        ``aliasports_*`` / ``aliasaddr_*`` are validated: a non-'any' protocol is
        required when ``autoports_*`` or ``autoaddr_*`` is set;
        the alias names must resolve via ``pfb_alias_type()`` to a type the
        field accepts (``pfb_adv_alias_field_errors``). We therefore create a real port alias
        and a real network alias first, use action=Deny_Both (no Permit guard),
        and supply non-any protocols (tcp / udp).

    Given:
        - A port alias and a network alias exist in the firewall config.
        - The target IPv4 rowid is free (all advanced keys read '').
    When:
        ``_post_form`` saves a Deny_Both alias with:
        - autoproto_in=tcp, autoports_in=on, aliasports_in=<port alias>,
          autoaddr_in=on, aliasaddr_in=<net alias>, autonot_in=on.
        - autoproto_out=udp, autoports_out=on, aliasports_out=<port alias>,
          autoaddr_out=on, aliasaddr_out=<net alias>, autonot_out=on.
    Then:
        - config.xml reflects the saved values for all eight advanced fields.
        - A GET of the edit page renders the saved values (checkboxes checked,
          alias names in value attributes, protocols selected).
    """
    vm = smoke_vm
    port_alias = "smkadvport"
    net_alias = "smkadvnet"
    rowid = _free_rowid(vm, CFG_IPV4)
    base = f"{CFG_IPV4}/{rowid}"

    try:
        # Both aliases are created INSIDE the try: a failure creating the second
        # must not leak the first -- the finally below removes both unconditionally.
        _mk_alias(vm, port_alias, "port", _PORT_ALIAS_ADDR)
        _mk_alias(vm, net_alias, "network", _NET_ALIAS_CIDR)

        # BEFORE: all advanced keys at the free slot read '' (POST must CAUSE them).
        for key in (
            "autoproto_in",
            "autoports_in",
            "aliasports_in",
            "autoaddr_in",
            "aliasaddr_in",
            "autonot_in",
            "autoproto_out",
            "autoports_out",
            "aliasports_out",
            "autoaddr_out",
            "aliasaddr_out",
            "autonot_out",
        ):
            assert helpers.config_get(vm, f"{base}/{key}") == "", (
                f"rowid {rowid} not free: {key} already set before POST"
            )

        # WHEN: save with all Advanced Inbound and Outbound options populated.
        # action=Deny_Both avoids the Permit guard (lines 631-648).
        # Non-any protocols satisfy the proto guard (lines 604-614).
        _post_form(
            webui,
            _ipv4_payload(
                rowid,
                "smkadv",
                action="Deny_Both",
                autoproto_in="tcp",
                autoports_in="on",
                aliasports_in=port_alias,
                autoaddr_in="on",
                aliasaddr_in=net_alias,
                autonot_in="on",
                autoproto_out="udp",
                autoports_out="on",
                aliasports_out=port_alias,
                autoaddr_out="on",
                aliasaddr_out=net_alias,
                autonot_out="on",
            ),
        )

        # THEN (config.xml): every advanced field landed.
        assert helpers.config_get(vm, f"{base}/autoproto_in") == "tcp", "autoproto_in not persisted as 'tcp'"
        assert helpers.config_get(vm, f"{base}/autoports_in") == "on", "autoports_in toggle not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/aliasports_in") == port_alias, (
            f"aliasports_in not persisted as {port_alias!r}"
        )
        assert helpers.config_get(vm, f"{base}/autoaddr_in") == "on", "autoaddr_in toggle not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/aliasaddr_in") == net_alias, (
            f"aliasaddr_in not persisted as {net_alias!r}"
        )
        assert helpers.config_get(vm, f"{base}/autonot_in") == "on", "autonot_in toggle not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/autoproto_out") == "udp", "autoproto_out not persisted as 'udp'"
        assert helpers.config_get(vm, f"{base}/autoports_out") == "on", "autoports_out toggle not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/aliasports_out") == port_alias, (
            f"aliasports_out not persisted as {port_alias!r}"
        )
        assert helpers.config_get(vm, f"{base}/autoaddr_out") == "on", "autoaddr_out toggle not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/aliasaddr_out") == net_alias, (
            f"aliasaddr_out not persisted as {net_alias!r}"
        )
        assert helpers.config_get(vm, f"{base}/autonot_out") == "on", "autonot_out toggle not persisted as 'on'"

        # RELOAD: GET the edit page for this row and assert the form reflects
        # the saved state.  The pfSense form framework renders checked checkboxes
        # as ``<input ... checked>``, alias inputs as ``value="<name>"``, and
        # selected protocol options as ``<option ... selected>``.
        reload_resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)})
        assert not looks_like_login_page(reload_resp.text), (
            "category GET (reload) returned the login form (session lost)"
        )
        body = reload_resp.text

        # The custom-alias text inputs must render with the saved alias name in
        # their OWN value attribute (not merely present somewhere on the page).
        for field, alias in (
            ("aliasports_in", port_alias),
            ("aliasaddr_in", net_alias),
            ("aliasports_out", port_alias),
            ("aliasaddr_out", net_alias),
        ):
            tag = _input_tag(body, field)
            assert tag, f"reloaded form has no input named {field!r}"
            assert f'value="{alias}"' in tag, f"reloaded {field!r} input did not render value={alias!r}: {tag}"

        # Each enabled toggle must render CHECKED on its OWN input (a bare
        # 'checked in body' would pass on any page with any checked box).
        for field in ("autoports_in", "autoaddr_in", "autonot_in", "autoports_out", "autoaddr_out", "autonot_out"):
            tag = _input_tag(body, field)
            assert tag, f"reloaded form has no input named {field!r}"
            assert "checked" in tag, f"reloaded {field!r} toggle did not render checked: {tag}"

        # The protocol <select>s must render the saved option as selected.
        assert _option_selected(body, "tcp"), "reloaded form did not render autoproto_in option 'tcp' as selected"
        assert _option_selected(body, "udp"), "reloaded form did not render autoproto_out option 'udp' as selected"

    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _rm_alias(vm, port_alias)
        _rm_alias(vm, net_alias)


def test_ipv4_invert_toggles_persist_with_alias_native(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Invert Source/Destination toggles persist when action=Alias_Native.

    Scenario: saving autoaddrnot_in=on and autoaddrnot_out=on with
    action=Alias_Native stores the values and the reloaded form reflects them.

    Background:
        The UI validation (lines 619-628) requires action=Alias_Native when
        either Invert toggle is set -- any other action results in an
        ``$input_errors`` abort. Alias_Native has no switch case in
        ``pfb_firewall_rule()`` and therefore emits no auto-rule; the alias is
        used directly in user-defined inverted rules. This test confirms the
        persistence path (save handler lines 745/754) stores the invert flags
        correctly when the required action is supplied.

    Given:
        The target IPv4 rowid is free (autoaddrnot_in and autoaddrnot_out read '').
    When:
        ``_post_form`` saves action=Alias_Native with autoaddrnot_in=on and
        autoaddrnot_out=on (the only valid combination per UI validation).
    Then:
        - config.xml stores autoaddrnot_in='on', autoaddrnot_out='on',
          action='Alias_Native'.
        - The reloaded edit page body reflects the saved invert state.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    base = f"{CFG_IPV4}/{rowid}"

    try:
        # BEFORE: invert flags read '' at the free slot (POST must CAUSE them).
        assert helpers.config_get(vm, f"{base}/autoaddrnot_in") == "", (
            f"rowid {rowid} not free: autoaddrnot_in already set"
        )
        assert helpers.config_get(vm, f"{base}/autoaddrnot_out") == "", (
            f"rowid {rowid} not free: autoaddrnot_out already set"
        )

        # WHEN: save Alias_Native with both Invert toggles on.
        # Alias_Native is REQUIRED by validation (lines 619-628); any other action
        # with these flags set would abort the save.
        _post_form(
            webui,
            _ipv4_payload(
                rowid,
                "smkinv",
                action="Alias_Native",
                autoaddrnot_in="on",
                autoaddrnot_out="on",
            ),
        )

        # THEN (config.xml): flags and action persisted.
        assert helpers.config_get(vm, f"{base}/autoaddrnot_in") == "on", "autoaddrnot_in not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/autoaddrnot_out") == "on", "autoaddrnot_out not persisted as 'on'"
        assert helpers.config_get(vm, f"{base}/action") == "Alias_Native", "action not persisted as 'Alias_Native'"

        # RELOAD: GET the edit page and assert the saved Invert state appears.
        reload_resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)})
        assert not looks_like_login_page(reload_resp.text), (
            "category GET (reload) returned the login form (session lost)"
        )
        body = reload_resp.text

        # Both Invert checkboxes must render CHECKED on their OWN inputs.
        for field in ("autoaddrnot_in", "autoaddrnot_out"):
            tag = _input_tag(body, field)
            assert tag, f"reloaded form has no input named {field!r}"
            assert "checked" in tag, f"reloaded {field!r} Invert toggle did not render checked: {tag}"

    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


# --------------------------------------------------------------------------- #
# IPv6 alias: the per-list "Suppression CIDR Limit" is IPv4-only. The IPv6 limit is
# the IP tab's global one (issue #3413), so the v6 edit page carries no limit select and a
# stale per-list ``suppression_cidr_v6`` is never written, read or rendered.
# --------------------------------------------------------------------------- #


def test_ipv4_list_scripts_are_saved_per_feed(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Each feed keeps its own script choice, the group none; a script that does not exist is refused (#5976)."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    base = f"{CFG_IPV4}/{rowid}"
    script = "ip_pre_pfB_AWS_EU.star"
    second = {"format-1": "auto", "state-1": "Disabled", "url-1": "", "header-1": "", "script_post-1": ""}
    leaves = (f"{base}/row/0/script_pre", f"{base}/row/1/script_pre", f"{base}/script_pre")
    try:
        assert [helpers.config_get(vm, leaf) for leaf in leaves] == ["", "", ""], f"rowid {rowid} not free"
        _post_form(
            webui, _ipv4_payload(rowid, "smokeip4script", **second, **{"script_pre-0": "", "script_pre-1": script})
        )
        assert [helpers.config_get(vm, leaf) for leaf in leaves] == ["", script, ""]

        page = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text
        fields = scrape_form_fields(page)
        assert (fields["script_pre-0"], fields["script_pre-1"]) == ("", script)

        gone = _ipv4_payload(rowid, "smokeip4script", **second, **{"script_pre-1": "ip_pre_smoke_gone.star"})
        _post_form(webui, gone, expect_rejection="is not available")
        assert helpers.config_get(vm, leaves[1]) == script, "a refused save changed the feed's script"
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


def _ipv6_payload(rowid: int, aliasname: str, **overrides: str) -> dict[str, str]:
    """A complete IPv6 alias save payload (one Disabled placeholder row).

    Mirrors ``_ipv4_payload``: IPv6 shares the same Advanced In/Out fields. The v4-only
    ``suppression_cidr`` is supplied like ``_ipv4_payload``'s own placeholder-row fields; no
    per-list IPv6 limit exists to supply.
    """
    payload = {
        "type": "ipv6",
        "rowid": str(rowid),
        "aliasname": aliasname,
        "description": "smoke ipv6 category-edit",
        "action": "Deny_Both",
        "cron": "Never",
        "schedule_override": "",
        "schedule_weekday": "7",
        "schedule_hour": "0",
        "schedule_minute": "0",
        "sort": "sort",
        "aliaslog": "enabled",
        "stateremoval": "enabled",
        "autoproto_in": "any",
        "agateway_in": "default",
        "autoproto_out": "any",
        "agateway_out": "default",
        "suppression_cidr": "Disabled",
        "srcint": "",
        "custom": "",
        "format-0": "auto",
        "state-0": "Disabled",
        "url-0": "",
        "header-0": "",
    }
    payload.update(overrides)
    return payload


def test_ipv6_alias_has_no_per_list_suppression_cidr_limit(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,
) -> None:
    """The IPv6 alias editor has no Suppression CIDR Limit select; a posted per-list value is ignored.

    Scenario (issue #3413): IPv6 is limited globally (IP tab) only, so the devel-only per-list
    ``suppression_cidr_v6`` field is gone, while the IPv4 per-list select (shipped in 3.3) stays on the
    IPv4 editor.

    Given:
        The target IPv6 rowid is free.
    When:
        A valid Deny_Both alias is saved while the POST also carries a crafted ``suppression_cidr_v6='32'``.
    Then:
        - the save succeeds and config.xml never gains a ``suppression_cidr_v6`` node on the row (the
          crafted value is ignored, not persisted);
        - the reloaded IPv6 edit page renders neither a ``suppression_cidr_v6`` nor a ``suppression_cidr``
          select and carries no PHP diagnostic;
        - an IPv4 edit page still renders the ``suppression_cidr`` select and no ``suppression_cidr_v6`` one.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV6)
    name_cfg = f"{CFG_IPV6}/{rowid}/aliasname"
    cfg = f"{CFG_IPV6}/{rowid}/suppression_cidr_v6"
    try:
        assert helpers.config_get(vm, name_cfg) == "", f"ipv6 rowid {rowid} not free"

        _post_form(webui, _ipv6_payload(rowid, "smokeip6nocidr", suppression_cidr_v6="32"))
        assert helpers.config_get(vm, name_cfg) == "smokeip6nocidr", "the IPv6 alias save did not persist"
        assert helpers.config_get(vm, cfg) == "", "a posted per-list suppression_cidr_v6 must never be stored"

        reload_resp = webui.get(CATEGORY_PAGE, params={"type": "ipv6", "rowid": str(rowid)})
        assert not looks_like_login_page(reload_resp.text), (
            "category GET (reload) returned the login form (session lost)"
        )
        body = reload_resp.text
        diag = body_has_php_error(body)
        assert diag is None, f"reloaded v6 edit page contains PHP diagnostic: {diag!r}"
        assert 'name="suppression_cidr_v6"' not in body, "v6 edit page must not render a per-list IPv6 limit select"
        assert 'name="suppression_cidr"' not in body, "v6 edit page must not render the v4-only limit select"

        v4_rowid = _free_rowid(vm, CFG_IPV4)
        try:
            _post_form(webui, _ipv4_payload(v4_rowid, "smokeip4keep", action="Deny_Both"))
            v4_resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(v4_rowid)})
            assert not looks_like_login_page(v4_resp.text), "v4 category GET returned the login form (session lost)"
            v4_diag = body_has_php_error(v4_resp.text)
            assert v4_diag is None, f"existing-row v4 edit page contains PHP diagnostic: {v4_diag!r}"
            assert 'name="suppression_cidr"' in v4_resp.text, "v4 edit page must keep its per-list limit select"
            assert 'name="suppression_cidr_v6"' not in v4_resp.text, (
                "v4 edit page must not render a per-list IPv6 limit select"
            )
        finally:
            _del_rowid(vm, CFG_IPV4, v4_rowid)
    finally:
        _del_rowid(vm, CFG_IPV6, rowid)


# --------------------------------------------------------------------------- #
# ui_render tier: GET the IPv4 category-edit page and assert the
# alias-type help-text and <select> fields added by issue #356.
# --------------------------------------------------------------------------- #


@pytest.mark.ui_render
def test_ipv4_category_edit_renders_alias_type_help_text(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,  # noqa: ARG001
) -> None:
    """The IPv4 category-edit page renders the alias-type help-text strings.

    Scenario: a GET of ``pfblockerng_category_edit.php?type=ipv4`` returns a
    200 response with the ``Must be a Port-type alias.`` and
    ``Must be an address-type (Host, Network, URL or URL Table) alias.`` help strings that were added by
    issue #356 to guide the user when filling the Advanced In/Out alias fields.

    Background:
        ``pfb_alias_field_type_ok()`` validates alias type on save; the matching
        help text was added to the page alongside each alias <select> (one for
        port fields, one for address fields). This render test confirms the text
        is present in the response body and the page is error-free.

    Given:
        The webConfigurator is accessible and the admin session is valid.
    When:
        GET ``pfblockerng_category_edit.php?type=ipv4``.
    Then:
        - HTTP 200.
        - Body contains ``Must be a Port-type alias.``
        - Body contains ``Must be an address-type (Host, Network, URL or URL Table) alias.``
        - Body free of any rendered PHP-diagnostic SHAPE (:func:`body_has_php_error`;
          the standard ui_render guarantee -- never a bare level-word substring,
          which false-positives on the pfSense Notices chrome, #1856).
    """
    resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4"})
    assert resp.status_code == 200, f"IPv4 category-edit GET returned HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert not looks_like_login_page(body), "IPv4 category-edit GET returned the login form (session lost)"
    diag = body_has_php_error(body)
    assert diag is None, f"IPv4 category-edit page contains PHP diagnostic: {diag!r}"
    assert "Must be a Port-type alias." in body, (
        "IPv4 category-edit page is missing help text 'Must be a Port-type alias.'"
    )
    assert "Must be an address-type (Host, Network, URL or URL Table) alias." in body, (
        "IPv4 category-edit page is missing help text "
        "'Must be an address-type (Host, Network, URL or URL Table) alias.'"
    )


@pytest.mark.ui_render
def test_ipv4_category_edit_renders_four_alias_select_fields(
    webui: "WebUI",
    smoke_vm: helpers.SmokeVM,  # noqa: ARG001
) -> None:
    """The IPv4 category-edit page renders all four alias <select> fields.

    Scenario: the four Advanced In/Out alias-reference <select> fields —
    ``aliasports_in``, ``aliasports_out``, ``aliasaddr_in``, ``aliasaddr_out`` —
    are present in the rendered page body.

    Background:
        Issue #356 wires alias-type validation to these four fields. A render
        test confirms the page actually emits <select> tags with those names so
        the validation path is reachable from the UI (not a dead branch).

    Given:
        The webConfigurator is accessible and the admin session is valid.
    When:
        GET ``pfblockerng_category_edit.php?type=ipv4``.
    Then:
        - HTTP 200, no rendered PHP-diagnostic shape (:func:`body_has_php_error`).
        - Each of ``aliasports_in``, ``aliasports_out``, ``aliasaddr_in``,
          ``aliasaddr_out`` appears as a ``<select name="...">`` in the body.
    """
    resp = webui.get(CATEGORY_PAGE, params={"type": "ipv4"})
    assert resp.status_code == 200, f"IPv4 category-edit GET returned HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert not looks_like_login_page(body), "IPv4 category-edit GET returned the login form (session lost)"
    diag = body_has_php_error(body)
    assert diag is None, f"IPv4 category-edit page contains PHP diagnostic: {diag!r}"
    for field in ("aliasports_in", "aliasports_out", "aliasaddr_in", "aliasaddr_out"):
        assert f'name="{field}"' in body, f'IPv4 category-edit page is missing <select name="{field}"> field'


@pytest.mark.ui_render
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
        assert "Must be a Port-type alias." in body, "category-edit page marker missing with a notice pending"
    finally:
        # Scope the teardown to OUR notice id -- 'all' would also erase any genuine
        # pre-existing system notice on the shared session VM.
        clear = helpers.php_eval(vm, "require_once('notices.inc');\nclose_notice('pfb-smoke-1856');\necho 'OK';")
        assert clear.returncode == 0 and "OK" in clear.stdout, (
            f"close_notice teardown failed: rc={clear.returncode} stdout={clear.stdout!r} stderr={clear.stderr!r}"
        )
