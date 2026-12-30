"""Tier-B functional WebUI flows for the XMLRPC config-sync page (ADR-14).

Page under test: ``pfblockerng_sync.php`` (Firewall > pfBlockerNG > Sync). This
file establishes that the page's CSRF save handler -- its scalar settings, its
``repeatable`` Replication-Target rowhelper, its undefined-row prune, and its
field validators -- all change (or correctly REFUSE to change) the box's
EFFECTIVE state. As elsewhere in the Tier-B suite, the oracle is ``config.xml``
read over SSH (:func:`tests.smoke.helpers.config_get`), NEVER the HTTP response
body: a 200 / a post-redirect page does not prove the save took; re-reading the
config node does.

Save-handler facts read END TO END from ``pfblockerng_sync.php`` (the assertions
below depend on these; they are not guessed):

* The handler runs only under ``isset($_POST['save'])`` and writes the sync
  config under ``installedpackages/pfblockerngsync/config/0``: the scalars
  ``varsynconchanges`` / ``varsynctimeout`` / ``syncscope`` and a per-target
  row map ``row/<index>/<field>`` (fields ``varsyncprotocol`` /
  ``varsyncipaddress`` / ``varsyncport`` / ``varsyncusername`` /
  ``varsyncpassword`` / ``varsyncdestinenable``).
* ROWHELPER NAMING (the ``.addClass('repeatable')`` rowhelper): every per-row
  control is named ``<field>-<index>`` (e.g. ``varsyncipaddress-0``). The handler
  takes a POST key only when it is one known field name, ``-`` and a decimal row
  number, so a row is POSTed by sending its ``<field>-<index>`` inputs; an index that
  appears in ANY such key is recorded as "present".
* UNDEFINED-ROW PRUNE: after the field loop, every ``row`` index in config that
  was NOT present in the POST is ``config_del_path``'d -- so omitting a row's
  fields from the POST deletes that row.
* VALIDATION + the WRITE GATE: a bad port (``!is_port``), a bad protocol, an
  invalid/too-long username, or an invalid hostname appends an ``$input_errors``
  entry. The per-row ``config_set_path`` calls run on the IN-MEMORY config
  regardless, but ``write_config()`` is called ONLY inside ``if (!$input_errors)``
  -- so on ANY validation error NOTHING is persisted to ``config.xml``. The oracle
  (a fresh ``pfSsh.php`` reading ``/conf/config.xml``) therefore sees the
  pre-POST state unchanged on a reject, which is exactly what the reject cases
  assert.

Every flow is a TRUE transition test (CLAUDE.md): it seeds + asserts the BEFORE
state, drives the CSRF POST, asserts the AFTER state via the config.xml oracle,
then RESETS the sync config node to a FIXED, deterministic baseline in
``finally`` (:func:`_seed_sync` -- disabled/150/no rows; NOT a snapshot of
whatever was there before the test) so a mid-test failure cannot poison Tier A
or the other flows. Every flow calls the same ``_seed_sync`` both before and
after, so no flow depends on -- or needs to restore -- another's leftover
CFG_SYNC state.

This page is a plain form handler gating on the ``save`` button. Without a stored
target its form holds one empty Target row, which only the ``manual`` mode refuses.
Most of these flows do NOT use the field-scraping :meth:`WebUI.post`; they POST a
fully controlled payload directly (GET the page, pull the fresh ``__csrf_magic``
token, send exactly the fields under test) so each branch is exercised in isolation.
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_general_scoped_operator import _create_scoped_user, _delete_scoped_user
from .test_sync_dnsblip_warning import GUARD_CONFIG, WARNING_MARKER
from .test_toggle_registry_default_render import _select_selected_values
from .webui import WebUI, extract_csrf_token, looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.ui_e2e

SYNC_PAGE = "/pfblockerng/pfblockerng_sync.php"
# The sync config root and the scalar/row paths the save handler writes.
CFG_SYNC = "installedpackages/pfblockerngsync/config/0"
CFG_SYNC_MODE = f"{CFG_SYNC}/varsynconchanges"
CFG_SYNC_TIMEOUT = f"{CFG_SYNC}/varsynctimeout"
CFG_SYNC_SCOPE = f"{CFG_SYNC}/syncscope"
CFG_SYNC_LEGACY_IFACE = f"{CFG_SYNC}/syncinterfaces"


def _row_path(index: int, field: str) -> str:
    """config.xml path of a Replication-Target row field (``row/<i>/<field>``)."""
    return f"{CFG_SYNC}/row/{index}/{field}"


def _post_sync(webui: WebUI, payload: dict[str, str], *, timeout: float = 120.0) -> str:
    """GET the Sync page, attach its fresh CSRF token + ``save``, POST ``payload``.

    The handler gates on ``isset($_POST['save'])``, so the save button is added
    here; the ``__csrf_magic`` token is re-extracted from the freshly-GET'd form
    (the csrf-magic output filter injects a new one per render -- it must never be
    cached). ``payload`` is the EXACT controlled field set under test (no field
    scraping): only keys present are seen by the handler, so omitting all
    ``<field>-<index>`` keys exercises the undefined-row prune deterministically.
    Returns the POST response body for the login-bounce sanity check (NOT the
    oracle -- the caller asserts config.xml).
    """
    form = webui.get(SYNC_PAGE)
    assert not looks_like_login_page(form.text), "GET of the Sync page returned the login form (session lost)"
    token = extract_csrf_token(form.text)
    data = {"__csrf_magic": token, "save": "save"}
    data.update(payload)
    # The WebUI client passes verify per-request, not on the session; mirror its
    # rule for a direct POST -- a self-signed HTTPS throwaway image is driven with
    # verify=False, plain HTTP needs no TLS verification. base_url is public.
    verify = not webui.base_url.startswith("https://")
    resp = webui.session.post(
        webui.url(SYNC_PAGE),
        data=data,
        verify=verify,
        timeout=timeout,
        allow_redirects=True,
    )
    assert not looks_like_login_page(resp.text), "Sync POST returned the login form (session lost)"
    return resp.text


def _seed_sync(vm: helpers.SmokeVM, *, timeout: float = 60.0) -> None:
    """Reset the sync config to a known pristine baseline (no targets, defaults).

    Writes ``varsynconchanges='disabled'``, ``varsynctimeout='150'`` and DELETES
    any ``row`` node, so each transition test starts from the same before-state
    regardless of what a sibling flow left behind.
    """
    snippet = (
        f"$c = config_get_path({helpers._php_str(CFG_SYNC)}, array());\n"
        "$c['varsynconchanges'] = 'disabled';\n"
        "$c['varsynctimeout'] = '150';\n"
        "$c['syncscope'] = 'policy';\n"
        "unset($c['syncinterfaces']);\n"
        "unset($c['row']);\n"
        f"config_set_path({helpers._php_str(CFG_SYNC)}, $c);\n"
        "write_config('pfBlockerNG smoke: seed sync baseline');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_sync failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _seed_row(vm: helpers.SmokeVM, index: int, row: dict[str, str], *, timeout: float = 60.0) -> None:
    """Persist a single Replication-Target ``row/<index>`` via the config API.

    Used to establish a BEFORE-state row that a subsequent POST must prune /
    leave untouched -- written through the same ``config_set_path`` path the GUI
    save handler uses, then ``write_config``'d so the config.xml oracle sees it.
    """
    # Build the row in one assoc write so a partial seed can't leave a half row.
    snippet = (
        f"config_set_path({helpers._php_str(f'{CFG_SYNC}/row/{index}')}, {helpers._php_kv_array(row)});\n"
        "write_config('pfBlockerNG smoke: seed sync target row');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_row failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


# --------------------------------------------------------------------------- #
# 1) Scalar settings save -- timeout (sanitised numeric) + sync mode (select).
# --------------------------------------------------------------------------- #


def test_sync_timeout_scalar_round_trip(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A valid XMLRPC-timeout POST changes config.xml; the original is restored.

    True transition: assert the seeded baseline (150), POST 300 and assert
    config.xml holds 300, then POST 150 and assert it returned -- so the green
    proves each POST CAUSED its change. ``varsynctimeout`` is sanitised by
    ``pfb_filter(..., PFB_FILTER_NUM, 150)`` then ``min(5000, ...)``, so a clean
    in-range integer stores verbatim.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "150", "seeded timeout baseline not 150"

        _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "300", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "300", "timeout 300 not persisted to config.xml"

        _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "150", "timeout did not return to 150"
    finally:
        _seed_sync(vm)


def test_sync_settings_save_without_a_target_while_sync_is_off(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given no targets and sync off,
    When the page is submitted as it was rendered, its empty Target row included, with another timeout,
    Then the timeout is stored; and the same form in the ``manual`` mode, which needs a host, is refused (issue #6345).
    A refused form comes back as it was posted, so that saving it again is refused too.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "150", "seeded timeout baseline not 150"
        fields = scrape_form_fields(_sync_page_html(webui))
        form = {name: str(value) for name, value in fields.items() if name != "__csrf_magic"}
        assert (form["varsynconchanges"], form["varsyncipaddress-0"]) == ("disabled", ""), (
            "no empty Target row rendered"
        )

        _post_sync(webui, form | {"varsynctimeout": "300"})
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "300", "the timeout was not stored without a target"

        body = _post_sync(webui, form | {"varsynconchanges": "manual", "varsynctimeout": "400"})
        assert "The Target IP Address is invalid." in body, "the manual mode accepted a target without a host"
        shown = scrape_form_fields(body)
        assert (shown["varsynconchanges"], shown["varsynctimeout"]) == ("manual", "400"), "not shown as posted"

        body = _post_sync(webui, form | {"varsyncipaddress-0": "peer&name"})
        assert "The Target IP Address is invalid." in body, "an invalid host was accepted with sync off"
        assert scrape_form_fields(body)["varsyncipaddress-0"] == "peer&name", "the refused host is not shown as typed"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "300", "the refused Save changed the timeout"
    finally:
        _seed_sync(vm)


def test_sync_timeout_clamped_to_max(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """An over-range timeout is CLAMPED to 5000 (the ``min(5000, ...)`` branch).

    Distinct from the verbatim path: BEFORE is 150, a POST of 99999 stores 5000
    (not 99999, not 150) -- proving the clamp is a real branch, not a reject. The
    value is sanitised in place, so config.xml DOES change (no input error).
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "150", "seeded timeout baseline not 150"

        _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "99999", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "5000", "over-range timeout not clamped to 5000"
    finally:
        _seed_sync(vm)


def test_sync_mode_select_valid_and_normalised(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The sync-mode SELECT stores a valid option and NORMALISES an invalid one.

    Branch coverage of the select validator
    (``array_key_exists($_POST[$opt], $options_$opt)``):

    * VALID branch -- BEFORE 'disabled', POST 'manual' -> config.xml holds
      'manual'; the reverse POST restores 'disabled'. Both directions exercised.
    * NORMALISE branch -- an option not in {disabled, auto, manual} is silently
      reset to '' (NOT an input error): BEFORE 'manual', POST 'bogus' -> config
      holds '' (proving the reset path), not 'bogus' and not 'manual'.

    ``syncscope`` is sent as ``policy`` and ``varsynctimeout`` at its baseline so the
    only delta is the select; no target rows are posted, so the empty-IP
    placeholder cannot trip the hostname validator.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "disabled", "seeded mode baseline not 'disabled'"

        # VALID: drive to 'manual'.
        _post_sync(webui, {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "manual", "valid select value 'manual' not persisted"

        # Reverse VALID: back to 'disabled'.
        _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "disabled", "select did not return to 'disabled'"

        # NORMALISE: an out-of-set value is reset to '' (re-seed to 'manual' first
        # so the change away from a NON-empty value is observable).
        _post_sync(webui, {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "manual", "pre-normalise seed to 'manual' failed"
        _post_sync(webui, {"varsynconchanges": "bogus", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, CFG_SYNC_MODE) == "", "invalid select value not normalised to ''"
    finally:
        _seed_sync(vm)


def _sync_page_html(webui: WebUI) -> str:
    """The rendered Sync page (a reload after whatever the test just saved)."""
    page = webui.get(SYNC_PAGE)
    assert not looks_like_login_page(page.text), "GET of the Sync page returned the login form (session lost)"
    return page.text


def test_sync_scope_select_round_trips_every_token(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The Sync scope SELECT stores each of its three tokens and the page reloads on it.

    True transition: BEFORE ``policy`` (the seeded baseline, also the selected option), POST
    ``lists`` -> config.xml and the reloaded select hold ``lists``; then ``all``; then back to
    ``policy``. Every token is a real storage change, never an already-held value.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == "policy", "seeded scope baseline not 'policy'"
        assert _select_selected_values(_sync_page_html(webui), "syncscope") == {"policy"}, "before: not 'policy'"

        for token in ("lists", "all", "policy"):
            _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "150", "syncscope": token})
            assert helpers.config_get(vm, CFG_SYNC_SCOPE) == token, f"scope {token!r} not persisted to config.xml"
            assert _select_selected_values(_sync_page_html(webui), "syncscope") == {token}, (
                f"reloaded select does not keep {token!r}"
            )
    finally:
        _seed_sync(vm)


@pytest.mark.parametrize(
    "hostile",
    [
        {"syncscope": ""},
        {"syncscope": "POLICY"},
        {"syncscope": "policy "},
        {"syncscope": "all<script>"},
        {"syncscope[]": "x"},
        {},
    ],
    ids=["empty", "case", "trailing-space", "markup", "array", "absent"],
)
def test_sync_scope_invalid_value_rejected_config_unchanged(
    webui: WebUI, smoke_vm: helpers.SmokeVM, hostile: dict[str, str]
) -> None:
    """A scope outside {policy, all, lists} is an INPUT ERROR and nothing is persisted.

    Paired with a VALID control (``lists`` + timeout 200 persists) so the reject is a proven
    branch: the hostile POST carries a would-be scalar change (timeout 1234) that must NOT land,
    and the scope must stay ``lists`` -- not be normalised to the default and not be dropped.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "200", "syncscope": "lists"})
        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == "lists", "valid control scope not persisted"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "200", "valid control timeout not persisted"

        body = _post_sync(webui, {"varsynconchanges": "disabled", "varsynctimeout": "1234", **hostile})
        assert "The Sync scope is invalid." in body, "the rejected save did not report an input error"
        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == "lists", "hostile scope altered the stored scope"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "200", "hostile scope POST persisted a scalar change"
    finally:
        _seed_sync(vm)


@pytest.fixture
def dnsblip_warning_guards(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """Seed every stored condition of the #3441 warning but the scope and mode, then restore them."""
    saved = {path: helpers.config_get_state(smoke_vm, path) for path in GUARD_CONFIG}
    for path, value in GUARD_CONFIG.items():
        helpers.config_set(smoke_vm, path, value)

    yield

    for path, state in saved.items():
        helpers.config_restore_state(smoke_vm, path, state)
        restored = helpers.config_get_state(smoke_vm, path)
        assert restored == state, f"restore failed for {path}: expected {state!r}, found {restored!r}"


def test_sync_scope_transition_drives_the_dnsblip_warning(
    webui: WebUI, smoke_vm: helpers.SmokeVM, dnsblip_warning_guards: None
) -> None:
    """Saving the scope through the page shows the #3441 warning for ``lists`` only.

    Every other guard holds (DNSBL IP rules, HA rule sync, automatic sync), so the scope alone
    moves the warning: ``policy`` -> hidden, ``lists`` -> shown, ``all`` -> hidden. Each saved
    scope is the select's reloaded value.
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        for token, warned in (("policy", False), ("lists", True), ("all", False)):
            _post_sync(webui, {"varsynconchanges": "auto", "varsynctimeout": "150", "syncscope": token})
            assert helpers.config_get(vm, CFG_SYNC_SCOPE) == token, f"scope {token!r} not persisted"
            html = _sync_page_html(webui)
            assert _select_selected_values(html, "syncscope") == {token}, f"reloaded select does not keep {token!r}"
            assert (WARNING_MARKER in html) is warned, (
                f"scope {token!r}: expected the HA warning {'shown' if warned else 'hidden'}"
            )
    finally:
        _seed_sync(vm)


@pytest.mark.parametrize(
    ("legacy", "scope"),
    [("on", "lists"), ("", "all"), (None, "all")],
    ids=["checked", "unchecked", "never-set"],
)
def test_sync_legacy_opt_out_migrates_to_the_scope_the_page_renders(
    webui: WebUI, smoke_vm: helpers.SmokeVM, legacy: str | None, scope: str
) -> None:
    """An upgrade maps the old checkbox to a scope and the Sync page renders it.

    Given a saved Sync section with the old ``syncinterfaces`` value and NO ``syncscope``.
    When the installer's migrations run (``pfb_run_migrations()`` on the guest).
    Then config.xml holds the mapped scope, the old key is gone, and the select shows it.
    """
    vm = smoke_vm
    _seed_sync(vm)
    legacy_line = "" if legacy is None else f"$c['syncinterfaces'] = {helpers._php_str(legacy)};\n"
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "pfb_global();\n"
        f"$c = config_get_path({helpers._php_str(CFG_SYNC)}, array());\n"
        "unset($c['syncscope'], $c['syncinterfaces']);\n"
        f"{legacy_line}"
        f"config_set_path({helpers._php_str(CFG_SYNC)}, $c);\n"
        "write_config('pfBlockerNG smoke #3452: legacy sync opt-out image');\n"
        "echo 'SEED-OK';"
    )
    try:
        seeded = helpers.php_eval(vm, snippet)
        assert seeded.returncode == 0 and "SEED-OK" in seeded.stdout, f"legacy seed failed: {seeded.stderr!r}"
        assert helpers.config_get_state(vm, CFG_SYNC_SCOPE) == (False, ""), "before: syncscope must be absent"

        migrated = helpers.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
            "pfb_global();\n"
            "pfb_run_migrations();\n"
            "echo 'MIGRATED';",
        )
        assert migrated.returncode == 0 and "MIGRATED" in migrated.stdout, f"migration failed: {migrated.stderr!r}"

        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == scope, f"legacy {legacy!r} must migrate to {scope!r}"
        assert helpers.config_get_state(vm, CFG_SYNC_LEGACY_IFACE) == (False, ""), "the old key must be removed"
        assert _select_selected_values(_sync_page_html(webui), "syncscope") == {scope}, "the page must show the scope"
    finally:
        _seed_sync(vm)


# --------------------------------------------------------------------------- #
# 2) Replication-Target rowhelper -- add a valid row, then it persists.
# --------------------------------------------------------------------------- #


def test_sync_target_row_add_persists(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Adding a valid Target row (``<field>-0`` rowhelper keys) persists it.

    True transition: BEFORE there is no ``row/0`` (seeded clean), POST a full
    valid row at index 0, then assert EACH field landed under
    ``row/0/<field>`` in config.xml. Then prune it (POST with no row keys) and
    assert the row is gone -- both the add and the remove direction.

    Field naming (read from the PHP rowhelper): per-row controls are
    ``varsync<field>-<index>``; the handler takes a key only when it is one known
    field name, ``-`` and a decimal row number, so the index must be a plain
    integer (``0`` here).
    The hostname must pass ``is_hostname`` and the port ``is_port``, so a plain
    label host and a 1..65535 port are used. ``varsynconchanges='manual'`` so the
    target row is the configured-target mode (not strictly required for the row
    to persist, but matches the UI path).
    """
    vm = smoke_vm
    _seed_sync(vm)
    host = helpers.unique_domain("synctarget").split(".")[0] + ".example-sync.com"
    row = {
        "varsyncprotocol-0": "https",
        "varsyncipaddress-0": host,
        "varsyncport-0": "8443",
        "varsyncusername-0": "syncuser",
        # Special characters (& " ' < >) pin issue #339: the password must persist
        # verbatim, NOT HTML-escaped. The pre-fix code stored htmlspecialchars() of
        # this (P@ss&amp;w&quot;o&#039;rd&lt;x&gt;), which broke XMLRPC auth.
        "varsyncpassword-0": "P@ss&w\"o'rd<x>",
        "varsyncdestinenable-0": "on",
    }
    try:
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "", "row/0 already present before add"

        _post_sync(webui, {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy", **row})

        assert helpers.config_get(vm, _row_path(0, "varsyncprotocol")) == "https", "row protocol not persisted"
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == host, "row hostname not persisted"
        assert helpers.config_get(vm, _row_path(0, "varsyncport")) == "8443", "row port not persisted"
        assert helpers.config_get(vm, _row_path(0, "varsyncusername")) == "syncuser", "row username not persisted"
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == "P@ss&w\"o'rd<x>", (
            "row password not persisted verbatim (issue #339: must not be HTML-escaped)"
        )
        assert helpers.config_get(vm, _row_path(0, "varsyncdestinenable")) == "on", "row enable flag not persisted"

        # Off-branch (CLAUDE.md branch coverage): re-post the SAME row WITHOUT the
        # enable checkbox (a browser omits an unchecked box). The per-row resolver
        # stores the canonical '' so the enable flag's OTHER state also persists --
        # the target is now disabled (never synced), not left at the stale 'on'.
        _post_sync(
            webui,
            {
                "varsynconchanges": "manual",
                "varsynctimeout": "150",
                "syncscope": "policy",
                **{k: v for k, v in row.items() if k != "varsyncdestinenable-0"},
            },
        )
        assert helpers.config_get(vm, _row_path(0, "varsyncdestinenable")) == "", (
            "row enable flag not cleared to '' when the checkbox is omitted"
        )
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == host, (
            "row hostname lost on the disable re-post"
        )

        # Reverse: omit the row keys -> the undefined-row prune deletes row/0.
        _post_sync(webui, {"varsynconchanges": "manual", "varsynctimeout": "150", "syncscope": "policy"})
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "", "row/0 not pruned after omission"
    finally:
        _seed_sync(vm)


def test_sync_ipv6_target_is_stored_bare_and_reached(
    webui: WebUI, smoke_vm: helpers.SmokeVM, webgui_protocol: str
) -> None:
    """Issue #6001: an IPv6 address is a valid target, stored without brackets, and the sync connects to it.

    Given no target, When ``[::1]`` is saved, Then config.xml and the page hold ``::1``;
    When ``[::1]:443`` or a malformed address is saved, Then the page refuses it and the stored target stays;
    When the sync dials the stored target with a wrong password, Then the web server at that address refuses the login.
    """
    vm = smoke_vm
    _seed_sync(vm)
    port = helpers.config_get(vm, "system/webgui/port") or ("443" if webgui_protocol == "https" else "80")
    row = {
        "varsynconchanges": "manual",
        "varsynctimeout": "150",
        "syncscope": "policy",
        "varsyncprotocol-0": webgui_protocol,
        "varsyncipaddress-0": "[::1]",
        "varsyncport-0": port,
        "varsyncusername-0": "admin",
        "varsyncpassword-0": "not-the-password",
    }
    try:
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "", "row/0 already present"

        body = _post_sync(webui, row)
        assert "The Target IP Address is invalid." not in body, "the page refused an IPv6 target"
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "::1", "IPv6 target not stored bare"
        assert scrape_form_fields(webui.get(SYNC_PAGE).text)["varsyncipaddress-0"] == "::1"

        # The last three pass pfSense's own is_ipaddrv6(), which no hermetic test can show.
        for refused in ("[::1]:443", "[::1 ]", "2001:db8::+1", "fe80::1 %em0"):
            body = _post_sync(webui, {**row, "varsyncipaddress-0": refused, "varsynctimeout": "300"})
            assert "The Target IP Address is invalid." in body, f"{refused!r} was not refused"
            assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "::1", f"{refused!r} changed the target"
            assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "150", f"{refused!r}: a refused Save changed the timeout"

        dialled = helpers.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
            f"$r = config_get_path({helpers._php_str(f'{CFG_SYNC}/row/0')});\n"
            "$e = NULL;\n"
            "$ok = pfblockerng_do_xmlrpc_sync($r['varsyncipaddress'], $r['varsyncport'], $r['varsyncprotocol'], "
            "$r['varsyncusername'], $r['varsyncpassword'], 60, $e);\n"
            "echo 'DIALLED=' . var_export($ok, TRUE) . '/' . $e . '=';",
            timeout=180,
        )
        assert "DIALLED=false/authentication failed=" in dialled.stdout, (
            f"the sync did not reach the web server at ::1: {dialled.stdout!r} {dialled.stderr!r}"
        )
    finally:
        _seed_sync(vm)


def test_sync_free_text_row_fields_sanitize_before_validation_and_persist(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """Free-text target columns sanitize once before validation and storage; the password only loses its ends.

    The hostname and username arrive with Unicode boundary whitespace that their
    validators reject unless ingestion sanitization runs first. The password is
    another firewall's login: only the whitespace at its two ends (a space, a no-break
    space) is stripped, and its HTML-special characters persist as typed. (A format
    control is refused; see the PHPUnit leg.)
    """
    vm = smoke_vm
    _seed_sync(vm)
    try:
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "", "row/0 already present"

        _post_sync(
            webui,
            {
                "varsynconchanges": "manual",
                "varsynctimeout": "150",
                "syncscope": "policy",
                "varsyncprotocol-0": "https",
                "varsyncipaddress-0": " example.com ",
                "varsyncport-0": "443",
                "varsyncusername-0": "\u3000syncuser\u00a0",
                "varsyncpassword-0": " P@ss&word<>'\u00a0",
                "varsyncdestinenable-0": "on",
            },
        )

        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "example.com"
        assert helpers.config_get(vm, _row_path(0, "varsyncusername")) == "syncuser"
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == "P@ss&word<>'"
    finally:
        _seed_sync(vm)


# --------------------------------------------------------------------------- #
# 3) Undefined/empty-row prune -- a config row absent from the POST is deleted.
# --------------------------------------------------------------------------- #


def test_sync_undefined_row_pruned_on_save(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A pre-existing row NOT present in the POST is ``config_del_path``'d.

    Seed ``row/0`` directly via the config API (BEFORE-state: the row exists),
    assert it, then drive a VALID save whose payload contains NO ``<field>-0``
    keys. The handler's prune loop deletes every config row index not seen in the
    POST, so ``row/0`` must be gone afterwards while the scalar save still lands
    (proving the save ran, not that it silently no-op'd). The save carries a valid
    scalar change (timeout 250) so a green also proves write_config executed.
    """
    vm = smoke_vm
    _seed_sync(vm)
    seeded = {
        "varsyncprotocol": "https",
        "varsyncipaddress": "stale-target.example-sync.com",
        "varsyncport": "443",
        "varsyncusername": "admin",
        "varsyncpassword": "x",
        "varsyncdestinenable": "on",
    }
    _seed_row(vm, 0, seeded)
    try:
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == seeded["varsyncipaddress"], (
            "seeded row/0 not present before the prune POST"
        )

        # POST with NO row keys -> prune row/0; a scalar delta proves the save ran.
        _post_sync(webui, {"varsynconchanges": "manual", "varsynctimeout": "250", "syncscope": "policy"})

        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == "", "undefined row/0 not pruned"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "250", "scalar save did not run alongside the prune"
    finally:
        _seed_sync(vm)


# --------------------------------------------------------------------------- #
# 4) Validation reject -- a bad row aborts write_config; config stays unchanged.
# --------------------------------------------------------------------------- #


def test_sync_bad_port_rejected_config_unchanged(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A row with an out-of-range port is rejected; NOTHING is persisted.

    ``varsyncport`` is validated by ``is_port``; 99999 fails, so ``$input_errors``
    is set and ``write_config()`` (gated on ``!$input_errors``) never runs. The
    per-row ``config_set_path`` calls mutate only the IN-MEMORY config of that
    request, so a fresh config.xml read sees the UNCHANGED before-state.

    True transition with a paired VALID control so the reject is proven a real
    branch (CLAUDE.md): first POST the SAME row with a VALID port (8443) and
    assert it persisted (the change happens), then POST the bad-port row and
    assert the scalar AND the row are untouched from that valid state -- i.e. the
    bad POST caused NO write, rather than the expected end-state already holding.
    """
    vm = smoke_vm
    _seed_sync(vm)
    host = "valid-target.example-sync.com"
    base = {
        "varsynconchanges": "manual",
        "syncscope": "policy",
        "varsyncprotocol-0": "https",
        "varsyncipaddress-0": host,
        "varsyncusername-0": "syncuser",
        "varsyncpassword-0": "syncsecret",
        "varsyncdestinenable-0": "on",
    }
    try:
        # Establish a known-good persisted state first (the VALID control).
        _post_sync(webui, {**base, "varsynctimeout": "200", "varsyncport-0": "8443"})
        assert helpers.config_get(vm, _row_path(0, "varsyncport")) == "8443", "valid control row not persisted"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "200", "valid control timeout not persisted"

        # REJECT: bad port + a would-be scalar change. write_config must NOT run,
        # so both the port and the timeout stay at the valid-control values.
        _post_sync(webui, {**base, "varsynctimeout": "1234", "varsyncport-0": "99999"})
        assert helpers.config_get(vm, _row_path(0, "varsyncport")) == "8443", (
            "bad-port POST altered config.xml (write_config should be gated on no input errors)"
        )
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "200", (
            "bad-port POST persisted a scalar change despite the validation error"
        )
    finally:
        _seed_sync(vm)


def test_sync_bad_username_rejected_config_unchanged(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A row with an invalid-character username is rejected; nothing persists.

    Second validator branch: ``varsyncusername`` rejects on
    ``preg_match('/[^a-zA-Z0-9._-]/', $value)`` (and on length > 16). A username
    containing a space fails, so ``write_config`` is gated off and config.xml is
    unchanged. Paired with a valid control (a clean username persists) so the
    reject is a proven branch, not an always-unchanged path.
    """
    vm = smoke_vm
    _seed_sync(vm)
    host = "valid-target.example-sync.com"
    base = {
        "varsynconchanges": "manual",
        "syncscope": "policy",
        "varsyncprotocol-0": "https",
        "varsyncipaddress-0": host,
        "varsyncport-0": "8443",
        "varsyncpassword-0": "syncsecret",
        "varsyncdestinenable-0": "on",
    }
    try:
        # VALID control: a clean username persists.
        _post_sync(webui, {**base, "varsynctimeout": "210", "varsyncusername-0": "gooduser"})
        assert helpers.config_get(vm, _row_path(0, "varsyncusername")) == "gooduser", "valid username not persisted"
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "210", "valid control timeout not persisted"

        # REJECT: a space is an invalid username character -> input error -> no write.
        _post_sync(webui, {**base, "varsynctimeout": "1357", "varsyncusername-0": "bad user"})
        assert helpers.config_get(vm, _row_path(0, "varsyncusername")) == "gooduser", (
            "invalid username altered config.xml (write_config should be gated on no input errors)"
        )
        assert helpers.config_get(vm, CFG_SYNC_TIMEOUT) == "210", (
            "invalid-username POST persisted a scalar change despite the validation error"
        )
    finally:
        _seed_sync(vm)


# --------------------------------------------------------------------------- #
# Save gate -- a user holding only the pfBlockerNG privilege may view, not save.
# --------------------------------------------------------------------------- #

SYNC_SAVE_REFUSED = "Saving the Sync settings requires the System: High Availability Sync privilege."
# The notice a refused viewer sees on a plain GET names the privilege an administrator grants to recover.
# The label is core's own (priv.defs.inc), pinned against the box in test_sync_save_notice_names_core_privilege_label.
SYNC_SAVE_NOTICE = "WebCfg - System: High Availability Sync"


def _scoped_webui(deployed_vm: helpers.SmokeVM, webgui_protocol: str, username: str, password: str) -> WebUI:
    """A logged-in session for a user created by :func:`_create_scoped_user`."""
    https = webgui_protocol == "https"
    session = WebUI(
        host=deployed_vm.host,
        port=deployed_vm.web_port,
        username=username,
        password=password,
        scheme="https" if https else "http",
        verify=not https,
    )
    session.login()
    return session


def test_sync_save_notice_names_core_privilege_label(smoke_vm: helpers.SmokeVM) -> None:
    """The label the Sync page tells an administrator to grant is the one core's User Manager lists.

    The page's notice and :data:`SYNC_SAVE_NOTICE` are literals, so a page-only assertion would pass
    whatever they said. This reads ``page-system-hasync``'s name from the box's own ``priv.defs.inc``.
    """
    open_, close = "<<<PRIVOPEN>>>", "<<<PRIVCLOSE>>>"
    snippet = (
        "global $priv_list; require_once('priv.defs.inc'); "
        f"echo '{open_}' . ($priv_list['page-system-hasync']['name'] ?? 'ABSENT') . '{close}';"
    )
    result = helpers.php_eval(smoke_vm, snippet)
    out = result.stdout
    start, end = out.find(open_), out.find(close)
    assert result.returncode == 0 and start != -1 and end != -1, f"no delimited label in pfSsh.php output: {out!r}"
    label = out[start + len(open_) : end]
    assert label == SYNC_SAVE_NOTICE, (
        f"core's label for page-system-hasync is {label!r}, the page names {SYNC_SAVE_NOTICE!r}"
    )


def test_sync_save_needs_the_ha_sync_privilege(
    smoke_vm: helpers.SmokeVM,
    deployed_vm: helpers.SmokeVM,
    webgui_protocol: str,
    webui: WebUI,
) -> None:
    """Only a user who also holds core's HA Sync privilege can repoint a target.

    Given an administrator's stored target:

    * no render carries the stored password: the administrator's page has the empty password
      field, and a webConfigurator user holding only ``page-firewall-pfblockerng`` opens the Sync
      page and the stored password is not in it; that user's Save repointing the target at another host
      with scope ``all`` is refused with the page's input error, and config.xml keeps the
      administrator's row and scope, and the page shows a notice naming the "WebCfg - System: High Availability Sync"
      privilege to grant (an administrator's render carries no such notice);
    * a user who also holds ``page-system-hasync`` makes the same Save, and it is stored, so the
      gate matches core's real privilege pattern rather than locking delegated users out.
    """
    vm = smoke_vm
    secret = f"pfb{uuid.uuid4().hex}"
    stored_host = helpers.unique_domain("syncpeer").split(".")[0] + ".example-sync.com"
    other_host = helpers.unique_domain("syncother").split(".")[0] + ".example-sync.com"
    users = {name: uuid.uuid4().hex for name in (f"pfbop{uuid.uuid4().hex[:10]}", f"pfbha{uuid.uuid4().hex[:10]}")}
    page_only, with_hasync = users
    orig_nextuid = helpers.config_get(vm, "system/nextuid")
    created: list[str] = []
    repoint = {
        "varsynconchanges": "manual",
        "varsynctimeout": "150",
        "syncscope": "all",
        "varsyncprotocol-0": "https",
        "varsyncipaddress-0": other_host,
        "varsyncport-0": "443",
        "varsyncusername-0": "syncer",
        "varsyncpassword-0": secret,
        "varsyncdestinenable-0": "on",
    }
    _seed_sync(vm)
    try:
        _seed_row(
            vm,
            0,
            {
                "varsyncprotocol": "https",
                "varsyncipaddress": stored_host,
                "varsyncport": "443",
                "varsyncusername": "syncer",
                "varsyncpassword": secret,
                "varsyncdestinenable": "on",
            },
        )
        # The administrator's render has the target's password field, and not the stored password.
        admin_page = webui.get(SYNC_PAGE).text
        assert "varsyncpassword-0" in admin_page, "setup: the admin render lacks the target's password field"
        assert secret not in admin_page, "the admin render must not carry the stored target password"
        assert SYNC_SAVE_NOTICE not in admin_page, "the admin render must not carry the save-privilege notice"

        # Recorded before the call: a half-made user (config written, OS account not) is still removed.
        created.append(page_only)
        _create_scoped_user(vm, page_only, users[page_only])
        scoped = _scoped_webui(deployed_vm, webgui_protocol, page_only, users[page_only])

        page = scoped.get(SYNC_PAGE)
        assert page.status_code == 200, f"scoped operator GET {SYNC_PAGE} -> HTTP {page.status_code}"
        assert stored_host in page.text, "the scoped operator's render must still list the stored target"
        assert secret not in page.text, "the scoped operator's render must not carry the stored target password"
        assert SYNC_SAVE_NOTICE in page.text, "the scoped operator's render must name the privilege that lets them save"

        body = _post_sync(scoped, repoint)
        assert SYNC_SAVE_REFUSED in body, "the refused save must show the privilege input error"
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == stored_host, (
            f"the scoped operator's save repointed the target: "
            f"{helpers.config_get(vm, _row_path(0, 'varsyncipaddress'))!r} (expected {stored_host!r})"
        )
        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == "policy", (
            f"the scoped operator's save changed the scope: {helpers.config_get(vm, CFG_SYNC_SCOPE)!r}"
        )
        assert helpers.config_get(vm, _row_path(0, "varsyncpassword")) == secret, "the stored password changed"

        created.append(with_hasync)
        _create_scoped_user(vm, with_hasync, users[with_hasync], extra_privs=("page-system-hasync",))
        allowed = _scoped_webui(deployed_vm, webgui_protocol, with_hasync, users[with_hasync])

        assert SYNC_SAVE_NOTICE not in allowed.get(SYNC_PAGE).text, (
            "a user holding the HA Sync privilege gets no notice"
        )
        body = _post_sync(allowed, repoint)
        assert SYNC_SAVE_REFUSED not in body, "a user holding the HA Sync privilege must be able to save"
        assert helpers.config_get(vm, _row_path(0, "varsyncipaddress")) == other_host, (
            f"the HA Sync user's save did not store the target: "
            f"{helpers.config_get(vm, _row_path(0, 'varsyncipaddress'))!r} (expected {other_host!r})"
        )
        assert helpers.config_get(vm, CFG_SYNC_SCOPE) == "all", (
            f"the HA Sync user's save did not store the scope: {helpers.config_get(vm, CFG_SYNC_SCOPE)!r}"
        )
    finally:
        _seed_sync(vm)
        for name in reversed(created):
            _delete_scoped_user(vm, name, orig_nextuid)
