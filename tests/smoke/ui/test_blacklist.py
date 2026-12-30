"""Tier-B functional flows for the DNSBL Category / blacklist page (ADR-14 Phase 3).

Marker ``ui_e2e`` -- daily / on-demand, NOT in the default run nor the PR gate
(the whole ``tests/smoke`` tree is ``--ignore``d in the default
``python -m pytest``; this tier is run with
``pytest tests/smoke -m ui_e2e --override-ini="addopts="``).

Page under test: ``pfblockerng_blacklist.php`` -- the squidguard-style "blacklist
provider" categories page. Its config root is the BARE node
``installedpackages/pfblockerngblacklist`` (NO ``/config/0`` array), holding the
scalar selects (``blacklist_enable`` / ``blacklist_lang`` / ``blacklist_selected``
/ ``blacklist_freq`` / ``blacklist_logging``) and the per-provider ``item`` list
(one entry per ``*_global_usage`` provider: ``{xml, title, feed, size, selected,
...}``). The smoke image ships exactly ONE live provider, ``ut1`` (XML ``ut1``,
TITLE ``UT1``, NO ``REG:`` line -> no subscription, so no username/password
fields); ``shallalist`` is unconditionally dropped by the page (inc note
"Temporarily Discontinue Shallalist"). So ``item/0`` is always ut1's entry and
its categories (``adult``, ``publicite``, ...) are the validated selection set.

As with the sibling Tier-B suites the oracle is the box's EFFECTIVE state --
``config.xml`` read via :func:`tests.smoke.helpers.config_get` (or, for the
``item`` list, a faithful PHP read that walks ``item`` exactly as the page's own
``foreach`` does, immune to single-element list-collapse) -- NEVER the HTTP
response body. Every flow is a TRUE transition test (CLAUDE.md): it asserts the
ORIGINAL value, drives the POST, asserts the NEW value, then restores in a
``finally`` so a mid-test failure cannot poison the session-scoped VM, and a
green proves the POST CAUSED the change rather than the end-state holding already.

Two POST mechanics are needed, and the page forces the choice (Batch-2 lesson:
the form-scrape ``webui.post`` cannot faithfully reproduce a browser's multi-value
same-name POST, and here it would also collide with the ``blacklist_selected``
multi-select and re-check whatever category boxes the form currently renders):

* the SAVE-button path (``isset($_POST['save'])`` -> the full validate/persist
  block, lines 178-296) -- driven with a FULLY-CONTROLLED direct
  ``session.post`` payload (GET for the ``__csrf_magic`` token, then
  ``webui.session.post`` with every required field enumerated), so the test owns
  the exact field set and no scraped checkbox/multi-select sneaks in. This mirrors
  the direct-post pattern the alerts/AJAX flows use for ``act=`` handlers.
* the ENABLE/LANG AUTO-SUBMIT path -- the page's JS ``$('form').submit()`` on a
  ``blacklist_enable`` / ``blacklist_lang`` change fires a POST WITHOUT the Save
  button, and the handler writes those two scalars on ``isset($_POST[field])``
  alone (lines 160-176) then ``write_config()`` at line 288 (``$config_mod &&
  !$input_errors``) -- a config-mod path with NO ``save``. ``webui.post`` always
  appends ``save=save`` so it cannot reproduce that arm; the direct payload OMITS
  ``save`` to exercise it.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, input_errors_block
from .webui import extract_csrf_token, looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    import requests

    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

# Page + config roots (bare node -- NO /config/0).
BLACKLIST_PAGE = "/pfblockerng/pfblockerng_blacklist.php"
CFG_ROOT = "installedpackages/pfblockerngblacklist"
CFG_ENABLE = f"{CFG_ROOT}/blacklist_enable"
CFG_LANG = f"{CFG_ROOT}/blacklist_lang"
CFG_LOGGING = f"{CFG_ROOT}/blacklist_logging"
CFG_SELECTED = f"{CFG_ROOT}/blacklist_selected"

# The single live provider on the smoke image (ut1_global_usage). shallalist is
# dropped by the page, and ut1 has no REG: line -> no username/password fields.
PROVIDER_XML = "ut1"
# A valid ut1 category token (NAME: adult) and a token that is NOT a ut1 category.
# 'adult' is a real category (it is also a "large" category that triggers the
# page's savemsg redirect AFTER write_config -- the config still persists first).
VALID_CATEGORY = "adult"
BOGUS_CATEGORY = "definitely-not-a-ut1-category"

# Generous POST timeout: the blacklist save only write_config()s (no reload, no
# feed download -- feeds fetch on Force Update/CRON only), but match the sibling
# suites' headroom so a slow round-trip never trips pytest-timeout spuriously.
SAVE_TIMEOUT = 120.0


def _csrf_token(webui: WebUI) -> str:
    """GET the blacklist page and return its freshly-injected ``__csrf_magic`` token.

    The csrf-magic output filter rewrites the token per render, so it MUST be
    re-extracted from a current GET (never cached). Raises via
    :func:`extract_csrf_token` if the page did not render the token (e.g. the
    session lapsed and the login form came back instead).
    """
    resp = webui.get(BLACKLIST_PAGE)
    assert not looks_like_login_page(resp.text), "GET blacklist page returned the login form (session lost)"
    return extract_csrf_token(resp.text)


def _config_path_exists(vm: helpers.SmokeVM, path: str) -> bool:
    """Return whether a scalar config path exists, distinguishing missing from empty."""
    return (
        helpers._php_read_scalar(
            vm,
            "",
            f"config_get_path({helpers._php_str(path)}, null) === null ? '0' : '1'",
        )
        == "1"
    )


def _restore_scalar(vm: helpers.SmokeVM, path: str, value: str, existed: bool) -> None:
    operation = (
        f"config_set_path({helpers._php_str(path)}, {helpers._php_str(value)});"
        if existed
        else f"config_del_path({helpers._php_str(path)});"
    )
    result = helpers.php_eval(
        vm,
        f"{operation}\nwrite_config('pfBlockerNG smoke: restore blacklist scalar');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, (
        f"failed to restore {path!r}: stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert helpers.config_get(vm, path) == value, f"failed to restore {path!r} value"
    assert _config_path_exists(vm, path) is existed, f"failed to restore {path!r} presence"


def _direct_post(webui: WebUI, data: dict[str, str], *, timeout: float = SAVE_TIMEOUT) -> requests.Response:
    """POST a FULLY-CONTROLLED payload to the blacklist page (token added here).

    Bypasses the form-scrape ``webui.post`` so the caller owns the EXACT field set
    -- no scraped multi-select / checkbox can perturb a field the test is not
    asserting. The ``__csrf_magic`` token is fetched from a current GET and
    prepended; the caller supplies everything else (``save`` is included only when
    the SAVE path is wanted -- the auto-submit path omits it deliberately). The
    response body is NOT the oracle: callers re-read config.xml. It is returned for the
    cases that also pin how a refused save is answered.
    """
    token = _csrf_token(webui)
    payload = {"__csrf_magic": token, **data}
    resp = webui.session.post(
        webui.url(BLACKLIST_PAGE),
        data=payload,
        verify=webui._verify,
        timeout=timeout,
        allow_redirects=True,
    )
    assert not looks_like_login_page(resp.text), "blacklist POST returned the login form (session lost)"
    return resp


def _save_payload(**fields: str) -> dict[str, str]:
    """A minimal SAVE-path payload: the five scalar selects + ``save`` + overrides.

    The save handler writes ``blacklist_selected`` on the ELSE arm when the field
    is ABSENT (line 212 -> stores ''), so it must always be present to avoid an
    accidental clear; the other scalars are written only on ``isset`` and a sane
    value keeps the select-validator (lines 187-194) from coercing them. Callers
    add the per-provider ``blacklist_<xml>[]`` category field (or omit it to clear
    that provider's selection). Defaults keep a quiet, valid baseline; pass
    keyword overrides to change a specific field.
    """
    base = {
        "blacklist_enable": "Disable",
        "blacklist_lang": "EN",
        "blacklist_selected": PROVIDER_XML,
        "blacklist_freq": "Never",
        "blacklist_logging": "enabled",
        "save": "save",
    }
    base.update(fields)
    return base


def _provider_selected(vm: helpers.SmokeVM, xml: str = PROVIDER_XML) -> str:
    """The ``selected`` category CSV stored for provider ``xml``, read the inc's way.

    Walks ``installedpackages/pfblockerngblacklist/item`` exactly as the page and
    ``pfblockerng.inc`` do (``foreach ($item) if ($item['xml'] == $xml)``), so the
    oracle is immune to whether a single-element ``item`` list serialised as a
    1-element list or collapsed to a bare assoc -- either way the matching entry's
    ``selected`` is returned. '' when no entry matches / none is stored.
    """
    pre = (
        f"$items = config_get_path({helpers._php_str(CFG_ROOT + '/item')}, array());\n"
        "if (isset($items['xml'])) { $items = array($items); }\n"  # tolerate single-assoc collapse
        "$out = '';\n"
        "foreach ($items as $it) {\n"
        f"  if (($it['xml'] ?? '') === {helpers._php_str(xml)}) {{ $out = (string) ($it['selected'] ?? ''); break; }}\n"
        "}"
    )
    return helpers._php_read_scalar(vm, pre, "$out")


# --------------------------------------------------------------------------- #
# 1) Settings select toggle -- blacklist_logging (enabled <-> disabled).
#    A pure write_config() select on the SAVE path; branch coverage drives BOTH
#    values and the transition proves each POST caused the change. Driven with a
#    controlled payload so the scrape can't disturb blacklist_selected / item.
# --------------------------------------------------------------------------- #


def test_blacklist_logging_select_toggles_both_ways(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """``blacklist_logging`` stores 'enabled' and 'disabled' -- both save-path arms.

    Options include ``enabled`` and ``disabled``. A valid key is stored verbatim.
    True transition: assert the original, flip to the OTHER value (assert), flip
    back (assert), restore the exact original.
    """
    vm = smoke_vm
    existed = _config_path_exists(vm, CFG_LOGGING)
    original = helpers.config_get(vm, CFG_LOGGING)
    assert original in ("", "default", "enabled", "disabled"), f"unexpected blacklist_logging baseline {original!r}"
    # Flip between the two stored tokens this test owns; any other original (absent,
    # 'default') starts from 'enabled'. The exact original is restored in `finally`.
    baseline = original if original in ("enabled", "disabled") else "enabled"
    other = "disabled" if baseline == "enabled" else "enabled"
    try:
        # Flip to the other value.
        _direct_post(webui, _save_payload(blacklist_logging=other))
        assert helpers.config_get(vm, CFG_LOGGING) == other, f"blacklist_logging did not flip to {other!r}"
        # Flip back.
        _direct_post(webui, _save_payload(blacklist_logging=baseline))
        assert helpers.config_get(vm, CFG_LOGGING) == baseline, f"blacklist_logging did not return to {baseline!r}"
    finally:
        _restore_scalar(vm, CFG_LOGGING, original, existed)


def test_blacklist_logging_select_coerces_bogus_to_default(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A bogus ``blacklist_logging`` value is coerced to a valid token, never stored raw.

    Select-validator: a value that is not a key of ``$options_blacklist_logging`` is
    replaced with the field default. Issue #3539 makes that default 'default' (new
    configs inherit the global mechanism). SOFT coerce, NOT an abort: config holds
    a valid token, not the bogus one.

    Transition: drive a valid 'disabled' (assert), THEN a bogus value (assert it left
    'disabled' and is a valid token) -- so the green proves the bogus POST was coerced.
    """
    vm = smoke_vm
    existed = _config_path_exists(vm, CFG_LOGGING)
    original = helpers.config_get(vm, CFG_LOGGING)
    try:
        # VALID 'disabled' first so the coercion target is a real change.
        _direct_post(webui, _save_payload(blacklist_logging="disabled"))
        assert helpers.config_get(vm, CFG_LOGGING) == "disabled", "valid 'disabled' did not persist"
        # BOGUS -> coerced to the field default (save still succeeds).
        _direct_post(webui, _save_payload(blacklist_logging="bogus_value"))
        got = helpers.config_get(vm, CFG_LOGGING)
        assert got == "default", f"bogus blacklist_logging should coerce to the field default 'default', got {got!r}"
    finally:
        _restore_scalar(vm, CFG_LOGGING, original, existed)


# --------------------------------------------------------------------------- #
# 2) Per-provider category save -- enable a ut1 category, then clear it.
#    The save builds item[] (one entry per provider) and stores the selected CSV.
#    VALID category -> stored; clearing (omit the provider field) -> ''.
# --------------------------------------------------------------------------- #


def test_blacklist_provider_category_enable_and_clear(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Enabling a valid ut1 category stores it in ``item``; clearing stores ''.

    The Form_Checkbox name is ``blacklist_ut1[]`` -> PHP parses it as the array
    ``$_POST['blacklist_ut1']``. With one value it validates (line 238 is_array
    arm), and ``$list['selected'] = implode(',', (array)...)`` stores 'adult' on
    ``item``'s ut1 entry. Clearing OMITS the ``blacklist_ut1[]`` field entirely (a
    browser sends nothing for an unchecked box) -> ``$_POST['blacklist_ut1']``
    unset -> selected ''. (Posting an EMPTY value would instead make is_array
    ``['']`` validate '' -> a bogus-selection input_error that aborts the save, so
    the clear MUST omit the field, which the controlled payload does.)

    True transition: establish a known clear baseline, assert selected is '', POST
    'adult' (assert 'adult'), POST the clear (assert '' again).
    """
    vm = smoke_vm
    cat_field = f"blacklist_{PROVIDER_XML}[]"
    original = _provider_selected(vm)
    try:
        # BEFORE: drive to a known clear state (no category for ut1) and assert ''.
        _direct_post(webui, _save_payload())  # no blacklist_ut1[] -> selection cleared
        assert _provider_selected(vm) == "", "ut1 selection should be empty after the clearing baseline POST"
        # ENABLE a valid category -> stored on item.
        _direct_post(webui, _save_payload(**{cat_field: VALID_CATEGORY}))
        got = _provider_selected(vm)
        assert got == VALID_CATEGORY, f"ut1 selection should be {VALID_CATEGORY!r} after enabling it, got {got!r}"
        # CLEAR again (omit the field) -> back to ''.
        _direct_post(webui, _save_payload())
        assert _provider_selected(vm) == "", "ut1 selection should be empty again after the clearing POST"
    finally:
        # Restore the original selection (CSV). An empty original clears it; a
        # non-empty original re-sends each token under the array field.
        if original:
            _direct_post(webui, _save_payload(**{cat_field: original}))
        else:
            _direct_post(webui, _save_payload())


# --------------------------------------------------------------------------- #
# 3) Category validation reject -- a bogus category aborts the WHOLE save.
#    The save is all-or-nothing: a category not in the provider's CATEGORIES set
#    appends to $input_errors -> the `if ($config_mod && !isset($input_errors))`
#    guard skips write_config -> config UNCHANGED (the bad POST does not persist).
# --------------------------------------------------------------------------- #


def test_blacklist_bogus_category_rejected_config_unchanged(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A bogus ut1 category triggers an input_error -> the whole save aborts (config unchanged).

    ``$validate_categories = array_flip($blacklist_types['ut1']['CATEGORIES'])`` is
    the valid set. A submitted token absent from it -> ``$input_errors[]`` (line
    242/249) -> the trailing ``if ($config_mod && !isset($input_errors))`` (line
    288) is false -> NO write_config -> ``item`` keeps its prior value. So the
    reject oracle is "selected == the pre-POST value", NOT the bogus token and NOT
    cleared.

    Transition with a real before-state: first store a VALID category ('adult')
    and assert it; THEN POST the bogus category and assert ``item`` still holds
    'adult' (the bogus POST changed nothing).
    """
    vm = smoke_vm
    cat_field = f"blacklist_{PROVIDER_XML}[]"
    original = _provider_selected(vm)
    try:
        # Seed a known-good selection so "unchanged" is observable (not just '').
        _direct_post(webui, _save_payload(**{cat_field: VALID_CATEGORY}))
        seeded = _provider_selected(vm)
        assert seeded == VALID_CATEGORY, f"failed to seed a valid ut1 category, got {seeded!r}"
        # REJECT: a bogus category aborts the whole save -> item UNCHANGED.
        _direct_post(webui, _save_payload(**{cat_field: BOGUS_CATEGORY}))
        got = _provider_selected(vm)
        assert got == VALID_CATEGORY, (
            f"bogus category must abort the save and leave ut1 selection unchanged at {VALID_CATEGORY!r}, got {got!r}"
        )
    finally:
        if original:
            _direct_post(webui, _save_payload(**{cat_field: original}))
        else:
            _direct_post(webui, _save_payload())


def test_blacklist_malformed_post_is_an_input_error_and_saves_nothing(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """A list posted for a single select, or a list inside a list, is an input error that names the field.

    Transition: a valid Save is stored first; a second Save with malformed values answers with one
    error per field, logs no PHP error and leaves the stored values in place.
    """
    vm = smoke_vm
    cat_field = f"blacklist_{PROVIDER_XML}"
    paths = (CFG_ENABLE, CFG_LANG, CFG_SELECTED)
    originals = {path: (helpers.config_get(vm, path), _config_path_exists(vm, path)) for path in paths}
    selection = _provider_selected(vm)
    try:
        _direct_post(webui, _save_payload(blacklist_lang="DE", **{f"{cat_field}[]": VALID_CATEGORY}))
        stored = {path: helpers.config_get(vm, path) for path in paths}
        assert stored == {CFG_ENABLE: "Disable", CFG_LANG: "DE", CFG_SELECTED: PROVIDER_XML}, f"before: {stored!r}"
        assert _provider_selected(vm) == VALID_CATEGORY, "before: the valid category was not stored"
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()
        payload = _save_payload(
            **{
                "blacklist_enable[]": "Enable",
                "blacklist_lang[]": "FR",
                "blacklist_selected[0][]": PROVIDER_XML,
                f"{cat_field}[0][]": VALID_CATEGORY,
            }
        )
        for field in ("blacklist_enable", "blacklist_lang", "blacklist_selected"):
            del payload[field]
        resp = _direct_post(webui, payload)
        assert resp.status_code == 200, f"the save answered HTTP {resp.status_code}"
        errors = input_errors_block(resp.text) or ""
        for field in ("blacklist_enable", "blacklist_lang", "blacklist_selected", cat_field):
            assert f"the {field} selection is invalid" in errors, f"{field} is not named in {errors!r}"
        guard.assert_no_growth()
        after = {path: helpers.config_get(vm, path) for path in paths}
        assert after == stored, f"a refused save changed the selects from {stored!r} to {after!r}"
        got = _provider_selected(vm)
        assert got == VALID_CATEGORY, f"a refused save changed the ut1 selection to {got!r}"
    finally:
        _direct_post(webui, _save_payload(**({f"{cat_field}[]": selection} if selection else {})))
        for path, (value, existed) in originals.items():
            _restore_scalar(vm, path, value, existed)


def test_blacklist_single_category_posted_without_a_list_is_stored(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """One category sent as ``blacklist_ut1=adult`` is stored like the same category sent as a list."""
    vm = smoke_vm
    original = _provider_selected(vm)
    try:
        _direct_post(webui, _save_payload())
        assert _provider_selected(vm) == "", "precondition: the ut1 selection is not empty"
        resp = _direct_post(webui, _save_payload(**{f"blacklist_{PROVIDER_XML}": VALID_CATEGORY}))
        assert resp.status_code == 200, f"the save answered HTTP {resp.status_code}"
        got = _provider_selected(vm)
        assert got == VALID_CATEGORY, f"expected {VALID_CATEGORY!r}, got {got!r}"
    finally:
        _direct_post(webui, _save_payload(**({f"blacklist_{PROVIDER_XML}[]": original} if original else {})))


def test_blacklist_password_is_trimmed_or_refused(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a provider's password with a tab after it, in both fields, a Save stores it without the tab;
    with a tab inside it, the Save is an input error and the stored password stays (issue #6298).

    ut1 shows no password fields, but the page saves a posted password for any provider.
    """
    vm = smoke_vm
    field = f"blacklist_{PROVIDER_XML}_password"
    selection = _provider_selected(vm)

    def stored() -> str:
        pre = (
            f"$items = config_get_path({helpers._php_str(CFG_ROOT + '/item')}, array());\n"
            "if (isset($items['xml'])) { $items = array($items); }\n"
            f"$out = (string) (array_column($items, 'password', 'xml')[{helpers._php_str(PROVIDER_XML)}] ?? '');"
        )
        return helpers._php_read_scalar(vm, pre, "$out")

    try:
        assert stored() == "", "ut1 has a stored password already"
        _direct_post(webui, _save_payload(**{field: "sm0ke pass\t", f"{field}_confirm": "sm0ke pass\t"}))
        assert stored() == "sm0ke pass"
        resp = _direct_post(webui, _save_payload(**{field: "sm0ke\tpass", f"{field}_confirm": "sm0ke\tpass"}))
        assert "The password contains a control character" in (input_errors_block(resp.text) or "")
        assert stored() == "sm0ke pass", "a refused password changed config.xml"
    finally:
        # A Save without a password removes it.
        _direct_post(webui, _save_payload(**({f"blacklist_{PROVIDER_XML}[]": selection} if selection else {})))


def test_blacklist_login_survives_an_ordinary_save(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a provider with a login, a user name and a password with ``&`` are stored as typed (issue #6302).

    A Save of the form as it then shows keeps both. A user name with a tab inside is an input error that
    leaves them, and the form keeps the typed frequency.
    """
    vm = smoke_vm
    usage = "/usr/local/pkg/pfblockerng/smokelogin_global_usage"
    original = helpers._php_read_scalar(
        vm, "", f"base64_encode(serialize(config_get_path({helpers._php_str(CFG_ROOT)})))"
    )

    def stored() -> str:
        pre = (
            f"$rows = array_column(config_get_path({helpers._php_str(CFG_ROOT + '/item')}, array()), NULL, 'xml');\n"
            "$row = $rows['smokelogin'] ?? array();"
        )
        return helpers._php_read_scalar(vm, pre, "($row['username'] ?? '') . '|' . ($row['password'] ?? '')")

    provider = (
        "XML: smokelogin\nTITLE: Smoke\nDESCR: Smoke\nFEED: https://192.0.2.1/x.tgz\nSIZE: 1\nWEBSITE: https://192.0.2.1/\n"
        "LICENSE: https://192.0.2.1/\nREG: yes\nNAME:\tcars\n"
    )
    encoded = base64.b64encode(provider.encode()).decode()
    try:
        written = helpers._php_read_scalar(
            vm, "", f"file_put_contents({helpers._php_str(usage)}, base64_decode('{encoded}'))"
        )
        assert written == str(len(provider)), f"the provider file was not written: {written!r}"
        page = webui.get(BLACKLIST_PAGE).text
        assert "blacklist_smokelogin_password" in page, "the page does not show the provider's login"
        login = {
            "blacklist_smokelogin_username": "a&b",
            "blacklist_smokelogin_password": "c&d",
            "blacklist_smokelogin_password_confirm": "c&d",
        }
        # The REG line comes before the categories, which are valid all the same (issue #6347).
        resp = _direct_post(webui, _save_payload(**login, **{"blacklist_smokelogin[]": "cars"}))
        assert input_errors_block(resp.text) is None
        assert stored() == "a&b|c&d"
        shown = scrape_form_fields(webui.get(BLACKLIST_PAGE).text)
        login = {field: shown[field] for field in login}
        assert "c&d" not in login.values(), "the page shows the stored password"
        _direct_post(webui, _save_payload(blacklist_freq="Weekly", **login))
        assert stored() == "a&b|c&d", "a save of another setting changed the login"
        resp = _direct_post(
            webui, _save_payload(blacklist_freq="EveryDay", **{**login, "blacklist_smokelogin_username": "a\tb"})
        )
        assert "The user name contains a control character" in (input_errors_block(resp.text) or "")
        assert scrape_form_fields(resp.text).get("blacklist_freq") == "EveryDay", (
            "the refused save dropped the typed frequency"
        )
        assert stored() == "a&b|c&d", "a refused save changed the login"
    finally:
        vm.ssh(f"/bin/rm -f {usage}")
        result = helpers.php_eval(
            vm,
            f"$old = unserialize(base64_decode({helpers._php_str(original)}));\n"
            f"$path = {helpers._php_str(CFG_ROOT)};\n"
            "$old === NULL ? config_del_path($path) : config_set_path($path, $old);\n"
            "write_config('pfBlockerNG smoke: restore DNSBL Category');\necho 'OK';",
        )
        assert result.returncode == 0 and "OK" in result.stdout, (
            f"failed to restore: {result.stdout!r} {result.stderr!r}"
        )


# --------------------------------------------------------------------------- #
# 4) enable / lang auto-submit path without the Save button.
# --------------------------------------------------------------------------- #


def test_blacklist_enable_autosubmit_persists_without_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Auto-submit persists both enable values and coerces an unknown value to ``Disable``."""
    vm = smoke_vm
    original_present = _config_path_exists(vm, CFG_ENABLE)
    original = helpers.config_get(vm, CFG_ENABLE)
    try:
        assert original in ("", "Disable", "Enable"), f"unexpected blacklist_enable baseline {original!r}"
        # AUTO-SUBMIT 'Enable' (NO save in the payload) -> persists 'Enable'.
        _direct_post(webui, {"blacklist_enable": "Enable"})
        got_enable = helpers.config_get(vm, CFG_ENABLE)
        assert got_enable == "Enable", f"blacklist_enable did not persist 'Enable' (no-save path), got {got_enable!r}"
        # AUTO-SUBMIT 'Disable' -> persists 'Disable'.
        _direct_post(webui, {"blacklist_enable": "Disable"})
        assert helpers.config_get(vm, CFG_ENABLE) == "Disable", "blacklist_enable did not return to 'Disable'"
        # BOGUS value -> coerced to 'Disable' (line 161-162), still written.
        _direct_post(webui, {"blacklist_enable": "Bogus"})
        got = helpers.config_get(vm, CFG_ENABLE)
        assert got == "Disable", f"bogus blacklist_enable should coerce to 'Disable', got {got!r}"
    finally:
        _restore_scalar(vm, CFG_ENABLE, original, original_present)


def test_blacklist_lang_autosubmit_persists_without_save(
    webui: WebUI,
    smoke_vm: helpers.SmokeVM,
) -> None:
    """Auto-submit persists a valid language and coerces an unknown value to ``EN``."""
    vm = smoke_vm
    original_present = _config_path_exists(vm, CFG_LANG)
    original = helpers.config_get(vm, CFG_LANG)
    alternate = "FR" if original == "DE" else "DE"
    try:
        assert original in ("", "EN", "DE", "FR", "IT", "NL", "PT", "ES", "RU"), (
            f"unexpected blacklist_lang baseline {original!r}"
        )
        _direct_post(webui, {"blacklist_lang": alternate})
        assert helpers.config_get(vm, CFG_LANG) == alternate, (
            f"blacklist_lang did not persist {alternate!r} (no-save path)"
        )
        # BOGUS -> coerced to the default 'EN'.
        _direct_post(webui, {"blacklist_lang": "ZZ"})
        got = helpers.config_get(vm, CFG_LANG)
        assert got == "EN", f"bogus blacklist_lang should coerce to default 'EN', got {got!r}"
    finally:
        _restore_scalar(vm, CFG_LANG, original, original_present)
