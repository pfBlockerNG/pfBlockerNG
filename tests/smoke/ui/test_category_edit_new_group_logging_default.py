"""A new DNSBL group takes the global answer and logging, and a group keeps its own choices (issues #3288, #6583).

**Block Response** and **Log blocks** of a new group are ``default``: the global setting counts for as long as the group
has no choice of its own. Manual and catalog creation are both exercised.

A group that an earlier version stored has one cell, ``logging``. How a missing or empty one counts depends on whether
the DNSBL settings have ``global_log_mode``:

* With it, the group had the removed block page (#4053), which is now the null address, logged. A page save stores that.
* Without it, the box is from before #3288 and the group took the global setting, so the page shows ``default``. A GET
  stores nothing. The first save of any DNSBL page converts the settings and every group, and stores the choice that was
  posted after that. Without the conversion, the next GET would show an explicit choice as ``default`` again.
"""

from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed
from .render_oracle import evaluate_render
from .test_category_edit import (
    CFG_DNSBL,
    CFG_IPV4,
    _del_rowid,
    _dnsbl_payload,
    _form,
    _free_rowid,
    _ipv4_payload,
    _post,
    _post_form,
    _stored,
)
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .webui import WebUI

CATEGORY_PAGE = "/pfblockerng/pfblockerng_category_edit.php"
_SETTINGS = "installedpackages/pfblockerngdnsblsettings/config/0"
FORMER_GLOBAL_CFG = f"{_SETTINGS}/global_log"
GLOBAL_BLOCK_CFG = (f"{_SETTINGS}/block_response", f"{_SETTINGS}/block_log")
GLOBAL_LOG_MODE_CFG = f"{_SETTINGS}/global_log_mode"
POST_TIMEOUT = 120.0

# Real, current, shipped catalog entries (core/share/feeds.bundle). A new group for them is named
# "Ads", as their category.
_STEVENBLACK = catalog_feed("dnsbl", "stevenblack_ads")["id"]
_ADD_DNSBL_PAGE = f"{CATEGORY_PAGE}?type=dnsbl&act=add&atype={_STEVENBLACK}"
_EASYLIST = catalog_feed("dnsbl", "easylist")["id"]
_ADD_IPV4_PAGE = f"{CATEGORY_PAGE}?type=ipv4&act=add&atype={catalog_feed('ipv4', 'cins_army')['id']}"

# What a group can choose: each answer with and without logging, the global setting for both, and for one of them alone.
_EXPLICIT_CHOICES = (
    ("default", "default"),
    ("null", "on"),
    ("null", "off"),
    ("nxdomain", "on"),
    ("nxdomain", "off"),
    ("nodata", "on"),
    ("nodata", "off"),
    ("default", "off"),
    ("nodata", "default"),
)


def block_fields(response: str, log: str) -> dict[str, str]:
    """The two settings of a DNSBL group, as its form posts them and the group stores them."""
    return {"block_response": response, "block_log": log}


def selected_block(body: str) -> tuple[str | list[str] | None, str | list[str] | None]:
    """The answer and the logging that the group editor shows as chosen."""
    fields = scrape_form_fields(body)
    return fields.get("block_response"), fields.get("block_log")


def stored_block(vm: helpers.SmokeVM, base: str) -> tuple[str, str]:
    """The answer and the logging stored in the group or the settings at ``base``."""
    return helpers.config_get(vm, f"{base}/block_response"), helpers.config_get(vm, f"{base}/block_log")


def _alias_suffix_for(spelling: str) -> str:
    """A filesystem/aliasname-safe token for a parametrized legacy spelling."""
    return {"absent": "absent", "": "empty", "Enabled": "capital"}[spelling]


@contextlib.contextmanager
def dnsbl_policy(vm: helpers.SmokeVM, *, mode: str, block: tuple[str, str]) -> Iterator[None]:
    """Pin the global mode, answer and logging, as a box of today stores them; restore them after."""
    paths = (GLOBAL_LOG_MODE_CFG, *GLOBAL_BLOCK_CFG)
    states = [helpers.config_get_state(vm, path) for path in paths]
    try:
        for path, value in zip(paths, (mode, *block), strict=True):
            helpers.config_set(vm, path, value)
        yield
    finally:
        for path, state in zip(paths, states, strict=True):
            helpers.config_restore_state(vm, path, state)


@contextlib.contextmanager
def _legacy_no_override_system(vm: helpers.SmokeVM) -> Iterator[None]:
    """Store the global settings as a release before #3288 did without a global mode: ``global_log`` empty, and
    neither the mode nor the settings of today; restore them after."""
    paths = (FORMER_GLOBAL_CFG, GLOBAL_LOG_MODE_CFG, *GLOBAL_BLOCK_CFG)
    states = [helpers.config_get_state(vm, path) for path in paths]
    try:
        for path in paths[1:]:
            helpers.config_restore_state(vm, path, (False, ""))
        helpers.config_set(vm, FORMER_GLOBAL_CFG, "")
        yield
    finally:
        for path, state in zip(paths, states, strict=True):
            helpers.config_restore_state(vm, path, state)


def _seed_raw_legacy_dnsbl_group(vm: helpers.SmokeVM, rowid: int, aliasname: str) -> None:
    """Directly write ONE DNSBL group config node without any
    cell for the answer and the logging -- bypasses the app entirely so seeding
    itself can never trigger the upgrade facade (a real Save would)."""
    row = {
        "aliasname": aliasname,
        "action": "unbound",
        "description": "pfBlockerNG smoke #3288 legacy-system group",
    }
    snippet = (
        f"config_set_path({helpers._php_str(f'{CFG_DNSBL}/{rowid}')}, {helpers._php_kv_array(row)});\n"
        "write_config('pfBlockerNG smoke: seed legacy-system DNSBL group');\n"
        "echo 'OK';"
    )
    result = helpers.php_eval(vm, snippet, timeout=POST_TIMEOUT)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_seed_raw_legacy_dnsbl_group failed: rc={result.returncode} {result.stdout!r}")


@contextlib.contextmanager
def _alias_name_parked(vm: helpers.SmokeVM, cfg_root: str, aliasname: str) -> Iterator[None]:
    """Prevent catalog adds from reusing an existing alias; restore its name afterward."""
    pre = (
        f"$c = config_get_path({helpers._php_str(cfg_root)}, array());\n"
        "$rid = null;\n"
        f"foreach ($c as $k => $row) {{ if (($row['aliasname'] ?? null) === {helpers._php_str(aliasname)}) "
        "{ $rid = $k; break; } }\n"
        "$found = ($rid === null) ? '' : (string) $rid;"
    )
    rid = helpers._php_read_scalar(vm, pre, "$found", timeout=60.0)
    parked_path = f"{cfg_root}/{rid}/aliasname" if rid else None
    try:
        if parked_path is not None:
            helpers.config_set(vm, parked_path, aliasname + "__pfb3288_parked")
        yield
    finally:
        if parked_path is not None:
            helpers.config_set(vm, parked_path, aliasname)


# --------------------------------------------------------------------------- #
# Tier A -- render-smoke: every creation route's NEW-group default
# --------------------------------------------------------------------------- #


@pytest.mark.ui_render
def test_add_new_dnsbl_alias_renders_default_selected(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """A brand-new DNSBL alias via ``act=add`` (the ID of a real catalog
    feed) renders 'Default' selected -- live inheritance of the global
    mechanism, not a concrete value copied in at creation (issue #3288)."""
    with _alias_name_parked(smoke_vm, CFG_DNSBL, "Ads"):
        resp = webui.get(_ADD_DNSBL_PAGE)
        result = evaluate_render(
            _ADD_DNSBL_PAGE, resp.status_code, resp.text, (f"feed|{_STEVENBLACK}", "A new group: Ads")
        )
        assert result.ok, f"Tier-A render oracle failed for act=add: {result.detail}"
        assert selected_block(resp.text) == ("default", "default")


@pytest.mark.ui_render
def test_manual_new_dnsbl_group_renders_default_selected(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The ORDINARY manual creation route -- the category list's plain "Add"
    button, a bare ``type=dnsbl&rowid=<free>`` GET with NO ``act`` at all
    (pfblockerng_category.php's Add link) -- must ALSO default to 'default',
    not just the Feeds-tab catalog shortcuts."""
    rowid = _free_rowid(smoke_vm, CFG_DNSBL)
    resp = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
    result = evaluate_render(CATEGORY_PAGE, resp.status_code, resp.text, ("Entries",))
    assert result.ok, f"Tier-A render oracle failed for the manual new-group route: {result.detail}"
    assert selected_block(resp.text) == ("default", "default")


@pytest.mark.ui_render
def test_add_ipv4_renders_no_logging_select(webui: WebUI) -> None:
    """The 'default' new-group default is confined to DNSBL: an IPv4 add page (same mechanism, different type) must
    render neither select. It offers a new group for the feed's category (issue #6106)."""
    resp = webui.get(_ADD_IPV4_PAGE)
    result = evaluate_render(_ADD_IPV4_PAGE, resp.status_code, resp.text, ("Entries", "A new group: Attackers"))
    assert result.ok, f"Tier-A render oracle failed for the IPv4 add page: {result.detail}"
    assert selected_block(resp.text) == (None, None), "an IPv4 group must never render the DNSBL-only selects"


# --------------------------------------------------------------------------- #
# Tier B -- real POST: create -> persist, gate holds in storage, preservation
# --------------------------------------------------------------------------- #


@pytest.mark.ui_e2e
def test_add_new_dnsbl_alias_full_save_persists_default(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Save the real form's default, rather than injecting the desired mode."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    try:
        with dnsbl_policy(vm, mode="default", block=("null", "on")):
            response = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
            assert response.ok and not looks_like_login_page(response.text), "new-group GET failed"
            response_choice, log_choice = selected_block(response.text)
            assert isinstance(response_choice, str) and isinstance(log_choice, str)
            _post_form(webui, _dnsbl_payload(rowid, "smoke3288add", **block_fields(response_choice, log_choice)))
            assert stored_block(vm, base) == ("default", "default")
            assert not helpers.config_get_state(vm, f"{base}/logging")[0], "the cell of an earlier version came back"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_new_ipv4_group_save_never_writes_a_logging_key(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The gtype gate must hold at the config-storage level, not merely in the
    rendered form: a real IPv4 alias must persist with none of the
    keys -- a check of the rendered page alone cannot see a stray write the IPv4
    page never displays back."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_IPV4)
    base = f"{CFG_IPV4}/{rowid}"
    try:
        _post_form(webui, _ipv4_payload(rowid, "smoke3288ipv4"))
        assert helpers.config_get(vm, f"{base}/aliasname") == "smoke3288ipv4", "the new IPv4 alias did not persist"
        for key in ("logging", "block_response", "block_log"):
            assert not helpers.config_get_state(vm, f"{base}/{key}")[0], f"an IPv4 group must never gain {key}"
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


@pytest.mark.ui_e2e
@pytest.mark.parametrize("choice", _EXPLICIT_CHOICES, ids="-".join)
def test_existing_dnsbl_alias_preserves_explicit_choice_on_get_and_resave(
    webui: WebUI, smoke_vm: helpers.SmokeVM, choice: tuple[str, str]
) -> None:
    """An EXISTING alias's own explicit choices -- including an
    explicit re-selection of 'default' itself -- is untouched by the
    new-group default: create it with `choice`, GET renders it selected, and
    re-saving unchanged still persists exactly `choice`."""
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    try:
        with dnsbl_policy(vm, mode="default", block=("null", "on")):
            name = f"smoke3288{''.join(choice)}"
            _post_form(webui, _dnsbl_payload(rowid, name, **block_fields(*choice)))
            assert stored_block(vm, base) == choice

            reload = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
            assert not looks_like_login_page(reload.text), "reload GET returned the login form"
            assert selected_block(reload.text) == choice, f"explicit choice {choice!r} must render selected on reload"

            _post_form(webui, _dnsbl_payload(rowid, name, **block_fields(*choice)))
            assert stored_block(vm, base) == choice, (
                f"re-saving an existing alias unchanged must preserve its explicit {choice!r} choice"
            )
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
@pytest.mark.parametrize("spelling", ["absent", "", "Enabled"], ids=["absent-key", "empty-string", "capital-Enabled"])
def test_existing_dnsbl_alias_legacy_spelling_renders_and_resaves_as_null_logging(
    webui: WebUI, smoke_vm: helpers.SmokeVM, spelling: str
) -> None:
    """A group whose former ``logging`` is absent, empty or 'Enabled' had the removed block page (#4053).

    The settings have a global mode, so the page shows the null address, logged, and not the ``default`` of a new
    group. An unchanged save stores that in the two cells of today and drops the former one.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    name = f"smoke3288legacy{_alias_suffix_for(spelling)}"
    try:
        with dnsbl_policy(vm, mode="default", block=("nodata", "off")):
            _seed_raw_legacy_dnsbl_group(vm, rowid, name)
            if spelling != "absent":
                helpers.config_set(vm, f"{base}/logging", spelling)

            reload = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
            assert not looks_like_login_page(reload.text), "reload GET returned the login form"
            assert selected_block(reload.text) == ("null", "on"), f"legacy spelling {spelling!r}"

            _post_form(webui, _dnsbl_payload(rowid, name, **block_fields("null", "on")))
            assert stored_block(vm, base) == ("null", "on")
            assert not helpers.config_get_state(vm, f"{base}/logging")[0], "the save must drop the former cell"
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_legacy_group_unchanged_save_migrates_marker_and_persists_default_token(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """A group of a box from before #3288 shows ``default``, and an unchanged save converts the settings and the group.

    1. A group without any choice is stored without going through the pages.
    2. A GET shows ``default`` for both settings and stores nothing.
    3. An unchanged save stores the global mode, answer and logging, and ``default`` for this group.
    4. A later choice is stored as it is.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    aliasname = "smoke3288legacyunchanged"
    with _legacy_no_override_system(vm):
        try:
            _seed_raw_legacy_dnsbl_group(vm, rowid, aliasname)

            # (2) GET is read-only and PROJECTS 'default'.
            group_before = _stored(vm, base)
            mode_before = helpers.config_get_state(vm, GLOBAL_LOG_MODE_CFG)
            reload = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
            assert not looks_like_login_page(reload.text), "reload GET returned the login form"
            assert selected_block(reload.text) == ("default", "default")
            assert _stored(vm, base) == group_before, "a GET must never mutate config"
            assert helpers.config_get_state(vm, GLOBAL_LOG_MODE_CFG) == mode_before, "a GET must never migrate"

            # (3) An UNCHANGED Save runs the facade: marker + grandfather values persist,
            # THEN the submitted 'default' choice lands for THIS group.
            _post_form(webui, _dnsbl_payload(rowid, aliasname, **block_fields("default", "default")))
            assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == "default", (
                "a valid category_edit.php Save on a legacy no-override system must run the "
                "upgrade facade -> Default policy"
            )
            assert stored_block(vm, _SETTINGS) == ("null", "on"), "the save must convert the global setting too"
            assert not helpers.config_get_state(vm, FORMER_GLOBAL_CFG)[0], "the former global cell must go"
            assert stored_block(vm, base) == ("default", "default"), (
                "the facade-then-write ordering must land the submitted 'default' choice for this group"
            )

            # (4) A LATER explicit re-selection stays explicit -- no re-projection on POST.
            _post_form(webui, _dnsbl_payload(rowid, aliasname, **block_fields("nxdomain", "off")))
            assert stored_block(vm, base) == ("nxdomain", "off"), (
                "an explicit re-selection through the current-schema form must persist literally, "
                "never silently coerced back to 'default' by the (by-now-irrelevant) legacy projection"
            )
        finally:
            _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_legacy_group_explicit_save_migrates_marker_and_survives_next_get(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """The first save of a group on a box from before #3288 can be an explicit choice, and it stays one.

    The save converts the settings and every group first and stores the posted choice after that, so the conversion does
    not overwrite it, and a fresh GET still shows it: without the conversion the box would stay one from before #3288,
    where the choice reads as ``default``.
    """
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    base = f"{CFG_DNSBL}/{rowid}"
    aliasname = "smoke3288legacyexplicit"
    with _legacy_no_override_system(vm):
        try:
            _seed_raw_legacy_dnsbl_group(vm, rowid, aliasname)

            # (2) The FIRST save on this still-legacy group is the explicit choice.
            _post_form(webui, _dnsbl_payload(rowid, aliasname, **block_fields("nxdomain", "off")))

            # (3) The facade ran, and the explicit choice was preserved (written AFTER it).
            assert helpers.config_get(vm, GLOBAL_LOG_MODE_CFG) == "default", (
                "an explicit Save on a still-legacy group must ALSO run the upgrade facade -> Default policy "
                "(otherwise the legacy flag never flips and the next GET mis-projects this exact choice)"
            )
            assert stored_block(vm, _SETTINGS) == ("null", "on"), "the save must convert the global setting too"
            assert stored_block(vm, base) == ("nxdomain", "off"), (
                "the group's own explicit choice must survive the facade run -- the facade's "
                "'convert legacy groups to default' rule must not clobber the choice being submitted "
                "in this very request"
            )

            # (4) A FRESH GET still renders the explicit choice -- the marker flip stuck.
            reload = webui.get(CATEGORY_PAGE, params={"type": "dnsbl", "rowid": str(rowid)})
            assert not looks_like_login_page(reload.text), "reload GET returned the login form"
            assert selected_block(reload.text) == ("nxdomain", "off"), "the explicit choice must not read as 'default'"
        finally:
            _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_catalog_feed_append_preserves_existing_group_mode(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Adding a feed to an existing group must not apply the new-group default."""
    vm = smoke_vm
    with _alias_name_parked(vm, CFG_DNSBL, "Ads"), dnsbl_policy(vm, mode="default", block=("null", "on")):
        rowid = _free_rowid(vm, CFG_DNSBL)
        try:
            _post_form(webui, _dnsbl_payload(rowid, "Ads", **block_fields("nxdomain", "on")))
            response = webui.get(_ADD_DNSBL_PAGE)
            assert response.ok and not looks_like_login_page(response.text), "catalog append GET failed"
            fields = scrape_form_fields(response.text)
            assert fields["rowid"] == str(rowid), "catalog add must reuse the existing group"
            assert selected_block(response.text) == ("nxdomain", "on"), "catalog add must keep the group's own choices"
        finally:
            _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_a_catalog_feed_goes_to_the_group_of_its_category_or_to_a_new_one(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """A feed from the Feeds page goes to a group named for its category, or to one that the user chooses (issue #6106).

    Given: no group named Ads
    When:  a feed of the category Ads is added and saved as the form has it, and then a second one
    Then:  the first makes the group Ads, without a loaded name (#3955); the second opens that group beside the first,
           and a new group instead when the user chooses that
    """
    vm = smoke_vm

    def add(feed: str, **into: str) -> dict[str, str | list[str]]:
        found = {"type": "dnsbl", "act": "add", "atype": feed, "category": "cat.dnsbl.ads"}
        return _form(webui, CATEGORY_PAGE, found | into)

    with _alias_name_parked(vm, CFG_DNSBL, "Ads"), dnsbl_policy(vm, mode="default", block=("null", "on")):
        free = _free_rowid(vm, CFG_DNSBL)
        try:
            form = add(_STEVENBLACK)
            new = {name: form[name] for name in ("rowid", "aliasname", "aliasname_loaded", "action")}
            assert new == {"rowid": str(free), "aliasname": "Ads", "aliasname_loaded": "", "action": "unbound"}
            _post(webui, CATEGORY_PAGE, form | {"save": "save"})
            stored = _stored(vm, f"{CFG_DNSBL}/{free}")
            assert stored["aliasname"] == "Ads"
            assert [entry["feed"] for entry in stored["item"]] == [_STEVENBLACK]

            form = add(_EASYLIST)
            assert (form["rowid"], form["aliasname_loaded"]) == (str(free), "Ads")
            entries = [value for name, value in form.items() if name.startswith("entry-")]
            assert entries == [f"feed|{_STEVENBLACK}", f"feed|{_EASYLIST}"]

            other = add(_EASYLIST, into="Ads")
            assert (other["rowid"], other["aliasname_loaded"]) == (str(free), "Ads")
            other = add(_EASYLIST, into="")
            assert (other["rowid"], other["aliasname"], other["aliasname_loaded"]) == (str(free + 1), "Ads_2", "")
        finally:
            _del_rowid(vm, CFG_DNSBL, free)


@pytest.mark.ui_e2e
def test_catalog_feed_add_form_carries_the_existing_groups_name_and_its_save_is_accepted(
    webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """A feed added to an existing group loads that group by its stored name; saving the form as rendered works (#3955).

    Given: a stored group named like the alias of the catalog feed (Ads, for StevenBlack_ADs)
    When:  the act=add page of that feed is rendered and its save is posted with the hidden fields it rendered
    Then:  the form edits that group's row and carries its stored name, and the save is accepted
    """
    vm = smoke_vm
    with _alias_name_parked(vm, CFG_DNSBL, "Ads"), dnsbl_policy(vm, mode="default", block=("null", "on")):
        rowid = _free_rowid(vm, CFG_DNSBL)
        try:
            _post_form(webui, _dnsbl_payload(rowid, "Ads", **block_fields("nxdomain", "on")))
            form = _form(webui, CATEGORY_PAGE, {"type": "dnsbl", "act": "add", "atype": _STEVENBLACK})
            assert form["rowid"] == str(rowid), "before-state: the add form edits the stored group"
            loaded = form["aliasname_loaded"]
            assert loaded == "Ads", f"the add form must carry the stored group's name: {loaded!r}"

            _post(webui, CATEGORY_PAGE, form | {"description": "feed added", "save": "save"})
            stored = _stored(vm, f"{CFG_DNSBL}/{rowid}")
            assert stored["description"] == "feed added"
            assert [entry["feed"] for entry in stored["item"]] == [_STEVENBLACK]
        finally:
            _del_rowid(vm, CFG_DNSBL, rowid)
