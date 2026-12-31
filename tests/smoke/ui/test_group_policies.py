"""Tier-B proof of DNS > User Groups and DNS > Group Policies (issue #1621).

Marker ``ui_e2e``: the pages are driven through their real forms (CSRF round trip) on the smoke VM, whose own
``pfb-core`` checks each save, and config.xml is read back.

* A User, a User Group and a Group Policy are stored, shown, edited and deleted; what is in use is not deleted.
* Policies move up and down; Baseline stays last and has no Delete.
* A refused save stores nothing, shows what was typed, and names the line.
* A User Group takes an alias without members only once that is confirmed.
* A confirmation stays ticked when a save is refused for another reason.
* The values of an entry that another save removed are stored as a new one by the next save.
* A User Group that is gone stays selected in the form of a policy, so that a save cannot drop it unseen.
* A policy whose Schedule is gone says that it does not apply.
* Baseline selects DNSBL groups as a policy does, and exists only with Group Policies.
* A policy with nothing but a Zero Trust mode and an exempt alias is stored and shown; DNS > DNSBL names its mode.
* On the Alerts page, "+" allows a domain for the Group Policy that blocked it, and the trash takes that back.
* A DNS Reply row of a Group Policy has that trash too.
* In a real browser (marker ``ui_browser``), that "+" asks for whom, then which Custom Source of the policy gets it.
* The pickers of Users, Schedules and DNSBL groups select the stored names alone when two names are equal numbers.
"""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from .conftest import mask_page_identity
from .render_oracle import input_errors_block
from .test_alerts import _post_action, _seed_source_group, _source_entries
from .test_alerts_cname_whitelist import CFG_EXTDNS
from .test_alerts_render_verify import DNS_REPLY_LOG, _append, _backup_seeded_files, _restore_seeded_files
from .webui import looks_like_login_page, row_containing, scrape_form_fields, selected_options

if TYPE_CHECKING:
    from pathlib import Path

    from playwright.sync_api import Page

    from ..conftest import _StubDnsServer
    from .webui import WebUI

GROUPS = "/pfblockerng/pfblockerng_user_groups.php"
POLICIES = "/pfblockerng/pfblockerng_group_policies.php"
POLICY = f"{POLICIES}?act=policy"
ALERTS = "/pfblockerng/pfblockerng_alerts.php"
DNSBL_LOG = "/var/log/pfblockerng/core/dnsbl.log"
DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
KEY = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies"
DNSBL_GROUPS = helpers.CFG_DNSBL_GROUPS
SCHEDULES = "schedules/schedule"
ALIASES = "aliases/alias"


def _php(vm: helpers.SmokeVM, code: str) -> None:
    write = "$ok = write_config('pfBlockerNG smoke: issue 1621');"
    result = helpers.php_eval(vm, f"{code}\n{write}\necho $ok === FALSE || $ok === -1 ? 'REFUSED' : 'DONE';")
    assert result.returncode == 0 and "DONE" in result.stdout, f"{result.stdout}\n{result.stderr}"


def stored(vm: helpers.SmokeVM) -> dict[str, Any]:
    """The stored Users, User Groups and Group Policies."""
    encoded = helpers._php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');",
        "base64_encode(json_encode(pfb_core_policy_clients_settings()))",
    )
    document = json.loads(base64.b64decode(encoded))
    assert isinstance(document, dict), document
    return document


@pytest.fixture
def policies_vm(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """The firewall without Users, User Groups and Group Policies, with a Schedule, an alias without members and an
    enabled DNSBL group."""
    paths = (KEY, DNSBL_GROUPS, helpers.CFG_DNSBL_FEEDS, SCHEDULES, ALIASES)
    before = {
        path: helpers._php_read_scalar(
            smoke_vm, "", f"base64_encode(json_encode(config_get_path({helpers._php_str(path)})))"
        )
        for path in paths
    }
    _php(
        smoke_vm,
        f"config_del_path('{KEY}');\n"
        f"config_set_path('{DNSBL_GROUPS}', [['aliasname' => 'Smoke1621', 'action' => 'unbound', 'item' => []]]);\n"
        f"config_set_path('{ALIASES}', [['name' => 'smoke1621', 'type' => 'host', 'address' => '']]);\n"
        f"config_set_path('{SCHEDULES}', [['name' => 'smoke1621', 'descr' => '', "
        "'timerange' => [['position' => '1,2', 'hour' => '8:00-17:00']]]]);",
    )
    try:
        yield smoke_vm
    finally:
        restore = "".join(
            f"$was = json_decode(base64_decode('{value}'), TRUE);\n"
            f"$was === NULL ? config_del_path('{path}') : config_set_path('{path}', $was);\n"
            for path, value in before.items()
        )
        _php(smoke_vm, restore)
        # or Core judges the next save of a DNSBL group by the policies that are gone
        helpers.tell_core_the_settings_changed(smoke_vm)


def _post(webui: WebUI, path: str, fields: dict[str, Any], *refused: str, submit: tuple[str, str] | None = None) -> str:
    response = webui.post(path, fields, submit=submit or ("save", "Save"), timeout=120.0)
    assert response.status_code == 200 and not looks_like_login_page(response.text)
    errors = input_errors_block(response.text) or ""
    if refused:
        assert all(words in errors for words in refused), f"errors: {errors!r}"
    else:
        assert not errors, errors
        assert "It applies with the next Update." in response.text, response.text[:1500]
    return response.text


def _names(vm: helpers.SmokeVM) -> list[str]:
    return [policy["name"] for policy in stored(vm)["policies"]]


@pytest.mark.ui_e2e
def test_a_policy_is_made_from_a_user_up_and_taken_down_again(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=user", {"name": "Alice & Bob", "identifiers": " 192.0.2.7 \n00:11:22:AA:BB:CC"})
    page = _post(
        webui,
        f"{GROUPS}?act=group",
        {"name": "Kids", "users[]": ["Alice & Bob"], "networks": "198.51.100.0/24"},
    )
    listed = page[page.index('id="usergroups"') :]  # the list of Users above names the group too
    assert "User Alice &amp; Bob<br />198.51.100.0/24" in row_containing(listed, "<td>Kids</td>")
    group = stored(vm)["userGroups"][0]["id"]

    page = _post(
        webui,
        POLICY,
        {
            "name": "Evening",
            "userGroups[]": [group],
            "schedule": "smoke1621",
            "dnsblGroups[]": ["Smoke1621"],
            "noAaaa": "off",
            "safeSearch": "off",
            "safeSearchDoh": "on",
            "safeSearchDohList[]": ["dns.google"],
        },
    )
    row = row_containing(page, "<td>Evening")
    assert all(cell in row for cell in ("Enabled", "<td>Kids</td>", "<td>smoke1621</td>")), row
    assert "Does not apply" not in row and "SafeSearch: Off" in row, row
    policy = stored(vm)["policies"][0]
    assert [
        policy[k]
        for k in ("enabled", "schedule", "dnsblGroups", "noAaaa", "safeSearch", "tldAllow", "safeSearchDohList")
    ] == [
        True,
        "smoke1621",
        [{"group": "Smoke1621"}],
        "off",
        "off",
        "fallthrough",
        [{"host": "dns.google"}],
    ]

    edit = f"{POLICY}&id={policy['id']}"
    html = webui.get(edit).text
    assert "add them to a <strong>Custom Source</strong>" in html, "the page says where names of one's own go"
    assert selected_options(html, "dnsblGroups[]") == ["Smoke1621"] and selected_options(html, "userGroups[]") == [
        group
    ]
    _post(webui, edit, {"description": "After dinner"})
    assert stored(vm)["policies"] == [policy | {"description": "After dinner"}], "a save changes only what was changed"

    _post(webui, GROUPS, {"id": "Alice & Bob"}, "Kids", submit=("delete", "users"))
    _post(webui, GROUPS, {"id": group}, "Evening", submit=("delete", "userGroups"))
    _post(webui, POLICIES, {"id": policy["id"]}, submit=("delete", "policies"))
    _post(webui, GROUPS, {"id": group}, submit=("delete", "userGroups"))
    _post(webui, GROUPS, {"id": "Alice & Bob"}, submit=("delete", "users"))
    assert not any(stored(vm).values()), stored(vm)


@pytest.mark.ui_e2e
def test_a_form_opened_before_another_save_is_refused(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    """Given the editor of a User is open while another save changes it, its own save stores nothing and says why. The
    refused form stays on that User, so that a later save does not add a second one (issue #6460)."""
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=user", {"name": "Alice", "identifiers": "198.51.100.7"})
    edit = f"{GROUPS}?act=user&id=Alice"
    opened = scrape_form_fields(webui.get(edit).text)["seen"]
    _post(webui, edit, {"identifiers": "198.51.100.8"})
    page = _post(webui, edit, {"seen": opened, "identifiers": "198.51.100.9"}, "changed by another save")
    assert scrape_form_fields(page)["loaded"] == "Alice"
    assert stored(vm)["users"][0]["identifiers"] == [{"identifier": "198.51.100.8"}]


@pytest.mark.ui_e2e
def test_policies_keep_their_order_and_baseline_is_last(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]
    for name in ("First", "Second"):
        _post(webui, POLICY, {"name": name, "userGroups[]": [group], "safeSearch": "on"})
    assert _names(vm) == ["First", "Second"]
    second = stored(vm)["policies"][1]["id"]

    page = _post(webui, POLICIES, {"id": second}, submit=("move", "up"))
    assert _names(vm) == ["Second", "First"]
    assert page.index("Second") < page.index("First") < page.index('<tr id="baseline">')
    _post(webui, POLICIES, {"id": second}, submit=("move", "down"))
    assert _names(vm) == ["First", "Second"]
    baseline = row_containing(page, "<strong>Baseline</strong>")
    assert "act=baseline" in baseline and "delete" not in baseline and "move" not in baseline


@pytest.mark.ui_e2e
def test_a_refused_policy_stores_nothing_and_names_the_line(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    vm = policies_vm
    assert "Add a User Group first" in webui.get(POLICIES).text
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    _post(
        webui, f"{GROUPS}?act=group", {"name": "Bad", "networks": "198.51.100.0/24\n300.1.1.1"}, "line 2", "300.1.1.1"
    )
    assert [g["name"] for g in stored(vm)["userGroups"]] == ["Kids"]
    group = stored(vm)["userGroups"][0]["id"]
    base = {"name": "Evening", "userGroups[]": [group]}

    _post(webui, POLICY, base, "This policy has no effect")
    _post(webui, POLICY, base | {"safeSearchDoh": "on"}, "at least one DNS over HTTPS server")
    page = _post(webui, POLICY, base | {"tldAllow": "on", "tldAllowList": "com\na/b"}, "TLD Allow List, line 2", "a/b")
    assert scrape_form_fields(page)["tldAllowList"] == "com\na/b", "the form keeps what was typed"
    assert _names(vm) == []


@pytest.mark.ui_e2e
def test_an_alias_without_members_needs_a_confirmation(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    vm = policies_vm
    kids = {"name": "Kids", "aliases[]": ["smoke1621"]}
    page = _post(webui, f"{GROUPS}?act=group", kids, "smoke1621", "no members")
    assert selected_options(page, "aliases[]") == ["smoke1621"], "the form keeps what was selected"
    assert stored(vm)["userGroups"] == []

    page = _post(webui, f"{GROUPS}?act=group", kids | {"confirm_empty": "on"})
    assert "Alias smoke1621 <span" in row_containing(page[page.index('id="usergroups"') :], "<td>Kids</td>")
    group = stored(vm)["userGroups"][0]
    assert group["aliases"] == [{"alias": "smoke1621", "label": ""}]
    _post(webui, f"{GROUPS}?act=group&id={group['id']}", {"description": "No tablets yet"})


@pytest.mark.ui_e2e
def test_a_refused_save_keeps_the_confirmation(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    """Given a confirmed alias and a typo elsewhere, the refused form still has the box ticked, so that the save
    after the typo is fixed goes through (issue #5193). A refused form of a stored policy stays on it."""
    vm = policies_vm
    kids = {"name": "Kids", "aliases[]": ["smoke1621"], "confirm_empty": "on"}
    page = _post(webui, f"{GROUPS}?act=group", kids | {"networks": "300.1.1.1"}, "300.1.1.1")
    fields = scrape_form_fields(page)
    assert fields.get("confirm_empty") == "on", fields
    assert selected_options(page, "aliases[]") == ["smoke1621"], "with the alias it confirms"
    _post(webui, f"{GROUPS}?act=group", fields | {"networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]

    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [group], "safeSearch": "on"})
    policy = stored(vm)["policies"][0]
    page = _post(webui, f"{POLICY}&id={policy['id']}", {"tldAllowList": "a/b"}, "TLD Allow List, line 1")
    assert scrape_form_fields(page)["loaded"] == policy["id"], "the form stays on its policy"


@pytest.mark.ui_e2e
def test_a_removed_entry_is_stored_again_by_the_next_save(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    """Given an editor is open while another session deletes its entry, the first save is refused and says what the next
    one does, and that one stores the entered values as a new entry (issue #5194)."""
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]
    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [group], "tldAllow": "on", "tldAllowList": "com"})
    policy = stored(vm)["policies"][0]["id"]
    opened = scrape_form_fields(webui.get(f"{POLICY}&id={policy}").text)
    _post(webui, POLICIES, {"id": policy}, submit=("delete", "policies"))

    typed = {name: value for name, value in opened.items() if name != "__csrf_magic"} | {"description": "Typed"}
    page = _post(webui, POLICY, typed, "removed by another save", "Save again")
    assert _names(vm) == []
    fields = scrape_form_fields(page)
    assert (fields["loaded"], fields["description"], fields["tldAllowList"]) == ("", "Typed", "com")
    _post(webui, POLICY, fields)
    again = stored(vm)["policies"]
    assert [(p["name"], p["description"]) for p in again] == [("Evening", "Typed")] and again[0]["id"] != policy

    _post(webui, POLICIES, {"id": again[0]["id"]}, submit=("delete", "policies"))
    opened = scrape_form_fields(webui.get(f"{GROUPS}?act=group&id={group}").text)
    _post(webui, GROUPS, {"id": group}, submit=("delete", "userGroups"))
    typed = {name: value for name, value in opened.items() if name != "__csrf_magic"}
    page = _post(webui, f"{GROUPS}?act=group", typed, "removed by another save", "Save again")
    _post(webui, f"{GROUPS}?act=group", scrape_form_fields(page))
    assert [g["name"] for g in stored(vm)["userGroups"]] == ["Kids"]

    _post(webui, f"{GROUPS}?act=user", {"name": "Alice", "identifiers": "192.0.2.7"})
    opened = scrape_form_fields(webui.get(f"{GROUPS}?act=user&id=Alice").text)
    _post(webui, GROUPS, {"id": "Alice"}, submit=("delete", "users"))
    typed = {name: value for name, value in opened.items() if name != "__csrf_magic"}
    page = _post(webui, f"{GROUPS}?act=user", typed, "removed or renamed by another save", "Save again")
    _post(webui, f"{GROUPS}?act=user", scrape_form_fields(page))
    assert [u["name"] for u in stored(vm)["users"]] == ["Alice"]


@pytest.mark.ui_e2e
def test_a_user_group_that_is_gone_stays_selected(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    """Given an editor is open while another session deletes its policy and then one of its User Groups, the refused
    form still has that group selected, and saving again is refused: the policy is not stored for fewer clients."""
    vm = policies_vm
    for name, network in (("Kids", "198.51.100.0/24"), ("Guests", "203.0.113.0/24")):
        _post(webui, f"{GROUPS}?act=group", {"name": name, "networks": network})
    kids, guests = (group["id"] for group in stored(vm)["userGroups"])
    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [kids, guests], "safeSearch": "on"})
    policy = stored(vm)["policies"][0]["id"]
    html = webui.get(f"{POLICY}&id={policy}").text
    opened = {name: value for name, value in scrape_form_fields(html).items() if name != "__csrf_magic"}
    _post(webui, POLICIES, {"id": policy}, submit=("delete", "policies"))
    _post(webui, GROUPS, {"id": guests}, submit=("delete", "userGroups"))

    page = _post(webui, POLICY, opened | {"userGroups[]": [kids, guests]}, "Save again")
    selected = selected_options(page, "userGroups[]")
    assert selected == [kids, guests] and f"{guests} (does not exist)" in page, selected
    _post(
        webui,
        POLICY,
        scrape_form_fields(page) | {"userGroups[]": selected},
        guests,
        "names a User Group that does not exist",
    )
    assert _names(vm) == []


@pytest.mark.ui_e2e
def test_a_policy_without_its_schedule_says_that_it_does_not_apply(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]
    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [group], "schedule": "smoke1621", "bypassAll": "on"})
    _php(vm, f"config_set_path('{SCHEDULES}', []);")
    row = row_containing(webui.get(POLICIES).text, "<td>Evening")
    assert "Does not apply:" in row and "<li>The Schedule &quot;smoke1621&quot; does not exist.</li>" in row, row


@pytest.mark.ui_e2e
def test_a_policy_sets_a_zero_trust_mode(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    """Issue #5744."""
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    base = {"name": "Evening", "userGroups[]": [stored(vm)["userGroups"][0]["id"]]}
    _post(webui, POLICY, base | {"ztaExempt": "no_such_alias"}, "no_such_alias", "does not exist")
    page = _post(webui, POLICY, base | {"ztaMode": "enforce", "ztaExempt": "smoke1621"})
    row = row_containing(page, "<td>Evening")
    assert "Zero Trust Mode: Reject" in row and "Zero Trust Exempt Destinations: smoke1621" in row, row
    policy = stored(vm)["policies"][0]
    assert (policy["ztaMode"], policy["ztaExempt"]) == ("enforce", "smoke1621")
    html = webui.get(f"{POLICY}&id={policy['id']}").text
    assert selected_options(html, "ztaMode") == ["enforce"] and selected_options(html, "ztaExempt") == ["smoke1621"]

    # DNS > DNSBL says what becomes of it although Baseline's mode is off, while DNSBL is on
    mode, dnsbl = helpers.dns_config_path("pfb_zta_mode"), f"{helpers.CFG_DNSBL_SETTINGS}/pfb_dnsbl"
    before = {path: helpers.config_get_state(vm, path) for path in (mode, dnsbl)}
    try:
        for on in ("on", ""):
            helpers.config_set(vm, mode, "off")
            helpers.config_set(vm, dnsbl, on)
            shown = 'id="pfb_zta_status"' in webui.get("/pfblockerng/pfblockerng_dnsbl.php").text
            assert shown == (on == "on"), f"DNSBL {on!r}: a status is shown: {shown}"
    finally:
        for path, state in before.items():
            helpers.config_restore_state(vm, path, state)


@pytest.mark.ui_e2e
def test_baseline_chooses_its_dnsbl_groups_and_exists_only_with_policies(
    webui: WebUI, policies_vm: helpers.SmokeVM
) -> None:
    """Issue #6300: Baseline selects DNSBL groups as a policy does, and a user without Group Policies does not see it.

    Given no policy, Then no page names Baseline. Given one, When its group is cleared in Baseline, Then the group is
    left to the policy, also after the policy is deleted: the group's row then says that nothing uses it. When it is
    selected again, Then Baseline is gone.
    """
    vm = policies_vm
    edit, groups = f"{POLICIES}?act=baseline", "/pfblockerng/pfblockerng_category.php?type=dnsbl"
    others = ("dnsbl", "dns_general", "diagnostics")
    pages = [POLICIES, groups, *(f"/pfblockerng/pfblockerng_{name}.php" for name in others)]
    naming = [path for path in pages if "Baseline" in webui.get(path).text]
    assert naming == [], f"Baseline is named without a Group Policy: {naming}"
    refused = webui.get(edit).text
    assert "There is no Group Policy" in (input_errors_block(refused) or "") and "dnsblGroups[]" not in refused

    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]
    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [group], "dnsblGroups[]": ["Smoke1621"]})
    assert selected_options(webui.get(edit).text, "dnsblGroups[]") == ["Smoke1621"], "a group is selected by itself"
    assert "DNSBL Groups: Smoke1621" in row_containing(webui.get(POLICIES).text, "<strong>Baseline</strong>")

    _post(webui, edit, {"dnsblGroups[]": []})
    assert stored(vm)["policyOnlyGroups"] == [{"group": "Smoke1621"}]
    assert selected_options(webui.get(edit).text, "dnsblGroups[]") == []
    assert "Not in use" not in webui.get(groups).text, "the policy uses the group"

    page = _post(webui, POLICIES, {"id": stored(vm)["policies"][0]["id"]}, submit=("delete", "policies"))
    assert '<tr id="baseline">' in page, "Baseline stays while it leaves a group out"
    assert stored(vm)["policyOnlyGroups"] == [{"group": "Smoke1621"}], "deleting a policy changes no selection"
    assert "Not in use" in row_containing(webui.get(groups).text, 'value="Smoke1621"')

    page = _post(webui, edit, {"dnsblGroups[]": ["Smoke1621"]})
    assert stored(vm)["policyOnlyGroups"] == [] and "Baseline" not in page
    assert "Not in use" not in webui.get(groups).text


@pytest.mark.ui_e2e
def test_the_pages_say_that_the_stored_policies_cannot_be_read(webui: WebUI, policies_vm: helpers.SmokeVM) -> None:
    _php(policies_vm, f"config_set_path('{KEY}', 'bm90IGpzb24=');")
    for page in (GROUPS, POLICIES, f"{POLICIES}?act=baseline"):
        assert "cannot be read" in (input_errors_block(webui.get(page).text) or ""), page


@pytest.mark.ui_e2e
def test_the_pickers_select_the_stored_names_alone_when_two_names_are_equal_numbers(
    webui: WebUI, policies_vm: helpers.SmokeVM
) -> None:
    """pfSense's Form_Select takes the names `1` and `01` as one value (#5806)."""
    vm = policies_vm
    _php(
        vm,
        f"config_set_path('{DNSBL_GROUPS}', array_map(fn($n) => ['aliasname' => $n, 'action' => 'unbound', "
        "'item' => []], ['1', '01']));\n"
        f"config_set_path('{SCHEDULES}', array_map(fn($n) => ['name' => $n, 'descr' => '', "
        "'timerange' => [['position' => '1,2', 'hour' => '8:00-17:00']]], ['1', '01']));",
    )
    for name, address in (("1", "198.51.100.1"), ("01", "198.51.100.2")):
        _post(webui, f"{GROUPS}?act=user", {"name": name, "identifiers": address})
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "users[]": ["1"]})
    group = stored(vm)["userGroups"][0]["id"]
    chosen = {"userGroups[]": [group], "schedule": ["1"], "dnsblGroups[]": ["1"]}
    _post(webui, POLICY, {"name": "Evening"} | chosen)
    policy_id = stored(vm)["policies"][0]["id"]

    page = webui.get(f"{GROUPS}?act=group&id={group}").text
    assert selected_options(page, "users[]") == ["1"]
    policy = webui.get(f"{POLICY}&id={policy_id}").text
    for field, names in chosen.items():
        assert selected_options(policy, field) == names, field
    _post(webui, f"{POLICIES}?act=baseline", {"dnsblGroups[]": ["01"]})
    assert selected_options(webui.get(f"{POLICIES}?act=baseline").text, "dnsblGroups[]") == ["01"]


@pytest.fixture
def blocked_by_a_policy(
    webui: WebUI, policies_vm: helpers.SmokeVM, stub_dns: _StubDnsServer
) -> Iterator[tuple[str, str]]:
    """A Group Policy with a DNSBL group that Baseline uses too, and a row of dnsbl.log that names the policy; yields
    the domain and the policy's ID, and takes the row out again. "+" looks the domain up, so the stub answers."""
    vm = policies_vm
    _post(webui, f"{GROUPS}?act=group", {"name": "Kids", "networks": "198.51.100.0/24"})
    group = stored(vm)["userGroups"][0]["id"]
    _post(webui, POLICY, {"name": "Evening", "userGroups[]": [group], "dnsblGroups[]": ["Smoke1621"]})
    policy = stored(vm)["policies"][0]["id"]
    domain = helpers.unique_domain("ui6111")
    was_on = helpers.config_get(vm, DNSBL_ENABLE)
    asked_before = helpers.config_get_state(vm, CFG_EXTDNS)
    helpers.set_dnsbl_enabled(vm, True)
    helpers.ensure_core_log(vm, DNSBL_LOG)
    # l_type,ts,domain,src_ip,agent,block_mode,group,evaluated,feed,dup,qtype,transport,listener,interface,policy
    asked = f"DNSBL-python,2030-03-01 09:00:05,{domain},198.51.100.7,Python"
    row = f"{asked},DNSBL,Smoke1621,{domain},Feed6111,+,A,,,,{policy}"
    before = vm.ssh("/usr/bin/stat", "-f", "%z", DNSBL_LOG, timeout=15).stdout.strip()
    assert before.isdecimal(), before
    try:
        helpers.use_system_dns_upstream(vm)
        helpers.config_set(vm, CFG_EXTDNS, "127.0.0.1")
        added = vm.ssh(f"echo '{row}' >> {DNSBL_LOG}", timeout=15)
        assert added.returncode == 0, added.stderr
        yield domain, policy
    finally:
        vm.ssh("/usr/bin/truncate", "-s", before, DNSBL_LOG, timeout=15)
        helpers.config_set(vm, CFG_EXTDNS, asked_before[1] if asked_before[0] else "8.8.8.8")
        helpers.config_set(vm, DNSBL_ENABLE, was_on)


@pytest.mark.ui_e2e
def test_the_alerts_page_allows_a_domain_for_the_policy_that_blocked_it(
    webui: WebUI, policies_vm: helpers.SmokeVM, blocked_by_a_policy: tuple[str, str]
) -> None:
    """Issue #6111. Given a row that a feed of a Group Policy blocked, "+" stores the domain on Permit in a DNSBL group
    that only the policy uses, which pfb-core accepts. The row then has a trash can that takes it out."""
    vm = policies_vm
    domain, policy = blocked_by_a_policy

    def icons() -> list[str]:
        page = webui.get(ALERTS).text
        assert not looks_like_login_page(page)
        return re.findall(r'id="DNSBLWT\|([^"]*)"', row_containing(page, domain))

    assert icons() == [f"add|{domain}|Feed6111||{policy}|everyone"]
    said = _post_action(
        webui,
        {
            "addwhitelistdom": "true",
            "domain": domain,
            "table": "Feed6111",
            "dnsbl_policy": policy,
            "dnsbl_wildcard": "true",
            "dnsbl_exclude": "false",
        },
    ).text
    assert "For the clients of the Group Policy Evening." in said, said[:1500]
    assert _source_entries(vm, "dnsbl", "Allow_Evening_custom") == {f".{domain}"}
    clients = stored(vm)
    assert clients["policies"][0]["dnsblGroups"] == [{"group": "Smoke1621"}, {"group": "Allow_Evening"}]
    assert clients["policyOnlyGroups"] == [{"group": "Allow_Evening"}], "Baseline does not use the new group"
    refused = helpers._php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');",
        "implode(' ', pfb_policy_clients_check(pfb_core_policy_clients_settings(), "
        "pfb_core_policy_clients_settings(), PFB_CORE_DIR)) ?: 'accepted'",
    )
    assert refused == "accepted", refused

    assert icons() == [f"delete_domainwildcard|.{domain}||{policy}"]
    _post_action(webui, {"entry_delete": "delete_domainwildcard", "domain": f".{domain}", "dnsbl_policy": policy})
    assert _source_entries(vm, "dnsbl", "Allow_Evening_custom") == set()
    assert icons() == [f"add|{domain}|Feed6111||{policy}|everyone"]


@pytest.mark.ui_e2e
def test_a_dns_reply_row_of_a_policy_has_the_policys_trash(
    webui: WebUI, policies_vm: helpers.SmokeVM, blocked_by_a_policy: tuple[str, str]
) -> None:
    """Issue #6531. Given a domain that only a Group Policy allows, a DNS Reply row of that policy offers to take it out
    of the policy's Custom Source, and a row of Baseline offers to block it."""
    vm = policies_vm
    domain, policy = blocked_by_a_policy
    allow = {"addwhitelistdom": "true", "domain": domain, "table": "Feed6111", "dnsbl_policy": policy}
    _post_action(webui, allow | {"dnsbl_wildcard": "false", "dnsbl_exclude": "false"})
    assert domain in _source_entries(vm, "dnsbl", "Allow_Evening_custom")
    row = f"DNS-reply,2030-03-01 09:00:06,reply,A,A,300,{domain},198.51.100.7,192.0.2.9,US,UDP,192.0.2.53,LAN"
    for said, icon in (
        (f",{policy},permit,{domain}", f"delete_domain|{domain}||{policy}"),
        ("", f"dnsbl_add|{domain}"),
    ):
        backups = _backup_seeded_files(vm, (DNS_REPLY_LOG,))
        try:
            _append(vm, DNS_REPLY_LOG, f"{row}{said}\n")
            shown = row_containing(webui.get(f"{ALERTS}?view=reply").text, domain)
            assert re.findall(r'id="DNSBLWT\|([^"]*)"', shown) == [icon], shown
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors


@pytest.mark.ui_browser
@pytest.mark.parametrize("answer", ["Group Policy Evening", "Everyone"])
def test_the_plus_asks_for_whom_the_domain_is_allowed(
    browser_page: Page,
    webui: WebUI,
    policies_vm: helpers.SmokeVM,
    blocked_by_a_policy: tuple[str, str],
    screenshot_dir: Path,
    answer: str,
) -> None:
    """Issue #6111. The first dialog of "+" on a row that a Group Policy blocked asks for whom. The policy's answer
    offers its list, with who else uses that, and a new one of its own, which gets the domain; "Everyone" offers
    Baseline's alone."""
    sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
    expect = sync_api.expect
    vm, page = policies_vm, browser_page
    domain, policy = blocked_by_a_policy
    alone = answer != "Everyone"
    _seed_source_group(vm, "dnsbl", "Uiallow", "unbound", ["kept.example"])
    helpers.config_set(vm, f"{DNSBL_GROUPS}/1/item/0/action", "Permit")
    fields = {"name": "Evening", "userGroups[]": [stored(vm)["userGroups"][0]["id"]]}
    _post(webui, f"{POLICY}&id={policy}", fields | {"dnsblGroups[]": ["Smoke1621", "Uiallow"]})
    page.goto(webui.url(ALERTS), wait_until="domcontentloaded", timeout=30_000)
    page.wait_for_load_state("networkidle", timeout=30_000)
    page.on("dialog", lambda dialog: dialog.accept())
    buttons = page.locator(".ui-dialog:visible .ui-dialog-buttonpane button")

    page.locator(f'[id="DNSBLWT|add|{domain}|Feed6111||{policy}|everyone"]').click()

    expect(buttons).to_have_text(["Group Policy Evening", "Everyone", "Cancel"], timeout=10_000)
    expect(page.locator(".ui-dialog:visible h6")).to_have_text(f"For whom do you want to allow [ {domain} ]?")
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / f"alerts_policy_for_whom_{alone}.png"), full_page=True)
    buttons.filter(has_text=answer).click()
    buttons.filter(has_text="2. Whitelist").click()

    new_list = buttons.filter(has_text="Allow_Evening")
    shared = buttons.filter(has_text="DNSBL_Uiallow:Uiallow_typed")
    expect(shared).to_have_count(1, timeout=10_000)
    expect(shared.filter(has_text="Baseline")).to_have_count(1 if alone else 0)
    expect(new_list).to_have_count(1 if alone else 0)
    mask_page_identity(page)
    page.screenshot(path=str(screenshot_dir / f"alerts_policy_source_{alone}.png"), full_page=True)
    if not alone:
        return
    new_list.click()
    with page.expect_navigation(timeout=60_000):
        buttons.filter(has_text="No").click()

    assert _source_entries(vm, "dnsbl", "Allow_Evening_custom") == {domain, f"www.{domain}"}
    assert _source_entries(vm, "dnsbl", "Uiallow_typed") == {"kept.example"}, "Baseline's list must not change"
    assert stored(vm)["policyOnlyGroups"] == [{"group": "Allow_Evening"}]
