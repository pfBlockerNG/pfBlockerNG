"""Tier-B functional flows for the DNSBL Category page (issue #6102).

Marker ``ui_e2e`` -- NOT in the default run; on a PR only with the ``ui-tests`` label.

``pfblockerng_blacklist.php`` turns the providers of categories on and off, and sets how often they are downloaded.
Which categories are used is up to the DNSBL groups, whose entries they are. The settings are in the bare node
``installedpackages/pfblockerngblacklist`` (no ``/config/0``). The package ships one provider that is in use, ``ut1``.

The oracle is ``config.xml`` read back. Each POST is an exact set of fields, so that no scraped choice changes one that
a test does not look at.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, input_errors_block
from .test_group_policies import GROUPS, POLICIES, POLICY, policies_vm, stored
from .webui import extract_csrf_token, looks_like_login_page, selected_options

if TYPE_CHECKING:
    import requests

    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

__all__ = ["policies_vm"]  # a fixture of test_group_policies

BLACKLIST_PAGE = "/pfblockerng/pfblockerng_blacklist.php"
CFG_ROOT = "installedpackages/pfblockerngblacklist"

PROVIDER_XML = "ut1"

# The save only stores the settings; the headroom is for a slow round trip.
SAVE_TIMEOUT = 120.0


@pytest.fixture
def settings(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """The page's settings are put back as they were."""
    path = helpers._php_str(CFG_ROOT)
    before = helpers._php_read_scalar(smoke_vm, "", f"base64_encode(json_encode(config_get_path({path})))")
    try:
        yield smoke_vm
    finally:
        result = helpers.php_eval(
            smoke_vm,
            f"$was = json_decode(base64_decode('{before}'), TRUE);\n"
            f"$was === NULL ? config_del_path({path}) : config_set_path({path}, $was);\n"
            "write_config('pfBlockerNG smoke: put the category settings back');\necho 'OK';",
        )
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr


def _direct_post(
    webui: WebUI, data: dict[str, str], *, path: str = BLACKLIST_PAGE, timeout: float = SAVE_TIMEOUT
) -> requests.Response:
    """POST exactly ``data`` to ``path`` with the token of a fresh GET."""
    page = webui.get(path)
    assert not looks_like_login_page(page.text), "GET of the category page returned the login form (session lost)"
    resp = webui.session.post(
        webui.url(path),
        data={"__csrf_magic": extract_csrf_token(page.text), **data},
        verify=webui._verify,
        timeout=timeout,
        allow_redirects=True,
    )
    assert not looks_like_login_page(resp.text), "POST to the category page returned the login form (session lost)"
    return resp


def _save_payload(**fields: str) -> dict[str, str]:
    """The fields of the form, everything off, with ``fields`` in place of them."""
    return {
        "blacklist_enable": "Disable",
        "blacklist_lang": "EN",
        "blacklist_selected[]": PROVIDER_XML,
        "blacklist_freq": "Never",
        "save": "save",
    } | fields


def _stored_settings(vm: helpers.SmokeVM) -> list[str]:
    keys = ("blacklist_enable", "blacklist_lang", "blacklist_selected", "blacklist_freq")
    return [helpers.config_get(vm, f"{CFG_ROOT}/{key}") for key in keys]


def test_the_settings_are_stored_and_an_unknown_choice_is_the_first(webui: WebUI, settings: helpers.SmokeVM) -> None:
    """Every setting is stored as chosen; a value that the form does not offer becomes its first choice."""
    vm = settings
    on = _save_payload(blacklist_enable="Enable", blacklist_lang="DE", blacklist_freq="Weekly")
    response = _direct_post(webui, on)
    assert input_errors_block(response.text) is None
    assert "The settings are saved." in response.text
    assert _stored_settings(vm) == ["Enable", "DE", PROVIDER_XML, "Weekly"]

    unknown = {"blacklist_enable": "Maybe", "blacklist_lang": "ZZ", "blacklist_freq": "Daily"}
    response = _direct_post(webui, _save_payload(**unknown, **{"blacklist_selected[]": "no-provider"}))
    assert input_errors_block(response.text) is None
    assert _stored_settings(vm) == ["Disable", "EN", "", "Never"]


def test_the_frequency_offers_the_choices_of_a_feed_and_starts_daily(webui: WebUI, settings: helpers.SmokeVM) -> None:
    """Update Frequency offers the choices of a feed, starts with Once a day, and stores its choice (issue #6101)."""
    vm = settings
    result = helpers.php_eval(
        vm,
        f"config_del_path('{CFG_ROOT}/blacklist_enable');\nconfig_del_path('{CFG_ROOT}/blacklist_freq');\n"
        "write_config('pfBlockerNG smoke: categories never used');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    page = webui.get(BLACKLIST_PAGE).text
    select = re.search(r'<select[^>]*name="blacklist_freq".*?</select>', page, re.DOTALL)
    assert select is not None, "the page has no Update Frequency"
    offered = re.findall(r'<option value="([^"]*)"', select.group(0))
    assert offered == [
        "Never", "01hour", "02hours", "03hours", "04hours", "06hours", "08hours", "12hours", "EveryDay", "Weekly",
    ]  # fmt: skip
    assert selected_options(page, "blacklist_freq") == ["EveryDay"]
    _direct_post(webui, _save_payload(blacklist_freq="06hours"))
    assert _stored_settings(vm)[3] == "06hours"
    assert selected_options(webui.get(BLACKLIST_PAGE).text, "blacklist_freq") == ["06hours"]


def test_a_crafted_post_logs_no_php_error(webui: WebUI, settings: helpers.SmokeVM) -> None:
    """issue #4000: an array for a single choice, or a nested list of providers, is no choice, not a 500."""
    vm = settings
    guard = PhpErrorLogGuard(vm)
    guard.snapshot()
    payload = _save_payload(**{"blacklist_selected[1][]": "x"})
    for field in ("blacklist_enable", "blacklist_lang"):
        payload[f"{field}[]"] = payload.pop(field)
    response = _direct_post(webui, payload)
    assert response.status_code == 200
    guard.assert_no_growth()
    assert _stored_settings(vm)[:2] == ["Disable", "EN"]


def test_a_provider_that_a_policy_needs_stays_on(
    webui: WebUI, policies_vm: helpers.SmokeVM, settings: helpers.SmokeVM
) -> None:
    """issue #6102: a provider is not turned off while a Group Policy uses a group that has its categories.

    Given: the provider on, a group with one of its categories, and a Group Policy that uses the group
    When:  the page turns the provider off, before and after the policy is removed
    Then:  the first save is refused and names the group and the policy, and the second is stored
    """
    vm = settings
    entry = {"kind": "category", "state": "Enabled", "provider": PROVIDER_XML, "category": "adult", "action": "Deny"}
    group = f"{helpers.CFG_DNSBL_GROUPS}/0"
    result = helpers.php_eval(
        vm,
        f"config_set_path('{group}/item', [{helpers._php_kv_array(entry)}]);\n"
        "write_config('pfBlockerNG smoke: a group with a category');\necho 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    assert input_errors_block(_direct_post(webui, _save_payload(blacklist_enable="Enable")).text) is None

    def save(page: str, fields: dict[str, Any]) -> None:
        response = webui.post(page, fields, submit=("save", "Save"), timeout=SAVE_TIMEOUT)
        assert input_errors_block(response.text) is None, page

    save(f"{GROUPS}?act=user", {"name": "Kid", "identifiers": "198.51.100.1"})
    save(f"{GROUPS}?act=group", {"name": "Kids", "users[]": ["Kid"]})
    kids = stored(vm)["userGroups"][0]["id"]
    save(POLICY, {"name": "Bedtime", "userGroups[]": [kids], "dnsblGroups[]": ["Smoke1621"]})

    # the page that a save opens, whose form posts back to its own address (issue #6349)
    refused = _direct_post(webui, _save_payload(), path=f"{BLACKLIST_PAGE}?saved=1").text
    errors = input_errors_block(refused) or ""
    assert "Smoke1621" in errors and "Bedtime" in errors, errors
    assert "The settings are saved." not in refused, "a refused save also shows the success message"
    assert _stored_settings(vm)[0] == "Enable"

    policy = stored(vm)["policies"][0]["id"]
    webui.post(POLICIES, {"id": policy}, submit=("delete", "policies"), timeout=SAVE_TIMEOUT)
    assert stored(vm)["policies"] == []
    assert input_errors_block(_direct_post(webui, _save_payload()).text) is None
    assert _stored_settings(vm)[0] == "Disable"
