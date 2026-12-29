"""Tier-B proof of Feeds > Credentials and of a feed's use of a credential set (issue #4983).

Marker ``ui_e2e``: both pages are driven through their real forms (CSRF round trip) on the smoke VM, and config.xml is
read back.

* A set is stored with its values, without the spaces around them (issue #6298); no page ever renders a value; a blank
  value is kept, and Clear removes it.
* A set that a feed names is not deleted; one that no feed names is.
* The feed editor stores how a feed uses a set with that feed, and no group can have a feed on whose set lacks a value
  it needs.
* A feed added from the catalog uses its provider's set, and the Credentials page offers that set with its fields.
* The Credentials page offers to move a key still in a catalog feed's source to the provider's set, and does.
"""

from __future__ import annotations

import base64
import html
import json
import re
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed, registration_page
from .render_oracle import input_errors_block
from .test_category_edit import (
    CATEGORY_PAGE,
    CFG_DNSBL,
    CFG_IPV4,
    FEED_PAGE,
    FEEDS_PAGE,
    _del_rowid,
    _drop_feeds,
    _form,
    _free_rowid,
    _ipv4_payload,
    _post,
    _post_form,
    _save_feed,
)
from .webui import looks_like_login_page, row_containing, scrape_form_fields, selected_options

if TYPE_CHECKING:
    from ..conftest import _StubDnsServer
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_credentials.php"
SECTION = "installedpackages/pfblockerngcredentials"


def _read_json(vm: helpers.SmokeVM, path: str) -> object:
    """A config path's whole value; base64 keeps every byte of it through the shell's output."""
    encoded = helpers._php_read_scalar(
        vm, "", f"base64_encode(json_encode(config_get_path({helpers._php_str(path)}, [])))"
    )
    return json.loads(base64.b64decode(encoded))


def _sets(vm: helpers.SmokeVM) -> dict[str, dict[str, str]]:
    """The stored sets: each one's values by field."""
    stored = _read_json(vm, f"{SECTION}/config")
    assert isinstance(stored, list), stored
    return {s["id"]: {i["name"]: i["value"] for i in s["item"]} for s in stored if isinstance(s, dict)}


@pytest.fixture
def fake_dns(smoke_vm: helpers.SmokeVM, stub_dns: _StubDnsServer) -> _StubDnsServer:
    """Core resolves the host of an auto feed in any state but Disabled: the fake upstream answers, not public DNS.

    For each test: ``_ui_pfb_isolation`` puts the session's DNS servers back after a test that changed the config.
    """
    helpers.use_system_dns_upstream(smoke_vm)
    return stub_dns


@pytest.fixture
def credentials(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """The firewall starts without credential sets, and is left without them."""
    remove = (
        f"config_del_path({helpers._php_str(SECTION)});\n"
        "write_config('pfBlockerNG smoke: remove the credential sets');\necho 'OK';"
    )
    result = helpers.php_eval(smoke_vm, remove)
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    try:
        yield smoke_vm
    finally:
        helpers.php_eval(smoke_vm, remove)


def _save(webui: WebUI, path: str, fields: dict[str, str], refused: str = "") -> str:
    response = webui.post(path, fields, timeout=120.0)
    assert response.status_code == 200 and not looks_like_login_page(response.text)
    errors = input_errors_block(response.text) or ""
    assert (refused in errors) if refused else not errors, f"errors: {errors!r}"
    if not refused:
        assert "Saved. Feeds that waited" in response.text, (
            f"no save was answered: {response.url} {response.text[:1500]!r}"
        )
    return response.text


def test_a_set_is_stored_kept_cleared_and_deleted_and_its_values_never_shown(
    webui: WebUI, credentials: helpers.SmokeVM
) -> None:
    vm = credentials
    marker = uuid.uuid4().hex
    secret = f'p&<">{marker}'
    edit = f"{PAGE}?act=edit&id=smokeset"

    page = _save(
        webui,
        f"{PAGE}?act=edit",
        {"id": "smokeset", "name-0": "token", "value-0": f" {secret} ", "name-1": "user", "value-1": "me"},
    )
    assert _sets(vm) == {"smokeset": {"token": secret, "user": "me"}}
    assert "smokeset" in page and marker not in page
    assert marker not in webui.get(edit).text

    page = _save(webui, edit, {"name-0": "to-ken", "value-0": marker}, refused="Field names must be")
    assert "Enter any new value again" in page
    assert marker not in page, "a refused save must not render what was typed"

    # pfSense 2.8 would write it as an entity XML does not know, and restore its last config.xml backup
    _save(webui, edit, {"value-0": "é"}, refused="ASCII")

    _save(webui, edit, {})
    assert _sets(vm) == {"smokeset": {"token": secret, "user": "me"}}, "blank values are kept"

    # the form names the fields that had a value, and still does after a save refused for one that is gone
    assert 'value="token user"' in webui.get(edit).text
    page = _save(webui, edit, {"stored": "gone user", "name-0": "gone"}, refused="Open the credential set again")
    assert 'value="gone user"' in page
    assert _sets(vm) == {"smokeset": {"token": secret, "user": "me"}}

    _save(webui, edit, {"clear-0": "on", "value-1": "you"})
    assert _sets(vm) == {"smokeset": {"token": "", "user": "you"}}
    assert "(no value)" in webui.get(PAGE).text

    response = webui.post(PAGE, {"id": "smokeset"}, submit=("delete", "1"), timeout=120.0)
    assert response.status_code == 200 and not input_errors_block(response.text)
    assert "The credential set was deleted." in response.text and "run at the next Update" not in response.text
    assert _sets(vm) == {}


def test_a_feed_stores_its_use_of_a_set_and_the_set_in_use_is_not_deleted(
    webui: WebUI, credentials: helpers.SmokeVM, fake_dns: _StubDnsServer
) -> None:
    vm = credentials
    _save(
        webui,
        f"{PAGE}?act=edit",
        {"id": "smokeset", "name-0": "token", "value-0": "t0ken", "name-1": "user", "value-1": ""},
    )
    rowid = _free_rowid(vm, CFG_IPV4)
    host = helpers.unique_domain("pfbpaid")
    login = {"credential": "smokeset", "basic_user": "user", "basic_password": "token"}
    headers = 'X-Key: {token}&"a" | X-List: full'
    try:
        address = f"https://{host}/list?key={{token}}"
        _save_feed(webui, "ipv4", name="SmokePaid", url=address, auth="basic", headers=headers, **login)
        assert fake_dns.received(host), f"the save's lookup missed the fake DNS: {fake_dns.queries()}"
        feed = helpers.stored_feed(vm, "v4", "SmokePaid")
        assert (feed["url"], {key: feed[key] for key in login}) == (address, login)
        listed = {"name": "X-List", "value": "full"}
        assert feed["headers"]["item"] == [{"name": "X-Key", "value": '{token}&"a"'}, listed]
        shown = {"type": "ipv4", "id": feed["id"]}
        page = webui.get(FEED_PAGE, params=shown).text
        assert "X-Key: {token}&amp;&quot;a&quot; | X-List: full" in page
        assert "t0ken" not in page

        entry = {"entry-0": f"feed|{feed['id']}"}
        _post_form(webui, _ipv4_payload(rowid, "smokecredset", **entry), expect_rejection="has no value for user")
        assert _read_json(vm, f"{CFG_IPV4}/{rowid}") == [], "a refused save stores nothing"
        _post_form(webui, _ipv4_payload(rowid, "smokecredset", **entry, **{"state-0": "Disabled"}))

        response = webui.post(PAGE, {"id": "smokeset"}, submit=("delete", "1"), timeout=120.0)
        errors = input_errors_block(response.text) or ""
        assert "in use" in errors and "IPv4: SmokePaid" in errors, errors
        assert list(_sets(vm)) == ["smokeset"]

        bearer = {"auth": "bearer", "headers": "X-List: full"}
        _save_feed(webui, "ipv4", feed["id"], bearer="", expect_rejection="Bearer token needs", **bearer)
        _save_feed(webui, "ipv4", feed["id"], bearer="token", **bearer)
        stored = helpers.stored_feed(vm, "v4", "SmokePaid")
        assert stored["headers"]["item"] == [{"name": "Authorization", "value": "Bearer {token}"}, listed]
        assert not stored.get("basic_user") and not stored.get("basic_password")
        form = scrape_form_fields(webui.get(FEED_PAGE, params=shown).text)
        assert [form[key] for key in ("auth", "bearer", "headers")] == ["bearer", "token", "X-List: full"]

        # as on the other firewall of an HA pair: the feed came over, its set did not
        helpers.php_eval(
            vm, f"config_del_path({helpers._php_str(SECTION)});\nwrite_config('pfBlockerNG smoke: no set');"
        )
        page = webui.get(FEED_PAGE, params=shown).text
        assert selected_options(page, "credential") == ["smokeset"]
        assert "smokeset (not on this firewall)" in page
        form = scrape_form_fields(webui.get(f"{PAGE}?act=edit&id=smokeset").text)
        assert (form["loaded"], form["id"], form["name-0"]) == ("", "smokeset", "")
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
        _drop_feeds(vm, "ipv4", "SmokePaid")


def test_the_pickers_select_the_stored_set_alone_when_two_names_are_equal_numbers(
    webui: WebUI, credentials: helpers.SmokeVM, fake_dns: _StubDnsServer
) -> None:
    """pfSense's Form_Select takes the names `1` and `01` as one value (#5748)."""
    vm = credentials
    for name in ("1", "01"):
        _save(webui, f"{PAGE}?act=edit", {"id": name, "name-0": "token", "value-0": "t0ken"})
    try:
        address = f"https://{helpers.unique_domain('pfbequal')}/l"
        _save_feed(webui, "ipv4", name="SmokeEqual", url=address, credential="1")
        feed = helpers.stored_feed(vm, "v4", "SmokeEqual")
        page = webui.get(FEED_PAGE, params={"type": "ipv4", "id": feed["id"]}).text
        assert selected_options(page, "credential") == ["1"]

        try:
            helpers.set_update_hooks(vm, [{"credential_sets": "01"}])
            hooks = webui.get("/pfblockerng/pfblockerng_hooks.php").text
            assert selected_options(hooks, "hook_credentials-0[]") == ["01"]
        finally:
            helpers.clear_update_hooks(vm)
    finally:
        _drop_feeds(vm, "ipv4", "SmokeEqual")


@pytest.mark.parametrize(
    ("gtype", "feed_id", "cells"),
    [
        ("ipv4", "bbc_c2", {"credential": "bambenek", "basic_user": "username", "basic_password": "password"}),
        ("dnsbl", "phishtank_r", {"credential": "phishtank"}),
        ("ipv4", "qfeeds_malware_ip", {"credential": "qfeeds"}),
    ],
)
def test_a_catalog_feed_is_added_with_the_credential_set_of_its_provider(
    webui: WebUI,
    credentials: helpers.SmokeVM,
    fake_dns: _StubDnsServer,
    gtype: str,
    feed_id: str,
    cells: dict[str, str],
) -> None:
    """The Feeds page's Add opens the group editor with the feed off, as this firewall has no such set yet."""
    vm = credentials
    feed = catalog_feed(gtype, feed_id)
    root = {"ipv4": CFG_IPV4, "dnsbl": CFG_DNSBL}[gtype]
    form = _form(webui, CATEGORY_PAGE, {"type": gtype, "act": "add", "atype": feed["id"]})
    assert (form["entry-0"], form["state-0"]) == (f"feed|{feed['id']}", "Disabled")
    try:
        _post(webui, CATEGORY_PAGE, form | {"aliasname": "smokecatalog", "save": "save"})
        stored = helpers.stored_feed(vm, "dnsbl" if gtype == "dnsbl" else "v4", feed["header"])
        assert (stored["id"], stored["url"]) == (feed["id"], feed["url"])
        assert {key: stored[key] for key in cells} == cells
        editor = webui.get(FEED_PAGE, params={"type": gtype, "id": feed["id"]}).text
        assert f'href="{PAGE}?act=edit&amp;id={cells["credential"]}"' in editor
        assert "does not have this credential set yet" in editor
        listed = row_containing(webui.get(f"{FEEDS_PAGE}?type={gtype}").text, f'href="{html.escape(feed["url"])}"')
        assert ">smokecatalog</a>" in listed, listed
    finally:
        _del_rowid(vm, root, int(str(form["rowid"])))
        _drop_feeds(vm, gtype, feed["header"])


def test_the_set_of_a_provider_is_offered_with_its_fields(webui: WebUI, credentials: helpers.SmokeVM) -> None:
    vm = credentials
    edit = f"{PAGE}?act=edit&id=qfeeds"
    listed = row_containing(webui.get(PAGE).text, "<code>qfeeds</code>")
    assert "Q-Feeds" in listed and "API token" in listed, listed
    assert f'href="{html.escape(registration_page("qfeeds"))}"' in listed, listed
    form = scrape_form_fields(webui.get(edit).text)
    assert (form["loaded"], form["id"], form["name-0"], form["value-0"]) == ("", "qfeeds", "api_token", "")

    marker = uuid.uuid4().hex
    _save(webui, edit, {"value-0": marker})
    assert _sets(vm) == {"qfeeds": {"api_token": marker}}
    again = {"id": "qfeeds", "name-0": "key", "value-0": "x"}
    page = _save(webui, f"{PAGE}?act=edit", again, refused="already exists")
    name = re.search(r'<input[^>]*\bname="id"[^>]*>', page)
    assert name and "qfeeds" in name[0] and "readonly" not in name[0], "a name typed and refused can be changed"


def test_a_key_in_a_feeds_source_is_moved_to_its_providers_set(webui: WebUI, credentials: helpers.SmokeVM) -> None:
    """The button, on a feed stored with its key in its source, as an earlier version stored it."""
    vm = credentials
    marker = uuid.uuid4().hex
    predefined = catalog_feed("ipv4", "qfeeds_malware_ip")
    feed = {
        "id": predefined["id"],
        "name": "QFeeds_Malware_IP",
        "url": predefined["url"].replace("{api_token}", marker),
        "format": "auto",
        "state": "Enabled",
        "cron": "EveryDay",
    }
    assert 'id="movekeys"' not in webui.get(PAGE).text, "nothing to move, nothing offered"
    path = helpers._php_str(helpers.CFG_IP_V4_FEEDS)
    try:
        seeded = helpers.php_eval(
            vm,
            f"config_set_path({path}, [...config_get_path({path}, []), {helpers._php_kv_array(feed)}]);\n"
            "write_config('pfBlockerNG smoke: a feed with its key in its source');\necho 'OK';",
        )
        assert seeded.returncode == 0 and "OK" in seeded.stdout, seeded.stderr

        page = webui.get(PAGE).text
        assert "IPv4 | QFeeds_Malware_IP" in page and marker not in page
        assert marker not in webui.get(f"{FEEDS_PAGE}?type=ipv4").text

        response = webui.post(PAGE, {}, submit=("move", "1"), timeout=120.0)
        assert response.status_code == 200 and not input_errors_block(response.text)
        assert "The keys were moved to credential sets." in response.text
        assert 'id="movekeys"' not in response.text and marker not in response.text
        assert _sets(vm) == {"qfeeds": {"api_token": marker}}
        moved = helpers.stored_feed(vm, "v4", "QFeeds_Malware_IP")
        assert (moved["url"], moved["credential"]) == (predefined["url"], "qfeeds")

        response = webui.post(PAGE, {}, submit=("move", "1"), timeout=120.0)
        assert "No feed has a key or login" in (input_errors_block(response.text) or "")
    finally:
        _drop_feeds(vm, "ipv4", "QFeeds_Malware_IP")


def test_a_providers_set_keeps_its_name_after_a_refused_save(webui: WebUI, credentials: helpers.SmokeVM) -> None:
    """The provider's feeds refer to the set by that name, so under another one they would stay without it."""
    page = _save(webui, f"{PAGE}?act=edit&id=qfeeds", {"value-0": "é"}, refused="ASCII")
    name = re.search(r'<input[^>]*\bname="id"[^>]*>', page)
    assert name and "qfeeds" in name[0] and "readonly" in name[0], name


def test_a_field_that_is_no_secret_shows_its_value(webui: WebUI, credentials: helpers.SmokeVM) -> None:
    """The catalog says which fields are no secret, such as a user name; the password beside it stays hidden."""
    edit = f"{PAGE}?act=edit&id=bambenek"
    _save(webui, edit, {"value-0": 'me&"<b>', "value-1": "s3cret"})
    page = webui.get(edit).text
    assert "me&amp;&quot;&lt;b&gt; is stored" in page
    assert "s3cret" not in page and "s3cret" not in webui.get(PAGE).text
    _save(webui, edit, {})
    assert _sets(credentials) == {"bambenek": {"username": 'me&"<b>', "password": "s3cret"}}
