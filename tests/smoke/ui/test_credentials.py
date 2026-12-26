"""Tier-B proof of Feeds > Credentials and of a feed's use of a credential set (issue #4983).

Marker ``ui_e2e``: both pages are driven through their real forms (CSRF round trip) on the smoke VM, and config.xml is
read back.

* A set is stored with its values as typed; no page ever renders a value; a blank value is kept, and Clear removes it.
* A set that a feed names is not deleted; one that no feed names is.
* The Groups editor stores how a feed uses a set with that feed, whichever row it is posted in, and refuses an enabled
  feed whose set lacks a value it needs.
* A feed added from the catalog uses its provider's set, the Credentials page offers that set with its fields, and the
  Feeds page finds the feed whether its key is in the set or still in its source.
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
from urllib.parse import urlsplit

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed, registration_page
from .render_oracle import input_errors_block
from .test_category_edit import CATEGORY_PAGE, CFG_IPV4, _del_rowid, _free_rowid, _ipv4_payload, _post_form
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
    secret = f' p&<">{uuid.uuid4().hex} '
    marker = secret[6:-1]
    edit = f"{PAGE}?act=edit&id=smokeset"

    page = _save(
        webui,
        f"{PAGE}?act=edit",
        {"id": "smokeset", "name-0": "token", "value-0": secret, "name-1": "user", "value-1": "me"},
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
    path = f"{CFG_IPV4}/{rowid}/row"
    host = helpers.unique_domain("pfbpaid")
    paid = {
        "format": "auto",
        "state": "Disabled",
        "url": f"https://{host}/list?key={{token}}",
        "id": str(uuid.uuid4()),
        "header": "SmokePaid",
        "credential": "smokeset",
        "basic_user": "user",
        "basic_password": "token",
        "headers": 'X-Key: {token}&"a" | X-List: full',
    }
    free = {
        "format": "auto",
        "state": "Disabled",
        "url": f"https://{helpers.unique_domain('pfbfree')}/l",
        "id": str(uuid.uuid4()),
        "header": "SmokeFree",
    }

    def post(*rows: dict[str, str], refused: bool | str = False) -> None:
        fields = {f"{key}-{i}": value for i, row in enumerate(rows) for key, value in row.items()}
        _post_form(webui, _ipv4_payload(rowid, "smokecredset", **fields), expect_rejection=refused)

    stored = paid | {
        "headers": {"item": [{"name": "X-Key", "value": '{token}&"a"'}, {"name": "X-List", "value": "full"}]},
    }
    try:
        post(paid, free)
        assert _read_json(vm, path) == [stored, free]
        page = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text
        assert "X-Key: {token}&amp;&quot;a&quot; | X-List: full" in page
        assert "t0ken" not in page

        post(free, paid)
        assert _read_json(vm, path) == [free, stored], "the set goes with its feed, not with its row"

        post(paid | {"state": "Enabled"}, refused="has no value for user")
        assert fake_dns.received(host), f"the save's lookup missed the fake DNS: {fake_dns.queries()}"
        assert _read_json(vm, path) == [free, stored], "a refused save stores nothing"

        response = webui.post(PAGE, {"id": "smokeset"}, submit=("delete", "1"), timeout=120.0)
        errors = input_errors_block(response.text) or ""
        assert "in use" in errors and "IPv4: smokecredset / SmokePaid" in errors, errors
        assert list(_sets(vm)) == ["smokeset"]

        bearer = free | {"credential": "smokeset", "auth": "bearer", "basic_user": "user", "headers": "X-List: full"}
        post(bearer, refused="Bearer token needs")
        post(bearer | {"bearer": "token"})
        authorization = {"name": "Authorization", "value": "Bearer {token}"}
        assert _read_json(vm, path) == [
            free | {"credential": "smokeset", "headers": {"item": [authorization, {"name": "X-List", "value": "full"}]}}
        ]
        form = scrape_form_fields(webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text)
        assert [form[f"{k}-0"] for k in ("auth", "bearer", "headers")] == ["bearer", "token", "X-List: full"]

        # as on the other firewall of an HA pair: the feed came over, its set did not
        helpers.php_eval(
            vm, f"config_del_path({helpers._php_str(SECTION)});\nwrite_config('pfBlockerNG smoke: no set');"
        )
        editor = f'href="{PAGE}?act=edit&amp;id=smokeset"'
        assert editor in webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text
        form = scrape_form_fields(webui.get(f"{PAGE}?act=edit&id=smokeset").text)
        assert (form["loaded"], form["id"], form["name-0"]) == ("", "smokeset", "")

        post(free)
        assert _read_json(vm, path) == [free]
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


def test_the_pickers_select_the_stored_set_alone_when_two_names_are_equal_numbers(
    webui: WebUI, credentials: helpers.SmokeVM
) -> None:
    """pfSense's Form_Select takes the names `1` and `01` as one value (#5748)."""
    vm = credentials
    for name in ("1", "01"):
        _save(webui, f"{PAGE}?act=edit", {"id": name, "name-0": "token", "value-0": "t0ken"})
    rowid = _free_rowid(vm, CFG_IPV4)
    feed = {
        "format": "auto",
        "state": "Disabled",
        "url": f"https://{helpers.unique_domain('pfbequal')}/l",
        "header": "SmokeEqual",
        "credential": "1",
    }

    try:
        _post_form(webui, _ipv4_payload(rowid, "smokeequalset", **{f"{k}-0": v for k, v in feed.items()}))
        page = webui.get(CATEGORY_PAGE, params={"type": "ipv4", "rowid": str(rowid)}).text
        assert selected_options(page, "credential-0") == ["1"]

        try:
            helpers.set_update_hooks(vm, [{"credential_sets": "01"}])
            hooks = webui.get("/pfblockerng/pfblockerng_hooks.php").text
            assert selected_options(hooks, "hook_credentials-0[]") == ["01"]
        finally:
            helpers.clear_update_hooks(vm)
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


def _added_row(webui: WebUI, ftype: str, legacy_id: str) -> tuple[str, dict[str, str]]:
    """The page that the Feeds page's Add of this feed opens, and the row it fills in, by column."""
    feed = catalog_feed(ftype, legacy_id)
    header = feed["header"]
    response = webui.get(f"{CATEGORY_PAGE}?type={ftype}&act=add&atype={feed['id']}")
    assert response.status_code == 200 and not looks_like_login_page(response.text)
    fields = {k: v for k, v in scrape_form_fields(response.text).items() if isinstance(v, str)}
    index = next(k.removeprefix("header-") for k, v in fields.items() if k.startswith("header-") and v == header)
    return response.text, {k.removesuffix(f"-{index}"): v for k, v in fields.items() if k.endswith(f"-{index}")}


def test_a_catalog_feed_is_added_with_the_credential_set_of_its_provider(
    webui: WebUI, credentials: helpers.SmokeVM, fake_dns: _StubDnsServer
) -> None:
    vm = credentials
    _, basic = _added_row(webui, "ipv4", "bbc_c2")
    assert basic["url"] == catalog_feed("ipv4", "bbc_c2")["url"]
    assert [basic[k] for k in ("credential", "basic_user", "basic_password")] == ["bambenek", "username", "password"]
    _, alternate = _added_row(webui, "dnsbl", "phishtank_r")
    assert alternate["url"] == catalog_feed("dnsbl", "phishtank_r")["url"]
    assert alternate["credential"] == "phishtank"

    page, qfeeds = _added_row(webui, "ipv4", "qfeeds_malware_ip")
    assert qfeeds["state"] == "Disabled" and qfeeds["credential"] == "qfeeds"
    edit = f"{PAGE}?act=edit&id=qfeeds"
    assert "credentials are not on this firewall" in page and f'href="{edit.replace("&", "&amp;")}">Q-Feeds</a>' in page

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

    link = f'href="{qfeeds["url"].replace("&", "&amp;")}"'
    rowid = _free_rowid(vm, CFG_IPV4)
    try:
        row = {f"{k}-0": v for k, v in (qfeeds | {"state": "Hold"}).items()}
        fake_dns.reset_queries()
        _post_form(webui, _ipv4_payload(rowid, "smokecatalog", **row))
        assert fake_dns.received(urlsplit(qfeeds["url"]).hostname), (
            f"the save's lookup missed the fake DNS: {fake_dns.queries()}"
        )
        stored = _read_json(vm, f"{CFG_IPV4}/{rowid}/row")
        assert isinstance(stored, list) and stored[0]["credential"] == "qfeeds" and marker not in stored[0]["url"]
        feeds = webui.get("/pfblockerng/pfblockerng_feeds.php?type=ipv4").text
        assert "Feed exists in [ smokecatalog ]" in row_containing(feeds, link)

        # as a feed added before the catalog had credential sets holds its key
        old = {"format": "auto", "state": "Disabled", "credential": "", "header": "QFeeds_Malware_IP"}
        old["url"] = qfeeds["url"].replace("{api_token}", "0ldkey")
        path = helpers._php_str(f"{CFG_IPV4}/{rowid}/row")
        store = f"config_set_path({path}, [json_decode({helpers._php_str(json.dumps(old))}, TRUE)]);\n"
        result = helpers.php_eval(vm, store + "write_config('pfBlockerNG smoke: a feed without an ID');\necho 'OK';")
        assert result.returncode == 0 and "OK" in result.stdout, result.stderr
        feeds = webui.get("/pfblockerng/pfblockerng_feeds.php?type=ipv4").text
        assert "Feed exists in [ smokecatalog ] with its own source but is Disabled" in row_containing(feeds, link)
        assert "0ldkey" not in feeds
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


def test_a_key_in_a_feeds_source_is_moved_to_its_providers_set(webui: WebUI, credentials: helpers.SmokeVM) -> None:
    """The button, on a feed stored with its key in its source."""
    vm = credentials
    marker = uuid.uuid4().hex
    source = catalog_feed("ipv4", "qfeeds_malware_ip")["url"]
    feed = {
        "format": "auto",
        "state": "Disabled",
        "url": source.replace("{api_token}", marker),
        "header": "QFeeds_Malware_IP",
    }
    assert 'id="movekeys"' not in webui.get(PAGE).text, "nothing to move, nothing offered"
    rowid = _free_rowid(vm, CFG_IPV4)
    path = f"{CFG_IPV4}/{rowid}/row"
    try:
        _post_form(webui, _ipv4_payload(rowid, "smokemove", **{f"{k}-0": v for k, v in feed.items()}))
        stored = _read_json(vm, path)
        assert isinstance(stored, list) and stored == [feed | {"id": stored[0].get("id")}]
        assert uuid.UUID(stored[0]["id"]).version == 4

        page = webui.get(PAGE).text
        assert "IPv4 | smokemove | QFeeds_Malware_IP" in page and marker not in page

        response = webui.post(PAGE, {}, submit=("move", "1"), timeout=120.0)
        assert response.status_code == 200 and not input_errors_block(response.text)
        assert "The keys were moved to credential sets." in response.text
        assert 'id="movekeys"' not in response.text and marker not in response.text
        assert _sets(vm) == {"qfeeds": {"api_token": marker}}
        # with exactly the catalog's source now, the feed takes it from there
        linked = {
            "catalog_feed": catalog_feed("ipv4", "qfeeds_malware_ip")["id"],
            "catalog_source": "on",
            "catalog_script": "on",
        }
        assert _read_json(vm, path) == [stored[0] | {"url": source, "credential": "qfeeds"} | linked]

        response = webui.post(PAGE, {}, submit=("move", "1"), timeout=120.0)
        assert "No feed has a key or login" in (input_errors_block(response.text) or "")
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)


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
