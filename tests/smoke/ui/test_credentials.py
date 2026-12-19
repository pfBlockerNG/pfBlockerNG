"""Tier-B proof of Feeds > Credentials and of a feed's use of a credential set (issue #4983).

Marker ``ui_e2e``: both pages are driven through their real forms (CSRF round trip) on the smoke VM, and config.xml is
read back.

* A set is stored with its values as typed; no page ever renders a value; a blank value is kept, and Clear removes it.
* A set that a feed names is not deleted; one that no feed names is.
* The Groups editor stores how a feed uses a set with that feed, whichever row it is posted in, and refuses an enabled
  feed whose set lacks a value it needs.
"""

from __future__ import annotations

import base64
import json
import uuid
from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import input_errors_block
from .test_category_edit import CATEGORY_PAGE, CFG_IPV4, _del_rowid, _free_rowid, _ipv4_payload, _post_form
from .webui import looks_like_login_page

if TYPE_CHECKING:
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

    _save(webui, edit, {"clear-0": "on", "value-1": "you"})
    assert _sets(vm) == {"smokeset": {"token": "", "user": "you"}}
    assert "(no value)" in webui.get(PAGE).text

    response = webui.post(PAGE, {"id": "smokeset"}, submit=("delete", "1"), timeout=120.0)
    assert response.status_code == 200 and not input_errors_block(response.text)
    assert "The credential set was deleted." in response.text and "run at the next Update" not in response.text
    assert _sets(vm) == {}


def test_a_feed_stores_its_use_of_a_set_and_the_set_in_use_is_not_deleted(
    webui: WebUI, credentials: helpers.SmokeVM
) -> None:
    vm = credentials
    _save(
        webui,
        f"{PAGE}?act=edit",
        {"id": "smokeset", "name-0": "token", "value-0": "t0ken", "name-1": "user", "value-1": ""},
    )
    rowid = _free_rowid(vm, CFG_IPV4)
    path = f"{CFG_IPV4}/{rowid}/row"
    paid = {
        "format": "auto",
        "state": "Disabled",
        "url": f"https://{helpers.unique_domain('pfbpaid')}/list?key={{token}}",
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
        assert _read_json(vm, path) == [free, stored], "a refused save stores nothing"

        response = webui.post(PAGE, {"id": "smokeset"}, submit=("delete", "1"), timeout=120.0)
        errors = input_errors_block(response.text) or ""
        assert "in use" in errors and "IPv4: smokecredset / SmokePaid" in errors, errors
        assert list(_sets(vm)) == ["smokeset"]

        post(free)
        assert _read_json(vm, path) == [free]
    finally:
        _del_rowid(vm, CFG_IPV4, rowid)
