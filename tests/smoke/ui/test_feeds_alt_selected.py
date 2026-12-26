"""The Feeds page's choice of an alternate, stored by ID (issues #1076 and #6119).

The choice is ``installedpackages/pfblockerngglobal/feed_alt_<ID of the feed>`` with the ID of the alternate, and the
group that is added next has it. The keys come from the catalog, so a request cannot make a path of its own in the
configuration (off-appliance: ``tests/php/FeedsAltSelectedKeyTest.php``).
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .feeds_catalog import catalog_feed
from .test_feeds import FEEDS_PAGE_IPV4, _config_del
from .webui import looks_like_login_page, scrape_form_fields

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

_GLOBAL = "installedpackages/pfblockerngglobal"
_EDITOR = "/pfblockerng/pfblockerng_category_edit.php?type=ipv4&act=addgroup&atype=SFS"


@pytest.fixture
def choice(smoke_vm: helpers.SmokeVM) -> Iterator[str]:
    """Where the choice for the feed SFS_IPs is stored, with none before and after."""
    path = f"{_GLOBAL}/feed_alt_{catalog_feed('ipv4', 'sfs_ips')['id']}"
    _config_del(smoke_vm, path)
    yield path
    _config_del(smoke_vm, path)


def _added(webui: WebUI) -> list[str]:
    """The catalog feeds of the group that the Feeds page's Add of SFS fills in."""
    fields = scrape_form_fields(webui.get(_EDITOR).text)
    return [str(v).removeprefix("own:") for k, v in fields.items() if k.startswith("catalog_source-")]


def test_the_chosen_alternate_is_stored_by_its_id_and_added_with_its_group(
    webui: WebUI, smoke_vm: helpers.SmokeVM, choice: str
) -> None:
    feed, alternate = catalog_feed("ipv4", "sfs_ips")["id"], catalog_feed("ipv4", "sfs_7d")["id"]
    assert _added(webui) == [feed]

    response = webui.post(FEEDS_PAGE_IPV4, {f"alt_{feed}": alternate}, timeout=120.0)
    assert not looks_like_login_page(response.text)
    assert helpers.config_get(smoke_vm, choice) == alternate
    assert f'value="{alternate}" checked="checked"' in webui.get(FEEDS_PAGE_IPV4).text
    assert _added(webui) == [alternate]

    response = webui.post(FEEDS_PAGE_IPV4, {f"alt_{feed}": "SFS_30d"}, timeout=120.0)
    assert "Invalid alternate feed" in response.text
    assert helpers.config_get(smoke_vm, choice) == alternate


def test_a_path_in_a_posted_name_writes_no_config_node(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    spliced = f"{_GLOBAL}/feed_alt_iss1076crafted"
    _config_del(smoke_vm, spliced)
    try:
        response = webui.post(FEEDS_PAGE_IPV4, {"alt_iss1076crafted/b": "EvilWord"}, timeout=120.0)
        assert not looks_like_login_page(response.text)
        assert helpers.config_get(smoke_vm, spliced) == ""
        assert helpers.config_get(smoke_vm, f"{spliced}/b") == ""
    finally:
        _config_del(smoke_vm, spliced)
