"""PR #4414 (CodeRabbit), in a browser: a DNS General row check Core did not answer keeps the row's previous result."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_dns import CUSTOM_ROWS_CFG, DNS_GENERAL_PAGE, ROWS_RESTORED, _row_check, _rows_value
from .test_browser_feeds import JS_TIMEOUT_MS, _open
from .test_render_smoke import _read_config_paths, _write_config_paths

pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import Page, Route

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

ROW_CHECK = "**/pfblockerng_dns_general.php?ajax=dnsrow"


@pytest.fixture
def normal_row(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """DNS General stores one Normal row."""
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)  # the rows, and the listener settings the first load seeds
    row = {"transport": "normal", "host": "", "address": "192.0.2.53", "descr": ""}
    helpers.config_set(smoke_vm, CUSTOM_ROWS_CFG, _rows_value([row]))
    try:
        yield
    finally:
        _write_config_paths(smoke_vm, prior)


def _answer(route: Route, **reply: object) -> None:
    route.fulfill(content_type="application/json", body=json.dumps(reply))


def test_a_row_check_core_did_not_answer_keeps_the_previous_result_beside_the_warning(
    browser_page: Page, webui: WebUI, normal_row: None
) -> None:
    """Given a row with a result, when its next check comes back with Core not answering (ok false), then the warning
    shows and the previous result stays."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    check = _row_check(page, 0)
    page.route(ROW_CHECK, lambda route: _answer(route, ok=True, errors=[], html='<p id="kept">kept</p>'))
    page.locator("#pfb_dns_server_address-0").fill("192.0.2.9")
    check.locator("#kept").wait_for(timeout=JS_TIMEOUT_MS)

    page.unroute(ROW_CHECK)
    down = '<div class="alert alert-warning">The server was not checked: the pfBlockerNG service did not answer.</div>'
    page.route(ROW_CHECK, lambda route: _answer(route, ok=False, errors=[], html=down))
    page.locator("#pfb_dns_server_address-0").fill("192.0.2.10")
    check.locator(".alert-warning").wait_for(timeout=JS_TIMEOUT_MS)
    assert check.locator("#kept").count() == 1, "Core not answering replaced the previous result"
    assert check.get_attribute("aria-busy") == "false"
