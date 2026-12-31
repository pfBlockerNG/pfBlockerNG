"""PR #4414 review round 4, in a browser: DNS General's custom server rows and DNS > Status's panels.

A row switched to Normal drops its Hostname; a row check that fails says so beside the kept result; the rows'
labels follow their numbers after Delete and Add; a recheck never moves the page. DNS > Status keeps its table when
Core does not answer, says nothing of a previous result it never had, and its 30 s refresh renews the upstream servers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_browser_dns import CUSTOM_ROWS_CFG, DNS_GENERAL_PAGE, DNS_STATUS_PAGE, ROWS_RESTORED, _row_check, _rows_value
from .test_browser_feeds import JS_TIMEOUT_MS, _open
from .test_render_smoke import _read_config_paths, _write_config_paths

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import Page, Route

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

ROW_CHECK = "**/pfblockerng_dns_general.php?ajax=dnsrow"
STATUS_CHECK = "**/pfblockerng_dns_status.php?ajax=check"
STATUS_REFRESH = "**/pfblockerng_dns_status.php?ajax=ddr"


@pytest.fixture
def two_rows(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """DNS General stores an Encrypted (DoT) row and a Normal row."""
    rows = [
        {"transport": "dot", "host": "dns.example", "address": "", "descr": ""},
        {"transport": "normal", "host": "", "address": "192.0.2.53", "descr": ""},
    ]
    prior = _read_config_paths(smoke_vm, ROWS_RESTORED)  # the rows, and the listener settings the first load seeds
    helpers.config_set(smoke_vm, CUSTOM_ROWS_CFG, _rows_value(rows))
    try:
        yield
    finally:
        _write_config_paths(smoke_vm, prior)


@pytest.fixture
def pfb_dns_on(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    """pfB-DNS is on in the configuration: DNS > Status asks for the check (Core need not serve)."""
    enable = helpers.dns_config_path("pfb_dns")
    original = helpers.config_get_state(smoke_vm, enable)
    helpers.config_set(smoke_vm, enable, "on")
    try:
        yield
    finally:
        helpers.config_restore_state(smoke_vm, enable, original)


def _answer(route: Route, html: str, **extra: object) -> None:
    route.fulfill(content_type="application/json", body=json.dumps({"errors": [], "html": html, **extra}))


def test_a_row_switched_to_normal_drops_its_hostname(browser_page: Page, webui: WebUI, two_rows: None) -> None:
    """Given an Encrypted (DoT) row with a Hostname, when it is switched to Normal, then its Hostname is empty."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    page.locator("#pfb_dns_server_transport-0").select_option("normal")
    assert page.locator("#pfb_dns_server_host-0").input_value() == "", "a Normal row kept its hidden Hostname"


def test_a_row_check_that_fails_says_so_beside_the_kept_result(
    browser_page: Page, webui: WebUI, two_rows: None
) -> None:
    """Given a row with a result, when its next check fails with a 500, then a warning shows and the result stays."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    check = _row_check(page, 0)
    page.route(ROW_CHECK, lambda route: _answer(route, '<p id="kept">kept</p>'))
    page.locator("#pfb_dns_server_address-0").fill("192.0.2.9")
    check.locator("#kept").wait_for(timeout=JS_TIMEOUT_MS)

    page.unroute(ROW_CHECK)
    page.route(ROW_CHECK, lambda route: route.fulfill(status=500, body=""))
    page.locator("#pfb_dns_server_address-0").fill("192.0.2.10")
    check.locator(".alert-warning").wait_for(timeout=JS_TIMEOUT_MS)
    assert check.locator("#kept").count() == 1, "the failed check lost the previous result"
    assert check.get_attribute("aria-busy") == "false"


def test_a_recheck_of_a_row_with_a_result_never_moves_the_page(
    browser_page: Page, webui: WebUI, two_rows: None
) -> None:
    """Given a row with a result, while its next check runs, the row keeps its height."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    check = _row_check(page, 0)
    page.route(ROW_CHECK, lambda route: _answer(route, '<p id="kept">kept</p>'))
    page.locator("#pfb_dns_server_address-0").fill("192.0.2.9")
    check.locator("#kept").wait_for(timeout=JS_TIMEOUT_MS)
    before = check.bounding_box()

    page.unroute(ROW_CHECK)
    held: list[Route] = []
    page.route(ROW_CHECK, lambda route: held.append(route))
    with page.expect_request(ROW_CHECK, timeout=JS_TIMEOUT_MS):
        page.locator("#pfb_dns_server_address-0").fill("192.0.2.10")
    assert check.get_attribute("aria-busy") == "true"
    after = check.bounding_box()
    assert before and after and after["height"] == before["height"], f"the row moved: {before} then {after}"


def test_the_rows_labels_follow_their_numbers_after_delete_and_add(
    browser_page: Page, webui: WebUI, two_rows: None
) -> None:
    """Given two rows, when the first is deleted and a row added, then each row's labels name its place."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    page.locator("#deleterow0").click()
    page.locator("#addrow").click()
    page.wait_for_function("() => document.querySelectorAll('.repeatable').length === 2", timeout=JS_TIMEOUT_MS)
    labels = page.evaluate(
        """() => Array.from(document.querySelectorAll('.repeatable')).map(group =>
            Array.from(group.querySelectorAll('[aria-label]')).map(el => el.getAttribute('aria-label')))"""
    )
    for n, row in enumerate(labels, start=1):
        assert row and all(f"server {n} " in label.lower() + " " for label in row), f"row {n}: {row}"


def test_the_rows_labels_follow_their_numbers_after_a_delete_alone(
    browser_page: Page, webui: WebUI, two_rows: None
) -> None:
    """Given two rows, when the first is deleted and nothing added, then the remaining row's labels say server 1."""
    page = browser_page
    _open(page, webui, DNS_GENERAL_PAGE)
    page.locator("#deleterow0").click()
    page.wait_for_function("() => document.querySelectorAll('.repeatable').length === 1", timeout=JS_TIMEOUT_MS)
    # The page numbers the rows again after pfSense removed one, the Delete button last (#6172).
    delete = page.locator(".repeatable [id^='deleterow']")
    sync_api.expect(delete).to_have_attribute("aria-label", "Delete server 1", timeout=JS_TIMEOUT_MS)
    labels = page.evaluate(
        """() => Array.from(document.querySelector('.repeatable').querySelectorAll('[aria-label]'))
            .map(el => el.getAttribute('aria-label'))"""
    )
    assert labels and all("server 1 " in label.lower() + " " for label in labels), f"the remaining row: {labels}"


def test_dns_status_keeps_its_table_when_core_does_not_answer(
    browser_page: Page, webui: WebUI, pfb_dns_on: None
) -> None:
    """Given DNS > Status with a table, when Check Again gets Core not answering, then the table and its time stay."""
    page = browser_page
    first = '<div class="table-responsive"><table id="first"></table></div>'
    page.route(STATUS_CHECK, lambda route: _answer(route, first, ok=True, checkedAt="01:02:03"))
    _open(page, webui, DNS_STATUS_PAGE)
    body = page.locator("#pfb-dns-servercheck-body")
    body.locator("#first").wait_for(state="attached", timeout=JS_TIMEOUT_MS)  # an empty table: never visible
    at = page.locator("#pfb-dns-servercheck-at").inner_text()
    assert at == "Checked at 01:02:03", f"the time is the box's: {at!r}"

    page.unroute(STATUS_CHECK)
    down = '<div class="alert alert-warning">Core did not answer</div>'
    page.route(STATUS_CHECK, lambda route: _answer(route, down, ok=False, checkedAt=""))
    page.locator("#pfb-dns-servercheck-again").click()
    body.locator(".alert-warning").wait_for(timeout=JS_TIMEOUT_MS)
    assert body.locator("#first").count() == 1, "the table was replaced by Core not answering"
    assert page.locator("#pfb-dns-servercheck-at").inner_text() == at


def test_dns_status_says_nothing_of_a_previous_result_it_never_had(
    browser_page: Page, webui: WebUI, pfb_dns_on: None
) -> None:
    """Given DNS > Status, when its first check fails, then the warning claims no kept result."""
    page = browser_page
    page.route(STATUS_CHECK, lambda route: route.fulfill(status=500, body=""))
    _open(page, webui, DNS_STATUS_PAGE)
    warning = page.locator("#pfb-dns-servercheck-body .alert-warning")
    warning.wait_for(timeout=JS_TIMEOUT_MS)
    assert "previous result" not in warning.inner_text()


def test_dns_status_renews_the_upstream_servers_with_its_refresh(browser_page: Page, webui: WebUI) -> None:
    """Given DNS > Status, when its 30 s refresh answers, then the Upstream Servers panel is the refreshed one."""
    page = browser_page

    def renewed(route: Route) -> None:
        reply = route.fetch()
        body = reply.json()
        body["upstreams"] = '<div class="panel panel-default" id="pfb-dns-upstreams"><p id="renewed">renewed</p></div>'
        route.fulfill(response=reply, body=json.dumps(body))

    page.clock.install()
    _open(page, webui, DNS_STATUS_PAGE)
    page.route(STATUS_REFRESH, renewed)
    page.clock.run_for(30000)
    page.locator("#pfb-dns-upstreams #renewed").wait_for(timeout=JS_TIMEOUT_MS)
    assert page.locator("#pfb-dns-upstreams").count() == 1
