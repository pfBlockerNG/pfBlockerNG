"""The setup wizard in a browser (issue #6106): its four pages, the choices that Back keeps, and the warning."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .conftest import mask_page_identity, wait_for_document_ready

sync_api = pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")
expect = sync_api.expect

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

WIZARD = "/wizard.php?xml=pfblockerng_wizard.xml"
CONFIG_BACKUP = "/root/pfb_wizard_browser_config.xml"
JS_TIMEOUT_MS = 10_000
CHOICES = ("spamhaus", "oisd", "adguard", "referral")
WARNING = "deletes all your pfBlockerNG settings"


@pytest.fixture
def kept_config(smoke_vm: helpers.SmokeVM) -> Iterator[None]:
    assert smoke_vm.ssh("/bin/cp", "/conf/config.xml", CONFIG_BACKUP).returncode == 0
    try:
        yield
    finally:
        helpers.restore_pfb_config_baseline(smoke_vm, snapshot_path=CONFIG_BACKUP)


def _shots(page: Page, screenshot_dir: Path, name: str) -> None:
    mask_page_identity(page)
    for width, height, size in ((1280, 900, "desktop"), (390, 844, "phone")):
        page.set_viewport_size({"width": width, "height": height})
        overflow = page.evaluate("document.documentElement.scrollWidth - document.documentElement.clientWidth")
        page.screenshot(path=str(screenshot_dir / f"wizard_{name}_{size}.png"), full_page=True)
        assert overflow <= 0, f"{name} scrolls sideways at {width}px"


def _press(page: Page, name: str, title: str) -> None:
    page.locator(f"button[name={name}]").click()
    expect(page.locator(".panel-title").first).to_have_text(title, timeout=JS_TIMEOUT_MS * 3)
    wait_for_document_ready(page)


def _checked(page: Page) -> tuple[str, ...]:
    return tuple(choice for choice in CHOICES if page.locator(f"#feed_{choice}").is_checked())


def test_the_wizard_from_the_first_page_to_the_last_and_back(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM, screenshot_dir: Path, kept_config: None
) -> None:
    """Given a box with a group of its own, the wizard warns on the first and the last page, starts with two feeds
    checked, keeps every answer on Back, and changes no setting when Skip leaves it."""
    page = browser_page
    group = "installedpackages/pfblockernggroupsv4/config/0/aliasname"
    helpers.config_set(smoke_vm, group, "smkmine")

    page.goto(webui.url(WIZARD), wait_until="domcontentloaded", timeout=JS_TIMEOUT_MS * 3)
    wait_for_document_ready(page)
    expect(page.locator(".alert-danger")).to_contain_text(WARNING)
    _shots(page, screenshot_dir, "start")

    _press(page, "next", "Networks")
    networks = page.locator("select[name='outbound_interface[]']")
    expect(networks).to_have_values(["lan"])
    _shots(page, screenshot_dir, "interfaces")
    networks.select_option([])
    page.locator("button[name=next]").click()
    expect(page.locator(".input-errors, .alert-danger").first).to_contain_text("Choose at least one of your networks.")
    networks.select_option(["lan"])

    _press(page, "next", "Feeds")
    assert _checked(page) == ("spamhaus", "oisd")
    _shots(page, screenshot_dir, "feeds")
    page.locator("#feed_adguard").check()
    page.locator("#feed_spamhaus").uncheck()

    _press(page, "next", "pfBlockerNG Finalize")
    body = page.locator(".panel-body").first
    expect(body.locator("li")).to_have_text(["OISD", "AdGuard DNS Filter"])
    expect(body.locator(".alert-danger")).to_contain_text(WARNING)
    box, finish = body.locator(".alert-danger").bounding_box(), page.locator("button[name=finish]").bounding_box()
    assert box is not None and finish is not None and 0 <= finish["y"] - box["y"] - box["height"] < 120, (box, finish)
    _shots(page, screenshot_dir, "finish")

    _press(page, "back", "Feeds")
    assert _checked(page) == ("oisd", "adguard")
    for choice in ("oisd", "adguard"):
        page.locator(f"#feed_{choice}").uncheck()
    _press(page, "back", "Networks")
    _press(page, "back", "pfBlockerNG Setup")
    _press(page, "next", "Networks")
    _press(page, "next", "Feeds")
    assert _checked(page) == (), "an empty choice did not survive Back"
    _press(page, "next", "pfBlockerNG Finalize")
    expect(body).to_contain_text("You chose no feed.")
    _shots(page, screenshot_dir, "finish_nothing")

    page.locator("button[name=skip]").click()
    page.wait_for_url("**/pfblockerng_general.php*", timeout=JS_TIMEOUT_MS * 3)
    assert helpers.config_get_state(smoke_vm, group) == (True, "smkmine")
