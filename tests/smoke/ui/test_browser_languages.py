"""Tier-B: every page in each language of i18n/ (issue #6371): it shows the language, and what fits in English fits."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from tests.smoke import helpers

from .conftest import mask_page_identity, wait_for_document_ready
from .test_render_smoke import PAGE_TABLE

pytest.importorskip("playwright.sync_api", reason="playwright not installed (Tier-B browser dep)")

if TYPE_CHECKING:
    from collections.abc import Iterator

    from playwright.sync_api import BrowserContext, Page

    from tests.smoke.smoke_vm import SmokeVM

    from .webui import WebUI

pytestmark = pytest.mark.ui_browser

TEXTS = Path(__file__).parents[3] / "src/usr/local/pkg/pfblockerng/i18n"
ENGLISH: dict[str, str] = json.loads((TEXTS / "en.json").read_text(encoding="utf-8"))
LANGUAGES = sorted(path.stem for path in TEXTS.glob("*.json") if path.stem != "en")
# What pfSense calls a language whose file is named for the base language alone.
PFSENSE_LANGUAGE = {"fr": "fr_FR"}

# The GeoIP pages (pfblockerng_Africa.php and so on) are one template: the first stands for all.
_GEOIP = [page for page in PAGE_TABLE if re.search(r"/pfblockerng_[A-Z]", page.path)]
PAGES = [page for page in PAGE_TABLE if page not in _GEOIP[1:]]

# The index and the text of each control or heading that is wider than its box, and the page when it scrolls sideways.
_TOO_WIDE = """() => {
    const names = 'button, .btn, label, .control-label, .panel-title, .nav > li > a, th';
    const boxes = [...document.querySelectorAll(names)];
    const wide = boxes.map((box, index) => [index, box.innerText.trim()])
        .filter(([index]) => boxes[index].clientWidth > 0 && boxes[index].scrollWidth > boxes[index].clientWidth + 1);
    const root = document.documentElement;
    return root.scrollWidth > root.clientWidth + 1 ? [...wide, [-1, 'the page']] : wide;
}"""


def _sweep(page: Page, webui: WebUI, shots: Path, language: str) -> dict[str, tuple[str, dict[int, str]]]:
    """The visible text of each page, and what is too wide on it."""
    seen = {}
    for entry in PAGES:
        page.goto(webui.url(entry.path.format(domain="example.com")), wait_until="load", timeout=30_000)
        assert page.locator("#usernamefld").count() == 0, f"{entry.path} shows the login form"
        wait_for_document_ready(page, require_jquery=False)  # the widget and the Threat Source page load none
        page.evaluate(
            "document.querySelectorAll('.collapse').forEach(box => box.classList.add('in'))"
        )  # folded sections
        seen[entry.name] = (page.locator("body").inner_text(), dict(page.evaluate(_TOO_WIDE)))
        mask_page_identity(page)
        page.screenshot(path=str(shots / f"language-{language}-{entry.name}.png"), full_page=True)
    return seen


@pytest.fixture(scope="module")
def in_english(
    browser_context: BrowserContext, webui: WebUI, screenshot_dir: Path
) -> Iterator[dict[str, tuple[str, dict[int, str]]]]:
    page = browser_context.new_page()
    try:
        yield _sweep(page, webui, screenshot_dir, "en")
    finally:
        page.close()


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_page_shows_the_language_and_fits(
    language: str,
    in_english: dict[str, tuple[str, dict[int, str]]],
    browser_page: Page,
    webui: WebUI,
    smoke_vm: SmokeVM,
    screenshot_dir: Path,
) -> None:
    """
    Given: pfSense is set to a language that has a file.
    When:  each page opens.
    Then:  it shows a text of the file besides its tabs, and no label, button, tab or heading is cut off
           that fits in English.
    """
    texts = json.loads((TEXTS / f"{language}.json").read_text(encoding="utf-8"))
    own = {
        " ".join(text.split())
        for key, text in texts.items()
        if len(text) > 12 and text != ENGLISH[key] and not re.search(r"[*`{]", text)
    }
    own -= {text for key, text in texts.items() if key.startswith("tab.")}
    helpers.config_set(smoke_vm, "system/language", PFSENSE_LANGUAGE.get(language, language))

    faults = []
    for name, (shown, wide) in _sweep(browser_page, webui, screenshot_dir, language).items():
        flat = " ".join(shown.split())
        if in_english[name][0].strip() and not any(text in flat for text in own):
            faults.append(f"{name}: no text of {language}.json")
        faults += [f"{name}: too wide: {text}" for index, text in wide.items() if index not in in_english[name][1]]
    assert faults == []
