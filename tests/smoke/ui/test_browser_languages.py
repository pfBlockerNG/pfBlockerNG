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

# The index and the text of each control or heading that is cut off, and the page when it scrolls sideways. A text is
# cut off when it is wider than its box, when its box leaves the panel, when another button covers it, and when it is a
# hint wider than its empty field. The notice on General, which English does not have, comes last: the other indices
# are then those of the English page.
_CUT_OFF = """() => {
    const names = 'button, .btn, label, .control-label, .panel-title, .nav > li > a, th, input[placeholder]';
    const all = [...document.querySelectorAll(names)];
    const isNotice = box => box.closest('.form-group')?.querySelector('a[href$="/pfBlockerNG/issues"]');
    const boxes = [...all.filter(box => !isNotice(box)), ...all.filter(isNotice)];
    const pen = document.createElement('canvas').getContext('2d');
    const hintIsWider = box => {
        const style = getComputedStyle(box);
        pen.font = style.font;
        const room = box.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        return pen.measureText(box.placeholder).width > room + 1;
    };
    const buttons = boxes.filter(box => box.matches('button, .btn')).map(box => [box, box.getBoundingClientRect()]);
    const isCovered = box => {
        const a = box.getBoundingClientRect();
        return buttons.some(([other, b]) => other !== box && a.left < b.right - 1 && b.left < a.right - 1
            && a.top < b.bottom - 1 && b.top < a.bottom - 1);
    };
    const leavesPanel = box => {
        const [a, b] = [box, box.closest('.panel') || box].map(one => one.getBoundingClientRect());
        // The padding of a form label is outside the panel in every language
        const inset = side => box.matches('button, .btn') ? 0 : parseFloat(getComputedStyle(box)['padding' + side]);
        return a.left + inset('Left') < b.left - 1 || a.right - inset('Right') > b.right + 1;
    };
    const isCut = box => box.scrollWidth > box.clientWidth + 1 || leavesPanel(box)
        || (box.matches('input') ? !box.value && hintIsWider(box) : box.matches('button, .btn') && isCovered(box));
    const cut = boxes.map((box, index) => [index, box.placeholder || box.innerText.trim()])
        .filter(([index]) => boxes[index].clientWidth > 0 && isCut(boxes[index]));
    const root = document.documentElement;
    return root.scrollWidth > root.clientWidth + 1 ? [...cut, [-1, 'the page']] : cut;
}"""


def _sweep(page: Page, webui: WebUI, shots: Path, language: str) -> dict[str, tuple[str, dict[int, str]]]:
    """The visible text of each page, and what is cut off on it."""
    seen = {}
    for entry in PAGES:
        page.goto(webui.url(entry.path.format(domain="example.com")), wait_until="load", timeout=30_000)
        assert page.locator("#usernamefld").count() == 0, f"{entry.path} shows the login form"
        wait_for_document_ready(page, require_jquery=False)  # the widget and the Threat Source page load none
        page.evaluate(
            """() => {
                document.querySelectorAll('.collapse').forEach(box => box.classList.add('in'));
                document.querySelectorAll('details').forEach(box => { box.open = true; });
            }"""
        )  # folded sections
        seen[entry.name] = (page.locator("body").inner_text(), dict(page.evaluate(_CUT_OFF)))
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
    Then:  it shows a text of the file besides its tabs, and no label, button, tab, heading or hint is
           cut off that fits in English.
    """
    texts = json.loads((TEXTS / f"{language}.json").read_text(encoding="utf-8"))
    own = {
        " ".join(text.split())
        for key, text in texts.items()
        if len(text) > 12 and text != ENGLISH[key] and not re.search(r"[*`{]", text)
    }
    own -= {text for key, text in texts.items() if key.startswith("tab.")}
    helpers.config_set(smoke_vm, "system/language", language if "_" in language else PFSENSE_LANGUAGE[language])

    faults = []
    for name, (shown, cut) in _sweep(browser_page, webui, screenshot_dir, language).items():
        flat = " ".join(shown.split())
        if in_english[name][0].strip() and not any(text in flat for text in own):
            faults.append(f"{name}: no text of {language}.json")
        faults += [f"{name}: cut off: {text}" for index, text in cut.items() if index not in in_english[name][1]]
    assert faults == []
