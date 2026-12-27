"""Tier-A render markers for dark-theme legibility (www colour pairing).

These pages 500'd during the GUI campaign with only php -l green. ui_render
is the tier that sees a loaded page.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

# Path -> a marker the page emits only when it actually rendered.
_LIST_PAGES: dict[str, str] = {
    "/pfblockerng/pfblockerng_dnsbl.php": "Clients That Bypass DNSBL",
    "/pfblockerng/pfblockerng_ip.php": "IP Configuration",
    "/pfblockerng/pfblockerng_log.php": "Log/File Browser selections",
    "/pfblockerng/pfblockerng_edit_hooks.php": "Load an Existing Hook Script",
    "/pfblockerng/pfblockerng_edit_list_scripts.php": "Load an Existing List Script",
    "/pfblockerng/pfblockerng_category_edit.php?type=ipv4": "Order of the Entries",
    "/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed": "Custom Source",
    # issue #3035: the Feeds page paints alternating row backgrounds from
    # $tr_style. It was absent from this list, so a full-green run of this file
    # proved nothing about it -- 12 passed while no test opened the page.
    "/pfblockerng/pfblockerng_feeds.php": "Predefined Feeds",
}


def test_update_log_viewer_pins_a_light_pane_with_foreground(webui: WebUI) -> None:
    resp = webui.get("/pfblockerng/pfblockerng_update.php")
    assert resp.status_code == 200
    assert "background-color: #fafafa" in resp.text
    assert "color: #212121" in resp.text


def test_support_logo_uses_the_shield_viewbox(webui: WebUI) -> None:
    resp = webui.get("/pfblockerng/pfblockerng_general.php")
    assert resp.status_code == 200
    assert 'viewBox="0 0 256 256"' in resp.text
    assert 'viewBox="128 172 384 384"' not in resp.text
    assert 'class="col-sm-9"' in resp.text
    assert 'class="col-sm-3"' in resp.text


def test_list_textareas_do_not_force_unpaired_fafafa(webui: WebUI) -> None:
    for path, marker in _LIST_PAGES.items():
        resp = webui.get(path)
        assert resp.status_code == 200, path
        assert marker in resp.text, path
        assert "background:#fafafa" not in resp.text, path


# A boundary before "style", or data-style="…" is read as a style attribute and its
# value judged as one. Both quote delimiters, or a single-quoted style slips the check.
_INLINE_STYLE = re.compile(r"""(?<![-\w])style\s*=\s*(?P<q>["'])(?P<value>[^"']*)(?P=q)""", re.IGNORECASE)
_OPAQUE_BACKGROUND = re.compile(r"background(?:-color)?\s*:\s*(#[0-9a-fA-F]{3,8}|[a-zA-Z]+)")
_FOREGROUND = re.compile(r"(?<![-\w])color\s*:")


def test_no_inline_style_paints_an_unpaired_background(webui: WebUI) -> None:
    """An opaque inline background must carry its own foreground.

    ThemeSafetyUiTest holds this over the source; this holds it over what the page
    actually emits, which is where issue #2866 lived -- a style attribute built from a
    variable, correct in every branch the source scan could see.

    The failed-download row itself needs a .fail sidecar to render, so it is not reachable
    from a clean box and this assertion cannot go red for it. That row is graded at the
    functional tier instead, by test_category_edit_failed_highlight.py, which seeds the
    sidecar and reuses the patterns above so the two tiers cannot disagree.
    """
    for path, marker in _LIST_PAGES.items():
        resp = webui.get(path)
        assert resp.status_code == 200, path
        assert marker in resp.text, path
        for match in _INLINE_STYLE.finditer(resp.text):
            style = match.group("value")
            if not _OPAQUE_BACKGROUND.search(style):
                continue
            if "rgba(" in style or "transparent" in style:
                continue
            assert _FOREGROUND.search(style), (
                f"{path}: inline style paints an opaque background with no foreground: {style}"
            )


def test_alerts_page_ships_both_unified_palette_groups(webui: WebUI) -> None:
    """Theme-resolution refactor: both palettes render; ungated rows always present.

    ``pfb_webgui_dark`` chooses which palette paints log rows, but a fresh VM
    has an empty log. The settings form is the reachable surface: light and
    dark groups both ship, and the ungated ``uniblock`` / ``uniblock2``
    placeholders are the ``uni_defaults`` hexes.

    Dark defaults are measured against ``#e0e0e0`` because Alerts tables use
    ``sortable-theme-bootstrap`` (pfSense-dark.css pins that class's colour).
    Ungated events (block/permit/match) always render; dnsbl is gated.
    """
    path = "/pfblockerng/pfblockerng_alerts.php"
    resp = webui.get(path)
    assert resp.status_code == 200, path
    assert "Alert Settings" in resp.text
    assert "Unified Log: Light Background Theme" in resp.text
    assert "Unified Log: Dark Background Theme" in resp.text
    assert 'name="uniblock"' in resp.text
    assert 'name="uniblock2"' in resp.text
    assert "sortable-theme-bootstrap" in resp.text
    assert "#FFF9C4" in resp.text
    assert "#665E17" in resp.text
    assert "#2D6560" in resp.text
    assert "#336279" in resp.text
