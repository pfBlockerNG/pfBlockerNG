"""The DNSBL page says which rule wins, and a DNSBL group says what outranks Permit (issue #5943).

Tier A (``ui_render``): both pages are rendered and the help text is read. ``tests/php/DnsblPrecedenceHelpTest.php``
pins the same words off the box.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_DNSBL = "/pfblockerng/pfblockerng_dnsbl.php"
_GROUP = "/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&act=addgroup"
_LEVELS = (
    "Your allows: DNSBL Whitelist, a temporary unlock on the Alerts tab, and a Custom Source: its domains where it is "
    "set to Permit, its @@ lines where it is set to Deny.",
    "Your blocks: Custom Source set to Deny, and Regex List.",
    "Blocks from your settings: TLD Blacklist, Allow Only Selected Domain Suffixes and IDN Blocking.",
    "Allows of a feed: @@ lines, and the domains of a feed set to Permit.",
    "Blocks of a feed.",
)
_FIELDS = (
    "An allow of a feed does not open a name blocked here; the DNSBL Whitelist does.",
    "An allow of a feed does not open them; the DNSBL Whitelist does.",
    "An allow of a feed does not open such a name; the DNSBL Whitelist does.",
)
_PERMIT = (
    "A Custom Source on Permit opens every block, as the DNSBL Whitelist does: example.com allows that name and "
    "www.example.com, and .example.com all its subdomains too. A feed on Permit only opens ordinary feed blocks: "
    "those of Custom Sources, the Regex List, your settings and rules marked $important stay."
)


def _text(webui: WebUI, path: str, marker: str) -> str:
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, (marker,))
    assert result.ok, f"Tier-A render oracle failed for {path}: {result.detail}"
    return " ".join(re.sub(r"<[^>]+>", "", resp.text).split())


def test_the_dnsbl_page_shows_which_rule_wins(webui: WebUI) -> None:
    text = _text(webui, _DNSBL, "TLD Allow list")
    last = -1
    for level in _LEVELS:
        pos = text.find(level)
        assert pos > last, f"the DNSBL page does not show {level!r} after the stronger levels"
        last = pos
    for sentence in _FIELDS:
        assert sentence in text, f"the DNSBL page does not show {sentence!r}"


def test_the_dnsbl_group_editor_shows_what_outranks_permit(webui: WebUI) -> None:
    assert _PERMIT in _text(webui, _GROUP, "Permit"), f"the DNSBL group editor does not show {_PERMIT!r}"
