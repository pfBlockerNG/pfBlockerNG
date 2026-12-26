"""The DNSBL page says which rule wins, and a DNSBL group says what Permit never opens.

Tier A (``ui_render``): both pages are rendered and the help text is read. The same words are pinned off the box
by ``tests/php/DnsblEvalOrderHelpTest.php`` and ``tests/php/DnsblFeedExceptionHelpTest.php``.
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
    "Your DNSBL Whitelist always opens a site. So do a temporary unlock on the Alerts tab and your own @@ line "
    "in a Custom List.",
    "Your own blocks: Custom List, Regex List, TLD Blacklist, Allow Only Selected Domain Suffixes, "
    "and IDN Blocking (Always, and the names Confusable blocks).",
    "Exceptions of a feed (@@), and the domains of a source set to Permit.",
    "Blocks of a feed.",
)
_EXAMPLE = (
    "Example: xyz is on the TLD Blacklist, and a feed has an exception for shop.xyz. "
    "The site stays blocked; add it to the DNSBL Whitelist to open it."
)
_CONFUSABLE = (
    "IDN Blocking set to Confusable judges a name by its look and can be wrong. "
    "An exception of a feed does not open a name it blocks; add the name to the DNSBL Whitelist to open it."
)
_FIELDS = (
    "Only the DNSBL Whitelist, a temporary unlock on the Alerts tab or your own @@ line opens such a name, "
    "not an exception of a feed.",
    "This will block all TLDs that are not specifically selected. An exception of a feed does not open them; "
    "the DNSBL Whitelist does.",
    "An exception of a feed does not open the names it blocks; the DNSBL Whitelist does.",
    "block every IDN/'xn--' domain (blunt). An exception of a feed does not open them; the DNSBL Whitelist does.",
)
_CUSTOM_LIST = "An exception of a feed does not open these domains; the DNSBL Whitelist does."
_PERMIT = (
    "Permit never opens what you block yourself: Custom List, Regex List, TLD Blacklist, "
    "Allow Only Selected Domain Suffixes and IDN Blocking (Always, and the names Confusable blocks). "
    "Rules marked $important and the DNSBL Whitelist also take precedence."
)


def _text(body: str) -> str:
    return " ".join(re.sub(r"<[^>]+>", "", body).split())


def test_the_dnsbl_page_shows_which_rule_wins(webui: WebUI) -> None:
    resp = webui.get(_DNSBL)
    result = evaluate_render(_DNSBL, resp.status_code, resp.text, ("TLD Allow list",))
    assert result.ok, f"Tier-A render oracle failed for {_DNSBL}: {result.detail}"
    text = _text(resp.text)
    last = -1
    for level in _LEVELS:
        pos = text.find(level)
        assert pos > last, f"the DNSBL page does not show {level!r} after the stronger levels"
        last = pos
    assert _EXAMPLE in text, f"the DNSBL page does not show {_EXAMPLE!r}"
    assert _CONFUSABLE in text, f"the DNSBL page does not show {_CONFUSABLE!r}"
    for sentence in _FIELDS:
        assert sentence in text, f"the DNSBL page does not show {sentence!r}"


def test_the_dnsbl_group_editor_shows_what_permit_never_opens(webui: WebUI) -> None:
    resp = webui.get(_GROUP)
    result = evaluate_render(_GROUP, resp.status_code, resp.text, ("Permit",))
    assert result.ok, f"Tier-A render oracle failed for {_GROUP}: {result.detail}"
    text = _text(resp.text)
    for sentence in (_PERMIT, _CUSTOM_LIST):
        assert sentence in text, f"the DNSBL group editor does not show {sentence!r}"
