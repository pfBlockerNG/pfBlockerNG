"""The DNSBL page's TLD Allow help says that every name is judged by its TLD (issue #5736).

Tier A (``ui_render``): the DNSBL page is rendered and the help of the TLD Allow box read. The text is also pinned
off the box by ``tests/php/DnsblSuffixHandlingUiTest.php``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

import pytest

from .render_oracle import evaluate_render

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

_PAGE = "/pfblockerng/pfblockerng_dnsbl.php"
_HELP = (
    "A name is judged by its TLD even when another label of it is not valid UTF-8, "
    "so such a name is blocked too when its TLD is not selected."
)


def test_tld_allow_help_says_every_name_is_judged_by_its_tld(webui: WebUI) -> None:
    resp = webui.get(_PAGE)
    result = evaluate_render(_PAGE, resp.status_code, resp.text, ("TLD Allow list",))
    assert result.ok, f"Tier-A render oracle failed for {_PAGE}: {result.detail}"
    text = " ".join(re.sub(r"<[^>]+>", "", resp.text).split())
    assert _HELP in text, f"the TLD Allow help does not read {_HELP!r}"
