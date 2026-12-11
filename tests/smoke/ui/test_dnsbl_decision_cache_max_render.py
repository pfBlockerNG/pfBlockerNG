"""Issue #4607: the DNSBL decision-cache maximum offers 1000 to 5000000 and no "unlimited"."""

from __future__ import annotations

from html.parser import HTMLParser
from typing import TYPE_CHECKING

import pytest

from .webui import looks_like_login_page

if TYPE_CHECKING:
    from .webui import WebUI

PAGE = "/pfblockerng/pfblockerng_dnsbl.php"


class _Page(HTMLParser):
    """The decision-cache input's attributes and the page's visible text."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.field: dict[str, str | None] | None = None
        self.text: list[str] = []
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "input" and fields.get("name") == "pfb_py_cache_max":
            self.field = fields

    def handle_data(self, data: str) -> None:
        self.text.append(data)


@pytest.mark.ui_render
def test_dnsbl_decision_cache_max_offers_1000_to_5000000_and_no_unlimited(webui: WebUI) -> None:
    response = webui.get(PAGE)
    assert response.status_code == 200, f"DNSBL GET returned {response.status_code}"
    assert not looks_like_login_page(response.text), "DNSBL GET returned the login page"
    page = _Page(response.text)
    assert page.field is not None, "Decision cache max entries input missing"
    bounds = (page.field.get("min"), page.field.get("max"))
    assert bounds == ("1000", "5000000"), f"expected min/max ('1000', '5000000'), got {bounds!r}"
    text = " ".join(" ".join(page.text).split())
    assert "between 1000 and 5000000" in text, "the help text does not state the allowed range"
    assert "unlimited" not in text.lower(), "the page still advertises an unlimited decision cache"
