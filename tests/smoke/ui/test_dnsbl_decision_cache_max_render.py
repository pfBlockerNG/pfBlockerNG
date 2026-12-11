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
    """The decision-cache input's attributes and the text of the form group that holds it."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.field: dict[str, str | None] | None = None
        self.group_text = ""
        self._depth = 0  # open <div>s inside the current form group; 0 when outside one
        self._text: list[str] = []
        self._has_field = False
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        fields = dict(attrs)
        if tag == "div" and self._depth:
            self._depth += 1
        elif tag == "div" and "form-group" in (fields.get("class") or "").split():
            self._depth, self._text, self._has_field = 1, [], False
        if tag == "input" and fields.get("name") == "pfb_py_cache_max":
            self.field = fields
            self._has_field = self._depth > 0

    def handle_endtag(self, tag: str) -> None:
        if tag == "div" and self._depth:
            self._depth -= 1
            if not self._depth and self._has_field:
                self.group_text = " ".join(" ".join(self._text).split())

    def handle_data(self, data: str) -> None:
        if self._depth:
            self._text.append(data)


@pytest.mark.ui_render
def test_dnsbl_decision_cache_max_offers_1000_to_5000000_and_no_unlimited(webui: WebUI) -> None:
    response = webui.get(PAGE)
    assert response.status_code == 200, f"DNSBL GET returned {response.status_code}"
    assert not looks_like_login_page(response.text), "DNSBL GET returned the login page"
    page = _Page(response.text)
    assert page.field is not None, "Decision cache max entries input missing"
    bounds = (page.field.get("min"), page.field.get("max"))
    assert bounds == ("1000", "5000000"), f"expected min/max ('1000', '5000000'), got {bounds!r}"
    assert page.group_text, "the decision-cache input is not inside a form group"
    assert "between 1000 and 5000000" in page.group_text, "the help text does not state the allowed range"
    assert "unlimited" not in page.group_text.lower(), "the help text still advertises an unlimited decision cache"
