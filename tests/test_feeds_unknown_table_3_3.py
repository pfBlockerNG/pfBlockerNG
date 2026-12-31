"""release/3.3 Feeds page: the table "Unknown user defined Feeds" (issue #6770).

The group editor can store a source and a header that it did not check, and the table printed both without escaping.
The tests run the PRODUCTION table (tests/php/run_feeds_unknown_table_3_3.php).

NOT covered: a browser, and the rest of the page.
"""

from __future__ import annotations

import json
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

RUNNER = Path(__file__).with_name("php") / "run_feeds_unknown_table_3_3.php"
HTML = [
    "<img src=x onerror=alert(6770)>",
    '" onmouseover="alert(6770)" x="',
    "' onmouseover='alert(6770)' x='",
    "</td><b>x</b>",
]


class Table(HTMLParser):
    """The elements with their attribute names, the text of each cell, and the targets of the links."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, list[str]]] = []
        self.cells: list[str] = []
        self.links: list[str | None] = []
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, [name for name, _ in attrs]))
        if tag == "td":
            self.cells.append("")
        if tag == "a":
            self.links.append(dict(attrs).get("href"))

    def handle_data(self, data: str) -> None:
        if self.cells:
            self.cells[-1] += data


def show(url: str, header: str = "Feed", feedtype: str = "ipv4") -> Table:
    row = {"aliasname": "Group", "action": "Disabled", "state": "Disabled", "url": url, "header": header, "rowid": 0}
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(RUNNER)],
        input=json.dumps({feedtype: [row]}),
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == "", result.stderr
    return Table(result.stdout)


@pytest.mark.parametrize("feedtype", ["ipv4", "ipv6", "dnsbl"])
def test_a_web_source_is_a_link_to_itself(feedtype: str) -> None:
    for url in ("https://example.com/list.txt?a=1&b=2", "http://example.com/list.txt"):
        table = show(url, feedtype=feedtype)

        assert url in table.links
        assert [cell.strip() for cell in table.cells[1:]] == ["Group", url, "Feed"]


@pytest.mark.parametrize("html", HTML)
@pytest.mark.parametrize("start", ["", "http", "https://example.com/"])
def test_html_in_the_source_is_shown_as_text(start: str, html: str) -> None:
    plain = show("https://example.com/" if start.endswith("/") else "/var/db/list.txt")
    table = show(start + html)

    assert table.cells[2].strip() == start + html
    assert table.elements == plain.elements


@pytest.mark.parametrize("html", HTML)
def test_html_in_the_header_is_shown_as_text(html: str) -> None:
    table = show("https://example.com/", header=html)

    assert table.cells[3].strip() == html
    assert table.elements == show("https://example.com/").elements


def test_a_value_the_editor_stored_encoded_is_not_encoded_twice() -> None:
    table = show("AS797 [ AT&amp;T Soci&eacute;t&eacute; &lt;b&gt; ]", header="A &amp; B")

    assert [cell.strip() for cell in table.cells[2:]] == ["AS797 [ AT&T Société <b> ]", "A & B"]


@pytest.mark.parametrize("url", ["javascript:void('http://example.com/')", "data:text/plain,https://example.com/"])
def test_only_a_web_address_is_a_link(url: str) -> None:
    table = show(url)

    assert table.cells[2].strip() == url
    assert url not in table.links
    assert table.elements == show("/var/db/list.txt").elements
