"""release/3.3 Alerts: the list entry of an IP address (issue #6759).

The entry was printed without escaping, and the search for it had no end: 203.0.113.4 also found
203.0.113.40. The comments of the custom lists and the client host name were not escaped either. The rows run the PRODUCTION PHP (tests/php/run_alerts_list_entry_3_3.php) over real list files.

NOT covered: a browser, and the click handlers of the icons.
"""

from __future__ import annotations

import json
import subprocess
from html.parser import HTMLParser
from pathlib import Path

import pytest

RUNNER = Path(__file__).with_name("php") / "run_alerts_list_entry_3_3.php"
HOST = "203.0.113.4"
ALIAS = "pfB_Feeds_v4"
UNKNOWN = ["Unknown", "Unknown"]


def run(request: dict) -> dict:
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(RUNNER)],
        input=json.dumps(request),
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    output = json.loads(result.stdout)
    assert "error" not in output, output["error"]
    return output


def lookup(ip: str, *lists: list[str]) -> list[str]:
    """Look ip up in the lists List_1, List_2, ... and return the list name and the row."""
    # Two lists at least: grep names the file only when it searches more than one.
    files = {f"denydir/List_{number}": rows for number, rows in enumerate([*lists, []], 1)}
    return run({"files": files, "ip": ip})["result"]


class Page(HTMLParser):
    """The elements with their attribute names, the text, and the attributes of the icons by type."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self.elements: list[tuple[str, list[str]]] = []
        self.text = ""
        self.icons: dict[str, dict[str, str | None]] = {}
        self.titles = ""
        self.feed(html)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, [name for name, _ in attrs]))
        attributes = dict(attrs)
        self.titles += (attributes.get("title") or "") + "\n"
        if attributes.get("id"):
            self.icons[attributes["id"].split("|")[0]] = attributes

    def handle_data(self, data: str) -> None:
        self.text += data


def alerts_row(
    files: dict[str, list[str]],
    *,
    entry: str,
    feed: str,
    mode: str = "non_unified",
    client: str = "Unknown",
    clists: dict | None = None,
) -> Page:
    """Show a blocked inbound event of HOST that was logged with this entry, feed and client host name."""
    fields = ["Dec 31 10:00:00", "1770000001", "em0", "WAN", "block", "4", "6", "TCP-S", HOST, "192.0.2.1", "40000", "443"]
    fields += ["in", "US", ALIAS, entry, feed, "Unknown", client, "null"]
    return Page(run({"files": files, "fields": fields, "mode": mode, "clists": clists or {}})["html"])


# The lookup.


@pytest.mark.parametrize(
    ("ip", "longer"),
    [
        ("203.0.113.4", "203.0.113.40"),
        ("203.0.113.4", "203.0.113.41/32"),
        ("203.0.113.4", "203.0.113.4/320"),
        ("2001:db8::1", "2001:db8::1f"),
        ("2001:db8::1", "2001:db8::1F"),
        ("2001:db8::1", "2001:db8::1:2"),
        ("2001:db8::", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1f/128"),
        ("2001:db8::1", "2001:db8::1/1280"),
        ("3.0.113.4", "203.0.113.4"),
        ("1.2.3.4", "1.213.4"),
    ],
)
def test_a_row_that_only_contains_the_address_is_not_the_entry(ip: str, longer: str) -> None:
    assert lookup(ip, [longer]) == UNKNOWN
    assert lookup(ip, [ip], [longer]) == ["List_1", ip]


@pytest.mark.parametrize(
    ("ip", "longer", "network"),
    [
        ("203.0.113.4", "203.0.113.40", "203.0.113.0/24"),
        ("203.0.113.4", "203.0.113.40", "203.0.113.4/32"),
        ("203.0.113.4", "203.0.113.40", "203.0.113.0/0"),
        ("203.0.113.0", "203.0.113.0.1", "203.0.113.0/24"),
        ("2001:db8::1", "2001:db8::1f", "2001:db8::/32"),
        ("2001:db8::1", "2001:db8::1f", "2001:db8::1/128"),
    ],
)
def test_the_network_that_holds_the_address_is_the_entry(ip: str, longer: str, network: str) -> None:
    assert lookup(ip, [longer], [network]) == ["List_2", network]


@pytest.mark.parametrize(
    ("ip", "network", "row"),
    [
        ("203.0.113.4", "203.0.113.0/24", "203.0.113.4/32"),
        ("203.0.113.4", "203.0.113.0/24", "203.0.113.4/32 # note"),
        ("2001:db8::1", "2001:db8::/32", "2001:db8::1/128"),
    ],
)
def test_a_full_prefix_length_is_the_exact_entry(ip: str, network: str, row: str) -> None:
    assert lookup(ip, [network], [row]) == ["List_2", row]


@pytest.mark.parametrize("after", ["", "\r", " ", "\t", " # note", "#note", ",1,2", ";note"])
@pytest.mark.parametrize("ip", ["203.0.113.4", "2001:db8::1"])
def test_an_entry_is_found_whatever_ends_it(ip: str, after: str) -> None:
    # PHP's exec() removes white space at the end of the row.
    assert lookup(ip, [ip + after]) == ["List_1", (ip + after).rstrip()]


@pytest.mark.parametrize("row", ["203.0.113.40 <b>x</b>", "203.0.113.0/", "203.0.113.0/33", "203.0.113.0/-1", "203.0.113.0/2x"])
def test_a_malformed_ipv4_row_is_passed_over(row: str) -> None:
    assert lookup(HOST, [row]) == UNKNOWN
    assert lookup(HOST, [row], ["203.0.113.0/24"]) == ["List_2", "203.0.113.0/24"]


# The page.


@pytest.mark.parametrize("mode", ["non_unified", "Unified"])
@pytest.mark.parametrize(
    "after",
    [
        " <img src=x onerror=alert(6759)>",
        ' " onmouseover="alert(6759)" x="',
        " ' onmouseover='alert(6759)' x='",
        " <b>x</b>",
    ],
)
def test_html_in_an_entry_is_shown_as_text(after: str, mode: str) -> None:
    def et_row(entry: str) -> Page:
        files = {"etdir/ET_Cnc": [entry], "etdir/ET_Bot": []}
        return alerts_row(files, entry="203.0.113.9", feed="ET_v4:ET_Bot", mode=mode)

    hostile = et_row(HOST + after)

    assert HOST + after in hostile.text
    assert HOST + after in hostile.titles
    # A plain address differs only by the unlock icon: a row that is no address has none.
    plain = [element for element in et_row(HOST).elements if element != ("i", ["class", "id", "title"])]
    assert [element for element in hostile.elements if element != ("i", ["class", "id", "title"])] == plain
    assert "IPULCK" not in hostile.icons


def test_html_in_the_logged_entry_is_shown_as_text() -> None:
    logged = HOST + " <img src=x onerror=alert(6759)>"
    page = alerts_row({"denydir/Feed_v4": [logged]}, entry=logged, feed="Feed_v4")

    assert logged in page.text
    assert "img" not in [tag for tag, _ in page.elements]


def test_an_entry_the_log_already_escaped_is_not_escaped_twice() -> None:
    page = alerts_row({"denydir/Feed_v4": [HOST]}, entry=HOST + " &lt;b&gt;", feed="Feed_v4")

    assert HOST + " <b>" in page.text


def test_html_in_the_row_of_the_only_alias_is_shown_as_text() -> None:
    # grep does not name the only file it searches, so the alias name is then read from the row itself.
    files = {
        "etdir/ET_Cnc": [HOST + " <u>"],
        "etdir/ET_Bot": [],
        f"aliasdir/{ALIAS}": [HOST + " <u> /<img src=x onerror=alert(6759)>.txt:"],
    }
    page = alerts_row(files, entry="203.0.113.9", feed="ET_v4:ET_Bot")

    assert "<img src=x onerror=alert(6759)>" in page.text
    assert not {"img", "u"} & {tag for tag, _ in page.elements}


def test_an_entry_cannot_name_the_table_to_unlock() -> None:
    files = {"etdir/ET_Cnc": [f"{HOST}|pfB_Other_v4"], "etdir/ET_Bot": []}

    assert "IPULCK" not in alerts_row(files, entry="203.0.113.9", feed="ET_v4:ET_Bot").icons


@pytest.mark.parametrize(
    ("row", "entry"), [(HOST, HOST), ("203.0.113.0/24", "203.0.113.0/24"), (f"{HOST}/32", HOST), (f"{HOST}/32", f"{HOST}/32")]
)
def test_a_listed_entry_keeps_its_unlock_icon(row: str, entry: str) -> None:
    page = alerts_row({"denydir/Feed_v4": [row]}, entry=entry, feed="Feed_v4")

    assert entry in page.text
    # An entry that is no longer listed is struck through.
    assert "s" not in [tag for tag, _ in page.elements]
    assert page.icons["IPULCK"]["id"] == f"IPULCK|{entry}|{ALIAS}"
    assert f"Unlock IP: [ {entry} ]" in (page.icons["IPULCK"]["title"] or "")


def test_an_entry_that_left_the_list_is_not_kept_by_a_longer_address() -> None:
    page = alerts_row({"denydir/Feed_v4": ["203.0.113.40"]}, entry=HOST, feed="Feed_v4")

    assert "Not listed!" in page.text
    assert "IPULCK" not in page.icons


def test_an_address_replaced_by_its_network_shows_the_network() -> None:
    page = alerts_row(
        {"denydir/Feed_v4": [f"{HOST}/24"], f"aliasdir/{ALIAS}": [f"{HOST}/24"], "aliasdir/pfB_Other_v4": []},
        entry=HOST,
        feed="Feed_v4",
    )

    assert page.icons["IPULCK"]["id"] == f"IPULCK|{HOST}/24|{ALIAS}"


def test_the_alias_of_a_longer_address_is_not_named() -> None:
    page = alerts_row(
        {
            "denydir/New_v4": [HOST],
            "aliasdir/pfB_New_v4": [HOST],
            "aliasdir/pfB_Other_v4": ["203.0.113.40"],
        },
        entry="203.0.113.9",
        feed="Old_v4",
    )

    assert page.icons["IPULCK"]["id"] == f"IPULCK|{HOST}|pfB_New_v4"
    assert "pfB_Other_v4" not in page.text


@pytest.mark.parametrize("after", ["#*0", "#*[0]", "\\|^198.51.100.7"])
def test_an_entry_is_not_read_as_a_pattern(after: str) -> None:
    files = {
        "etdir/ET_Cnc": [HOST + after],
        "etdir/ET_Bot": [],
        "aliasdir/pfB_New_v4": [HOST + after],
        "aliasdir/pfB_Other_v4": ["203.0.113.40", "198.51.100.7"],
    }
    page = alerts_row(files, entry="203.0.113.9", feed="ET_v4:ET_Bot")

    assert page.icons["PFBIPSUP"]["id"] == f"PFBIPSUP|add|{HOST}|pfB_New_v4|Permit"


# The custom lists and the client host name.


@pytest.mark.parametrize(
    ("custom_list", "address", "entry"),
    [
        ("suppression", f"{HOST}/32", HOST),
        ("suppression", "203.0.113.0/24", HOST),
        ("permit", HOST, HOST),
        ("permit", HOST, "203.0.113.0/25"),
    ],
)
def test_html_in_the_comment_of_a_custom_list_is_shown_as_text(custom_list: str, address: str, entry: str) -> None:
    def row(comment: str) -> Page:
        data = {"data": {address: f"{address} {comment}\r\n"}}
        clists = {"ipsuppression": data} if custom_list == "suppression" else {"ipwhitelist4": {"Permit": data, "options": ["Permit"]}}
        return alerts_row({"denydir/Feed_v4": [entry]}, entry=entry, feed="Feed_v4", clists=clists)

    comment = '# R&D "><img src=x onerror=alert(6759)>'
    page = row(comment)

    assert f"[ {address} {comment} ]" in (page.icons["DNSBLWT"]["title"] or "")
    assert page.elements == row("# note").elements
    # A comment that was entered on Alerts is stored escaped.
    assert f'[ {address} # R&D "lab" ]' in (row("# R&amp;D &quot;lab&quot;").icons["DNSBLWT"]["title"] or "")


@pytest.mark.parametrize("mode", ["non_unified", "Unified"])
def test_html_in_the_client_host_name_is_shown_as_text(mode: str) -> None:
    def row(client: str) -> Page:
        return alerts_row({"denydir/Feed_v4": [HOST]}, entry=HOST, feed="Feed_v4", mode=mode, client=client)

    client = "r&d &lt; <img src=x onerror=alert(6759)>"
    page = row(client)

    assert client in page.text
    assert page.elements == row("nas").elements
