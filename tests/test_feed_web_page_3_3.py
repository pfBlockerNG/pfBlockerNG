"""release/3.3: a web page in place of a feed's list does not replace the last good list (issue #6797).

A local web server serves the pages, and the PRODUCTION pfb_download() fetches them
(tests/php/run_feed_web_page_3_3.php).

NOT covered: a whole Update on pfSense.
"""

from __future__ import annotations

import json
import subprocess
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

RUNNER = Path(__file__).with_name("php") / "run_feed_web_page_3_3.php"
LAST = "last good list"
REFUSED = "Web page received instead of a list"

# Built like the "please wait" page of a bot protection that a feed address answered with, status 200.
WAIT_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <script>setTimeout(function(){ window.location.reload(); }, 5000);</script>
  <title>One moment</title>
  <style>
.spinner::before {
    animation-duration: 0.86s;
    margin: 0.06em;
}
a::after { content: none; }
  </style>
</head>
<body>
  <svg xmlns="http://www.w3.org/2000/svg"><path d="M0.375484146 1.5.5.5.5.5"/></svg>
  <p>Please wait
</p>
  www.example.com
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    body = b""

    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}/list.txt"
    httpd.shutdown()
    httpd.server_close()


def download(server: str, body: str, vtype: str, type_: str = "") -> dict:
    Handler.body = body.encode()
    result = subprocess.run(
        ["php", "-d", "display_errors=stderr", str(RUNNER)],
        input=json.dumps({"url": server, "vtype": vtype, "type": type_}),
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("vtype", ["", "_v4", "_v6"])
@pytest.mark.parametrize(
    "page",
    [
        WAIT_PAGE,
        "\ufeff\r\n" + WAIT_PAGE,
        "<HTML><HEAD></HEAD><BODY>gone</BODY></HTML>",
    ],
    ids=["page", "byte order mark", "no doctype"],
)
def test_a_web_page_is_a_failed_download(server: str, page: str, vtype: str) -> None:
    output = download(server, page, vtype)

    assert output["result"] is False
    assert output["list"] == LAST
    assert output["files"] == ["orig"]
    assert REFUSED in output["log"]


@pytest.mark.parametrize(
    ("vtype", "body"),
    [
        ("", "# <html> is no page here\nads.example.com\ntracker.example.net\n"),
        ("", "[Adblock Plus 2.0]\n! Title: <html>\n||ads.example.com^\nexample.com##div > a[href]\nexample.com##^script\n"),
        ("", "<pre>\nads.example.com\n</pre>\n"),
        ("", "html.example.com\n<html>\n"),
        ("_v4", "203.0.113.4\n198.51.100.0/24\n"),
        ("_v6", "2001:db8::/32\n"),
    ],
    ids=["hosts", "Adblock", "pre", "tag in a later line", "IPv4", "IPv6"],
)
def test_a_list_that_is_served_as_html_is_loaded(server: str, body: str, vtype: str) -> None:
    output = download(server, body, vtype)

    assert output["result"] is True
    assert output["list"] == body
    assert REFUSED not in output["log"]


@pytest.mark.parametrize(
    ("vtype", "rows"),
    [
        # The DNSBL page names such a feed as its example.
        ("", "<pre>\n127.0.0.1 ads.example.com\n127.0.0.1 tracker.example.net\n</pre>"),
        # Predefined IPv4 feeds are such pages. The first address of one stands 12 KB down.
        ("_v4", "<br>\n" * 3000 + '<td><a href="/ip_203.0.113.4">203.0.113.4</a>&nbsp;|</td>'),
    ],
    ids=["DNSBL", "IPv4"],
)
def test_a_web_page_that_holds_the_list_is_loaded(server: str, rows: str, vtype: str) -> None:
    page = WAIT_PAGE.replace("Please wait", rows)
    output = download(server, page, vtype)

    assert output["result"] is True
    assert output["list"] == page


@pytest.mark.parametrize(
    ("vtype", "text"), [("", "203.0.113.4"), ("_v4", "2001:db8::4"), ("_v4", "<pre>gone</pre>"), ("_v6", "203.0.113.4")]
)
def test_a_web_page_that_looks_like_a_list_of_another_kind_is_refused(server: str, text: str, vtype: str) -> None:
    output = download(server, WAIT_PAGE.replace("Please wait", text), vtype)

    assert output["result"] is False
    assert output["list"] == LAST
    assert REFUSED in output["log"]


def test_a_web_page_does_not_replace_the_asn_database(server: str) -> None:
    output = download(server, WAIT_PAGE, "", "asn")

    assert output["result"] is False
    assert output["files"] == ["orig"]
    assert REFUSED in output["log"]
