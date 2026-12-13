"""The shipped SafeSearch list covers every search host it is meant to (issues #4665 and #4673).

pfblockerng_apply.inc turns each `local-zone: "<host>" redirect local-data: "<host> ... CNAME <target>"`
line of pfb_dnsbl.safesearch.conf into a CNAME row of the Python module's SafeSearch list. DuckDuckGo serves
unfiltered search on more hosts than duckduckgo.com itself; each needs its own line, because an alias of a
listed name keeps its real answer. Google and Yandex rows answer with the provider's safe address instead.
"""

from __future__ import annotations

import re
from pathlib import Path

_CONF = Path(__file__).parent.parent / "src" / "usr" / "local" / "pkg" / "pfblockerng" / "pfb_dnsbl.safesearch.conf"

_DUCKDUCKGO_SEARCH_HOSTS = (
    "duckduckgo.com",
    "html.duckduckgo.com",
    "lite.duckduckgo.com",
    "start.duckduckgo.com",
    "noai.duckduckgo.com",
    "beta.duckduckgo.com",
    "next.duckduckgo.com",
)


def _cname_redirects() -> dict[str, str]:
    text = _CONF.read_text(encoding="utf-8")
    rows = re.findall(r'^local-zone: "([^"]+)" redirect local-data: "(\S+) 300 IN CNAME (\S+)"$', text, re.MULTILINE)
    redirects = {}
    for zone, owner, target in rows:
        assert owner == zone, f"{zone}: the local-data names {owner}"
        redirects[zone] = target
    return redirects


def test_every_duckduckgo_search_host_redirects_to_safe_duckduckgo() -> None:
    redirects = _cname_redirects()
    for host in _DUCKDUCKGO_SEARCH_HOSTS:
        assert redirects.get(host) == "safe.duckduckgo.com", f"{host}: got {redirects.get(host)!r}"


_SAFE_ADDRESS_ROWS = (
    ("www.google.es", "A", "216.239.38.120"),
    ("www.google.es", "AAAA", "2001:4860:4802:32::78"),
    ("yandex.eu", "A", "213.180.193.56"),
    ("yandex.co.il", "A", "213.180.193.56"),
)


def test_google_and_yandex_search_domains_answer_with_the_safe_address() -> None:
    rows = set(re.findall(r'^local-data: "(\S+) (A|AAAA) (\S+)"$', _CONF.read_text(encoding="utf-8"), re.MULTILINE))
    for row in _SAFE_ADDRESS_ROWS:
        assert row in rows, f"{row[0]} {row[1]}: not answered with {row[2]}"
