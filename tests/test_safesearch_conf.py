"""The shipped SafeSearch list covers every search host it is meant to (issues #4665, #4673 and #4680).

pfblockerng_apply.inc turns each `local-zone: "<host>" redirect local-data: "<host> ... CNAME <target>"`
line of pfb_dnsbl.safesearch.conf into a CNAME row of the Python module's SafeSearch list. DuckDuckGo serves
unfiltered search on more hosts than duckduckgo.com itself; each needs its own line, because an alias of a
listed name keeps its real answer. Google and Yandex rows redirect to the provider's safe hostname, so the
answer follows the provider's own DNS instead of an address fixed in the list.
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


_SAFE_HOSTNAMES = {
    "www.google.com": "forcesafesearch.google.com",
    "www.google.es": "forcesafesearch.google.com",
    "www.google.co.uk": "forcesafesearch.google.com",
    "yandex.ru": "familysearch.yandex.ru",
    "ya.ru": "familysearch.yandex.ru",
    "yandex.eu": "familysearch.yandex.ru",
    "yandex.co.il": "familysearch.yandex.ru",
}


def test_google_and_yandex_search_hosts_redirect_to_the_safe_hostname() -> None:
    redirects = _cname_redirects()
    for host, target in _SAFE_HOSTNAMES.items():
        assert redirects.get(host) == target, f"{host}: got {redirects.get(host)!r}"


def test_no_google_or_yandex_search_host_is_pinned_to_an_address() -> None:
    rows = re.findall(r'^local-data: "(\S+) (?:A|AAAA) \S+"$', _CONF.read_text(encoding="utf-8"), re.MULTILINE)
    pinned = [host for host in rows if re.match(r"(www\.google\.|yandex\.|ya\.ru$)", host)]
    assert pinned == [], f"pinned to an address: {pinned}"
