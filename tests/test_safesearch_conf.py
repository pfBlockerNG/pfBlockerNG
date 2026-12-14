"""The shipped SafeSearch list covers the search hosts it is meant to (issues #4665 and #4673).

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


# The 4.0 line keeps the Google and Yandex list it shipped before #4673: the hosts added on devel are not added here.
_DEVEL_ONLY_HOSTS = ("www.google.es", "google.es", "yandex.eu", "yandex.co.il")


def test_the_hosts_added_on_devel_are_not_on_the_4_0_list() -> None:
    hosts = set(re.findall(r'^local-data: "(\S+) (?:A|AAAA) \S+"$', _CONF.read_text(encoding="utf-8"), re.MULTILINE))
    assert hosts.isdisjoint(_DEVEL_ONLY_HOSTS), f"listed: {sorted(hosts.intersection(_DEVEL_ONLY_HOSTS))}"
