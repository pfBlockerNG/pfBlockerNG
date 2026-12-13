"""The shipped SafeSearch list redirects every DuckDuckGo search host (issue #4665).

pfblockerng_apply.inc turns each `local-zone: "<host>" redirect local-data: "<host> ... CNAME <target>"`
line of pfb_dnsbl.safesearch.conf into a CNAME row of the Python module's SafeSearch list. DuckDuckGo serves
unfiltered search on more hosts than duckduckgo.com itself; each needs its own line, because an alias of a
listed name keeps its real answer.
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
