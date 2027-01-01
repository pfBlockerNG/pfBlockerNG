"""Reports: the Threat Domain Lookup icon of a row opens the lookup page for the whole logged name.

Tier A (``ui_render``): two names are logged as a DNSBL block and as a DNS reply, one of them holding a ``#``, and each
row's link is followed as a browser follows it, without the part after a ``#`` in the URL. The plain name reaches the
lookup page; the page refuses the other one, which is no host name, instead of looking up the part before the ``#``.
Every row builder is pinned hermetically by ``tests/php/AlertsThreatLinkEncodingTest.php``.
"""

from __future__ import annotations

import html
import re
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts import ALERTS_PAGE
from .test_alerts_render_verify import (
    DNS_REPLY_LOG,
    DNSBL_LOG,
    _append,
    _backup_seeded_files,
    _dns_reply_line,
    _dnsbl_line,
    _restore_seeded_files,
)
from .webui import looks_like_login_page, row_containing

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

CFG_DNSBL_ENABLE = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
_LINK = re.compile(r'href="(/pfblockerng/pfblockerng_threats\.php\?domain=[^"]*)"')


def test_threat_lookup_link_carries_the_whole_name(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a plain name and a name holding ``#``, both logged as a DNSBL block and as a DNS reply,

    When  the reports render and each row's Threat Domain Lookup link is followed,
    Then  the link's domain is the whole logged name, and the lookup page never shows only its first part.
    """
    vm = smoke_vm
    plain = helpers.unique_domain("uitl")
    first = helpers.unique_domain("uitlf")
    names = (plain, f"{first}#.example.net")
    dnsbl_before = helpers.config_get_state(vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(vm, (DNSBL_LOG, DNS_REPLY_LOG))
    try:
        helpers.config_set(vm, CFG_DNSBL_ENABLE, "on")
        _append(vm, DNSBL_LOG, "".join(_dnsbl_line(domain=name, group="UitlGroup", feed="UitlFeed") for name in names))
        replies = (_dns_reply_line("reply", "A", "A", "300", n, "127.0.0.1", "203.0.113.9", "US") for n in names)
        _append(vm, DNS_REPLY_LOG, "".join(replies))
        guard = PhpErrorLogGuard(vm)
        guard.snapshot()

        for view in ("alert", "reply"):
            page = f"{ALERTS_PAGE}?view={view}"
            resp = webui.get(page)
            assert not looks_like_login_page(resp.text), "alerts GET returned the login form (session lost)"
            result = evaluate_render(page, resp.status_code, resp.text, ("Alert Settings",))
            assert result.ok, f"Tier-A render oracle failed for {page}: {result.detail}"

            for name in names:
                row = row_containing(resp.text, name.partition("#")[0])
                link = _LINK.search(row)
                assert link, f"{view}: no Threat Domain Lookup link in the row of {name!r}: {row!r}"
                url = urlsplit(html.unescape(link.group(1)))
                assert parse_qs(url.query) == {"domain": [name]}, f"{view}: the link of {name!r} asks for {url.query!r}"

                lookup = webui.get(f"{url.path}?{url.query}")
                assert lookup.status_code == 200, f"{view}: lookup of {name!r} returned {lookup.status_code}"
                if name == plain:
                    assert name in lookup.text, f"{view}: the lookup page does not show {name!r}"
                else:
                    assert "Invalid Domain name, cannot proceed!" in lookup.text, f"{view}: {name!r} was looked up"
        guard.assert_no_growth()
    finally:
        try:
            errors = _restore_seeded_files(vm, backups)
        finally:
            helpers.config_restore_state(vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"


def test_wildcard_cname_offers_the_evaluated_zone(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """The Wildcard Blocking row offers a TLD Exclusion for the zone."""
    asked = helpers.unique_domain("uitlcname")
    zone = helpers.unique_domain("uitlzone")
    dnsbl_before = helpers.config_get_state(smoke_vm, CFG_DNSBL_ENABLE)
    backups = _backup_seeded_files(smoke_vm, (DNSBL_LOG,))
    try:
        helpers.config_set(smoke_vm, CFG_DNSBL_ENABLE, "on")
        line = _dnsbl_line(domain=asked, group="UitlGroup", feed="UitlFeed", block_mode="TLD_CNAME", final_domain=zone)
        _append(smoke_vm, DNSBL_LOG, line)
        response = webui.get(f"{ALERTS_PAGE}?view=alert")
        assert response.status_code == 200 and not looks_like_login_page(response.text)
        row = html.unescape(row_containing(response.text, asked))
        assert f'id="DNSBLWT|add|{zone}|UitlFeed|TLD"' in row
        assert f"Add [ {zone} ] to the TLD Exclusion list" in row
    finally:
        try:
            errors = _restore_seeded_files(smoke_vm, backups)
        finally:
            helpers.config_restore_state(smoke_vm, CFG_DNSBL_ENABLE, dnsbl_before)
        assert not errors, f"seeded log restore failed: {errors!r}"
