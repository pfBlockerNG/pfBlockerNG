"""Tier-A HTTP render-smoke sweep over every pfBlockerNG page (ADR-14 Phase 2).

Marker ``ui_render`` -- collected only by the smoke/ui workflow
(``pytest tests/smoke -m ui_render --override-ini="addopts="``); the whole
``tests/smoke`` tree is ``--ignore``d in the default ``python -m pytest`` run, so
this never affects the default suite.

Every authenticated pfBlockerNG webConfigurator page (:data:`PAGE_TABLE`) is
GET via the reused Phase-1 :class:`~tests.smoke.ui.webui.WebUI` session and run
through the real oracle (:func:`~tests.smoke.ui.render_oracle.evaluate_render`):
HTTP 200 + no PHP diagnostic in the body + a page-specific marker present, AND
(sweep-level) the on-box ``php_error.log`` gained no new line during the sweep
(:class:`~tests.smoke.ui.render_oracle.PhpErrorLogGuard`). A bare 200 never
passes -- proven by ``test_render_oracle.py`` feeding the oracle a broken body.

Hermeticity (ADR §2 "Hermetic where it claims to be"): every page in the table
renders from local config alone -- none triggers a feed download to produce its
chrome. The GeoIP/Reputation per-continent pages the apply renders from Core's
credential-free, network-free GeoIP conversion are generated after MaxMind's public test corpus is seeded
(:func:`~tests.smoke.helpers.seed_geoip_dataset`, wired into
:data:`~tests.smoke.ui.conftest.deployed_vm`) and included in the table below. A page
that cannot render hermetically is recorded in :data:`EXCLUDED_FROM_TIER_A` with the
reason and the access note for Phase 5, NOT silently dropped.
"""

from __future__ import annotations

import html
import json
import os
import re
import subprocess
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import pytest

from .. import helpers, pkg_identity
from .feeds_catalog import catalog_feed, registration_page
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_category import _restore_node, _snapshot_node
from .test_category_edit import CFG_DNSBL, CFG_IPV4, _del_rowid, _free_rowid
from .webui import _has_flag, row_containing, scrape_form_fields

if TYPE_CHECKING:
    from collections.abc import Iterator, Mapping

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_render


@dataclass(frozen=True)
class Page:
    """One Tier-A page: a webConfigurator path + the markers that prove it rendered.

    ``markers`` are stable strings drawn from the page's real ``$pgtitle``
    breadcrumb crumb and/or a ``Form_Section`` panel title (rendered verbatim
    into the HTML). ``hermetic`` is documentary -- every entry here is hermetic;
    a non-hermetic page lives in :data:`EXCLUDED_FROM_TIER_A` instead.
    """

    name: str
    path: str
    markers: tuple[str, ...]
    hermetic: bool = True


# The authenticated main-webConfigurator pages under src/usr/local/www/pfblockerng/.
# Markers verified against each file's $pgtitle / Form_Section('...') title.
#
# Multi-mode pages are probed in EACH mode they expose via a query parameter, so
# both branches of the page's mode switch are exercised (CLAUDE.md branch
# coverage): pfblockerng_category.php and _category_edit.php render an IP view by
# default and a DNSBL view under ?type=dnsbl; both are listed.
PAGE_TABLE: tuple[Page, ...] = (
    # "Advanced Text Editor" is the issue #1888 label of the pfb_syntax_highlight checkbox
    # (renamed from "Syntax Highlighting") — a third marker for the rendered field label.
    # The reorg-introduced label is pinned by test_general_private_address_label_renders,
    # not added here: the oracle matches markers with any(), so a fifth marker beside four
    # already-present ones would gate nothing.
    Page(
        "general",
        "/pfblockerng/pfblockerng_general.php",
        ("pfBlockerNG", "General Settings", "Scheduling", "Advanced Text Editor"),
    ),
    # "Aggregated Aliases" is the ADR-11 pfb_agg_types multi-select label (rendered
    # verbatim) — a third marker so the gate also proves that field renders on the IP page.
    Page(
        "ip",
        "/pfblockerng/pfblockerng_ip.php",
        (
            "IP Configuration",
            "IP Interface/Rules Configuration",
            "ASN Configuration",
            "Advanced Settings",
            "Aggregated Aliases",
            "Alias Table Apply Mode",
            "Private and Reserved Address Filter",
            # issue #3413: the global CIDR Limit (IPv4 and IPv6 selects) beside the toggle.
            "CIDR Limit",
        ),
    ),
    # "DNS Redirect" is the ADR-36 section title added to this page (Phase 3).
    # "DoT/DoQ Block" is the ADR-37 section title added to this page (Phase 3).
    # "Permit Firewall Rules" + "Interface(s)" are the two field labels of the #478
    # stacked layout (the toggle and the interface selector now render as separate
    # rows) -- the markers prove both fields render; the *visual* stacking is the
    # ui_browser/maintainer tier.
    Page(
        "dnsbl",
        "/pfblockerng/pfblockerng_dnsbl.php",
        (
            "Clients That Bypass DNSBL",
            "Zero Trust (pfB-ZTA)",  # issue #6100: the Mode and exempt destinations of every client
            "Decision Cache Max Entries",
            "Public-Suffix Handling",
            "TLD Allow List",
            "DNS Redirect",
            "DoT/DoQ Block",
            "Permit Firewall Rules",
            "Interface(s)",
            "pfB_DNSBLIP_v4",  # DNSBL IPs help text names the real alias (was stale 'pfB_DNSBL_IP')
            # issue #1669 slice C: the vendored CodeMirror 6 bundle include -- proves the
            # editor of the plain lists is wired on the page. Present because
            # the gating pfb_syntax_highlight toggle defaults on for a fresh box.
            "vendor/codemirror/cm-regex.min.js",
            # issue #1541: the renamed PSL-era controls and both PRIVATE-policy
            # toggles render. DnsblPslPolicyUiTest pins the label TLD Allow, which TLD Allow List above holds.
            "Wildcard Blocking",
            "Recognize Shared-Hosting Suffixes (PSL PRIVATE)",
            "Allow Shared-Hosting Suffixes (PSL PRIVATE)",
            # issue #2371 Step 3: the two feed-at-suffix policy selects render with
            # their labels and (one representative) option text.
            "Feed Entries at Shared-Hosting Suffixes (PSL PRIVATE)",
            "Feed Entries at Public Suffixes (ICANN)",
            "Block the suffix apex only",
            # issue #6003: the help says that the allows of a feed follow the settings.
            "the exact suffix name is blocked or allowed",
        ),
    ),
    # issue #3771: pfblockerng_dns.php is a redirect stub to DNS General, so this entry renders DNS General through the
    # redirect and its markers are ones only DNS General has; test_retired_pfb_dns_address_redirects_once_to_dns_general
    # pins the redirect itself.
    Page("dns", "/pfblockerng/pfblockerng_dns.php", ("DNS Reply Logging", "pfB-DNS Settings")),
    Page("dns_status", "/pfblockerng/pfblockerng_dns_status.php", ("Upstream Server Check",)),
    # issues #3515, #3771: DNS General carries the pfB-DNS settings (the DNS proxy) and status beside its own
    # settings. The section titles are the page's own: the tab label alone is on every page's tab bar and proves
    # nothing. The oracle matches markers with any(), so test_dns_settings_order pins every section and both forms.
    Page(
        "dns-general",
        "/pfblockerng/pfblockerng_dns_general.php",
        (
            "DNS Reply Logging",
            "Resolver Addresses",
            "pfB-DNS Settings",
            "DNS over TLS (DoT)",
            "DNS over HTTPS (DoH)",
            "DNS over QUIC (DoQ)",
            "Discovery of Designated Resolvers (DDR)",
            "pfB-DNS Status",
        ),
    ),
    # feeds.php is split into IPv4/IPv6/DNSBL ?type sub-tabs (ADR-16 Phase 3). Each type
    # is probed; test_browser_feeds.py checks that each shows its own type alone. The
    # coverage guard strips "?", so all three collapse to the one base path.
    Page(
        "feeds_ipv4",
        "/pfblockerng/pfblockerng_feeds.php?type=ipv4",
        ("Predefined Feeds",),
    ),
    Page(
        "feeds_ipv6",
        "/pfblockerng/pfblockerng_feeds.php?type=ipv6",
        ("Predefined Feeds",),
    ),
    Page(
        "feeds_dnsbl",
        "/pfblockerng/pfblockerng_feeds.php?type=dnsbl",
        ("Predefined Feeds",),
    ),
    # the messages after a save, a delete and a feed that is gone (issue #6354)
    Page("feeds_saved", "/pfblockerng/pfblockerng_feeds.php?type=ipv4&saved=1", ("The feed was saved.",)),
    Page("feeds_deleted", "/pfblockerng/pfblockerng_feeds.php?type=ipv6&deleted=1", ("The feed was deleted.",)),
    Page("feeds_gone", "/pfblockerng/pfblockerng_feeds.php?type=dnsbl&gone=1", ("This feed does not exist any more.",)),
    # issue #4983: the credential sets of feeds, and the editor of a new one
    Page(
        "credentials",
        "/pfblockerng/pfblockerng_credentials.php",
        ("Credential Sets", "HA sync does not copy credential sets"),
    ),
    # issue #1621: Users, User Groups and Group Policies, with the editor of each
    Page("user_groups", "/pfblockerng/pfblockerng_user_groups.php", ("A whole network needs no User",)),
    Page("user_edit", "/pfblockerng/pfblockerng_user_groups.php?act=user", ("MAC address per line",)),
    Page("user_group_edit", "/pfblockerng/pfblockerng_user_groups.php?act=group", ("Addresses and Networks",)),
    Page(
        "group_policies",
        "/pfblockerng/pfblockerng_group_policies.php",
        ("The strongest rule for a domain decides", "Between rules of the same strength"),
    ),
    Page(
        "group_policy_edit",
        "/pfblockerng/pfblockerng_group_policies.php?act=policy",
        ("Baseline uses a new group too",),
    ),
    Page("credentials_edit", "/pfblockerng/pfblockerng_credentials.php?act=edit", ("Credential Set", "Add Field")),
    Page(
        "credentials_saved", "/pfblockerng/pfblockerng_credentials.php?saved=1", ("Feeds that waited for a value run",)
    ),
    Page(
        "credentials_deleted",
        "/pfblockerng/pfblockerng_credentials.php?deleted=1",
        ("The credential set was deleted.",),
    ),
    Page(
        "credentials_moved",
        "/pfblockerng/pfblockerng_credentials.php?moved=1",
        ("The keys were moved to credential sets.",),
    ),
    Page("alerts", "/pfblockerng/pfblockerng_alerts.php", ("Alert Settings",)),
    # The Reports sub-tabs are the same page under ?view=; the stats views (IP Block
    # Stats + DNSBL Block Stats, issue #387) traverse the view switch + the per-stat-type
    # two-column render path. The heading of the view is the marker: it does
    # not depend on data, and no other view has it. The pie panels themselves are alert-data
    # gated, and the responsive-layout + print-stylesheet *visual* correctness added for
    # #387 is an ADR-14 out-of-CI item (ui_browser tier + maintainer), not asserted here;
    # these entries guard the stats view-handler paths against a PHP render regression.
    Page("alerts_ip_block_stat", "/pfblockerng/pfblockerng_alerts.php?view=ip_block_stat", ("IP Block Statistics",)),
    Page("alerts_dnsbl_stat", "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat", ("DNSBL Block Statistics",)),
    Page(
        "alerts_dnsbl_reply_stat",
        "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_reply_stat",
        ("DNS Reply Statistics",),
    ),
    Page("alerts_unified", "/pfblockerng/pfblockerng_alerts.php?view=unified", ("Unified<small>",)),
    Page("alerts_reply", "/pfblockerng/pfblockerng_alerts.php?view=reply", ("DNS Reply<small>",)),
    Page("log", "/pfblockerng/pfblockerng_log.php", ("Log/File Browser Selections",)),
    # issue #1485: the sanitized export of the settings; issue #4301: the traffic simulator
    Page(
        "diagnostics",
        "/pfblockerng/pfblockerng_diagnostics.php",
        ("Traffic Simulator", "Sanitized Settings Export", "Replace the names and addresses of users and devices"),
    ),
    Page("sync", "/pfblockerng/pfblockerng_sync.php", ("XMLRPC Sync Settings",)),
    # issue #4071: CrowdSec's Settings page
    Page("crowdsec", "/pfblockerng/pfblockerng_crowdsec.php", ("CrowdSec Bouncer", "cscli bouncers add")),
    # issue #4073: its Status page
    Page("crowdsec_status", "/pfblockerng/pfblockerng_crowdsec_status.php", ("Bouncer Service", "Decision Lookup")),
    Page("safesearch", "/pfblockerng/pfblockerng_safesearch.php", ("SafeSearch Settings", "DNSBL SafeSearch")),
    Page(
        "update",
        "/pfblockerng/pfblockerng_update.php",
        ("Update Settings", "Schedule"),
    ),
    # blacklist.php is always the DNSBL Category view.
    Page(
        "blacklist",
        "/pfblockerng/pfblockerng_blacklist.php",
        ("DNSBL Category Settings", "Category Providers"),
    ),
    Page("blacklist_saved", "/pfblockerng/pfblockerng_blacklist.php?saved=1", ("The settings are saved.",)),
    # category.php: default IP view (?type=ipv4) AND the DNSBL view (?type=dnsbl).
    Page("category_ip", "/pfblockerng/pfblockerng_category.php?type=ipv4", ("Summary", "pfBlockerNG")),
    Page("category_dnsbl", "/pfblockerng/pfblockerng_category.php?type=dnsbl", ("Summary", "DNSBL")),
    # GeoIP summary: the IP-tab credentials pointer is always rendered (not gated on
    # a missing key), so it is a stable marker even on a box that already has MaxMind.
    Page(
        "category_geoip",
        "/pfblockerng/pfblockerng_category.php?type=geoip",
        ("Summary", "source of the country data and its credentials"),
    ),
    # category_edit.php, the group editor (issue #6119): each type, and a group filled in for an address of Alerts
    Page(
        "category_edit_ip",
        "/pfblockerng/pfblockerng_category_edit.php?type=ipv4",
        (
            "CIDR Limit",
            "Takes the addresses of this group out of the block lists",
        ),  # issue #3413: the per-group IPv4 override of the IP tab's global limit
    ),
    Page("category_edit_dnsbl", "/pfblockerng/pfblockerng_category_edit.php?type=dnsbl", ("Add Source",)),
    Page("category_edit_ipv6", "/pfblockerng/pfblockerng_category_edit.php?type=ipv6", ("Add Source",)),
    Page(
        "category_edit_fresh_addgroup_whitelist",
        "/pfblockerng/pfblockerng_category_edit.php?type=ipv4&act=addgroup&atype=Whitelist%7C192.0.2.55%7Csmoke-1211",
        ("192.0.2.55 # smoke-1211",),
    ),
    # feed_edit.php, the feed editor: a feed, and a Custom Source, whose content is typed
    Page("feed_edit_ipv4", "/pfblockerng/pfblockerng_feed_edit.php?type=ipv4", ("Override Default Schedule",)),
    Page("feed_edit_dnsbl", "/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl", ("Override Default Schedule",)),
    Page("source_edit_ipv6", "/pfblockerng/pfblockerng_feed_edit.php?type=ipv6&new=typed", ("Domain Name Lookups",)),
    Page(
        "source_edit_dnsbl",
        "/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed",
        ("Adblock rule per line", "regular expression per line", "top-level domain per line"),
    ),
    # threats.php REQUIRES a host/domain/port param -- with none it print_info_box()es and exit()s
    # without the name of a lookup in $pgtitle. A syntactically-valid param renders the lookup page chrome; the
    # threat links it draws are <a href> only (no server-side network call), so it stays hermetic.
    # All THREE positive views ($title is 'Source IP'/'Domain'/'Port' -> the "Threat <title> Lookup"
    # breadcrumb + "Threat <title>:" panel) are probed (CLAUDE.md branch coverage); the reject /
    # no-request branches are covered by test_threats_rejects_malformed_lookup below. The {domain}
    # placeholder is filled per run with helpers.unique_domain() (uuid-*.com) -- the smoke-domain
    # rule (never a fixed/RFC-6761 name); host/port use a documentation IP (TEST-NET-3) + a valid
    # port (no network coupling either way).
    Page("threats_domain", "/pfblockerng/pfblockerng_threats.php?domain={domain}", ("Threat Domain", "Source IP")),
    Page(
        "threats_host", "/pfblockerng/pfblockerng_threats.php?host=203.0.113.5", ("Threat Source IP", "Threat Lookups")
    ),
    Page(
        "threats_domain_service",
        "/pfblockerng/pfblockerng_threats.php?domain=_sip._tcp.{domain}",
        ("Threat Domain", "Source IP"),
    ),
    Page("threats_port", "/pfblockerng/pfblockerng_threats.php?port=8443", ("Threat Port",)),
    Page("wizard", "/wizard.php?xml=pfblockerng_wizard.xml&stepid=0", ("Do Not Show This Again",)),
    # ADR-12 Update Hooks (pre/post update-command list). Reached as the Update -> Hooks sub-tab;
    # the markers are the Form_Section titles ('Update Hooks (Pre/Post Update Scripts)' + 'Hook
    # Entries'), stable regardless of the tab restructure. The sub-tab nav itself is pinned by
    # test_update_hooks_subtab_relocation.
    Page("hooks", "/pfblockerng/pfblockerng_hooks.php", ("Update Hooks", "Hook Entries")),
    # issue #1669 Part B / ADR-12 post-acceptance addendum: the gated "Edit Hooks" hook-script
    # authoring editor, the Update sub-tab directly after Hooks. The smoke session is always
    # authenticated as admin, so the in-page isAllowedPage('diag_command.php') secondary gate's
    # uid-0 short-circuit passes and the page renders (the gate's OWN behaviour -- redirecting a
    # non-privileged user -- is pinned off-box by EditHooksPageWiringTest, not here; building a
    # restricted-user smoke session is disproportionate, same call as SoftwareAddTabTest's
    # documented limitation). Markers: the "Advanced Users Only" root-warning banner heading (the
    # load-bearing manual equivalent of diag_command.php's own callout, since this page is
    # deliberately absent from pfblockerng.priv.inc so the generic WARN-tag mechanism never fires
    # here) and the "Edit Hooks" tab/breadcrumb label plus the picker section title.
    Page(
        "edit_hooks",
        "/pfblockerng/pfblockerng_edit_hooks.php",
        (
            "Advanced Users Only",
            "Edit Hooks",
            "Load an Existing Hook Script",
            # issue #1669 Part B slice B2: the vendored CodeMirror 6 hook-editor bundle
            # include -- proves the pfb_hook_editor_content live-highlighting asset is
            # wired on the page. Present because the gating pfb_syntax_highlight toggle
            # defaults on for a fresh box (same rationale as the "dnsbl" entry above).
            "vendor/codemirror/cm-hooks.min.js",
        ),
    ),
    # issue #4365: the gated "Edit List Scripts" editor, the Update sub-tab after Edit Hooks, behind the same
    # isAllowedPage('diag_command.php') gate (pinned off-box by EditListScriptsPageTest). Markers: the root warning,
    # the picker section, the About text on the scripts pfBlockerNG ships (issue #4454: no folder is named), and
    # Starlark offered as a language.
    Page(
        "edit_list_scripts",
        "/pfblockerng/pfblockerng_edit_list_scripts.php",
        (
            "Advanced Users Only",
            "Load an Existing List Script",
            "The scripts pfBlockerNG ships open to read only",
            '<option value="star"',
            "vendor/codemirror/cm-hooks.min.js",
        ),
    ),
    # The dashboard widget (auth-gated; $nocsrf=true). A direct GET renders the alias-table panel
    # whose hidden inputs (id="pfblockerngack") are a stable marker; the AJAX getNew* paths need a
    # query param, so the plain GET exercises the full-render branch. "Show Aggregated Aliases" is
    # the #494 settings checkbox label (rendered in the widget's settings panel), proving the new
    # toggle renders.
    Page(
        "widget",
        "/widgets/widgets/pfblockerng.widget.php",
        ('id="pfblockerngack"', "Alias", "Show Aggregated Aliases"),
    ),
    # The apply renders these nine continent/category pages and the Reputation page from
    # Core's conversion of a local MaxMind database. The deployed_vm fixture seeds the
    # corpus and converts it before rendering them.
    # Libya is the corpus's ONLY African country, and it has v6 networks only -- its v4 select
    # renders (0) and its v6 select (1).
    Page(
        "geoip_africa",
        "/pfblockerng/pfblockerng_Africa.php",
        ("Continent - Africa", "Libya [2215636] LY (1)"),
    ),
    # The corpus has NO Antarctic/Oceanian/South American networks (tests/smoke/fixtures/
    # README.md), so every country on these three pages renders (0) -- the page still builds.
    Page(
        "geoip_antarctica",
        "/pfblockerng/pfblockerng_Antarctica.php",
        ("Continent - Antarctica", "Antarctica [6697173] AQ (0)"),
    ),
    Page(
        "geoip_asia",
        "/pfblockerng/pfblockerng_Asia.php",
        ("Continent - Asia", "Bhutan [1252634] BT (1)"),
    ),
    Page(
        "geoip_europe",
        "/pfblockerng/pfblockerng_Europe.php",
        ("Continent - Europe", "United Kingdom [2635167] GB (5)"),
    ),
    Page(
        "geoip_north_america",
        "/pfblockerng/pfblockerng_North_America.php",
        ("Continent - North America", "United States [6252001] US (3)"),
    ),
    Page(
        "geoip_oceania",
        "/pfblockerng/pfblockerng_Oceania.php",
        ("Continent - Oceania", "Australia [2077456] AU (0)"),
    ),
    Page(
        "geoip_south_america",
        "/pfblockerng/pfblockerng_South_America.php",
        ("Continent - South America", "Brazil [3469034] BR (0)"),
    ),
    # The A1/A2 ISOs themselves are synthesized unconditionally (pfblockerng.php:929-932), so
    # 'value="A1"' is structural chrome, unique to this page. Real GeoLite2 -- this corpus
    # included -- carries no flagged rows at all (issue #1221), so both aggregates render (0);
    # the data test pins that shape.
    Page(
        "geoip_proxy_and_satellite",
        "/pfblockerng/pfblockerng_Proxy_and_Satellite.php",
        ("Continent - Proxy and Satellite", 'value="A1"'),
    ),
    # Top Spammers rows use the hardcoded $top_20 ISO list (pfblockerng.php:883-884); the
    # format is "(id)" not the continent pages' "[id]" -- a real rendering-path difference.
    Page(
        "geoip_top_spammers",
        "/pfblockerng/pfblockerng_Top_Spammers.php",
        ("Continent - Top Spammers", "United Kingdom (2635167) GB (5)"),
    ),
    # Reputation is written unconditionally by pfb_build_reputation_tab() in
    # pfblockerng_geoip.inc -- no MaxMind/network dependency either.
    Page(
        "geoip_reputation",
        "/pfblockerng/pfblockerng_reputation.php",
        ("IPv4 Reputation", "Individual List Reputation"),
    ),
)


@dataclass(frozen=True)
class ExcludedPage:
    """A pfBlockerNG page deliberately kept OUT of the hermetic Tier-A sweep.

    Recorded (ADR §2 "don't silently drop") with why it is non-hermetic / not
    reachable via the authenticated webConfigurator session, and how Phase 5/CI
    should reach it instead.
    """

    name: str
    path: str
    reason: str
    access_note: str
    markers: tuple[str, ...] = field(default_factory=tuple)


# Pages NOT in the hermetic Tier-A sweep, with the reason + the Phase-5 access note.
# issue #1219: the GeoIP continent + Reputation pages moved OUT of this table and INTO
# PAGE_TABLE above -- the local conversion needs no MaxMind credential or
# network access, so seeding a test database makes them hermetically renderable after all.
# issue #4053: the DNSBL block-page web server (the last exclusion) is removed.
EXCLUDED_FROM_TIER_A: tuple[ExcludedPage, ...] = ()


@pytest.fixture(scope="module")
def php_error_log_guard(smoke_vm: SmokeVM, webui: WebUI) -> Iterator[PhpErrorLogGuard]:  # noqa: ARG001
    """Snapshot ``php_error.log`` once before the sweep, assert no growth after.

    Module-scoped so it brackets the WHOLE parametrized sweep (oracle condition
    (d)): a new error line written by ANY page during the sweep fails the
    teardown. ``webui`` is requested only to order this after login / VM
    readiness; the diff itself is read over the ``smoke_vm`` SSH path.
    """
    guard = PhpErrorLogGuard(smoke_vm)
    guard.snapshot()
    yield guard
    guard.assert_no_growth()


_ENGLISH_TEXTS: dict[str, str] = json.loads(
    (Path(__file__).parents[3] / "src/usr/local/pkg/pfblockerng/i18n/en.json").read_text(encoding="utf-8")
)
_TEXT_KEY = re.compile(r"(?<![\w.])(?:" + "|".join(map(re.escape, _ENGLISH_TEXTS)) + r")(?![\w.]*\w)")
_TEXT_PLACEHOLDER = re.compile(
    "|".join(sorted({p for t in _ENGLISH_TEXTS.values() for p in re.findall(r"\{\w+\}", t)}))
)


def _assert_texts_are_shown(path: str, html: str) -> None:
    """The page found its texts in the installed i18n/en.json: it shows no key, placeholder or markup (#2767)."""
    body = re.sub(r"<(script|style)\b.*?</\1>", "", html, flags=re.S)
    leaks = _TEXT_KEY.findall(body) + _TEXT_PLACEHOLDER.findall(body)
    assert not leaks, f"{path} shows text keys or placeholders: {leaks}"
    # a text escaped twice, a link escaped as a value, and emphasis in a plain text
    wrong = re.findall(r"&amp;(?:#039|lt|gt|quot);|&lt;a href|\*\*[^\s*][^*<>]*\*\*", body)
    assert not wrong, f"{path} shows markup as text: {wrong}"


@pytest.mark.parametrize("page", PAGE_TABLE, ids=lambda p: p.name)
def test_page_renders_clean(page: Page, webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """Each pfBlockerNG page passes the per-page oracle (a)-(c).

    Requesting ``php_error_log_guard`` enrolls this test in the sweep-level (d)
    check: the guard snapshots ``php_error.log`` before the first parametrization
    and asserts no growth after the last, so a page that logs (but does not echo)
    a PHP diagnostic still fails the sweep.
    """
    # Fill the {domain} placeholder (threats page) with a unique uuid-*.com per
    # run; other paths carry no placeholder and pass through unchanged.
    path = page.path.format(domain=helpers.unique_domain()) if "{domain}" in page.path else page.path
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, page.markers)
    assert result.ok, f"render oracle failed for {page.name} ({path}): {result.detail}"
    _assert_texts_are_shown(path, resp.text)


# Saves that their page refuses, with one text of the refusal: a plain GET never shows the errors (#2767).
_REFUSED_SAVES: tuple[tuple[str, dict[str, str], str], ...] = (
    ("/pfblockerng/pfblockerng_feed_edit.php?type=ipv4", {"name": ""}, "Name must not be empty."),
    ("/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed", {"name": ""}, "Name must not be empty."),
    (
        "/pfblockerng/pfblockerng_dns_general.php",
        {"pfb_dns_listen_vip4": "nowhere"},
        "select an available VIP and interface.",
    ),
    ("/pfblockerng/pfblockerng_credentials.php?act=edit", {"id": ""}, "Enter any new value again"),
    ("/pfblockerng/pfblockerng_crowdsec.php", {"lapi_url": "nowhere"}, "LAPI URL must"),
    ("/pfblockerng/pfblockerng_hooks.php", {"hook_timeout-0": "soon"}, "must be a positive number of seconds."),
    ("/pfblockerng/pfblockerng_general.php", {"pfb_schedule_hour": "25"}, "Schedule hour is invalid."),
    ("/pfblockerng/pfblockerng_category_edit.php?type=ipv4", {"aliasname": ""}, "The group needs a name"),
    ("/pfblockerng/pfblockerng_sync.php", {"syncscope": "nowhere"}, "The Sync scope is invalid."),
    # These two pages escape an error twice (#6385), so their refusals here hold no <, > or quotation mark.
    (
        "/pfblockerng/pfblockerng_user_groups.php?act=user",
        {"name": "smoke", "loaded": "smoke-gone"},
        "The User was removed or renamed by another save, so nothing was saved.",
    ),
    (
        "/pfblockerng/pfblockerng_group_policies.php?act=policy",
        {"name": "smoke", "top1mCount": "0"},
        "must be a whole number from 1 to 1000000.",
    ),
    (
        "/pfblockerng/pfblockerng_dnsbl.php",
        {"pfb_py_cache_max": "5"},
        "must be a whole number between 1000 and 5000000.",
    ),
)


# Dual-marked ui_e2e: a page that fails this test by accepting the save has stored it.
@pytest.mark.ui_e2e
@pytest.mark.parametrize(("path", "fields", "error"), _REFUSED_SAVES, ids=[p for p, _, _ in _REFUSED_SAVES])
def test_a_refused_save_shows_its_errors(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard, path: str, fields: dict[str, str], error: str
) -> None:
    """A refused save shows the page again with the reason, and no text key, placeholder or markup."""
    resp = webui.post(path, fields)
    result = evaluate_render(path, resp.status_code, resp.text, (error,))
    assert result.ok, f"the refused save of {path} did not render: {result.detail}"
    _assert_texts_are_shown(path, resp.text)


# issue #1217: pfBlockerNG-OWNED external new-tab links that must render with the
# reverse-tabnabbing rel. Scoped to specific pfBlockerNG hrefs on purpose -- the
# pfSense framework chrome (head.inc menu/footer, on every page) carries its own
# out-of-scope target="_blank" links, so a whole-body sweep would false-positive.
# Each url is a stable href in the named page's source.
_NOOPENER_RENDER_CASES: tuple[tuple[str, str], ...] = (
    ("/pfblockerng/pfblockerng_general.php", "https://pfblockerng.com"),
    ("/pfblockerng/pfblockerng_general.php", "https://github.com/BBcan177"),
    ("/pfblockerng/pfblockerng_general.php", "https://github.com/andrebrait"),
    # ?type=geoip: the MaxMind attribution callout only prints in the category page's
    # GeoIP view (source guards it with `$gtype == 'geoip'`).
    ("/pfblockerng/pfblockerng_category.php?type=geoip", "https://www.maxmind.com"),
    ("/pfblockerng/pfblockerng_ip.php", "https://ipinfo.io"),
    # issue #3085: escaped-quote PHP string form; target-first so the existing
    # attribute-order assertion can match. href-first siblings (blacklist.php)
    # stay unpinned until that assertion is order-tolerant.
    ("/pfblockerng/pfblockerng_dnsbl.php", "/firewall_aliases.php?tab=port"),
)


def _assert_noopener_link(body: str, href: str, path: str) -> None:
    assert f'href="{href}"' in body, f"pfBlockerNG link {href} did not render on {path}"
    assert f'target="_blank" rel="noopener noreferrer" href="{href}"' in body, (
        f'link {href} on {path} renders without the adjacent rel="noopener noreferrer"'
    )


@pytest.mark.parametrize(("path", "url"), _NOOPENER_RENDER_CASES, ids=lambda v: v)
def test_pfblockerng_new_tab_link_renders_with_noopener_rel(path: str, url: str, webui: WebUI) -> None:
    """A pfBlockerNG-owned target="_blank" link renders with rel="noopener noreferrer" (#1217).

    Tier-A render-layer proof that the source tripwire's rel actually reaches the SHIPPED
    HTML. Scoped to pfBlockerNG's OWN external links -- the pfSense framework chrome carries
    its own out-of-scope new-tab links, so a whole-body sweep would false-positive. Asserts
    the link renders (non-vacuity) THEN that its anchor carries the rel adjacent to target.
    """
    _assert_noopener_link(webui.get(path).text, url, path)


def test_feeds_page_provider_links_render_with_noopener_rel(webui: WebUI) -> None:
    """The donation and registration links of the feeds catalog open a new tab with the same rel (#1217)."""
    path = "/pfblockerng/pfblockerng_feeds.php"
    body = webui.get(path).text
    for url in (
        catalog_feed("ipv4", "botscout")["donate"],
        registration_page("pulsedive"),
        registration_page("bambenek"),
    ):
        _assert_noopener_link(body, html.escape(url), path)


def test_general_page_asks_for_corrections_of_a_translation(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """General says in French, but not in English, that no native speaker read it and where to report a text (#6371)."""
    issues = 'href="https://github.com/pfBlockerNG/pfBlockerNG/issues"'
    assert issues not in webui.get(_GENERAL_PAGE).text, "English shows the row of a translation"
    language = helpers.config_get_state(smoke_vm, "system/language")
    try:
        helpers.config_set(smoke_vm, "system/language", "fr_FR")
        body = html.unescape(webui.get(_GENERAL_PAGE).text)
    finally:
        helpers.config_restore_state(smoke_vm, "system/language", language)
    assert "Aucun locuteur natif ne l'a encore relue." in body
    assert issues in body


def test_user_manager_names_the_privileges_in_the_language_of_pfsense(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """The privilege of the widget keeps its key in User Manager and has a French name in French (#6691)."""
    page = "/system_usermanager_addprivs.php?userid=0"
    names = {
        "en_US": "WebCfg - Dashboard Widget (pfBlockerNG)",
        "fr_FR": "WebCfg - Widget du tableau de bord (pfBlockerNG)",
    }
    language = helpers.config_get_state(smoke_vm, "system/language")
    try:
        for locale, name in names.items():
            helpers.config_set(smoke_vm, "system/language", locale)
            body = html.unescape(webui.get(page).text)
            shown = re.search(r'<option value="page-dashboard-pfblockerng"[^>]*>([^<]*)</option>', body)
            assert shown is not None, f"{locale}: User Manager does not offer the privilege"
            assert shown[1].strip() == name
    finally:
        helpers.config_restore_state(smoke_vm, "system/language", language)


# issue #1845: every page that ships pfBlockerNG.js must render the include with an
# mtime cache-buster, and that token must be non-zero. Without the token a browser keeps
# its pre-upgrade copy of the script (the response carries no Expires/Cache-Control, so
# heuristic freshness applies) and the stale copy then throws against the new markup,
# which silently disables every page callback queued behind it in pfSense's unguarded
# `events` drain. A rendered `?v=0` is the same failure wearing a token: it means the
# package installed its files with mtime 0, so the URL never changes between releases.
_PFB_JS_PAGES: tuple[str, ...] = (
    "/pfblockerng/pfblockerng_category_edit.php?type=ipv4",
    "/pfblockerng/pfblockerng_category.php?type=ipv4",
    "/pfblockerng/pfblockerng_ip.php",
    "/pfblockerng/pfblockerng_dnsbl.php",
    # A generated GeoIP continent page: same include, from pfblockerng_geoip_page.inc.
    "/pfblockerng/pfblockerng_Europe.php",
)


def test_edit_list_scripts_says_which_names_are_reserved(webui: WebUI) -> None:
    """Issue #5137: the editor says that names starting with ``pfB_`` are kept for the scripts pfBlockerNG ships."""
    path = "/pfblockerng/pfblockerng_edit_list_scripts.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Create a New List Script",))
    assert result.ok, f"Edit List Scripts render oracle failed: {result.detail}"
    assert "<code>pfB_</code> (in any letter case)" in resp.text, "the editor does not say that pfB_ names are reserved"


def test_the_pages_say_when_a_list_script_runs_and_what_a_scheduled_update_applies(webui: WebUI) -> None:
    """Issue #6095: a changed list script waits for its feed's time, and a scheduled Update applies saved settings."""
    for path, wanted in (
        (
            "/pfblockerng/pfblockerng_edit_list_scripts.php",
            "runs when that list is downloaded, when it is checked at its scheduled time",
        ),
        ("/pfblockerng/pfblockerng_hooks.php", "cron: scheduled update, which also applies saved settings that wait"),
        ("/pfblockerng/pfblockerng_hooks.php", "update: automatic update that only applies saved settings"),
    ):
        text = " ".join(re.sub(r"<[^>]+>", "", webui.get(path).text).split())
        assert wanted in text, f"{path}: expected {wanted!r}"


def test_edit_list_scripts_says_a_script_runs_as_cores_account(webui: WebUI) -> None:
    """Issue #4229: the Update worker runs a list script with Core's credentials, so the page's warning names Core's
    account, not root."""
    body = webui.get("/pfblockerng/pfblockerng_edit_list_scripts.php").text
    assert "runs as the <code>_pfblockerng</code> account" in body, "the warning does not name Core's account"
    assert "<strong>as root</strong>" not in body, "the warning still says a list script runs as root"


def test_hooks_says_which_account_each_kind_of_hook_runs_as(webui: WebUI) -> None:
    """Issue #5107: a Starlark hook runs in Core as Core's account; the page's warning keeps root to the other kinds."""
    body = webui.get("/pfblockerng/pfblockerng_hooks.php").text
    assert "A shell or Python script runs <strong>as root</strong>" in body, (
        "the warning does not say what runs as root"
    )
    assert "Run as root" not in body, "the row's label still says every hook runs as root"
    assert "runs as the <code>_pfblockerng</code> account" in body, (
        "the warning does not name a Starlark hook's account"
    )
    assert "A Starlark script starts no program" in body, (
        "the warning does not say that a Starlark hook starts no program"
    )


@pytest.mark.parametrize("path", _PFB_JS_PAGES, ids=lambda v: v)
def test_pfblockerng_js_include_carries_a_nonzero_cache_buster(path: str, webui: WebUI) -> None:
    """The shipped pfBlockerNG.js include renders with a non-zero mtime cache-buster (#1845).

    Tier-A render-layer proof covering BOTH halves of the stale-script defect: the page
    emits the token at all, and the installed package gives it a real value.
    """
    body = webui.get(path).text
    assert 'src="pfBlockerNG.js' in body, f"pfBlockerNG.js is not included on {path} at all"

    match = re.search(r'src="pfBlockerNG\.js\?v=(\d+)"', body)
    assert match is not None, (
        f"{path} renders the pfBlockerNG.js include without a ?v=<mtime> cache-buster; "
        "a browser may keep serving the pre-upgrade script"
    )
    assert int(match.group(1)) > 0, (
        f"{path} renders pfBlockerNG.js?v={match.group(1)}: the installed file's mtime is the "
        "epoch, so the URL is identical for every release and the cache is never invalidated"
    )


# issue #1734: the hook editor's help text is the admin's only signal that the save
# rewrites their script, so it must name every transformation the shared sanitizer
# applies -- not just the line-ending fold it described while the save still used the
# narrower pfb_hook_editor_normalize_content(). A help text that outlives the behaviour
# it describes is how an admin ends up debugging a silently rewritten hook. Substrings
# verified against the real setHelp() copy in pfblockerng_edit_hooks.php.
_EDIT_HOOKS_PAGE = "/pfblockerng/pfblockerng_edit_hooks.php"
_EDIT_HOOKS_SAVE_PROMISE = (
    "line endings are normalized to LF",
    "trailing whitespace is stripped from each line",
    "control characters other than tab are removed",
)


def test_edit_hooks_help_text_names_every_save_transformation(webui: WebUI) -> None:
    """The hook editor's help text names all three transformations the save applies.

    Tier-A render-layer proof, hermetic (the page renders from local state alone).
    Asserts the editor textarea itself rendered (non-vacuity: a page that failed to
    emit the field would otherwise make the substring checks pass trivially on some
    unrelated body), then EACH clause of the promise separately, so dropping any one
    of them fails here rather than degrading silently to a partial description.
    """
    resp = webui.get(_EDIT_HOOKS_PAGE)
    assert resp.status_code == 200, f"GET {_EDIT_HOOKS_PAGE} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert 'id="pfb_hook_editor_content"' in body, (
        f"the hook-editor textarea did not render on {_EDIT_HOOKS_PAGE} -- its help text cannot be pinned"
    )
    for clause in _EDIT_HOOKS_SAVE_PROMISE:
        assert clause in body, (
            f"the hook-editor help text does not state {clause!r} -- the save applies it "
            "(pfb_sanitize_text_area), so an admin reading this page would not know their script is rewritten"
        )


# ADR-11: all four aggregate-select option branches must render.
_AGG_TYPE_OPTIONS = ("Deny", "Permit", "Match", "Native")
_GENERAL_PAGE = "/pfblockerng/pfblockerng_general.php"
_IP_PAGE = "/pfblockerng/pfblockerng_ip.php"


def test_ip_page_renders_aggregate_select(webui: WebUI) -> None:
    """The IP page renders the aggregate select with all four supported options."""
    resp = webui.get(_IP_PAGE)
    assert resp.status_code == 200, f"GET {_IP_PAGE} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert "pfb_agg_types" in body, "pfb_agg_types select not present on the IP page"
    missing = [opt for opt in _AGG_TYPE_OPTIONS if f'value="{opt}"' not in body]
    assert not missing, f"pfb_agg_types select missing option value(s) {missing} (each is a branch that must render)"


# issue #2895: the Firewall 'Auto' Rule Order help must state the REAL default -- the
# verbatim order_0 label from $options_pass_order.
_IP_ORDER_DEFAULT_LABEL = "| pfB_Pass/Match/Block/Reject | All other Rules | (Default format)"


def test_ip_page_rule_order_help_states_the_order_zero_default(webui: WebUI) -> None:
    """The IP page's 'Auto' Rule Order help states the verbatim order_0 default (#2895)."""
    resp = webui.get(_IP_PAGE)
    assert resp.status_code == 200, f"GET {_IP_PAGE} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert _IP_ORDER_DEFAULT_LABEL in body, "the rule-order help no longer states the verbatim order_0 default label"


def test_dedup_and_reputation_help_state_the_direction_rule(webui: WebUI) -> None:
    """De-Duplication and Reputation help state which directions an earlier list must block (#5119)."""
    for path, text in (
        (
            _IP_PAGE,
            "when an earlier one keeps it and blocks at least the same directions. The order is the continents, "
            "the groups as on the IPv4 and IPv6 pages, then DNSBL IPs.",
        ),
        ("/pfblockerng/pfblockerng_reputation.php", "in every direction the replaced addresses were blocked in"),
    ):
        resp = webui.get(path)
        assert resp.status_code == 200, f"{path}: expected HTTP 200, actual {resp.status_code}"
        assert text in resp.text, f"{path}: expected the help to hold {text!r}, actual: it does not"


def test_feed_editor_help_says_a_key_in_the_address_shows_in_the_logs(webui: WebUI) -> None:
    """The feed editor's help says the logs show an address as written, so a key typed into it shows (#5492)."""
    text = "The logs show it as it is written here, so keep a key or password in a credential set instead."
    for kind in ("ipv4", "ipv6", "dnsbl"):
        path = f"/pfblockerng/pfblockerng_feed_edit.php?type={kind}"
        resp = webui.get(path)
        assert resp.status_code == 200, f"{path}: expected HTTP 200, actual {resp.status_code}"
        assert text in resp.text, f"{path}: expected the help to hold {text!r}, actual: it does not"


# Dual-marked ui_e2e because this test mutates config.xml, as the write-only credential test below is.
@pytest.mark.ui_e2e
def test_hooks_page_renders_with_the_credential_sets_column(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """With the Credential Sets column shown, a hook row still renders, its Delete button too (#5665).

    The row names a set this firewall lacks, as HA sync can leave it. pfSense throws when a row's widths leave no
    column for the button.
    """
    try:
        helpers.set_update_hooks(smoke_vm, [{"credential_sets": "smokeabsent"}])
        resp = webui.get(_HOOKS_PAGE)
        result = evaluate_render(_HOOKS_PAGE, resp.status_code, resp.text, ("Hook Entries",))
        assert result.ok, f"{_HOOKS_PAGE}: {result.detail}"
        for field in ('name="hook_credentials-0[]"', 'name="deleterow0"'):
            assert field in resp.text, f"{_HOOKS_PAGE}: expected the hook row to hold {field}, actual: it does not"
    finally:
        helpers.clear_update_hooks(smoke_vm)


def test_aggregation_help_states_what_is_merged(webui: WebUI) -> None:
    """The help of CIDR Aggregation and of the aggregated aliases says which networks are merged (#5130, #5132)."""
    resp = webui.get(_IP_PAGE)
    assert resp.status_code == 200, f"{_IP_PAGE}: expected HTTP 200, actual {resp.status_code}"
    for text in (
        "Merge adjacent and overlapping networks of each alias, across its feeds,",
        "Adjacent and overlapping networks are merged, whether <strong>CIDR Aggregation</strong> is on or off.",
    ):
        assert text in resp.text, f"{_IP_PAGE}: expected the help to hold {text!r}, actual: it does not"


def test_ip_page_has_the_filter_and_its_limits(webui: WebUI) -> None:
    """The IP page has the switch of its address filter, and the CIDR Limits (issue #6162)."""
    resp = webui.get(_IP_PAGE)
    assert resp.status_code == 200, f"GET {_IP_PAGE} -> HTTP {resp.status_code} (expected 200)"
    assert "Save IP Settings" in resp.text, "the Save button has no text"
    for name in ("suppression", "suppression_cidr", "suppression_cidr_v6"):
        assert f'name="{name}"' in resp.text, f"{_IP_PAGE} has no control {name!r}"


_IP_WRITE_ONLY_CREDENTIALS = (
    pytest.param(
        "maxmind_key",
        "installedpackages/pfblockerngipsettings/config/0/maxmind_key",
        "PFBTESTKEY000001",
        id="maxmind-key",
    ),
    pytest.param(
        "asn_token",
        "installedpackages/pfblockerngipsettings/config/0/asn_token",
        "PFBASNTESTTOKEN0001",
        id="asn-token",
    ),
    pytest.param(
        "ip2location_token",
        "installedpackages/pfblockerngipsettings/config/0/ip2location_token",
        "PFBIP2LTESTTOKEN0001",
        id="ip2location-token",
    ),
)


# Dual-marked ui_e2e because this test mutates config.xml; the module-level
# ui_render marker keeps both parameter rows in the Tier-A render gate.
@pytest.mark.ui_e2e
@pytest.mark.parametrize(("field", "config_path", "seed_token"), _IP_WRITE_ONLY_CREDENTIALS)
def test_ip_page_never_leaks_write_only_credential(
    field: str,
    config_path: str,
    seed_token: str,
    smoke_vm: SmokeVM,
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,
) -> None:  # noqa: ARG001
    """Stored IP-page credentials stay absent; inputs render blank and password-masked."""
    original = helpers.config_get_state(smoke_vm, config_path)
    try:
        helpers.config_set(smoke_vm, config_path, seed_token)
        assert helpers.config_get(smoke_vm, config_path) == seed_token, (
            f"{field} seed did not take before render assertions"
        )

        resp = webui.get(_IP_PAGE)
        assert resp.status_code == 200, f"GET {_IP_PAGE} -> HTTP {resp.status_code} (expected 200)"
        body = resp.text
        assert seed_token not in body, f"{field} leaked into the IP page body: expected {seed_token!r} to be absent"
        tag = re.search(rf'<input[^>]*\bname="{re.escape(field)}"[^>]*>', body)
        assert tag, f"{field} input not present on the IP page"
        assert 'type="password"' in tag.group(0), (
            f'{field} input must be masked (type="password"): got {tag.group(0)!r}'
        )
        assert scrape_form_fields(body).get(field) == "", f"{field} input must render blank"
    finally:
        helpers.config_restore_state(smoke_vm, config_path, original)


_UPDATE_PAGE = "/pfblockerng/pfblockerng_update.php"
_HOOKS_PAGE = "/pfblockerng/pfblockerng_hooks.php"
_LOG_PAGE = "/pfblockerng/pfblockerng_log.php"


def test_update_hooks_subtab_relocation(webui: WebUI) -> None:
    """Update Hooks moved from a top-level tab to an Update sub-tab row.

    The standalone 'Update Hooks' top tab was replaced by a second display_top_tabs
    row under Update — Run -> the update page, Hooks -> the hooks page, Edit Hooks ->
    the gated editor (the same
    sub-tab idiom the Feeds page uses). Assert the new shape AND that the old
    top-level tab is gone (hermetic — all three pages render from local config).

    Given the restructured tabs,
    When GET pfblockerng_update.php and pfblockerng_hooks.php,
    Then each renders the sub-tab row: 'Run', 'Hooks', and 'Edit Hooks' anchors with
      the expected links.
    And the old standalone 'Update Hooks' tab is gone: it is ABSENT from the update
      page entirely, and from the General witness page (a page that is neither Update
      nor Hooks) — while that page keeps its 'Update' top tab. The absence is the
      before/after guard: 'Update Hooks' was present as a top tab on every page before
      this change, so these assertions would have FAILED then and pass only after the
      move. (The hooks page itself still contains the literal 'Update Hooks' in its
      Form_Section title, so absence is asserted on the update + witness pages, not it.)

    The active-tab-tracks-the-page branch (Run, Hooks, or Edit Hooks active on its page)
    is the Tier-B browser half (test_browser_hooks.py).
    """
    # --- Run page (pfblockerng_update.php): all sub-tabs render; old top tab gone. ---
    body = webui.get(_UPDATE_PAGE).text
    assert ">Run</a>" in body, "update page is missing the 'Run' sub-tab anchor"
    assert ">Hooks</a>" in body, "update page is missing the 'Hooks' sub-tab anchor"
    assert ">Edit Hooks</a>" in body, "update page is missing the 'Edit Hooks' sub-tab anchor"
    assert _HOOKS_PAGE in body, "update page 'Hooks' sub-tab does not link the hooks page"
    assert _EDIT_HOOKS_PAGE in body, "update page 'Edit Hooks' sub-tab does not link the editor page"
    # "Update Hooks" is a tab-nav guard: the removed top tab was the ONLY occurrence of
    # that literal on the update page, so its absence proves the tab is gone. (If future
    # help text on this page ever references the hooks page by that name, narrow this to
    # the nav element rather than the whole body.)
    assert "Update Hooks" not in body, "stale 'Update Hooks' top-level tab still rendered on the update page"

    # --- Hooks page (pfblockerng_hooks.php): all sub-tabs render. ---
    body = webui.get(_HOOKS_PAGE).text
    assert ">Run</a>" in body, "hooks page is missing the 'Run' sub-tab anchor"
    assert ">Hooks</a>" in body, "hooks page is missing the 'Hooks' sub-tab anchor"
    assert ">Edit Hooks</a>" in body, "hooks page is missing the 'Edit Hooks' sub-tab anchor"
    assert _UPDATE_PAGE in body, "hooks page 'Run' sub-tab does not link the update page"
    assert _EDIT_HOOKS_PAGE in body, "hooks page 'Edit Hooks' sub-tab does not link the editor page"

    # --- Witness page (General): the 'Update Hooks' top tab is gone; 'Update' remains. ---
    body = webui.get(_GENERAL_PAGE).text
    assert "Update Hooks" not in body, "'Update Hooks' top-level tab is still present on the General page"
    assert ">Update</a>" in body, "the 'Update' top-level tab was wrongly removed from the General page"
    assert _UPDATE_PAGE in body, "the General page no longer links the Update tab"


def test_hooks_page_help_states_the_shebang_rule_and_the_deprecation(webui: WebUI) -> None:
    """Issue #4322: every shell or Python hook runs through its own #! line, pfBlockerNG provides no Python for
    hooks, and shell and Python hooks are deprecated in favour of Starlark hooks (#4365), which the help describes."""
    resp = webui.get(_HOOKS_PAGE)
    assert resp.status_code == 200, f"GET {_HOOKS_PAGE} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert "runs through the interpreter that line names" in body, "the #! rule is not stated"
    assert "does not provide a Python for hooks" in body, "the help still implies a package Python"
    assert (
        "<strong>Shell</strong> and <strong>Python</strong> (<code>.sh</code>, <code>.py</code>), deprecated" in body
    ), "the deprecation is not stated"
    assert "<code>hook_pre_NAME.star</code>" in body and "<code>hook(ctx)</code>" in body, (
        "the Starlark hook is not described"
    )
    assert "need no shebang or execute bit" not in body, "the retired wrapper's rule is still stated"


def test_update_page_cron_status_reports_harness_disable_flag(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """The Update page's cron-status line names the harness's .pfb_cron_disable sentinel (#1204).

    Read-only (no config write) — the flag is deploy()'s always-on harness state, so
    this needs no ``ui_e2e`` isolation. The flag-absent healthy-cron branch is pinned
    off-appliance by UpdatePageCronStatusTest.

    Given the harness flag present (deploy()'s default state),
    When GET pfblockerng_update.php,
    Then the cron-status line names the exact sentinel path.
    """
    flag = helpers.PFB_CRON_DISABLE_PATH
    assert smoke_vm.ssh("test", "-f", flag).returncode == 0, (
        f"precondition: {flag} must be present (deploy() writes it)"
    )

    resp = webui.get(_UPDATE_PAGE)
    result = evaluate_render(_UPDATE_PAGE, resp.status_code, resp.text, ("Update Settings",))
    assert result.ok, f"Update page render oracle failed: {result.detail}"
    assert f"[ Disabled by {flag} ]" in resp.text, (
        f"Update page cron-status line is missing the harness disable banner for {flag}"
    )
    # Issue #3996: no crontab entry exists. The sentinel outranks the missing-cron branch, so the page's status
    # without it is asserted inside test_core_scheduled_maintenance_applies_and_retries's scheduled window.
    helpers.assert_no_pfb_cron_entry(smoke_vm, "update page render")


def test_geoip_page_renders_current_maxmind_document_link(webui: WebUI) -> None:
    """Generated continent output proves the shared document-link call ran."""
    body = webui.get("/pfblockerng/pfblockerng_Africa.php").text
    assert 'href="https://dev.maxmind.com/geoip/whats-new-in-geoip2/"' in body
    assert "https://dev.maxmind.com/geoip/geoip2/whats-new-in-geoip2/" not in body


def test_geoip_pages_render_the_seeded_rows(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """Scenario: the GeoIP pages carry the SEEDED data, not just their chrome (issue #1219/#1228).

    Given the UI session seeded MaxMind's official test corpus and converted it through Core,
    When the conversion is rerun and the GeoIP pages that carry seeded rows are fetched (the
         seven below; the other GeoIP pages are covered for RENDER by PAGE_TABLE),
    Then every needle below renders — and each one is produced by specific corpus rows, so
         deleting them (or a whole address family) fails this test.

    These assertions cannot live in ``PAGE_TABLE``: the render oracle matches markers with
    ``any()`` (``render_oracle.py``), and every GeoIP page already carries a data-INDEPENDENT
    "Continent - X" title that pfblockerng.php emits from its hardcoded page list — so a data
    marker added beside it would gate nothing (coverage theater). Same shape as
    ``test_feeds_custom_panel_heading_renders``.

    EVERY needle carries its member COUNT, and that is load-bearing: an ``{ISO}_rep`` entry is
    appended unconditionally for any country that has a direct row (pfblockerng.php:1301-1312),
    so a bare ``GB_rep``/``US_rep`` string still matches — rendering ``(0)`` — even if the
    registered-country computation were deleted outright. Only the count separates a real
    registered-country match from that always-present placeholder.

    The needles, and the rows each one pins:
      * ``GB (5)`` / ``GB (21)`` — the United Kingdom's 5 IPv4 vs. 21 IPv6 networks: the counts
                         differ between the two selects, so the pair proves BOTH families
                         reached the render (a v6-select fed from the v4 file could not pass)
      * ``GB_rep (1)`` — the registered-country ("exclave") path: 216.160.83.56/29 is a US
                         network registered to GB
      * ``US (3)`` / ``US_rep (4)`` — the United States' 3 direct IPv4 rows, plus the 4 GB
                         networks registered to the US
      * ``LY (1)``     — Libya, the corpus's only African country, has IPv6 networks ONLY, so its
                         count can only come from the IPv6 networks
      * ``BT (1)``     — Bhutan's 67.43.156.0/24, the row the dMax reputation leg classifies
      * ``Proxy A1 (0)`` — the anonymous-proxy aggregate is EMPTY by data: real GeoLite2 (this
                         corpus included) ships no is_anonymous_proxy/is_satellite_provider rows
                         (issue #1221), so ``(0)`` is the honest, asserted shape — the same holds
                         for the A2 satellite aggregate
      * Top Spammers' ``GB (5)`` — a $top_20 ISO through the "(id)" rendering path
      * Reputation's ``BT (1)`` — the same seeded data through a SEPARATE serialization path
                         (``pfb_build_reputation_tab()``), which the continent pages never touch
    """
    helpers.convert_geoip_through_core(smoke_vm)

    expected: dict[str, tuple[str, ...]] = {
        "/pfblockerng/pfblockerng_Africa.php": ("Libya [2215636] LY (1)",),
        "/pfblockerng/pfblockerng_Asia.php": ("Bhutan [1252634] BT (1)",),
        "/pfblockerng/pfblockerng_Europe.php": (
            "United Kingdom [2635167] GB (5)",
            "United Kingdom [2635167] GB (21)",
            "United Kingdom [2635167] GB_rep (1)",
        ),
        "/pfblockerng/pfblockerng_North_America.php": (
            "United States [6252001] US (3)",
            "United States [6252001] US_rep (4)",
        ),
        "/pfblockerng/pfblockerng_Proxy_and_Satellite.php": ("Proxy A1 (0)",),
        "/pfblockerng/pfblockerng_Top_Spammers.php": ("United Kingdom (2635167) GB (5)",),
        "/pfblockerng/pfblockerng_reputation.php": ("Bhutan [1252634] BT (1)",),
    }
    for path, needles in expected.items():
        resp = webui.get(path)
        body = resp.text
        result = evaluate_render(path, resp.status_code, body, needles)
        assert result.ok, f"{path}: generated GeoIP page failed the render oracle: {result.detail}"
        for needle in needles:
            assert needle in body, (
                f"{path} is missing the seeded-data needle {needle!r} — the GeoIP fixture row it "
                f"pins never reached the render (page rendered, but on empty/incomplete data)"
            )


def test_general_page_omits_retired_keep_upgrade_toggle(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """The removed 'Keep enabled during version upgrades' toggle stays gone from General (#697).

    Given the General page,
    When GET,
    Then the page renders cleanly and the retired pfb_keep_on_upgrade checkbox is absent.
    """
    resp = webui.get(_GENERAL_PAGE)
    body = resp.text
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, body, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"
    assert 'name="pfb_keep_on_upgrade"' not in body, "the removed pfb_keep_on_upgrade toggle still renders (#697)"


def test_general_page_lists_the_steps_that_download_all_feeds_again(webui: WebUI) -> None:
    """The help of Keep Settings gives the steps as a numbered list, with the names of the Update page (#6749)."""
    resp = webui.get(_GENERAL_PAGE)
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"
    steps = (
        '<div class="infoblock"><p>To download all feeds again, with pfBlockerNG on:</p>'
        "<ol><li>Open <strong>Update</strong>.</li>"
        "<li>Set <strong>Run Scope</strong> to <strong>Both</strong>.</li>"
        "<li>Turn on <strong>Process Again</strong>.</li>"
        "<li>Set <strong>Force Download</strong> to <strong>All feeds</strong>.</li>"
        "<li>Click <strong>Run Now</strong>.</li></ol></div>"
    )
    shown = resp.text.partition('name="pfb_keep"')[2].partition('name="pfb_feed_internal_filter"')[0]
    assert steps in shown, f"Keep Settings: expected the help to hold {steps!r}, actual: {shown!r}"


def test_general_page_renders_ip_parse_error_log_row(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """issue #1004 Step 1: the General page's Log Settings 'IP' group gains a 'Parse
    Error' row (``log_max_ip_parse_err`` / ``log_max_days_ip_parse_err``), the plumbing
    for the new dedicated ``ip_parsed_error.log`` sink (loop wiring is Step 2).

    Given the General page,
    When GET,
    Then the new Max-lines select (``log_max_ip_parse_err``) and Max-days input
      (``log_max_days_ip_parse_err``) both render.

    Fail-before / pass-after: neither field name exists in the pre-#1004 markup, so
    both assertions fail on that build and pass only once the registry + page wiring land.

    AUTHORED, NOT EXECUTED this session (no live VM) -- run via
    ``pytest tests/smoke/ui -m ui_render --override-ini="addopts="`` on the fan-out VM.
    """
    resp = webui.get(_GENERAL_PAGE)
    body = resp.text
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, body, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"
    assert 'name="log_max_ip_parse_err"' in body, "General page is missing the log_max_ip_parse_err Max-lines select"
    assert 'name="log_max_days_ip_parse_err"' in body, (
        "General page is missing the log_max_days_ip_parse_err Max-days input"
    )


def test_general_page_renders_log_trim_margin_field(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """issue #1109 Step 2: the General page gains a single global ``pfb_log_trim_margin_pct``
    hysteresis-margin field, section-level (outside the per-log-type loop).

    Given the General page,
    When GET,
    Then the new field renders with its help copy, its row label is NOT hidden by the
    desktop ``label.form-label { display: none; }`` media query (its label is the
    Form_Group's own ``control-label``, not a per-control ``label-start``), and the
    pre-existing 3-needle intro wording survives this edit unchanged.

    Fail-before / pass-after: none of these markers exist in the pre-#1109 markup.
    """
    resp = webui.get(_GENERAL_PAGE)
    body = resp.text
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, body, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"

    assert 'name="pfb_log_trim_margin_pct"' in body, "General page is missing the pfb_log_trim_margin_pct field"
    assert "less flash/SSD wear" in body, "General page is missing the Trim Margin help copy"

    # §2d label-class probe: the field's row label must be a Form_Group control-label
    # (visible on desktop), never a per-control label-start (hidden by the media query).
    # Live-rendered markup (verified on-box): '<label class="col-sm-2 control-label">
    # <span>Trim Margin</span></label>' -- no per-input label-start/form-label involved.
    label_re = re.compile(r'<label class="col-sm-2 control-label">\s*<span>Trim Margin</span>\s*</label>')
    assert label_re.search(body), (
        "pfb_log_trim_margin_pct row label is not the expected visible control-label -- "
        "check it is not hidden by the desktop label.form-label media query"
    )

    # the pre-existing intro needles must survive this edit unchanged (behaviour-preserving)
    for needle in ("rolling cap", "trims lines older than", "whichever cap is more restrictive"):
        assert needle in body, f"Log Settings intro wording {needle!r} regressed by the #1109 edit"


def test_general_page_renders_nested_pass_timeout_field(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """issue #2851: the General page gains an Advanced Settings section carrying the one
    global ``pfb_reentry_timeout`` ("Database Download Timeout") control.

    Given the General page,
    When GET,
    Then the field renders as a number input carrying the accepted 60..7200 window and the
    1800-second placeholder, and its label is the visible Form_Group ``control-label``.

    Fail-before / pass-after: none of these markers exist in the pre-#2851 markup, where the
    budget was a hardcoded constant with no operator surface at all.
    """
    resp = webui.get(_GENERAL_PAGE)
    body = resp.text
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, body, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"

    assert 'name="pfb_reentry_timeout"' in body, "General page is missing the pfb_reentry_timeout field"
    assert "Advanced Settings" in body, "General page is missing the Advanced Settings section"

    # The browser-side bounds ARE the runtime window -- a drifted attribute would let the
    # form submit a value the backend then silently replaces with the default.
    field_re = re.compile(r'<input[^>]*name="pfb_reentry_timeout"[^>]*>')
    field = field_re.search(body)
    assert field, "pfb_reentry_timeout did not render as an <input>"
    for attr in ('type="number"', 'min="60"', 'max="7200"', 'placeholder="1800"'):
        assert attr in field.group(0), f"pfb_reentry_timeout input is missing {attr}: {field.group(0)}"

    label_re = re.compile(r'<label class="col-sm-2 control-label">\s*<span>Database Download Timeout</span>\s*</label>')
    assert label_re.search(body), (
        "the Database Download Timeout row label is not the expected visible control-label -- "
        "check it is not hidden by the desktop label.form-label media query"
    )


def test_hooks_page_documents_lifecycle_env_vars(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """The hooks page lists the PFB_POST_INSTALL / PFB_PRE_UNINSTALL env vars (#684 doc gap, #687).

    Given the hooks page,
    When GET,
    Then the Environment help text names both lifecycle variables so hook authors can react to
        install/upgrade and uninstall passes.

    Fail-before / pass-after: the vars shipped in the previous release without help text; both
    assertions fail on that build and pass once the help text lists them.
    """
    body = webui.get(_HOOKS_PAGE).text
    result = evaluate_render(_HOOKS_PAGE, 200, body, ("Update Hooks",))
    assert result.ok, f"Hooks page render oracle failed: {result.detail}"
    assert "PFB_POST_INSTALL" in body, "hooks page help does not document PFB_POST_INSTALL"
    assert "PFB_PRE_UNINSTALL" in body, "hooks page help does not document PFB_PRE_UNINSTALL"


def test_update_wizard_link_requires_a_session_token(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    path = f"{_UPDATE_PAGE}?wizard=reload"
    response = webui.get(path)
    result = evaluate_render(path, response.status_code, response.text, ("Update Settings",))
    assert result.ok, result.detail
    assert "Use Run Now to load the lists." in response.text
    php_error_log_guard.assert_no_growth()


def test_update_view_button_keeps_its_label_whatever_label_is_posted(webui: WebUI) -> None:
    """Issue #6393: pfSense posts the label of a button, in its own language, and prints the value as the text.

    Given: the Update page, whose button offers View
    When:  the button is pressed with a label of another language, then the button it offers next
    Then:  the page offers End View, then View again, each with its own label
    """
    view = re.compile(r'<button[^>]*\bname="(log_view(?:_end)?)"[^>]*>(?:<i[^>]*>\s*</i>)?\s*([^<]*)</button>')
    assert view.findall(webui.get(_UPDATE_PAGE).text) == [("log_view", "View")]
    started = webui.post(_UPDATE_PAGE, {}, submit=("log_view", "Ansicht"))
    assert view.findall(started.text) == [("log_view_end", "End View")], "a press of View did not start the log view"
    ended = webui.post(_UPDATE_PAGE, {}, submit=("log_view_end", "Ansicht beenden"))
    assert view.findall(ended.text) == [("log_view", "View")], "a press of End View did not end the log view"


def test_update_log_textareas_are_readonly(webui: WebUI) -> None:
    """The Update page's two log windows are display-only — they render readonly.

    The 'pfb_status' (progress) and 'pfb_output' (log) textareas are live-tail
    viewers, not input fields; before this change they were plain editable
    textareas, so a user could accidentally cut/type into them (the content is
    harmless — it is repopulated from the log file on refresh — but it is confusing
    and a footgun). Each must now carry the readonly attribute.

    Given the rendered Update page,
    When each log textarea opening tag is located by name,
    Then it contains the readonly attribute. (Pre-fix the tags had no readonly, so
      these assertions FAIL on the old markup and pass only after it.)
    """
    body = webui.get(_UPDATE_PAGE).text
    for name in ("pfb_status", "pfb_output"):
        m = re.search(r"<textarea\b[^>]*\bname=([\"'])" + re.escape(name) + r"\1[^>]*>", body)
        assert m is not None, f"update page is missing the '{name}' textarea"
        tag = m.group(0)
        assert re.search(r"\breadonly\b", tag), f"'{name}' textarea is editable (no readonly): {tag}"


def test_log_page_textarea_is_readonly(webui: WebUI) -> None:
    """The Logs page's file-content viewer is display-only — it renders readonly.

    Same footgun as the Update page's log windows (see
    ``test_update_log_textareas_are_readonly``): 'fileContent' is populated by the
    load AJAX action, not typed into, so an editable textarea let a user
    accidentally cut/type into it with no effect on the underlying file. It must
    carry the readonly attribute.

    Given the rendered Log page,
    When the fileContent textarea opening tag is located,
    Then it contains the readonly attribute. (Pre-fix the tag had no readonly, so
      this assertion FAILS on the old markup and passes only after it.)
    """
    body = webui.get(_LOG_PAGE).text
    m = re.search(r"<textarea\b[^>]*\bname=([\"'])fileContent\1[^>]*>", body)
    assert m is not None, "log page is missing the 'fileContent' textarea"
    tag = m.group(0)
    assert re.search(r"\breadonly\b", tag), f"'fileContent' textarea is editable (no readonly): {tag}"


def test_log_page_lists_ip_parsed_error_log(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """issue #1004 Step 1: the Logs page's file-selection list gains the new dedicated
    ``ip_parsed_error.log`` detail sink, alongside its DNSBL sibling ``dnsbl_parsed_error.log``
    (loop wiring that actually populates it is Step 2). Issue #4450: Core writes both, so they
    are listed under its own 'Core Log Files' logtype (``corelogs``).

    Given the Log/File Browser page with the 'Core Log Files' logtype selected,
    When POST,
    Then the ``logFile`` select's option list includes ``ip_parsed_error.log``.

    Fail-before / pass-after: the filename is absent from the pre-#1004 options list, so
    this assertion fails on that build and passes only once the viewer wiring lands.

    AUTHORED, NOT EXECUTED this session (no live VM) -- run via
    ``pytest tests/smoke/ui -m ui_render --override-ini="addopts="`` on the fan-out VM.
    """
    resp = webui.post(_LOG_PAGE, {"logtype": "corelogs"}, timeout=60.0)
    body = resp.text
    result = evaluate_render(_LOG_PAGE, resp.status_code, body, ("Log/File Browser Selections",))
    assert result.ok, f"Log page render oracle failed: {result.detail}"
    assert "ip_parsed_error.log" in body, "Log page's Core file list is missing ip_parsed_error.log"


def test_log_page_lists_a_feed_file_under_the_name_of_the_feed(
    smoke_vm: SmokeVM,
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,  # noqa: ARG001
) -> None:
    """Issue #6518: the files of a feed are named after its ID, so Logs lists them under the feed's name.

    Given a stored DNSBL feed whose name has HTML-special characters, and two files in the DNSBL folder: one of
      that feed and one whose ID is of no stored feed,
    When the 'DNSBL Files' type is selected,
    Then the feed's file is listed as ``Name (txt)``, escaped once, with the path of the file as the option's
      value, and the other file is listed under its own name.
    """
    vm = smoke_vm
    feed_id, stray_id = str(uuid.uuid4()), str(uuid.uuid4())
    name = "Smoke <b> & feed"
    folder = "/var/db/pfblockerng/core/dnsbl"
    feed_file, stray_file = f"{folder}/{feed_id}.txt", f"{folder}/{stray_id}.txt"
    section = helpers.CFG_DNSBL_FEEDS.rsplit("/", 1)[0]
    snap = _snapshot_node(vm, section) if _config_path_exists(vm, section) else None
    try:
        seeded = helpers.php_eval(
            vm,
            f"$feeds = config_get_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)}, array());\n"  # noqa: SLF001
            f"$feeds[] = array('id' => {helpers._php_str(feed_id)}, 'name' => {helpers._php_str(name)});\n"  # noqa: SLF001
            f"config_set_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)}, $feeds);\n"  # noqa: SLF001
            "write_config('pfBlockerNG smoke #6518: a feed for the Logs file list');\n"
            "echo 'OK';",
        )
        assert seeded.returncode == 0 and "OK" in seeded.stdout, f"could not store the feed: {seeded.stderr!r}"
        made = vm.ssh(f"true > {feed_file} && true > {stray_file}", timeout=15)
        assert made.returncode == 0, f"could not write the files: {made.stderr!r}"

        resp = webui.post(_LOG_PAGE, {"logtype": "dnsbl"}, timeout=60.0)
        body = resp.text
        result = evaluate_render(_LOG_PAGE, resp.status_code, body, ("Log/File Browser Selections",))
        assert result.ok, f"Log page render oracle failed: {result.detail}"
        shown = dict(re.findall(r'<option value="([^"]*)"[^>]*>([^<]*)</option>', body))
        assert shown.get(feed_file) == f"{html.escape(name, quote=False)} (txt)", shown
        assert shown.get(stray_file) == f"{stray_id}.txt", shown
    finally:
        try:
            removed = vm.ssh(f"rm -f {feed_file} {stray_file}", timeout=15)
        finally:
            if snap is None:
                _set_scalar_or_absent(vm, section, None)
            else:
                _restore_node(vm, section, snap)
        assert removed.returncode == 0, f"could not remove the files: {removed.stderr!r}"


def test_update_ajax_update_returns_wellformed_json(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The ?ajax=update poll endpoint relays Core's GetUpdate as well-formed JSON with the poller's contract keys.

    The handler calls session_write_close() before it asks Core, so the poll never holds the PHP
    session write-lock — otherwise every 1s poll serialises behind any other same-session request,
    and one blocked poll freezes the live view during a long no-output gap (an HAProxy
    graceful-restart drain in an update hook). This guards that early close: it must not emit a
    warning/notice into the response (which would corrupt the JSON), and the endpoint must return
    the {running, done, log, next} contract the client poller consumes (issue #3941).

    Given the Update page's AJAX endpoint,
    When it is fetched with no cursor (the client's first poll),
    Then the body parses as JSON and carries running/done/log/next with their types (running and
      done bools, done its negation; log and next strings; an Update that ended cannot still run);
    And a hostile cursor (negative, letters, an exponent, an array) is dropped, not an error:
      the same well-formed contract comes back.
    """
    resp = webui.get(_UPDATE_PAGE + "?ajax=update")
    assert resp.status_code == 200, f"ajax=update returned HTTP {resp.status_code}, body={resp.text[:200]!r}"
    # json.loads FAILS if a PHP warning/notice leaked into the body ahead of the JSON — exactly
    # the failure a misplaced session_write_close() (or an un-started session) would produce.
    payload = json.loads(resp.text)
    assert "error" not in payload, f"Core did not answer the page's GetUpdate: {payload!r}"
    _assert_update_poll_contract(payload)
    for hostile in ("after=-1", "after=abc", "after=1e9", "after[]=1"):
        resp = webui.get(f"{_UPDATE_PAGE}?ajax=update&{hostile}")
        assert resp.status_code == 200, f"ajax=update&{hostile} returned HTTP {resp.status_code}: {resp.text[:200]!r}"
        _assert_update_poll_contract(json.loads(resp.text))


def _assert_update_poll_contract(payload: dict[str, Any]) -> None:
    """The keys and types the Update page's poller reads from one ?ajax=update reply."""
    for key in ("running", "done", "log", "next"):
        assert key in payload, f"ajax=update JSON missing the poller-contract key {key!r}: {payload!r}"
    assert isinstance(payload["running"], bool), f"'running' must be a bool: {payload!r}"
    assert isinstance(payload["done"], bool), f"'done' must be a bool for the client stop-check: {payload!r}"
    assert payload["done"] is (not payload["running"]), f"'done' must be the negation of 'running': {payload!r}"
    assert isinstance(payload["log"], str), f"'log' must be a string: {payload!r}"
    assert isinstance(payload["next"], str), f"'next' is an opaque cursor, a string (not a number): {payload!r}"


def test_update_revamp_controls_render(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """Update page revamp: new scope + force controls present; old opaque ones gone.

    The opaque Force/Update/Cron/Reload radio trio was replaced with an explicit Run
    Scope radio (ip / dnsbl / both), a Process Again checkbox and a Force Download radio
    group (issue #5906).  A read-only Schedule section shows last-run and next-due per ledger job.

    Scenario: Update page revamp controls render after Phase 6 + the force controls.
      Background: pfBlockerNG deployed; Update page renders cleanly.

    Given the Update page renders via the clean-render oracle (200, no PHP diagnostic,
      "Update Settings" + "Schedule" section markers present),

    When the body is inspected for the new control ids and the old control ids,

    Then the new scope radio IDs are PRESENT (``pfb_scope_both``, ``pfb_scope_ip``,
      ``pfb_scope_dnsbl``) — proving the scope selector rendered;
    And the Process Again checkbox and each Force Download radio are PRESENT, and the
      ``pfb_force_mode`` group they replace is ABSENT (issue #5906);
    And ``Run Scope``, ``Process Again`` and ``Force Download`` group labels are PRESENT — proving the new form
      groups rendered;
    And ``Schedule`` section text is PRESENT — proving the new section rendered;
    And the old opaque radio IDs are ABSENT (``pfb_force_update``, ``pfb_force_cron``,
      ``pfb_force_reload``, ``pfb_reload_option_all``) — PRESENT before Phase 6 in the
      old Force/Reload radio groups, so their absence is the before/after fail guard;
    And the old ``pfb_run_force`` checkbox name is ABSENT.

    ``php_error_log_guard`` enrolls this GET in the module-level no-growth sweep.
    """
    resp = webui.get(_UPDATE_PAGE)
    result = evaluate_render(_UPDATE_PAGE, resp.status_code, resp.text, ("Update Settings", "Schedule"))
    assert result.ok, f"Update page render oracle failed: {result.detail}"
    body = resp.text

    # PRESENT: new Run Scope radio control IDs
    for needle in ('id="pfb_scope_both"', 'id="pfb_scope_ip"', 'id="pfb_scope_dnsbl"'):
        assert needle in body, f"Update page missing new scope radio {needle!r}"

    # PRESENT: the Process Again checkbox and the Force Download radios;
    # ABSENT: the one group they replace (issue #5906)
    for needle in (
        'name="pfb_force_parse"',
        'id="pfb_force_download_none"',
        'id="pfb_force_download_scheduled"',
        'id="pfb_force_download_feeds"',
        'id="pfb_force_download_all"',
    ):
        assert needle in body, f"Update page missing force control {needle!r}"
    assert 'name="pfb_force_mode"' not in body, "Update page still has the one Force group"

    # PRESENT: section / group labels confirming the new design
    for needle in ("Run Scope", "Process Again", "Force Download", "Schedule"):
        assert needle in body, f"Update page missing new label {needle!r}"

    # ABSENT: old opaque force/reload radio IDs (PRESENT in old code → fail before Phase 6)
    for needle in (
        'id="pfb_force_update"',
        'id="pfb_force_cron"',
        'id="pfb_force_reload"',
        'id="pfb_reload_option_all"',
    ):
        assert needle not in body, f"Update page still has old control {needle!r} — Phase-6 revamp not applied"

    # ABSENT: old single-checkbox force name (replaced by the force controls)
    assert 'name="pfb_run_force"' not in body, "Update page still has old 'pfb_run_force' checkbox"


def test_update_page_schedule_and_help_polish(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """Update-page polish: honest DNSBL-category state, itemized Force help, clean Run-Scope
    help, and spaced Run/View buttons.

    Four user-reported alpha.6 rough edges on the Update page, all guarded here against
    regression (each assertion fails on the pre-fix markup):

    Scenario: the Update page renders the corrected Schedule + help + button markup.
      Background: pfBlockerNG deployed with the DNSBL Category feature NOT configured
      (the suite never enables it), so the category job can never run.

    Given the Update page renders cleanly (200, no PHP diagnostic, section markers),

    When the body is inspected,

    Then the DNSBL Category schedule row reports ``Disabled`` rather than the misleading
      ``Not yet run`` — the bl job only runs (and records a ledger entry) when the feature
      is enabled with a category selected, so an unconfigured install must say why it is
      not scheduled, not pretend a run is pending (pre-fix it showed ``<em>Not yet run</em>``);
    And the help of Force Download is itemized, a term per choice;
    And the Run button carries an inline right margin so it is visibly separated from the
      View button on desktop too (pre-fix the column-wrapped buttons sat flush, the gap only
      appearing on mobile).

    ``php_error_log_guard`` enrolls this GET in the module-level no-growth sweep.
    """
    resp = webui.get(_UPDATE_PAGE)
    result = evaluate_render(_UPDATE_PAGE, resp.status_code, resp.text, ("Update Settings", "Schedule"))
    assert result.ok, f"Update page render oracle failed: {result.detail}"
    body = resp.text

    # DNSBL Category row: feature unconfigured ⇒ "Disabled". Scope to THIS row's value cell
    # (the markup right after its label), not the whole body, so unrelated markup can't pass it.
    # The help of Force Download names the feature too, so the anchor is the label.
    assert "<span>DNSBL Category</span>" in body, "Update page missing the 'DNSBL Category' schedule row"
    cat_row = body.split("<span>DNSBL Category</span>", 1)[1][:500]
    assert "<em>Disabled</em>" in cat_row, (
        "DNSBL category row should read 'Disabled' when the category feature is off, "
        f"not the misleading 'Not yet run' — row markup was: {cat_row[:200]!r}"
    )

    # The help of Force Download: a term per choice.
    for needle in ("<dt>None</dt>", "<dt>Scheduled feeds</dt>", "<dt>All feeds</dt>"):
        assert needle in body, f"Force Download help not itemized — missing {needle!r}"
    # It says which feeds the scheduled ones leave out (issue #6055).
    assert "One with a saved download is left out when it is on" in body, "Force Download help lacks the saved download"
    # It also says when an unchanged feed is processed again (issue #5909).
    assert "or if a setting for its processing changed." in body, "Force Download help lacks the changed setting"

    # Run button: inline right margin (desktop spacing). Scope to the Run Now <button>
    # element itself, not the whole body, so the margin is proven to be ON that button.
    run_btn = next((b for b in re.findall(r"<button\b.*?</button>", body, re.S) if "Run Now" in b), None)
    assert run_btn is not None, "Update page missing the Run Now button"
    assert "margin-right" in run_btn, (
        f"Run button has no inline right margin — it will sit flush against View on desktop: {run_btn!r}"
    )


def test_update_page_schedule_section_is_cores_schedule(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The Schedule section's three rows come from Core's GetSchedule (issue #3941).

    The rows used to be read from the PHP due ledger and schedule state, which the cutover retired.
    Whether Core has a feed run due depends on the box's configuration, so the rows are pinned by
    what they may say, never by a time: a Core that answers gives a Last/Next entry or an honest
    "not scheduled"; a row that says Core is not answering on a box whose poll endpoint just answered
    would be the page failing to reach the Core the poller reaches.

    Given the Update page renders cleanly (200, no PHP diagnostic, section markers),
    When each Schedule row's value cell is inspected,
    Then it is a Last/Next entry with a Y-m-d H:i:s time or one of the "not scheduled" wordings, and
      none says "service is not answering".
    """
    assert "error" not in json.loads(webui.get(_UPDATE_PAGE + "?ajax=update").text), "precondition: Core must answer"
    resp = webui.get(_UPDATE_PAGE)
    result = evaluate_render(_UPDATE_PAGE, resp.status_code, resp.text, ("Update Settings", "Schedule"))
    assert result.ok, f"Update page render oracle failed: {result.detail}"

    entry = r"Last: <strong>(?:[\d-]+ [\d:]{8}|—)</strong>&emsp;Next: <strong>[\d-]+ [\d:]{8}</strong>"
    rows = {
        "Feed Groups": ("Not scheduled",),
        "Extras (GeoIP, ASN, TOP1M)": ("Not scheduled",),
        "DNSBL Category": ("Not scheduled", "Disabled", "None selected"),
    }
    for label, words in rows.items():
        row = f"<span>{label}</span>"  # not the help of Force Download, which names the DNSBL Category data too
        assert row in resp.text, f"Update page missing the {label!r} schedule row"
        cell = resp.text.split(row, 1)[1][:600]
        assert "service is not answering" not in cell, f"{label!r} row says Core is not answering: {cell[:300]!r}"
        accepted = "|".join([entry, *(f"<em>{w}</em>" for w in words)])
        assert re.search(accepted, cell), (
            f"{label!r} row is neither a Last/Next entry nor one of {words}: {cell[:300]!r}"
        )


_CFG_PFB_ENABLE = "installedpackages/pfblockerng/config/0/enable_cb"
_CFG_TICK_INTERVAL = "installedpackages/pfblockerng/config/0/pfb_tick_interval"
_DNSBL_STAT_DB = "/var/db/pfblockerng/core/pfb_py_dnsbl.sqlite"
_WIDGET_PAGE = "/widgets/widgets/pfblockerng.widget.php"


def test_widget_table_carries_combined_sort_setting(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The widget table tells the widget JS whether Combined Sort (IP/DNSBL) is on, so a
    column-header sort keeps IP aliases ahead of DNSBL groups while it is off (issue #3600).
    The setting defaults to off on a fresh box.
    """
    resp = webui.get(_WIDGET_PAGE)
    assert resp.status_code == 200, f"widget GET returned {resp.status_code}"
    assert re.search(r'<table id="pfb-tbl"[^>]*\sdata-pfb-sortmix="off"', resp.text), (
        'the #pfb-tbl table must carry data-pfb-sortmix="off" for the default Combined sort setting'
    )


@contextmanager
def _seeded_dnsbl_stat_row(vm: SmokeVM, group: str, timestamp: str, counter: int) -> Iterator[None]:
    """Enable DNSBL and seed one SQLite 'dnsbl' stat row (the widget reads it through Core,
    ``GetDNSBLStats``, #4449); afterwards put back any rows the group already had and
    restore enable_cb/pfb_dnsbl. A real group such as Upstream may already hold stats on
    the session VM, so they are saved before the seed replaces them."""
    orig_enable = helpers.config_get(vm, _CFG_PFB_ENABLE)
    orig_dnsbl = helpers.config_get(vm, CFG_PFB_DNSBL)
    orig_pfb_dns = helpers.config_get(vm, helpers.dns_config_path("pfb_dns"))
    helpers.php_eval(
        vm,
        f"config_set_path('{_CFG_PFB_ENABLE}', 'on');\n"
        f"config_set_path('{CFG_PFB_DNSBL}', 'on');\n"
        f"{helpers._pfb_dns_on_php()}"
        "write_config('pfBlockerNG smoke: enable DNSBL for a widget stat render check');\n"
        "echo 'OK';",
    )
    try:
        seed_snippet = (
            f"$db = new SQLite3('{_DNSBL_STAT_DB}');"
            '$db->exec("CREATE TABLE IF NOT EXISTS dnsbl '
            '(groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER);");'
            "$saved = [];"
            "$q = $db->prepare('SELECT * FROM dnsbl WHERE groupname = :g');"
            f"$q->bindValue(':g', '{group}', SQLITE3_TEXT);"
            "$r = $q->execute();"
            "while ($row = $r->fetchArray(SQLITE3_ASSOC)) { $saved[] = $row; }"
            # A snapshot that cannot be encoded could not be put back: stop before deleting anything.
            "$enc = json_encode($saved);"
            "if ($enc !== FALSE) {"
            "  $stmt = $db->prepare('DELETE FROM dnsbl WHERE groupname = :g');"
            f"  $stmt->bindValue(':g', '{group}', SQLITE3_TEXT);"
            "  $stmt->execute();"
            "  $stmt = $db->prepare('INSERT INTO dnsbl (groupname, timestamp, entries, counter) "
            "VALUES (:g, :t, :e, :c)');"
            f"  $stmt->bindValue(':g', '{group}', SQLITE3_TEXT);"
            f"  $stmt->bindValue(':t', '{timestamp}', SQLITE3_TEXT);"
            "  $stmt->bindValue(':e', 42, SQLITE3_INTEGER);"
            f"  $stmt->bindValue(':c', {counter}, SQLITE3_INTEGER);"
            "  $stmt->execute();"
            "  echo 'PFB_SAVED[' . base64_encode($enc) . ']';"
            "}"
            "$db->close();"
            # Core opens it as its own user: a file that this seed created must not stay root's.
            f"chown('{_DNSBL_STAT_DB}', fileowner(dirname('{_DNSBL_STAT_DB}')));"
            f"chgrp('{_DNSBL_STAT_DB}', filegroup(dirname('{_DNSBL_STAT_DB}')));"
        )
        seed = helpers.php_eval(vm, seed_snippet)
        # php_eval runs through pfSsh.php, whose banner precedes the snippet's own output.
        found = re.search(r"PFB_SAVED\[([A-Za-z0-9+/=]+)\]", seed.stdout)
        assert found, f"failed to seed the dnsbl stat row: rc={seed.returncode} {seed.stderr!r} {seed.stdout!r}"
        saved = found.group(1)

        try:
            yield
        finally:
            restore = helpers.php_eval(
                vm,
                f"$db = new SQLite3('{_DNSBL_STAT_DB}');"
                "$stmt = $db->prepare('DELETE FROM dnsbl WHERE groupname = :g');"
                f"$stmt->bindValue(':g', '{group}', SQLITE3_TEXT);"
                "$stmt->execute();"
                f"foreach (json_decode(base64_decode('{saved}'), TRUE) as $row) {{"
                "  $cols = array_keys($row);"
                "  $stmt = $db->prepare('INSERT INTO dnsbl (' . implode(',', $cols) . ')"
                " VALUES (:' . implode(',:', $cols) . ')');"
                "  foreach ($row as $col => $value) { $stmt->bindValue(':' . $col, $value); }"
                "  $stmt->execute();"
                "}"
                "$db->close();"
                "echo 'PFB_' . 'RESTORED';",
            )
            assert "PFB_RESTORED" in restore.stdout, (
                f"failed to restore the dnsbl stat rows: {restore.stderr!r} {restore.stdout!r}"
            )
    finally:
        helpers.php_eval(
            vm,
            f"config_set_path('{_CFG_PFB_ENABLE}', '{orig_enable}');\n"
            f"config_set_path('{CFG_PFB_DNSBL}', '{orig_dnsbl}');\n"
            f"config_set_path('{helpers.dns_config_path('pfb_dns')}', '{orig_pfb_dns}');\n"
            "write_config('pfBlockerNG smoke: restore enable_cb/pfb_dnsbl after a widget stat render check');\n"
            "echo 'OK';",
        )


# Dual-marked ui_e2e (issue #810, same rationale as test_alerts_unified_log_colour_fields_render):
# this test mutates config.xml (enable_cb + pfb_dnsbl) as setup.
@pytest.mark.ui_e2e
def test_widget_dnsbl_stat_renders_year_bearing_iso_timestamp(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The dashboard widget's per-group DNSBL 'last updated' stat renders a YEAR-bearing
    ISO timestamp (ADR-60 P10 -- Core's SaveDNSBLStats stores 'Y-m-d H:i:s', not the
    old year-less 'M j H:i:s' that pfb_iso_timestamp() had to guess a year for).

    Seeds the SQLite 'dnsbl' row with a value in the NEW year-bearing shape, then confirms
    the rendered group row shows that exact value -- proving pfb_iso_timestamp()'s
    round-trip-unchanged branch is what actually reaches the page for a fresh (post-fix)
    stored value.
    """
    group = f"PFB_SMOKE_WIDGETSTAT_{uuid.uuid4().hex[:8]}"
    with _seeded_dnsbl_stat_row(smoke_vm, group, "2025-01-01 09:00:45", 0):
        resp = webui.get(_WIDGET_PAGE)
        result = evaluate_render(_WIDGET_PAGE, resp.status_code, resp.text, ('id="pfblockerngack"',))
        assert result.ok, f"Widget render oracle failed: {result.detail}"
        assert "2025-01-01 09:00:45" in resp.text, (
            f"widget must render the year-bearing ISO stat for group {group!r} unchanged; not found in body"
        )


# Dual-marked ui_e2e for the same reason as the test above.
@pytest.mark.ui_e2e
def test_widget_upstream_row_renders_as_a_dnsbl_group(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The Upstream DNSBL row (domains blocked by the upstream resolver) renders as a DNSBL
    group, not an IP alias (issue #3602): its packet count links to the Alerts tab filtered
    by DNSBL group, never by IP alias.
    """
    with _seeded_dnsbl_stat_row(smoke_vm, "Upstream", "2026-10-26 10:00:00", 3):
        resp = webui.get(_WIDGET_PAGE)
        result = evaluate_render(_WIDGET_PAGE, resp.status_code, resp.text, ('id="pfblockerngack"',))
        assert result.ok, f"Widget render oracle failed: {result.detail}"
        assert "pfblockerng_alerts.php?filterdnsbl=Upstream" in resp.text, (
            "the Upstream row's packet count must link to the DNSBL-filtered Alerts tab"
        )
        assert "filterip=Upstream" not in resp.text, "the Upstream row must not link to IP-filtered alerts"


def test_feed_edit_offers_starlark_pre_scripts(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """Issue #4365: the feed editor's pre-script picker offers the shipped Starlark
    (``.star``) AWS region scripts, and its help states the ``transform(text, family)``
    contract Core runs them by. Both needles are absent while the picker globs only
    ``.sh``/``.py``.
    """
    path = "/pfblockerng/pfblockerng_feed_edit.php?type=ipv4"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Override Default Schedule",))
    assert result.ok, f"feed editor render oracle failed: {result.detail}"
    for needle in ('value="ip_pre_pfB_AWS_EU.star"', "transform(text, family)"):
        assert needle in resp.text, f"feed editor is missing the Starlark pre-script marker {needle!r}"


def test_feed_edit_offers_starlark_post_scripts(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """Issue #4365: the feed editor's post-script help names how a post-script file is called and their
    ``transform(text, family)`` contract, and points at the Edit List Scripts tab that creates them.
    """
    path = "/pfblockerng/pfblockerng_feed_edit.php?type=ipv4"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Override Default Schedule",))
    assert result.ok, f"feed editor render oracle failed: {result.detail}"
    for needle in ("<code>ip_post_</code>", "transform(text, family)", "Edit List Scripts"):
        assert needle in resp.text, f"feed editor is missing the Starlark post-script marker {needle!r}"


def test_dnsbl_idn_blocking_fields_render(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The ADR-08 'IDN Blocking' selector + its two Confusable sub-toggles render
    cleanly on the DNSBL page — so a regression that drops or breaks the field is
    caught at the render tier (not just by the matcher smoke).

    Asserts the page passes the clean-render oracle AND that the three POST field
    names (``pfb_idn`` select + the two sub-toggle checkboxes) and the 'IDN Blocking'
    / 'Confusable' option labels are present in the body. ``php_error_log_guard``
    enrolls this GET in the module-level no-growth sweep.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    for needle in (
        'name="pfb_idn"',
        'name="pfb_idn_block_malicious"',
        'name="pfb_idn_escalate_suspicious"',
        "IDN Blocking",
        ">Always<",  # the 'all' mode option label (renamed from "All-IDN")
        ">Confusable<",
    ):
        assert needle in body, f"DNSBL page is missing the IDN-mode marker {needle!r}"


def test_dnsbl_wildcard_help_names_cores_psl(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The Wildcard Blocking help names the PSL where the package ships it: Core's install (issue #4454)."""
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    needle = "<code>/usr/local/pkg/pfblockerng/core/share/dnsbl_psl</code>"
    assert needle in resp.text, f"DNSBL page help does not name {needle!r}"


def test_dnsbl_control_fields_render(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The DNSBL Control toggle + its deprecated legacy DNS-TXT sub-toggle (PFBL-03) render
    cleanly on the DNSBL page — so a regression that drops or breaks either field is caught
    at the render tier.

    Asserts the page passes the clean-render oracle AND that both POST field names
    (``pfb_control`` + ``pfb_control_legacy``) and their labels are present in the body,
    and that the help says what ends a command (issue #4584).
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    for needle in (
        'name="pfb_control"',
        'name="pfb_control_legacy"',
        "DNSBL Control",
        "DNSBL Control (legacy DNS TXT)",
        "A newer command replaces it, or its duration ends.",
    ):
        assert needle in body, f"DNSBL page is missing the control marker {needle!r}"


def test_dnsbl_top1m_source_options_exclude_alexa(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The TOP1M 'Type' select renders the five live sources (Tranco, Cisco
    Umbrella, OpenPageRank, Majestic Million — added ADR-59 Phase 4 — and Cloudflare
    Radar — added ADR-59 Phase 5) — the dead Alexa TOP1M option (#872) is dropped
    from the page (#877), so a regression that resurrects the option, or drops a
    live one, is caught at the render tier. Majestic's CC BY 3.0 and Cloudflare's
    CC BY-NC attribution notes (required by their licences) must also render, along
    with the masked, write-only top1m_token field Cloudflare needs.

    Asserts the page passes the clean-render oracle AND that all five live option
    labels, both attribution notes, and the masked token field are present, while
    the removed 'Alexa TOP1M' label and its ``value="alexa"`` option are absent
    from the body.

    Also pins how the emitted JS gates that token field (issue #3060): it must
    ``hideInput()`` it for a keyless TOP1M type rather than ``disableInput()`` it,
    and with nothing left disabling the field its ``pfb_gated_ids`` entry -- the
    submit handler's re-enable list -- must be gone with it.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    for needle in (
        "Tranco TOP1M",
        "Cisco Umbrella TOP1M",
        "OpenPageRank TOP1M",
        "Majestic Million TOP1M",
        "Cloudflare Radar",
        'name="top1m_enable"',
        'name="top1m_count"',
        'name="top1m_inclusion[]"',
    ):
        assert needle in body, f"DNSBL page is missing the TOP1M settings marker {needle!r}"
    # Self-coupled to Majestic specifically (#892 review) -- the bare substrings "CC BY"
    # and "3.0" are also individually satisfied by Cloudflare's "(CC BY-NC) 4.0" note, so
    # this would pass even if Majestic's own note vanished.
    assert "(CC BY) 3.0" in body, "DNSBL page is missing the Majestic (CC BY) 3.0 attribution note"
    # Exact form, like Majestic's above (#909): the split "CC BY-NC" + "4.0" pair was
    # satisfiable by any unrelated "4.0" elsewhere in the page body.
    assert "(CC BY-NC) 4.0" in body, "DNSBL page is missing the Cloudflare (CC BY-NC) 4.0 attribution note"
    assert 'name="top1m_token"' in body, "DNSBL page is missing the top1m_token field"
    assert 'type="password"' in body, "DNSBL page's top1m_token field must be masked (type=password)"
    # issue #3060: the field must be HIDDEN for a keyless TOP1M type, not greyed out --
    # disableInput() leaves permanently-visible dead UI on every default (Tranco) install,
    # and the emitted handler is the render-tier evidence of which idiom the page uses.
    # Once nothing disables the field, its 'top1m_token' entry in the submit handler's
    # re-enable list (pfb_gated_ids) is dead code, so its absence is pinned here too.
    # The three conditions are collected rather than asserted in sequence: asserted in a
    # row, the first regression masks the other two, and each of these must stay
    # individually visible in the failure message.
    gated_match = re.search(r"var pfb_gated_ids = \[(.*?)\]", body, re.DOTALL)
    assert gated_match, "DNSBL page is missing the pfb_gated_ids submit-handler list"
    gated_ids = re.findall(r"'([^']+)'", gated_match.group(1))
    assert gated_ids, f"pfb_gated_ids parsed empty -- the list shape changed: {gated_match.group(1)!r}"
    top1m_token_failures = [
        message
        for satisfied, message in (
            (
                "hideInput('top1m_token'" in body,
                "DNSBL page must hide the top1m_token field for keyless TOP1M types (issue #3060)",
            ),
            (
                "disableInput('top1m_token'" not in body,
                "DNSBL page still greys out top1m_token instead of hiding it (issue #3060)",
            ),
            (
                "top1m_token" not in gated_ids,
                "pfb_gated_ids still re-enables top1m_token on submit, but nothing disables it "
                f"any more -- expected the entry dropped, got {gated_ids!r} (issue #3060)",
            ),
        )
        if not satisfied
    ]
    assert not top1m_token_failures, "; ".join(top1m_token_failures)
    for absent in ("Alexa TOP1M", 'value="alexa"'):
        assert absent not in body, f"DNSBL page still renders the dropped Alexa TOP1M option ({absent!r})"


def test_dnsbl_top1m_type_help_says_update_not_force_reload(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The TOP1M 'Type' select's help text says an Update suffices after a type change,
    not the stale 'Force Reload - DNSBL' instruction (#886) — the Save handler preserves
    the cached source and marks TOP1M for reprocessing, so a plain Update reuses or refreshes
    it; a Force Reload was never actually required.

    Asserts the page passes the clean-render oracle AND that the field's help text
    mentions 'Update' while no longer telling the user to run a Force Reload.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    assert "select the type and Save, then run an Update" in body, (
        "DNSBL page's TOP1M Type help no longer tells the user an Update suffices"
    )
    # The old TOP1M Type help's exact wording (the sibling TLD Exclusion / Global-log
    # Force-Reload instructions were separate stale texts, reworded by issue #3237) --
    # its absence pins that the stale instruction was actually replaced, not just added to.
    assert "select type and Save, followed by a" not in body, (
        "DNSBL page's TOP1M Type help still carries the stale Force-Reload wording"
    )


def test_dnsbl_parse_mode_field_renders(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The issue #4272 'Feed Line Parsing' select renders cleanly on the DNSBL page with its
    three modes -- the ADR-22 'Download Schemes' checkbox widened to Strict / Allow Ports /
    Lenient -- so a regression that drops the field or an option is caught at the render tier.

    Asserts the page passes the clean-render oracle, that the select (POST name
    ``pfb_dnsbl_parse_mode``) and its label are present, that each mode is an option, and
    that the retired checkbox is gone. ``php_error_log_guard`` enrolls this GET in the
    module-level no-growth sweep.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    select = re.search(r'<select[^>]*\bname="pfb_dnsbl_parse_mode"[^>]*>(.*?)</select>', body, re.S)
    assert select is not None, 'DNSBL page is missing the <select name="pfb_dnsbl_parse_mode"> field'
    options = re.findall(r'<option[^>]*\bvalue="([^"]*)"', select.group(1))
    assert options == ["strict", "ports", "lenient"], f"Feed Line Parsing options must be the 3 modes: {options}"
    assert "Feed Line Parsing" in body, "DNSBL page is missing the 'Feed Line Parsing' label"
    assert 'name="pfb_dnsbl_lenient"' not in body, "the retired Download Schemes checkbox must be gone"


def test_dnsbl_redir_exception_and_fill_fields_render(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The ADR-36/37 DNS-Redirect & DoT/DoQ-Block exception-alias autocomplete + the
    interface quick-fill rewrite render cleanly on the DNSBL page — so a regression that
    drops the autocomplete wiring or reverts the fill helper is caught at the render tier
    (the browser-only behaviours themselves are exercised by the Tier-B browser tests).

    Asserts the page passes the clean-render oracle AND that the markers for all three
    PR-660 fixes are present: the two exception-alias input field names, the autocomplete
    bootstrap function + its alias-name source array, and the ``.val(...)`` fill rewrite
    (the form that replaced the broken per-option ``.prop('selected')`` loop).
    ``php_error_log_guard`` enrolls this GET in the module-level no-growth sweep.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    for needle in (
        # (2) Exception Alias fields + their autocomplete wiring.
        'name="dnsbl_redir_exclude"',
        'name="dnsbl_dot_block_exclude"',
        "pfb_redir_exclude_autocomplete",
        "pfb_alias_names",
        # (3) The fill rewrite — now a single shared pfb_fill_interfaces(selectName, fillSet)
        # helper: the canonical .val([...]).trigger('change') form (not the old .prop() loop),
        # the bracketed-name selector built from the passed-in selectName (a pfSense
        # multi-select renders id/name as "<field>[]", so the fill must target it by name, not
        # the broken bracket-free "#id"), and both onclick call sites wiring the two buttons.
        ".val(fillSet).trigger('change')",
        "select[name=\"' + selectName + '[]\"]",
        "pfb_fill_interfaces('dnsbl_redir_int', pfb_redir_fill_ifaces)",
        "pfb_fill_interfaces('dnsbl_dot_block_int', pfb_dot_block_fill_ifaces)",
    ):
        assert needle in body, f"DNSBL page is missing the redirect/fill marker {needle!r}"


def test_dnsbl_dot_block_help_states_the_rule_order(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The DoT/DoQ Block help says the per-interface rule follows the IP rule order.

    Given: the DNSBL page.
    When:  it renders.
    Then:  the Floating Rule help names the IP "Firewall 'Auto' Rule Order" setting, says that
           with IP Floating Rules off the two orders that list pfSense Pass/Match before
           pfB_Block/Reject (the second and third formats on the IP tab) leave pfSense pass rules
           above the DoT block, and that the other three orders (and any order with IP Floating
           Rules on) put it above the pfSense user pass rules on that interface, a
           pfBlockerNG Permit rule there still first; says floating and interface-group pass
           rules come first, that hosts are exempted with the exception alias and manual
           reordering is reset on Update, and that a floating rule is not affected by
           interface rule order.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    for needle in (
        "Per-interface rules follow the IP setting <strong>Firewall ",
        "Rule Order</strong> (IP tab)",
        "With IP <strong>Floating Rules</strong> off, the two orders that list pfSense Pass/Match before"
        " pfB_Block/Reject (the second and third formats) leave pfSense pass rules above the DoT/DoQ block",
        "the other three orders, and any order with IP <strong>Floating Rules</strong> on, put the DoT/DoQ"
        " block above the pfSense user pass rules on that interface",
        "a pfBlockerNG Permit rule there still comes first",
        "Floating and interface-group pass rules are evaluated before interface-tab rules",
        "To exempt hosts, use the exception alias; manual reordering is reset on Update.",
        "A floating rule is not affected by interface rule order",
    ):
        assert needle in resp.text, f"DNSBL page is missing the DoT rule-order help {needle!r}"


def test_dnsbl_doh_list_select_is_bounded_scrollable(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The 'DoH/DoT/DoQ Blocking List' multi-select renders with a bounded, scrollable
    height instead of expanding to show all ~140 providers at once.

    A ``<select multiple>`` whose ``size`` exceeds its option count shows every row with no
    scrollbar; the field previously carried ``size="140"`` (one row per provider), so the
    list dominated the page. Capping ``size`` below the option count makes the browser render
    a fixed-height, natively scrollable box — matching the TLD multi-select (``size="20"``).

    Pins the change: against the pre-change page the oversized ``size="140"`` was present
    (this fails), against the post-change page it is gone and the field renders with the
    bounded ``size="20"`` (this passes). ``php_error_log_guard`` enrolls this GET in the
    module-level no-growth sweep.

    Also pins issue #740 (the malformed Yandex DoH entry): the option list must render the
    FIXED ``dns.yandex`` key (the real Yandex DoH/DoT endpoints added in its place) and must
    NOT still carry the dead ``yandex.dns`` token — a regression that reintroduced the
    malformed key would fail this Tier-A check without needing a live-VM DNS probe.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    # The field still renders (a pfSense multi-select renders its name as "<field>[]").
    assert 'name="safesearch_doh_list[]"' in body, "DNSBL page is missing the DoH/DoT/DoQ Blocking List select"
    # The oversized, unscrollable height is gone and replaced by the bounded one.
    assert 'size="140"' not in body, "DoH/DoT/DoQ Blocking List select still renders the oversized size='140'"
    assert 'size="20"' in body, "DoH/DoT/DoQ Blocking List select is missing the bounded scrollable size='20'"
    # #740: the fixed Yandex option value renders, and the dead malformed token is gone.
    assert 'value="dns.yandex"' in body, "DNSBL page is missing the fixed Yandex DoH/DoT option 'dns.yandex' (#740)"
    assert "yandex.dns" not in body, "DNSBL page still renders the dead malformed 'yandex.dns' token (#740)"


def test_dnsbl_encrypted_dns_sections_order(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The DNS Redirect and DoT/DoQ Block sections render ABOVE the
    ``DNS over HTTPS/TLS/QUIC`` sub-heading on the DNSBL page.

    The encrypted-DNS controls were reordered so the active interception controls (redirect
    plain DNS, block DoT/DoQ) come first and the provider-name blocklist sits last. This is
    a structural/positional change, so the order of the headings in the rendered HTML is
    the oracle.

    The DoH marker is the subhdr markup (``>DNS over HTTPS/TLS/QUIC<``), not the help
    sentence that also contains that phrase, and not the old Form_Section title that
    ended in ``Blocking``.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    doh_pos = body.find(">DNS over HTTPS/TLS/QUIC<")
    redir_pos = body.find("DNS Redirect")
    dot_pos = body.find("DoT/DoQ Block")
    assert doh_pos != -1, "DNSBL page is missing the 'DNS over HTTPS/TLS/QUIC' sub-heading"
    assert redir_pos != -1, "DNSBL page is missing the 'DNS Redirect' section heading"
    assert dot_pos != -1, "DNSBL page is missing the 'DoT/DoQ Block' section heading"
    assert redir_pos < doh_pos, (
        f"'DNS Redirect' (pos {redir_pos}) must render above 'DNS over HTTPS/TLS/QUIC' (pos {doh_pos})"
    )
    assert dot_pos < doh_pos, (
        f"'DoT/DoQ Block' (pos {dot_pos}) must render above 'DNS over HTTPS/TLS/QUIC' (pos {doh_pos})"
    )


# The four TLD Allow picker selects (issue #876) -- built from the IANA-sourced gTLD/ccTLD/
# iTLD arrays + the hand-curated bgTLD array in pfblockerng_dnsbl.php's $tld_list. Each is
# checked for a STABLE, durable TLD rather than a newly-added one -- IANA's TLD set churns
# release to release, so "was just added" is not a safe assertion target, but these have
# existed for years and are extremely unlikely to be retired.
_TLD_STABLE_OPTIONS = {
    "tld_allow_gtld": "com",
    "tld_allow_cctld": "de",
    "tld_allow_itld": "xn--p1ai",  # a punycode (IDN) TLD -- Russia's .рф
    "tld_allow_bgtld": "ovh",
}


def test_dnsbl_page_sends_clients_that_bypass_to_the_group_policies(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Issue #1617: the DNSBL page has no bypass list of its own; it links the page whose policies do that."""
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    help_text = resp.text[resp.text.index("Clients That Bypass DNSBL") :][:600]
    assert 'href="/pfblockerng/pfblockerng_group_policies.php"' in help_text, help_text


def test_dnsbl_page_renders_tld_pickers(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The TLD Allow pickers render populated after the IANA refresh (#876).

    Regression guard against a malformed ``$tld_list`` rewrite by
    ``scripts/misc/update_tld_lists.py``: asserts all four TLD-Allow Form_Select fields
    (gTLD/ccTLD/iTLD/bgTLD) render by name AND each carries a real option -- one stable,
    durable TLD per category (see :data:`_TLD_STABLE_OPTIONS`) so the guard survives IANA's
    routine TLD churn instead of pinning a TLD that could vanish on the next refresh.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    body = resp.text
    # Each picker is a pfSense multi-select (Form_Select(..., TRUE)), so its name renders
    # with a trailing "[]" (see the safesearch_doh_list[] assertion above).
    missing_selects = [name for name in _TLD_STABLE_OPTIONS if f'name="{name}[]"' not in body]
    assert not missing_selects, f"DNSBL page is missing TLD-Allow select(s) {missing_selects}"
    missing_options = [
        f"{name}(value={value!r})" for name, value in _TLD_STABLE_OPTIONS.items() if f'value="{value}"' not in body
    ]
    assert not missing_options, f"DNSBL page TLD-Allow select(s) missing a stable option: {missing_options}"
    # The "N available" count is computed from the arrays (number_format($tld_total)),
    # not the old hardcoded "1,546". Assert it rendered a plausible, non-stale total -- this
    # also catches a silently-blanked $tld_list (the count would collapse to a tiny number).
    count_match = re.search(r"\(([\d,]+) available\)", body)
    assert count_match, "DNSBL page is missing the '(N available)' help text"
    tld_count = int(count_match.group(1).replace(",", ""))
    assert tld_count >= 1000, f"TLD-Allow count {tld_count} is implausibly low (arrays blanked?)"
    assert count_match.group(1) != "1,546", "TLD-Allow count is still the stale hardcoded 1,546"
    # Aggregate and per-list figures derive from the same $tld_list, so they must agree on
    # the rendered page -- a divergence the ">= 1000" floor cannot see.
    per_list = [int(n) for n in re.findall(r"Total TLD Count: \[(\d+)\]", body)]
    assert len(per_list) == len(_TLD_STABLE_OPTIONS), (
        f"expected {len(_TLD_STABLE_OPTIONS)} per-list TLD counts, found {len(per_list)}: {per_list}"
    )
    assert sum(per_list) == tld_count, (
        f"TLD-Allow aggregate {tld_count} != sum of the rendered per-list counts {per_list} = {sum(per_list)}"
    )


# The DNSBL master-enable toggle -- gates the 'dnsbl'/'upstream'/'reply' rows of the alerts
# page's $uni_defaults Unified-Log colour registry (pfblockerng_alerts.php). Off by default on
# a fresh install, so test_alerts_unified_log_colour_fields_render turns it on for its GET (and
# always restores whatever it read first, so a pre-existing 'on' round-trips as a no-op).
CFG_PFB_DNSBL = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"


# Dual-marked ui_e2e (issue #810): this test MUTATES config.xml (flips pfb_dnsbl on) as
# setup, so it must ride the per-test isolation probe (_ui_pfb_isolation gates on the
# ui_e2e/ui_browser markers); the module-level ui_render marker keeps it in the Tier-A gate.
@pytest.mark.ui_e2e
def test_alerts_unified_log_colour_fields_render(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The Alerts page's Unified-Log colour fields — built by looping over the $uni_defaults
    registry (one pass per light/dark theme) — render cleanly, including the DNSBL-gated rows.

    Asserts the always-present 'block' row (``name="uniblock"``/``"uniblock2"``) AND, with the
    DNSBL master toggle turned on for this GET, the gated 'reply' row (``name="unireply2"``)
    plus its help text (``'(Resolver only)'``) — so a regression in the loop rewrite (a dropped
    row, a missing gate, or a lost help text) is caught at the render tier.
    """
    original = helpers.config_get(smoke_vm, CFG_PFB_DNSBL)
    original_pfb_dns = helpers.config_get(smoke_vm, helpers.dns_config_path("pfb_dns"))
    helpers.php_eval(
        smoke_vm,
        f"config_set_path('{CFG_PFB_DNSBL}', 'on');\n"
        f"{helpers._pfb_dns_on_php()}"
        "write_config('pfBlockerNG smoke: enable DNSBL for the alerts unified-log render check');\n"
        "echo 'OK';",
    )
    try:
        path = "/pfblockerng/pfblockerng_alerts.php"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Alerts render oracle failed: {result.detail}"
        body = resp.text
        for needle in (
            'name="uniblock"',
            'name="uniblock2"',
            'name="unireply2"',
            "(Resolver only)",
        ):
            assert needle in body, f"Alerts page is missing the unified-log colour marker {needle!r}"
    finally:
        helpers.php_eval(
            smoke_vm,
            f"config_set_path('{CFG_PFB_DNSBL}', '{original}');\n"
            f"config_set_path('{helpers.dns_config_path('pfb_dns')}', '{original_pfb_dns}');\n"
            "write_config('pfBlockerNG smoke: restore DNSBL toggle');\n"
            "echo 'OK';",
        )


def test_general_private_address_label_renders(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The settings of feed downloads have the names that issue #6717 gave them.

    A dedicated assertion rather than a PAGE_TABLE marker because the render oracle matches
    markers with ``any()``: a fifth marker beside four that already render would pass whether
    or not the label survives (coverage theater). Asserting the new strings present AND the old
    absent gives an unambiguous fail-before / pass-after for the rename.
    """
    path = "/pfblockerng/pfblockerng_general.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"General render oracle failed: {result.detail}"
    body = resp.text
    for label in ("Block Downloads from Private Addresses", "Allowed Private Hosts", "Failed Downloads per Day"):
        assert label in body, f"General page is missing the label {label!r}"
    for label in ("Block Private-Address", "Download Failure Threshold", "Internal Feed Host Exemptions"):
        assert label not in body, f"General page still has the retired label {label!r}"


def _require_node_exporter_absent(smoke_vm: SmokeVM) -> None:
    """Absence is the smoke VM's default and is asserted, not assumed: a VM that has the package
    fails the precondition instead of being checked against the wrong state."""
    absent = smoke_vm.ssh("/usr/local/sbin/pkg", "info", "-e", "pfSense-pkg-node_exporter")
    assert absent.returncode != 0, (
        f"precondition: pfSense-pkg-node_exporter must be absent on the smoke VM (pkg info -e rc={absent.returncode})"
    )


def test_general_metrics_export_requires_node_exporter(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """#3522: with pfSense-pkg-node_exporter absent, the General tab's Metrics Export checkbox
    renders disabled, with the red notice and its installer link."""
    _require_node_exporter_absent(smoke_vm)

    path = "/pfblockerng/pfblockerng_general.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"General render oracle failed: {result.detail}"
    body = resp.text

    checkbox = re.search(r'<input\b[^>]*\bname="pfb_metrics_export"[^>]*>', body)
    assert checkbox is not None, "General page is missing the Metrics Export checkbox"
    assert re.search(r"\bdisabled\b", checkbox.group(0)), (
        "Metrics Export checkbox must render disabled while node_exporter is absent"
    )
    assert (
        '<span class="text-danger">Requires the <a href="/pkg_mgr_install.php?pkg=pfSense-pkg-node_exporter">'
        "node_exporter package</a>.</span>"
    ) in body, "General page is missing the red node_exporter notice with its installer link"


def test_general_metrics_export_save_is_refused_without_node_exporter(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """#3522: a General save that turns Metrics Export on while pfSense-pkg-node_exporter is absent
    is refused with the exact error, and the stored option stays off.

    The checkbox renders disabled, so the field is posted directly, as a crafted request would.
    """
    _require_node_exporter_absent(smoke_vm)
    cfg_path = "installedpackages/pfblockerng/config/0/pfb_metrics_export"
    prior = helpers.config_get_state(smoke_vm, cfg_path)
    try:
        resp = webui.post("/pfblockerng/pfblockerng_general.php", {"pfb_metrics_export": "on"})
        assert "Metrics Export requires the node_exporter package." in resp.text, (
            "the General save must refuse 'on' without node_exporter and show the exact error"
        )
        stored = helpers.config_get(smoke_vm, cfg_path)
        assert stored == "", f"a refused save must not store the toggle, got {stored!r}"
    finally:
        helpers.config_restore_state(smoke_vm, cfg_path, prior)


def test_general_save_keeps_a_stored_metrics_export_while_node_exporter_is_absent(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """#3522: with pfSense-pkg-node_exporter absent and Metrics Export stored ``on``, the checkbox renders enabled and
    checked, so an unrelated General save re-posts ``on`` and the stored value stays.

    The stored value is seeded through the config helper (the page itself refuses turning ``on`` here).
    """
    _require_node_exporter_absent(smoke_vm)
    metrics_path = "installedpackages/pfblockerng/config/0/pfb_metrics_export"
    skipfeed_path = "installedpackages/pfblockerng/config/0/skipfeed"
    prior_metrics = helpers.config_get_state(smoke_vm, metrics_path)
    prior_skipfeed = helpers.config_get(smoke_vm, skipfeed_path)
    changed = "2" if prior_skipfeed == "3" else "3"
    try:
        helpers.config_set(smoke_vm, metrics_path, "on")
        assert helpers.config_get(smoke_vm, metrics_path) == "on", "precondition: the stored value is on"

        webui.post("/pfblockerng/pfblockerng_general.php", {"skipfeed": changed}, timeout=120.0)

        assert helpers.config_get(smoke_vm, skipfeed_path) == changed, "precondition: the unrelated save went through"
        stored = helpers.config_get(smoke_vm, metrics_path)
        assert stored == "on", f"an unrelated General save must keep the stored Metrics Export value, got {stored!r}"
    finally:
        helpers.config_restore_state(smoke_vm, metrics_path, prior_metrics)
        # A second save, now with the option back off, also drops the cron entry the first one installed.
        webui.post("/pfblockerng/pfblockerng_general.php", {"skipfeed": prior_skipfeed or "0"}, timeout=120.0)


def test_general_metrics_export_box_stays_operable_for_a_stored_on_without_node_exporter(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """#3522: with pfSense-pkg-node_exporter absent and Metrics Export stored ``on``, the checkbox renders checked and
    NOT disabled, so the operator can untick it; the red notice is still shown."""
    _require_node_exporter_absent(smoke_vm)
    metrics_path = "installedpackages/pfblockerng/config/0/pfb_metrics_export"
    prior_metrics = helpers.config_get_state(smoke_vm, metrics_path)
    try:
        helpers.config_set(smoke_vm, metrics_path, "on")

        path = "/pfblockerng/pfblockerng_general.php"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("General Settings",))
        assert result.ok, f"General render oracle failed: {result.detail}"
        body = resp.text

        checkbox = re.search(r'<input\b[^>]*\bname="pfb_metrics_export"[^>]*>', body)
        assert checkbox is not None, "General page is missing the Metrics Export checkbox"
        assert re.search(r"\bchecked\b", checkbox.group(0)), "a stored on must render the box checked"
        assert not re.search(r"\bdisabled\b", checkbox.group(0)), (
            "a stored on must keep the box enabled so it can be unticked"
        )
        assert "Requires the <a" in body, "the red node_exporter notice must stay while the package is absent"
    finally:
        helpers.config_restore_state(smoke_vm, metrics_path, prior_metrics)


def test_general_save_can_turn_metrics_export_off_without_node_exporter(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """#3522: with pfSense-pkg-node_exporter absent and Metrics Export stored ``on``, unticking the box and saving
    stores it off. ``WebUI.post`` cannot drop a field, so the unticked box is posted as the empty value."""
    _require_node_exporter_absent(smoke_vm)
    metrics_path = "installedpackages/pfblockerng/config/0/pfb_metrics_export"
    prior_metrics = helpers.config_get_state(smoke_vm, metrics_path)
    try:
        helpers.config_set(smoke_vm, metrics_path, "on")
        assert helpers.config_get(smoke_vm, metrics_path) == "on", "precondition: the stored value is on"

        resp = webui.post("/pfblockerng/pfblockerng_general.php", {"pfb_metrics_export": ""}, timeout=120.0)

        assert "Metrics Export requires the node_exporter package." not in resp.text, "unticking must not be refused"
        stored = helpers.config_get(smoke_vm, metrics_path)
        assert stored == "", f"unticking the box must store the option off, got {stored!r}"
    finally:
        helpers.config_restore_state(smoke_vm, metrics_path, prior_metrics)


def test_general_require_converter_scripts_renders_and_saves(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #5136: the General tab shows Require Converter Scripts as stored, says where a script goes, and saves."""
    path = "/pfblockerng/pfblockerng_general.php"
    cfg_path = "installedpackages/pfblockerng/config/0/pfb_require_converter_scripts"
    prior = helpers.config_get_state(smoke_vm, cfg_path)
    try:
        for stored, posted in (("on", ""), ("", "on")):
            helpers.config_set(smoke_vm, cfg_path, stored)
            resp = webui.get(path)
            result = evaluate_render(path, resp.status_code, resp.text, ("General Settings",))
            assert result.ok, f"General render oracle failed: {result.detail}"
            checkbox = re.search(r'<input\b[^>]*\bname="pfb_require_converter_scripts"[^>]*>', resp.text)
            assert checkbox is not None, "General page is missing the Require Converter Scripts checkbox"
            assert bool(re.search(r"\bchecked\b", checkbox.group(0))) == (stored == "on"), (
                f"stored {stored!r}, rendered {checkbox.group(0)!r}"
            )
            assert "<strong>Edit List Scripts</strong>" in resp.text, "the help must say where a script is added"
            assert (
                "A DNSBL feed in a CSV format that pfBlockerNG has a script for always needs a script." in resp.text
            ), "the help must say that the setting does not decide for a known CSV list (#6138)"

            webui.post(path, {"pfb_require_converter_scripts": posted}, timeout=120.0)
            after = helpers.config_get(smoke_vm, cfg_path)
            assert after == posted, f"the save must store {posted!r}, got {after!r}"
    finally:
        helpers.config_restore_state(smoke_vm, cfg_path, prior)


def test_feeds_page_shows_the_own_feeds_apart_from_the_catalog(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The feeds of this firewall have their own table, and the catalog's offers no discontinued feed (#6119)."""
    path = "/pfblockerng/pfblockerng_feeds.php?type=ipv4"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Predefined Feeds",))
    assert result.ok, f"Feeds render oracle failed: {result.detail}"
    assert resp.text.index("Your Feeds") < resp.text.index('id="pfb_feeds"') < resp.text.index('id="pfb_catalog"')
    assert "CCT_IP" not in resp.text, "Feeds page still offers the discontinued CCT_IP feed"


def test_feed_that_needs_a_script_names_it(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """issue #5136: the Feeds tab names the pre-script that a feed of the catalog runs through."""
    path = "/pfblockerng/pfblockerng_feeds.php?type=ipv4"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Predefined Feeds",))
    assert result.ok, f"Feeds render oracle failed: {result.detail}"
    row = row_containing(resp.text, f'href="{html.escape(catalog_feed("ipv4", "honeypot_ips")["url"])}"')
    assert "<strong>Pre-Process Script:</strong> ip_pre_pfB_ProjectHoneyPot.star</li>" in row, row


@pytest.mark.parametrize(
    ("ftype", "category", "feed_id", "header"),
    [
        ("ipv4", "Malware and criminal networks", "qfeeds_malware_ip", "QFeeds_Malware_IP"),
        ("ipv6", "Malware and criminal networks", "qfeeds_malware_ip6", "QFeeds_Malware_IP6"),
        ("dnsbl", "Malware", "qfeeds_malware_domains", "QFeeds_Malware_Domains"),
    ],
)
def test_feeds_tab_lists_qfeeds_under_its_category(
    ftype: str, category: str, feed_id: str, header: str, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Each Feeds sub-tab offers its Q-Feeds row under what the feed blocks (issues #3595, #6106).

    One row carries the provider link, the registration link that issues the API
    token, and the catalog header.
    """
    feed = catalog_feed(ftype, feed_id)
    path = f"/pfblockerng/pfblockerng_feeds.php?type={ftype}"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Predefined Feeds",))
    assert result.ok, f"Feeds render oracle failed: {result.detail}"
    row = row_containing(resp.text, f'data-id="{feed["id"]}"')
    under = resp.text[: resp.text.index(row)].rpartition("<summary><strong>")[2]
    assert under.startswith(f"{category}</strong>"), f"{header} row is not under {category}: {under[:200]}"
    assert f'href="{html.escape(feed["website"])}">Q-Feeds</a>' in row, f"{header} row lacks the provider link: {row}"
    assert f'href="{html.escape(registration_page("qfeeds"))}"' in row, (
        f"{header} row lacks the registration link: {row}"
    )
    assert f"<strong>Short Name:</strong> {header}</li>" in row, f"{header} row lacks its short name: {row}"


def test_feeds_dnsbl_tab_drops_the_decommissioned_antisocial_feed(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The DNSBL Feeds tab stops offering The AntiSocial Engineer feed (#4230).

    Upstream decommissioned the list on 2025-09-30, so the catalogue flags it discontinued.
    Its Malicious2 sibling Abuse_ThreatFox must still render, so the absence is not vacuous.
    """
    path = "/pfblockerng/pfblockerng_feeds.php?type=dnsbl"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Predefined Feeds",))
    assert result.ok, f"Feeds render oracle failed: {result.detail}"
    # By its header: a new release of the feeds catalog can change an address
    assert "Abuse_ThreatFox" in resp.text, "the feeds of threats did not render"
    assert "AntiSocial_UK_BD" not in resp.text, "DNSBL Feeds tab still offers the decommissioned AntiSocial_UK_BD feed"


def test_pfb_dns_page_renders_the_toggle_its_help_and_the_status(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issues #3515, #3771: DNS General carries the pfB-DNS enable checkbox in its order, then its own settings, and the
    pfB-DNS status panel, on DNS > Status since issue #4410, names the service and the mode and, once the Resolver is
    moved, a table per transport (#3555).
    issue #3846: the enable help no longer calls pfB-DNS experimental.
    """
    path = "/pfblockerng/pfblockerng_dns_general.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("pfB-DNS Settings",))
    assert result.ok, f"pfB-DNS render oracle failed: {result.detail}"
    html = resp.text
    checkboxes = [
        name.group(1)
        for tag in re.findall(r"<input\b[^>]*>", html)
        if re.search(r"""\btype=["']?checkbox\b""", tag) and (name := re.search(r'\bname="([^"]+)"', tag))
    ]
    expected = [
        "pfb_dns",
        "pfb_dns_dot",
        "pfb_dns_doh",
        "pfb_dns_doq",
        "pfb_dns_ddr",
        "pfb_py_reply",
        "pfb_dns_listen_vip",
        "pfb_dns_listen_vip_only",
    ]
    assert checkboxes == expected, (
        f"expected the pfB-DNS checkboxes then DNS General's three, in order; got {checkboxes}"
    )
    enable_help = html[html.index('name="pfb_dns"') : html.index('name="pfb_dns_interface')]
    assert "Answer client DNS queries" in enable_help, f"the pfB-DNS enable help is missing: {enable_help!r}"
    assert "experimental" not in enable_help.lower(), f"the pfB-DNS enable help calls it experimental: {enable_help!r}"
    assert 'id="pfb-dns-status"' not in html, "DNS General still shows the pfB-DNS status (issue #4410)"
    status_page = webui.get("/pfblockerng/pfblockerng_dns_status.php").text
    status_html = status_page[status_page.index('id="pfb-dns-status"') :]
    service = re.search(r'<tr id="pfb-dns-status-service"><th>Service</th><td>([^<]+)</td></tr>', status_html)
    toggles = re.findall(
        r'<tr id="pfb-dns-status-(pfbdns|dnsbl)"><th>[^<]+</th><td><i [^>]*></i>'
        r'<span class="sr-only">(On|Off|On, but not serving)</span>',
        status_html,
    )
    name = re.search(r'<tr id="pfb-dns-status-name"><th>DNS Name</th><td>([^<]+)</td></tr>', status_html)
    assert service and name and [key for key, _ in toggles] == ["pfbdns", "dnsbl"], (
        "the pfB-DNS status panel has no Service, pfB-DNS, DNSBL and DNS Name rows"
    )
    assert toggles[0][1] == "Off" and name.group(1) == "None", "a default box applies neither pfB-DNS nor a DNS Name"
    assert service.group(1) == "Not in use", (
        f"a default box has not moved the Resolver; the Service row says {service.group(1)!r}"
    )
    assert "pfb-dns-status-degraded-" not in status_html, (
        "a box with nothing moved claims no gateway, so the status panel has no degraded row"
    )
    cache = re.search(
        r'<tr id="pfb-dns-status-cache"><th>Cache</th><td>([^<]*?)'
        r'<form method="post" id="pfb-dns-clear-cache"[^>]*>.*?</form></td></tr>',
        status_html,
        re.S,
    )
    assert cache and cache.group(1).strip() == "Not in use", (
        f"a default box must show Cache row with Not in use and Clear Cache form: {status_html!r}"
    )
    # the overview table closes its section; only the hidden refresh note and the panel's end follow
    after_overview = status_html.split("</table>", 1)[1]
    assert after_overview.startswith(
        '</div></div><p id="pfb-dns-ddr-refresh-status" role="status" hidden="hidden"></p></div>'
    ), f"a box with nothing moved claims no transport: only the refresh note may follow; got {after_overview[:300]!r}"


def test_retired_pfb_dns_address_redirects_once_to_dns_general_which_renders(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3771: GET pfblockerng_dns.php answers one redirect to DNS General, which renders in full.

    The redirect is read from the response history (the session follows it), so a page that still renders pfB-DNS
    itself, or one that redirects elsewhere or more than once, fails here.
    """
    old, new = "/pfblockerng/pfblockerng_dns.php", "/pfblockerng/pfblockerng_dns_general.php"
    resp = webui.get(old)
    hops = [(hop.status_code, hop.headers.get("Location")) for hop in resp.history]
    assert len(hops) == 1, f"expected one redirect from {old} to {new}, got {hops}"
    location = urlsplit(hops[0][1] or "")
    assert (location.path, location.query) == (new, ""), f"expected the redirect to {new}, got {hops[0]}"
    assert urlsplit(resp.url).path == new, f"expected the final URL path {new}, got {urlsplit(resp.url).path}"
    result = evaluate_render(new, resp.status_code, resp.text, ("DNS Reply Logging",))
    assert result.ok, f"DNS General render oracle failed after the redirect: {result.detail}"
    assert "pfB-DNS Settings" in resp.text, f"the page {new} was redirected to lacks the pfB-DNS settings"


# Dual-marked ui_e2e (issue #810): this test MUTATES config.xml (DNSBL off, pfB-DNS and reply logging per row) as
# setup, so it rides the per-test isolation probe; the module-level ui_render marker keeps it in the Tier-A gate.
_PFB_DNS_TOGGLE = "installedpackages/pfblockerngdns/config/0/pfb_dns"
_PFB_PY_REPLY = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_reply"


@pytest.mark.ui_e2e
@pytest.mark.parametrize(
    ("pfb_dns", "reply", "shown"),
    [("on", "on", True), ("", "on", False), ("on", "", False)],
    ids=["pfb-dns-logging-replies", "no-pfb-dns-nothing-logs", "pfb-dns-logging-off"],
)
def test_reports_reply_controls_follow_pfb_dns_reply_logging_with_dnsbl_off(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard, pfb_dns: str, reply: str, shown: bool
) -> None:
    """issue #3515: with DNSBL off, Reports offers the DNS Reply suppress controls (types, records, stats) and the
    DNS Reply Filter Limit only while pfB-DNS is on and DNS Reply Logging is on, i.e. while the proxy really fills
    the DNS Reply log. The DNSBL stat selector and DNSBL Filter Limit stay hidden, since DNSBL itself is off."""
    vm = smoke_vm
    paths = (CFG_PFB_DNSBL, _PFB_DNS_TOGGLE, _PFB_PY_REPLY)
    priors = {path: helpers.config_get(vm, path) if _config_path_exists(vm, path) else None for path in paths}
    try:
        for path, value in zip(paths, ("", pfb_dns, reply), strict=True):
            _set_scalar_or_absent(vm, path, value)
        path = "/pfblockerng/pfblockerng_alerts.php"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Alerts render oracle failed: {result.detail}"
        for field in (
            'name="pfbreplytypes',
            'name="pfbreplyrec',
            'name="pfbdnsblreplystat',
            'name="dnsfilterlimitentries',
        ):
            assert (field in resp.text) is shown, (
                f"{field} must {'render' if shown else 'be absent'} (pfB-DNS={pfb_dns!r}, reply={reply!r})"
            )
        assert 'name="dnsblfilterlimitentries' not in resp.text, "the DNSBL Filter Limit stays DNSBL-only"
        assert 'name="pfbdnsblstat' not in resp.text, "the DNSBL stat selector stays DNSBL-only"
    finally:
        for path, prior in priors.items():
            _set_scalar_or_absent(vm, path, prior)


_DNSBL_FILTER_LIMIT = "installedpackages/pfblockerngglobal/dnsblfilterlimitentries"
_DNS_REPLY_FILTER_LIMIT = "installedpackages/pfblockerngglobal/dnsfilterlimitentries"
_DNS_LOOKUP = "installedpackages/pfblockerngglobal/pfbextdns"


@pytest.mark.ui_e2e
def test_reports_dnsbl_on_keeps_both_filter_limits_and_the_reply_controls(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3515: with DNSBL on, Reports keeps every limit and reply control it showed before the reply gate:
    the DNSBL Filter Limit and the DNS Reply Filter Limit render together with the reply-log controls."""
    original = helpers.config_get_state(smoke_vm, CFG_PFB_DNSBL)
    _set_scalar_or_absent(smoke_vm, CFG_PFB_DNSBL, "on")
    try:
        path = "/pfblockerng/pfblockerng_alerts.php"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Alert Settings",))
        assert result.ok, f"Alerts render oracle failed: {result.detail}"
        for field in ('name="dnsblfilterlimitentries"', 'name="dnsfilterlimitentries"', 'name="pfbreplytypes'):
            assert field in resp.text, f"with DNSBL on the Reports page is missing {field}"
    finally:
        helpers.config_restore_state(smoke_vm, CFG_PFB_DNSBL, original)


@pytest.mark.ui_e2e
def test_reports_dns_reply_filter_limit_saves_from_the_rendered_form_with_dnsbl_off(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3515: with DNSBL off and pfB-DNS logging replies, the DNS Reply Filter Limit is a field of the
    Reports form, and Save stores the value that form posts. The field is looked up in the form the page
    rendered; the stored config value is the oracle, with the seeded before-state asserted first."""
    paths = (
        CFG_PFB_DNSBL,
        _PFB_DNS_TOGGLE,
        _PFB_PY_REPLY,
        _DNSBL_FILTER_LIMIT,
        _DNS_REPLY_FILTER_LIMIT,
        _DNS_LOOKUP,
    )
    priors = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    try:
        _set_scalar_or_absent(smoke_vm, CFG_PFB_DNSBL, "")
        _set_scalar_or_absent(smoke_vm, _PFB_DNS_TOGGLE, "on")
        _set_scalar_or_absent(smoke_vm, _PFB_PY_REPLY, "on")
        _set_scalar_or_absent(smoke_vm, _DNS_REPLY_FILTER_LIMIT, "40")
        assert helpers.config_get_state(smoke_vm, _DNS_REPLY_FILTER_LIMIT) == (True, "40"), (
            "before state: the seeded DNS Reply Filter Limit is not stored as 40"
        )
        path = "/pfblockerng/pfblockerng_alerts.php"
        page = webui.get(path)
        result = evaluate_render(path, page.status_code, page.text, ("Alert Settings",))
        assert result.ok, f"Alerts render oracle failed: {result.detail}"
        assert "dnsfilterlimitentries" in scrape_form_fields(page.text), (
            "the Reports form has no DNS Reply Filter Limit field (DNSBL off, pfB-DNS on, reply logging on)"
        )
        webui.post(path, {"dnsfilterlimitentries": "55"})
        assert helpers.config_get_state(smoke_vm, _DNS_REPLY_FILTER_LIMIT) == (True, "55"), (
            "Save did not store the DNS Reply Filter Limit the form posted"
        )
    finally:
        for path, prior in priors.items():
            helpers.config_restore_state(smoke_vm, path, prior)


_AGLOBAL = "installedpackages/pfblockerngglobal"
# Settings the Reports save writes: the visible chart count, the form-posted selects, the conditional selects the
# form omits when DNSBL and reply logging are off, and the checkbox and limit the same save rewrites.
_ALERTS_SAVE_KEYS = (
    "pfbchartcnt",
    "pfbpageload",
    "pfbmaxtable",
    "pfbextdns",
    "pfbchartstyle",
    "pfbblockstat",
    "pfbpermitstat",
    "pfbmatchstat",
    "pfbdnsblstat",
    "pfbreplytypes",
    "pfbreplyrec",
    "pfbdnsblreplystat",
    "alertrefresh",
    "dnsfilterlimitentries",
)
# Selects the form omits when DNSBL or reply logging is off, each with a non-default seed and the declared default a
# save that omits it must store. pfbextdns is rendered only while DNSBL is on.
_OMITTED_SELECTS = {
    "pfbdnsblstat": ("dnsblchart", ""),
    "pfbreplytypes": ("resolver", ""),
    "pfbreplyrec": ("A", ""),
    "pfbdnsblreplystat": ("replychart", ""),
    "pfbextdns": ("8.8.4.4", "8.8.8.8"),
}


@pytest.mark.ui_e2e
def test_reports_save_with_reply_logging_off_defaults_the_omitted_reply_controls(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3543: with DNSBL off and DNS Reply Logging off, the Reports form omits the reply-log selects and
    the DNSBL stat select, so the save POST carries no key for them. A rendered-form save stores the visible
    chart history count, stores the declared empty default for each omitted select (seeded non-empty first), and
    logs no PHP diagnostic under the strict guard."""
    paths = tuple(f"{_AGLOBAL}/{key}" for key in _ALERTS_SAVE_KEYS) + (
        CFG_PFB_DNSBL,
        _PFB_DNS_TOGGLE,
        _PFB_PY_REPLY,
    )
    priors = {path: helpers.config_get_state(smoke_vm, path) for path in paths}
    try:
        _set_scalar_or_absent(smoke_vm, CFG_PFB_DNSBL, "")
        _set_scalar_or_absent(smoke_vm, _PFB_DNS_TOGGLE, "on")
        _set_scalar_or_absent(smoke_vm, _PFB_PY_REPLY, "")
        _set_scalar_or_absent(smoke_vm, f"{_AGLOBAL}/pfbchartcnt", "24")
        for key, (seeded, _declared) in _OMITTED_SELECTS.items():
            _set_scalar_or_absent(smoke_vm, f"{_AGLOBAL}/{key}", seeded)
        seeds = {"pfbchartcnt": "24", **{key: seeded for key, (seeded, _declared) in _OMITTED_SELECTS.items()}}
        for key, expected in seeds.items():
            assert helpers.config_get_state(smoke_vm, f"{_AGLOBAL}/{key}") == (True, expected), (
                f"before state: {key} is not stored as {expected!r}"
            )
        path = "/pfblockerng/pfblockerng_alerts.php"
        page = webui.get(path)
        result = evaluate_render(path, page.status_code, page.text, ("Alert Settings",))
        assert result.ok, f"Alerts render oracle failed: {result.detail}"
        assert "pfbchartcnt" in scrape_form_fields(page.text), (
            "the Reports form has no chart history count field (DNSBL off, reply logging off)"
        )
        for field in (
            'name="pfbreplytypes',
            'name="pfbreplyrec',
            'name="pfbdnsblreplystat',
            'name="dnsfilterlimitentries',
            'name="pfbdnsblstat',
            'name="pfbextdns',
        ):
            assert field not in page.text, f"{field} must be absent (DNSBL off, reply logging off)"
        webui.post(path, {"pfbchartcnt": "48"})
        assert helpers.config_get_state(smoke_vm, f"{_AGLOBAL}/pfbchartcnt") == (True, "48"), (
            "Save did not store the chart history count the form posted"
        )
        for key, (_seeded, declared) in _OMITTED_SELECTS.items():
            assert helpers.config_get_state(smoke_vm, f"{_AGLOBAL}/{key}") == (True, declared), (
                f"{key} must store its declared default {declared!r} when the form omits it"
            )
    finally:
        for path, prior in priors.items():
            helpers.config_restore_state(smoke_vm, path, prior)


@pytest.mark.parametrize("view", ["ip_block_stat", "dnsbl_stat", "dnsbl_reply_stat"])
def test_stats_page_serves_its_chart_libraries(webui: WebUI, view: str) -> None:
    """issue #4726: the statistics pages load every chart library from the package's own folder, and it is served."""
    body = webui.get(f"/pfblockerng/pfblockerng_alerts.php?view={view}").text
    assets = re.findall(r'(?:src|href)="([^"]*/(?:d3|d3pie|nv\.d3)\.min\.(?:js|css)[^"]*)"', body)
    assert [asset.split("?")[0] for asset in assets] == [
        "vendor/charts/d3.min.js",
        "vendor/charts/d3pie.min.js",
        "vendor/charts/nv.d3.min.js",
        "vendor/charts/nv.d3.min.css",
    ]
    for asset in assets:
        response = webui.get(f"/pfblockerng/{asset}")
        assert response.status_code == 200 and "d3" in response.text, f"{asset}: HTTP {response.status_code}"


@pytest.mark.ui_e2e
def test_reports_save_with_a_nested_stat_select_entry_stores_the_default(smoke_vm: SmokeVM, webui: WebUI) -> None:
    """issue #4000: a crafted nested entry in a stat multi-select (``pfbblockstat[1][]``) is not an option: the save
    stores the declared empty default instead of failing the page, and logs no PHP error. Seeded non-empty first."""
    path_cfg = f"{_AGLOBAL}/pfbblockstat"
    prior = helpers.config_get_state(smoke_vm, path_cfg)
    try:
        _set_scalar_or_absent(smoke_vm, path_cfg, "ipchart")
        assert helpers.config_get_state(smoke_vm, path_cfg) == (True, "ipchart"), "before state: ipchart not stored"
        guard = PhpErrorLogGuard(smoke_vm)
        guard.snapshot()
        response = webui.post("/pfblockerng/pfblockerng_alerts.php", {"pfbblockstat[1][]": "x"})
        assert response.status_code == 200, f"a crafted POST must not fail the page, got HTTP {response.status_code}"
        guard.assert_no_growth()
        assert helpers.config_get_state(smoke_vm, path_cfg) == (True, ""), "a nested entry must store the default"
    finally:
        helpers.config_restore_state(smoke_vm, path_cfg, prior)


_DNS_LISTENER_FIELDS = (
    "pfb_dns_interface",
    "pfb_dns_dot",
    "pfb_dns_dot_port",
    "pfb_dns_dot_port6",
    "pfb_dns_dot_interface",
    "pfb_dns_doh",
    "pfb_dns_doh_port",
    "pfb_dns_doh_port6",
    "pfb_dns_doh_interface",
    "pfb_dns_doh_trusted",
    "pfb_dns_doq",
    "pfb_dns_doq_port",
    "pfb_dns_doq_port6",
    "pfb_dns_doq_interface",
)
_DNS_INTERFACE_LISTS = ("pfb_dns_interface", "pfb_dns_dot_interface", "pfb_dns_doh_interface", "pfb_dns_doq_interface")
# The certificate sits right after the plain DNS interface list: a select, or the Resolver's static text on a box
# with no certificate that has a private key.
_DNS_CERT_FIELD = "pfb_dns_sslcertref"
# issue #3694: the DNS Name (DDR's target, and the name pfB-DNS answers) is a text input directly after the certificate.
_DNS_NAME_FIELD = "pfb_dns_name"
_NO_CERT_TEXT = "No Certificates have been defined"
_DNS_LISTENER_NAMES = tuple(f'name="{field}' for field in (*_DNS_LISTENER_FIELDS, _DNS_CERT_FIELD, _DNS_NAME_FIELD))


def test_dnsbl_page_has_no_dns_proxy_checkbox(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """issue #3515: the toggle left the DNSBL page for pfB-DNS, which issue #3771 moved onto DNS General: the DNSBL
    page's tab bar links DNS General and no longer links the retired pfB-DNS page."""
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
    assert result.ok, f"DNSBL render oracle failed: {result.detail}"
    for gone in ('name="pfb_dns_proxy"', 'name="pfb_dns"', "Experimental", 'name="pfb_py_reply"', *_DNS_LISTENER_NAMES):
        assert gone not in resp.text, f"the DNSBL page still carries {gone!r}"
    assert "/pfblockerng/pfblockerng_dns_general.php" in resp.text, "the DNSBL page's tab bar links to DNS General"
    assert "/pfblockerng/pfblockerng_dns.php" not in resp.text, "the DNSBL page still links the retired pfB-DNS page"


def test_pfb_dns_page_renders_its_interface_dot_certificate_doh_and_doq_settings_after_the_enable_toggle(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issues #3513, #3538, #3688: the listener settings follow the pfB-DNS enable checkbox, in order, before DDR.

    Given DNS General renders, Then the DNS interfaces, the SSL/TLS Certificate (or the Resolver's no-certificate
    text), the DNS Name (a text input, issue #3694), DoT (enable, port, interfaces), DoH (enable, port, interfaces,
    trusted front ends) and DoQ (enable, port, interfaces) appear in that order between the enable checkbox and DDR,
    as the right input kinds. Every interface list offers All and Localhost first and says one entry is required. The
    help sends the operator to the certificate selector, says DoQ is UDP, names the HAProxy options and the binary the
    package ships (`pfb-dns`, twice: DoH and DoQ), never the retired `pfb_dns_gateway`, and calls no setting
    experimental (issue #3877).
    """
    path = "/pfblockerng/pfblockerng_dns_general.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("pfB-DNS Settings",))
    assert result.ok, f"pfB-DNS listener render oracle failed: {result.detail}"
    html = resp.text

    start = html.index('name="pfb_dns"')
    end = html.index('name="pfb_dns_ddr"')
    cert_at = html.find(f'name="{_DNS_CERT_FIELD}"', start, end)
    if cert_at == -1:
        cert_at = html.find(_NO_CERT_TEXT, start, end)
    order = (_DNS_LISTENER_FIELDS[0], _DNS_CERT_FIELD, _DNS_NAME_FIELD, *_DNS_LISTENER_FIELDS[1:])
    positions = [cert_at if field == _DNS_CERT_FIELD else html.find(f'name="{field}', start, end) for field in order]
    assert -1 not in positions, f"a field is missing between the pfB-DNS toggle and DDR: {positions}"
    assert positions == sorted(positions), f"fields are out of order: {dict(zip(order, positions, strict=True))}"

    def tag_at(position: int) -> str:
        return html[html.rfind("<", 0, position + 1) : html.index(">", position) + 1]

    for name, kind in (
        ("pfb_dns_dot_port", "number"),
        ("pfb_dns_dot_port6", "number"),
        ("pfb_dns_doh_port", "number"),
        ("pfb_dns_doh_port6", "number"),
        ("pfb_dns_doq_port", "number"),
        ("pfb_dns_doq_port6", "number"),
        ("pfb_dns_doh_trusted", "text"),
        (_DNS_NAME_FIELD, "text"),
    ):
        tag = tag_at(html.index(f'name="{name}"', start, end))
        assert re.search(rf"""\btype=["']?{kind}\b""", tag), f"{name} must be a {kind} input, got {tag}"
    for name in _DNS_INTERFACE_LISTS:
        tag = tag_at(html.index(f'name="{name}', start, end))
        assert tag.startswith("<select") and "multiple" in tag, f"{name} must be a multi-select, got {tag}"
        select = re.search(rf'<select\b[^>]*\bname="{name}\[\]"[^>]*>(.*?)</select>', html[start:end], re.DOTALL)
        assert select, f"{name}[] select not found"
        values = re.findall(r'<option\b[^>]*\bvalue="([^"]*)"', select.group(1))
        assert values[:2] == ["all", "lo0"], f"{name} must offer All and Localhost first, got {values}"
    if html.find(f'name="{_DNS_CERT_FIELD}"', start, end) != -1:
        tag = tag_at(html.index(f'name="{_DNS_CERT_FIELD}"', start, end))
        assert tag.startswith("<select") and "multiple" not in tag, (
            f"the certificate must be a single select, got {tag}"
        )

    block = html[start:end]
    for needle in (
        "send-proxy-v2",
        "option forwardfor",
    ):
        assert needle in block, f"the listener help is missing {needle!r}"
    assert "experimental" not in html.lower(), "DNS General still calls a setting experimental"
    assert block.count("; at least one is required.") == len(_DNS_INTERFACE_LISTS), "every interface list says so"
    for stale in ("Requires the DNS Resolver", "None selected"):
        assert stale not in block, f"the listener help still says {stale!r}"
    assert "pfb_dns_gateway" not in html, "the page still names the retired binary pfb_dns_gateway"


def test_pfb_dns_enable_help_describes_the_runtime_takeover(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #4303: pfB-DNS takes the Resolver's port at runtime and config.xml never records it.

    Given DNS General renders, Then the pfB-DNS enable help says the Resolver's saved settings are never changed and
    when pfB-DNS does not serve, and carries none of the retired move's wording.
    """
    path = "/pfblockerng/pfblockerng_dns_general.php"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("pfB-DNS Settings",))
    assert result.ok, f"pfB-DNS help render oracle failed: {result.detail}"
    text = html.unescape(" ".join(re.sub(r"<[^>]+>", "", resp.text).split()))

    for sentence in (
        "In Unbound mode, pfB-DNS serves only while the DNS Resolver is enabled.",
        "The Resolver's saved settings are never changed: whenever pfB-DNS does not serve, the Resolver keeps its "
        "port.",
        "pfB-DNS does not serve, and a notice says why, while the Resolver has one of these.",
        "Listen Port 5353 or 5354.",
        "While the Resolver is not running in Unbound mode, pfB-DNS forwards to the fallback DNS servers (see Mode) "
        "and a notice says so.",
    ):
        assert sentence in text, f"the pfB-DNS enable help is missing: {sentence!r}"
    for retired in (
        "with the Resolver still moved",
        "restores the saved Resolver settings",
        "running without a backend",
        "Network Interfaces becomes Localhost",
        "apply it on the secondary before the primary",
        "DNS queries fail",
        "pfB-DNS answers SERVFAIL",
    ):
        assert retired not in text, f"the pfB-DNS enable help still says: {retired!r}"


_PFB_DNS_PAGE = "/pfblockerng/pfblockerng_dns_general.php"  # holds the pfB-DNS settings since issue #3771
# Empty local interfaces and absent shared DoT values mark the first Resolver seed.
_DNS_UNSEEDED = {
    "pfb_dns_interface": "",
    "pfb_dns_dot": None,
    "pfb_dns_dot_port": None,
    "pfb_dns_dot_interface": "",
    "pfb_dns_doh_interface": "",
    "pfb_dns_doq_interface": "",
    "pfb_dns_sslcertref": "",
}
_DNS_SEEDED = {
    "pfb_dns_interface": "lan",
    "pfb_dns_dot": "on",
    "pfb_dns_dot_port": "8853",
    "pfb_dns_dot_interface": "lan",
    "pfb_dns_doh_interface": "lan",
    "pfb_dns_doq_interface": "lan",
    "pfb_dns_sslcertref": "smoke-resolver-cert",
}
_RESOLVER_BEFORE = {
    "unbound/active_interface": "lan",
    "unbound/enablessl": "yes",
    "unbound/tlsport": "8853",
    "unbound/sslcertref": "smoke-resolver-cert",
}
_RESOLVER_AFTER = {
    "unbound/active_interface": "opt1",
    "unbound/tlsport": "9953",
    "unbound/sslcertref": "another-cert",
}


def _read_config_paths(vm: SmokeVM, paths: list[str]) -> dict[str, str | None]:
    """Read scalar config paths in one round trip; None = the path is absent."""
    items = ", ".join(f"{helpers._php_str(path)} => config_get_path({helpers._php_str(path)}, NULL)" for path in paths)
    return json.loads(helpers._php_read_scalar(vm, "", f"json_encode(array({items}))"))


def _write_config_paths(vm: SmokeVM, values: Mapping[str, str | None]) -> None:
    """Set (or, for None, delete) scalar config paths in one write_config()."""
    ops = "".join(
        f"config_del_path({helpers._php_str(path)});\n"
        if value is None
        else f"config_set_path({helpers._php_str(path)}, {helpers._php_str(value)});\n"
        for path, value in values.items()
    )
    result = helpers.php_eval(vm, ops + "write_config('pfBlockerNG smoke #3538: set listener state');\necho 'OK';")
    assert result.returncode == 0 and "OK" in result.stdout, (
        f"failed to write {sorted(values)}: stdout={result.stdout!r} stderr={result.stderr!r}"
    )


@pytest.mark.ui_e2e
def test_pfb_dns_page_load_seeds_its_settings_from_the_resolver_once(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3538: loading DNS General seeds the pfB-DNS interface, DoT and certificate settings once.

    Given pfB-DNS is off, local settings are empty, shared DoT settings absent, and the Resolver has an interface,
    SSL/TLS, a TLS port and a certificate, When the page loads, Then config.xml holds those values under pfB-DNS's own
    keys (no save needed); When the Resolver's interface, port and certificate change and the page loads again, Then
    the stored values are unchanged.
    """
    vm = smoke_vm
    unseeded = {helpers.dns_config_path(key): value for key, value in _DNS_UNSEEDED.items()}
    seeded_paths = list(unseeded)
    touched = [*seeded_paths, *_RESOLVER_BEFORE, _PFB_DNS_TOGGLE]
    priors = _read_config_paths(vm, touched)
    try:
        _write_config_paths(vm, {**unseeded, **_RESOLVER_BEFORE, _PFB_DNS_TOGGLE: ""})
        assert _read_config_paths(vm, seeded_paths) == unseeded, "the not-seeded-yet state did not take"

        resp = webui.get(_PFB_DNS_PAGE)
        result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings",))
        assert result.ok, f"pfB-DNS render oracle failed: {result.detail}"
        expected = {helpers.dns_config_path(key): value for key, value in _DNS_SEEDED.items()}
        assert _read_config_paths(vm, seeded_paths) == expected, "the first page load must seed from the Resolver"

        _write_config_paths(vm, dict(_RESOLVER_AFTER))
        resp = webui.get(_PFB_DNS_PAGE)
        result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings",))
        assert result.ok, f"pfB-DNS render oracle failed: {result.detail}"
        assert _read_config_paths(vm, seeded_paths) == expected, "a later Resolver change must not alter the settings"
    finally:
        _write_config_paths(vm, priors)


# issue #3583: the DDR section and its certificate warning. 192.88.99.1 is public by the page's classification: it is
# in none of the private, reserved, documentation or benchmarking ranges the warning skips.
_DDR_TITLE = "Discovery of Designated Resolvers (DDR)"
_DDR_WARNING_ADDRESS = "192.88.99.1"
# `DDR: <transports> on <address> will not be used ...`: the address one warning is about (the transports it names
# change with the toggles, so a text is not comparable across states).
_DDR_WARNED_ADDRESS = re.compile(r"^DDR: .+? on (\S+) will not be used\b")
_DDR_WARNING_VIP = "pfb3583vip"
# issue #3694: the select that replaced the two DoH-on-443 checkboxes
_DOH_443_SELECT = "pfb_dns_ddr_doh_443_interfaces"
# issue #3694: DDR needs a DNS Name, and no certificate of a box carries this one as a dNSName SAN.
_DDR_WARNING_NAME = "dns.pfb3694.example"
# Everything the warning tests set, and what the page's first load seeds beside it on a box that was never seeded.
_DDR_WARNING_KEYS = (
    "pfb_dns_name",
    "pfb_dns_interface",
    "pfb_dns_sslcertref",
    "pfb_dns_dot",
    "pfb_dns_dot_port",
    "pfb_dns_dot_interface",
    "pfb_dns_doh",
    "pfb_dns_doh_port",
    "pfb_dns_doh_interface",
    "pfb_dns_doq",
    "pfb_dns_doq_port",
    "pfb_dns_doq_interface",
    "pfb_dns_ddr",
    "pfb_dns_ddr_doh_443_interfaces",
)


class _WarningTexts(HTMLParser):
    """The text of every ``div.alert-warning`` (nested divs included), whitespace collapsed."""

    def __init__(self) -> None:
        super().__init__()
        self.texts: list[str] = []
        self._depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "div":
            return
        if self._depth:
            self._depth += 1
        elif "alert-warning" in (dict(attrs).get("class") or "").split():
            self._depth, self._parts = 1, []

    def handle_endtag(self, tag: str) -> None:
        if tag != "div" or not self._depth:
            return
        self._depth -= 1
        if not self._depth:
            self.texts.append(" ".join("".join(self._parts).split()))

    def handle_data(self, data: str) -> None:
        if self._depth:
            self._parts.append(data)


def _alert_warnings(page_html: str) -> list[str]:
    parser = _WarningTexts()
    parser.feed(page_html)
    return parser.texts


def _control_name(page_html: str, field: str) -> str | None:
    """What names the control ``field`` to assistive technology: its aria-label, else the text of the ``<label for>``
    that points at it; None when neither does."""
    at = page_html.find(f'name="{field}"')
    if at == -1:
        return None
    aria = re.search(r'\baria-label="([^"]*)"', _tag_at(page_html, at))
    if aria:
        return aria.group(1)
    match = re.search(rf'<label\b[^>]*\bfor="{re.escape(field)}"[^>]*>(.*?)</label>', page_html, re.DOTALL)
    return " ".join(re.sub(r"<[^>]+>", " ", match.group(1)).split()) if match else None


def _tag_at(page_html: str, position: int) -> str:
    """The HTML start tag around ``position``, an offset inside it (of its ``name="..."``, say)."""
    return page_html[page_html.rfind("<", 0, position + 1) : page_html.index(">", position) + 1]


def _set_dns(vm: SmokeVM, **leaves: str) -> None:
    """Set pfB-DNS leaves (``pfb_dns_dot="on"``, ...) in one write_config()."""
    _write_config_paths(vm, {helpers.dns_config_path(key): value for key, value in leaves.items()})


def test_pfb_dns_page_renders_the_ddr_section_with_its_toggle_and_the_doh_443_select_after_doq(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issues #3583, #3694: the DDR section follows DoQ and ends the settings, before the form ends.

    Given DNS General renders, Then the DDR section title is there; `pfb_dns_ddr` is a checkbox of value `on`;
    `pfb_dns_ddr_doh_443_interfaces[]` is a multiple select labelled `Advertise DoH on Port 443`; the DoQ interface
    list, the DDR section title, the checkbox, the select and the form's end follow one another in the markup; and
    the two per-family checkboxes the select replaced are gone.
    """
    resp = webui.get(_PFB_DNS_PAGE)
    result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings", _DDR_TITLE))
    assert result.ok, f"pfB-DNS DDR render oracle failed: {result.detail}"
    html = resp.text
    marks = {
        "DoQ interface list": html.find('name="pfb_dns_doq_interface'),
        "DDR section title": html.find(_DDR_TITLE),
        "DDR checkbox": html.find('name="pfb_dns_ddr"'),
        "DoH on port 443 select": html.find(f'name="{_DOH_443_SELECT}'),
        "form end": html.find("</form>", html.find(f'name="{_DOH_443_SELECT}')),
    }
    assert -1 not in marks.values(), f"something between DoQ and the form's end is missing: {marks}"
    assert list(marks.values()) == sorted(marks.values()), f"expected the order of these markers, got {marks}"
    tag = _tag_at(html, marks["DDR checkbox"])
    assert re.search(r"""\btype=["']?checkbox\b""", tag) and re.search(r"""\bvalue=["']?on\b""", tag), (
        f"pfb_dns_ddr must be a checkbox of value on, got {tag}"
    )
    select = _tag_at(html, marks["DoH on port 443 select"])
    assert select.startswith("<select") and "multiple" in select, (
        f"the 443 control must be a multi-select, got {select}"
    )
    visible = " ".join(re.sub(r"<[^>]+>", " ", html[marks["DDR checkbox"] : marks["form end"]]).split())
    assert "Advertise DoH on Port 443" in visible, (
        f"the select lacks its label 'Advertise DoH on Port 443'; the text after the DDR checkbox: {visible[:200]!r}"
    )
    for gone in ('name="pfb_dns_ddr_doh_443"', 'name="pfb_dns_ddr_doh_443_6"'):
        assert gone not in html, f"the page still carries the retired checkbox {gone}"


def test_pfb_dns_page_names_the_ddr_controls_by_their_visible_labels(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issues #3583, #3694: assistive technology reads `DDR` and `Advertise DoH on Port 443` for the two controls.

    pfSense's Form_Group prints the visible label as `<label class="col-sm-2 control-label">` with no `for`, so the
    control must carry the name itself (an `aria-label`, as the interface lists do, issue #3517) or be pointed at.
    """
    resp = webui.get(_PFB_DNS_PAGE)
    result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings", _DDR_TITLE))
    assert result.ok, f"pfB-DNS DDR render oracle failed: {result.detail}"
    for control, label in (("pfb_dns_ddr", "DDR"), (f"{_DOH_443_SELECT}[]", "Advertise DoH on Port 443")):
        named = _control_name(resp.text, control)
        assert named == label, f"{control}: expected its accessible name {label!r}, got {named!r}"


@pytest.mark.ui_e2e
def test_pfb_dns_page_offers_the_doh_interfaces_but_not_localhost_under_advertise_doh_on_port_443(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3694: the select lists the stored DoH interfaces without Localhost, and shows the stored choice selected.

    Given the stored DoH interface list `lo0,lan` and the stored choice `lan`,
    Then the select offers `lan` and not `lo0`, and `lan` is selected;
    When the stored choice is emptied, Then `lan` is still offered and nothing is selected.
    """
    vm = smoke_vm
    keys = ("pfb_dns_interface", "pfb_dns_doh_interface", _DOH_443_SELECT)
    priors = _read_config_paths(vm, [helpers.dns_config_path(key) for key in keys])
    try:
        # A stored plain interface list keeps the page's first load from seeding (rewriting) other settings.
        _set_dns(vm, pfb_dns_interface="lo0", pfb_dns_doh_interface="lo0,lan", **{_DOH_443_SELECT: "lan"})
        for stored, selected in (("lan", ["lan"]), ("", [])):
            _set_dns(vm, **{_DOH_443_SELECT: stored})
            resp = webui.get(_PFB_DNS_PAGE)
            result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings",))
            assert result.ok, f"pfB-DNS render oracle failed with the choice {stored!r}: {result.detail}"
            match = re.search(
                rf'<select\b[^>]*\bname="{_DOH_443_SELECT}\[\]"[^>]*>(.*?)</select>', resp.text, re.DOTALL
            )
            assert match, f"the page has no {_DOH_443_SELECT}[] select"
            options = re.findall(r"<option\b([^>]*)>", match.group(1))
            values = re.findall(r'\bvalue="([^"]*)"', " ".join(options))
            assert values == ["lan"], f"choice {stored!r}: expected the DoH interfaces without Localhost, got {values}"
            chosen = [
                value
                for attrs in options
                for value in re.findall(r'\bvalue="([^"]*)"', attrs)
                if _has_flag(f"<option {attrs}>", "selected")
            ]
            assert chosen == selected, f"choice {stored!r}: expected {selected} selected, got {chosen}"
    finally:
        _restore_config_paths(vm, priors)


def _set_ddr_warning_vip(vm: SmokeVM, present: bool) -> None:
    """Add or remove the IP-alias VIP on lo0 that gives the page a public address to list.

    Config only: the page's interface lists read config.xml (get_configured_vip_list()), so no alias is brought up.
    """
    entry = {
        "mode": "ipalias",
        "interface": "lo0",
        "type": "single",
        "subnet": _DDR_WARNING_ADDRESS,
        "subnet_bits": "32",
        "descr": "pfB-DNS issue 3583",
        "uniqid": _DDR_WARNING_VIP,
    }
    result = helpers.php_eval(
        vm,
        "$keep = array();\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        f"  if (($v['uniqid'] ?? '') !== {helpers._php_str(_DDR_WARNING_VIP)}) {{ $keep[] = $v; }}\n"
        "}\n"
        + (f"$keep[] = {helpers._php_kv_array(entry)};\n" if present else "")
        + "if ($keep) { config_set_path('virtualip/vip', $keep); } else { config_del_path('virtualip/vip'); }\n"
        "write_config('pfBlockerNG smoke: issue 3583 listener VIP');\n"
        "$left = 0;\n"
        "foreach (config_get_path('virtualip/vip', array()) as $v) {\n"
        f"  if (($v['uniqid'] ?? '') === {helpers._php_str(_DDR_WARNING_VIP)}) {{ $left++; }}\n"
        "}\n"
        f"echo $left === {int(present)} ? 'VIP-OK' : 'VIP-BAD:' . $left;",
    )
    assert result.returncode == 0 and "VIP-OK" in result.stdout, (
        f"the issue 3583 VIP (present={present}) did not take: stdout={result.stdout!r} stderr={result.stderr!r}"
    )


def _restore_config_paths(vm: SmokeVM, priors: Mapping[str, str | None]) -> None:
    """Put the leaves back exactly (absent stays absent), then read them again: a restore that did not take fails."""
    _write_config_paths(vm, priors)
    now = _read_config_paths(vm, list(priors))
    assert now == dict(priors), f"the restore did not take: expected {dict(priors)}, got {now}"


# The Resolver-address leaves DNS General's whole-form save rewrites from whatever the form shows.
RESOLVER_ADDRESS_KEYS = tuple(
    f"{helpers.CFG_GLOBAL}/{key}"
    for key in (
        "pfb_dns_listen_vip",
        "pfb_dns_listen_vip_only",
        "pfb_dns_listen_vip4",
        "pfb_dns_listen_vip6",
        "pfb_dns_listen_interface",
    )
)


@contextmanager
def _resolver_address_keys_restored(vm: SmokeVM) -> Iterator[None]:
    """Put the five Resolver-address keys back (absent stays absent) after a test saves DNS General."""
    priors = _read_config_paths(vm, list(RESOLVER_ADDRESS_KEYS))
    try:
        yield
    finally:
        _restore_config_paths(vm, priors)


def _offered_certificate(html: str) -> str:
    """The first certificate DNS General's SSL/TLS Certificate select offers after None, or "" when it offers none."""
    select = re.search(r'<select\b[^>]*\bname="pfb_dns_sslcertref"[^>]*>(.*?)</select>', html, re.DOTALL)
    option = re.search(r'<option\b[^>]*\bvalue="([^"]+)"', select.group(1)) if select else None
    return option.group(1) if option else ""


@contextmanager
def _ddr_on_with_a_certificate_and_a_public_vip(vm: SmokeVM, webui: WebUI) -> Iterator[None]:
    """DDR on with a DNS Name, a certificate selected, DoT, DoH and DoQ off on the interface list All, and a lo0
    IP-alias VIP at the public address. A box's own certificates carry no iPAddress SAN for it, so a transport turned
    on warns.

    Every leaf touched and the VIP are put back on the way out.
    """
    paths = [helpers.dns_config_path(key) for key in _DDR_WARNING_KEYS]
    priors = _read_config_paths(vm, paths)
    try:
        # An unseeded box is seeded by this first load (the keys above, restored below); the first certificate the
        # select offers after None is the one used.
        cert = _offered_certificate(webui.get(_PFB_DNS_PAGE).text)
        assert cert, (
            "the pfB-DNS form offers no certificate (this box has none with a private key): criterion 8 needs one"
        )
        _set_dns(
            vm,
            pfb_dns_interface="lo0",
            pfb_dns_sslcertref=cert,
            pfb_dns_dot="",
            pfb_dns_dot_port="853",
            pfb_dns_dot_interface="all",
            pfb_dns_doh="",
            pfb_dns_doh_port="4443",
            pfb_dns_doh_interface="all",
            pfb_dns_doq="",
            pfb_dns_doq_port="853",
            pfb_dns_doq_interface="all",
            pfb_dns_ddr="on",
            pfb_dns_ddr_doh_443_interfaces="",
            pfb_dns_name=_DDR_WARNING_NAME,
        )
        _set_ddr_warning_vip(vm, True)
        yield
    finally:
        try:
            _set_ddr_warning_vip(vm, False)
        finally:
            _restore_config_paths(vm, priors)


def _warned_address(text: str) -> str:
    match = _DDR_WARNED_ADDRESS.match(text)
    assert match, f"a DDR warning does not read 'DDR: <transports> on <address> will not be used ...': {text!r}"
    return match.group(1)


def _assert_ddr_warnings(webui: WebUI, when: str, *, naming_the_vip: int) -> set[str]:
    """Load DNS General and expect `naming_the_vip` alert-warnings starting `DDR: ` that name the public VIP.

    Only the VIP's warnings are counted, so another public address on the box (a pool VM's WAN, LAN or SLIRP address)
    cannot fail the count. The addresses the other `DDR: ` warnings are about are returned: a text names the
    transports too, so only the addresses compare across states. With `naming_the_vip` 0 the page must carry no
    `DDR: ` warning at all: a state with nothing to check (toggle off, the only listener excluded) warns for no address.
    """
    resp = webui.get(_PFB_DNS_PAGE)
    result = evaluate_render(_PFB_DNS_PAGE, resp.status_code, resp.text, ("pfB-DNS Settings",))
    assert result.ok, f"pfB-DNS render oracle failed ({when}): {result.detail}"
    warnings = _alert_warnings(resp.text)
    ddr = [text for text in warnings if text.startswith("DDR: ")]
    named = [text for text in ddr if _warned_address(text) == _DDR_WARNING_ADDRESS]
    others = {_warned_address(text) for text in ddr} - {_DDR_WARNING_ADDRESS}
    assert len(named) == naming_the_vip, (
        f"{when}: expected {naming_the_vip} alert-warning(s) starting 'DDR: ' and naming {_DDR_WARNING_ADDRESS}, "
        f"got {named}; every alert-warning: {warnings}"
    )
    assert naming_the_vip or not others, (
        f"{when}: expected no alert-warning starting 'DDR: ' at all, got {ddr}; every alert-warning: {warnings}"
    )
    return others


@pytest.mark.ui_e2e
def test_pfb_dns_page_warns_about_a_public_dot_address_the_certificate_lacks_only_while_ddr_is_on(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3583, criterion 8: DDR on, a certificate selected and DoT on All warn about a public VIP; off does not.

    Given a certificate the form offers, DoT on with the interface list All and a lo0 IP-alias VIP at 192.88.99.1,
    When the page loads with DDR on, Then exactly one div.alert-warning starts with `DDR: ` and names that address;
    When only the DDR toggle is turned off and the page loads again, Then no `DDR: ` warning is left.
    """
    with _ddr_on_with_a_certificate_and_a_public_vip(smoke_vm, webui):
        _set_dns(smoke_vm, pfb_dns_dot="on")
        _assert_ddr_warnings(webui, "DDR on, DoT on All", naming_the_vip=1)
        _set_dns(smoke_vm, pfb_dns_ddr="")
        _assert_ddr_warnings(webui, "DDR off (only the toggle changed)", naming_the_vip=0)


def _dns_name_warning(name: str) -> str:
    return (
        f"DNS Name: the selected SSL/TLS Certificate has no DNS name SAN for {name}; "
        "clients that connect by that name will not accept it."
    )


@pytest.mark.ui_e2e
def test_pfb_dns_page_shows_no_ddr_warning_without_a_name_and_warns_when_the_certificate_lacks_the_name(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #3694: DDR on with no DNS Name says nothing (and names no address); a name no certificate SAN covers warns.

    Given DDR on, DoT on All, a certificate the form offers and a public lo0 VIP,
    When the DNS Name is empty, Then no `DDR: ` warning is shown and no notice says that DDR answers nothing;
    When a name the box's certificates do not carry is stored, Then the warning about the missing dNSName SAN names it,
      and the address warning is back;
    When only DDR is turned off, Then the dNSName warning stays (the name is also what pfB-DNS answers) and no `DDR: `
      warning is left.
    """
    with _ddr_on_with_a_certificate_and_a_public_vip(smoke_vm, webui):
        _set_dns(smoke_vm, pfb_dns_dot="on", pfb_dns_name="")
        warnings = _alert_warnings(webui.get(_PFB_DNS_PAGE).text)
        assert not [text for text in warnings if text.startswith("DDR: ")], (
            f"DDR on, no name: no DDR warning may show: {warnings}"
        )

        _set_dns(smoke_vm, pfb_dns_name=_DDR_WARNING_NAME)
        warnings = _alert_warnings(webui.get(_PFB_DNS_PAGE).text)
        assert _dns_name_warning(_DDR_WARNING_NAME) in warnings, f"a name the certificate lacks: {warnings}"
        assert any(text.startswith("DDR: DoT on ") for text in warnings), f"the address warning is back: {warnings}"

        _set_dns(smoke_vm, pfb_dns_ddr="")
        warnings = _alert_warnings(webui.get(_PFB_DNS_PAGE).text)
        assert _dns_name_warning(_DDR_WARNING_NAME) in warnings, f"DDR off, the name still warns: {warnings}"
        assert not [text for text in warnings if text.startswith("DDR: ")], f"DDR off: {warnings}"


@pytest.mark.ui_e2e
def test_pfb_dns_page_leaves_the_doh_listener_unchecked_while_its_interface_is_advertised_on_443_but_still_checks_dot(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issues #3583, #3694, criterion 8 (revised): DoH advertised on port 443 for an interface is served through a
    reverse proxy, whose certificate the page cannot see, so the DoH listener is not checked there; DoT and DoQ are.

    Given DDR on, a certificate, a lo0 IP-alias VIP at 192.88.99.1 and DoH on All as the only transport (nothing
      advertised on port 443),
    Then exactly one `DDR: ` warning names the address (the DoH listener is checked);
    When All is advertised for DoH on port 443, Then no `DDR: ` warning is left;
    When DoT is also turned on All, Then the warning is back (DoT is still checked) and the other public addresses the
    `DDR: ` warnings are about are the same as when DoH was the checked listener (the texts differ in the transport).
    """
    with _ddr_on_with_a_certificate_and_a_public_vip(smoke_vm, webui):
        _set_dns(smoke_vm, pfb_dns_doh="on")
        others = _assert_ddr_warnings(webui, "DoH on All, nothing advertised on 443", naming_the_vip=1)
        _set_dns(smoke_vm, pfb_dns_ddr_doh_443_interfaces="all")
        _assert_ddr_warnings(webui, "DoH on All, All advertised on 443", naming_the_vip=0)
        _set_dns(smoke_vm, pfb_dns_dot="on")
        again = _assert_ddr_warnings(webui, "All advertised on 443, DoT also on All", naming_the_vip=1)
        assert again == others, (
            f"DoH and DoT list the same addresses (All): the other public addresses warned about must not change "
            f"when DoT replaces DoH as the checked listener; before {sorted(others)}, after {sorted(again)}"
        )


# issue #1907: dnsbl/pfb_py_reply and
# ip/suppression (IP page) flipped their registry default to 'on' -- the checkbox must
# render CHECKED with no stored config, and still render UNCHECKED for a present Off token
# for both canonical empty and legacy ``off`` storage. pfb_py_reply (still the
# DNSBL-section key, read by both DNS modes) is edited on DNS General, not the DNSBL page.
_ISSUE1907_TOGGLE_PAGES = (
    (
        "/pfblockerng/pfblockerng_dns_general.php",
        "DNS Reply Logging",
        (("pfb_py_reply", "installedpackages/pfblockerngdnsblsettings/config/0/pfb_py_reply"),),
    ),
)
_ISSUE1907_IP_SUPPRESSION_PATH = "installedpackages/pfblockerngipsettings/config/0/suppression"


def _config_path_exists(vm: SmokeVM, path: str) -> bool:
    """Return whether a scalar config path exists, distinguishing missing from empty."""
    return (
        helpers._php_read_scalar(vm, "", f"config_get_path({helpers._php_str(path)}, null) === null ? '0' : '1'") == "1"
    )


def _set_scalar_or_absent(vm: SmokeVM, path: str, value: str | None) -> None:
    """Set ``path`` to ``value``, or delete it entirely when ``value`` is None. Used both
    to seed a fixture's state and to restore whatever state preceded it."""
    op = (
        f"config_del_path({helpers._php_str(path)});"
        if value is None
        else f"config_set_path({helpers._php_str(path)}, {helpers._php_str(value)});"
    )
    result = helpers.php_eval(vm, f"{op}\nwrite_config('pfBlockerNG smoke #1907: toggle render check');\necho 'OK';")
    assert result.returncode == 0 and "OK" in result.stdout, (
        f"failed to set {path!r}: stdout={result.stdout!r} stderr={result.stderr!r}"
    )


@pytest.mark.parametrize(("page", "marker", "toggles"), _ISSUE1907_TOGGLE_PAGES, ids=["dns-general-page"])
def test_dnsbl_python_gated_toggles_render_checked_when_absent(
    smoke_vm: SmokeVM,
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,
    page: str,
    marker: str,
    toggles: tuple[tuple[str, str], ...],
) -> None:
    """issue #1907: pfb_py_reply renders CHECKED with no stored config --
    the registry default flipped to 'on', matching the page's REMOVED
    ``isset(...) ? ... : 'on'`` fallback (PfbConfig::read() now owns the default).
    pfb_py_reply is checked the same way on DNS General, where it now lives.
    """
    vm = smoke_vm
    priors = {path: helpers.config_get(vm, path) if _config_path_exists(vm, path) else None for _name, path in toggles}
    for _name, path in toggles:
        _set_scalar_or_absent(vm, path, None)
    try:
        resp = webui.get(page)
        result = evaluate_render(page, resp.status_code, resp.text, (marker,))
        assert result.ok, f"{page} render oracle failed: {result.detail}"
        fields = scrape_form_fields(resp.text)
        for name, _path in toggles:
            assert fields.get(name) == "on", (
                f"{name} must render CHECKED with no stored config (issue #1907 default-on), got {fields.get(name)!r}"
            )
    finally:
        for _name, path in toggles:
            _set_scalar_or_absent(vm, path, priors[path])


@pytest.mark.parametrize(("page", "marker", "toggles"), _ISSUE1907_TOGGLE_PAGES, ids=["dns-general-page"])
def test_dnsbl_python_gated_toggles_render_unchecked_when_stored_off(
    smoke_vm: SmokeVM,
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,
    page: str,
    marker: str,
    toggles: tuple[tuple[str, str], ...],
) -> None:
    """Legacy ``off`` and canonical empty Off tokens both render unchecked."""
    vm = smoke_vm
    priors = {path: helpers.config_get(vm, path) if _config_path_exists(vm, path) else None for _name, path in toggles}
    try:
        for stored in ("off", ""):
            for _name, path in toggles:
                _set_scalar_or_absent(vm, path, stored)
            resp = webui.get(page)
            result = evaluate_render(page, resp.status_code, resp.text, (marker,))
            assert result.ok, f"{page} render oracle failed for {stored!r}: {result.detail}"
            fields = scrape_form_fields(resp.text)
            for name, _path in toggles:
                assert name not in fields, (
                    f"{name} must render UNCHECKED when stored {stored!r}, got checked with value {fields.get(name)!r}"
                )
    finally:
        for _name, path in toggles:
            _set_scalar_or_absent(vm, path, priors[path])


def test_ip_suppression_renders_checked_when_absent(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """issue #1907: IP page suppression renders CHECKED with no stored config -- the
    registry default flipped to 'on', matching the page's REMOVED
    ``isset(...) ? ... : 'on'`` fallback."""
    vm = smoke_vm
    path = _ISSUE1907_IP_SUPPRESSION_PATH
    prior = helpers.config_get(vm, path) if _config_path_exists(vm, path) else None
    _set_scalar_or_absent(vm, path, None)
    try:
        resp = webui.get(_IP_PAGE)
        result = evaluate_render(_IP_PAGE, resp.status_code, resp.text, ("IP Configuration",))
        assert result.ok, f"IP render oracle failed: {result.detail}"
        fields = scrape_form_fields(resp.text)
        assert fields.get("suppression") == "on", (
            f"suppression must render CHECKED with no stored config (issue #1907 default-on), "
            f"got {fields.get('suppression')!r}"
        )
    finally:
        _set_scalar_or_absent(vm, path, prior)


def test_ip_suppression_renders_unchecked_for_empty_and_legacy_off(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Canonical empty and legacy ``off`` suppression tokens render unchecked."""
    vm = smoke_vm
    path = _ISSUE1907_IP_SUPPRESSION_PATH
    prior = helpers.config_get(vm, path) if _config_path_exists(vm, path) else None
    try:
        for stored in ("", "off"):
            _set_scalar_or_absent(vm, path, stored)
            resp = webui.get(_IP_PAGE)
            result = evaluate_render(_IP_PAGE, resp.status_code, resp.text, ("IP Configuration",))
            assert result.ok, f"IP render oracle failed for {stored!r}: {result.detail}"
            fields = scrape_form_fields(resp.text)
            assert "suppression" not in fields, (
                f"suppression must render UNCHECKED when stored {stored!r}, "
                f"got checked with value {fields.get('suppression')!r}"
            )
    finally:
        _set_scalar_or_absent(vm, path, prior)


def test_ip_suppression_stays_checked_on_validation_error_rerender(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The validation-error re-render swaps ``$pconfig`` for raw ``$_POST`` strings, so
    the checked-state expression must accept both the enum and the POST string 'on' —
    an enabled box must stay checked through a failed save."""
    resp = webui.post(
        _IP_PAGE,
        {"save": "Save", "ip_placeholder": "not-an-ip", "suppression": "on"},
    )
    assert "Placeholder IP" in resp.text, (
        "expected the Placeholder-IP validation error to fire (the error re-render under test)"
    )
    fields = scrape_form_fields(resp.text)
    assert fields.get("suppression") == "on", (
        f"suppression must stay CHECKED on the validation-error re-render "
        f"(raw POST 'on' in $pconfig), got {fields.get('suppression')!r}"
    )


_CATEGORY_IPV4_PAGE = "/pfblockerng/pfblockerng_category.php?type=ipv4"
_CATEGORY_DNSBL_PAGE = "/pfblockerng/pfblockerng_category.php?type=dnsbl"
_CATEGORY_GEOIP_PAGE = "/pfblockerng/pfblockerng_category.php?type=geoip"


@pytest.mark.parametrize(
    ("path", "expect_reorder_th"),
    (
        pytest.param(_CATEGORY_IPV4_PAGE, True, id="ipv4"),
        pytest.param(_CATEGORY_DNSBL_PAGE, True, id="dnsbl"),
        pytest.param(_CATEGORY_GEOIP_PAGE, False, id="geoip"),
    ),
)
def test_category_page_renders_reorder_wiring(
    path: str, expect_reorder_th: bool, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """The Category page wires the shared anchor-click reorder component (issue #1147).

    Hermetic. GET the page and assert: (1) ``pfb_reorder_init(`` (the component
    call, ADR-63) is present; (2) the ``pfb_drag_enabled`` boolean var (mirrors
    ``system/webgui/roworderdragging``) is emitted -- both unconditional, so
    they render on every gtype including GeoIP; (3) the reorder ``<th>`` column
    is gated ``$gtype != 'geoip'`` (branch coverage: present on ipv4/dnsbl,
    ABSENT on GeoIP); (4) the row ``class="sortable"`` drag marker is gated the
    same way -- GeoIP rows must NOT carry it, so the GeoIP tab offers no reorder
    (issue #1201: reorder disallowed on GeoIP, whose order never persisted).
    """
    resp = webui.get(path)
    assert resp.status_code == 200, f"GET {path} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert "pfb_reorder_init(" in body, f"pfb_reorder_init( wiring call missing on {path}"
    assert "pfb_drag_enabled" in body, f"pfb_drag_enabled boolean var missing on {path}"
    has_reorder_th = "<!----- Reorder -----></th>" in body
    # The <tr> drag marker rendered as ``class="sortable" id="pfb_rN"`` for a
    # reorderable row (anchored to the id so the table's own
    # ``sortable-theme-bootstrap`` class can't false-match).
    sortable_row = 'class="sortable" id="pfb_r' in body
    if expect_reorder_th:
        assert has_reorder_th, f"reorder <th> column missing on {path}"
    else:
        assert not has_reorder_th, f"GeoIP page must NOT render the reorder <th> column, found on {path}"
        # Non-vacuous: GeoIP always renders built-in continent rows -- assert they
        # exist, then that NONE is a sortable (drag-reorderable) row (issue #1201).
        assert 'id="pfb_r' in body, f"GeoIP page rendered no continent rows on {path}"
        assert not sortable_row, f'GeoIP rows must NOT carry class="sortable" (reorder disallowed, issue #1201): {path}'


@pytest.mark.parametrize("gtype", ["ipv4", "ipv6", "dnsbl"])
def test_feed_editor_warns_of_both_tls_settings(
    gtype: str, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """issue #6582: each of the two settings that make a download less safe has a warning icon and a red Warning."""
    path = f"/pfblockerng/pfblockerng_feed_edit.php?type={gtype}"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Override Default Schedule",))
    assert result.ok, f"{path}: feed editor render oracle failed: {result.detail}"
    for name in ("skip_cert", "old_tls"):
        field = resp.text.partition(f'name="{name}"')[2].partition('<div class="form-group')[0]
        for mark in ('<i class="fa-solid fa-triangle-exclamation', 'class="text-danger"', "Warning:"):
            assert mark in field, f"{path}: expected {mark!r} at {name}, actual: {field!r}"


# ADR-63 Phase 4 (issue #1147): the rows of a group can be moved only when its sort is manual, which a new group's is
# not. Dual-marked ui_e2e because it stores a group.
@pytest.mark.ui_e2e
@pytest.mark.parametrize("sort", ["sort", "no-sort"])
def test_group_editor_moves_rows_only_when_the_sort_is_manual(
    sort: str, smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    vm = smoke_vm
    rowid = _free_rowid(vm, CFG_DNSBL)
    group = {"aliasname": "pfbrenderns", "action": "unbound", "sort": sort}
    try:
        seed = helpers.php_eval(
            vm,
            f"config_set_path('{CFG_DNSBL}/{rowid}', {helpers._php_kv_array(group)});\n"
            "write_config('ADR-63 P4 smoke: seed a group');\n"
            "echo 'OK';",
        )
        assert seed.returncode == 0 and "OK" in seed.stdout, f"group not seeded: {seed.stdout!r} {seed.stderr!r}"
        path = f"/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&rowid={rowid}"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Add Source",))
        assert result.ok, f"{path}: group editor render oracle failed: {result.detail}"
        assert ("pfb_reorder_init('#pfb_entries > tbody'" in resp.text) == (sort == "no-sort")
    finally:
        _del_rowid(vm, CFG_DNSBL, rowid)


@pytest.mark.ui_e2e
def test_corrupt_group_actions_render_repairably(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """Bogus and array actions fail closed in Alerts and remain repairable.

    Whole IPv4, DNSBL, and Africa GeoIP config nodes are restored exactly.
    """
    vm = smoke_vm

    def node_present(node: str) -> bool:
        pre = (
            "$missing = new stdClass();\n"
            f"$value = config_get_path({helpers._php_str(node)}, $missing);\n"
            "$present = ($value === $missing) ? '0' : '1';"
        )
        return helpers._php_read_scalar(vm, pre, "$present") == "1"

    def file_size(path: str) -> str | None:
        result = vm.ssh("stat", "-f", "%z", path, timeout=15)
        if result.returncode == 0:
            return result.stdout.strip()
        missing = vm.ssh("test", "!", "-e", path, timeout=15)
        if missing.returncode != 0:
            raise RuntimeError(f"stat failed for existing file {path!r}: {result.stderr!r}")
        return None

    geoip_root = "installedpackages/pfblockerngafrica/config"
    dnsbl_was_present = node_present(CFG_DNSBL)
    ipv4_was_present = node_present(CFG_IPV4)
    geoip_was_present = node_present(geoip_root)
    dnsbl_snap = _snapshot_node(vm, CFG_DNSBL)
    ipv4_snap = _snapshot_node(vm, CFG_IPV4)
    geoip_snap = _snapshot_node(vm, geoip_root)
    feeds_were_present = node_present(helpers.CFG_DNSBL_FEEDS)
    feeds_snap = _snapshot_node(vm, helpers.CFG_DNSBL_FEEDS)
    source_id = "13461346-1346-4346-8346-134613461346"
    dnsbl_rowid = _free_rowid(vm, CFG_DNSBL)
    ipv4_rowid = _free_rowid(vm, CFG_IPV4)
    dnsbl_base = f"{CFG_DNSBL}/{dnsbl_rowid}"
    ipv4_base = f"{CFG_IPV4}/{ipv4_rowid}"
    dnsbl_valid_base = f"{CFG_DNSBL}/{dnsbl_rowid + 1}"
    ipv4_valid_base = f"{CFG_IPV4}/{ipv4_rowid + 1}"

    unified_log = helpers.UNIFIED_LOG
    ip_feed_name = "pfB_RepairActionFeed1346_v4"
    ip_feed = f"/var/db/pfblockerng/core/deny/{ip_feed_name}.txt"
    unified_size = file_size(unified_log)
    feed_size = file_size(ip_feed)

    ip_host = "198.51.100.134"
    ip_eval = f"{ip_host}/32"
    ip_logged_alias = "pfB_RepairActionDeny1346_v4"
    dns_domain = helpers.unique_domain("repair1346")
    dns_corrupt_action = "CorruptDnsAction1346"
    ip_corrupt_action = "PermitBogus"
    geoip_corrupt_action = "GeoipBogus1346"
    fixed_ts = "Jan 01 00:00:00"
    unified_rows = (
        f"Block,{fixed_ts},100,em0,WAN,block,4,6,TCP,"
        f"{ip_host},10.0.0.134,12345,443,in,US,{ip_logged_alias},{ip_eval},"
        f"{ip_feed_name},Unknown,Unknown,Unknown,,,+\n"
        f"DNS-reply,{fixed_ts},cache,,A,30,{dns_domain},127.0.0.1,203.0.113.134,US\n"
    )

    def assert_action_selected(body: str, path: str, field_name: str, expected: str) -> None:
        select = re.search(rf'<select(?=[^>]*name="{re.escape(field_name)}")[^>]*>(.*?)</select>', body, re.DOTALL)
        assert select is not None, f"action select {field_name!r} missing on {path}"
        selected = re.search(
            rf'<option(?=[^>]*value="{re.escape(expected)}")(?=[^>]*selected(?:=|\s|>))[^>]*>', select.group(1)
        )
        assert selected is not None, (
            f"action {field_name!r} did not render selected {expected!r} on {path}: {select.group(0)!r}"
        )

    def assert_disabled_selected(body: str, path: str) -> None:
        assert_action_selected(body, path, "action", "Disabled")

    def summary_action_field(row: str, path: str) -> str:
        action_field = re.search(r'<select(?=[^>]*name="(action-\d+)")[^>]*>', row)
        assert action_field is not None, f"summary action select missing on {path}: {row!r}"
        return action_field.group(1)

    try:
        seed = helpers.php_eval(
            vm,
            # Both groups have the Custom Source, so that only the action keeps the corrupt one out of the choices.
            f"$feeds = config_get_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)}, array());\n"
            f"$feeds[] = array('id' => '{source_id}', 'name' => 'Repair1346', "
            "'text' => base64_encode('repair.example'), 'state' => 'Enabled', 'cron' => 'Weekly');\n"
            f"config_set_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)}, $feeds);\n"
            f"$entries = array(array('kind' => 'feed', 'state' => 'Enabled', 'feed' => '{source_id}', "
            "'action' => 'Deny'));\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_base}/item')}, $entries);\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_valid_base}/item')}, $entries);\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_base}/aliasname')}, 'pfbrepairdns');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_base}/description')}, '');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_base}/action')}, "
            f"array('bogus' => {helpers._php_str(dns_corrupt_action)}));\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_base}/logging')}, 'enabled');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_valid_base}/aliasname')}, 'pfbvaliddns1346');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_valid_base}/description')}, '');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_valid_base}/action')}, 'unbound');\n"
            f"config_set_path({helpers._php_str(f'{dnsbl_valid_base}/logging')}, 'enabled');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_base}/aliasname')}, 'pfbrepairip');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_base}/description')}, '');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_base}/action')}, {helpers._php_str(ip_corrupt_action)});\n"
            f"config_set_path({helpers._php_str(f'{ipv4_base}/aliaslog')}, 'enabled');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_valid_base}/aliasname')}, 'pfbvalidip1346');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_valid_base}/description')}, '');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_valid_base}/action')}, 'Permit_Inbound');\n"
            f"config_set_path({helpers._php_str(f'{ipv4_valid_base}/aliaslog')}, 'enabled');\n"
            f"$geoip = config_get_path({helpers._php_str(f'{geoip_root}/0')}, array());\n"
            "if (!is_array($geoip)) { $geoip = array(); }\n"
            "$geoip += array('countries4' => '', 'countries6' => '', 'aliaslog' => 'enabled', "
            "'autoaddrnot_in' => '', 'autoports_in' => '', 'aliasports_in' => '', 'autoaddr_in' => '', "
            "'autonot_in' => '', 'aliasaddr_in' => '', 'autoproto_in' => 'any', 'agateway_in' => 'default', "
            "'autoaddrnot_out' => '', 'autoports_out' => '', 'aliasports_out' => '', 'autoaddr_out' => '', "
            "'autonot_out' => '', 'aliasaddr_out' => '', 'autoproto_out' => 'any', 'agateway_out' => 'default');\n"
            f"$geoip['action'] = {helpers._php_str(geoip_corrupt_action)};\n"
            f"config_set_path({helpers._php_str(f'{geoip_root}/0')}, $geoip);\n"
            "write_config('pfBlockerNG smoke: seed corrupt action render rows');\n"
            "echo 'OK';",
        )
        assert seed.returncode == 0 and "OK" in seed.stdout, (
            f"failed to seed corrupt action rows: rc={seed.returncode}, stdout={seed.stdout!r}, stderr={seed.stderr!r}"
        )

        open_marker = "__PFB_ACTION_OPEN__"
        close_marker = "__PFB_ACTION_CLOSE__"
        raw_probe = helpers.php_eval(
            vm,
            "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); "
            f"$raw = config_get_path({helpers._php_str(f'{dnsbl_base}/action')}, NULL); "
            "$normalized = pfb_group_action_valid($raw, 'dnsbl') ? $raw : 'Disabled'; "
            f"echo '{open_marker}' . json_encode(array(gettype($raw), "
            f"pfb_group_action_valid($raw, 'dnsbl'), $normalized)) . '{close_marker}';",
        )
        probe_diag = f"stdout={raw_probe.stdout!r}, stderr={raw_probe.stderr!r}"
        assert raw_probe.returncode == 0, f"DNSBL action raw probe failed rc={raw_probe.returncode}: {probe_diag}"
        assert raw_probe.stdout.count(open_marker) == 1 and raw_probe.stdout.count(close_marker) == 1, (
            f"DNSBL action raw probe markers missing or duplicated: {probe_diag}"
        )
        open_idx = raw_probe.stdout.find(open_marker)
        close_idx = raw_probe.stdout.find(close_marker)
        assert 0 <= open_idx < close_idx, f"DNSBL action raw probe markers out of order: {probe_diag}"
        payload = raw_probe.stdout[open_idx + len(open_marker) : close_idx]
        try:
            raw_state = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise AssertionError(f"DNSBL action raw probe returned malformed JSON: {probe_diag}") from exc
        assert raw_state == ["array", False, "Disabled"], (
            f"DNSBL action seed/normalization precondition failed: {probe_diag}"
        )

        helpers.ensure_core_dir(vm, unified_log.rsplit("/", 1)[0], ip_feed.rsplit("/", 1)[0])

        feed_append = subprocess.run(
            vm.ssh_argv("tee", "-a", ip_feed),
            input=f"{ip_eval}\n",
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert feed_append.returncode == 0, (
            f"failed to append alert fixture feed {ip_feed!r}: "
            f"rc={feed_append.returncode}, stderr={feed_append.stderr!r}"
        )
        helpers.reread_lists(vm)

        alerts_path = "/pfblockerng/pfblockerng_alerts.php?view=unified"
        pre = webui.get(alerts_path)
        pre_result = evaluate_render(alerts_path, pre.status_code, pre.text, ("Alert Settings",))
        assert pre_result.ok, f"Alerts precondition render failed: {pre_result.detail}"
        assert ip_host not in pre.text, f"IP alert fixture host {ip_host!r} already rendered before log append"
        assert dns_domain not in pre.text, (
            f"DNSBL alert fixture domain {dns_domain!r} already rendered before log append"
        )

        log_append = subprocess.run(
            vm.ssh_argv("tee", "-a", unified_log),
            input=unified_rows,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert log_append.returncode == 0, (
            f"failed to append unified alert fixtures: rc={log_append.returncode}, stderr={log_append.stderr!r}"
        )

        alerts_resp = webui.get(alerts_path)
        alerts_result = evaluate_render(alerts_path, alerts_resp.status_code, alerts_resp.text, ("Alert Settings",))
        assert alerts_result.ok, f"Alerts corrupt-action render failed: {alerts_result.detail}"
        ip_row = row_containing(alerts_resp.text, ip_host)
        assert row_containing(alerts_resp.text, dns_domain), "the DNS Reply row is missing"
        choices = re.search(r"var source_choices = (\{.*\});", alerts_resp.text)
        assert choices is not None, "the page has no choices of Custom Lists"
        assert "pfB_pfbvalidip1346_v4" in ip_row, "valid Permit IP alias missing from seeded alert row"
        offered = json.loads(choices.group(1))["Deny"]
        assert "DNSBL_pfbvaliddns1346:Repair1346" in offered, f"the valid DNSBL group is not offered: {offered}"
        assert "pfB_pfbrepairip_v4" not in alerts_resp.text, "PermitBogus IP row entered Alerts permit options"
        assert "DNSBL_pfbrepairdns" not in alerts_resp.text, "array DNSBL row entered Alerts custom-list options"

        summary_cases = (
            (
                "ipv4",
                "pfbrepairip",
                ip_corrupt_action,
                "pfbvalidip1346",
                "Permit_Inbound",
            ),
            (
                "dnsbl",
                "pfbrepairdns",
                dns_corrupt_action,
                "pfbvaliddns1346",
                "unbound",
            ),
        )
        effective_rowids: dict[str, int] = {}
        for gtype, bad_alias, corrupt_action, valid_alias, valid_action in summary_cases:
            path = f"/pfblockerng/pfblockerng_category.php?type={gtype}"
            resp = webui.get(path)
            result = evaluate_render(path, resp.status_code, resp.text, ("Summary",))
            assert result.ok, f"Category {gtype} corrupt-action summary render failed: {result.detail}"
            invalid_row = row_containing(resp.text, bad_alias)
            invalid_action_field = summary_action_field(invalid_row, path)
            assert_action_selected(invalid_row, path, invalid_action_field, "Disabled")
            effective_rowids[gtype] = int(invalid_action_field.removeprefix("action-"))
            assert corrupt_action not in resp.text, f"invalid persisted action leaked into summary form on {path}"
            valid_row = row_containing(resp.text, valid_alias)
            assert_action_selected(valid_row, path, summary_action_field(valid_row, path), valid_action)

        path = "/pfblockerng/pfblockerng_Africa.php"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Continent - Africa",))
        assert result.ok, f"Generated GeoIP corrupt-action render failed: {result.detail}"
        assert geoip_corrupt_action not in resp.text, f"invalid persisted GeoIP action leaked into form on {path}"
        assert_disabled_selected(resp.text, path)

        path = f"/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&rowid={effective_rowids['dnsbl']}"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Add Source",))
        assert result.ok, f"Category Edit DNSBL corrupt-action render failed: {result.detail}"
        assert_disabled_selected(resp.text, path)

        path = f"/pfblockerng/pfblockerng_category_edit.php?type=ipv4&rowid={effective_rowids['ipv4']}"
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Add Source",))
        assert result.ok, f"Category Edit IPv4 corrupt-action render failed: {result.detail}"
        assert "PermitBogus" not in resp.text, f"invalid persisted action leaked into repair form on {path}"
        assert_disabled_selected(resp.text, path)
    finally:
        ipv4_restore = (
            f"config_set_path({helpers._php_str(CFG_IPV4)}, unserialize(base64_decode({helpers._php_str(ipv4_snap)})));"
            if ipv4_was_present
            else f"config_del_path({helpers._php_str(CFG_IPV4)});"
        )
        dnsbl_restore = (
            f"config_set_path({helpers._php_str(CFG_DNSBL)}, "
            f"unserialize(base64_decode({helpers._php_str(dnsbl_snap)})));"
            if dnsbl_was_present
            else f"config_del_path({helpers._php_str(CFG_DNSBL)});"
        )
        feeds_restore = (
            f"config_set_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)}, "
            f"unserialize(base64_decode({helpers._php_str(feeds_snap)})));"
            if feeds_were_present
            else f"config_del_path({helpers._php_str(helpers.CFG_DNSBL_FEEDS)});"
        )
        geoip_restore = (
            f"config_set_path({helpers._php_str(geoip_root)}, "
            f"unserialize(base64_decode({helpers._php_str(geoip_snap)})));"
            if geoip_was_present
            else f"config_del_path({helpers._php_str(geoip_root)});"
        )
        restore_errors: list[str] = []
        config_fixtures = (
            ("IPv4", CFG_IPV4, ipv4_was_present, ipv4_snap, ipv4_restore),
            ("DNSBL", CFG_DNSBL, dnsbl_was_present, dnsbl_snap, dnsbl_restore),
            ("DNSBL feeds", helpers.CFG_DNSBL_FEEDS, feeds_were_present, feeds_snap, feeds_restore),
            ("GeoIP", geoip_root, geoip_was_present, geoip_snap, geoip_restore),
        )
        for label, _node, _was_present, _snap, restore in config_fixtures:
            try:
                config_restore = helpers.php_eval(
                    vm,
                    f"{restore}\n"
                    f"write_config('pfBlockerNG smoke: restore corrupt-action {label} fixture');\n"
                    "echo 'OK';",
                )
            except Exception as exc:  # noqa: BLE001 -- cleanup must attempt every independent restore
                restore_errors.append(f"{label} config: restore command failed: {exc!r}")
                continue
            if config_restore.returncode != 0 or "OK" not in config_restore.stdout:
                restore_errors.append(
                    f"{label} config: rc={config_restore.returncode}, "
                    f"stdout={config_restore.stdout!r}, stderr={config_restore.stderr!r}"
                )

        file_fixtures = ((unified_log, unified_size), (ip_feed, feed_size))
        for file_path, original_size in file_fixtures:
            argv = (
                vm.ssh_argv("/bin/rm", "-f", file_path)
                if original_size is None
                else vm.ssh_argv("/usr/bin/truncate", "-s", original_size, file_path)
            )
            try:
                restored = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                restore_errors.append(f"{file_path}: restore command failed: {exc!r}")
                continue
            if restored.returncode != 0:
                restore_errors.append(f"{file_path}: rc={restored.returncode}, stderr={restored.stderr!r}")

        for label, node, was_present, snap, _restore in config_fixtures:
            try:
                present = node_present(node)
                if present != was_present:
                    restore_errors.append(f"{label} config: presence mismatch (expected {was_present}, got {present})")
                elif was_present and _snapshot_node(vm, node) != snap:
                    restore_errors.append(f"{label} config: restored snapshot was not exact")
            except Exception as exc:  # noqa: BLE001 -- cleanup must verify every independent restore
                restore_errors.append(f"{label} config: verification failed: {exc!r}")

        for file_path, original_size in file_fixtures:
            try:
                restored_size = file_size(file_path)
                if restored_size != original_size:
                    restore_errors.append(
                        f"{file_path}: size/presence mismatch (expected {original_size!r}, got {restored_size!r})"
                    )
            except Exception as exc:  # noqa: BLE001 -- cleanup must verify every independent restore
                restore_errors.append(f"{file_path}: verification failed: {exc!r}")

        assert not restore_errors, f"corrupt-action fixture restore failed: {restore_errors}"


def test_group_action_validator_is_strict_on_appliance(smoke_vm: SmokeVM, webui: WebUI) -> None:  # noqa: ARG001
    """Issue #1346: shipped validator rejects cross-group and non-string actions."""
    result = helpers.php_eval(
        smoke_vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); "
        "$rows = array("
        "array('Deny_Both', 'ipv4', true), "
        "array('unbound', 'dnsbl', true), "
        "array('unbound', 'ipv4', false), "
        "array('Deny_Both', 'dnsbl', false), "
        "array(array('Deny_Both'), 'ipv4', false), "
        "array(0, 'dnsbl', false)); "
        "foreach ($rows as $row) { if (pfb_group_action_valid($row[0], $row[1]) !== $row[2]) { exit(9); } } "
        "echo 'OK';",
    )
    assert result.returncode == 0 and "OK" in result.stdout, (
        f"group-action validator matrix failed: rc={result.returncode} out={result.stdout!r} err={result.stderr!r}"
    )


# The welcome step carries the second copy of the Support logo (issue #2863); it is the
# first <step> in pfblockerng_wizard.xml, so stepid=0.
_WIZARD_WELCOME_STEP = "/wizard.php?xml=pfblockerng_wizard.xml&stepid=0"


def test_wizard_welcome_step_renders_the_fluid_support_logo(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The wizard's Support logo renders responsively and unclipped (issue #2863).

    The viewBox must frame the shield and the column must be fluid, as shipped.
    """
    resp = webui.get(_WIZARD_WELCOME_STEP)
    # The step's own <title>, not a generic marker: this PR makes the wizard logo markup
    # identical to the General page's, so a stepid mishandling that served General
    # instead would satisfy every other assertion here.
    result = evaluate_render(_WIZARD_WELCOME_STEP, resp.status_code, resp.text, ("pfBlockerNG Setup",))
    assert result.ok, f"wizard welcome step render oracle failed: {result.detail}"
    body = resp.text
    assert 'viewBox="0 0 256 256"' in body, "wizard logo is not the shield viewBox"
    assert 'viewBox="128 172 384 384"' not in body, "wizard logo still uses the retired circle viewBox"
    assert "col-sm-3" in body, "wizard logo column is not the fluid Bootstrap column"
    assert "width: 25%; height: 170px; float: right;" not in body, (
        "wizard logo still uses the fixed float column that overflows narrow viewports"
    )
    assert "enable-background" not in body, "wizard logo still carries the retired enable-background"


# Core's wizard.php renders one step per GET, by a stepid from 0. PAGE_TABLE has only the first step.
@pytest.mark.parametrize(
    ("stepid", "title", "shows"),
    [(1, "Networks", "Your Networks"), (2, "Feeds", "Spamhaus DROP"), (3, "pfBlockerNG Finalize", "Finish")],
)
def test_a_later_step_of_the_wizard_renders(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard, stepid: int, title: str, shows: str
) -> None:
    path = f"/wizard.php?xml=pfblockerng_wizard.xml&stepid={stepid}"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, (title,))
    assert result.ok, f"{path}: {result.detail}"
    assert re.search(rf"<h2[^>]*>\s*{title}\s*<", resp.text), f"{path} has another title"
    assert shows in resp.text


def test_general_wizard_disable_get_is_state_free(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Issue #1651: a plain GET of ?wizard=disable writes NO config and still renders General.

    Scenario: forged cross-site request against the wizard-disable action.
    Given:   an authenticated session (the webui fixture already dismissed the wizard
             through the csrf-protected wizard POST, so General renders directly)
    When:    general.php is GET with ?wizard=disable -- the request an attacker page can
             forge, since csrf-magic attaches no token to a GET
    Then:    /conf/config.xml is BYTE-identical before and after (the old handler called
             write_config on every such GET, bumping <revision> even with the flag already
             'on'), and the response still renders the General settings page cleanly

    The raw sha256 (not helpers.pfb_config_digest) is deliberate: the digest helper
    strips the volatile <revision> block, which is exactly where a same-value
    write_config shows up -- stripping it would blind this assertion.
    """
    before = smoke_vm.ssh("sha256", "-q", "/conf/config.xml")
    assert before.returncode == 0 and before.stdout, (
        f"config digest (before) failed: rc={before.returncode} stderr={before.stderr!r}"
    )

    path = _GENERAL_PAGE + "?wizard=disable"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"?wizard=disable render oracle failed: {result.detail}"

    after = smoke_vm.ssh("sha256", "-q", "/conf/config.xml")
    assert after.returncode == 0 and after.stdout, (
        f"config digest (after) failed: rc={after.returncode} stderr={after.stderr!r}"
    )
    assert before.stdout == after.stdout, (
        "a plain GET of ?wizard=disable must not write config (issue #1651): "
        f"config.xml changed {before.stdout.strip()!r} -> {after.stdout.strip()!r}"
    )


# threats.php's NEGATIVE branches: each malformed/absent param print_info_box()es
# a specific message and exit()s BEFORE the lookup-page chrome, with no lookup named in "$pgtitle". These
# pair with the positive threats_{domain,host,port} entries above (CLAUDE.md
# branch coverage: prove the validators REJECT, not only that valid input renders).
THREATS_PAGE = "/pfblockerng/pfblockerng_threats.php"
# (id, query, expected info-box message) -- messages verified verbatim against
# pfblockerng_threats.php (is_ipaddr / is_port guards + the no-param else).
THREATS_REJECTS: tuple[tuple[str, str, str], ...] = (
    ("invalid_host", "host=not-an-ip", "Invalid IP Address, cannot proceed!"),
    ("invalid_port", "port=99999", "Invalid Port cannot proceed!"),
    ("invalid_domain", "domain=host%20.example.com", "Invalid Domain name, cannot proceed!"),
    ("no_request", "", "No Requests found, cannot proceed!"),
)
# The lookup-page chrome titles ("Threat <title> Lookup") that MUST be absent on a
# reject (the handler names no lookup in $pgtitle and exit()s below the head).
_THREATS_LOOKUP_TITLES = ("Threat Domain Lookup", "Threat Source IP Lookup", "Threat Port Lookup")


@pytest.mark.parametrize(("name", "query", "message"), THREATS_REJECTS, ids=[r[0] for r in THREATS_REJECTS])
def test_threats_rejects_malformed_lookup(name: str, query: str, message: str, webui: WebUI) -> None:
    """A malformed/absent threats lookup renders its info-box, NOT the lookup page.

    HTTP 200 (the page still renders its header, above the message) with the exact
    info-box message present and the "Threat ... Lookup"
    chrome absent -- proving the validator rejected and exit()ed rather than
    rendering the lookup view. The before-state (a valid param DOES render that
    chrome) is the positive threats_{domain,host,port} entries in PAGE_TABLE.
    """
    path = f"{THREATS_PAGE}?{query}" if query else THREATS_PAGE
    resp = webui.get(path)
    assert resp.status_code == 200, f"{name}: GET {path} -> HTTP {resp.status_code} (expected 200)"
    body = resp.text
    assert message in body, f"{name}: expected info-box {message!r} not present in {path} body"
    present = [title for title in _THREATS_LOOKUP_TITLES if title in body]
    assert not present, f"{name}: reject path unexpectedly rendered lookup chrome {present}"


@pytest.mark.parametrize(
    ("query", "title"),
    (("host=203.0.113.5", "Threat Source IP Lookup"), ("port=8443", "Threat Port Lookup")),
    ids=["host", "port"],
)
def test_threats_lookup_has_its_title_and_breadcrumb(query: str, title: str, webui: WebUI) -> None:
    """Issue #6388: pfSense prints the browser title and the breadcrumb of a lookup, each with the lookup's name."""
    resp = webui.get(f"{THREATS_PAGE}?{query}")
    assert resp.status_code == 200, f"GET {THREATS_PAGE}?{query} -> HTTP {resp.status_code} (expected 200)"
    browser_title = re.search(r"<title>(.*?)</title>", resp.text, re.DOTALL)
    assert browser_title is not None and title in browser_title.group(1), f"the browser title is {browser_title}"
    breadcrumb = re.search(r'<ol class="breadcrumb">(.*?)</ol>', resp.text, re.DOTALL)
    assert breadcrumb is not None and title in breadcrumb.group(1), f"the breadcrumb is {breadcrumb}"
    assert ">Reports<" in breadcrumb.group(1), f"the breadcrumb is {breadcrumb}"
    assert f"&emsp;{query.split('=')[1]}</h4>" in resp.text, "the heading does not show what was looked up"
    assert "/pfblockerng/pfblockerng_alerts.php" in breadcrumb.group(1), "the breadcrumb does not lead back to Reports"


def test_threats_domain_dead_alexa_siteinfo_link_removed(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The domain threat-lookup page no longer links out to alexa.com/siteinfo (#877).

    Alexa.com's siteinfo service shut down in 2022, so the link 404s. Asserts the
    page still passes the clean-render oracle (Threat Domain Lookup chrome intact)
    AND that the dead Alexa link is gone from the body while the sibling domain-intel
    links (Talos, Norton Safe Web) remain -- proving only the one dead link was cut.
    """
    path = f"{THREATS_PAGE}?domain={helpers.unique_domain()}"
    resp = webui.get(path)
    result = evaluate_render(path, resp.status_code, resp.text, ("Threat Domain", "Source IP"))
    assert result.ok, f"threats domain render oracle failed: {result.detail}"
    body = resp.text
    assert "alexa.com/siteinfo" not in body, "threats domain page still links to the dead alexa.com/siteinfo service"
    for needle in ("Talos Threat Intelligence", "Norton Safe Web"):
        assert needle in body, f"threats domain page lost an unrelated domain-intel link {needle!r}"


# ADR-19: the "Software" page + tab are PROVENANCE-GATED — present ONLY on a build installed
# from one of OUR repos (pkg %R == pfblockerng / pfblockerng-nightly). The ADR-04 UI harness
# sideloads the branch .pkg with `pkg add -f` (offline), so its %R is empty -> the auto-detect
# HIDES the page and tab (the DEFAULT negative state, proven below). To exercise BOTH states
# deterministically on this same sideload deploy, pfblockerng.inc honours a HIDDEN override
# sentinel (PFB_SOFTWARE_PANEL_OVERRIDE, a file containing 'on'|'off'); software_panel_forced()
# drops/clears it over SSH so we can render the page ENABLED (positive: 200 + the
# 'pfb-software-panel' marker) and DISABLED (negative) without needing an our-repo install. The
# REAL %R-driven behaviour is separately validated by the `repo` flow (test_software_update.py).
_SOFTWARE_PAGE = "/pfblockerng/pfblockerng_software.php"
_SOFTWARE_PANEL_MARKER = "pfb-software-panel"
_SOFTWARE_TAB_HREF = "/pfblockerng/pfblockerng_software.php"
# Mirrors PFB_SOFTWARE_PANEL_OVERRIDE in pfblockerng.inc (the hidden test/support sentinel).
_SOFTWARE_OVERRIDE_NAME = ".pfb_software_panel"
_SOFTWARE_OVERRIDE_FILE = f"{helpers.PFB_OUTPOSTDIR}/{_SOFTWARE_OVERRIDE_NAME}"


@contextmanager
def software_panel_forced(vm: SmokeVM, state: str) -> Iterator[None]:
    """Force the Software-page gate ``on``/``off`` for the block via the hidden sentinel, then
    remove it so subsequent tests see the default auto-detect. ``state`` is a fixed 'on'/'off'
    literal (never user input).

    The write goes through ``helpers.write_local_feed`` (bare ``mkdir -p`` argv + ``tee`` over
    stdin), NOT ``ssh "/bin/sh -c 'mkdir … && printf … > file'"``: ssh space-joins the remote
    argv and the pfSense root LOGIN shell (tcsh) re-parses it, so the compound ``sh -c`` form
    silently mis-runs (``mkdir`` gets no operand). ``write_local_feed`` already raises on a
    failed write, so a silent failure can't let the forced-off case pass on the default-hidden
    path; the cleanup ``rm`` is checked too so a failure can't leak override state into a later
    test."""
    helpers.write_local_feed(vm, _SOFTWARE_OVERRIDE_NAME, state, folder=helpers.PFB_OUTPOSTDIR)
    try:
        yield
    finally:
        clear = vm.ssh("/bin/rm", "-f", _SOFTWARE_OVERRIDE_FILE)
        assert clear.returncode == 0, f"failed to clear software override sentinel: {clear.stderr.strip()}"


def test_software_page_provenance_gate_hides_on_nonour_build(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The Software page's provenance guard hides it on a non-our-repo install.

    Scenario: pfBlockerNG installed via `pkg add -f` (the UI harness), so the
    installed package's repo (`pkg query %R`) is NOT one of our repos.
      Given the standard Tier-A deploy (offline `pkg add -f`),
      When the Software page is GET (redirects NOT followed),
      Then the top-of-file provenance guard redirects to /index.php (a 3xx, not a
           200 panel body), the page-specific 'pfb-software-panel' marker is absent
           from the body, AND no new php_error.log line is produced (the guard is a
           clean redirect+exit, NOT a fatal). The enrolled php_error_log_guard pins
           the no-new-error-line condition over the sweep.
    """
    # Do NOT follow the redirect: assert the guard's 3xx -> /index.php directly, so a
    # broken guard that 200-renders the panel can't pass by following to a clean page.
    resp = webui.get(_SOFTWARE_PAGE, allow_redirects=False)
    assert resp.status_code in (301, 302, 303, 307, 308), (
        f"Software page expected a provenance-guard redirect, got HTTP {resp.status_code}"
    )
    location = resp.headers.get("Location", "")
    assert location.endswith("/index.php"), f"provenance guard should redirect to /index.php, got Location={location!r}"
    assert _SOFTWARE_PANEL_MARKER not in resp.text, (
        "provenance guard must NOT render the Software panel on a non-our-build"
    )


def test_software_tab_absent_on_nonour_build(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The 'Software' tab is absent from a normal pfBlockerNG page on a non-our-build.

    Given the same offline `pkg add -f` deploy (non-our-repo provenance),
    When the General page is GET,
    Then pfb_software_add_tab() appended nothing: the Software tab href is NOT in the
         tab bar. Pairs with the page-gate test above to prove BOTH gated surfaces
         (page + tab) are hidden. The positive (tab PRESENT) state is Phase 5's
         repo-install journey. php_error_log_guard enrolls this GET in the sweep.
    """
    resp = webui.get(_GENERAL_PAGE)
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"
    assert _SOFTWARE_TAB_HREF not in resp.text, (
        "the Software tab must be ABSENT on a non-our-build (provenance gate hides it everywhere)"
    )


def test_software_page_renders_when_override_forces_on(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Forcing the hidden override 'on' renders the Software page POSITIVELY on this sideload deploy.

    Scenario: the Tier-A deploy is a sideload (%R empty) — the page is hidden by default (the
    provenance tests above). Forcing the override 'on' is the ONLY change.
      Given the override sentinel set to 'on',
      When the Software page is GET,
      Then it renders clean (200, no Fatal/Warning/Notice/Uncaught, the 'pfb-software-panel'
           marker present) AND the Software tab now appears on a normal page — proving the gate's
           POSITIVE branch on the same deploy that otherwise hides it (before/after the flip).
      And no new php_error.log line (php_error_log_guard sweeps).
    """
    with software_panel_forced(smoke_vm, "on"):
        resp = webui.get(_SOFTWARE_PAGE)
        result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
        assert result.ok, f"forced-on Software page render failed: {result.detail}"
        # issue #2691: the CA-consent surface (checkbox + section) is retired — signing
        # makes the login.conf CA carry obsolete. A reappearance here is a regression.
        assert "pfb_pkg_ca_consent" not in resp.text, (
            "the retired CA-consent checkbox must not render on the Software page (issue #2691)"
        )
        # what the page says after a Check Now that could not read the catalogue
        failed_path = f"{_SOFTWARE_PAGE}?check=failed"
        failed = webui.get(failed_path)
        result = evaluate_render(failed_path, failed.status_code, failed.text, ("could not read the pfBlockerNG",))
        assert result.ok, f"Software page render after a failed check failed: {result.detail}"
        for path, page in ((_SOFTWARE_PAGE, resp), (failed_path, failed)):
            _assert_texts_are_shown(path, page.text)
        # The tab is injected everywhere on an enabled build — the positive of the tab-absent test.
        general = webui.get(_GENERAL_PAGE)
        assert _SOFTWARE_TAB_HREF in general.text, "the Software tab must be PRESENT when the gate is forced on"


def test_software_panel_channel_falls_back_to_the_package_name_off_repo(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The rendered channel survives an install whose repo names no channel (issue #2148).

    All four channel catalogues publish the ONE canonical ``pfSense-pkg-pfBlockerNG``, so the
    page derives the channel from the repo the package came from (``pkg query %R`` ->
    ``pfblockerng-<ch>``) and falls back to the package NAME only when that repo names no
    channel. The Tier-A deploy is exactly that case: an offline ``pkg add -f`` sideload leaves
    ``%R`` empty, which is what makes it able to prove the fallback branch at all.

    Scenario:
      Given the sideload deploy, whose installed ``%R`` is NOT one of the channel repos
          (asserted as the before-state — the fallback is only under test while that holds),
      And the hidden override forcing the provenance gate on,
      When the Software page is GET,
      Then the ``pfb-software-panel`` marker renders the channel the BUILT ARTIFACT reports
          (`pkg_identity.branch_channel`, never a hard-coded name — issue #2166), not the
          literal repo string and not the ``unknown`` placeholder.

    Fail-before/pass-after: a repo-only derivation with no name fallback renders ``unknown``
    here, and a derivation that leaked the repo through renders the empty repo string.
    """
    expected_channel = pkg_identity.branch_channel(os.environ.get("SMOKE_PKG"))
    pkgname = pkg_identity.branch_pkg_name(os.environ.get("SMOKE_PKG"))

    repo_probe = smoke_vm.ssh("/usr/local/sbin/pkg", "query", "%R", pkgname)
    assert repo_probe.returncode == 0, (
        f"could not read the installed repo for {pkgname!r} "
        f"(rc={repo_probe.returncode}): {(repo_probe.stderr or repo_probe.stdout).strip()!r}"
    )
    installed_repo = repo_probe.stdout.strip()
    assert not installed_repo.startswith("pfblockerng-"), (
        f"before-state broken: this deploy reports channel repo {installed_repo!r}, so it "
        "exercises the repo branch, not the name fallback this case is written for"
    )

    with software_panel_forced(smoke_vm, "on"):
        resp = webui.get(_SOFTWARE_PAGE)
        result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
        assert result.ok, f"Software page render oracle failed: {result.detail}"
        body = resp.text

    panel = re.search(rf'<span id="{_SOFTWARE_PANEL_MARKER}">([^<]*)</span>', body)
    assert panel is not None, f"the {_SOFTWARE_PANEL_MARKER} span is absent from the Software page body"
    rendered = panel.group(1).strip()
    assert rendered == expected_channel, (
        f"Software panel rendered channel {rendered!r}, expected {expected_channel!r} "
        f"(installed {pkgname!r} from repo {installed_repo!r})"
    )


def test_software_check_checkbox_posts_a_token_the_save_path_accepts(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """The "New Version Check" box must POST a token its own save path accepts (issue #2367).

    pfSense's Form_Checkbox posts ``yes`` unless the page passes a value, and the save path
    filters with PFB_FILTER_ON_OFF, which takes only ``on`` and ``''``. Built without that
    argument the box renders fine and saves to disabled every time, including when ticked,
    with no UI path back — so the rendered VALUE is the thing worth pinning, not the presence
    of the control.

    Scenario:
      Given the override sentinel set to 'on' (so the page renders at all),
      When the Software page is GET,
      Then the pfb_software_check control renders with value="on".
    """
    with software_panel_forced(smoke_vm, "on"):
        resp = webui.get(_SOFTWARE_PAGE)
        result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
        assert result.ok, f"Software page render oracle failed: {result.detail}"
        body = resp.text

    # scrape_form_fields() is the codebase's own attribute parser (quoting variants and
    # all) and it reports a checkbox only when it is CHECKED, which is precisely the state
    # whose posted value decides the save.
    submitted = scrape_form_fields(body)
    assert "pfb_software_check" in submitted, (
        "the Software page must render the pfb_software_check control CHECKED here — the "
        "registry default is enabled, and an unchecked box submits nothing to inspect"
    )
    assert submitted["pfb_software_check"] == "on", (
        f"pfb_software_check posts {submitted['pfb_software_check']!r}; it must post 'on', the "
        "only enabled token PFB_FILTER_ON_OFF accepts (pfSense's Form_Checkbox default 'yes' "
        "is rejected, so a ticked Save would persist disabled)"
    )


def test_software_actions_link_to_package_manager(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Update/Uninstall reach Package Manager on EVERY origin (issue #2653).

    The deep link carries the package name and ``pkg_mgr_install.php`` acts on that name.
    ``get_pkg_info()``'s ``%R`` filter governs the listing pages, so it decides whether
    Package Manager can show or announce a channel install — not whether these two
    operations work. #2380 read it as the latter and disabled both controls on every
    channel install; #684's shortcuts are restored for all of them.

    Scenario:
      Given the override sentinel set to 'on' (so the provenance gate passes),
      When the Software page is GET,
      Then Update's href is inert ('#') when no update is cached, whatever the origin;
      And Uninstall points at ``pkg_mgr_install.php?mode=delete`` whatever the origin;
      And Update points at ``pkg_mgr_install.php?mode=reinstallpkg`` once an update is
          cached, whatever the origin;
      And the page carries NO in-page pkg machinery — no ``?ajax=tail`` poller, no
          ``pfb_output`` textarea;
      And the clean render oracle (200, no Fatal/Warning/Notice, marker present) holds.
    """
    software_cache = "/var/db/pfb_outpost/software_update.json"
    pkgname = pkg_identity.branch_pkg_name(os.environ.get("SMOKE_PKG"))
    repo_probe = smoke_vm.ssh("/usr/local/sbin/pkg", "query", "%R", pkgname)
    # Recorded for failure messages only: the origin no longer changes any expectation
    # here, and asserting the same thing for every origin is the point (issue #2653).
    installed_repo = repo_probe.stdout.strip() if repo_probe.returncode == 0 else ""

    def _update_anchor(body: str) -> str:
        tag = re.search(r'<a\b[^>]*id=["\']pfb_sw_update["\'][^>]*>', body)
        assert tag is not None, f"Update control is not an <a> link in {_SOFTWARE_PAGE} body"
        return tag.group(0)

    def _has_pkgmgr_href(tag: str, mode: str) -> bool:
        # `&` may render HTML-escaped to `&amp;`; the pkg is our pfSense-pkg-pfBlockerNG*.
        pat = rf'href=["\']/pkg_mgr_install\.php\?mode={mode}&(?:amp;)?pkg=pfSense-pkg-pfBlockerNG'
        return bool(re.search(pat, tag))

    with software_panel_forced(smoke_vm, "on"):
        # (A) No cached 'latest' → no update available → the Update href is inert ('#'), NOT an
        #     actionable reinstall link (CodeRabbit #685: the href itself must gate, not just CSS).
        smoke_vm.ssh("/bin/rm", "-f", software_cache)
        resp = webui.get(_SOFTWARE_PAGE)
        result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
        assert result.ok, f"Software page render oracle failed: {result.detail}"
        body = resp.text

        up_tag = _update_anchor(body)
        assert not _has_pkgmgr_href(up_tag, "reinstallpkg"), (
            f"Update must NOT be an actionable reinstall link when no update is available, got: {up_tag!r}"
        )
        assert re.search(r'href=["\']#["\']', up_tag), f"Update href must be inert ('#') when no update: {up_tag!r}"

        un_tag = re.search(r'<a\b[^>]*id=["\']pfb_sw_uninstall["\'][^>]*>', body)
        assert un_tag is not None, f"Uninstall control is not an <a> link in {_SOFTWARE_PAGE} body"
        assert _has_pkgmgr_href(un_tag.group(0), "delete"), (
            f"Uninstall must target pkg_mgr_install.php?mode=delete on any origin (issue #2653), "
            f"%R={installed_repo!r}, got: {un_tag.group(0)!r}"
        )
        assert "cannot see this origin" not in body, (
            "retired #2380 copy: the controls are no longer disabled by origin (issue #2653)"
        )
        # Pinned positively too: an emptied or rewritten help string would otherwise pass
        # on the negative assertion alone. These are the pre-#2380 strings (#684).
        assert "Install the latest version via the pfSense Package Manager" in body, (
            "the Update control must carry its pre-#2380 help text (issue #2653)"
        )
        assert "Remove pfBlockerNG from this firewall via the pfSense Package Manager" in body, (
            "the Uninstall control must carry its pre-#2380 help text (issue #2653)"
        )
        assert "?do=uninstall" not in un_tag.group(0), (
            "Uninstall must NOT route through the removed ?do=uninstall handler (#697)"
        )

        # The in-page pkg machinery is gone entirely. Do NOT assert `/pkg_mgr_installed.php`
        # absent from the body: pfSense's System menu (head.inc) always carries that href for an
        # admin on EVERY page, and no pfBlockerNG GET body ever carried that string — the
        # historical post-uninstall redirects were POST-only machinery (#791).
        assert "?ajax=tail" not in body, "Software page must no longer host the ?ajax=tail poller"
        assert 'name="pfb_output"' not in body, "Software page must no longer render the pfb_output textarea"

        # (B) Seed a newer cached 'latest' → update available. The reinstall deep link is
        #     emitted for every origin (issue #2653).
        try:
            smoke_vm.ssh("/bin/rm", "-f", software_cache)
            seed = json.dumps(
                {
                    "pkgname": pkgname,
                    "latest": _latest_above_installed(smoke_vm, pkgname),
                    "last_checked": 1,
                }
            )
            _seed_vm_file(smoke_vm, software_cache, seed)
            up_tag2 = _update_anchor(webui.get(_SOFTWARE_PAGE).text)
            assert _has_pkgmgr_href(up_tag2, "reinstallpkg"), (
                f"Update must target pkg_mgr_install.php?mode=reinstallpkg once an update exists, "
                f"on any origin (issue #2653), %R={installed_repo!r}, got: {up_tag2!r}"
            )
        finally:
            smoke_vm.ssh("/bin/rm", "-f", software_cache)


# The two Status-section spans issue #2674 asks the page to keep apart: the last SUCCESSFUL
# catalogue read, and the last attempt that failed. Plus the query token Check Now redirects
# with when the refresh it forced did not work, and the bold "Check Now" reference that only
# the resulting feedback box renders (the button itself and the Status row help do not).
_SOFTWARE_CHECKED_MARKER = "pfb-sw-checked"
_SOFTWARE_FAILED_MARKER = "pfb-sw-check-failed"
_SOFTWARE_CHECK_FAILED_QUERY = "?check=failed"
_SOFTWARE_CHECK_FAILED_MARKUP = "<strong>Check Now</strong>"


def test_software_page_shows_a_failed_catalogue_check(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """A failed catalogue refresh is visible on the page, and a successful one is not (#2674).

    On a box whose webConfigurator ``pkg`` cannot reach our repository, the page reported a
    version, an "Up to date" verdict and a recent "Last Checked" while every check it ran
    failed -- the cron tick kept the cache warm from a context where ``pkg`` works, and a
    failed read left no field on the cache naming the failure. So the state worth rendering
    is the one the cache now records, and this is the tier that proves it REACHES the page.

    Scenario:
      Given the hidden override forcing the provenance gate on,
      And a cache scoped to this install that records a SUCCESSFUL check and no failure
          (the before-state -- the page must stay calm, which is issue #2379's fallback),
      When the Software page is GET,
      Then the failed-attempt marker is ABSENT and the render oracle is clean;
      And when the same cache additionally records a failed attempt,
      Then the failed-attempt row renders its own time, distinct from the last successful
          check's, and the page still renders clean (a state, never a ``pkg`` error dump);
      And Check Now's feedback query renders a warning, while a plain GET stays silent.

    Fail-before/pass-after: without the fix the marker is absent in both states, because
    nothing records or renders the failure.
    """
    software_cache = "/var/db/pfb_outpost/software_update.json"
    pkgname = pkg_identity.branch_pkg_name(os.environ.get("SMOKE_PKG"))
    repo_probe = smoke_vm.ssh("/usr/local/sbin/pkg", "query", "%R", pkgname)
    installed_repo = repo_probe.stdout.strip() if repo_probe.returncode == 0 else ""

    checked_at = 1735689600  # 2025-01-01 00:00:00 UTC — a fixed, recognisable success time
    failed_at = 1767225600  # 2026-01-01 00:00:00 UTC — strictly later, so ordering is visible

    def _seed(extra: dict[str, object]) -> None:
        smoke_vm.ssh("/bin/rm", "-f", software_cache)
        _seed_vm_file(
            smoke_vm,
            software_cache,
            json.dumps(
                {
                    "pkgname": pkgname,
                    "repo": installed_repo,
                    "latest": _latest_above_installed(smoke_vm, pkgname),
                    "last_checked": checked_at,
                    **extra,
                }
            ),
        )

    try:
        with software_panel_forced(smoke_vm, "on"):
            # BEFORE: a successful check and nothing else — no failure surface at all.
            _seed({})
            resp = webui.get(_SOFTWARE_PAGE)
            result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
            assert result.ok, f"Software page render oracle failed on the clean cache: {result.detail}"
            assert _SOFTWARE_FAILED_MARKER not in resp.text, (
                "a cache recording only a successful check must render NO failed-attempt row "
                "(issue #2379: a benign stale read is not a scary page)"
            )

            # AFTER: the same cache, now also recording that the last attempt failed.
            _seed({"last_failed": failed_at})
            resp = webui.get(_SOFTWARE_PAGE)
            result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
            assert result.ok, f"Software page render oracle failed on the failed-attempt cache: {result.detail}"
            body = resp.text
            assert _SOFTWARE_FAILED_MARKER in body, (
                f"the Software page must render the {_SOFTWARE_FAILED_MARKER!r} row once the cache "
                "records a failed catalogue read (issue #2674)"
            )
            failure = re.search(rf'id="{_SOFTWARE_FAILED_MARKER}"[^>]*>([^<]*)<', body)
            assert failure is not None, f"the {_SOFTWARE_FAILED_MARKER} span is absent from the body"
            checked = re.search(rf'id="{_SOFTWARE_CHECKED_MARKER}"[^>]*>([^<]*)<', body)
            assert checked is not None, (
                f"the {_SOFTWARE_CHECKED_MARKER!r} span must carry the last SUCCESSFUL check time — "
                "without it the page cannot distinguish the two (issue #2674)"
            )
            # Both are rendered by the guest's own date() with the guest's timezone, so the
            # assertion is that the page names TWO DIFFERENT times, not what either formats to.
            rendered_failure = failure.group(1).strip()
            rendered_checked = checked.group(1).strip()
            assert rendered_failure != "", "the failed-attempt row rendered no time at all"
            assert rendered_checked != "", "the last-checked row rendered no time at all"
            assert rendered_failure != rendered_checked, (
                "the failed attempt and the last successful check must render as DIFFERENT times "
                f"— that distinction is the whole of issue #2674; both read {rendered_failure!r}"
            )
            assert rendered_checked != "never", (
                "before-state broken: the seeded successful-check time did not reach the page, so a "
                "failed attempt could not be told apart from 'never checked' here"
            )

            # Check Now's own feedback, on its reachable GET: the query token the page's
            # failure redirect carries renders a warning an admin can actually see.
            #
            # Keyed on the MESSAGE, never on the ``alert-warning`` class: pfBlockerNG's
            # pending-changes banner is also an alert-warning and may be set, so a class-level
            # absence assertion would be about that banner rather than about this feedback.
            resp = webui.get(_SOFTWARE_PAGE + _SOFTWARE_CHECK_FAILED_QUERY)
            result = evaluate_render(
                _SOFTWARE_PAGE + _SOFTWARE_CHECK_FAILED_QUERY,
                resp.status_code,
                resp.text,
                (_SOFTWARE_PANEL_MARKER,),
            )
            assert result.ok, f"Software page render oracle failed on the check-failed query: {result.detail}"
            assert _SOFTWARE_CHECK_FAILED_MARKUP in resp.text, (
                "a forced check that failed must say so on the redisplay, not re-serve an "
                f"unchanged page (looked for {_SOFTWARE_CHECK_FAILED_MARKUP!r})"
            )
            # And it stays feedback about THIS action: a plain GET is silent.
            assert _SOFTWARE_CHECK_FAILED_MARKUP not in webui.get(_SOFTWARE_PAGE).text, (
                "a plain GET must not raise the Check Now warning — only the forced check that failed does"
            )

            # Issue #6576 (2): when no check has ever succeeded, the failed-check help must
            # not claim the versions above came from an earlier successful check.
            smoke_vm.ssh("/bin/rm", "-f", software_cache)
            _seed_vm_file(
                smoke_vm,
                software_cache,
                json.dumps({"pkgname": pkgname, "repo": installed_repo, "last_failed": failed_at}),
            )
            resp = webui.get(_SOFTWARE_PAGE)
            result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
            assert result.ok, f"Software page render oracle failed on first-failed cache: {result.detail}"
            assert _SOFTWARE_FAILED_MARKER in resp.text, "first-failed cache must still render Last Check Failed"
            assert "could not read the pfBlockerNG repository catalogue." in resp.text, (
                "first-failed help must explain the failed read (issue #6576)"
            )
            assert "from the last check that succeeded" not in resp.text, (
                "first-failed help must not claim versions came from a prior successful check (issue #6576)"
            )

            # Issue #6576 (1): Check Now preserves an unsaved checkbox toggle across its redirect
            # once without persisting it to config.xml.
            before_fields = scrape_form_fields(resp.text)
            assert before_fields.get("pfb_software_check") == "on", "precondition: New Version Check starts enabled"
            check_resp = webui.post(_SOFTWARE_PAGE, {"pfb_software_check": ""}, submit=("pfb_sw_action", "check"))
            result = evaluate_render(_SOFTWARE_PAGE, check_resp.status_code, check_resp.text, (_SOFTWARE_PANEL_MARKER,))
            assert result.ok, f"Software page render oracle failed after Check Now POST: {result.detail}"
            after_check_fields = scrape_form_fields(check_resp.text)
            assert "pfb_software_check" not in after_check_fields, (
                "Check Now must preserve the unsaved unticked checkbox across its redirect (issue #6576)"
            )
            reloaded_fields = scrape_form_fields(webui.get(_SOFTWARE_PAGE).text)
            assert reloaded_fields.get("pfb_software_check") == "on", (
                "a subsequent plain GET must show the saved setting (Check Now must not save it)"
            )
    finally:
        smoke_vm.ssh("/bin/rm", "-f", software_cache)


def _pfb_output_value(body: str) -> str:
    """Return the rendered value (text between the tags) of the ``pfb_output`` textarea."""
    match = re.search(r'<textarea\b[^>]*name="pfb_output"[^>]*>(.*?)</textarea>', body, re.DOTALL)
    assert match is not None, "pfb_output textarea not found in body"
    return match.group(1)


def test_log_output_never_prefilled(smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The Update page never prefills the output textarea on a GET (#671 — live log AJAX-polled).

    Scenario (no prefill):
      Given the pfBlockerNG log seeded with a unique marker,
      When the Update page is GET -> pfb_output EMPTY.

    The live log is streamed by the client poller (``?ajax=update``), so the rendered box is always
    empty; the #666 post-upgrade prefill is removed. The seeded marker makes the empty assertion
    meaningful (empty by choice, not an empty log). (The Software page no longer has an output
    textarea at all — its Update/Uninstall now link to pfSense's Package Manager, issue #684.)
    """
    upd_marker = f"pfb-upd-prefill-{uuid.uuid4().hex[:8]}"
    _seed_vm_file(smoke_vm, _PFB_LOG, upd_marker + "\n")

    # Update page → no prefill (clean render, and the seeded log marker must be absent).
    resp = webui.get(_UPDATE_PAGE)
    result = evaluate_render(_UPDATE_PAGE, resp.status_code, resp.text, ("Update Settings", "Schedule"))
    assert result.ok, f"Update page render oracle failed: {result.detail}"
    assert upd_marker not in _pfb_output_value(resp.text), "Update page must not prefill pfb_output"


def test_ajax_update_cursor_round_trips_as_a_string(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:
    """The ``?ajax=update`` cursor is Core's opaque ``next`` string; the poller hands it straight back (#671, #3941).

    The live log is served by this endpoint instead of a blocking inline-<script> stream, which is
    why the page completes loading (foot.inc + nav menu). Core's cursor exceeds 2^53 from the 8193rd
    Update of a Core, so it travels as a string end to end: a reply's ``next`` sent back as ``after``
    must be accepted as is (a number, or a float round trip, would be refused by Core).

    Given the endpoint answers a first poll,
    When its ``next`` is sent back as ``after``,
    Then the second reply is well-formed JSON with no error and a string ``next`` of its own,
    And the cursor "0" (read the whole log again) is accepted the same way.
    """
    first = json.loads(webui.get(f"{_UPDATE_PAGE}?ajax=update").text)
    _assert_update_poll_contract(first)
    for cursor in (first["next"], "0"):
        resp = webui.get(f"{_UPDATE_PAGE}?ajax=update&after={cursor}")
        assert resp.status_code == 200, f"after={cursor!r} returned HTTP {resp.status_code}: {resp.text[:200]!r}"
        again = json.loads(resp.text)  # must parse as JSON, not HTML
        assert "error" not in again, f"Core refused the cursor {cursor!r} it handed out: {again!r}"
        _assert_update_poll_contract(again)


def test_software_page_hidden_when_override_forces_off(
    smoke_vm: SmokeVM, webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:
    """Forcing the override 'off' hides the page DETERMINISTICALLY — independent of install %R.

    The 'off' branch must win even on a box that WOULD auto-detect as our-build, so support can
    force the page away. This Tier-A deploy is a SIDELOAD (%R empty), so the provenance gate
    already hides the page by DEFAULT (the tests above) — forcing 'off' alone would be
    indistinguishable from that default no-op. Force 'on' FIRST and assert the page IS visible
    (the sibling positive branch, re-proven here as the before-state), THEN force 'off' on the
    SAME box and assert it becomes hidden again — a real transition proving 'off' is what caused
    the hide, not the deploy's own default state.
    """
    with software_panel_forced(smoke_vm, "on"):
        resp = webui.get(_SOFTWARE_PAGE)
        result = evaluate_render(_SOFTWARE_PAGE, resp.status_code, resp.text, (_SOFTWARE_PANEL_MARKER,))
        assert result.ok, f"forced-on Software page render failed (precondition): {result.detail}"

    with software_panel_forced(smoke_vm, "off"):
        resp = webui.get(_SOFTWARE_PAGE, allow_redirects=False)
        assert resp.status_code in (301, 302, 303, 307, 308), (
            f"forced-off Software page expected a redirect, got HTTP {resp.status_code}"
        )
        assert resp.headers.get("Location", "").endswith("/index.php")
        assert _SOFTWARE_PANEL_MARKER not in resp.text, "forced-off must NOT render the Software panel"


def test_log_settings_section_redesign_render(webui: WebUI, php_error_log_guard: PhpErrorLogGuard) -> None:  # noqa: ARG001
    """The Log Settings section was regrouped into aligned per-log rows with a single 2-item
    column-help intro and category header rows (issue #489), and the ADR-30 scheduled-reset
    controls (log_rotate_<type>/log_reset_keep_<type>) were replaced by ADR-60's age-based
    log_max_days_<type> field.

    Scenario: Log Settings section redesigned — grouped by category, 2 aligned columns.
      Background: pfBlockerNG deployed; General page renders cleanly.

    Given the General page renders via the clean-render oracle (200, no Fatal/Warning/Notice,
      "General Settings" section marker present),

    When the body is inspected for the grouped-column structure,

    Then the two column-header texts (Max Lines / Max Days) are present in the body, emitted
      once by the ``.pfb-logcolhdr`` row (PRESENT: option A);
    And the 2-item intro wording markers are present (the column-purpose ``<ul>`` sentences
      written in issue #489's intro ``Form_StaticText``, updated for ADR-60's Max Days column);
    And a representative set of ``log_max_days_<type>`` field names spanning the categories the
      retired controls covered (DNS block, General Unified, DNS Reply) are present, plus
      ``log_max_<type>`` — proving no control was dropped by the redesign;
    And the retired ADR-30 ``log_rotate_<type>``/``log_reset_keep_<type>`` field names are
      ABSENT — the scheduled-reset controls were removed (ABSENT: old design, before/after
      evidence);
    And the old repeated per-field help suffix ("</strong> Log", the pattern emitted by
      ``setHelp("Default: <strong>20000<br />{$descr}</strong> Log")`` on every row) is
      ABSENT — the repetition was removed (ABSENT: old design, before/after evidence);
    And the old "Unified Log" label is ABSENT — the trailing " Log" was dropped to "Unified"
      (ABSENT: old design, before/after evidence). ``php_error_log_guard`` enrolls this GET
      in the module-level no-growth sweep.

    Source-inspection proof of fail-before/pass-after (verified against
    ``pfblockerng_general.php`` ~lines 359-418 in this worktree):
    - PRESENT markers ("rolling cap", "trims lines older than", "whichever cap is more
      restrictive") come from the intro ``Form_StaticText`` — one column-purpose ``<ul>``,
      absent from ``origin/devel`` (which instead has the 3-item Schedule/Keep-lines intro).
    - PRESENT markers (the full header-cell markup
      ``form-control-static hidden-xs"><strong>Max Lines</strong>`` / Max Days) come ONLY
      from the per-category header ``Form_Group`` rows (``Form_StaticText('', '<p
      class="form-control-static hidden-xs"><strong>...</strong></p>')``). A bare
      ``>Max Lines<`` substring is NOT sufficient: the intro ``<ul>`` also renders
      ``<li><strong>Max Lines</strong> &mdash; ...`` (no ``hidden-xs``, no
      ``form-control-static``), so it satisfies the old bare needle even with every header
      row deleted — the full markup needle only matches the header cell. (The
      ``pfb-loghdr`` class is NOT asserted for the same reason: its name also appears in
      the intro's ``<style>`` block, so it can't prove a header row rendered.)
    - ABSENT markers (``name="log_rotate_..."``/``name="log_reset_keep_..."``) exist ONLY in
      the retired ADR-30 ``Form_Select``/``Form_Input`` calls this phase deletes; they are
      absent from the new code, so the test PASSES after the change and would FAIL if the
      old controls were reinstated (this is the flip of the field-name assertions this same
      test carried through ADR-60 Phase 7, where they were still PRESENT — see git history).
    - ABSENT markers ("</strong> Log", "Unified Log") exist ONLY in the old
      ``setHelp("Default: <strong>20000<br />{$descr}</strong> Log")`` calls and the old
      ``'Unified Log'`` key; they are absent from the new code, so the test PASSES after
      the change and would FAIL if the old code were reinstated.
    """
    resp = webui.get(_GENERAL_PAGE)
    result = evaluate_render(_GENERAL_PAGE, resp.status_code, resp.text, ("General Settings",))
    assert result.ok, f"General page render oracle failed: {result.detail}"
    body = resp.text

    # PRESENT: the intro wording (emitted by the intro Form_StaticText).
    for needle in (
        "rolling cap",
        "trims lines older than",
        "whichever cap is more restrictive",
        "are not dated line by line",
    ):
        assert needle in body, f"Log Settings intro wording {needle!r} missing — redesign intro not rendered"

    # PRESENT: the single column-title row. A bare ">Max Lines<" substring is ALSO
    # satisfied by the intro <ul> ("<li><strong>Max Lines</strong> ...") — dropping the
    # header row entirely would still pass that needle. Assert the full header-cell HTML
    # instead — the intro carries neither "hidden-xs" nor "form-control-static". Count 1
    # pins option A's hoist: the pre-A page emitted this markup three times (once per
    # category).
    for needle in (
        'form-control-static hidden-xs"><strong>Max Lines</strong>',
        'form-control-static hidden-xs"><strong>Max Days</strong>',
    ):
        assert body.count(needle) == 1, (
            f"Log Settings header cell {needle!r} count={body.count(needle)} — want exactly one (option A)"
        )

    # PRESENT: field names spanning all four categories — no control dropped. The
    # log_max_days_<type> markers cover the same 3 categories the retired
    # log_rotate_<type>/log_reset_keep_<type> markers (below) used to cover.
    for field_name in (
        'name="log_max_log"',  # General: pfBlockerNG
        'name="log_max_days_dnslog"',  # DNS: Block
        'name="log_max_days_unilog"',  # General: Unified
        'name="log_max_ip_blocklog"',  # IP
        'name="log_max_days_dnsreplylog"',  # DNS: Reply
    ):
        assert field_name in body, f"Log Settings field {field_name!r} missing — control dropped by redesign"

    # ABSENT: retired ADR-30 scheduled-reset controls (log_rotate_<type>/
    # log_reset_keep_<type>) — superseded by log_max_days_<type> (ADR-60).
    for field_name in (
        'name="log_rotate_dnslog"',
        'name="log_reset_keep_unilog"',
        'name="log_rotate_dnsreplylog"',
    ):
        assert field_name not in body, (
            f"retired Log Settings field {field_name!r} still present — ADR-30 control not removed"
        )

    # ABSENT: old repeated per-field help suffix (was emitted by every row in the old code).
    assert "</strong> Log" not in body, (
        'old repeated per-field help suffix "</strong> Log" still present — setHelp repetition not removed'
    )

    # ABSENT: old "Unified Log" label (renamed to "Unified" in the redesign).
    assert "Unified Log" not in body, (
        '"Unified Log" label still present — label not updated to "Unified" (issue #489 rename)'
    )


def test_page_table_covers_every_pfblockerng_page() -> None:
    """Guard: the table (plus the recorded exclusions) covers the on-disk page set.

    A new pfBlockerNG .php page added to src/ without a Tier-A entry should fail
    this -- the count is asserted so the sweep can't silently skip a page. 14
    servable main pages: general, ip, dnsbl, feeds, alerts, log, sync,
    safesearch, update, blacklist, category, category_edit, threats, hooks, plus
    the widget. The non-servable pfblockerng.php CLI dispatcher is excluded. The
    9 GeoIP continent/category pages + Reputation
    (all rendered from Core's GeoIP conversion) are ALSO covered now that a seeded
    synthetic dataset makes them hermetically renderable. The DNSBL-VIP sinkhole
    pages, the last recorded exclusion, are removed (issue #4053).
    """
    covered_paths = {p.path.split("?", 1)[0] for p in PAGE_TABLE}
    # 15 distinct main .php files are render-smoked here (pfblockerng.php is never
    # served directly -- it is the CLI dispatcher; pfblockerng_geoip.inc writes
    # the GeoIP pages
    # below), plus the widget = 16 distinct paths.
    expected_main = {
        "/pfblockerng/pfblockerng_general.php",
        "/pfblockerng/pfblockerng_ip.php",
        "/pfblockerng/pfblockerng_dnsbl.php",
        "/pfblockerng/pfblockerng_dns.php",  # the retired pfB-DNS page: a redirect stub since issue #3771
        "/pfblockerng/pfblockerng_dns_general.php",  # carries the pfB-DNS settings since issue #3771
        "/pfblockerng/pfblockerng_feeds.php",
        "/pfblockerng/pfblockerng_credentials.php",
        "/pfblockerng/pfblockerng_user_groups.php",
        "/pfblockerng/pfblockerng_group_policies.php",
        "/pfblockerng/pfblockerng_alerts.php",
        "/pfblockerng/pfblockerng_log.php",
        "/pfblockerng/pfblockerng_diagnostics.php",
        "/pfblockerng/pfblockerng_sync.php",
        "/pfblockerng/pfblockerng_crowdsec.php",
        "/pfblockerng/pfblockerng_crowdsec_status.php",
        "/pfblockerng/pfblockerng_safesearch.php",
        "/pfblockerng/pfblockerng_update.php",
        "/pfblockerng/pfblockerng_blacklist.php",
        "/pfblockerng/pfblockerng_category.php",
        "/pfblockerng/pfblockerng_category_edit.php",
        "/pfblockerng/pfblockerng_feed_edit.php",
        "/pfblockerng/pfblockerng_threats.php",
        "/pfblockerng/pfblockerng_hooks.php",
        "/widgets/widgets/pfblockerng.widget.php",
    }
    missing = expected_main - covered_paths
    assert not missing, f"Tier-A page table is missing pages: {sorted(missing)}"
    # The 9 GeoIP continent/category pages + Reputation, rendered from Core's GeoIP conversion.
    expected_geoip = {
        "/pfblockerng/pfblockerng_Africa.php",
        "/pfblockerng/pfblockerng_Antarctica.php",
        "/pfblockerng/pfblockerng_Asia.php",
        "/pfblockerng/pfblockerng_Europe.php",
        "/pfblockerng/pfblockerng_North_America.php",
        "/pfblockerng/pfblockerng_Oceania.php",
        "/pfblockerng/pfblockerng_South_America.php",
        "/pfblockerng/pfblockerng_Proxy_and_Satellite.php",
        "/pfblockerng/pfblockerng_Top_Spammers.php",
        "/pfblockerng/pfblockerng_reputation.php",
    }
    missing_geoip = expected_geoip - covered_paths
    assert not missing_geoip, f"Tier-A page table is missing GeoIP page(s): {sorted(missing_geoip)}"
    excluded_names = {e.name for e in EXCLUDED_FROM_TIER_A}
    assert "geoip_continent_views" not in excluded_names
    assert "dnsbl_vip_sinkhole_pages" not in excluded_names


def test_pfblockerng_dispatcher_answers_a_verb_query_over_http_with_nothing(
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,  # noqa: ARG001
) -> None:
    """issue #3469: the root-privileged CLI verb dispatcher sits in the webConfigurator docroot.

    Scenario: a verb-shaped request over HTTP answers with nothing.
      Given an authenticated session on php-fpm, the production non-CLI SAPI
      When  pfblockerng.php is requested with a verb as the query string
      Then  the answer is an empty 200. This detects an error response or a verb that prints;
            it cannot tell a guarded request from an unguarded one, because the verbs stay
            inert while ``$argv`` is unset. ``PfblockerngSapiGuardTest`` (php-cgi, PHPUnit)
            holds the guard proof.
    """
    resp = webui.get("/pfblockerng/pfblockerng.php?clearip", allow_redirects=False)

    assert resp.status_code == 200, f"dispatcher request: HTTP {resp.status_code}: {resp.text[:200]!r}"
    assert resp.text == "", f"dispatcher request must produce no output, got {resp.text[:200]!r}"


def test_reputation_page_help_text_names_relocated_matchgen_paths(
    webui: WebUI, php_error_log_guard: PhpErrorLogGuard
) -> None:  # noqa: ARG001
    """issue #1250: the Reputation page's ccwhite/ET help text pointed at the machine-generated
    artifacts' OLD matchdir names/location; both moved under matchdir/generated with new names.

    Scenario: Reputation page help text names the relocated matchgen paths.
            Given the Reputation page (rendered from Core's GeoIP conversion)
            renders cleanly
      When  the body is inspected
      Then  it names the NEW matchgendir paths for the ccwhite exempt file and the ET match
            file, and does NOT name either OLD matchdir path (before/after: the old paths were
            the literal help text prior to this change; `matchdedup.txt` was never a real
            filename any writer produced, only `matchdedup_v4.txt` -- so the old help text was
            already unfollowable, not merely stale).
    """
    resp = webui.get("/pfblockerng/pfblockerng_reputation.php")
    result = evaluate_render(
        "/pfblockerng/pfblockerng_reputation.php",
        resp.status_code,
        resp.text,
        ("IPv4 Reputation", "Individual List Reputation"),
    )
    assert result.ok, f"Reputation page render oracle failed: {result.detail}"
    body = resp.text

    for needle in (
        "/var/db/pfblockerng/core/match/generated/pfB_Match_Exempt_v4.txt",
        "/var/db/pfblockerng/core/match/generated/pfB_Match_ET_v4.txt",
    ):
        assert needle in body, f"relocated matchgen path {needle!r} missing from Reputation help text"

    for needle in (
        "/var/db/pfblockerng/core/match/matchdedup.txt",
        "/var/db/pfblockerng/core/match/ETMatch.txt",
        "/var/db/pfblockerng/match/matchdedup.txt",
        "/var/db/pfblockerng/match/ETMatch.txt",
    ):
        assert needle not in body, f"stale pre-#1250 matchdir path {needle!r} still present in help text"


# ---------------------------------------------------------------------------
# Render tests that need VM state setup (seeding files) before the GET.
# ---------------------------------------------------------------------------

_PFB_LOG = "/var/log/pfblockerng/pfblockerng.log"
_PFB_RUNLOG = "/var/log/pfblockerng/pfblockerng_run.log"


def _latest_above_installed(vm: SmokeVM, pkgname: str) -> str:
    """A ``latest`` the product must see as newer than the INSTALLED package, on any channel.

    A fixed ``99.0.0`` is below a nightly version (``YYYYMMDDHHMMSS.<sha>``), so it offers no
    update on a nightly build (issue #3791). Verified with pkg's own comparison, so a wrong
    derivation fails here instead of as a disabled control.
    """
    installed = vm.ssh("/usr/local/sbin/pkg", "query", "%v", pkgname).stdout.strip()
    latest = pkg_identity.version_above(installed)
    order = vm.ssh("/usr/local/sbin/pkg", "version", "-t", installed, latest).stdout.strip()
    assert order == "<", f"derived latest {latest!r} does not outrank installed {installed!r} (pkg says {order!r})"
    return latest


def _seed_vm_file(vm: SmokeVM, path: str, content: str, *, timeout: float = 30.0) -> None:
    """Append *content* to *path* on the guest via ``tee -a``.

    Uses ``subprocess.run`` directly so ``input=`` can carry the data (the
    ``SmokeVM.ssh()`` helper captures stdout/stderr only, no stdin pipe).
    The parent directory must already exist (``/var/log/pfblockerng/`` is
    created by pfBlockerNG on install — always present after ``pkg add``).
    """
    result = subprocess.run(
        vm.ssh_argv("tee", "-a", path),
        input=content,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"_seed_vm_file({path!r}) failed: rc={result.returncode} {result.stderr!r}")


_PENDING_MARKER = "/usr/local/etc/pfb_pending_changes"
_UPDATE_LINK = '<a href="/pfblockerng/pfblockerng_update.php">'


def _pending_banners(page_html: str) -> list[str]:
    """The markup of each ``alert-warning`` box that says saved changes wait."""
    boxes = re.findall(r'<div[^>]*class="[^"]*\balert-warning\b[^"]*"[^>]*>.*?</div>', page_html, re.DOTALL)
    return [box for box in boxes if "Saved changes are applied automatically" in box]


def test_pending_changes_banner_tracks_the_marker(
    smoke_vm: SmokeVM,
    webui: WebUI,
    php_error_log_guard: PhpErrorLogGuard,  # noqa: ARG001
) -> None:
    """The "pending changes" banner shows on a settings page iff there are unapplied
    settings changes, and disappears once an Update has applied them.

    A save on a deferred page (DNSBL/IP/Feeds) writes config but only the next Update
    applies it, so the GUI flags the wait with a banner linking to the Update page. The
    flag is the persisted marker file at ``/usr/local/etc/pfb_pending_changes``.

    Scenario:
      Given no marker (no pending changes), the DNSBL page renders WITHOUT the banner;
      When the marker is present (settings changed, no Update run yet),
      Then the DNSBL page renders WITH the banner + its "go to the Update tab" link.
    Driving the marker file directly stands in for the save (which sets it) and the
    Update (which clears it) — a genuine before/after, not a one-sided assertion.
    """
    path = "/pfblockerng/pfblockerng_dnsbl.php"
    try:
        # Given a clean state — banner ABSENT, page still renders cleanly.
        smoke_vm.ssh("rm", "-f", _PENDING_MARKER)
        resp = webui.get(path)
        result = evaluate_render(path, resp.status_code, resp.text, ("Clients That Bypass DNSBL",))
        assert result.ok, f"DNSBL render oracle failed (clean state): {result.detail}"
        assert not _pending_banners(resp.text), "pending-changes banner must be ABSENT when there is no marker file"

        # When settings have changed but no Update has run — banner SHOWS, with its link.
        smoke_vm.ssh("touch", _PENDING_MARKER)
        resp2 = webui.get(path)
        result2 = evaluate_render(path, resp2.status_code, resp2.text, ("Clients That Bypass DNSBL",))
        assert result2.ok, f"DNSBL render oracle failed (pending state): {result2.detail}"
        banners = _pending_banners(resp2.text)
        assert len(banners) == 1, f"pending-changes banner must SHOW once when the marker exists; found {banners!r}"
        assert _UPDATE_LINK in banners[0], f"pending-changes banner must link to the Update page; got {banners[0]!r}"

        # On the Update page itself ($on_update_page=TRUE) the banner SHOWS but drops the
        # redundant self-link — exercising the other branch of pfb_print_pending_changes_box().
        update_path = "/pfblockerng/pfblockerng_update.php"
        resp3 = webui.get(update_path)
        result3 = evaluate_render(update_path, resp3.status_code, resp3.text, ("Update Settings",))
        assert result3.ok, f"Update render oracle failed (pending state): {result3.detail}"
        banners = _pending_banners(resp3.text)
        assert len(banners) == 1, f"banner must SHOW on the Update page too when pending; found {banners!r}"
        assert _UPDATE_LINK not in banners[0], (
            f"on the Update page the banner must NOT carry the go-to-Update self-link; got {banners[0]!r}"
        )
    finally:
        smoke_vm.ssh("rm", "-f", _PENDING_MARKER)
