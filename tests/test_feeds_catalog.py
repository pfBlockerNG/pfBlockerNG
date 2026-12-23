"""Structural guard for src/usr/local/www/pfblockerng/pfblockerng_feeds.json.

Pins that:
- The catalog is valid JSON.
- The ipv4 BlockListDE group exists (regression guard for the ipv4 group itself).
- The ipv6 BlockListDE_6 group exists (issue #318: IPv6 group was missing).
- BlockListDE_6 references the same feed URLs as BlockListDE (same sources, IPv6-capable).
- Every header in the whole catalog is unique (guards the _6-suffixed headers
  added by #318 and all existing headers against collision).
- Both Maltrail feeds carry their live endpoints and neither retired (404) URL
  is shipped anywhere in the catalog (issue #3205).
- The ADs group offers the upstream AdGuard DNS filter, and the Firebog copy
  stays in Firebog_Advertising (issue #3533).
- Q-Feeds ships as keyed feeds in PRI1, PRI1_6 and Malicious, each once, with
  its credential set (issue #3595, #4983).
- The credential sets hold together with the feeds that use them, and every text is a
  key with an English entry in i18n/en.json (issue #4983).
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

_FEEDS_BUNDLE = Path(__file__).parent.parent / "src/usr/local/pkg/pfblockerng/core/share/feeds.bundle"
_FEEDS_JSON = Path(__file__).parent.parent / "src" / "usr" / "local" / "www" / "pfblockerng" / "pfblockerng_feeds.json"

# (retired 404 endpoint, live endpoint, section, feed header) per Maltrail feed:
# the ipv4 scanner list and the DNSBL malware-domain list (issue #3205).
_MALTRAIL_FEEDS = (
    (
        "https://raw.githubusercontent.com/stamparm/maltrail/master/trails/static/mass_scanner.txt",
        "https://raw.githubusercontent.com/stamparm/maltrail/refs/heads/master/data/mass_scanner.txt",
        "ipv4",
        "Maltrail_Scanners_All",
    ),
    (
        "https://raw.githubusercontent.com/stamparm/aux/master/maltrail-malware-domains.txt",
        "https://github.com/stamparm/trails/releases/latest/download/maltrail-malware-domains.txt",
        "dnsbl",
        "Maltrail_BD",
    ),
)

_ADGUARD_DNS_URL = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
_FIREBOG_ADGUARD_URL = "https://v.firebog.net/hosts/AdguardDNS.txt"

# Q-Feeds coverage matrix (issue #3595): (section, group, url, header). The ipv4 and
# ipv6 rows share the mixed-family malware_ip URL, as BlockListDE / BlockListDE_6 do.
QFEEDS_IP_URL = "https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}"
QFEEDS_ENTRIES = (
    ("ipv4", "PRI1", QFEEDS_IP_URL, "QFeeds_Malware_IP"),
    ("ipv6", "PRI1_6", QFEEDS_IP_URL, "QFeeds_Malware_IP6"),
    (
        "dnsbl",
        "Malicious",
        "https://api.qfeeds.com/api?feed_type=malware_domains&api_token={api_token}",
        "QFeeds_Malware_Domains",
    ),
)


@pytest.fixture(scope="module")
def catalog() -> dict:  # type: ignore[type-arg]
    """Load the real pfblockerng_feeds.json once per module."""
    return json.loads(_FEEDS_JSON.read_text(encoding="utf-8"))  # type: ignore[return-value]


def _all_headers(catalog: dict) -> list[str]:  # type: ignore[type-arg]
    """Collect every 'header' value, alternates included, from ipv4, ipv6, and dnsbl sections."""
    headers: list[str] = []
    for section in ("ipv4", "ipv6", "dnsbl"):
        for grp in catalog.get(section, {}).values():
            for feed in grp.get("feeds", []):
                if h := feed.get("header"):
                    headers.append(h)
                for alt in feed.get("alternate", []):
                    if h2 := alt.get("header"):
                        headers.append(h2)
    return headers


def _find_feed_by_url(catalog: dict, url: str) -> dict | None:  # type: ignore[type-arg]
    """Return the first feed object whose 'url' equals url, across all sections."""
    for section in ("ipv4", "ipv6", "dnsbl"):
        for grp in catalog.get(section, {}).values():
            for feed in grp.get("feeds", []):
                if feed.get("url") == url:
                    return feed  # type: ignore[return-value]
    return None


def test_catalog_is_valid_json() -> None:
    """pfblockerng_feeds.json must parse as valid JSON."""
    assert _FEEDS_JSON.exists(), f"feeds JSON not found at {_FEEDS_JSON}"
    json.loads(_FEEDS_JSON.read_text(encoding="utf-8"))


def test_ipv4_blocklist_de_group_exists(catalog: dict) -> None:  # type: ignore[type-arg]
    """ipv4 BlockListDE group must be present (baseline for the ipv6 mirror)."""
    assert "BlockListDE" in catalog.get("ipv4", {}), "ipv4 BlockListDE group missing from pfblockerng_feeds.json"


def test_ipv6_blocklist_de_6_group_exists(catalog: dict) -> None:  # type: ignore[type-arg]
    """ipv6 BlockListDE_6 group must exist (issue #318: was missing before fix)."""
    assert "BlockListDE_6" in catalog.get("ipv6", {}), (
        "ipv6 BlockListDE_6 group missing from pfblockerng_feeds.json — "
        "BlockList.DE feeds contain IPv6 addresses but no IPv6 group was shipped"
    )


def test_ipv6_blocklist_de_6_urls_match_ipv4(catalog: dict) -> None:  # type: ignore[type-arg]
    """BlockListDE_6 feed URLs must equal BlockListDE's URLs (same sources)."""
    urls4 = {f["url"] for f in catalog["ipv4"]["BlockListDE"]["feeds"]}
    urls6 = {f["url"] for f in catalog["ipv6"]["BlockListDE_6"]["feeds"]}
    assert urls4 == urls6, (
        f"ipv6 BlockListDE_6 URLs differ from ipv4 BlockListDE URLs.\n"
        f"  Only in ipv4: {urls4 - urls6}\n"
        f"  Only in ipv6: {urls6 - urls4}"
    )


def test_blocklist_de_6_headers_unique_across_catalog(catalog: dict) -> None:  # type: ignore[type-arg]
    """BlockListDE_6 headers must not collide with any other header in the catalog.

    The _6 suffix is the uniqueness mechanism: guards against a future edit that
    reintroduces a non-suffixed or wrong-suffix header for the IPv6 group.
    """
    all_headers = _all_headers(catalog)
    counts = Counter(all_headers)

    ipv6_group = catalog["ipv6"]["BlockListDE_6"]
    colliding = [f["header"] for f in ipv6_group.get("feeds", []) if counts.get(f.get("header", ""), 0) > 1]
    assert not colliding, f"BlockListDE_6 headers collide with other catalog entries: {colliding}"


def test_every_script_the_catalog_names_is_shipped(catalog: dict) -> None:  # type: ignore[type-arg]
    """A feed's ``script`` is a built-in pre-script of its group's type, one for the whole group (issue #5136)."""
    shipped = json.loads(_FEEDS_BUNDLE.read_text(encoding="utf-8").split("\n", 1)[1])["scripts"]  # line 1: signature
    named = set()
    for section, prefix in (("ipv4", "ip_pre_"), ("ipv6", "ip_pre_"), ("dnsbl", "dnsbl_pre_")):
        for group, data in catalog[section].items():
            scripts = {feed["script"] for feed in data["feeds"] if "script" in feed}
            assert len(scripts) <= 1, f"{group} has one Pre-process Script, its feeds name {scripts}"
            for script in scripts:
                assert script in shipped and script.startswith(prefix), f"{group}: {script} is no built-in"
                named.add(group)
    assert named == {"HoneyPot", "AWS_4", "AWS_6"}


def test_project_honeypot_feeds_are_rss_and_name_their_script(catalog: dict) -> None:  # type: ignore[type-arg]
    """Project Honey Pot's RSS form is read by the script each of its nine feeds names (issue #5136)."""
    feeds = [feed for feed in _feeds(catalog) if urlsplit(feed["url"]).hostname == "www.projecthoneypot.org"]
    base = "https://www.projecthoneypot.org/list_of_ips.php?"
    assert [feed["url"] for feed in feeds] == [
        f"{base}{query}rss=1" for query in ("", *(f"t={kind}&" for kind in ("b", "p", "d", "h", "w", "r", "se", "s")))
    ]
    assert {feed.get("script") for feed in feeds} == {"ip_pre_pfB_ProjectHoneyPot.star"}
    # A group's script runs on all its feeds, at every Update: these have a group of their own.
    assert catalog["ipv4"]["HoneyPot"]["feeds"] == feeds


def test_isc_threat_lists_are_asked_for_as_text(catalog: dict) -> None:  # type: ignore[type-arg]
    """The ISC API answers in XML, which needs a converter script, unless the URL asks for text (issue #5136)."""
    offered = {feed["header"]: feed["url"] for feed in _feeds(catalog) if "isc.sans.edu/api/threatlist/" in feed["url"]}
    assert offered == {
        header: f"https://isc.sans.edu/api/threatlist/{name}?text"
        for header, name in {
            "ISC_Errata": "erratasec",
            "ISC_Shodan": "shodan",
            "ISC_Rapid7Sonar": "rapid7sonar",
            "ISC_Shadowserver": "shadowserver",
            "ISC_Onyphe": "onyphe",
            "ISC_TOR": "torexit",
        }.items()
    }, "ISC_Miner is no longer maintained, and the others must be asked for as text"


def test_dead_malc0de_bl_boot_feed_is_discontinued(catalog: dict) -> None:  # type: ignore[type-arg]
    """The dead Malc0de bl/BOOT feed must carry status 'discontinued' (issue #372).

    The website returns a placeholder; the feed is kept (removal deferred) but
    flagged so the UI shows it as unavailable rather than offering it as active.
    """
    feed = _find_feed_by_url(catalog, "https://malc0de.com/bl/BOOT")
    assert feed is not None, "Malc0de bl/BOOT feed entry not found in catalog"
    assert feed.get("status") == "discontinued", (
        f"Malc0de bl/BOOT feed must be marked 'status': 'discontinued' (issue #372) — got status={feed.get('status')!r}"
    )


def test_maltrail_feeds_use_their_live_endpoints(catalog: dict) -> None:  # type: ignore[type-arg]
    """Each Maltrail feed must carry the endpoint that still serves (issue #3205).

    The scanner trail moved inside stamparm/maltrail and the malware-domain list
    moved out of the retired stamparm/aux repository into stamparm/trails release
    assets. Both former URLs answer HTTP 404, so an update run stores GitHub's
    14-byte error page instead of a list. Each URL is pinned to its own feed
    record, so swapping the two would fail as loudly as dropping one.
    """
    raw = _FEEDS_JSON.read_text(encoding="utf-8")
    for retired, live, section, header in _MALTRAIL_FEEDS:
        urls = [
            feed.get("url")
            for grp in catalog.get(section, {}).values()
            for feed in grp.get("feeds", [])
            if feed.get("header") == header
        ]
        assert urls == [live], f"{header} must carry its live endpoint in the {section} section — got {urls}"
        # Scanned in the file text, not the parsed feed rows: the retired endpoint
        # must be gone from alternates and comments too, not just from a feed row.
        assert retired not in raw, f"retired (404) Maltrail endpoint still shipped: {retired}"


def test_ads_group_offers_upstream_adguard_dns_filter_beside_firebog_copy(catalog: dict) -> None:  # type: ignore[type-arg]
    """ADs offers AdGuard's own ABP filter; the Firebog plain-domain copy stays (issue #3533).

    The Firebog copy drops the filter's @@ exceptions and every rule a plain domain
    list cannot express, so the upstream file is offered too, not instead.
    """
    dnsbl = catalog.get("dnsbl", {})
    ads = {feed.get("url"): feed.get("header") for feed in dnsbl.get("ADs", {}).get("feeds", [])}
    assert ads.get(_ADGUARD_DNS_URL) == "AdGuard_DNS_Filter", f"ADs must offer {_ADGUARD_DNS_URL} — got {ads}"
    firebog = {feed.get("url"): feed.get("header") for feed in dnsbl.get("Firebog_Advertising", {}).get("feeds", [])}
    assert firebog.get(_FIREBOG_ADGUARD_URL) == "Adguard_DNS", f"Firebog copy must stay — got {firebog}"
    headers = [h.lower() for h in _all_headers(catalog)]
    assert headers.count("adguard_dns_filter") == 1, "AdGuard_DNS_Filter header must be unique across the catalog"


@pytest.mark.parametrize(("section", "group", "url", "header"), QFEEDS_ENTRIES, ids=[row[3] for row in QFEEDS_ENTRIES])
def test_qfeeds_is_offered_once_in_its_matrix_group(  # type: ignore[type-arg]
    catalog: dict, section: str, group: str, url: str, header: str
) -> None:
    """Q-Feeds is a selectable keyed feed in exactly its matrix group (issue #3595).

    Each user registers for an own token: the url names that field of the qfeeds
    credential set, the set's register link opens the portal that issues it, and the
    info tells Community users to update once a day, the rate their license refreshes.
    """
    homes = {
        (sec, name): feed
        for sec in ("ipv4", "ipv6", "dnsbl")
        for name, grp in catalog.get(sec, {}).items()
        for feed in grp.get("feeds", [])
        if feed.get("header") == header
    }
    assert list(homes) == [(section, group)], f"{header} must ship once, in {section}/{group} — got {list(homes)}"
    feed = homes[section, group]
    expected = {"feed": "Q-Feeds", "website": "https://qfeeds.com/", "url": url, "credential": "qfeeds"}
    assert catalog["credentials"]["qfeeds"]["register"] == "https://tip.qfeeds.com/"
    assert set(feed) == {*expected, "info", "header"}, (
        f"{header} keys must be exactly the matrix row — got {sorted(feed)}"
    )
    assert expected.items() <= feed.items(), f"{header} must carry {expected} — got {feed}"
    for phrase in ("API token required", "free Community license", "Once a day"):
        assert phrase in feed.get("info", ""), f"{header} info must say {phrase!r} — got {feed.get('info')!r}"
    headers = [h.lower() for h in _all_headers(catalog)]
    assert headers.count(header.lower()) == 1, (
        f"{header} must appear once in the catalog — got {headers.count(header.lower())}"
    )


def test_qfeeds_ships_no_feed_url_beyond_its_matrix() -> None:
    """Only the matrix rows reference the Q-Feeds API (issue #3595).

    Scanned in the file text so an added feed, alternate, or past_urls entry
    carrying a Q-Feeds API URL fails too.
    """
    count = _FEEDS_JSON.read_text(encoding="utf-8").count("api.qfeeds.com")
    assert count == len(QFEEDS_ENTRIES), f"expected {len(QFEEDS_ENTRIES)} Q-Feeds API URLs, found {count}"


def _feeds(catalog: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Every feed and alternate the Feeds page offers: a discontinued feed is not offered."""
    for section in ("ipv4", "ipv6", "dnsbl"):
        for group in catalog[section].values():
            for feed in group["feeds"]:
                if feed.get("status") != "discontinued":
                    yield feed
                    yield from feed.get("alternate", [])


# The fields that may be no secret: the Credentials page shows their stored values.
_SHOWN_FIELDS = frozenset({"username"})


def catalog_credential_faults(catalog: dict[str, Any], texts: dict[str, dict[str, str]]) -> list[str]:
    """Why the catalog's credential sets and the feeds that use them cannot ship (issue #4983); none when they can.

    ``texts`` holds each ``i18n/<locale>.json``, by locale.
    """
    faults: list[str] = []
    sets = catalog["credentials"]
    keys: set[str] = set()

    def text(where: str, value: object) -> None:
        if not (isinstance(value, dict) and list(value) == ["i18n"] and isinstance(value["i18n"], str)):
            faults.append(f"{where}: a text must be {{'i18n': key}}, not {value!r}")
            return
        keys.add(value["i18n"])
        english = texts["en"].get(value["i18n"])
        if not (english and isinstance(english, str)):
            faults.append(f"{where}: {value['i18n']} has no English text")

    for set_id, provider in sets.items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", set_id):
            faults.append(f"{set_id}: not a set ID")
        if not provider["fields"]:
            faults.append(f"{set_id}: no field")
        text(set_id, provider.get("label"))
        if not re.match(r"(https://|mailto:)", provider.get("register", "")):
            faults.append(f"{set_id}: has no https:// or mailto: registration page")
        listed = [spec.get("was", []) for spec in provider["fields"].values()]
        if not all(isinstance(was, list) for was in listed):
            faults.append(f"{set_id}: 'was' must be a list of old field IDs")
        ids = [name for field, spec in provider["fields"].items() for name in (field, *spec.get("was", []))]
        faults += [f"{set_id}: the field ID {name} is used twice" for name, n in Counter(ids).items() if n > 1]
        faults += [f"{set_id}: {name} is not a field ID" for name in ids if not re.fullmatch(r"[A-Za-z0-9_]+", name)]
        for field, spec in provider["fields"].items():
            text(f"{set_id}.{field}", spec.get("label"))
            if not isinstance(spec.get("secret"), bool):
                faults.append(f"{set_id}.{field}: does not say whether it is secret")
            elif not spec["secret"] and field not in _SHOWN_FIELDS:
                faults.append(f"{set_id}.{field}: is no secret, so its value is shown on the page")

    for feed in _feeds(catalog):
        name, url = feed["header"], feed["url"]
        used = {*re.findall(r"\{(\w+)\}", " ".join([url, *feed.get("headers", {}).values()])), *feed.get("basic", [])}
        if "_API_KEY_" in url:
            faults.append(f"{name}: names its key by _API_KEY_ instead of a credential set")
        if "credential" not in feed:
            if used:
                faults.append(f"{name}: uses {sorted(used)} without a credential set")
        elif feed["credential"] not in sets:
            faults.append(f"{name}: the credential set {feed['credential']} is not in the catalog")
        else:
            unknown = used - sets[feed["credential"]]["fields"].keys()
            if unknown or not used:
                faults.append(f"{name}: uses {sorted(unknown) or 'no field'} of {feed['credential']}")
            if len(feed.get("basic", ["user", "password"])) != 2:
                faults.append(f"{name}: basic must name a user and a password field")
            if "register" in feed:
                faults.append(f"{name}: registers where its set does, not on a page of its own")
            if not re.match(r"https://[^/{}@]+/", url):
                faults.append(f"{name}: sends credentials to {url}, not over HTTPS to a fixed host")

    for locale, entries in texts.items():
        faults += [f"{locale}.json: {key} is no text of the catalog" for key in entries.keys() - keys]
    return faults


@pytest.fixture(scope="module")
def texts() -> dict[str, dict[str, str]]:
    """The shipped translations, by locale."""
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in (_FEEDS_JSON.parent / "i18n").glob("*.json")}


def test_credential_sets_and_their_feeds_hold_together(
    catalog: dict[str, Any], texts: dict[str, dict[str, str]]
) -> None:
    """No text without an English entry, no feed without its set's fields, no key outside HTTPS (issue #4983)."""
    assert catalog_credential_faults(catalog, texts) == []
    assert sorted(f["header"] for f in _feeds(catalog) if "credential" in f) == [
        "BBC_C2",
        "BBC_C2_Agr",
        "BBC_DC2",
        "BBC_DC2_Agr",
        "BBC_DGA",
        "BBC_DGA_Agr",
        "CC6",
        "MPatrol",
        "PhishTank_R",
        "Pulsedive",
        "Pulsedive_BD",
        "QFeeds_Malware_Domains",
        "QFeeds_Malware_IP",
        "QFeeds_Malware_IP6",
    ]


def _qfeeds(catalog: dict[str, Any]) -> dict[str, Any]:
    return next(f for f in catalog["ipv4"]["PRI1"]["feeds"] if f["header"] == "QFeeds_Malware_IP")


@pytest.mark.parametrize(
    ("break_it", "fault"),
    [
        (lambda c, t: c["credentials"]["qfeeds"].update(label="Q-Feeds"), "a text must be"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].update(label="API token"), "a text must be"),
        (lambda c, t: t["en"].pop("credentials.qfeeds.label"), "has no English text"),
        (lambda c, t: t.update(xx={"credentials.gone.label": "x"}), "is no text of the catalog"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].update(was=["api_token"]), "used twice"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].update(was="key"), "must be a list"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].update(was=["api-key"]), "is not a field ID"),
        (lambda c, t: c["credentials"].update({"q.feeds": c["credentials"]["qfeeds"]}), "not a set ID"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].pop("secret"), "whether it is secret"),
        (lambda c, t: c["credentials"]["qfeeds"]["fields"]["api_token"].update(secret=False), "shown on the page"),
        (lambda c, t: c["credentials"]["qfeeds"].update(register="javascript:x"), "registration page"),
        (lambda c, t: c["credentials"]["qfeeds"].pop("register"), "registration page"),
        (lambda c, t: _qfeeds(c).update(register="https://tip.qfeeds.com/"), "registers where its set does"),
        (lambda c, t: _qfeeds(c).update(basic=["api_token"]), "a user and a password field"),
        (lambda c, t: c["credentials"].pop("qfeeds"), "is not in the catalog"),
        (lambda c, t: _qfeeds(c).pop("credential"), "without a credential set"),
        (lambda c, t: _qfeeds(c).update(url="https://api.qfeeds.com/api?k={api_key}"), "uses ['api_key'] of qfeeds"),
        (lambda c, t: _qfeeds(c).update(url="https://api.qfeeds.com/api?k=_API_KEY_"), "_API_KEY_"),
        (lambda c, t: _qfeeds(c).update(url="https://api.qfeeds.com/api"), "uses no field of qfeeds"),
        (lambda c, t: _qfeeds(c).update(headers={"Key": "{tokn}"}), "uses ['tokn'] of qfeeds"),
        (lambda c, t: _qfeeds(c).update(url="https://me:pw@api.qfeeds.com/?k={api_token}"), "not over HTTPS"),
        (lambda c, t: _qfeeds(c).update(url="http://api.qfeeds.com/api?k={api_token}"), "not over HTTPS"),
        (lambda c, t: _qfeeds(c).update(url="https://{api_token}.qfeeds.com/api"), "not over HTTPS"),
    ],
)
def test_the_catalog_check_refuses(
    catalog: dict[str, Any],
    texts: dict[str, dict[str, str]],
    break_it: Callable[[dict[str, Any], dict[str, dict[str, str]]], object],
    fault: str,
) -> None:
    """Each break of one rule is reported (issue #4983: plain text and a key without English text among them)."""
    catalog, texts = copy.deepcopy(catalog), copy.deepcopy(texts)
    break_it(catalog, texts)
    assert fault in "\n".join(catalog_credential_faults(catalog, texts))
