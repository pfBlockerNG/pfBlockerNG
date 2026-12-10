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
  the _API_KEY_ placeholder and its registration link (issue #3595).
- OffSeq Mirage ships once in PRI3, its 7-day list as the feed and its top-10k
  list as the one alternate (issue #3923).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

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
QFEEDS_IP_URL = "https://api.qfeeds.com/api?feed_type=malware_ip&api_token=_API_KEY_"
QFEEDS_ENTRIES = (
    ("ipv4", "PRI1", QFEEDS_IP_URL, "QFeeds_Malware_IP"),
    ("ipv6", "PRI1_6", QFEEDS_IP_URL, "QFeeds_Malware_IP6"),
    (
        "dnsbl",
        "Malicious",
        "https://api.qfeeds.com/api?feed_type=malware_domains&api_token=_API_KEY_",
        "QFeeds_Malware_Domains",
    ),
)

# OffSeq Mirage (issue #3923): keyless daily lists, the 7-day list with the top-10k list as its alternate.
MIRAGE_URL = "https://feeds.offseq.com/mirage-feed/latest/ipv4-7d-cidr32.txt"
MIRAGE_ALT_URL = "https://feeds.offseq.com/mirage-feed/latest/ipv4-top10k-cidr32.txt"
MIRAGE_INFO = (
    "IPv4 addresses seen attacking the OffSeq Mirage honeypots in the last 7 days. "
    "The alternate is the 10,000 highest-confidence addresses. "
    "Rebuilt once a day; the feed answers conditional requests, so hourly checks between rebuilds are cheap. CC BY 4.0"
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

    Each user registers for an own token: the url carries the _API_KEY_ placeholder,
    the register link opens the portal that issues it, and the info tells Community
    users to update once a day, the rate their license refreshes.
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
    expected = {"feed": "Q-Feeds", "website": "https://qfeeds.com/", "url": url, "register": "https://tip.qfeeds.com/"}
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


def test_offseq_mirage_is_offered_once_in_pri3(catalog: dict) -> None:  # type: ignore[type-arg]
    """OffSeq Mirage is a selectable keyless feed in ipv4/PRI3 with one alternate (issue #3923)."""
    homes = {
        (sec, name): feed
        for sec in ("ipv4", "ipv6", "dnsbl")
        for name, grp in catalog.get(sec, {}).items()
        for feed in grp.get("feeds", [])
        if feed.get("header") == "OffSeq_Mirage"
    }
    assert list(homes) == [("ipv4", "PRI3")], f"OffSeq_Mirage must ship once, in ipv4/PRI3 — got {list(homes)}"
    feed = homes["ipv4", "PRI3"]
    assert feed == {
        "feed": "OffSeq Mirage",
        "website": "https://feeds.offseq.com/",
        "contact": "https://offseq.com/en/contact/",
        "url": MIRAGE_URL,
        "info": MIRAGE_INFO,
        "delist": "https://feeds.offseq.com/removal",
        "header": "OffSeq_Mirage",
        "alternate": [{"url": MIRAGE_ALT_URL, "header": "OffSeq_Mirage_Top10k"}],
    }, f"OffSeq_Mirage entry differs from the issue #3923 row — got {feed}"
    headers = [h.lower() for h in _all_headers(catalog)]
    for header in ("offseq_mirage", "offseq_mirage_top10k"):
        assert headers.count(header) == 1, f"{header} must appear once in the catalog — got {headers.count(header)}"
    pri3 = [f.get("feed", "").lower() for f in catalog["ipv4"]["PRI3"]["feeds"]]
    assert pri3.index("nothink") < pri3.index("offseq mirage") < pri3.index("stop forum spam"), (
        f"OffSeq Mirage must sit in its alphabetical slot in PRI3 — got {pri3}"
    )


def test_offseq_mirage_ships_no_feed_url_beyond_its_two_lists() -> None:
    """Only the 7-day and top-10k lists reference the Mirage feed host (issue #3923)."""
    text = _FEEDS_JSON.read_text(encoding="utf-8")
    assert text.count("feeds.offseq.com/mirage-feed/") == 2, "expected exactly two Mirage list URLs"
