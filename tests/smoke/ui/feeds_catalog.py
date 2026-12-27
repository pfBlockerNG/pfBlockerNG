"""The feeds catalog that the package ships, for tests that need an address of it (issue #6105).

The Feeds page of a test VM shows this catalog: by default, a newer one is used only after an administrator accepts it.
A new release of the feeds repository can move a feed or its provider's pages, so a test names a feed by its ID, which
never changes.
"""

from __future__ import annotations

import json
from typing import Any

from .. import helpers

_FILE = helpers.SMOKE_DIR.parent.parent / "src/usr/local/pkg/pfblockerng/core/share/feeds.bundle"
BUNDLE: dict[str, Any] = json.loads(_FILE.read_text(encoding="utf-8").split("\n", 1)[1])  # line 1: signature


def catalog_feed(section: str, feed_id: str) -> dict[str, Any]:
    """The feed or alternate of ``section`` (``ipv4``, ``ipv6`` or ``dnsbl``) with this ID."""
    feeds = [feed for group in BUNDLE["catalog"][section].values() for feed in group["feeds"]]
    return next(
        f for feed in feeds for f in (feed, *feed.get("alternate", ())) if feed_id in (f["id"], f.get("legacy_id"))
    )


def registration_page(credential: str) -> str:
    """Where the user gets the credentials of this set."""
    return BUNDLE["catalog"]["credentials"][credential]["register"]
