"""Issue #5920 -- an exact allow keeps what a weaker wildcard allow of the same name covers.

A feed exception ``@@||t.com^`` or a Permit source listing ``t.com`` opens ``t.com`` and every
name below it. The build keeps one whitelist entry per name, and a stronger exact allow for
``t.com`` (a DNSBL Whitelist line, an Alerts unlock, a feed's ``$important`` exact exception)
must not take that cover away: ``b.t.com`` stays open, at the level of the rule that opened it.
It is not raised either: a block that beats the feed exception (a Custom List entry, an
``$important`` feed block) still blocks ``b.t.com``.

Each scenario runs the real ``build()`` and the production ``evaluate_domain()`` through the
helpers of ``tests/test_adr07_emit_wire.py``.
"""

from __future__ import annotations

from typing import Any

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _live_label

BLOCKS = ["||t.com^", "||b.t.com^", "||c.b.t.com^"]
EXACT_IMPORTANT = r"@@/^t\.com$/$important"
NAMES = ("t.com", "b.t.com", "c.b.t.com")


def _labels(result: P.BuildResult, *names: str) -> dict[str, str]:
    return {name: _live_label(result, name) for name in names}


def _with_exact(cover: str, exact: str) -> dict[str, Any]:
    """Build arguments: the feed blocks, the wildcard allow ``cover`` and the exact allow ``exact``."""
    feeds: dict[str, list[str]] = {"block": list(BLOCKS)}
    kwargs: dict[str, Any] = {}
    if cover == "exception":
        feeds["allow"] = ["@@||t.com^"]
    else:
        feeds["permit"] = ["t.com"]
        kwargs["permit_feeds"] = ["permit"]
    if exact == "whitelist":
        kwargs["user_whitelist"] = ["t.com"]
    elif exact == "unlock":
        kwargs["user_unlock"] = ["t.com"]
    else:
        feeds.setdefault("allow", []).append(EXACT_IMPORTANT)
    return {"feeds": feeds, **kwargs}


class TestNamesBelowStayOpen:
    @pytest.mark.parametrize("cover", ["exception", "permit"])
    def test_without_the_exact_allow_the_names_below_resolve(self, cover: str) -> None:
        # Before-state: the feed exception or the Permit row alone opens t.com and the names below it.
        feeds: dict[str, list[str]] = {"block": list(BLOCKS)}
        if cover == "exception":
            result = _build({**feeds, "allow": ["@@||t.com^"]})
        else:
            result = _build({**feeds, "permit": ["t.com"]}, permit_feeds=["permit"])
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")

    @pytest.mark.parametrize(
        ("cover", "exact"),
        [
            ("exception", "whitelist"),
            ("exception", "unlock"),
            ("exception", "important"),
            ("permit", "whitelist"),
            ("permit", "unlock"),
            ("permit", "important"),
        ],
    )
    def test_an_exact_allow_of_the_same_name_keeps_them_open(self, cover: str, exact: str) -> None:
        # Given the feed blocks, a wildcard allow of t.com and a stronger exact allow of t.com,
        # then t.com and every name below it resolve.
        result = _build(**_with_exact(cover, exact))
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")

    @pytest.mark.parametrize("order", ["exact-first", "wildcard-first"])
    def test_order_of_the_feed_exceptions_does_not_matter(self, order: str) -> None:
        # Both allows in one feed, in either order: the $important exact one and @@||t.com^.
        allows = [EXACT_IMPORTANT, "@@||t.com^"]
        if order == "wildcard-first":
            allows.reverse()
        result = _build({"block": list(BLOCKS), "allow": allows})
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")

    def test_a_wildcard_whitelist_line_still_covers_them(self) -> None:
        # Unchanged: the line .t.com covers t.com and the names below it by itself.
        result = _build({"block": list(BLOCKS), "allow": ["@@||t.com^"]}, user_whitelist=[".t.com"])
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")


class TestTheLevelIsNotRaised:
    @pytest.mark.parametrize("cover", ["exception", "permit"])
    @pytest.mark.parametrize("exact", ["whitelist", "unlock"])
    def test_a_custom_list_block_below_still_blocks(self, cover: str, exact: str) -> None:
        # A Custom List block of b.t.com beats the feed exception and the Permit row; the
        # exact Whitelist line or unlock of t.com does not lift it. t.com itself resolves.
        args = _with_exact(cover, exact)
        args["feeds"]["cust"] = ["||b.t.com^"]
        args["feeds"]["block"] = ["||t.com^"]
        result = _build(**args, user_feeds=["cust"])
        assert _labels(result, "t.com", "b.t.com") == {"t.com": "resolve", "b.t.com": "block"}

    @pytest.mark.parametrize("cover", ["exception", "permit"])
    def test_an_important_feed_block_below_still_blocks(self, cover: str) -> None:
        # ||b.t.com^$important (level 3) beats the feed exception or the Permit row (level 2);
        # the exact Whitelist line of t.com keeps that level for the names below it.
        args = _with_exact(cover, "whitelist")
        args["feeds"]["block"] = ["||t.com^", "||b.t.com^$important"]
        result = _build(**args)
        assert _labels(result, "t.com", "b.t.com") == {"t.com": "resolve", "b.t.com": "block"}

    def test_the_exact_whitelist_line_still_beats_a_custom_list_block_of_its_own_name(self) -> None:
        # The exact line keeps its own level for t.com and www.t.com.
        result = _build(
            {"cust": ["||t.com^"], "allow": ["@@||t.com^"]},
            user_feeds=["cust"],
            user_whitelist=["t.com"],
        )
        assert _labels(result, "t.com", "www.t.com") == {"t.com": "resolve", "www.t.com": "resolve"}


class TestAPlainNameIsUnchanged:
    def test_a_whitelist_line_alone_keeps_its_entry(self) -> None:
        # No feed allow of the same name: the entry is the one written before this change.
        result = _build({"block": ["||b.t.com^"]}, user_whitelist=["t.com"])
        assert result.white_db["t.com"] == {"wildcard": False, "important": True, "band": P.PRIO_USER_ALLOW}
        assert _labels(result, "t.com", "b.t.com") == {"t.com": "pass", "b.t.com": "block"}


class TestTheFastPathIgnoresTheCover:
    def test_a_build_that_keeps_a_cover_uses_the_band_check(self) -> None:
        # The weaker cover has a level, so the build turns on the band check; the fast path
        # (any whitelist hit overrides any block) never decides a name below the key.
        result = _build(**_with_exact("permit", "whitelist"))
        assert result.important_rules is True

    def test_the_fast_path_lookup_does_not_take_the_weaker_cover(self) -> None:
        # The fast path has no levels: there, only a wildcard entry covers the names below it.
        white_db = {"t.com": {"wildcard": False, "important": True, "band": P.PRIO_USER_ALLOW, "wildcard_band": 2}}
        assert P.whitelist_check_domain("t.com", white_db, 2) is True
        assert P.whitelist_check_domain("b.t.com", white_db, 2) is False
        assert P.whitelist_lookup_band("b.t.com", white_db, 2) == P.PRIO_FEED_ALLOW


class TestTheCoverAcrossMerges:
    @pytest.mark.parametrize("order", ["important-first", "plain-first"])
    def test_the_best_of_two_feed_exceptions_is_kept(self, order: str) -> None:
        # @@||t.com^$important (level 4) and @@||t.com^ (level 2) under the exact line t.com, in
        # either order: b.t.com keeps level 4 and beats ||b.t.com^$important (level 3).
        allows = ["@@||t.com^$important", "@@||t.com^"]
        if order == "plain-first":
            allows.reverse()
        result = _build({"block": ["||t.com^", "||b.t.com^$important"], "allow": allows}, user_whitelist=["t.com"])
        assert _labels(result, "t.com", "b.t.com") == {"t.com": "resolve", "b.t.com": "resolve"}

    def test_an_exact_allow_of_the_same_level_keeps_the_cover(self) -> None:
        # The exact line t.com and a Custom List @@/^t\.com$/ share level 6; the Permit row's cover stays.
        result = _build(
            {"block": list(BLOCKS), "permit": ["t.com"], "cust": [r"@@/^t\.com$/"]},
            permit_feeds=["permit"],
            user_feeds=["cust"],
            user_whitelist=["t.com"],
        )
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")

    def test_an_entry_that_becomes_a_wildcard_drops_the_cover(self) -> None:
        # A Custom List @@||t.com^ at level 6 makes the entry a wildcard: it covers the names below
        # at its own level, and the weaker cover is not kept beside it.
        result = _build(
            {"block": list(BLOCKS), "permit": ["t.com"], "cust": ["@@||t.com^"]},
            permit_feeds=["permit"],
            user_feeds=["cust"],
            user_whitelist=["t.com"],
        )
        assert result.white_db["t.com"] == {"wildcard": True, "important": True, "band": P.PRIO_USER_ALLOW}
        assert _labels(result, *NAMES) == dict.fromkeys(NAMES, "resolve")


class TestAnExactFeedExceptionGivesNoCover:
    @pytest.mark.parametrize(
        ("feeds", "whitelist"),
        [
            ({"block": ["||t.com^", "||b.t.com^"], "allow": [r"@@/^t\.com$/"]}, ["t.com"]),
            ({"block": ["||t.com^", "||b.t.com^"], "allow": [r"@@/^t\.com$/", EXACT_IMPORTANT]}, []),
            (
                {"block": ["||t.com^", "||b.t.com^"], "allow": [EXACT_IMPORTANT, r"@@/^(www\.)?t\.com$/$important"]},
                [],
            ),
        ],
        ids=["under-a-whitelist-line", "under-a-stronger-exact", "same-level-exacts"],
    )
    def test_the_names_below_stay_blocked(self, feeds: dict[str, list[str]], whitelist: list[str]) -> None:
        # An exact exception @@/^t\.com$/ opens t.com alone: kept beside a stronger or an equal
        # exact allow of t.com, it gives the names below t.com nothing.
        result = _build(feeds, user_whitelist=whitelist)
        assert _labels(result, "t.com", "b.t.com") == {"t.com": "resolve", "b.t.com": "block"}
