"""Issue #5326 -- an exact allow regex for one host allows only that host, not its ``www.`` name.

An exactly anchored allow regex such as ``@@/^shop\\.example$/`` is folded by the list build into an
exact ``whiteDB`` key. The DNSBL Whitelist shares that table, and a whitelist line ``shop.example``
also covers ``www.shop.example`` (its ``www.`` is stripped at load and retried at query time). That
retry must not widen a folded regex: the regex never matched ``www.shop.example``. Whitelist lines,
Alerts unlocks and every rule that does cover the ``www.`` name keep allowing it.

Each scenario runs the real ``build()`` and the production ``evaluate_domain()`` through the helpers
of ``tests/test_adr07_emit_wire.py``; where the reference oracle reads the rules the same way, the
live answer is also compared with it.
"""

from __future__ import annotations

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _live_label, _oracle_label

EXACT = r"@@/^shop\.example$/"
UNFOLDED = r"@@/^shop\.exampl[e]$/"


def _labels(result: P.BuildResult, *names: str) -> dict[str, str]:
    return {name: _live_label(result, name) for name in names}


class TestFeedExactAllowRegex:
    @pytest.mark.parametrize("exception", [UNFOLDED, EXACT], ids=["unfolded", "folded"])
    def test_allows_only_the_host_it_matches(self, exception: str) -> None:
        # Given a feed block ||shop.example^ and a feed exception that matches shop.example alone,
        # when each name is queried, then only shop.example resolves, however the regex is spelt.
        feeds = {"block": ["||shop.example^"], "allow": [exception]}
        result = _build(feeds)
        names = ("shop.example", "www.shop.example", "cdn.shop.example")
        expected = {"shop.example": "resolve", "www.shop.example": "block", "cdn.shop.example": "block"}
        assert _labels(result, *names) == expected
        assert {name: _oracle_label(feeds, [], name) for name in names} == expected

    def test_important_exact_allow_leaves_an_important_www_block(self) -> None:
        # Band 4 against band 3: the $important exception still matches shop.example only.
        feeds = {"block": ["||shop.example^$important"], "allow": [EXACT + "$important"]}
        result = _build(feeds)
        expected = {"shop.example": "resolve", "www.shop.example": "block"}
        assert _labels(result, *expected) == expected
        assert {name: _oracle_label(feeds, [], name) for name in expected} == expected

    def test_without_the_exception_both_names_block(self) -> None:
        # Before-state for the two tests above: the block alone covers both names.
        result = _build({"block": ["||shop.example^"]})
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "block",
            "www.shop.example": "block",
        }


class TestCustomListExactAllowRegex:
    def test_custom_list_exact_allow_leaves_its_own_www_block(self) -> None:
        # Given one Custom List with ||www.shop.example^ and @@/^shop\.example$/ (both band 5/6,
        # no feed allow, so the fast path decides), www.shop.example stays blocked.
        result = _build({"cust": ["||www.shop.example^", "||shop.example^", EXACT]}, user_feeds=["cust"])
        assert result.important_rules is False
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": "block",
        }


class TestRulesThatCoverTheWwwName:
    @pytest.mark.parametrize(
        ("exception", "www_answer"),
        [
            (r"@@/^(www\.)?shop\.example$/", "resolve"),
            (r"@@/^(WWW\.)?shop\.example$/", "resolve"),
            (EXACT, "block"),
        ],
        ids=["www-optional", "www-optional-upper-case", "exact"],
    )
    def test_allow_regex_lifts_the_www_name_exactly_when_it_matches_it(self, exception: str, www_answer: str) -> None:
        # An allow regex lifts what it literally matches: ^(www\.)?host$ (any letter case) also matches
        # www.host, ^host$ does not. The reference oracle and the block side read ^(www\.)?host$ as host
        # alone; for allows this keeps the earlier behaviour.
        result = _build({"block": ["||shop.example^"], "allow": [exception]})
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": www_answer,
        }

    @pytest.mark.parametrize(
        "allows",
        [
            [EXACT, "@@||shop.example^"],
            ["@@||shop.example^", EXACT],
            [EXACT + "$important", "@@||shop.example^"],
            ["@@||shop.example^", EXACT + "$important"],
        ],
        ids=[
            "exact-then-wildcard",
            "wildcard-then-exact",
            "important-exact-then-wildcard",
            "wildcard-then-important-exact",
        ],
    )
    def test_wildcard_allow_on_the_same_key_keeps_the_www_name(self, allows: list[str]) -> None:
        # @@||shop.example^ covers www.shop.example; an exact allow on the same key, in either order
        # and at either band, must not take that away.
        result = _build({"block": ["||shop.example^"], "allow": allows})
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": "resolve",
        }

    def test_important_exact_allow_over_a_permit_feed_keeps_the_www_name(self) -> None:
        # A permit feed lists shop.example (band-2 wildcard); a band-4 exact allow on the same key
        # must leave www.shop.example to the permit row, which still beats the band-1 block.
        feeds = {"permit": ["shop.example"], "block": ["||shop.example^"], "allow": [EXACT + "$important"]}
        result = _build(feeds, permit_feeds=["permit"])
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": "resolve",
        }

    @pytest.mark.parametrize("cover", ["permit", "wildcard"])
    def test_www_name_keeps_the_band_of_the_rule_that_covers_it(self, cover: str) -> None:
        # Given an $important block (band 3), a band-2 rule that covers www.shop.example (a permit
        # row or @@||shop.example^) and a band-4 exact @@/^shop\.example$/$important on the same key,
        # shop.example resolves at band 4 while www.shop.example meets only the band-2 rule and stays
        # blocked.
        feeds = {"block": ["||shop.example^$important"], "allow": [EXACT + "$important"]}
        if cover == "permit":
            feeds["permit"] = ["shop.example"]
        else:
            feeds["allow"].insert(0, "@@||shop.example^")
        result = _build(feeds, permit_feeds=["permit"])
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": "block",
        }

    def test_user_exact_allow_does_not_lift_a_feed_wildcard_over_a_user_www_block(self) -> None:
        # A Custom List @@/^shop\.example$/ (band 6) and a feed @@||shop.example^ (band 2) share a key;
        # the Custom List ||www.shop.example^ (band 5) still blocks www.shop.example (nothing blocks shop.example).
        result = _build(
            {"cust": [EXACT, "||www.shop.example^"], "allow": ["@@||shop.example^"]},
            user_feeds=["cust"],
        )
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "pass",
            "www.shop.example": "block",
        }

    @pytest.mark.parametrize("source", ["user_whitelist", "user_unlock"])
    def test_whitelist_and_unlock_still_cover_the_www_name(self, source: str) -> None:
        # A DNSBL Whitelist line or an Alerts unlock for shop.example covers www.shop.example, also
        # when a Custom List exact allow regex sits on the same key and band.
        feeds = {"block": ["||shop.example^"], "cust": [EXACT]}
        if source == "user_whitelist":
            result = _build(feeds, user_feeds=["cust"], user_whitelist=["shop.example"])
        else:
            result = _build(feeds, user_feeds=["cust"], user_unlock=["shop.example"])
        assert _labels(result, "shop.example", "www.shop.example") == {
            "shop.example": "resolve",
            "www.shop.example": "resolve",
        }
