"""Issue #5738 -- a block regex ``/^(www\\.)?host$/`` blocks both names it matches.

The list build folds the rule into exact entries instead of a compiled pattern. One leading ``(www\\.)?``
(any letter case) directly after ``^`` stands for two names, ``host`` and ``www.host``, so it gives two
entries. Every other form keeps its handling: an exact regex gives one entry, a wildcard form a zone, and
a pattern that does not fold stays a regex.

Scenarios run the real ``build()`` and ``evaluate_domain()`` and are compared with the reference oracle.
"""

from __future__ import annotations

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _live_label, _oracle_label

RULE = r"/^(www\.)?shop\.example$/"
NAMES = ("shop.example", "www.shop.example", "cdn.shop.example", "www.cdn.shop.example", "www.www.shop.example")


def _blocked(result: P.BuildResult, names: tuple[str, ...] = NAMES) -> list[str]:
    return [name for name in names if _live_label(result, name) == "block"]


@pytest.mark.parametrize(
    ("rule", "blocked"),
    [
        (RULE, ["shop.example", "www.shop.example"]),
        (r"/^(WWW\.)?Shop\.Example$/", ["shop.example", "www.shop.example"]),
        (RULE + "$important", ["shop.example", "www.shop.example"]),
        (r"/^(www\.)?shop.example$/", ["shop.example", "www.shop.example"]),
        (r"/^(www\.)?www\.shop\.example$/", ["www.shop.example", "www.www.shop.example"]),
        (r"/^shop\.example$/", ["shop.example"]),
        (r"/^www\.shop\.example$/", ["www.shop.example"]),
        (r"/^(.+\.)?shop\.example$/", list(NAMES)),
        (r"/^(www\.)?(cdn\.)?shop\.example$/", list(NAMES[:4])),
        (r"/^(www\.|cdn\.)?shop\.example$/", list(NAMES[:3])),
    ],
)
def test_a_block_regex_blocks_the_names_it_matches(rule: str, blocked: list[str]) -> None:
    result = _build({"f": [rule]})
    assert _blocked(result) == blocked
    assert [name for name in NAMES if _oracle_label({"f": [rule]}, [], name) == "block"] == blocked


def test_the_two_names_are_exact_entries_of_the_same_rule() -> None:
    # No pattern is left to run per query, and both rows carry the rule's feed, band and log setting.
    result = _build({"f": [RULE + "$important"]})
    assert sorted(result.data_db) == ["shop.example", "www.shop.example"]
    assert result.data_db["shop.example"] == result.data_db["www.shop.example"]
    assert result.data_db["shop.example"]["band"] == P.PRIO_FEED_BLOCK_IMPORTANT
    assert (result.zone_db, result.regex_db, result.rejects) == ({}, {}, {})


def test_other_forms_stay_a_regex() -> None:
    kept = [r"/^(www\.)?(cdn\.)?shop\.example$/", r"/^(www\.|cdn\.)?shop\.example$/", r"/^(www\.)?shop.example$/"]
    result = _build({"f": kept})
    assert [entry["re"].pattern for entry in result.regex_db.values()] == [
        rule.strip("/")[:-1] + r"\Z" for rule in kept
    ]  # $ loads as \Z
    assert result.data_db == {}


@pytest.mark.parametrize(
    ("allow", "blocked"),
    [
        (r"@@/^shop\.example$/", ["www.shop.example"]),
        (r"@@/^www\.shop\.example$/", ["shop.example"]),
        (r"@@/^(www\.)?shop\.example$/", []),
    ],
)
def test_an_allow_regex_lifts_the_names_it_matches(allow: str, blocked: list[str]) -> None:
    assert _blocked(_build({"block": [RULE], "allow": [allow]})) == blocked


def test_a_custom_list_rule_blocks_both_names_over_a_feed_allow() -> None:
    result = _build({"cust": [RULE], "allow": ["@@||shop.example^"]}, user_feeds=["cust"])
    assert _blocked(result) == ["shop.example", "www.shop.example"]


def test_a_www_name_too_long_to_be_queried_gets_no_entry() -> None:
    # 253 characters is the longest name a query can hold; with www. in front the second name is over it.
    name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 53, "example"])
    assert len(name) == 253
    result = _build({"f": ["/^(www\\.)?" + name.replace(".", "\\.") + "$/"]})
    assert list(result.data_db) == [name]
    assert result.rejects == {}
