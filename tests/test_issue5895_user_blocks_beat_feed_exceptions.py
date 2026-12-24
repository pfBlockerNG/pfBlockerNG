"""Issue #5895: a feed exception never opens a site the user blocked.

The user's Whitelist opens a site. The user's own blocks stay closed. A feed
exception still opens what a feed blocks.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _cfg_from_result, _containers_from_result, _live_label

# xyz is on the TLD Blacklist for every row below, unless that row says otherwise.
_TLD = ("xyz",)


@dataclass(frozen=True)
class _Case:
    name: str
    query: str
    answer: str
    feeds: dict[str, list[str]]
    user_feeds: tuple[str, ...] = ()
    whitelist: tuple[str, ...] = ()
    unlock: tuple[str, ...] = ()
    original: str | None = None
    regex: tuple[tuple[str, str], ...] = ()
    tld: tuple[str, ...] = _TLD


_CASES = (
    _Case(
        "a feed exception leaves shop.xyz blocked",
        "shop.xyz",
        "blocked",
        {"feed": ["@@||shop.xyz^"]},
    ),
    _Case(
        "a feed exception marked important leaves shop.xyz blocked",
        "shop.xyz",
        "blocked",
        {"feed": ["@@||shop.xyz^$important"]},
    ),
    _Case(
        "a feed regex exception leaves shop.xyz blocked",
        "shop.xyz",
        "blocked",
        {"feed": [r"@@/^sh[o]p\.xyz$/"]},
    ),
    _Case(
        "a feed exception leaves www.shop.xyz blocked under a custom list entry",
        "www.shop.xyz",
        "blocked",
        {"custom": ["shop.xyz"], "feed": ["@@||www.shop.xyz^"]},
        user_feeds=("custom",),
    ),
    _Case(
        "a feed exception for the alias leaves its target in xyz blocked",
        "cdn.xyz",
        "blocked",
        {"feed": ["@@||alias.example^"]},
        original="alias.example",
    ),
    _Case("the whitelist opens shop.xyz", "shop.xyz", "opened", {}, whitelist=("shop.xyz",)),
    _Case(
        "the whitelist opens shop.xyz when a feed also exempts it",
        "shop.xyz",
        "opened",
        {"feed": ["@@||shop.xyz^"]},
        whitelist=("shop.xyz",),
    ),
    _Case(
        "a leading-dot whitelist opens a name under shop.xyz",
        "a.shop.xyz",
        "opened",
        {},
        whitelist=(".shop.xyz",),
    ),
    _Case(
        "a leading-dot whitelist opens a name under shop.xyz when a feed also exempts it",
        "a.shop.xyz",
        "opened",
        {"feed": ["@@||a.shop.xyz^"]},
        whitelist=(".shop.xyz",),
    ),
    _Case(
        "an alerts unlock opens shop.xyz when a feed also exempts it",
        "shop.xyz",
        "opened",
        {"feed": ["@@||shop.xyz^"]},
        unlock=("shop.xyz",),
    ),
    _Case(
        "the user's own exception opens shop.xyz over the tld blacklist",
        "shop.xyz",
        "opened",
        {"custom": ["@@||shop.xyz^"]},
        user_feeds=("custom",),
    ),
    _Case(
        "the user's own exception opens shop.xyz over the user's own block",
        "shop.xyz",
        "opened",
        {"custom": ["||shop.xyz^", "@@||shop.xyz^"]},
        user_feeds=("custom",),
    ),
    _Case(
        "the whitelist opens an alias target in xyz",
        "cdn.xyz",
        "opened",
        {},
        whitelist=("alias.example",),
        original="alias.example",
    ),
    _Case(
        "a feed exception opens a feed block that is not under xyz",
        "tracker.example",
        "opened",
        {"feed": ["||tracker.example^", "@@||tracker.example^"]},
    ),
    _Case(
        "a custom list entry shop.xyz stays blocked when a feed exempts it",
        "shop.xyz",
        "blocked",
        {"custom": ["shop.xyz"], "feed": ["@@||shop.xyz^"]},
        user_feeds=("custom",),
        tld=(),
    ),
    _Case(
        "a regex list entry stays blocked when a feed exempts it",
        "shop.xyz",
        "blocked",
        {"feed": ["@@||shop.xyz^"]},
        regex=(("Shop", r"^shop\.xyz$"),),
        tld=(),
    ),
    _Case(
        "a feed block marked important stays blocked when a feed exempts it",
        "shop.xyz",
        "blocked",
        {"feed": ["||shop.xyz^$important", "@@||shop.xyz^"]},
        tld=(),
    ),
    _Case("a name in xyz stays blocked when nothing exempts it", "shop.xyz", "blocked", {}),
)


def _answer(result: P.BuildResult, query: str, original: str | None) -> str:
    if original is None:
        label = _live_label(result, query)
    else:
        decision = P.evaluate_domain(
            query,
            original,
            query.rsplit(".", 1)[-1],
            True,
            _cfg_from_result(result),
            _containers_from_result(result),
        )
        if not decision.is_found:
            label = "pass"
        elif decision.in_whitelist:
            label = "resolve"
        else:
            label = "block"
    # "opened" is a block that an allow lifted; a name no rule names is neither.
    return {"block": "blocked", "resolve": "opened", "pass": "not listed"}[label]


@pytest.mark.parametrize("case", _CASES, ids=[case.name for case in _CASES])
def test_the_user_gets_this_answer(case: _Case) -> None:
    # Issue #5895. Whitelist, then the user's own block, then a feed exception, then a feed block.
    result = _build(
        case.feeds,
        user_feeds=case.user_feeds,
        user_whitelist=case.whitelist,
        user_unlock=case.unlock,
        tld_blacklist=case.tld,
    )
    if case.regex:
        compiled = P._dnsbl_compile_user_regex(case.regex, False)
        assert compiled, f"{case.name}: expected the Regex List entry to compile, got {compiled!r}"
        result = replace(result, user_regex_db=compiled)
    got = _answer(result, case.query, case.original)
    assert got == case.answer, f"{case.query}: expected {case.answer}, got {got}"


@pytest.mark.parametrize(
    ("exception", "group", "flag"),
    [(True, "DNSBL_TLD", "0"), (False, "Listed", "1")],
    ids=[
        "with an unrelated feed exception the tld blacklist decides the reply",
        "with nothing else loaded the feed decides the reply",
    ],
)
def test_the_reply_names_the_strongest_block(exception: bool, group: str, flag: str) -> None:
    # Issue #5895. The block that wins is the one named, and its flag is the reply.
    feeds = {"Listed": ["bad.xyz"]}
    if exception:
        feeds["Other"] = ["@@||unrelated.example^"]
    result = _build(feeds, tld_blacklist=_TLD)
    decision = P.evaluate_domain(
        "bad.xyz", "bad.xyz", "xyz", False, _cfg_from_result(result), _containers_from_result(result)
    )
    got = (decision.group, decision.log_type)
    assert got == (group, flag), f"bad.xyz: expected group {group} flag {flag}, got group {got[0]!r} flag {got[1]!r}"
