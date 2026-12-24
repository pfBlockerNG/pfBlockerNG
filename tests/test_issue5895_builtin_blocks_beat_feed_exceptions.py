"""Issue #5895: TLD Allow and IDN Always stay closed when a feed exempts the name.

The user's Whitelist, an Alerts unlock, and the user's own @@ line still open it.
IDN Confusable stays a check a feed can correct.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _cfg_from_result, _containers_from_result

_COM = ("com",)
_RU = "shop.ru"
_IDN = "xn--mnchen-3ya.de"
_CONFUSABLE = "xn--pple-43d.com"
_ORDINARY = "shop.com"


@dataclass(frozen=True)
class _Case:
    name: str
    query: str
    answer: str
    feeds: dict[str, list[str]]
    user_feeds: tuple[str, ...] = ()
    whitelist: tuple[str, ...] = ()
    unlock: tuple[str, ...] = ()
    permit_feeds: tuple[str, ...] = ()
    original: str | None = None
    tld_blacklist: tuple[str, ...] = ()
    tld_allow: tuple[str, ...] = ()
    idn_mode: P.IdnMode | None = None
    python_idn_block_malicious: bool = True
    expects_regex: bool = False
    reported: tuple[str, str] | None = None


def _rows(
    title: str,
    name: str,
    regex_line: str,
    reported: tuple[str, str],
    *,
    tld_allow: tuple[str, ...] = (),
    idn_mode: P.IdnMode | None = None,
) -> tuple[_Case, ...]:
    """The shared rows for one built-in block. ``reported`` is that block's group and flag."""
    block = f"||{name}^"
    allow = f"@@||{name}^"

    def row(
        label: str,
        answer: str,
        feeds: dict[str, list[str]],
        *,
        user_feeds: tuple[str, ...] = (),
        whitelist: tuple[str, ...] = (),
        unlock: tuple[str, ...] = (),
        expects_regex: bool = False,
        reported_rule: tuple[str, str] | None = None,
    ) -> _Case:
        return _Case(
            f"{title}: {label}",
            name,
            answer,
            feeds,
            user_feeds=user_feeds,
            whitelist=whitelist,
            unlock=unlock,
            tld_allow=tld_allow,
            idn_mode=idn_mode,
            expects_regex=expects_regex,
            reported=reported_rule,
        )

    return (
        row(f"{name} alone stays blocked", "blocked", {}),
        row(f"a feed exception leaves {name} blocked", "blocked", {"F": [allow]}),
        row(
            f"a feed exception marked important leaves {name} blocked",
            "blocked",
            {"F": [allow + "$important"]},
        ),
        row(
            f"a feed regex exception leaves {name} blocked",
            "blocked",
            {"F": [regex_line]},
            expects_regex=True,
        ),
        row(
            f"a feed lists {name} and a feed exempts it, and it stays blocked",
            "blocked",
            {"A": [block], "F": [allow]},
            reported_rule=reported,
        ),
        row(
            f"an important feed block and an important feed exception leave {name} blocked",
            "blocked",
            {"A": [block + "$important"], "F": [allow + "$important"]},
            reported_rule=reported,
        ),
        row(
            f"{name} listed only by feed A stays blocked and is named after feed A",
            "blocked",
            {"A": [block]},
            reported_rule=("A", "1"),
        ),
        row(
            f"the user's own exception opens {name} when a feed also exempts it",
            "opened",
            {"custom": [allow], "F": [allow]},
            user_feeds=("custom",),
        ),
        row(
            f"the whitelist opens {name} when a feed also exempts it",
            "opened",
            {"F": [allow]},
            whitelist=(name,),
        ),
        row(
            f"an alerts unlock opens {name} when a feed also exempts it",
            "opened",
            {"F": [allow]},
            unlock=(name,),
        ),
    )


_CASES = (
    *_rows("TLD Allow", _RU, r"@@/^sh[o]p\.ru$/", ("DNSBL_TLD_Allow", "0"), tld_allow=_COM),
    *_rows("IDN Always", _IDN, r"@@/^xn--m[n]chen-3ya\.de$/", ("DNSBL_IDN", "0"), idn_mode=P.IdnMode.All),
    _Case(
        "TLD Allow: a feed exception for the alias leaves its target shop.ru blocked",
        _RU,
        "blocked",
        {"F": ["@@||alias.example^"]},
        original="alias.example",
        tld_allow=_COM,
    ),
    _Case(
        "TLD Allow: the whitelist opens an alias whose target shop.ru would stay blocked",
        _RU,
        "opened",
        {},
        whitelist=("alias.example",),
        original="alias.example",
        tld_allow=_COM,
    ),
    _Case(
        "TLD Allow: a feed exception opens shop.com, which is an allowed suffix",
        _ORDINARY,
        "opened",
        {"A": ["||shop.com^"], "F": ["@@||shop.com^"]},
        tld_allow=_COM,
    ),
    _Case(
        "IDN Always: a feed exception opens shop.com, which is an ordinary name",
        _ORDINARY,
        "opened",
        {"A": ["||shop.com^"], "F": ["@@||shop.com^"]},
        idn_mode=P.IdnMode.All,
    ),
    _Case(
        "IDN Confusable: xn--pple-43d.com alone stays blocked",
        _CONFUSABLE,
        "blocked",
        {},
        idn_mode=P.IdnMode.Confusable,
    ),
    # A feed exception opens this name. The check is a guess that a feed can correct.
    _Case(
        "IDN Confusable: a feed exception opens xn--pple-43d.com",
        _CONFUSABLE,
        "opened",
        {"F": ["@@||xn--pple-43d.com^"]},
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: xn--pple-43d.com is an alert and resolves when the block is off",
        _CONFUSABLE,
        "alert",
        {},
        idn_mode=P.IdnMode.Confusable,
        python_idn_block_malicious=False,
    ),
    _Case(
        "IDN Confusable: a feed exception opens xn--pple-43d.com when a feed also lists it",
        _CONFUSABLE,
        "opened",
        {"A": ["||xn--pple-43d.com^"], "F": ["@@||xn--pple-43d.com^"]},
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: the same with alerts only",
        _CONFUSABLE,
        "opened",
        {"A": ["||xn--pple-43d.com^"], "F": ["@@||xn--pple-43d.com^"]},
        idn_mode=P.IdnMode.Confusable,
        python_idn_block_malicious=False,
    ),
    _Case(
        "a Permit source leaves shop.xyz blocked on the TLD Blacklist",
        "shop.xyz",
        "blocked",
        {"permit": ["shop.xyz"]},
        permit_feeds=("permit",),
        tld_blacklist=("xyz",),
    ),
    _Case(
        "a Permit source leaves shop.ru blocked when only com is allowed",
        _RU,
        "blocked",
        {"permit": ["shop.ru"]},
        permit_feeds=("permit",),
        tld_allow=_COM,
    ),
    _Case(
        "a Permit source opens shop.com over a feed block",
        _ORDINARY,
        "opened",
        {"A": ["||shop.com^"], "permit": ["shop.com"]},
        permit_feeds=("permit",),
    ),
    _Case(
        "a Permit source leaves a Custom List entry shop.com blocked",
        _ORDINARY,
        "blocked",
        {"custom": ["shop.com"], "permit": ["shop.com"]},
        user_feeds=("custom",),
        permit_feeds=("permit",),
    ),
)


def _cfg(result: P.BuildResult, case: _Case) -> dict[str, Any]:
    cfg = _cfg_from_result(result)
    if case.tld_allow:
        cfg["tld_allow"] = True
        cfg["tld_allow_list"] = list(case.tld_allow)
    if case.idn_mode is not None:
        cfg["idn_mode"] = case.idn_mode
    cfg["python_idn_block_malicious"] = case.python_idn_block_malicious
    return cfg


def _decision(result: P.BuildResult, case: _Case) -> P.DnsblDecision:
    original = case.query if case.original is None else case.original
    tld = case.query.rsplit(".", 1)[-1]
    return P.evaluate_domain(
        case.query,
        original,
        tld,
        case.original is not None,
        _cfg(result, case),
        _containers_from_result(result),
    )


def _answer(decision: P.DnsblDecision) -> str:
    # "opened" is a block an allow lifted. A name no rule names is "not listed".
    if not decision.is_found:
        return "not listed"
    if decision.in_whitelist:
        return "opened"
    return "blocked"


def _build_case(case: _Case) -> P.BuildResult:
    return _build(
        case.feeds,
        user_feeds=case.user_feeds,
        user_whitelist=case.whitelist,
        user_unlock=case.unlock,
        permit_feeds=case.permit_feeds,
        tld_blacklist=case.tld_blacklist,
    )


@pytest.mark.parametrize("case", _CASES, ids=[case.name for case in _CASES])
def test_the_user_gets_this_answer(case: _Case) -> None:
    # Issue #5895. Whitelist, then the user's own block, then a feed exception, then a feed block.
    result = _build_case(case)
    if case.expects_regex:
        assert result.allow_regex_db, f"{case.query}: the feed regex exception was not loaded"
    if case.permit_feeds:
        assert case.query in result.white_db, f"{case.query}: the Permit source did not list the name"
    decision = _decision(result, case)
    if case.answer == "alert":
        left_blocked = decision.is_found and not decision.in_whitelist
        assert decision.idn_alert is not None and not left_blocked, (
            f"{case.query}: expected an alert and a resolving name, "
            f"alert={decision.idn_alert!r} found={decision.is_found} opened={decision.in_whitelist}"
        )
        return
    got = _answer(decision)
    assert got == case.answer, f"{case.query}: expected {case.answer}, got {got}"
    if case.reported is not None:
        got_rule = (decision.group, decision.log_type)
        assert got_rule == case.reported, (
            f"{case.query}: expected group {case.reported[0]} flag {case.reported[1]}, "
            f"got group {got_rule[0]!r} flag {got_rule[1]!r}"
        )


@pytest.mark.parametrize(
    ("name", "tld", "only_exact"),
    [("a.shop.ru", "ru", False), ("a.shop.com", "com", True)],
    ids=[
        "DS and DNSKEY stay blocked for a name TLD Allow blocks",
        "DS and DNSKEY resolve for a name only an exact entry lists",
    ],
)
def test_ds_and_dnskey_keep_these_answers(
    monkeypatch: pytest.MonkeyPatch, name: str, tld: str, only_exact: bool
) -> None:
    # Only com is allowed. A deeper name is an exact entry, so the check can see TLD Allow.
    result = _build({"A": [name]})
    assert name in result.data_db, f"{name}: expected an exact entry, got data {sorted(result.data_db)}"
    snap = P.Snapshot(
        data_db=result.data_db,
        zone_db=result.zone_db,
        white_db=result.white_db,
        regex_db=result.regex_db,
        allow_regex_db=result.allow_regex_db,
        user_regex_db=result.user_regex_db,
        user_allow_regex_db=result.user_allow_regex_db,
        feed_group_index_db=result.feed_group_index_db,
        hsts_db={},
        important_rules=result.important_rules,
        tld_allow_roots=_COM,
    )
    monkeypatch.setitem(P.pfb, "python_blocking", True)
    monkeypatch.setitem(P.pfb, "tld_allow", True)
    got = P._only_exact_entry_blocks(name, tld, snap)
    assert got is only_exact, f"{name}: expected only_exact={only_exact}, got {got}"
