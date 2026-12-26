"""Issue #5895: TLD Allow and IDN Blocking stay closed when a feed exempts the name.

The user's Whitelist, an Alerts unlock, and the user's own @@ line still open it.
A name that IDN Confusable only reports is no block, so a feed exception decides it.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _cfg_from_result, _containers_from_result

_COM = ("com",)
_RU = "shop.ru"
_IDN = "xn--mnchen-3ya.de"
_CONFUSABLE = "xn--pple-43d.com"
_CONFUSABLE_SHOWN = "xn--pple-43d [\u0430pple] Cyrillic Latin"
_SUSPICIOUS = "xn--bnk-1ce.com"
_SUSPICIOUS_SHOWN = "xn--bnk-1ce [b\u0561nk] Armenian Latin"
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
    python_idn_escalate_suspicious: bool = False
    expects_regex: bool = False
    regex_list: str | None = None
    reported: tuple[str, ...] | None = None


def _rows(
    title: str,
    name: str,
    regex_line: str,
    reported: tuple[str, ...],
    *,
    tld_allow: tuple[str, ...] = (),
    idn_mode: P.IdnMode | None = None,
    escalate_suspicious: bool = False,
) -> tuple[_Case, ...]:
    """The shared rows for one built-in block. ``reported`` is what the log says for it, as in ``_report``."""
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
        reported_rule: tuple[str, ...] | None = None,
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
            python_idn_escalate_suspicious=escalate_suspicious,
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
            reported_rule=("A", "A", "1", "TLD", name, "A", "custom"),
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
        row(
            f"the user's own exception opens {name} when a feed lists it and a feed exempts it",
            "opened",
            {"A": [block], "custom": [allow], "F": [allow]},
            user_feeds=("custom",),
        ),
        row(
            f"the whitelist opens {name} when a feed lists it and a feed exempts it",
            "opened",
            {"A": [block], "F": [allow]},
            whitelist=(name,),
        ),
        row(
            f"an alerts unlock opens {name} when a feed lists it and a feed exempts it",
            "opened",
            {"A": [block], "F": [allow]},
            unlock=(name,),
        ),
    )


_CASES = (
    *_rows(
        "TLD Allow",
        _RU,
        r"@@/^sh[o]p\.ru$/",
        ("TLD_Allow", "DNSBL_TLD_Allow", "0", "Python", _RU, "DNSBL_TLD_Allow", "builtin"),
        tld_allow=_COM,
    ),
    *_rows(
        "IDN Always",
        _IDN,
        r"@@/^xn--m[n]chen-3ya\.de$/",
        ("IDN", "DNSBL_IDN", "0", "Python", _IDN, "DNSBL_IDN", "builtin"),
        idn_mode=P.IdnMode.All,
    ),
    _Case(
        "TLD Allow: a name under a feed entry stays blocked and is logged by its own name",
        "www.shop.ru",
        "blocked",
        {"A": ["||shop.ru^"], "F": ["@@||www.shop.ru^"]},
        tld_allow=_COM,
        reported=("TLD_Allow", "DNSBL_TLD_Allow", "0", "Python", "www.shop.ru", "DNSBL_TLD_Allow", "builtin"),
    ),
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
    *_rows(
        "IDN Confusable",
        _CONFUSABLE,
        r"@@/^xn--pp[l]e-43d\.com$/",
        (
            P.IDN_FEED_MALICIOUS,
            P.IDN_GROUP_MALICIOUS,
            "0",
            "Python",
            _CONFUSABLE_SHOWN,
            P.IDN_GROUP_MALICIOUS,
            "builtin",
        ),
        idn_mode=P.IdnMode.Confusable,
    ),
    *_rows(
        "IDN Confusable, suspicious names blocked too",
        _SUSPICIOUS,
        r"@@/^xn--bn[k]-1ce\.com$/",
        (P.IDN_FEED_SUSPECT, P.IDN_GROUP_SUSPECT, "0", "Python", _SUSPICIOUS_SHOWN, P.IDN_GROUP_SUSPECT, "builtin"),
        idn_mode=P.IdnMode.Confusable,
        escalate_suspicious=True,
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
        "IDN Confusable: a listed target of an alias stays blocked and is logged by its own name",
        _CONFUSABLE,
        "blocked",
        {"A": ["||xn--pple-43d.com^"], "F": ["@@||xn--pple-43d.com^"]},
        original="alias.example",
        idn_mode=P.IdnMode.Confusable,
        reported=(
            P.IDN_FEED_MALICIOUS,
            P.IDN_GROUP_MALICIOUS,
            "0",
            "Python_CNAME",
            _CONFUSABLE,
            P.IDN_GROUP_MALICIOUS,
            "builtin",
        ),
    ),
    _Case(
        "IDN Confusable: a feed exception for the alias leaves its target blocked",
        _CONFUSABLE,
        "blocked",
        {"F": ["@@||alias.example^$important"]},
        original="alias.example",
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: a name below it that a feed lists by itself stays blocked",
        f"a.{_CONFUSABLE}",
        "blocked",
        {"A": [f"a.{_CONFUSABLE}"], "F": [f"@@||{_CONFUSABLE}^"]},
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "TLD Allow blocks an xn-- name of another suffix that IDN Confusable leaves alone",
        "xn--mnchen-3ya.ru",
        "blocked",
        {"F": ["@@||xn--mnchen-3ya.ru^"]},
        tld_allow=_COM,
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "TLD Allow leaves a name of an allowed suffix open that IDN Confusable only reports",
        _SUSPICIOUS,
        "alert",
        {},
        tld_allow=_COM,
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: the whitelist opens an alias whose target would stay blocked",
        _CONFUSABLE,
        "opened",
        {"F": ["@@||xn--pple-43d.com^"]},
        whitelist=("alias.example",),
        original="alias.example",
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: a feed exception opens shop.com, which is an ordinary name",
        _ORDINARY,
        "opened",
        {"A": ["||shop.com^"], "F": ["@@||shop.com^"]},
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "IDN Confusable: a feed exception opens a listed xn--pple-43d.com when the name is only reported",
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
        "a Permit source leaves an xn-- name blocked with IDN Always",
        _IDN,
        "blocked",
        {"permit": [_IDN]},
        permit_feeds=("permit",),
        idn_mode=P.IdnMode.All,
    ),
    _Case(
        "a Permit source leaves xn--pple-43d.com blocked with IDN Confusable",
        _CONFUSABLE,
        "blocked",
        {"permit": [_CONFUSABLE]},
        permit_feeds=("permit",),
        idn_mode=P.IdnMode.Confusable,
    ),
    _Case(
        "a Permit source leaves shop.com blocked by the Regex List",
        _ORDINARY,
        "blocked",
        {"permit": ["shop.com"]},
        permit_feeds=("permit",),
        regex_list=r"^shop\.com$",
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
    cfg["idn_mode"] = case.idn_mode or P.IdnMode.Off
    cfg["python_idn_block_malicious"] = case.python_idn_block_malicious
    cfg["python_idn_escalate_suspicious"] = case.python_idn_escalate_suspicious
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


def _report(decision: P.DnsblDecision) -> tuple[str, ...]:
    """Feed, group, log flag, block type, evaluated name, group owner and its origin."""
    d = decision
    return (d.feed, d.group, d.log_type, d.b_type, d.b_eval, d.group_owner, d.group_origin)


def _answer(decision: P.DnsblDecision) -> str:
    # "opened" is a block an allow lifted. A name no rule names is "not listed".
    if not decision.is_found:
        return "not listed"
    if decision.in_whitelist:
        return "opened"
    return "blocked"


def _build_case(case: _Case) -> P.BuildResult:
    result = _build(
        case.feeds,
        user_feeds=case.user_feeds,
        user_whitelist=case.whitelist,
        user_unlock=case.unlock,
        permit_feeds=case.permit_feeds,
        tld_blacklist=case.tld_blacklist,
    )
    if case.regex_list is None:
        return result
    return replace(result, user_regex_db=P._dnsbl_compile_user_regex([("Mine", case.regex_list)], False))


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
        got_report = _report(decision)
        assert got_report == case.reported, f"{case.query}: expected {case.reported}, got {got_report}"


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
