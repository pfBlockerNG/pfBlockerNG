"""Issue #5689 -- the two choices the Alerts page offers on a TLD_CNAME row both lift its block.

A TLD_CNAME row: the queried name ``app.shop.example`` is a CNAME of ``x.tracker.example``, which a wildcard
(zone) entry of ``tracker.example`` blocks. The row's Whitelist icon offers "1. Wildcard Whitelist" of the zone
(the DNSBL Whitelist entry ``.tracker.example``) and "2. Exclude" (the TLD Exclusion entry ``tracker.example``),
the same two choices a TLD row offers. Both are checked here through the real ``build()`` and ``evaluate_domain``,
also under a wider zone: the wildcard whitelist lifts the block by both zones, the Exclusion only the zone's own.
"""

from __future__ import annotations

from typing import Any

import pytest

import pfb_unbound
from pfb_unbound import evaluate_domain
from tests.test_adr07_user_regex_containers import _snapshot

QUERIED = "app.shop.example"
TARGET = "x.tracker.example"
ZONE = "tracker.example"


@pytest.fixture(autouse=True)
def _blocking_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(pfb_unbound.pfb, "python_blocking", True)


def _decision(name: str, original: str, is_cname: bool, rules: list[str], **config: Any) -> pfb_unbound.DnsblDecision:
    """The decision for ``name`` (a CNAME target of ``original`` when ``is_cname``) over a feed of ``rules``."""
    manifest = {"feeds": [{"raw": "Feed", "feed": "Feed", "group": "Group", "log_flag": "1", "provenance": "feed"}]}
    settings = {"tld_wildcard_blacklist": [], "tld_wildcard_exclusion": [], **config}
    result = pfb_unbound.build(manifest, settings, line_reader=lambda raw: list(rules))
    snapshot = _snapshot(
        data_db=result.data_db,
        zone_db=result.zone_db,
        white_db=result.white_db,
        feed_group_index_db=result.feed_group_index_db,
        important_rules=result.important_rules,
    )
    cfg = pfb_unbound._evaluate_cfg(snapshot)
    return evaluate_domain(name, original, "example", is_cname, cfg, snapshot.containers())


def _target_decision(**config: Any) -> pfb_unbound.DnsblDecision:
    """The decision for the CNAME target of ``QUERIED`` over a feed that wildcard blocks ``ZONE``."""
    return _decision(TARGET, QUERIED, True, [f"||{ZONE}^"], **config)


def test_the_row_is_a_tld_cname_block_of_the_zone() -> None:
    decision = _target_decision()
    assert (decision.is_found, decision.in_whitelist) == (True, False)
    assert (decision.b_type, decision.b_eval) == ("TLD_CNAME", ZONE)


def test_choice_1_the_wildcard_whitelist_of_the_zone_lifts_the_block() -> None:
    decision = _target_decision(user_whitelist=[f".{ZONE}"])
    assert decision.in_whitelist is True


def test_choice_2_the_tld_exclusion_of_the_zone_lifts_the_block() -> None:
    decision = _target_decision(tld_wildcard_exclusion=[ZONE])
    assert decision.is_found is False


def test_the_exact_whitelist_entry_of_the_zone_the_old_dialog_offered_does_not() -> None:
    decision = _target_decision(user_whitelist=[ZONE])
    assert (decision.is_found, decision.in_whitelist) == (True, False)


def test_an_exact_whitelist_entry_of_the_queried_name_lifts_the_block() -> None:
    decision = _target_decision(user_whitelist=[QUERIED])
    assert decision.in_whitelist is True


def test_an_exact_whitelist_entry_of_a_tld_rows_queried_name_lifts_the_block() -> None:
    blocked = _decision(f"ads.{ZONE}", f"ads.{ZONE}", False, [f"||{ZONE}^"])
    assert (blocked.is_found, blocked.b_type, blocked.b_eval) == (True, "TLD", ZONE)
    lifted = _decision(f"ads.{ZONE}", f"ads.{ZONE}", False, [f"||{ZONE}^"], user_whitelist=[f"ads.{ZONE}"])
    assert lifted.in_whitelist is True


WIDER = "shop.example"
NESTED = f"tracker.{WIDER}"
NESTED_TARGET = f"x.{NESTED}"
NESTED_RULES = [f"||{WIDER}^", f"||{NESTED}^"]


def test_a_row_under_nested_zones_is_blocked_by_the_narrower_zone() -> None:
    decision = _decision(NESTED_TARGET, QUERIED, True, NESTED_RULES)
    assert (decision.is_found, decision.in_whitelist) == (True, False)
    assert (decision.b_type, decision.b_eval) == ("TLD_CNAME", NESTED)


def test_the_wildcard_whitelist_of_the_zone_lifts_a_block_by_a_wider_zone_too() -> None:
    decision = _decision(NESTED_TARGET, QUERIED, True, NESTED_RULES, user_whitelist=[f".{NESTED}"])
    assert decision.in_whitelist is True


def test_the_tld_exclusion_of_the_zone_lifts_its_block_but_not_a_block_by_a_wider_zone() -> None:
    decision = _decision(NESTED_TARGET, QUERIED, True, NESTED_RULES, tld_wildcard_exclusion=[NESTED])
    assert (decision.is_found, decision.in_whitelist) == (True, False)
    assert (decision.b_type, decision.b_eval) == ("TLD_CNAME", WIDER), "the wider zone still blocks the name"
