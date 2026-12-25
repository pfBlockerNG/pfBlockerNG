"""Issue #6063: an allow covers the CNAME target of its name, also as a regex that is no plain name."""

from __future__ import annotations

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _cfg_from_result, _containers_from_result

ORIG = "orig.example"
TARGET = "cdn.tracker.example"
FEED_BLOCK = "||tracker.example^"
PSL = """// ===BEGIN ICANN DOMAINS===
example
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
// ===END PRIVATE DOMAINS===
"""


def _build(
    allow: str,
    provenance: str,
    *,
    block: str = FEED_BLOCK,
    block_provenance: str = "feed",
    more: dict[str, tuple[list[str], str]] | None = None,
) -> P.BuildResult:
    rows = {"block": ([block], block_provenance), "allow": ([allow], provenance), **(more or {})}
    manifest = {
        "feeds": [
            {"raw": name, "feed": name, "group": name, "log_flag": "1", "provenance": prov}
            for name, (_, prov) in rows.items()
        ]
    }
    config = {
        "psl_rules": P.parse_psl_rules(PSL),
        "psl_wildcard_enabled": False,
        "psl_include_private": True,
        "tld_wildcard_blacklist": [],
        "tld_wildcard_exclusion": [],
        "user_whitelist": [],
        "user_unlock": [],
    }
    return P.build(manifest, config, line_reader=lambda name: list(rows[name][0]))


def _ask(result: P.BuildResult, name: str, original: str | None = None) -> str:
    decision = P.evaluate_domain(
        name,
        original or name,
        name.rsplit(".", 1)[-1],
        original is not None,
        _cfg_from_result(result),
        _containers_from_result(result),
    )
    if not decision.is_found:
        return "pass"
    return "resolve" if decision.in_whitelist else "block"


@pytest.mark.parametrize("provenance", ["user", "feed"])
def test_a_regex_allow_of_the_asked_name_covers_its_cname_target(provenance: str) -> None:
    result = _build(r"@@/^(orig)\.example$/", provenance)
    assert result.allow_regex_db or result.user_allow_regex_db, "the allow was reduced to a plain name"
    assert _ask(result, TARGET, ORIG) == "resolve"


@pytest.mark.parametrize("provenance", ["user", "feed"])
def test_a_regex_allow_covers_the_target_only_for_the_name_it_matches(provenance: str) -> None:
    result = _build(r"@@/^(orig)\.example$/", provenance)
    assert _ask(result, TARGET, "other.example") == "block"
    assert _ask(result, TARGET) == "block"


def test_a_regex_allow_of_the_target_still_opens_it() -> None:
    result = _build(r"@@/^(cdn)\.tracker\.example$/", "user")
    assert _ask(result, TARGET, ORIG) == "resolve"
    assert _ask(result, TARGET) == "resolve"


@pytest.mark.parametrize(
    ("allow_provenance", "block", "block_provenance", "want"),
    [
        ("feed", FEED_BLOCK, "user", "block"),
        ("feed", "||tracker.example^$important", "feed", "block"),
        ("user", FEED_BLOCK, "user", "resolve"),
        ("user", "||tracker.example^$important", "feed", "resolve"),
    ],
)
def test_the_order_of_rules_holds_for_a_regex_allow_through_a_cname(
    allow_provenance: str, block: str, block_provenance: str, want: str
) -> None:
    result = _build(r"@@/^(orig)\.example$/", allow_provenance, block=block, block_provenance=block_provenance)
    assert _ask(result, TARGET, ORIG) == want


def test_a_weaker_allow_of_the_target_does_not_hide_the_stronger_one_of_the_asked_name() -> None:
    result = _build(
        r"@@/^(orig)\.example$/",
        "user",
        block_provenance="user",
        more={"weaker": ([r"@@/^(cdn)\.tracker\.example$/"], "feed")},
    )
    assert _ask(result, TARGET, ORIG) == "resolve"
    assert _ask(result, TARGET) == "block"
