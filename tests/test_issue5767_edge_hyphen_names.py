"""Issue #5767 -- a listed name with a hyphen at the start or end of a label is loaded and blocked.

"No hyphen at a label edge" is a rule for host names. DNS answers such names, clients query them, and the
Update publishes them, so the list build keeps them in every row form, for block, permit and whitelist
entries. An empty label, a label of hyphens only and a label over 63 characters are still dropped.
"""

from __future__ import annotations

import pytest

import pfb_unbound as P
from tests.test_adr07_emit_wire import _build, _live_label, _oracle_label

PSL = P.parse_psl_rules(
    "\n".join(
        (
            "// ===BEGIN ICANN DOMAINS===",
            "com",
            "example",
            "uk",
            "co.uk",
            "// ===END ICANN DOMAINS===",
            "// ===BEGIN PRIVATE DOMAINS===",
            "github.io",
            "// ===END PRIVATE DOMAINS===",
        )
    )
)


@pytest.mark.parametrize("name", ["login-.shop.example", "-cdn.shop.example", "a.-b-.shop.example", "shop-.example"])
@pytest.mark.parametrize("row", ["{}", "0.0.0.0 {}", "||{}^"])
def test_a_listed_name_is_blocked_in_every_row_form(row: str, name: str) -> None:
    lines = {"f": [row.format(name)]}
    result = _build(lines)
    assert result.rejects == {}
    assert _live_label(result, name) == "block" == _oracle_label(lines, [], name)
    assert _live_label(result, name.replace("-", "")) == "pass", "the name without its hyphens is another name"


def test_a_registrable_name_covers_its_subdomains_like_any_other() -> None:
    # Given public suffix rules, a listed registrable domain is a zone, whatever its hyphens
    row = {"feed": "F", "group": "G", "log_flag": "1", "raw": "r"}
    lines = ["shop.example", "shop-.example", "-shop.co.uk", "login-.shop-.example"]
    result = P.build({"feeds": [row]}, {"psl_rules": PSL}, line_reader=lambda raw: lines)
    assert sorted(result.zone_db) == ["-shop.co.uk", "shop-.example", "shop.example"]
    assert sorted(result.data_db) == ["login-.shop-.example"]


def test_a_permit_list_and_the_whitelist_keep_such_names_too() -> None:
    names = ["login-.shop.example", "-cdn.shop.example"]
    block = {"block": ["||shop.example^"]}
    assert [_live_label(_build(block), name) for name in names] == ["block", "block"], "before: blocked"
    assert [_live_label(_build(block | {"permit": names}, permit_feeds=["permit"]), name) for name in names] == [
        "resolve",
        "resolve",
    ]
    assert [_live_label(_build(block, user_whitelist=names), name) for name in names] == ["resolve", "resolve"]


@pytest.mark.parametrize(
    ("name", "bucket"),
    [
        ("-.shop.example", "shape"),
        ("a.--.shop.example", "shape"),
        ("a..shop.example", "shape"),
        ("shop-", "shape"),
        ("sh op-.example", "shape"),
        ("a" * 63 + "-.example", "wire_cap"),
    ],
)
def test_a_name_that_is_malformed_otherwise_is_still_dropped(name: str, bucket: str) -> None:
    assert P._normalise_verdict(name) == (None, bucket)
