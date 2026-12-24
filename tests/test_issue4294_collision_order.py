"""issue #4294: when rows collide on a name, the higher band wins and, within a band, the row the manifest lists first.

The winner decides the reply (its ``log_flag``) and the group the block is logged under. The manifest lists the groups
in the order of the DNSBL page, a ``Primary`` group first.
"""

from __future__ import annotations

import itertools
import json
from pathlib import Path
from typing import Any

import pytest

import pfb_unbound as P

HOST = "webhop.net"
PSL = """// ===BEGIN ICANN DOMAINS===
com
net
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
// ===END PRIVATE DOMAINS===
"""
PSL_RULES = P.parse_psl_rules(PSL)

# (line, covers the host itself, band of a feed's row)
SHAPES = {
    "plain": (HOST, True, 1),
    "anchor": (f"||{HOST}^", True, 1),
    "mask": (f".{HOST}^", False, 1),
    "important anchor": (f"||{HOST}^$important", True, 3),
    "important mask": (f".{HOST}^$important", False, 3),
}
Row = tuple[str, bool, bool]  # shape, Custom List row, TOP1M-filtered group
ROWS: list[Row] = list(itertools.product(SHAPES, (False, True), (False, True)))


def _build(rows: tuple[Row, ...], *, exclusion: tuple[str, ...] = ()) -> P.BuildResult:
    manifest = {
        "feeds": [
            {
                "feed": f"FEED{i}",
                "group": f"GRP{i}",
                "log_flag": "0",
                "provenance": "user" if user else "feed",
                "raw": str(i),
                "top1m": filtered,
            }
            for i, (_, user, filtered) in enumerate(rows)
        ]
    }
    config: dict[str, Any] = {"psl_rules": PSL_RULES, "tld_wildcard_exclusion": list(exclusion)}
    return P.build(
        manifest,
        config,
        line_reader=lambda raw: [SHAPES[rows[int(raw)][0]][0]],
        top1m_enabled=True,
        top1m_lines=[HOST],
    )


def _want(rows: tuple[Row, ...], *, host: bool, listed: bool) -> str | None:
    """The group that must block a name: the host or a subdomain of it, listed in TOP1M or not."""
    ranked = []
    for position, (shape, user, filtered) in enumerate(rows):
        _, covers_host, band = SHAPES[shape]
        if (host and not covers_host) or (listed and filtered):
            continue
        ranked.append((-5 if user else -band, position))
    return f"GRP{min(ranked)[1]}" if ranked else None


def _group(result: P.BuildResult, entry: dict[str, Any] | None) -> str | None:
    return None if entry is None else result.feed_group_index_db[entry["index"]]["group"]


@pytest.mark.parametrize("count", [1, 2, 3])
def test_the_first_row_of_the_highest_band_blocks_a_wildcard_name(count: int) -> None:
    for rows in itertools.product(ROWS, repeat=count):
        result = _build(rows)
        for name, host, listed in ((HOST, True, True), (f"www.{HOST}", False, True), (f"a.{HOST}", False, False)):
            got = _group(result, P.find_zone_match(name, result.zone_db)[1])
            assert got == _want(rows, host=host, listed=listed), (name, rows)


@pytest.mark.parametrize("count", [1, 2, 3])
def test_the_first_row_of_the_highest_band_blocks_an_exact_name(count: int) -> None:
    # A TLD Exclusion host is blocked by exact entries only, so a '.host^' mask blocks nothing.
    for rows in itertools.product(ROWS, repeat=count):
        result = _build(rows, exclusion=(HOST,))
        assert not result.zone_db, rows
        assert _group(result, result.data_db.get(HOST)) == _want(rows, host=True, listed=True), rows


def test_a_losing_regex_row_keeps_its_mark_on_the_winning_exact_entry() -> None:
    # Given an exact row and a regex row that folds to the same name, When either is listed first,
    # Then the entry is the first group's and still answers as one a regex matched.
    lines = {"exact": [HOST], "regex": [r"/^webhop\.net$/"]}
    for order in (("exact", "regex"), ("regex", "exact")):
        feeds = [{"feed": n, "group": n, "log_flag": "0", "raw": n} for n in order]
        config: dict[str, Any] = {"psl_rules": PSL_RULES, "tld_wildcard_exclusion": [HOST]}
        result = P.build({"feeds": feeds}, config, line_reader=lambda raw: lines[raw])
        assert _group(result, result.data_db[HOST]) == order[0]
        assert result.data_db[HOST]["regex"] is True, order


def test_the_tld_blacklist_beats_a_feed_and_a_custom_list_keeps_the_name() -> None:
    # The TLD Blacklist keeps co.uk against a feed's ||co.uk^, plain and with $important.
    # A Custom List entry is the same level, so the row listed first keeps the name.
    config: dict[str, Any] = {
        "psl_rules": PSL_RULES,
        "tld_wildcard_blacklist": ["co.uk"],
        "builtin_log_flag": "0",
    }
    mismatches: list[str] = []
    for line in ("||co.uk^", "||co.uk^$important"):
        result = P.build(
            {"feeds": [{"feed": "F", "group": "G", "log_flag": "3", "raw": "r"}]},
            config,
            line_reader=lambda _raw, line=line: [line],
        )
        entry = result.zone_db.get("co.uk")
        got = (_group(result, entry), None if entry is None else entry["log"])
        if got != ("DNSBL_TLD", "0"):
            mismatches.append(f"{line}: expected ('DNSBL_TLD', '0'), got {got}")
    result = P.build(
        {"feeds": [{"feed": "C", "group": "Custom", "log_flag": "1", "provenance": "user", "raw": "r"}]},
        config,
        line_reader=lambda _raw: ["||co.uk^"],
    )
    entry = result.zone_db.get("co.uk")
    got = (_group(result, entry), None if entry is None else entry["log"])
    if got != ("Custom", "1"):
        mismatches.append(f"custom list: expected ('Custom', '1'), got {got}")
    assert not mismatches, "expected vs actual:\n" + "\n".join(mismatches)


def _answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rows: list[tuple[str, str, str, str]], name: str
) -> dict[str, Any]:
    """The decision for ``name`` with the (group, provenance, log_flag, lines) ``rows`` loaded in that order."""
    feeds = []
    for group, provenance, log_flag, lines in rows:
        (tmp_path / f"{group}.raw").write_text(lines, encoding="utf-8")
        feeds.append(
            {"feed": group, "group": group, "provenance": provenance, "log_flag": log_flag, "raw": f"{group}.raw"}
        )
    manifest = tmp_path / "pfb_py_sources.json"
    manifest.write_text(json.dumps({"version": 1, "config": {}, "feeds": feeds}), encoding="utf-8")
    P.pfb["pfb_py_sources"] = str(manifest)
    P.pfb["pfb_unbound.ini"] = str(tmp_path / "absent.ini")
    P.pfb["python_blocking"] = True
    snap = P._build_swap_snapshot()
    assert snap is not None
    monkeypatch.setattr(P, "_snapshot", snap)
    return P.dnsbl_query_answer(name, "A")


NX, NULL = "3", "0"


@pytest.mark.parametrize(("first", "second"), [(NX, NULL), (NULL, NX)])
@pytest.mark.parametrize("lines", ["mask.icloud.com\n", "||mask.icloud.com^\n"], ids=["plain", "adblock"])
def test_the_first_group_picks_the_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: str, second: str, lines: str
) -> None:
    # Given one domain in two groups with different blocking modes, When it is queried,
    # Then the group listed first (a Primary group is) picks the reply and is the one logged.
    rows = [("First", "feed", first, lines), ("Second", "feed", second, lines)]
    reply = _answer(tmp_path, monkeypatch, rows, "mask.icloud.com")
    assert (reply["blocked"], reply["group"]) == (True, "First")
    snap = P._snapshot
    decision = P.evaluate_domain(
        "mask.icloud.com", "mask.icloud.com", "com", False, P._evaluate_cfg(snap), snap.containers()
    )
    assert (decision.log_type, decision.nxdomain) == (first, first == NX)


@pytest.mark.parametrize("custom_first", [True, False])
def test_a_feed_allow_does_not_unblock_a_custom_list_domain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, custom_first: bool
) -> None:
    # Given a Custom List row and a feed's rule for the same domain, and a feed allow for a subdomain,
    # When the subdomain is queried, Then the Custom List still blocks it, whichever group is first.
    custom = ("Custom", "user", NULL, "||tracker.example^\n")
    feed = ("Feed", "feed", NULL, "||tracker.example^\n@@||sub.tracker.example^\n")
    rows = [custom, feed] if custom_first else [feed, custom]
    reply = _answer(tmp_path, monkeypatch, rows, "sub.tracker.example")
    assert (reply["blocked"], reply["group"]) == (True, "Custom")


@pytest.mark.parametrize("exclusion", [[], [HOST, "example.net"]], ids=["zone", "exact"])
def test_two_rows_whose_joined_names_match_keep_their_own_rank_and_top1m_filter(exclusion: list[str]) -> None:
    # Given two rows whose feed and group names join to one string, the first of them TOP1M-filtered,
    # Then the first still blocks a name TOP1M does not list, and the second a name it lists.
    feeds = [
        {"feed": "F", "group": "DNSBL_XDNSBL_Y", "log_flag": "3", "raw": "a", "top1m": True},
        {"feed": "FDNSBL_X", "group": "DNSBL_Y", "log_flag": "0", "raw": "b"},
    ]
    config: dict[str, Any] = {"psl_rules": PSL_RULES, "tld_wildcard_exclusion": exclusion}
    result = P.build(
        {"feeds": feeds},
        config,
        line_reader=lambda _: [HOST, "example.net"],
        top1m_enabled=True,
        top1m_lines=[HOST],
    )
    for name, group, log_flag in (("example.net", "DNSBL_XDNSBL_Y", "3"), (HOST, "DNSBL_Y", "0")):
        entry = result.data_db.get(name) if exclusion else P.find_zone_match(name, result.zone_db)[1]
        assert entry is not None, name
        assert (_group(result, entry), entry["log"]) == (group, log_flag), name


def test_the_top1m_filter_holds_for_a_row_the_suffix_policy_demotes_to_exact() -> None:
    # Given a TOP1M-filtered row for a listed private suffix that the feed suffix policy blocks as an exact name only,
    # Then TOP1M leaves the name unblocked, and an unlisted suffix of the same row stays blocked.
    private = f"// ===BEGIN PRIVATE DOMAINS===\n{HOST}\nexample.net\n"
    config: dict[str, Any] = {
        "psl_rules": P.parse_psl_rules(PSL.replace("// ===BEGIN PRIVATE DOMAINS===\n", private)),
        "psl_include_private": False,
        "psl_feed_private_policy": "apex",
    }
    feeds = [{"feed": "F", "group": "G", "log_flag": "0", "raw": "r", "top1m": True}]
    result = P.build(
        {"feeds": feeds},
        config,
        line_reader=lambda _: [HOST, "example.net"],
        top1m_enabled=True,
        top1m_lines=[HOST],
    )
    assert (set(result.data_db), set(result.zone_db)) == ({"example.net"}, set())
