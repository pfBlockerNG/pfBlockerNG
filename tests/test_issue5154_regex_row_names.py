"""Issue #5154: every accepted Regex List row is served under a name of its own.

A row is named from its description (or ``Regex_<row>``), lower-cased. A taken name gets
``_<row>`` appended until it is free, so a renamed row never takes the name of an earlier
row and replaces it in the user regex table.

Pure pytest, no live Unbound.
"""

from __future__ import annotations

import base64
from configparser import ConfigParser
from pathlib import Path
from typing import Any

import pytest

import pfb_unbound as P
from tests.test_issue1718_regex_transport import _ini, _initial_load

# Scenario rows: (row text, the domain its pattern blocks). Each case has one row whose
# description, once ``_<row>`` is appended, names an earlier row.
_CASES = {
    # Row 3 "Tracker" is taken (row 2) and "tracker_3" is taken (row 1).
    "renamed row meets an earlier row": [
        (r"^(.+\.)?one\.example$ # Tracker 3", "one.example"),
        (r"^(.+\.)?two\.example$ # Tracker", "two.example"),
        (r"^(.+\.)?three\.example$ # Tracker", "three.example"),
    ],
    # Row 4 meets "tracker" (row 1), then "tracker_4" (row 2), then "tracker_4_4" (row 3).
    "renamed row meets two earlier rows": [
        (r"^(.+\.)?one\.example$ # Tracker", "one.example"),
        (r"^(.+\.)?two\.example$ # Tracker 4", "two.example"),
        (r"^(.+\.)?three\.example$ # Tracker 4 4", "three.example"),
        (r"^(.+\.)?four\.example$ # Tracker", "four.example"),
    ],
    # Row 3 has no description: "regex_3" is taken (row 1), then "regex_3_3" (row 2).
    "unnamed row meets described rows": [
        (r"^(.+\.)?one\.example$ # Regex 3", "one.example"),
        (r"^(.+\.)?two\.example$ # Regex 3 3", "two.example"),
        (r"^(.+\.)?three\.example$", "three.example"),
    ],
}

_EXPECTED_NAMES = {
    "renamed row meets an earlier row": ["tracker_3", "tracker", "tracker_3_3"],
    "renamed row meets two earlier rows": ["tracker", "tracker_4", "tracker_4_4", "tracker_4_4_4"],
    "unnamed row meets described rows": ["regex_3", "regex_3_3", "regex_3_3_3"],
}


def _encoded(rows: list[tuple[str, str]]) -> str:
    return base64.b64encode("\n".join(text for text, _domain in rows).encode("utf-8")).decode("ascii")


@pytest.mark.parametrize("case", sorted(_CASES))
def test_every_regex_list_row_gets_a_name_of_its_own(case: str) -> None:
    # Given Regex List rows whose descriptions give a renamed row an earlier row's name
    rows = _CASES[case]
    config = ConfigParser()
    config.read_string(_ini(_encoded(rows)))

    # When the rows are read
    entries = P._load_user_regex_entries(config)

    # Then every row keeps its own pattern under a name no other row has
    names = [name for name, _pattern in entries]
    assert names == _EXPECTED_NAMES[case], "names: expected {} got {}".format(_EXPECTED_NAMES[case], names)
    assert len(set(names)) == len(rows), "duplicate names: {}".format(names)
    patterns = [pattern for _name, pattern in entries]
    expected_patterns = [P.pfb_split_regex_line(text)[0].rstrip() for text, _domain in rows]
    assert patterns == expected_patterns, "patterns: expected {} got {}".format(expected_patterns, patterns)


@pytest.mark.parametrize("case", sorted(_CASES))
def test_every_regex_list_row_blocks_its_domain_after_load(case: str, tmp_path: Path, monkeypatch: Any) -> None:
    # Given the same rows in pfb_unbound.ini
    rows = _CASES[case]
    try:
        # When the module loads them at start and in a data reload
        _initial_load(tmp_path, monkeypatch, _ini(_encoded(rows)))
        swapped = P._build_swap_snapshot()
        assert swapped is not None

        # Then every row is in the user regex table and blocks its own domain
        for label, table in (("start", P._snapshot.user_regex_db), ("reload", swapped.user_regex_db)):
            assert len(table) == len(rows), "{}: expected {} rows, got {}".format(label, len(rows), sorted(table))
            for _text, domain in rows:
                hits = sorted(name for name, entry in table.items() if entry["re"].search(domain))
                assert len(hits) == 1, "{}: {} matched by {} (expected one row)".format(label, domain, hits)
    finally:
        P.deinit(0)
