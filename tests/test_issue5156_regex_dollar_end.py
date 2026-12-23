"""Issue #5156: ``$`` in a served DNSBL regex rule matches only at the end of the name.

A feed rule such as ``^(.+\\.)?tracker\\.example$`` is folded into the zone ``tracker.example``, and the
same text in the Regex List is compiled. Python's ``$`` also matches before a newline that ends the
string, so the compiled rule blocked ``tracker.example`` followed by a line feed (a CNAME target may
hold one) and the folded zone did not. Every served rule is compiled with each ``$`` as ``\\Z``: the
feed and Custom_List loader, the Regex List loader and the save-time probe all compile the same text.

Pure pytest, no live Unbound.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

import pfb_dnsbl_regex_rules as rules
import pfb_unbound as P
from pfb_unbound import RegexRule


def served(pattern: str) -> str:
    """The compile text of a fixture pattern with no leading dot run whose every ``$`` is an end anchor."""
    return pattern.replace("$", "\\Z")


# (rule, names it blocks, the same names followed by a line feed)
END_RULES = [
    (r"^(.+\.)?tracker\.example$", ["tracker.example", "a.tracker.example"]),
    (r".*\.tracker\.example$", ["a.tracker.example", "x\n.tracker.example"]),  # a leading dot run
    (r"^(?:ads|track)\.example$|^x\.example$", ["ads.example", "track.example", "x.example"]),  # in a group
    (r"^ads[0-9]+\.example$", ["ads1.example"]),
]


def _feed_compiled(pattern: str) -> Any:
    rule = RegexRule(
        pattern=pattern,
        kind=P.DNSBL_KIND_BLOCK,
        band=P.PRIO_FEED_BLOCK,
        important=False,
        provenance="feed",
        feed="Feed",
        group="DNSBL_Regex",
        log="1",
    )
    db, admitted = P._dnsbl_compile_regex_rules([rule])
    assert admitted == 1, pattern
    return next(iter(db.values()))["re"]


def _user_compiled(pattern: str) -> Any:
    db = P._dnsbl_compile_user_regex([("row", pattern)], False)
    assert set(db) == {"row"}, pattern
    return db["row"]["re"]


def _probe_compiled(pattern: str) -> Any:
    _cost, refusal, compile_text = rules.pfb_regex_admission(pattern)
    assert refusal is None, (pattern, refusal)
    return re.compile(compile_text, rules.REGEX_FLAGS)


COMPILERS = {"feed": _feed_compiled, "regex list": _user_compiled, "probe": _probe_compiled}


@pytest.mark.parametrize("site", sorted(COMPILERS))
@pytest.mark.parametrize(("pattern", "names"), END_RULES, ids=[pattern for pattern, _names in END_RULES])
def test_a_served_rule_does_not_match_a_name_followed_by_a_line_feed(site: str, pattern: str, names: list[str]) -> None:
    # Given: a rule that ends in `$`, compiled where the resolver (or the save-time probe) compiles it
    compiled = COMPILERS[site](pattern)

    # Then: it blocks each name, and not the same name followed by a line feed
    verdicts = {name: compiled.search(name) is not None for name in names}
    assert all(verdicts.values()), "{} {!r}: expected every name blocked: {}".format(site, pattern, verdicts)
    newline_verdicts = {name + "\n": compiled.search(name + "\n") is not None for name in names}
    assert not any(newline_verdicts.values()), "{} {!r}: a name ending in a line feed matched: {}".format(
        site, pattern, newline_verdicts
    )


@pytest.mark.parametrize("pattern", [r"^a\$b$", r"^a[$]b$", r"^a[x$]b$"])
def test_an_escaped_or_class_dollar_stays_a_literal(pattern: str) -> None:
    # Given: a rule that holds a literal `$` and ends in the `$` anchor
    compiled = _user_compiled(pattern)

    # Then: the literal still matches a `$` in the name, and only the anchor is the end of the name
    assert compiled.search("a$b") is not None, compiled.pattern
    assert compiled.search("a$b\n") is None, compiled.pattern
    assert compiled.search("a$bc") is None, compiled.pattern


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        (r"^keep\.example$", r"^keep\.example\Z"),
        (r".*\.x\.com$", r"^(?:(?s:.*)\.x\.com\Z)"),
        (r"^(?:a|b$)c?$", r"^(?:a|b\Z)c?\Z"),
        (r"^a\$b$", r"^a\$b\Z"),
        (r"^a[$]b", r"^a[$]b"),
        (r"^keep\.example", r"^keep\.example"),
    ],
)
def test_the_compile_text_serves_each_dollar_anchor_as_the_end_of_the_name(pattern: str, expected: str) -> None:
    assert rules.pfb_regex_admission(pattern)[2] == expected


def test_the_served_helper_matches_the_admission_compile_text() -> None:
    # The helper other tests use to spell an expected compile text agrees with the gate.
    for pattern in (r"^keep\.example$", r"^(.+\.)?tracker\.example$", "^" + "a" * 210 + "$"):
        assert served(pattern) == rules.pfb_regex_admission(pattern)[2], pattern
