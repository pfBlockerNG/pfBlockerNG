"""Issue #4885 -- three resolver-module gaps on names and Group Policy bypass keys.

1. A CNAME target is decoded label-verbatim (``convert_other``), so a label may hold a
   newline octet. Every served regex rule -- feed and Custom_List, block and allow, and a
   Regex List row -- compiles with IGNORECASE and DOTALL, so ``.`` crosses that newline
   and allow rules see the same name text as block rules.
2. With Wildcard Blocking on, ``tld_wildcard_classify`` makes a build-accepted registrable
   domain a zone even when the strict PSL normaliser refuses one of its labels (an
   underscore, an ``xn--`` label that fails its IDNA round trip); the other classifier
   rules still apply.
3. ``addbypass`` / ``removebypass`` key ``gpListDB`` and the bypass timer by the canonical
   address text the ``[GP_Bypass_List]`` loader writes and a query looks up, so any valid
   spelling of an IPv6 address takes effect. The reply still echoes the text typed.

Pure pytest, no live Unbound.
"""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from configparser import ConfigParser
from typing import Any

import pytest

import pfb_unbound as P

# --------------------------------------------------------------------------- #
# 1. Regex rules cross a newline in a name label
# --------------------------------------------------------------------------- #

_BLOCK_RULE = r"/^(.+\.)?track(er|ing)\.adnet\.example$/"


def _build(feeds: list[dict[str, Any]], lines: dict[str, list[str]]) -> Any:
    manifest = {"feeds": feeds, "config": {}}
    return P.build(manifest, {"regex_cap": False}, line_reader=lambda ref: lines[ref])


def _cname_target(first: str) -> str:
    """``convert_other`` of CNAME rdata naming ``<first>.tracker.adnet.example.``."""
    data = bytearray(b"\x00\x00")
    for label in (first, "tracker", "adnet", "example"):
        data.append(len(label))
        data += label.encode("latin-1")
    return P.convert_other(bytes(data + b"\x00"))


def _cfg() -> dict[str, Any]:
    return {
        "python_blocking": True,
        "dataDB": False,
        "zoneDB": False,
        "tld_allow": False,
        "tld_allow_list": [],
        "dnsbl_ipv4": "10.10.10.1",
        "dnsbl_ipv6": "::1",
        "python_idn": False,
        "regexDB": True,
        "whiteDB": False,
        "allowRegexDB": False,
        "userRegexDB": False,
        "userAllowRegexDB": False,
        "important_rules": False,
        "regex_warn_ms": P.REGEX_WARN_MS_DEFAULT,
        "python_tld_seg": 2,
        "hstsDB": False,
        "hsts_tlds": ("app", "dev"),
    }


def _containers(regex_db: dict[str, Any]) -> dict[str, Any]:
    return {
        "dataDB": {},
        "zoneDB": {},
        "whiteDB": {},
        "hstsDB": {},
        "regexDB": regex_db,
        "allowRegexDB": defaultdict(str),
        "userRegexDB": defaultdict(str),
        "userAllowRegexDB": defaultdict(str),
        "feedGroupIndexDB": defaultdict(list),
    }


def _blocked(regex_db: dict[str, Any], name: str) -> bool:
    tld = P.get_tld_from_name(name) or name
    return P.evaluate_domain(name, name, tld, True, _cfg(), _containers(regex_db)).is_found


def test_a_feed_block_rule_blocks_a_cname_target_with_a_newline_in_a_label() -> None:
    result = _build([{"raw": "F", "feed": "Feed", "group": "G", "log_flag": "1"}], {"F": [_BLOCK_RULE]})
    assert len(result.regex_db) == 1, f"the rule did not reach regexDB as a regex: {result.regex_db!r}"

    control = _cname_target("x")
    assert _blocked(result.regex_db, control), f"control: CNAME target {control!r} not blocked by {_BLOCK_RULE}"

    newlined = _cname_target("x\n")
    assert newlined == "x\n.tracker.adnet.example", f"convert_other kept {newlined!r}; want the label verbatim"
    assert _blocked(result.regex_db, newlined), (
        f"CNAME target {newlined!r} is not blocked by {_BLOCK_RULE}; want it blocked like {control!r}"
    )


def test_allow_and_block_rules_of_every_table_compile_with_the_same_flags() -> None:
    lines = [r"/^(.+\.)?block(ed|er)\.example$/", r"@@/^(.+\.)?allow(ed|er)\.example$/"]
    result = _build(
        [
            {"raw": "F", "feed": "Feed", "group": "G", "log_flag": "1"},
            {"raw": "C", "feed": "Custom", "group": "G", "log_flag": "1", "provenance": "user"},
        ],
        {"F": lines, "C": lines},
    )
    want = re.IGNORECASE | re.DOTALL
    for table, db, name in (
        ("regexDB", result.regex_db, "x\n.blocked.example"),
        ("allowRegexDB", result.allow_regex_db, "x\n.allowed.example"),
        ("userRegexDB", result.user_regex_db, "x\n.blocked.example"),
        ("userAllowRegexDB", result.user_allow_regex_db, "x\n.allowed.example"),
    ):
        assert len(db) == 1, f"{table} holds {len(db)} rules, want 1: {db!r}"
        for rule, entry in db.items():
            compiled = entry["re"]
            assert compiled.flags & want == want, (
                f"{table} {rule} compiles with flags {compiled.flags!r}; want {want!r}"
            )
            for candidate in (name, name.upper()):
                assert compiled.search(candidate), f"{table} {rule} does not match {candidate!r}; want a match"


def test_a_regex_list_row_crosses_a_newline_in_a_label() -> None:
    db = P._dnsbl_compile_user_regex([("Row", r"^(.+\.)?track(er|ing)\.adnet\.example$")], False)
    assert list(db) == ["Row"], f"the Regex List row did not load: {db!r}"
    compiled = db["Row"]["re"]
    for name in ("x\n.tracker.adnet.example", "X\n.TRACKING.ADNET.EXAMPLE"):
        assert compiled.search(name), f"Regex List row {compiled.pattern!r} does not match {name!r}; want a match"


@pytest.mark.parametrize("run", [".+", ".+?"])
def test_a_leading_plus_run_crosses_a_newline_in_its_one_required_character(run: str) -> None:
    """An unanchored rule that starts with ``.+`` is compiled behind a written ``^``; the newline just
    before ``.tracker`` is the one character the run must consume, and it must still match."""
    pattern = run + r"\.tracker\.adnet\.example$"
    name = "x\n.tracker.adnet.example"
    assert re.search(pattern, name, re.IGNORECASE | re.DOTALL), f"{pattern!r} as written misses {name!r}"

    feed = _build([{"raw": "F", "feed": "Feed", "group": "G", "log_flag": "1"}], {"F": [f"/{pattern}/"]})
    assert len(feed.regex_db) == 1, f"the rule did not reach regexDB as a regex: {feed.regex_db!r}"
    assert _blocked(feed.regex_db, name), f"feed rule {pattern!r} does not block {name!r}; want it blocked"

    row = P._dnsbl_compile_user_regex([("Row", pattern)], False)
    assert list(row) == ["Row"], f"the Regex List row did not load: {row!r}"
    compiled = row["Row"]["re"]
    assert compiled.search(name), f"Regex List row {compiled.pattern!r} does not match {name!r}; want a match"


# --------------------------------------------------------------------------- #
# 2. Wildcard Blocking zones every accepted registrable domain
# --------------------------------------------------------------------------- #

_PSL = """// ===BEGIN ICANN DOMAINS===
com
io
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
github.io
// ===END PRIVATE DOMAINS===
"""


def _punycode(label: str) -> str:
    return "xn--" + label.encode("punycode").decode("ascii")


@pytest.mark.parametrize(
    "domain",
    [
        "foo_bar.com",  # an underscore label
        "xn--a.com",  # an xn-- label that is not valid punycode
        _punycode("24\u0628\u0627\u0632\u06cc") + ".com",  # an RTL label opening with a digit
        _punycode("a\u200db") + ".com",  # a zero-width joiner
    ],
)
def test_wildcard_blocking_zones_a_registrable_domain_the_strict_normaliser_refuses(domain: str) -> None:
    assert P.normalise(domain) == domain, f"the build must accept {domain!r} for this test"
    with pytest.raises(ValueError):
        P._psl_normalize_name(domain)
    got = P.tld_wildcard_classify(domain, P.parse_psl_rules(_PSL), set())
    assert got == (P.DNSBL_CLASS_ZONE, domain), (
        f"tld_wildcard_classify({domain!r}) = {got!r}; want its subdomains blocked"
    )


@pytest.mark.parametrize(
    ("domain", "exclusion", "blacklist", "cls"),
    [
        ("a.foo_bar.com", set(), frozenset(), P.DNSBL_CLASS_DATA),  # a host below the registrable domain
        ("foo_bar.com", set(), frozenset({"com"}), P.DNSBL_CLASS_DATA),  # suffix root blacklisted
        ("foo_bar.com", {"foo_bar.com"}, frozenset(), P.DNSBL_CLASS_DATA),  # the domain itself excluded
        ("foo_bar.github.io", set(), frozenset(), P.DNSBL_CLASS_ZONE),  # registrable under a non-ICANN PSL suffix
        ("a..foo_bar.com", set(), frozenset(), P.DNSBL_CLASS_DATA),  # an empty label
    ],
)
def test_the_wildcard_fallback_keeps_the_classifier_rules(
    domain: str, exclusion: set[str], blacklist: frozenset[str], cls: str
) -> None:
    got = P.tld_wildcard_classify(domain, P.parse_psl_rules(_PSL), exclusion, blacklist=blacklist)
    assert got == (cls, domain), f"tld_wildcard_classify({domain!r}) = {got!r}; want {(cls, domain)!r}"


@pytest.mark.parametrize("domain", [".com", "_x."])
def test_a_name_with_an_empty_label_is_never_a_zone(domain: str) -> None:
    """The fallback's own guard: an empty label would make the name its own registrable domain."""
    got = P.tld_wildcard_classify(domain, P.parse_psl_rules(_PSL), set())
    assert got == (P.DNSBL_CLASS_DATA, domain), f"tld_wildcard_classify({domain!r}) = {got!r}; want it exact"


# --------------------------------------------------------------------------- #
# 3. Group Policy bypass commands key by the canonical address
# --------------------------------------------------------------------------- #


def _load_bypass_list(*rows: str) -> None:
    config = ConfigParser()
    config.add_section("GP_Bypass_List")
    for number, row in enumerate(rows):
        config.set("GP_Bypass_List", str(number), row)
    P._load_gp_bypass_list(config)


def _await_thread_stopped(name: str, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not P.python_control_thread(name):
            return
        time.sleep(0.01)
    raise RuntimeError(f"control timer thread {name!r} still active after {timeout}s")


@pytest.mark.parametrize("spelling", ["2001:DB8::5", "2001:0db8::5", "2001:db8:0:0:0:0:0:5"])
def test_removebypass_names_a_configured_address_in_any_spelling(spelling: str) -> None:
    _load_bypass_list("2001:db8::5")
    assert dict(P.gpListDB) == {"2001:db8::5": 0}, f"loader keys: {dict(P.gpListDB)!r}"

    applied, msg = P.pfb_apply_control_command(["python_control", "removebypass", spelling])

    assert applied is True
    assert msg == f"Python_control: Remove bypass for IP: [ {spelling} ]", msg
    assert dict(P.gpListDB) == {}, f"after removebypass {spelling!r}: {dict(P.gpListDB)!r}"


@pytest.mark.parametrize("spelling", ["2001:DB8::7", "2001:0db8::7"])
def test_addbypass_takes_effect_for_any_spelling(spelling: str) -> None:
    assert P.gpListDB.get("2001:db8::7") is None

    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", spelling])

    assert applied is True
    assert msg == f"Python_control: Add bypass for IP: [ {spelling} ]", msg
    assert dict(P.gpListDB) == {"2001:db8::7": 0}, f"after addbypass {spelling!r}: {dict(P.gpListDB)!r}"


def test_a_timed_addbypass_names_the_address_whatever_its_spelling(monkeypatch: pytest.MonkeyPatch) -> None:
    # The timer ends when the test releases it, not after a second of wall clock, and it removes the key it
    # was given, as python_control_addbypass does.
    P.pfb["mod_threading"] = True
    timer = "addbypass2001:db8::7"
    release = threading.Event()

    def held_addbypass(
        duration: int,
        b_ip: str | None,
        owner: tuple[object, Any, str],
        real: Any = P.python_control_addbypass,
    ) -> bool:
        release.wait(timeout=10)
        return real(0, b_ip, owner)

    monkeypatch.setattr(P, "python_control_addbypass", held_addbypass)
    assert P.python_control_thread(timer) is False

    applied, msg = P.pfb_apply_control_command(["python_control", "addbypass", "2001:DB8::7", "1"])
    try:
        assert applied is True, msg
        assert dict(P.gpListDB) == {"2001:db8::7": 0}, f"after timed addbypass: {dict(P.gpListDB)!r}"
        assert P.python_control_thread(timer) is True, f"timer {timer!r} not active"

        again, again_msg = P.pfb_apply_control_command(["python_control", "addbypass", "2001:0db8::7", "1"])
        assert again is False, again_msg
        assert again_msg.endswith("Previous call still in progress"), again_msg
    finally:
        release.set()
        _await_thread_stopped(timer)
        _await_thread_stopped("addbypass2001:DB8::7")
        _await_thread_stopped("addbypass2001:0db8::7")
    assert dict(P.gpListDB) == {}, f"after the timer ended: {dict(P.gpListDB)!r}"
