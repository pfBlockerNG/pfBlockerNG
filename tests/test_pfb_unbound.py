import contextlib
import dataclasses
import json
import queue
import random
import re
import sys
import threading
import types
from collections import defaultdict
from collections.abc import Callable, Iterator
from configparser import ConfigParser
from typing import Any

import pytest
import unboundmodule

# Unbound injects these as module-level globals at runtime; conftest copies them
# from the unboundmodule stub onto builtins so pfb_unbound (which references them
# as bare globals) imports cleanly. Bind the same stub objects locally for the
# tests -- importing them from the stub (rather than builtins) also keeps them
# resolvable for the static type checkers.
from unboundmodule import (
    MODULE_ERROR,
    MODULE_EVENT_MODDONE,
    MODULE_EVENT_NEW,
    MODULE_EVENT_PASS,
    MODULE_FINISHED,
    MODULE_RESTART_NEXT,
    MODULE_WAIT_MODULE,
    MODULE_WAIT_SUBQUERY,
    PKT_AA,
    PKT_QR,
    PKT_RA,
    RCODE_NOERROR,
    RCODE_NXDOMAIN,
    RR_CLASS_IN,
    DNSMessage,
    sec_status_insecure,
    storeQueryInCache,
)

import pfb_unbound
from pfb_unbound import (
    DNSBL_CLASS_DATA,
    DNSBL_CLASS_ZONE,
    IDN_FEED_MALICIOUS,
    IDN_GROUP_MALICIOUS,
    IDN_MODE_CONFUSABLE,
    PRIO_FEED_BLOCK_IMPORTANT,
    _parse_ini_int,
    convert_ipv4,
    convert_ipv6,
    convert_other,
    evaluate_domain,
    evaluate_noaaaa,
    find_noaaaa_wildcard_parent,
    find_zone_match,
    hsts_check_domain,
    is_unknown,
    iter_domain_suffixes,
    parse_tld_allow,
    python_control_duration,
    resolve_feed_group,
    tld_wildcard_classify,
    whitelist_check_domain,
)


def _psl_rules(lines: list[str], *_ignored: object) -> pfb_unbound.PslRules:
    """Build parsed-style rules for legacy fixture suffix rows."""
    return pfb_unbound.PslRules(icann_exact=tuple(line.strip() for line in lines if line.strip()))


# ---------------------------------------------------------------------------
# Test-only insert helpers
# Each helper writes into the relevant flat dict (the runtime matching structure)
# AND sets the enabling pfb[...] flag, so tests don't poke module internals
# directly. (ADR-01's trie was rejected and rolled back; see legacy/benchmarks/.)
# ---------------------------------------------------------------------------


def add_data(domain: str, log: str = "1", index: int = 0) -> None:
    pfb_unbound._snapshot.data_db[domain] = {"log": log, "index": index, "band": 1}
    pfb_unbound.pfb["dataDB"] = True


def add_zone(domain: str, log: str = "1", index: int = 0) -> None:
    pfb_unbound._snapshot.zone_db[domain] = {"log": log, "index": index, "band": 1}
    pfb_unbound.pfb["zoneDB"] = True


def add_white(domain: str, wildcard: bool = False) -> None:
    pfb_unbound._snapshot.white_db[domain] = wildcard
    pfb_unbound.pfb["whiteDB"] = True


def add_noaaaa(domain: str, wildcard: bool = False) -> None:
    pfb_unbound.noAAAADB[domain] = wildcard
    pfb_unbound.pfb["noAAAADB"] = True


def add_hsts(domain: str) -> None:
    pfb_unbound._snapshot.hsts_db[domain] = 0
    pfb_unbound.pfb["hstsDB"] = True


def set_feed_group(index: int, feed: str, group: str) -> None:
    pfb_unbound._snapshot.feed_group_index_db[index] = {"feed": feed, "group": group}
    pfb_unbound._snapshot.group_epochs.setdefault((group, "custom"), "fixture-epoch")


def _is_block(dec: Any) -> bool:
    # A decisionDB entry's DNSBL axis is a block iff found and not whitelisted -- the
    # same predicate operate()/get_details_dnsbl use. dec is a composed Decision (or
    # None); the DNSBL verdict lives on dec.dnsbl (UNSET until the DNSBL stratum ran).
    if dec is None or dec.dnsbl is pfb_unbound.UNSET:
        return False
    return dec.dnsbl.is_found and not dec.dnsbl.in_whitelist


def _dnsbl_decision(**kw: Any) -> Any:
    # A bare DnsblDecision; kw overrides defaults (a not-found/allow verdict by default).
    fields: dict[str, Any] = {
        "is_found": False,
        "in_whitelist": False,
        "in_hsts": False,
        "null_blocking": True,
        "nxdomain": False,
        "log_type": "",
        "b_type": "",
        "p_type": "",
        "feed": "",
        "group": "",
        "b_eval": "",
    }
    fields.update(kw)
    fields.setdefault("group_owner", fields["group"])
    fields.setdefault("group_origin", "custom")
    return pfb_unbound.DnsblDecision(**fields)


def allow_decision() -> Any:
    # A composed Decision whose DNSBL axis is a not-found (allow) verdict -- seeds the
    # allow short-circuit path (the old excludeDB membership). Stamped with the LIVE
    # snapshot generation: a seeded memo plays a verdict the live snapshot produced
    # (an unstamped/foreign-generation one reads as stale, issue #1074).
    return pfb_unbound.Decision(dnsbl=_dnsbl_decision(), snap_gen=pfb_unbound._snapshot.gen)


def block_decision(**kw: Any) -> Any:
    # A composed Decision whose DNSBL axis is a block; kw overrides DnsblDecision fields.
    # Live-generation stamp: same contract as allow_decision above.
    base = {"is_found": True, "log_type": "1", "b_type": "DNSBL", "p_type": "Python", "feed": "F", "group": "G"}
    base.update(kw)
    return pfb_unbound.Decision(dnsbl=_dnsbl_decision(**base), snap_gen=pfb_unbound._snapshot.gen)


class TestIsUnknown:
    def test_none_returns_unknown(self) -> None:
        assert is_unknown(None) == "Unknown", f"expected 'Unknown', got {is_unknown(None)!r}"

    def test_empty_string_returns_unknown(self) -> None:
        assert is_unknown("") == "Unknown", f"expected 'Unknown', got {is_unknown('')!r}"

    def test_zero_returns_unknown(self) -> None:
        assert is_unknown(0) == "Unknown", f"expected 'Unknown', got {is_unknown(0)!r}"

    def test_false_returns_unknown(self) -> None:
        assert is_unknown(False) == "Unknown", f"expected 'Unknown', got {is_unknown(False)!r}"

    def test_nonempty_string_returned_as_is(self) -> None:
        assert is_unknown("example.com") == "example.com", f"expected 'example.com', got {is_unknown('example.com')!r}"

    def test_ip_string_returned_as_is(self) -> None:
        assert is_unknown("192.168.1.1") == "192.168.1.1", f"expected '192.168.1.1', got {is_unknown('192.168.1.1')!r}"

    def test_string_zero_returned_as_is(self) -> None:
        # '0' is a non-empty string, so it is not unknown
        assert is_unknown("0") == "0", f"expected '0', got {is_unknown('0')!r}"

    def test_nonzero_int_returned_as_is(self) -> None:
        assert is_unknown(42) == 42, f"expected 42, got {is_unknown(42)!r}"


class TestConvertIPv4:
    # x[2], x[3], x[4], x[5] are the four octets; x[0] and x[1] are ignored

    def test_standard_address(self) -> None:
        assert convert_ipv4(bytes([0, 0, 192, 168, 1, 1])) == "192.168.1.1", (
            f"expected '192.168.1.1', got {convert_ipv4(bytes([0, 0, 192, 168, 1, 1]))!r}"
        )

    def test_loopback(self) -> None:
        assert convert_ipv4(bytes([0, 0, 127, 0, 0, 1])) == "127.0.0.1", (
            f"expected '127.0.0.1', got {convert_ipv4(bytes([0, 0, 127, 0, 0, 1]))!r}"
        )

    def test_broadcast(self) -> None:
        assert convert_ipv4(bytes([0, 0, 255, 255, 255, 255])) == "255.255.255.255", (
            f"expected '255.255.255.255', got {convert_ipv4(bytes([0, 0, 255, 255, 255, 255]))!r}"
        )

    def test_all_zeros(self) -> None:
        assert convert_ipv4(bytes([0, 0, 0, 0, 0, 0])) == "0.0.0.0", (
            f"expected '0.0.0.0', got {convert_ipv4(bytes([0, 0, 0, 0, 0, 0]))!r}"
        )

    def test_empty_bytes_returns_unknown(self) -> None:
        assert convert_ipv4(b"") == "Unknown", f"expected 'Unknown', got {convert_ipv4(b'')!r}"

    def test_none_returns_unknown(self) -> None:
        assert convert_ipv4(None) == "Unknown", f"expected 'Unknown', got {convert_ipv4(None)!r}"


class TestConvertIPv6:
    # x[2] through x[17] are the 16 address bytes; x[0] and x[1] are ignored

    def test_loopback(self) -> None:
        x = bytes([0, 0] + [0] * 15 + [1])
        assert convert_ipv6(x) == "0000:0000:0000:0000:0000:0000:0000:0001", (
            f"expected '0000:0000:0000:0000:0000:0000:0000:0001', got {convert_ipv6(x)!r}"
        )

    def test_known_prefix(self) -> None:
        # 2001:0db8::1
        x = bytes([0, 0, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        assert convert_ipv6(x) == "2001:0db8:0000:0000:0000:0000:0000:0001", (
            f"expected '2001:0db8:0000:0000:0000:0000:0000:0001', got {convert_ipv6(x)!r}"
        )

    def test_all_zeros_not_unknown(self) -> None:
        # All-zeros IPv6 address is a valid (if unusual) value
        x = bytes([0, 0] + [0] * 16)
        assert convert_ipv6(x) == "0000:0000:0000:0000:0000:0000:0000:0000", (
            f"expected '0000:0000:0000:0000:0000:0000:0000:0000', got {convert_ipv6(x)!r}"
        )

    def test_empty_bytes_returns_unknown(self) -> None:
        assert convert_ipv6(b"") == "Unknown", f"expected 'Unknown', got {convert_ipv6(b'')!r}"

    def test_none_returns_unknown(self) -> None:
        assert convert_ipv6(None) == "Unknown", f"expected 'Unknown', got {convert_ipv6(None)!r}"


def _rr_dname(name: str) -> bytes:
    """Build an rr_data-shaped payload: the 2-byte RDATA length prefix (x[0:2])
    followed by an uncompressed RFC 1035 SS3.3.1 wire-format dname -- each label a
    1-63 length octet plus that many raw bytes, terminated by the zero-length root
    label. Shared by TestConvertOther and the operate()-level CNAME test below.
    """
    wire = b"".join(len(lbl).to_bytes(1, "big") + lbl.encode("latin-1") for lbl in name.split(".")) + b"\x00"
    return len(wire).to_bytes(2, "big") + wire


class TestConvertOther:
    # rr_data for a CNAME/NS/PTR-class record is a 2-byte RDATA length prefix (x[0:2])
    # followed by an UNCOMPRESSED wire-format domain name (RFC 1035 SS3.3.1): each label
    # is a 1-63 length octet followed by that many raw content bytes, terminated by a
    # zero-length root label. convert_other() must walk that structure -- not scrape
    # x[3:] byte-by-byte guessing at dot/space/pipe punctuation from the octet VALUE
    # (the old contract this class used to pin). A malformed/out-of-range length octet
    # (>63 -- e.g. a compression pointer, forbidden in an uncompressed dname) or one
    # that overruns the remaining buffer is fail-safe: the "Unknown" sentinel, the same
    # one used for a genuinely empty name -- never scraped junk. The CNAME walk's
    # `!= "Unknown"` guard (the DNSBL CNAME walk in operate()) depends on that to skip a bad decode
    # rather than DNSBL-evaluate garbage.

    def test_interior_16char_label_decodes_whole_name(self) -> None:
        # A label longer than the old scrape's accidental 1..12 "dot" window must NOT
        # merge with its neighbour. RED today: the 16-char label yields "wwwgoogleadservices.com".
        x = _rr_dname("www.googleadservices.com")
        assert convert_other(x) == "www.googleadservices.com", (
            f"expected 'www.googleadservices.com', got {convert_other(x)!r}"
        )

    def test_interior_13char_label_decodes_whole_name(self) -> None:
        # The old scrape treated the length octet 13 as a "carriage return" that stops
        # decoding entirely. RED today: truncates to "www".
        x = _rr_dname("www.thirteenchars.com")
        assert convert_other(x) == "www.thirteenchars.com", (
            f"expected 'www.thirteenchars.com', got {convert_other(x)!r}"
        )

    def test_interior_40char_label_decodes_whole_name(self) -> None:
        # A 34-63 length octet fell into the old scrape's `else: chr(val)` branch and was
        # emitted as a stray punctuation character. RED today: "www(aaaa...aaa.com" (the
        # "(" is chr(40), the label's own length octet leaking into the output).
        label = "a" * 40
        x = _rr_dname(f"www.{label}.com")
        assert convert_other(x) == f"www.{label}.com", f"expected {f'www.{label}.com'!r}, got {convert_other(x)!r}"

    def test_label_content_byte_above_126_is_preserved(self) -> None:
        # Label content is arbitrary binary (RFC 2181 SS11) -- a byte > 126 is part of
        # the name, not a control code to drop. RED today: the old scrape's
        # `val <= 33 or val > 126: continue` silently dropped it ("ab" instead of "a\xe9b").
        wire = bytes([3]) + b"www" + bytes([3]) + bytes([ord("a"), 0xE9, ord("b")]) + bytes([3]) + b"com" + b"\x00"
        x = bytes([0, len(wire)]) + wire
        assert convert_other(x) == "www.a\xe9b.com", f"expected 'www.aéb.com', got {convert_other(x)!r}"

    def test_plain_two_label_name_decodes_unchanged(self) -> None:
        # No regression on the short-label path: every label here already fit inside the
        # old scrape's accidental 1..12 "dot" window, so this is green both before and
        # after the decoder rewrite.
        x = _rr_dname("example.com")
        assert convert_other(x) == "example.com", f"expected 'example.com', got {convert_other(x)!r}"

    def test_root_only_dname_is_unknown(self) -> None:
        # A bare zero-length root label (no preceding labels) is the empty name --
        # decodes to the "Unknown" sentinel, not an empty string. Also covers the old
        # "empty payload" case (b"\x00\x00\x00"), which meant something different under
        # the retired x[3:]-scrape contract; this is its wire-format-shaped replacement.
        x = bytes([0, 1, 0])
        assert convert_other(x) == "Unknown", f"expected 'Unknown', got {convert_other(x)!r}"

    def test_length_octet_over_63_is_malformed(self) -> None:
        # A length octet with the top two bits set (>63 -- e.g. the DNS compression-
        # pointer marker 0xC0) is invalid in an uncompressed dname; fail safe to
        # "Unknown" rather than decode the pointer's bytes as label content. RED today:
        # the old scrape read past it and emitted "*" (chr(42) from the pointer's low
        # offset byte).
        x = bytes([0, 2, 0xC0, 0x2A])
        assert convert_other(x) == "Unknown", f"expected 'Unknown', got {convert_other(x)!r}"

    def test_label_length_overrunning_buffer_is_malformed(self) -> None:
        # A length octet claiming more bytes than remain in the buffer is malformed;
        # fail safe to "Unknown". RED today: the old scrape ignored the claimed length
        # entirely and just echoed the leftover bytes ("ab").
        x = bytes([0, 3, 10, ord("a"), ord("b")])
        assert convert_other(x) == "Unknown", f"expected 'Unknown', got {convert_other(x)!r}"

    def test_empty_bytes_returns_unknown(self) -> None:
        assert convert_other(b"") == "Unknown", f"expected 'Unknown', got {convert_other(b'')!r}"

    def test_none_returns_unknown(self) -> None:
        assert convert_other(None) == "Unknown", f"expected 'Unknown', got {convert_other(None)!r}"

    def test_63_char_label_is_the_valid_maximum(self) -> None:
        # RFC 1035 SS2.3.4 caps a label at 63 octets: exactly 63 decodes whole...
        name = "www." + "a" * 63 + ".com"
        assert convert_other(_rr_dname(name)) == name, f"expected {name!r}, got {convert_other(_rr_dname(name))!r}"

    def test_64_char_label_is_malformed_without_overrun(self) -> None:
        # ...and 64 is malformed on the length octet ALONE -- the buffer holds enough
        # bytes that no overrun occurs, isolating the >63 branch from the overrun branch.
        wire = bytes([3]) + b"www" + bytes([64]) + b"a" * 64 + bytes([3]) + b"com" + b"\x00"
        x = len(wire).to_bytes(2, "big") + wire
        assert convert_other(x) == "Unknown", f"expected 'Unknown', got {convert_other(x)!r}"

    def test_truthy_input_with_empty_body_is_unknown(self) -> None:
        # A 2-byte rr_data (just the length prefix, no dname bytes at all) is truthy
        # yet decodes to the empty name -- distinct from the b""/None short-circuits.
        assert convert_other(bytes([0, 5])) == "Unknown", f"expected 'Unknown', got {convert_other(bytes([0, 5]))!r}"

    def test_txt_character_string_without_root_terminator_decodes(self) -> None:
        # The reply logger (the non-A/AAAA branch of get_details_reply's rrset loop) feeds TXT rdata through this same
        # function; a length-prefixed character-string carries no trailing root octet
        # (that terminator is a dname-only construct), so the decoder must still return
        # a defined shape -- the buffer simply ends when the label's content is
        # exhausted, with no explicit terminator required. Green both before and after.
        x = b"\x00\x06" + b"\x05hello"
        assert convert_other(x) == "hello", f"expected 'hello', got {convert_other(x)!r}"

    def test_mx_style_rdata_reads_as_root_and_is_unknown(self) -> None:
        # ACCEPTED logging-only change: MX rdata carries a 2-byte preference field
        # before its dname, which convert_other() has no way to know to skip -- the
        # preference field's leading zero octet (b"\x00\x0a") reads as a zero-length
        # root label, so the decode is the empty name ("Unknown"). Only the cosmetic
        # reply logger ever feeds MX rdata through convert_other(); the DNSBL
        # CNAME walk only ever passes CNAME rdata, which has no such leading field.
        x = bytes([0, 11]) + b"\x00\x0a" + bytes([3]) + b"foo" + bytes([3]) + b"com" + b"\x00"
        assert convert_other(x) == "Unknown", f"expected 'Unknown', got {convert_other(x)!r}"


class TestPythonControlDuration:
    def test_valid_duration(self) -> None:
        assert python_control_duration("60") == 60, f"expected 60, got {python_control_duration('60')!r}"

    def test_minimum_valid(self) -> None:
        assert python_control_duration("1") == 1, f"expected 1, got {python_control_duration('1')!r}"

    def test_maximum_valid(self) -> None:
        assert python_control_duration("3600") == 3600, f"expected 3600, got {python_control_duration('3600')!r}"

    def test_zero_rejected(self) -> None:
        assert python_control_duration("0") is False, f"expected False, got {python_control_duration('0')!r}"

    def test_above_maximum_rejected(self) -> None:
        assert python_control_duration("3601") is False, f"expected False, got {python_control_duration('3601')!r}"

    def test_non_numeric_rejected(self) -> None:
        assert python_control_duration("abc") is False, f"expected False, got {python_control_duration('abc')!r}"

    def test_negative_rejected(self) -> None:
        # isnumeric() returns False for strings with a leading '-'
        assert python_control_duration("-1") is False, f"expected False, got {python_control_duration('-1')!r}"

    def test_empty_string_rejected(self) -> None:
        assert python_control_duration("") is False, f"expected False, got {python_control_duration('')!r}"

    def test_none_rejected(self) -> None:
        # AttributeError on None.isnumeric() is caught internally
        assert python_control_duration(None) is False, f"expected False, got {python_control_duration(None)!r}"


class TestGetQIpComm:
    def test_pfb_addr_key_present(self) -> None:
        kwargs = {"pfb_addr": "1.2.3.4"}
        assert pfb_unbound.get_q_ip_comm(kwargs) == "1.2.3.4", (
            f"expected '1.2.3.4', got {pfb_unbound.get_q_ip_comm(kwargs)!r}"
        )

    def test_fallback_to_repinfo_addr(self) -> None:
        kwargs = {"repinfo": types.SimpleNamespace(addr="5.6.7.8")}
        assert pfb_unbound.get_q_ip_comm(kwargs) == "5.6.7.8", (
            f"expected '5.6.7.8', got {pfb_unbound.get_q_ip_comm(kwargs)!r}"
        )

    def test_pfb_addr_takes_precedence(self) -> None:
        kwargs = {"pfb_addr": "1.2.3.4", "repinfo": types.SimpleNamespace(addr="5.6.7.8")}
        assert pfb_unbound.get_q_ip_comm(kwargs) == "1.2.3.4", (
            f"expected '1.2.3.4', got {pfb_unbound.get_q_ip_comm(kwargs)!r}"
        )

    def test_empty_kwargs_returns_unknown(self) -> None:
        assert pfb_unbound.get_q_ip_comm({}) == "Unknown", f"expected 'Unknown', got {pfb_unbound.get_q_ip_comm({})!r}"

    def test_none_kwargs_returns_unknown(self) -> None:
        assert pfb_unbound.get_q_ip_comm(None) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_ip_comm(None)!r}"
        )

    def test_repinfo_empty_addr_returns_unknown(self) -> None:
        kwargs = {"repinfo": types.SimpleNamespace(addr="")}
        assert pfb_unbound.get_q_ip_comm(kwargs) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_ip_comm(kwargs)!r}"
        )


class TestLogEntry:
    def test_normal_write(self, tmp_path: Any) -> None:
        log = tmp_path / "dnsbl.log"
        pfb_unbound._log_entry_direct("a,b,c", str(log))
        assert log.read_text() == "a,b,c\n", f"expected 'a,b,c\n', got {log.read_text()!r}"

    def test_multiple_calls_accumulate(self, tmp_path: Any) -> None:
        log = tmp_path / "dnsbl.log"
        pfb_unbound._log_entry_direct("line1", str(log))
        pfb_unbound._log_entry_direct("line2", str(log))
        assert log.read_text() == "line1\nline2\n", f"expected 'line1\nline2\n', got {log.read_text()!r}"

    def test_file_created_when_missing(self, tmp_path: Any) -> None:
        log = tmp_path / "sub" / "dnsbl.log"
        log.parent.mkdir()
        assert not log.exists(), f"expected falsy, got {log.exists()!r}"
        pfb_unbound._log_entry_direct("x", str(log))
        assert log.exists(), f"expected truthy, got {log.exists()!r}"


class TestDbSubsystem:
    """Persistent sqlite subsystem (ADR-03). With no DB worker running, pfb_db_enqueue
    falls back to synchronous execution, so these drive the same SQL the worker batches."""

    def _resolver(self, tmp_path: Any) -> str:
        db = str(tmp_path / "resolver.sqlite")
        pfb_unbound.pfb["pfb_py_resolver"] = db
        pfb_unbound.pfb["sqlite3_resolver_con"] = True
        return db

    def test_validate_creates_table_and_seed_row(self, tmp_path: Any) -> None:
        db = self._resolver(tmp_path)
        assert pfb_unbound.pfb_db_validate(pfb_unbound.DB_RESOLVER) is True, (
            f"expected True, got {pfb_unbound.pfb_db_validate(pfb_unbound.DB_RESOLVER)!r}"
        )
        import sqlite3

        con = sqlite3.connect(db)
        try:
            assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 0, (
                f"expected 0, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
            )
        finally:
            con.close()

    def test_seed_is_idempotent_and_preserves_resolver_counter(self, tmp_path: Any) -> None:
        # The atomic row-0 seed (INSERT ... WHERE NOT EXISTS) must not reset or
        # duplicate the row on a later init/reconnect. Accumulate, re-create, assert.
        import sqlite3

        con = sqlite3.connect(str(tmp_path / "resolver.sqlite"))
        try:
            pfb_unbound._db_create(pfb_unbound.DB_RESOLVER, con.cursor())
            con.commit()
            assert con.execute("SELECT totalqueries FROM resolver").fetchall() == [(0,)], (
                f"expected [(0,)], got {con.execute('SELECT totalqueries FROM resolver').fetchall()!r}"
            )  # before: single seed at 0
            con.execute("UPDATE resolver SET totalqueries = totalqueries + 7 WHERE row = 0")
            con.commit()

            pfb_unbound._db_create(pfb_unbound.DB_RESOLVER, con.cursor())  # re-init
            con.commit()

            # Single row, counter preserved (not reset to 0, not duplicated).
            assert con.execute("SELECT totalqueries FROM resolver").fetchall() == [(7,)], (
                f"expected [(7,)], got {con.execute('SELECT totalqueries FROM resolver').fetchall()!r}"
            )
        finally:
            con.close()

    def test_resolver_counter_accumulates(self, tmp_path: Any) -> None:
        self._resolver(tmp_path)
        for _ in range(5):
            pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 5, (
            f"expected 5, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )

    def test_resolver_counting_gated_by_flag(self, tmp_path: Any) -> None:
        db = str(tmp_path / "resolver.sqlite")
        pfb_unbound.pfb["pfb_py_resolver"] = db
        pfb_unbound.pfb["sqlite3_resolver_con"] = False
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        # Gated off -> no connection opened, nothing written.
        assert pfb_unbound.DB_RESOLVER not in pfb_unbound._db_conns, (
            f"expected {pfb_unbound.DB_RESOLVER!r} not in {pfb_unbound._db_conns!r}"
        )

    def test_relative_increment_survives_concurrent_reset(self, tmp_path: Any) -> None:
        db = self._resolver(tmp_path)
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        # Simulate a concurrent PHP pfBlockerNG_clearsqlite reset on a 2nd connection.
        import sqlite3

        other = sqlite3.connect(db)
        try:
            other.execute("UPDATE resolver SET totalqueries = 0 WHERE row = 0")
            other.commit()
        finally:
            other.close()
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))  # relative += 1, must not clobber reset
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 1, (
            f"expected 1, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )

    def test_group_epoch_check_reaches_the_apex_payload_of_a_subdomain_only_zone(
        self, tmp_path: Any, capsys: pytest.CaptureFixture[str]
    ) -> None:
        """issue #4284: a '.host^' zone blocks its own key through its "apex" payload, so the owner
        of that payload is a Group queries can be counted against, and its missing epoch is reported.
        So is the owner of the entry a TOP1M-filtered zone falls back to."""
        db = str(tmp_path / "dnsbl.sqlite")
        pfb_unbound.pfb["pfb_py_dnsbl"] = db
        pfb_unbound.pfb["sqlite3_dnsbl_con"] = True
        pfb_unbound.pfb_db_validate(pfb_unbound.DB_DNSBL)
        con = pfb_unbound._db_conns[pfb_unbound.DB_DNSBL]
        pfb_unbound._db_create(pfb_unbound.DB_DNSBL, con.cursor())
        con.execute("INSERT INTO dnsbl_group_epochs VALUES ('Mask', 'custom', lower(hex(randomblob(16))))")
        con.commit()
        apex = {"group_owner": "Anchor", "group_origin": "custom"}
        fallback = {"group_owner": "Unfiltered", "group_origin": "custom"}
        zone_db = {
            "webhop.net": {"group_owner": "Mask", "group_origin": "custom", "apex": apex, "top1m_fallback": fallback}
        }
        pfb_unbound._db_group_epochs(True, {}, zone_db)
        err = capsys.readouterr().err
        assert "('Anchor', 'custom')" in err
        assert "('Unfiltered', 'custom')" in err

    def test_dnsbl_counter_per_group(self, tmp_path: Any) -> None:
        db = str(tmp_path / "dnsbl.sqlite")
        pfb_unbound.pfb["pfb_py_dnsbl"] = db
        pfb_unbound.pfb["sqlite3_dnsbl_con"] = True
        pfb_unbound.pfb_db_validate(pfb_unbound.DB_DNSBL)
        con = pfb_unbound._db_conns[pfb_unbound.DB_DNSBL]
        con.execute("INSERT INTO dnsbl (groupname, timestamp, entries, counter) VALUES ('G1', '', 0, 0)")
        con.execute("INSERT INTO dnsbl (groupname, timestamp, entries, counter) VALUES ('G2', '', 0, 0)")
        pfb_unbound._db_create(pfb_unbound.DB_DNSBL, con.cursor())
        con.executemany(
            "INSERT INTO dnsbl_group_epochs VALUES (?, 'custom', lower(hex(randomblob(16))))", [("G1",), ("G2",)]
        )
        epochs = pfb_unbound._db_group_epochs(True, {})
        con.commit()
        for _ in range(3):
            pfb_unbound.pfb_db_enqueue(
                ("dnsbl", "G1", "G1", "custom", epochs[("G1", "custom")], "A", "", "", "", "", "")
            )
        pfb_unbound.pfb_db_enqueue(("dnsbl", "G2", "G2", "custom", epochs[("G2", "custom")], "A", "", "", "", "", ""))
        assert con.execute("SELECT counter FROM dnsbl WHERE groupname = 'G1'").fetchone()[0] == 3, (
            f"""expected 3"""
            f""", got {con.execute("SELECT counter FROM dnsbl WHERE groupname = 'G1'").fetchone()[0]!r}"""
        )
        assert con.execute("SELECT counter FROM dnsbl WHERE groupname = 'G2'").fetchone()[0] == 1, (
            f"""expected 1"""
            f""", got {con.execute("SELECT counter FROM dnsbl WHERE groupname = 'G2'").fetchone()[0]!r}"""
        )

    def test_reconnect_after_db_removed(self, tmp_path: Any) -> None:
        # pfb removes a DB file underneath us (init / write-error path); the next
        # write must transparently reconnect, re-create the table, and not lose
        # the subsequent op.
        import os as _os

        db = self._resolver(tmp_path)
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        pfb_unbound._db_close(pfb_unbound.DB_RESOLVER)
        if _os.path.isfile(db):
            _os.remove(db)
        pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))  # reconnect + re-create + write
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 1, (
            f"expected 1, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )

    def test_worker_batches_and_flushes(self, tmp_path: Any) -> None:
        import queue as _queue
        import threading as _threading

        self._resolver(tmp_path)
        pfb_unbound.pfb_db_queue = _queue.Queue(maxsize=100)
        pfb_unbound.pfb["db_worker"] = True
        th = _threading.Thread(target=pfb_unbound.pfb_db_worker, daemon=True)
        th.start()
        try:
            for _ in range(10):
                pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
            pfb_unbound.pfb_db_queue.put(("stop",))
            th.join(timeout=5)
            assert not th.is_alive(), f"expected falsy, got {th.is_alive()!r}"
        finally:
            pfb_unbound.pfb["db_worker"] = False
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 10, (
            f"expected 10, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )

    # -- issue #771: _db_connect PRAGMA observability ----------------------------

    def test_connect_wal_active_and_silent(self, tmp_path: Any, capsys: Any) -> None:
        """Healthy connect: WAL is granted on a file db and nothing is logged --
        the warning paths below are real branches, not always-on noise."""
        self._resolver(tmp_path)
        con = pfb_unbound._db_connect(pfb_unbound.DB_RESOLVER)
        try:
            mode = con.execute("PRAGMA journal_mode").fetchone()[0]
        finally:
            con.close()
        err = capsys.readouterr().err
        assert str(mode).lower() == "wal", f"expected journal_mode 'wal', got '{mode}'"
        assert "[pfBlockerNG]" not in err, f"expected silent healthy connect, stderr was: {err!r}"

    def test_connect_logs_pragma_failure_and_still_initialises(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        """A failing connection PRAGMA must be logged, never silently swallowed
        (issue #771: the silent rollback-journal fallback was invisible), while the
        connect itself still completes (tables created + seeded)."""
        import sqlite3

        self._resolver(tmp_path)
        real_connect = sqlite3.connect

        class _PragmaRefusingCon:
            def __init__(self, real: Any) -> None:
                self._real = real

            def execute(self, sql: str, *args: Any) -> Any:
                if sql.lstrip().upper().startswith("PRAGMA"):
                    raise sqlite3.OperationalError("pragma refused by test")
                return self._real.execute(sql, *args)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        monkeypatch.setattr(pfb_unbound.sqlite3, "connect", lambda *a, **k: _PragmaRefusingCon(real_connect(*a, **k)))
        con = pfb_unbound._db_connect(pfb_unbound.DB_RESOLVER)
        err = capsys.readouterr().err
        try:
            assert "PRAGMA setup failed" in err and "pragma refused by test" in err, (
                f"expected a PRAGMA-failure log line with the exception text, stderr was: {err!r}"
            )
            # Connect survived the pragma failure: table created and seed row present.
            assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 0, (
                f"expected 0, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
            )
        finally:
            con.close()

    def test_connect_warns_when_wal_not_granted(self, tmp_path: Any, monkeypatch: Any, capsys: Any) -> None:
        """SQLite can decline WAL without raising -- PRAGMA journal_mode=WAL returns
        the mode actually in effect. A non-'wal' result must produce a warning naming
        the effective mode, so a lock-contention flake is diagnosable (issue #771)."""
        import sqlite3

        self._resolver(tmp_path)
        real_connect = sqlite3.connect

        class _RollbackJournalRow:
            @staticmethod
            def fetchone() -> tuple[str]:
                return ("delete",)

        class _NoWalCon:
            def __init__(self, real: Any) -> None:
                self._real = real

            def execute(self, sql: str, *args: Any) -> Any:
                if "journal_mode" in sql:
                    return _RollbackJournalRow()
                return self._real.execute(sql, *args)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        monkeypatch.setattr(pfb_unbound.sqlite3, "connect", lambda *a, **k: _NoWalCon(real_connect(*a, **k)))
        con = pfb_unbound._db_connect(pfb_unbound.DB_RESOLVER)
        con.close()
        err = capsys.readouterr().err
        assert "journal_mode is 'delete'" in err and "'wal'" in err, (
            f"expected a non-WAL downgrade warning, stderr was: {err!r}"
        )

    def test_connect_busy_wait_is_100_seconds_during_journal_mode(self, tmp_path: Any, monkeypatch: Any) -> None:
        """The statistics database busy wait is 100 seconds while journal mode is set."""
        import sqlite3

        self._resolver(tmp_path)
        real_connect = sqlite3.connect
        seen: dict[str, int] = {}

        class _TimeoutProbe:
            def __init__(self, real: Any) -> None:
                self._real = real

            def execute(self, sql: str, *args: Any) -> Any:
                if "journal_mode" in sql:
                    row = self._real.execute("PRAGMA busy_timeout").fetchone()
                    seen["journal_mode"] = int(row[0]) if row else -1
                return self._real.execute(sql, *args)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._real, name)

        monkeypatch.setattr(pfb_unbound.sqlite3, "connect", lambda *a, **k: _TimeoutProbe(real_connect(*a, **k)))
        con = pfb_unbound._db_connect(pfb_unbound.DB_RESOLVER)
        try:
            during = seen.get("journal_mode")
            assert during == 100000, f"expected busy_timeout 100000 ms during journal_mode, got {during}"
            after_row = con.execute("PRAGMA busy_timeout").fetchone()
            after = int(after_row[0]) if after_row else None
            assert after == 100000, f"expected busy_timeout 100000 ms after connect, got {after}"
        finally:
            con.close()


class TestDbConcurrencyAndPerf:
    """ADR-03 P3: validate WAL coexistence with a concurrent (PHP-style) writer and
    that the persistent connection actually eliminates per-call connects."""

    def test_wal_concurrent_writers_no_lock(self, tmp_path: Any) -> None:
        import sqlite3
        import threading

        db = str(tmp_path / "resolver.sqlite")
        pfb_unbound.pfb["pfb_py_resolver"] = db
        pfb_unbound.pfb["sqlite3_resolver_con"] = True
        pfb_unbound.pfb_db_validate(pfb_unbound.DB_RESOLVER)  # create table+row, sets WAL

        n = 100
        errors: list = []

        def py_side() -> None:
            try:
                for _ in range(n):
                    pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))  # sync persistent WAL conn
            except Exception as e:
                errors.append(e)

        def php_side() -> None:
            # Mimics pfBlockerNG_clearsqlite / widget: a separate connection writing
            # the same WAL db with a busy timeout, concurrently.
            try:
                con = sqlite3.connect(db, timeout=30)
                con.execute("PRAGMA busy_timeout=30000")
                for _ in range(n):
                    con.execute("UPDATE resolver SET totalqueries = totalqueries + 1 WHERE row = 0")
                    con.commit()
                con.close()
            except Exception as e:
                errors.append(e)

        t1 = threading.Thread(target=py_side)
        t2 = threading.Thread(target=php_side)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

        assert errors == [], errors  # no 'database is locked'
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        # Every increment from both writers was applied (relative += 1, no clobber).
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 2 * n, (
            f"expected {2 * n!r}, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )

    def test_persistent_connection_single_connect(self, tmp_path: Any, monkeypatch: Any) -> None:
        import sqlite3

        db = str(tmp_path / "resolver.sqlite")
        pfb_unbound.pfb["pfb_py_resolver"] = db
        pfb_unbound.pfb["sqlite3_resolver_con"] = True

        real_connect = sqlite3.connect
        count = {"n": 0}

        def counting_connect(*a: Any, **k: Any) -> Any:
            count["n"] += 1
            return real_connect(*a, **k)

        monkeypatch.setattr(pfb_unbound.sqlite3, "connect", counting_connect)
        for _ in range(20):
            pfb_unbound.pfb_db_enqueue(("resolver", "", "", "", "", "", ""))
        # Persistent: one connect for 20 writes (the per-call design connected 20 times).
        assert count["n"] == 1, f"expected 1, got {count['n']!r}"
        con = pfb_unbound._db_conns[pfb_unbound.DB_RESOLVER]
        assert con.execute("SELECT totalqueries FROM resolver WHERE row = 0").fetchone()[0] == 20, (
            f"expected 20, got {con.execute('SELECT totalqueries FROM resolver WHERE row = 0').fetchone()[0]!r}"
        )


class TestLogging:
    """Persistent-handle logging pipeline (ADR-03 P2): QueueHandler -> QueueListener
    -> WatchedFileHandler. Lines must be byte-identical to the old open/append."""

    def _setup(self, tmp_path: Any, monkeypatch: Any) -> tuple[str, str]:
        paths = (
            str(tmp_path / "dnsbl.log"),
            str(tmp_path / "dns_reply.log"),
        )
        monkeypatch.setattr(pfb_unbound, "PFB_LOG_FILES", paths)
        pfb_unbound.pfb_setup_logging()
        return paths

    def test_pipeline_writes_exact_lines_to_correct_files(self, tmp_path: Any, monkeypatch: Any) -> None:
        dnsbl, dns_reply = self._setup(tmp_path, monkeypatch)
        pfb_unbound.pfb_log(dnsbl, "a.com,blocked")
        pfb_unbound.pfb_log(dnsbl, "b.com,100%match")  # literal % must not be formatted
        pfb_unbound.pfb_log(dns_reply, "r-1")
        pfb_unbound.pfb_log_listener.stop()  # flush + join
        pfb_unbound.pfb["log_listener"] = False
        with open(dnsbl) as f:
            assert f.read() == "a.com,blocked\nb.com,100%match\n"
        with open(dns_reply) as f:
            assert f.read() == "r-1\n"

    def test_fallback_direct_append_when_no_pipeline(self, tmp_path: Any) -> None:
        log = str(tmp_path / "x.log")
        pfb_unbound.pfb_log(log, "direct-1")
        pfb_unbound.pfb_log(log, "direct-2")
        with open(log) as f:
            assert f.read() == "direct-1\ndirect-2\n"

    def test_watched_handler_reopens_after_external_rotation(self, tmp_path: Any, monkeypatch: Any) -> None:
        import os

        dnsbl = self._setup(tmp_path, monkeypatch)[0]
        pfb_unbound.pfb_log(dnsbl, "before")
        pfb_unbound.pfb_log_queue.join()  # wait for the listener to write+flush
        os.rename(dnsbl, dnsbl + ".rotated")  # simulate the line-cap trim (mv)
        pfb_unbound.pfb_log(dnsbl, "after")
        pfb_unbound.pfb_log_queue.join()
        pfb_unbound.pfb_log_listener.stop()
        pfb_unbound.pfb["log_listener"] = False
        with open(dnsbl) as f:  # WatchedFileHandler reopened/recreated it
            assert f.read() == "after\n"
        with open(dnsbl + ".rotated") as f:
            assert "before" in f.read()

    def test_writer_survives_a_failed_reopen(self, tmp_path: Any, monkeypatch: Any) -> None:
        """A log swapped for something unopenable must not stop DNSBL logging for good.

        The viewer's Clear used to unlink the log and re-create it; in that window the
        listener thread's reopen failed with an exception nothing caught, the thread ended,
        and no row was written until Unbound restarted. A reopen that fails now loses only
        the rows meant for that moment; the next row, once the name is usable, is written.
        """
        import logging
        import os

        dnsbl = self._setup(tmp_path, monkeypatch)[0]
        handler = pfb_unbound.pfb_log_listener.handlers[0]
        errors: list[str] = []
        monkeypatch.setattr(handler, "handleError", lambda record: errors.append(record.getMessage()))

        def record(message: str) -> logging.LogRecord:
            return logging.LogRecord(handler.filters[0]._name, logging.INFO, __file__, 0, message, None, None)

        handler.handle(record("before"))
        os.rename(dnsbl, dnsbl + ".moved")
        os.mkdir(dnsbl)  # a name the writer cannot open for appending
        try:
            handler.handle(record("lost"))  # must be absorbed, not raised into the listener thread
        finally:
            os.rmdir(dnsbl)
        handler.handle(record("after"))
        pfb_unbound.pfb_log_listener.stop()
        pfb_unbound.pfb["log_listener"] = False

        assert errors == ["lost"], f"the failed write must be reported once, got {errors!r}"
        with open(dnsbl) as f:
            assert f.read() == "after\n", "the writer must reopen the name once it is usable again"

    def test_a_lasting_write_failure_is_reported_once_then_counted(self, tmp_path: Any, monkeypatch: Any) -> None:
        """A log the writer cannot open for a while must not write one report per lost row.

        Every lost row used to put a full traceback into py_error.log, which nothing trims. The
        first failure is reported in one line; the rows lost after it are only counted, and the
        count is reported once a write works again.
        """
        import io
        import logging
        import os

        dnsbl = self._setup(tmp_path, monkeypatch)[0]
        handler = pfb_unbound.pfb_log_listener.handlers[0]
        err = io.StringIO()
        monkeypatch.setattr(sys, "stderr", err)

        def record(message: str) -> logging.LogRecord:
            return logging.LogRecord(handler.filters[0]._name, logging.INFO, __file__, 0, message, None, None)

        handler.handle(record("before"))
        os.rename(dnsbl, dnsbl + ".moved")
        os.mkdir(dnsbl)  # a name the writer cannot open for appending
        try:
            for i in range(3):
                handler.handle(record(f"lost-{i}"))
            while_failing = err.getvalue()
        finally:
            os.rmdir(dnsbl)
        handler.handle(record("after"))
        pfb_unbound.pfb_log_listener.stop()
        pfb_unbound.pfb["log_listener"] = False

        reports = err.getvalue().splitlines()
        assert "Traceback" not in err.getvalue(), f"a lost row must not write a traceback, got {err.getvalue()[:300]!r}"
        assert while_failing.count("\n") == 1 and dnsbl in while_failing, (
            f"the first failure must be reported once, naming the log, got {while_failing!r}"
        )
        assert len(reports) == 2 and "3 rows were lost" in reports[1] and dnsbl in reports[1], (
            f"the recovery must report the 3 lost rows once, got {reports!r}"
        )
        with open(dnsbl) as f:
            assert f.read() == "after\n", "the writer must reopen the name once it is usable again"

    def test_after_a_recovery_later_rows_are_quiet_and_a_new_failure_is_reported_again(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        """The lost-row count starts over once a write works again.

        Rows written after the recovery add no line; a second outage is reported again in one
        line, and its own recovery counts only the rows lost in that outage.
        """
        import io
        import logging
        import os

        dnsbl = self._setup(tmp_path, monkeypatch)[0]
        handler = pfb_unbound.pfb_log_listener.handlers[0]
        err = io.StringIO()
        monkeypatch.setattr(sys, "stderr", err)

        def record(message: str) -> logging.LogRecord:
            return logging.LogRecord(handler.filters[0]._name, logging.INFO, __file__, 0, message, None, None)

        def outage(rows: int) -> None:
            os.rename(dnsbl, dnsbl + ".moved")
            os.mkdir(dnsbl)
            try:
                for i in range(rows):
                    handler.handle(record(f"lost-{i}"))
            finally:
                os.rmdir(dnsbl)
                os.remove(dnsbl + ".moved")

        handler.handle(record("before"))
        outage(3)
        handler.handle(record("after-1"))
        handler.handle(record("after-2"))
        handler.handle(record("after-3"))
        outage(2)
        handler.handle(record("after-4"))
        pfb_unbound.pfb_log_listener.stop()
        pfb_unbound.pfb["log_listener"] = False

        reports = err.getvalue().splitlines()
        assert len(reports) == 4, f"one failure and one recovery line per outage, nothing more, got {reports!r}"
        assert "failed to write" in reports[0] and "3 rows were lost" in reports[1], reports
        assert "failed to write" in reports[2] and "2 rows were lost" in reports[3], reports


class TestGetRepTtl:
    def test_ttl_present(self) -> None:
        rep = types.SimpleNamespace(ttl=300)
        assert pfb_unbound.get_rep_ttl(rep) == "300", f"expected '300', got {pfb_unbound.get_rep_ttl(rep)!r}"

    def test_none_rep_returns_unk(self) -> None:
        assert pfb_unbound.get_rep_ttl(None) == "Unk", f"expected 'Unk', got {pfb_unbound.get_rep_ttl(None)!r}"

    def test_zero_ttl_reported_as_zero(self) -> None:
        # TTL 0 is a real, meaningful value (RFC 2181 s8: deliverable, non-cacheable)
        # -- it must reach the DNS-reply log as "0", never masked as unknown (#723).
        rep = types.SimpleNamespace(ttl=0)
        assert pfb_unbound.get_rep_ttl(rep) == "0", f"expected '0', got {pfb_unbound.get_rep_ttl(rep)!r}"

    def test_absent_ttl_returns_unk(self) -> None:
        # Only a genuinely missing TTL (no value on the reply) is unknown.
        rep = types.SimpleNamespace(ttl=None)
        assert pfb_unbound.get_rep_ttl(rep) == "Unk", f"expected 'Unk', got {pfb_unbound.get_rep_ttl(rep)!r}"


class TestPythonControlThread:
    def test_active_thread_found(self) -> None:
        import threading

        stop = threading.Event()
        t = threading.Thread(name="pfb-test-thread", target=stop.wait, daemon=True)
        t.start()
        try:
            assert pfb_unbound.python_control_thread("pfb-test-thread") is True, (
                f"expected True, got {pfb_unbound.python_control_thread('pfb-test-thread')!r}"
            )
        finally:
            stop.set()
            t.join()

    def test_unknown_thread_returns_false(self) -> None:
        assert pfb_unbound.python_control_thread("nonexistent-thread-xyz") is False, (
            f"expected False, got {pfb_unbound.python_control_thread('nonexistent-thread-xyz')!r}"
        )


class TestGetQNameQstate:
    def test_primary_strips_trailing_dot(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_str="example.com."), return_msg=None)
        assert pfb_unbound.get_q_name_qstate(qstate) == "example.com", (
            f"expected 'example.com', got {pfb_unbound.get_q_name_qstate(qstate)!r}"
        )

    def test_fallback_to_return_msg(self) -> None:
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="   "),
            return_msg=types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_str="fallback.com.")),
        )
        assert pfb_unbound.get_q_name_qstate(qstate) == "fallback.com", (
            f"expected 'fallback.com', got {pfb_unbound.get_q_name_qstate(qstate)!r}"
        )

    def test_both_empty_returns_unknown(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_str=""), return_msg=None)
        assert pfb_unbound.get_q_name_qstate(qstate) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_name_qstate(qstate)!r}"
        )

    def test_none_qname_on_fallback_returns_unknown(self) -> None:
        # qname_str=None on both the primary and the return_msg fallback: the bound
        # read returns "Unknown" without raising (no caught-AttributeError path).
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str=None),
            return_msg=types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_str=None)),
        )
        assert pfb_unbound.get_q_name_qstate(qstate) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_name_qstate(qstate)!r}"
        )


class TestGetQNameQinfo:
    def test_present_stripped(self) -> None:
        qinfo = types.SimpleNamespace(qname_str="example.com.")
        assert pfb_unbound.get_q_name_qinfo(qinfo) == "example.com", (
            f"expected 'example.com', got {pfb_unbound.get_q_name_qinfo(qinfo)!r}"
        )

    def test_whitespace_returns_unknown(self) -> None:
        qinfo = types.SimpleNamespace(qname_str="   ")
        assert pfb_unbound.get_q_name_qinfo(qinfo) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_name_qinfo(qinfo)!r}"
        )

    def test_none_returns_unknown(self) -> None:
        assert pfb_unbound.get_q_name_qinfo(None) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_name_qinfo(None)!r}"
        )


class TestGetQType:
    def test_prefers_qstate(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qtype_str="A"))
        qinfo = types.SimpleNamespace(qtype_str="AAAA")
        assert pfb_unbound.get_q_type(qstate, qinfo) == "A", (
            f"expected 'A', got {pfb_unbound.get_q_type(qstate, qinfo)!r}"
        )

    def test_falls_back_to_qinfo(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qtype_str=""))
        qinfo = types.SimpleNamespace(qtype_str="AAAA")
        assert pfb_unbound.get_q_type(qstate, qinfo) == "AAAA", (
            f"expected 'AAAA', got {pfb_unbound.get_q_type(qstate, qinfo)!r}"
        )

    def test_both_none_returns_unknown(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qtype_str=""))
        qinfo = types.SimpleNamespace(qtype_str="")
        assert pfb_unbound.get_q_type(qstate, qinfo) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_q_type(qstate, qinfo)!r}"
        )


class TestGetDetailsDnsblQtype:
    """Issue #44: DNSBL reporting must account for query type. The served DnsblDecision
    (issue #1094: carried BY VALUE, not re-read from decisionDB) is qtype-independent,
    so q_type is folded into the consecutive-dedup signature and appended as the
    trailing dnsbl.log field. Two same-name blocks that differ only by record type
    (a client's A+AAAA pair) must each count, and the log must record which record
    type was blocked."""

    @staticmethod
    def _dnsbl() -> Any:
        # The served DnsblDecision this class's blocks share.
        return pfb_unbound.DnsblDecision(
            is_found=True,
            in_whitelist=False,
            in_hsts=False,
            null_blocking=False,
            nxdomain=False,
            log_type="1",
            b_type="DNSBL_Python",
            p_type="Python",
            feed="feedX",
            group="groupY",
            b_eval="blocked.com",
        )

    def _qstate(self, qtype: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="blocked.com.", qtype_str=qtype),
            return_msg=None,
        )

    def _prep(self, monkeypatch: Any) -> list[tuple[str, str]]:
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        return lines

    def _block(self, qtype: str) -> None:
        pfb_unbound.get_details_dnsbl("dnsbl", None, self._qstate(qtype), {"pfb_addr": "1.2.3.4"}, self._dnsbl())

    @staticmethod
    def _dnsbl_fields(lines: list[tuple[str, str]]) -> list[list[str]]:
        return [line.split(",") for path, line in lines if path.endswith("dnsbl.log")]

    def test_qtype_is_trailing_log_field(self, monkeypatch: Any) -> None:
        lines = self._prep(monkeypatch)
        self._block("AAAA")
        (fields,) = self._dnsbl_fields(lines)
        assert fields[0] == "DNSBL-python", f"expected 'DNSBL-python', got {fields[0]!r}"
        assert fields[10] == "AAAA", f"expected 'AAAA', got {fields[10]!r}"  # query type appended after dupEntry

    def test_dual_stack_pair_both_count(self, monkeypatch: Any) -> None:
        # A then AAAA for the SAME name: the old qtype-blind dedup collapsed the
        # AAAA into a duplicate of the A. Now both are non-duplicate ("+").
        lines = self._prep(monkeypatch)
        self._block("A")
        self._block("AAAA")
        a_fields, aaaa_fields = self._dnsbl_fields(lines)
        assert (a_fields[9], a_fields[10]) == ("+", "A"), f"expected ('+', 'A'), got {(a_fields[9], a_fields[10])!r}"
        assert (aaaa_fields[9], aaaa_fields[10]) == ("+", "AAAA"), (
            f"expected ('+', 'AAAA'), got {(aaaa_fields[9], aaaa_fields[10])!r}"
        )

    def test_same_qtype_repeat_is_duplicate(self, monkeypatch: Any) -> None:
        # A true consecutive repeat (same name AND same record type) still dedups.
        lines = self._prep(monkeypatch)
        self._block("AAAA")
        self._block("AAAA")
        first, second = self._dnsbl_fields(lines)
        assert first[9] == "+", f"expected '+', got {first[9]!r}"
        assert second[9] == "-", f"expected '-', got {second[9]!r}"

    def test_distinct_names_not_deduped(self, monkeypatch: Any) -> None:
        # Two different names blocked by the SAME list entry share an identical
        # DnsblDecision payload (e.g. two subdomains of one blocked zone -> same
        # b_eval). The consecutive-dedup signature must still tell them apart by
        # name, or the second is wrongly marked a duplicate (zone under-count). The
        # same DnsblDecision object is passed by value for both, so name is the only
        # differentiator.
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        dec = pfb_unbound.DnsblDecision(
            is_found=True,
            in_whitelist=False,
            in_hsts=False,
            null_blocking=False,
            nxdomain=False,
            log_type="1",
            b_type="TLD",
            p_type="Python",
            feed="feedX",
            group="groupY",
            b_eval="evil.com",
        )
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        for name in ("a.evil.com.", "b.evil.com."):
            qstate = types.SimpleNamespace(
                qinfo=types.SimpleNamespace(qname_str=name, qtype_str="A"),
                return_msg=None,
            )
            pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": "1.2.3.4"}, dec)
        a_fields, b_fields = self._dnsbl_fields(lines)
        assert a_fields[9] == "+", f"expected '+', got {a_fields[9]!r}"
        assert b_fields[9] == "+", f"expected '+', got {b_fields[9]!r}"

    def test_mixed_case_query_is_attributed(self, monkeypatch: Any) -> None:
        # issue #1094: the served verdict rides by value now, so a mixed-case query
        # name no longer risks a lookup miss -- but the lowering still feeds the
        # dedup signature (q_name_key), so this pins that a mixed-case name is still
        # logged/counted (per-feed under-count would otherwise silently recur if the
        # dedup signature were ever re-keyed on the raw, un-lowered name).
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="Blocked.COM.", qtype_str="A"),
            return_msg=None,
        )
        pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": "1.2.3.4"}, self._dnsbl())
        assert len(self._dnsbl_fields(lines)) == 1, (
            f"expected 1, got {len(self._dnsbl_fields(lines))!r}"
        )  # attributed despite mixed-case query


class TestGetDetailsDnsblNxdomain:
    """Issue #31: the per-event logger must treat the two NXDOMAIN variants like the
    two null variants -- "3" (NXDOMAIN logging) writes a dnsbl.log line, "4" (NXDOMAIN
    no logging) is silenced, exactly as "0"/"2" are for null. Same skip gate
    (log_type in ("2","4")), so the no-logging branch is shared and pinned here.
    """

    def _emit(self, monkeypatch: Any, log_type: str) -> list[tuple[str, str]]:
        # Given an NXDOMAIN block served for blocked.com with the given log flag
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        dnsbl = _dnsbl_decision(
            is_found=True,
            nxdomain=True,
            log_type=log_type,
            b_type="DNSBL",
            p_type="Python",
            feed="F",
            group="G",
            b_eval="blocked.com",
        )
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="blocked.com.", qtype_str="A"),
            return_msg=None,
        )
        # When the logger runs for that block
        pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": "1.2.3.4"}, dnsbl)
        return lines

    def test_nxdomain_logging_writes_a_line(self, monkeypatch: Any) -> None:
        # Then the "3" variant records the block to dnsbl.log
        lines = self._emit(monkeypatch, "3")
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a match in {lines!r}"

    def test_nxdomain_no_logging_is_silent(self, monkeypatch: Any) -> None:
        # Then the "4" variant writes nothing -- contrast the "3" case: same NXDOMAIN
        # block, logging flag flipped, proves the skip gate is a real branch.
        lines = self._emit(monkeypatch, "4")
        assert lines == [], f"expected [], got {lines!r}"


class TestGetDetailsDnsblNodata:
    """NODATA's silent mode suppresses log lines, not per-group block counters."""

    def _dnsbl(self, log_type: str) -> Any:
        return _dnsbl_decision(
            is_found=True,
            log_type=log_type,
            b_type="DNSBL",
            p_type="Python",
            feed="F",
            group="G",
            b_eval="blocked.com",
        )

    def _qstate(self) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="blocked.com.", qtype_str="A"),
            return_msg=None,
        )

    def _emit(self, monkeypatch: Any, log_type: str) -> list[tuple[str, str]]:
        # Given a NODATA block served for blocked.com with the given log flag
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        # When the logger runs for that block
        pfb_unbound.get_details_dnsbl("dnsbl", None, self._qstate(), {"pfb_addr": "1.2.3.4"}, self._dnsbl(log_type))
        return lines

    def test_nodata_logging_writes_a_line(self, monkeypatch: Any) -> None:
        lines = self._emit(monkeypatch, "5")
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a match in {lines!r}"

    def test_nodata_no_logging_is_silent(self, monkeypatch: Any) -> None:
        lines = self._emit(monkeypatch, "6")
        assert lines == [], f"expected [], got {lines!r}"

    def _counter_calls(self, monkeypatch: Any, log_type: str) -> list[Any]:
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", True)
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        calls: list[Any] = []
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda item: calls.append(item))
        pfb_unbound.get_details_dnsbl(
            "dnsbl", None, self._qstate(), {"pfb_addr": "1.2.3.4"}, self._dnsbl(log_type), "fixture-epoch"
        )
        return calls

    def test_nodata_logging_increments_group_counter(self, monkeypatch: Any) -> None:
        calls = self._counter_calls(monkeypatch, "5")
        assert ("dnsbl", "G", "G", "custom", "fixture-epoch", "A", "", "", "", "", "") in calls, calls

    def test_nodata_no_logging_still_increments_group_counter(self, monkeypatch: Any) -> None:
        # Silencing the log must not suppress the group counter.
        calls = self._counter_calls(monkeypatch, "6")
        assert ("dnsbl", "G", "G", "custom", "fixture-epoch", "A", "", "", "", "", "") in calls, calls


class TestGetDetailsDnsblUnsetGuard:
    def test_unset_verdict_is_a_silent_noop(self, monkeypatch: Any) -> None:
        # issue #1094: UNSET (never evaluated) must short-circuit before any dnsbl.log
        # line or per-group counter (the totalqueries counter deliberately precedes the
        # guard) -- the defensive guard on the by-value verdict argument.
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        qstate = types.SimpleNamespace(
            qinfo=types.SimpleNamespace(qname_str="blocked.com.", qtype_str="A"),
            return_msg=None,
        )

        result = pfb_unbound.get_details_dnsbl("dnsbl", None, qstate, {"pfb_addr": "1.2.3.4"}, pfb_unbound.UNSET)

        assert result is True, f"expected True, got {result!r}"
        assert not any(path.endswith("dnsbl.log") for path, _ in lines), lines


class TestGetOType:
    def test_return_msg_rrset_branch(self) -> None:
        rk = types.SimpleNamespace(type_str="A")
        rrset = types.SimpleNamespace(rk=rk)
        qstate = types.SimpleNamespace(
            return_msg=types.SimpleNamespace(rep=types.SimpleNamespace(rrsets=[rrset])),
            qinfo=types.SimpleNamespace(qtype_str="AAAA"),
        )
        assert pfb_unbound.get_o_type(qstate, None) == "A", (
            f"expected 'A', got {pfb_unbound.get_o_type(qstate, None)!r}"
        )

    def test_qinfo_qtype_branch(self) -> None:
        qstate = types.SimpleNamespace(return_msg=None, qinfo=types.SimpleNamespace(qtype_str="AAAA"))
        assert pfb_unbound.get_o_type(qstate, None) == "AAAA", (
            f"expected 'AAAA', got {pfb_unbound.get_o_type(qstate, None)!r}"
        )

    def test_rep_branch(self) -> None:
        rk = types.SimpleNamespace(type_str="TXT")
        rep = types.SimpleNamespace(rrsets=[types.SimpleNamespace(rk=rk)])
        qstate = types.SimpleNamespace(return_msg=None, qinfo=types.SimpleNamespace(qtype_str=""))
        assert pfb_unbound.get_o_type(qstate, rep) == "TXT", (
            f"expected 'TXT', got {pfb_unbound.get_o_type(qstate, rep)!r}"
        )

    def test_no_qstate_returns_unknown(self) -> None:
        assert pfb_unbound.get_o_type(None, None) == "Unknown", (
            f"expected 'Unknown', got {pfb_unbound.get_o_type(None, None)!r}"
        )


class TestGetTld:
    # Production Unbound's qname_list carries the trailing empty root label
    # (GetNameAsLabelList), so a real query for "sub.example.com." arrives as
    # ["sub", "example", "com", ""] and the TLD is qname_list[-2]. Modelling the
    # root label is what makes these assert the real TLD rather than the SLD (#706).
    def test_multilabel(self) -> None:
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_list=["sub", "example", "com", ""]))
        assert pfb_unbound.get_tld(qstate) == "com", f"expected 'com', got {pfb_unbound.get_tld(qstate)!r}"

    def test_tld_only_query(self) -> None:
        # A bare-TLD query "com." -> ["com", ""]; [-2] is the TLD itself.
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_list=["com", ""]))
        assert pfb_unbound.get_tld(qstate) == "com", f"expected 'com', got {pfb_unbound.get_tld(qstate)!r}"

    def test_root_query_returns_empty(self) -> None:
        # The root query "." -> [""] is the only len<=1 case in production; no TLD.
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_list=[""]))
        assert pfb_unbound.get_tld(qstate) == "", f"expected '', got {pfb_unbound.get_tld(qstate)!r}"

    def test_none_qstate_returns_empty(self) -> None:
        assert pfb_unbound.get_tld(None) == "", f"expected '', got {pfb_unbound.get_tld(None)!r}"

    def test_mixed_case_wire_label_is_lowercased(self) -> None:
        # RFC 4343: DNS name comparison is case-insensitive, but production Unbound's
        # qname_list preserves the CLIENT's wire case (e.g. dns0x20 case
        # randomization). tld_allow_list/hsts_tlds are stored lowercase-only, so a
        # mixed-case wire label must still resolve to the lowercase TLD -- else a
        # membership test against those lists silently mismatches (#720).
        qstate = types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_list=["sub", "ExAmPlE", "CoM", ""]))
        assert pfb_unbound.get_tld(qstate) == "com", f"expected 'com', got {pfb_unbound.get_tld(qstate)!r}"

    def test_invalid_utf8_qname_returns_empty_not_raise(self) -> None:
        # Regression (issue #328): a qname carrying an invalid UTF-8 byte (0xdc) makes
        # Unbound's qname_list access raise while decoding the labels. get_tld must
        # swallow it and return an empty TLD, not propagate and crash the Python module.
        class _RaisingQinfo:
            @property
            def qname_list(self) -> list[str]:
                raise UnicodeDecodeError("utf-8", b"\xdc", 0, 1, "invalid continuation byte")

        qstate = types.SimpleNamespace(qinfo=_RaisingQinfo())
        assert pfb_unbound.get_tld(qstate) == "", f"expected '', got {pfb_unbound.get_tld(qstate)!r}"


class TestGetTldFromName:
    # The string counterpart of get_tld(): both must yield the real TLD -- the LAST
    # label of the name -- so a CNAME target's TLD-Allow/HSTS check runs against its
    # own TLD, not its second-level label. Pre-#706 this returned parts[-2] (the SLD),
    # so a target whose TLD was allowed was falsely blocked. (#706)
    def test_multilabel(self) -> None:
        assert pfb_unbound.get_tld_from_name("sub.example.com") == "com", (
            f"expected 'com', got {pfb_unbound.get_tld_from_name('sub.example.com')!r}"
        )
        assert pfb_unbound.get_tld_from_name("evil.net") == "net", (
            f"expected 'net', got {pfb_unbound.get_tld_from_name('evil.net')!r}"
        )

    def test_trailing_dot_ignored(self) -> None:
        assert pfb_unbound.get_tld_from_name("evil.net.") == "net", (
            f"expected 'net', got {pfb_unbound.get_tld_from_name('evil.net.')!r}"
        )

    def test_single_label_returns_empty(self) -> None:
        assert pfb_unbound.get_tld_from_name("com") == "", f"expected '', got {pfb_unbound.get_tld_from_name('com')!r}"
        assert pfb_unbound.get_tld_from_name("") == "", f"expected '', got {pfb_unbound.get_tld_from_name('')!r}"

    def test_mixed_case_name_is_lowercased(self) -> None:
        # Same RFC 4343 contract as get_tld(): a CNAME target string carrying mixed
        # case must still resolve to the lowercase TLD tld_allow_list/hsts_tlds compare
        # against (#720).
        assert pfb_unbound.get_tld_from_name("sub.ExAmPlE.CoM") == "com", (
            f"expected 'com', got {pfb_unbound.get_tld_from_name('sub.ExAmPlE.CoM')!r}"
        )


class TestSeverityOfDigitHyphenCarveOut:
    """ADR-08 Section 2: a digits/hyphen-only decoded label (the EURid Common-only
    exempt characters) is LEGITIMATE and must never be touched in Confusable mode --
    distinct from every OTHER scriptless label (empty / control-char / emoji), which
    stays FLAGGED. Pins the narrow carve-out, not a blanket "any empty script set is
    legit" rule (#720)."""

    def test_digits_and_hyphen_only_label_is_legit(self) -> None:
        assert pfb_unbound.severity_of("24") == pfb_unbound.SEV_LEGIT, (
            f"expected {pfb_unbound.SEV_LEGIT!r}, got {pfb_unbound.severity_of('24')!r}"
        )
        assert pfb_unbound.severity_of("123-45") == pfb_unbound.SEV_LEGIT, (
            f"expected {pfb_unbound.SEV_LEGIT!r}, got {pfb_unbound.severity_of('123-45')!r}"
        )

    def test_other_scriptless_labels_stay_flagged(self) -> None:
        # The contrast that proves the carve-out is narrow: an empty label and an
        # emoji label (neither is digits/hyphen) resolve to NO letter-script too, but
        # must stay flagged -- behaviour-PRESERVING on both sides of #720 (these were
        # already flagged pre-fix and must remain so).
        assert pfb_unbound.severity_of("") == pfb_unbound.SEV_FLAGGED, (
            f"expected {pfb_unbound.SEV_FLAGGED!r}, got {pfb_unbound.severity_of('')!r}"
        )
        assert pfb_unbound.severity_of("\U0001f4a9") == pfb_unbound.SEV_FLAGGED, (
            f"expected {pfb_unbound.SEV_FLAGGED!r}, got {pfb_unbound.severity_of('💩')!r}"
        )  # pile of poo
        # Non-ASCII digits (Arabic-Indic 012, category Nd) are scriptless too but are
        # NOT in the ASCII-only carve-out set -- pins the boundary so a future
        # refactor to str.isdigit()/isdecimal() (both True for these) cannot silently
        # widen the carve-out (#745 review).
        assert pfb_unbound.severity_of("٠١٢") == pfb_unbound.SEV_FLAGGED, (
            f"expected {pfb_unbound.SEV_FLAGGED!r}, got {pfb_unbound.severity_of('٠١٢')!r}"
        )

    def test_escalate_suspicious_does_not_promote_a_digit_label_to_action(self) -> None:
        # A digits/hyphen-only label reaches idn_confusable_action via classify_idn
        # whenever ANY label in the name is xn-- (is_idn_domain gates on the WHOLE
        # name, then classify_idn analyses EVERY label) -- e.g. a numeric subdomain
        # under an otherwise-legit punycode label. Pre-fix "24" was FLAGGED and
        # treated like the suspicious tier for the action mapping, so BOTH the
        # default (alert) and the escalate-suspicious opt-in (block) falsely touched
        # this benign numeric label. Post-fix it resolves untouched under EITHER
        # toggle state -- the real branch contrast, not merely "escalation happens to
        # be off".
        q_name = "24.xn--mnchen-3ya.com"  # digit subdomain + a legit accented-Latin label
        action_off, _ = pfb_unbound.idn_confusable_action(q_name, block_malicious=True, escalate_suspicious=False)
        assert action_off == pfb_unbound.IDN_ACT_NONE, f"expected {pfb_unbound.IDN_ACT_NONE!r}, got {action_off!r}"

        action_on, _ = pfb_unbound.idn_confusable_action(q_name, block_malicious=True, escalate_suspicious=True)
        assert action_on == pfb_unbound.IDN_ACT_NONE, f"expected {pfb_unbound.IDN_ACT_NONE!r}, got {action_on!r}"


class TestGetQIp:
    def test_first_node_with_addr_wins(self) -> None:
        node2 = types.SimpleNamespace(query_reply=types.SimpleNamespace(addr="2.2.2.2"), next=None)
        node1 = types.SimpleNamespace(query_reply=types.SimpleNamespace(addr="1.1.1.1"), next=node2)
        qstate = types.SimpleNamespace(mesh_info=types.SimpleNamespace(reply_list=node1))
        assert pfb_unbound.get_q_ip(qstate) == "1.1.1.1", f"expected '1.1.1.1', got {pfb_unbound.get_q_ip(qstate)!r}"

    def test_no_reply_list_returns_unknown(self) -> None:
        qstate = types.SimpleNamespace(mesh_info=types.SimpleNamespace(reply_list=None))
        assert pfb_unbound.get_q_ip(qstate) == "Unknown", f"expected 'Unknown', got {pfb_unbound.get_q_ip(qstate)!r}"


def make_qstate(
    qname: str = "example.com.",
    qtype: int = 1,
    q_ip: str | None = None,
    return_msg: Any = None,
    return_rcode: int = 0,
    is_valrec: int = 0,
) -> types.SimpleNamespace:
    reply_list = None
    if q_ip is not None:
        reply_list = types.SimpleNamespace(query_reply=types.SimpleNamespace(addr=q_ip), next=None)
    qinfo = types.SimpleNamespace(
        qname_str=qname,
        qtype=qtype,
        qtype_str="",
        # Production Unbound's qname_list carries the trailing empty root label
        # (GetNameAsLabelList), so ["example", "com", ""] -- get_tld reads [-2].
        # Modelling that here is what makes get_tld return the real TLD, not the SLD.
        qname_list=qname.rstrip(".").split(".") + [""],
    )
    return types.SimpleNamespace(
        qinfo=qinfo,
        mesh_info=types.SimpleNamespace(reply_list=reply_list),
        return_msg=return_msg,
        return_rcode=return_rcode,
        ext_state={},
        no_cache_store=0,
        is_valrec=is_valrec,
    )


# RR_TYPE constants mirror the conftest stubs
RR_A = 1
RR_AAAA = 28
RR_TXT = 16


class TestModuleConstantsStubFidelity:
    """The stub's module-event/state values must match util/module.h's C enums --
    the vocabulary real pythonmod injects. Wrong values are latent until code
    compares numerically; the collision pins below fail loudly if the stub
    regresses to the pre-#723 values (FINISHED==WAIT_SUBQUERY, MODDONE==
    RESTART_NEXT masked distinct states behind equal ints).
    """

    def test_event_moddone_is_module_h_position(self) -> None:
        # util/module.h enum module_ev: moddone is position 5 (noreply is 3,
        # which the old stub mislabeled as MODDONE).
        assert MODULE_EVENT_MODDONE == 5, f"expected 5, got {MODULE_EVENT_MODDONE!r}"
        assert MODULE_EVENT_MODDONE != MODULE_RESTART_NEXT, (
            f"expected != {MODULE_RESTART_NEXT!r}, got {MODULE_EVENT_MODDONE!r}"
        )

    def test_finished_is_module_h_position_and_distinct(self) -> None:
        # util/module.h enum module_ext_state: finished is position 6;
        # the old stub's 4 collided with wait_subquery.
        assert MODULE_FINISHED == 6, f"expected 6, got {MODULE_FINISHED!r}"
        assert MODULE_FINISHED != MODULE_WAIT_SUBQUERY, f"expected != {MODULE_WAIT_SUBQUERY!r}, got {MODULE_FINISHED!r}"


class TestSetReturnMsgStubFidelity:
    """DNSMessage.set_return_msg() must model real Unbound's createResponse
    (pythonmod/pythonmod_utils.c): replace ``return_msg`` wholesale, never
    mutate an existing one, and never stamp ``rep.security`` itself -- a
    caller that skips its own stamp must see an unchecked (not falsely
    secure) reply, or a real DNSSEC-failure class (issue #149) goes untested.
    """

    def test_leaves_security_unchecked(self) -> None:
        # Given a fresh DNSMessage, When set_return_msg() attaches it to a
        # qstate with no prior return_msg, Then rep.security stays at
        # sec_status_unchecked (0) -- createResponse never stamps security.
        qstate = make_qstate("example.com.")
        msg = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR)
        assert msg.set_return_msg(qstate) is True, f"expected True, got {msg.set_return_msg(qstate)!r}"
        assert qstate.return_msg.rep.security == 0, f"expected 0, got {qstate.return_msg.rep.security!r}"

    def test_replaces_existing_return_msg(self) -> None:
        # Given a qstate that already carries a return_msg (e.g. a resolved
        # CNAME chain), When set_return_msg() runs, Then it REPLACES the
        # object wholesale (a fresh rep/qinfo), never mutating the prior one
        # in place -- real createResponse always allocates a new reply. The
        # empty-rep assertions are faithful here because this message appends
        # no answer RRs (on-box, createResponse parses the answer section into
        # the fresh rep; the stub leaves rep empty as a documented
        # simplification -- answers ride DNSMessage.instances).
        sentinel = types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=2, rrsets=["sentinel"]),
            qinfo=types.SimpleNamespace(qname_str="old.example.com.", qname_list=[]),
        )
        qstate = make_qstate("example.com.", return_msg=sentinel)
        msg = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR)
        assert msg.set_return_msg(qstate) is True, f"expected True, got {msg.set_return_msg(qstate)!r}"
        assert qstate.return_msg is not sentinel, f"expected not {sentinel!r}, got {qstate.return_msg!r}"
        assert qstate.return_msg.rep is not sentinel.rep, (
            f"expected not {sentinel.rep!r}, got {qstate.return_msg.rep!r}"
        )
        assert qstate.return_msg.rep.rrsets == [], f"expected [], got {qstate.return_msg.rep.rrsets!r}"
        assert qstate.return_msg.rep.an_numrrsets == 0, f"expected 0, got {qstate.return_msg.rep.an_numrrsets!r}"

    def test_rep_flags_carry_wire_format_bits(self) -> None:
        # Given a message built with runtime PKT_* constants, When
        # set_return_msg() attaches it, Then rep.flags carries the WIRE-format
        # header word (as real createResponse's packet parse yields), not the
        # runtime PKT_* vocabulary -- QR|RA maps to 0x8000|0x0080.
        qstate = make_qstate("example.com.")
        msg = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR | PKT_RA)
        assert msg.set_return_msg(qstate) is True, f"expected True, got {msg.set_return_msg(qstate)!r}"
        assert qstate.return_msg.rep.flags == 0x8080, f"expected 32896, got {qstate.return_msg.rep.flags!r}"

    def test_authoritative_set_only_when_pkt_aa_flagged(self) -> None:
        # Given PKT_AA is set on the message's flags, When set_return_msg()
        # attaches it, Then rep.authoritative is 1; given PKT_AA is absent,
        # Then it stays 0 -- both branches of the real Python wrapper's
        # post-success authoritative stamp.
        qstate_aa = make_qstate("example.com.")
        msg_aa = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR | PKT_AA)
        msg_aa.set_return_msg(qstate_aa)
        assert qstate_aa.return_msg.rep.authoritative == 1, (
            f"expected 1, got {qstate_aa.return_msg.rep.authoritative!r}"
        )

        qstate_no_aa = make_qstate("example.com.")
        msg_no_aa = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR)
        msg_no_aa.set_return_msg(qstate_no_aa)
        assert qstate_no_aa.return_msg.rep.authoritative == 0, (
            f"expected 0, got {qstate_no_aa.return_msg.rep.authoritative!r}"
        )


class TestStoreQueryInCacheStubFidelity:
    """storeQueryInCache() must model real Unbound's refusal to cache an
    authoritative reply (pythonmod_utils.c: PyErr_SetString(ValueError,
    "Authoritative answer can't be stored") + return 0). Without it, a
    production path that cached a PKT_AA reply would stay green off-appliance
    while the real box fails the store (issue #747).
    """

    def test_refuses_authoritative_reply(self) -> None:
        # Given a reply marked authoritative (PKT_AA message), When it is
        # stored, Then the stub raises what the real box surfaces: the SWIG
        # wrapper returns a valid result with the PyErr pending, so CPython's
        # call-boundary check raises SystemError with the upstream ValueError
        # chained as __cause__ -- never a silent success, and never a bare
        # ValueError an over-narrow `except ValueError:` could catch off-box
        # but miss on-box.
        qstate = make_qstate("example.com.")
        msg = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR | PKT_AA)
        assert msg.set_return_msg(qstate) is True, f"expected True, got {msg.set_return_msg(qstate)!r}"
        assert qstate.return_msg.rep.authoritative == 1, f"expected 1, got {qstate.return_msg.rep.authoritative!r}"
        with pytest.raises(SystemError, match="returned a result with an exception set") as excinfo:
            storeQueryInCache(qstate, qstate.qinfo, qstate.return_msg.rep, 0)
        assert isinstance(excinfo.value.__cause__, ValueError), (
            f"expected truthy, got {isinstance(excinfo.value.__cause__, ValueError)!r}"
        )
        assert str(excinfo.value.__cause__) == "Authoritative answer can't be stored", (
            f'expected "Authoritative answer can\'t be stored", got {str(excinfo.value.__cause__)!r}'
        )

    def test_none_reply_is_silent_falsy_failure(self) -> None:
        # Given a None msgrep, When it is stored, Then the stub returns False
        # with no exception -- real storeQueryInCache checks NULL first and
        # returns 0 silently, before the authoritative refusal.
        qstate = make_qstate("example.com.")
        assert storeQueryInCache(qstate, qstate.qinfo, None, 0) is False, (
            f"expected False, got {storeQueryInCache(qstate, qstate.qinfo, None, 0)!r}"
        )

    def test_stores_non_authoritative_reply(self) -> None:
        # Given a non-authoritative reply (no PKT_AA), When it is stored,
        # Then the store succeeds -- the refusal branch must not over-reach.
        qstate = make_qstate("example.com.")
        msg = DNSMessage("example.com.", RR_A, RR_CLASS_IN, PKT_QR)
        assert msg.set_return_msg(qstate) is True, f"expected True, got {msg.set_return_msg(qstate)!r}"
        assert qstate.return_msg.rep.authoritative == 0, f"expected 0, got {qstate.return_msg.rep.authoritative!r}"
        assert storeQueryInCache(qstate, qstate.qinfo, qstate.return_msg.rep, 0) is True, (
            f"expected True, got {storeQueryInCache(qstate, qstate.qinfo, qstate.return_msg.rep, 0)!r}"
        )


class TestOperateNoAAAA:
    def test_exact_match_blocks(self, monkeypatch: Any) -> None:
        add_noaaaa("example.com", wildcard=False)
        qstate = make_qstate("example.com.", qtype=RR_AAAA)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        # The synthesized AAAA -> A reply is unsigned; it must be stamped
        # non-bogus or the validator SERVFAILs it (issue #149 class).
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"
        # issue #3224: empty answer -> RFC 2308 Type-2 NODATA (SOA in AUTHORITY).
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("example.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"

    def test_wildcard_blocks_subdomain_and_caches(self) -> None:
        add_noaaaa("example.com", wildcard=True)
        qstate = make_qstate("sub.example.com.", qtype=RR_AAAA)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        # The wildcard-path synthesized reply needs the same non-bogus stamp
        # as the exact-match one (issue #149 class).
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"
        # issue #3224: same empty-answer NODATA SOA on the wildcard-match path.
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("sub.example.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"
        # The wildcard-parent hit is memoized as the child's noaaaa verdict on its
        # Decision, so a subsequent identical query short-circuits on the cache.
        assert pfb_unbound.decisionDB["sub.example.com"].noaaaa is True, (
            f"expected True, got {pfb_unbound.decisionDB['sub.example.com'].noaaaa!r}"
        )
        assert evaluate_noaaaa("sub.example.com", pfb_unbound.noAAAADB) is True, (
            f"expected True, got {evaluate_noaaaa('sub.example.com', pfb_unbound.noAAAADB)!r}"
        )
        # Fast-path is unchanged: a subsequent identical query still blocks,
        # and the memoized-verdict reply carries the stamp too.
        qstate2 = make_qstate("sub.example.com.", qtype=RR_AAAA)
        rcd2 = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate2, None)
        assert rcd2 is True, f"expected True, got {rcd2!r}"
        assert qstate2.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate2.ext_state[0]!r}"
        assert qstate2.return_msg.rep.security == 2, f"expected 2, got {qstate2.return_msg.rep.security!r}"
        # issue #3224: the memoized/fast-path reply carries the same SOA.
        msg2 = DNSMessage.instances[-1]
        assert msg2.answer == [], f"expected [], got {msg2.answer!r}"
        expected_soa2 = "{}. 3600 IN SOA {}".format("sub.example.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg2.authority == [expected_soa2], f"expected {[expected_soa2]!r}, got {msg2.authority!r}"

    def test_excluded_domain_not_blocked(self) -> None:
        add_noaaaa("example.com", wildcard=False)
        # A cached allow verdict (noaaaa False) short-circuits -- the old excludeAAAADB.
        pfb_unbound.decisionDB["example.com"] = pfb_unbound.Decision(noaaaa=False, snap_gen=pfb_unbound._snapshot.gen)
        qstate = make_qstate("example.com.", qtype=RR_AAAA)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_non_aaaa_skips_logic(self) -> None:
        add_noaaaa("example.com", wildcard=False)
        qstate = make_qstate("example.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_no_match_caches_allow(self) -> None:
        add_noaaaa("other.com", wildcard=True)
        qstate = make_qstate("example.com.", qtype=RR_AAAA)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert pfb_unbound.decisionDB["example.com"].noaaaa is False, (
            f"expected False, got {pfb_unbound.decisionDB['example.com'].noaaaa!r}"
        )
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )


class TestOperateDnsbl:
    def _enable(self, monkeypatch: Any) -> None:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)

    def test_data_lookup_blocks_with_dnsbl_ipv4(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(pfb_unbound.pfb["dnsbl_ipv4"] in a for a in answers), f"expected a match in {answers!r}"
        assert DNSMessage.instances[-1].authority == [], (
            f"A-block must not carry a NODATA SOA, got {DNSMessage.instances[-1].authority!r}"
        )

    @pytest.mark.parametrize("qtype", [RR_A, RR_AAAA, 255])
    def test_address_vip_block_has_no_nodata_soa(self, monkeypatch: Any, qtype: int) -> None:
        # Issue #3222 criterion: A/AAAA/ANY keep sinkhole answers and must not
        # grow a NODATA SOA.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=qtype)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        msg = DNSMessage.instances[-1]
        assert msg.authority == [], f"qtype {qtype} expected no SOA, got {msg.authority!r}"
        assert msg.answer != [], f"qtype {qtype} expected sinkhole answers, got {msg.answer!r}"

    @pytest.mark.parametrize("qtype", [64, 65, 15, 16, 33])
    def test_non_address_vip_block_is_nodata_soa(self, monkeypatch: Any, qtype: int) -> None:
        # Issue #3222. Scenario: a VIP-list hit queried as a non-address type
        # (SVCB/HTTPS/MX/TXT/SRV — the shared path, not a type-65 special case).
        #   Given evil.com on a VIP feed (log_type "1")
        #   When operate() intercepts that qtype
        #   Then it FINISHES NOERROR with an empty ANSWER and exactly one SOA
        #        in AUTHORITY (RFC 2308 Type-2 NODATA). Empty NOERROR without
        #        SOA is the defect; NXDOMAIN would contradict the sinkhole A.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=qtype)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"qtype {qtype} expected intercept ({MODULE_FINISHED!r}), got {qstate.ext_state[0]!r}"
        )
        assert qstate.return_rcode == RCODE_NOERROR, (
            f"qtype {qtype} expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        )
        assert qstate.return_msg is not None, f"qtype {qtype} expected a synthetic DNSMessage"
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"qtype {qtype} expected empty answer, got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"qtype {qtype} expected {[expected_soa]!r}, got {msg.authority!r}"

    def test_non_address_null_block_is_nodata_soa(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_data("evil.com", log="2", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=65)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"

    # --- Every query type is checked against the block lists ------------------

    def _assert_nodata_block(self, qstate: Any, owner: str, what: str) -> None:
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"{what}: expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.return_rcode == RCODE_NOERROR, f"{what}: expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        msg = DNSMessage.instances[-1]
        assert msg.qtype == qstate.qinfo.qtype, f"{what}: expected reply type {qstate.qinfo.qtype!r}, got {msg.qtype!r}"
        assert msg.answer == [], f"{what}: expected an empty answer, got {msg.answer!r}"
        expected = ["{}. 3600 IN SOA {}".format(owner, pfb_unbound.DNSBL_NODATA_SOA_RDATA)]
        assert msg.authority == expected, f"{what}: expected {expected!r}, got {msg.authority!r}"
        assert qstate.no_cache_store == 1, f"{what}: expected 1, got {qstate.no_cache_store!r}"

    @staticmethod
    def _capture_dnsbl_rows(monkeypatch: Any) -> list[list[str]]:
        # Rows that would be written to dnsbl.log, split into fields. Call after _enable.
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        rows: list[list[str]] = []

        def _log(path: str, line: str) -> None:
            if path.endswith("dnsbl.log"):
                rows.append(line.split(","))

        monkeypatch.setattr(pfb_unbound, "pfb_log", _log)
        return rows

    @pytest.mark.parametrize("qtype", [6, 10, 12, 35, 43, 46, 47, 48, 50, 257, 65280, 65399])
    def test_client_query_of_any_type_for_a_listed_name_gets_nodata(self, monkeypatch: Any, qtype: int) -> None:
        # A listed name is answered NODATA for a non-address type, whatever the type is.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("data.c2.com.", qtype=qtype, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "data.c2.com", f"qtype {qtype}")

    @pytest.mark.parametrize(
        ("qtype", "type_text", "q_ip"),
        [(10, "NULL", "192.168.1.66"), (65399, "TYPE65399", "2001:db8::66"), (43, "DS", "192.168.1.66")],
    )
    def test_block_of_any_type_is_logged_with_client_and_type(
        self, monkeypatch: Any, qtype: int, type_text: str, q_ip: str
    ) -> None:
        # The block is recorded once, with the client's address and the type as asked.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        qstate = make_qstate("data.c2.com.", qtype=qtype, q_ip=q_ip)
        qstate.qinfo.qtype_str = type_text
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert len(rows) == 1, f"expected one dnsbl.log row, got {rows!r}"
        row = rows[0]
        expected = {0: "DNSBL-python", 2: "data.c2.com", 3: q_ip, 6: "TestGroup", 7: "c2.com", 8: "TestFeed", 9: "+"}
        assert {i: row[i] for i in expected} == expected, f"expected {expected!r}, got {row!r}"
        assert row[10] == type_text, f"expected {type_text!r}, got {row[10]!r}"

    @pytest.mark.parametrize(
        ("qtype", "type_text", "rows_expected"),
        [(1, "A", 0), (28, "AAAA", 0), (255, "ANY", 0), (10, "NULL", 1), (257, "CAA", 1)],
    )
    def test_python_nolog_still_logs_blocks_the_webserver_never_sees(
        self, monkeypatch: Any, qtype: int, type_text: str, rows_expected: int
    ) -> None:
        # With logging left to the DNSBL webserver, an address block is logged when the client
        # connects to the VIP; a non-address block points the client nowhere, so Python logs it.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", True)
        qstate = make_qstate("data.c2.com.", qtype=qtype, q_ip="192.168.1.66")
        qstate.qinfo.qtype_str = type_text
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        got = [row[10] for row in rows]
        assert got == [type_text] * rows_expected, f"expected {[type_text] * rows_expected!r}, got {got!r}"

    @pytest.mark.parametrize("qtype", [43, 48])
    @pytest.mark.parametrize("q_ip", ["192.168.1.66", "2001:db8::66", "127.0.0.1"])
    def test_client_dnssec_lookup_for_a_listed_zone_is_blocked_from_any_address(
        self, monkeypatch: Any, qtype: int, q_ip: str
    ) -> None:
        # A DS/DNSKEY lookup that carries a client address is the client's, even from loopback.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("c2.com.", qtype=qtype, q_ip=q_ip)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "c2.com", f"qtype {qtype} from {q_ip}")

    @pytest.mark.parametrize("qtype", [43, 48])
    @pytest.mark.parametrize("q_ip", ["192.168.1.66", "2001:db8::66", "127.0.0.1"])
    def test_client_dnssec_lookup_with_the_validator_flag_set_is_still_blocked(
        self, monkeypatch: Any, qtype: int, q_ip: str
    ) -> None:
        # the client address alone decides; the validator flag never exempts a query with a client
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("c2.com.", qtype=qtype, q_ip=q_ip, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "c2.com", f"qtype {qtype} from {q_ip} with the validator flag")

    @pytest.mark.parametrize("zone_log", ["1", "3"])
    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_PASS])
    @pytest.mark.parametrize("qtype", [10, 43, 48])
    def test_resolver_dnssec_lookup_for_a_listed_zone_resolves_uncached(
        self, monkeypatch: Any, qtype: int, event: int, zone_log: str
    ) -> None:
        # The Resolver's own DS/DNSKEY (or key-tag NULL) lookup for a listed zone is not answered with a
        # block, so names below the zone keep validating; it is kept out of the shared
        # cache and leaves no log row.
        self._enable(monkeypatch)
        add_zone("c2.com", log=zone_log)
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        qstate = make_qstate("c2.com.", qtype=qtype, is_valrec=1)
        pfb_unbound.operate(0, event, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert DNSMessage.instances == [], f"expected no synthetic reply, got {DNSMessage.instances!r}"
        assert qstate.return_rcode == 0, f"expected 0, got {qstate.return_rcode!r}"
        assert rows == [], f"expected no dnsbl.log row, got {rows!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("qtype", [6, 15, 33, 46, 47, 50, 64, 65, 257])
    def test_resolver_lookup_of_other_types_for_a_listed_zone_is_blocked(self, monkeypatch: Any, qtype: int) -> None:
        # Only DS, DNSKEY and the key-tag NULL are let through for the Resolver's own lookups.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("c2.com.", qtype=qtype, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "c2.com", f"qtype {qtype}")

    @pytest.mark.parametrize("qtype", [1, 2, 16, 28, 255])
    def test_resolver_lookup_of_an_address_or_common_type_for_a_listed_zone_is_blocked(
        self, monkeypatch: Any, qtype: int
    ) -> None:
        # The exemption is for the chain-of-trust types only, never A/AAAA/ANY/NS/TXT.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("c2.com.", qtype=qtype, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"qtype {qtype}: expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 1, f"qtype {qtype}: expected 1, got {qstate.no_cache_store!r}"

    def test_resolver_trust_anchor_signal_under_tld_allow_resolves_uncached(self, monkeypatch: Any) -> None:
        # Scenario: TLD Allow lists only "com".
        #   When the validator sends its RFC 8145 key-tag signal (_ta-<tags>. NULL, no client)
        #   Then it resolves, uncached, with no dnsbl.log row.
        self._enable(monkeypatch)
        pfb_unbound.pfb["tld_allow"] = True
        pfb_unbound.pfb["tld_allow_list"] = ["com"]
        rows = self._capture_dnsbl_rows(monkeypatch)
        qstate = make_qstate("_ta-4f66.", qtype=10, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert rows == [], f"expected no dnsbl.log row, got {rows!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    def test_client_null_query_for_a_tld_allow_blocked_name_gets_nodata(self, monkeypatch: Any) -> None:
        # The same name and type asked by a client is blocked like any other type.
        self._enable(monkeypatch)
        pfb_unbound.pfb["tld_allow"] = True
        pfb_unbound.pfb["tld_allow_list"] = ["com"]
        qstate = make_qstate("_ta-4f66.", qtype=10, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "_ta-4f66", "client NULL under TLD Allow")

    def test_reverse_lookup_of_a_listed_in_addr_arpa_name_still_resolves(self, monkeypatch: Any) -> None:
        # A reverse lookup (PTR) of an IPv4 address is never DNSBL-evaluated.
        self._enable(monkeypatch)
        add_zone("168.192.in-addr.arpa")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("1.1.168.192.in-addr.arpa.", qtype=12, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_MODDONE], ids=["new", "moddone"])
    @pytest.mark.parametrize("qtype", [1, 2, 6, 16, 28, 43, 48])
    @pytest.mark.parametrize("rule", ["regex", "TLD Blacklist"])
    def test_the_dns_root_is_not_judged_as_a_name(self, monkeypatch: Any, rule: str, qtype: int, event: int) -> None:
        # Issue #4646: a resolver behind this one asks the root for NS and DNSKEY. A rule that matches the word
        # "unknown" still blocks the top-level name of that spelling, also after the root was asked.
        self._enable(monkeypatch)
        monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *a, **k: None)
        if rule == "regex":
            pfb_unbound._snapshot.user_regex_db["any"] = _regex_entry("^[a-z]+$")
        else:
            add_zone("unknown")
            set_feed_group(0, "DNSBL_TLD", "DNSBL_TLD")
        for qname in (".", "Unknown.", "."):
            qstate = make_qstate(qname, qtype=qtype, q_ip="192.168.1.66")
            pfb_unbound.operate(0, event, qstate, None)
            blocked = bool(DNSMessage.instances)
            DNSMessage.instances.clear()
            assert blocked is (qname != "."), f"{qname}: {'answered by DNSBL' if blocked else 'went to the resolver'}"

    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_MODDONE], ids=["new", "moddone"])
    def test_a_query_without_a_readable_name_is_still_judged(self, monkeypatch: Any, event: int) -> None:
        # Only the root itself is let through; a name that could not be read is not taken for it.
        self._enable(monkeypatch)
        pfb_unbound._snapshot.user_regex_db["any"] = _regex_entry("^[a-z]+$")
        pfb_unbound.operate(0, event, make_qstate("", qtype=RR_A, q_ip="192.168.1.66"), None)
        assert DNSMessage.instances, "went to the resolver"

    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_MODDONE], ids=["new", "moddone"])
    @pytest.mark.parametrize(
        ("fails", "judged_as"), [("get_q_name_qstate", ""), ("get_q_ip", "evil.com"), ("qname_str", "unknown")]
    )
    def test_a_query_whose_details_cannot_be_read_is_not_taken_for_the_root(
        self, monkeypatch: Any, fails: str, judged_as: str, event: int
    ) -> None:
        # Issue #4646: the error comes before operate() knows whether the root was asked, so the rules still apply.
        self._enable(monkeypatch)
        pfb_unbound._snapshot.user_regex_db["any"] = _regex_entry("^.*$")
        qstate = make_qstate("evil.com.", qtype=RR_A, q_ip="192.168.1.66")
        errors = iter([ValueError("unreadable")] * (2 if fails == "qname_str" else 1))  # then readable again
        if fails == "qname_str":

            class UnreadableAtFirst(types.SimpleNamespace):
                @property
                def qname_str(self) -> str:
                    for error in errors:
                        raise error
                    return "evil.com."

            details = {key: value for key, value in vars(qstate.qinfo).items() if key != "qname_str"}
            qstate.qinfo = UnreadableAtFirst(**details)
        else:
            real = getattr(pfb_unbound, fails)

            def unreadable_at_first(*args: Any) -> Any:
                for error in errors:
                    raise error
                return real(*args)

            monkeypatch.setattr(pfb_unbound, fails, unreadable_at_first)
        judged: list[str] = []
        real_evaluate = pfb_unbound.evaluate_domain

        def evaluate(q_name: str, *args: Any) -> Any:
            judged.append(q_name)
            return real_evaluate(q_name, *args)

        monkeypatch.setattr(pfb_unbound, "evaluate_domain", evaluate)
        monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *a, **k: None)
        pfb_unbound.operate(0, event, qstate, None)
        assert next(errors, None) is None, "the error did not happen"
        assert judged == [judged_as], f"names checked against the lists: {judged!r}"
        # No rule blocks the empty name that is left when the name itself could not be read.
        assert bool(DNSMessage.instances) is (judged_as != ""), f"answers by DNSBL: {DNSMessage.instances!r}"

    def test_a_no_aaaa_row_does_not_answer_for_the_dns_root(self) -> None:
        add_noaaaa("unknown", wildcard=True)
        for qname, state in ((".", MODULE_WAIT_MODULE), ("unknown.", MODULE_FINISHED)):
            qstate = make_qstate(qname, qtype=RR_AAAA)
            pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
            assert qstate.ext_state[0] == state, f"{qname}: expected {state!r}, got {qstate.ext_state[0]!r}"

    @pytest.mark.parametrize("qtype", [2, 5, 6, 16, 33, 43, 48, 65])
    def test_listed_in_addr_arpa_name_gets_nodata_for_any_other_type(self, monkeypatch: Any, qtype: int) -> None:
        # Issue #5999: only the PTR query is a reverse lookup.
        self._enable(monkeypatch)
        add_zone("168.192.in-addr.arpa")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("1.1.168.192.in-addr.arpa.", qtype=qtype, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "1.1.168.192.in-addr.arpa", f"qtype {qtype}")

    @pytest.mark.parametrize(("qtype", "sinkhole"), [(RR_A, "dnsbl_ipv4"), (RR_AAAA, "dnsbl_ipv6")])
    def test_listed_in_addr_arpa_host_is_sinkholed_and_its_ptr_still_resolves(
        self, monkeypatch: Any, qtype: int, sinkhole: str
    ) -> None:
        # The verdict of the address query is remembered by name; a later PTR query must not take it.
        self._enable(monkeypatch)
        add_data("host.8.8.8.in-addr.arpa", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        blocked = make_qstate("Host.8.8.8.in-addr.arpa.", qtype=qtype, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, blocked, None)
        assert blocked.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {blocked.ext_state[0]!r}"
        answer = DNSMessage.instances[-1].answer
        assert [rr.split()[-1] for rr in answer] == [pfb_unbound.pfb[sinkhole]], f"got {answer!r}"
        reverse = make_qstate("host.8.8.8.in-addr.arpa.", qtype=12, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, reverse, None)
        assert reverse.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {reverse.ext_state[0]!r}"
        )

    def test_listed_in_addr_arpa_name_gets_both_sinkholes_for_any(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_data("host.8.8.8.in-addr.arpa", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("host.8.8.8.in-addr.arpa.", qtype=255, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        answer = DNSMessage.instances[-1].answer
        expected = [pfb_unbound.pfb["dnsbl_ipv4"], pfb_unbound.pfb["dnsbl_ipv6"]]
        assert [rr.split()[-1] for rr in answer] == expected, f"got {answer!r}"

    @pytest.mark.parametrize("whitelisted", [False, True], ids=["not-listed", "whitelisted"])
    def test_in_addr_arpa_name_no_list_blocks_resolves(self, monkeypatch: Any, whitelisted: bool) -> None:
        self._enable(monkeypatch)
        add_zone("8.8.8.in-addr.arpa" if whitelisted else "9.9.9.in-addr.arpa")
        set_feed_group(0, "TestFeed", "TestGroup")
        if whitelisted:
            add_white("host.8.8.8.in-addr.arpa", wildcard=False)
        qstate = make_qstate("host.8.8.8.in-addr.arpa.", qtype=RR_A, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_listed_ip6_arpa_name_is_blocked(self, monkeypatch: Any) -> None:
        # The reverse-name skip covers in-addr.arpa only; a listed ip6.arpa name is blocked.
        self._enable(monkeypatch)
        add_zone("8.b.d.0.1.0.0.2.ip6.arpa")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", qtype=12, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        self._assert_nodata_block(qstate, "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", "ip6.arpa PTR")

    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_PASS])
    @pytest.mark.parametrize(("qtype", "type_text"), [(10, "NULL"), (43, "DS"), (48, "DNSKEY")])
    def test_clientless_dnssec_lookup_not_raised_by_the_validator_is_blocked(
        self, monkeypatch: Any, qtype: int, type_text: str, event: int
    ) -> None:
        # Without the validator's own marker a clientless DS/DNSKEY lookup is blocked and logged.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        qstate = make_qstate("c2.com.", qtype=qtype, is_valrec=0)
        qstate.qinfo.qtype_str = type_text
        pfb_unbound.operate(0, event, qstate, None)
        self._assert_nodata_block(qstate, "c2.com", f"qtype {qtype}")
        assert len(rows) == 1, f"expected one dnsbl.log row, got {rows!r}"
        assert (rows[0][3], rows[0][10]) == ("127.0.0.1", type_text), (
            f"expected {('127.0.0.1', type_text)!r}, got {(rows[0][3], rows[0][10])!r}"
        )

    # --- DS/DNSKEY of a name only an exact-match entry lists (issue #4606) ------

    TYPE_TEXT = {1: "A", 28: "AAAA", 43: "DS", 48: "DNSKEY", 257: "CAA"}

    def _ask(self, qname: str, qtype: int, event: int = MODULE_EVENT_NEW, **kwargs: Any) -> types.SimpleNamespace:
        """One client query; DNSMessage.instances then holds only its synthetic reply."""
        DNSMessage.instances = []
        qstate = make_qstate(qname, qtype=qtype, q_ip="192.168.1.66", **kwargs)
        qstate.qinfo.qtype_str = self.TYPE_TEXT[qtype]
        pfb_unbound.operate(0, event, qstate, None)
        return qstate

    @staticmethod
    def _assert_goes_upstream(qstate: types.SimpleNamespace, what: str) -> None:
        got = (qstate.ext_state[0], qstate.return_rcode, qstate.no_cache_store, DNSMessage.instances)
        expected: tuple[int, int, int, list[Any]] = (MODULE_WAIT_MODULE, 0, 0, [])
        assert got == expected, f"{what}: expected (state, rcode, no_cache_store, replies) {expected!r}, got {got!r}"

    @pytest.mark.parametrize("log", ["1", "3"])
    @pytest.mark.parametrize("qtype", [43, 48])
    def test_exact_entry_leaves_ds_and_dnskey_to_upstream(self, monkeypatch: Any, qtype: int, log: str) -> None:
        # Given evil.com listed by an exact-match entry only
        # When a client asks its DS or DNSKEY, which validating the unlisted www.evil.com needs
        # Then both go upstream like an unlisted name's, and nothing is logged.
        self._enable(monkeypatch)
        add_data("evil.com", log=log, index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        self._assert_goes_upstream(self._ask("evil.com.", qtype), f"evil.com {self.TYPE_TEXT[qtype]}")
        self._assert_goes_upstream(self._ask("www.evil.com.", qtype), f"www.evil.com {self.TYPE_TEXT[qtype]}")
        assert rows == [], f"expected no dnsbl.log row, got {rows!r}"

    @pytest.mark.parametrize("qtype", [43, 48])
    def test_exact_entry_keeps_the_upstream_ds_and_dnskey_answer(self, monkeypatch: Any, qtype: int) -> None:
        # The upstream answer is kept even when it carries a CNAME to a listed name.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "target.c2.com")
        add_data("evil.com", log="1", index=0)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        answer = self._cname_reply("evil.com.")
        qstate = self._ask("evil.com.", qtype, MODULE_EVENT_MODDONE, return_msg=answer)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_msg is answer, f"expected the upstream answer, got {qstate.return_msg!r}"
        assert rows == [], f"expected no dnsbl.log row, got {rows!r}"

    @pytest.mark.parametrize("order", [(1, 43, 48, 257, 1), (43, 1, 48, 257, 43), (48, 257, 43, 28)])
    def test_exact_entry_verdict_is_not_shared_between_ds_or_dnskey_and_other_types(
        self, monkeypatch: Any, order: tuple[int, ...]
    ) -> None:
        # Whatever was asked first, DS and DNSKEY go upstream unlogged, and every other type is
        # blocked and logged with its own type.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        for qtype in order:
            qstate = self._ask("evil.com.", qtype)
            what = f"{self.TYPE_TEXT[qtype]} in {order}"
            if qtype in (43, 48):
                self._assert_goes_upstream(qstate, what)
            else:
                assert qstate.ext_state[0] == MODULE_FINISHED, f"{what}: expected a block, got {qstate.ext_state[0]!r}"
        expected = [self.TYPE_TEXT[t] for t in order if t not in (43, 48)]
        assert [row[10] for row in rows] == expected, f"expected rows {expected!r}, got {rows!r}"

    @pytest.mark.parametrize("qtype", [43, 48])
    @pytest.mark.parametrize("first", [None, 1])
    @pytest.mark.parametrize(
        "cover", ["zone", "parent zone", "user regex", "feed regex", "tld allow", "idn all", "idn confusable"]
    )
    def test_ds_and_dnskey_stay_blocked_when_more_than_the_exact_entry_matches(
        self, monkeypatch: Any, cover: str, first: int | None, qtype: int
    ) -> None:
        # Given an exact-match entry and something else that blocks the same name
        # When a client asks DS or DNSKEY (alone, or after an A query)
        # Then it is blocked and logged with its real type.
        self._enable(monkeypatch)
        name = {"idn all": "xn--mnchen-3ya.com", "idn confusable": "xn--bnk-1ce.com"}.get(cover, "evil.sub.com")
        add_data(name, log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        if cover == "zone":
            add_zone(name)
        elif cover == "parent zone":
            add_zone("sub.com")
        elif cover == "user regex":
            pfb_unbound._snapshot.user_regex_db["rule"] = _regex_entry(r"^evil\.")
        elif cover == "feed regex":
            pfb_unbound._snapshot.regex_db["rule"] = _regex_entry(r"^evil\.")
        elif cover == "tld allow":
            pfb_unbound.pfb["tld_allow"] = True
            pfb_unbound.pfb["tld_allow_list"] = ["net"]
        elif cover == "idn all":
            pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_ALL
        else:
            pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
            pfb_unbound.pfb["python_idn_escalate_suspicious"] = True
        rows = self._capture_dnsbl_rows(monkeypatch)
        if first is not None:
            self._ask(f"{name}.", first)
            rows.clear()
        self._assert_nodata_block(self._ask(f"{name}.", qtype), name, f"{cover} {self.TYPE_TEXT[qtype]}")
        assert [row[10] for row in rows] == [self.TYPE_TEXT[qtype]], (
            f"expected one {self.TYPE_TEXT[qtype]} row, got {rows!r}"
        )

    @pytest.mark.parametrize("qtype", [43, 48])
    def test_regex_entry_alone_blocks_ds_and_dnskey(self, monkeypatch: Any, qtype: int) -> None:
        self._enable(monkeypatch)
        pfb_unbound._snapshot.regex_db["rule"] = _regex_entry(r"^ads\.")
        rows = self._capture_dnsbl_rows(monkeypatch)
        self._assert_nodata_block(self._ask("ads.net.", qtype), "ads.net", self.TYPE_TEXT[qtype])
        assert [row[10] for row in rows] == [self.TYPE_TEXT[qtype]], (
            f"expected one {self.TYPE_TEXT[qtype]} row, got {rows!r}"
        )

    @pytest.mark.parametrize("qtype", [10, 257])
    def test_nxdomain_mode_answers_any_type_with_nxdomain(self, monkeypatch: Any, qtype: int) -> None:
        self._enable(monkeypatch)
        add_zone("c2.com", log="3")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("data.c2.com.", qtype=qtype, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NXDOMAIN, f"expected {RCODE_NXDOMAIN!r}, got {qstate.return_rcode!r}"
        assert DNSMessage.instances == [], f"expected no synthetic reply, got {DNSMessage.instances!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    def test_regex_block_applies_to_any_type(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["regexDB"] = True
        pfb_unbound._snapshot.regex_db["bad-pattern"] = _regex_entry(r"evil")
        qstate = make_qstate("evil-domain.com.", qtype=10, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        entry = pfb_unbound.decisionDB.get("evil-domain.com")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.group == "DNSBL_Regex", f"expected 'DNSBL_Regex', got {entry.dnsbl.group!r}"

    @pytest.mark.parametrize("event", [MODULE_EVENT_NEW, MODULE_EVENT_MODDONE])
    def test_cname_target_block_applies_to_any_type(self, monkeypatch: Any, event: int) -> None:
        # A name whose CNAME target is listed is blocked for a non-address type too, both
        # when the reply is present at NEW and when the iterator hands it back at MODDONE.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil.com")
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        qstate = make_qstate("orig.com.", qtype=257, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, event, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert _is_block(pfb_unbound.decisionDB.get("orig.com")), (
            f"expected a block, got {pfb_unbound.decisionDB.get('orig.com')!r}"
        )

    # --- Guards: behaviour that must not change -------------------------------

    @pytest.mark.parametrize("qtype", [6, 10, 43, 48, 257, 65399])
    def test_whitelisted_name_resolves_for_any_type(self, monkeypatch: Any, qtype: int) -> None:
        self._enable(monkeypatch)
        add_zone("c2.com")
        add_white("ok.c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        rows = self._capture_dnsbl_rows(monkeypatch)
        qstate = make_qstate("ok.c2.com.", qtype=qtype, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"
        assert rows == [], f"expected no dnsbl.log row, got {rows!r}"

    @pytest.mark.parametrize("qname", ["good.com.", "ok.c2.com."])
    @pytest.mark.parametrize("qtype", [43, 48])
    def test_unlisted_or_whitelisted_resolver_dnssec_lookup_stays_cacheable(
        self, monkeypatch: Any, qtype: int, qname: str
    ) -> None:
        self._enable(monkeypatch)
        add_zone("c2.com")
        add_white("ok.c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate(qname, qtype=qtype, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("qtype", [10, 43, 48])
    def test_resolver_dnssec_lookup_answer_is_untouched_at_moddone(self, monkeypatch: Any, qtype: int) -> None:
        # The reply to the Resolver's own lookup is passed back as resolved.
        self._enable(monkeypatch)
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        reply = self._cname_reply("c2.com.")
        qstate = make_qstate("c2.com.", qtype=qtype, is_valrec=1, return_msg=reply)
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_msg is reply, f"expected the Resolver's reply, got {qstate.return_msg!r}"
        assert DNSMessage.instances == [], f"expected no synthetic reply, got {DNSMessage.instances!r}"
        assert qstate.return_rcode == 0, f"expected 0, got {qstate.return_rcode!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    def test_dnsbl_disabled_passes_any_type(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_blacklist"] = False
        add_zone("c2.com")
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("data.c2.com.", qtype=10, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert DNSMessage.instances == [], f"expected no synthetic reply, got {DNSMessage.instances!r}"

    def test_nxdomain_mode_returns_bare_nxdomain(self, monkeypatch: Any) -> None:
        # Issue #31. Scenario: a DNSBL hit in NXDOMAIN-logging mode ("3").
        #   Given evil.com on a feed whose Logging/Blocking mode is NXDOMAIN ("3")
        #   When operate() handles an A query
        #   Then it FINISHES with rcode NXDOMAIN, builds NO synthetic answer message,
        #        and the reply is left uncached (#43) -- contrast the VIP test above,
        #        which returns NOERROR + a dnsbl_ipv4 record.
        self._enable(monkeypatch)
        add_data("evil.com", log="3", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        assert qstate.no_cache_store == 0, (
            f"expected 0, got {qstate.no_cache_store!r}"
        )  # before-state: cacheable by default
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NXDOMAIN, f"expected {RCODE_NXDOMAIN!r}, got {qstate.return_rcode!r}"
        assert qstate.return_msg is None, f"expected None, got {qstate.return_msg!r}"  # no A/AAAA reply synthesized
        assert DNSMessage.instances == [], (
            f"expected [], got {DNSMessage.instances!r}"
        )  # the VIP/null DNSMessage path was NOT taken
        assert qstate.no_cache_store == 1, (
            f"expected 1, got {qstate.no_cache_store!r}"
        )  # not cached, same as VIP/null blocks
        assert pfb_unbound.decisionDB["evil.com"].dnsbl.nxdomain is True, (
            f"expected True, got {pfb_unbound.decisionDB['evil.com'].dnsbl.nxdomain!r}"
        )

    def test_nxdomain_no_logging_mode_also_returns_nxdomain(self, monkeypatch: Any) -> None:
        # The "4" (no-logging) variant produces the IDENTICAL block SHAPE as "3"; only
        # the dnsbl.log line differs (covered in TestGetDetailsDnsblNxdomain). Pins that
        # the response shape is logging-independent.
        self._enable(monkeypatch)
        add_data("evil.com", log="4", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        assert qstate.no_cache_store == 0, (
            f"expected 0, got {qstate.no_cache_store!r}"
        )  # before-state: cacheable by default
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        # IDENTICAL shape to the "3" case: bare NXDOMAIN, no message, uncached, nxdomain.
        assert qstate.return_rcode == RCODE_NXDOMAIN, f"expected {RCODE_NXDOMAIN!r}, got {qstate.return_rcode!r}"
        assert qstate.return_msg is None, f"expected None, got {qstate.return_msg!r}"
        assert DNSMessage.instances == [], f"expected [], got {DNSMessage.instances!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"
        assert pfb_unbound.decisionDB["evil.com"].dnsbl.nxdomain is True, (
            f"expected True, got {pfb_unbound.decisionDB['evil.com'].dnsbl.nxdomain!r}"
        )

    def _add_nodata(self, log_flag: str) -> None:
        add_data("evil.com", log=log_flag, index=0)
        set_feed_group(0, "TestFeed", "TestGroup")

    @pytest.mark.parametrize("qtype", [RR_A, RR_AAAA, 255])
    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_address_type_has_no_null_answer(self, monkeypatch: Any, log_flag: str, qtype: int) -> None:
        # NODATA must not leak the null addresses returned by other blocking modes.
        self._enable(monkeypatch)
        self._add_nodata(log_flag)
        qstate = make_qstate("evil.com.", qtype=qtype)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"log {log_flag} qtype {qtype} expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.return_rcode == RCODE_NOERROR, (
            f"log {log_flag} qtype {qtype} expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        )
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"log {log_flag} qtype {qtype} expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], (
            f"log {log_flag} qtype {qtype} expected {[expected_soa]!r}, got {msg.authority!r}"
        )
        assert qstate.no_cache_store == 1, f"log {log_flag} qtype {qtype} expected 1, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("qtype", [64, 65, 15])  # SVCB, HTTPS, MX
    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_non_address_type_already_nodata_soa(self, monkeypatch: Any, log_flag: str, qtype: int) -> None:
        # Non-address types retain the same empty-answer/SOA response.
        self._enable(monkeypatch)
        self._add_nodata(log_flag)
        qstate = make_qstate("evil.com.", qtype=qtype)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"log {log_flag} qtype {qtype} expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], (
            f"log {log_flag} qtype {qtype} expected {[expected_soa]!r}, got {msg.authority!r}"
        )

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_memo_repeat_serves_same_nodata_shape(self, monkeypatch: Any, log_flag: str) -> None:
        # The decisionDB memo re-serve path must carry the same fix as the first-hit
        # path -- a repeat query short-circuits straight from the cached DnsblDecision
        # (no re-evaluation) and must still build the empty-answer + SOA shape, not the
        # null A/AAAA one, and must re-set no_cache_store on every serve.
        self._enable(monkeypatch)
        self._add_nodata(log_flag)
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)

        qstate1 = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate1, None)
        assert qstate1.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate1.ext_state[0]!r}"
        msg1 = DNSMessage.instances[-1]
        assert msg1.answer == [], f"expected [], got {msg1.answer!r}"
        assert msg1.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg1.authority!r}"
        assert qstate1.no_cache_store == 1, f"expected 1, got {qstate1.no_cache_store!r}"
        assert _is_block(pfb_unbound.decisionDB.get("evil.com")), (
            f"expected truthy, got {_is_block(pfb_unbound.decisionDB.get('evil.com'))!r}"
        )

        qstate2 = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate2, None)
        assert qstate2.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate2.ext_state[0]!r}"
        msg2 = DNSMessage.instances[-1]
        assert msg2.answer == [], f"expected [], got {msg2.answer!r}"
        assert msg2.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg2.authority!r}"
        assert qstate2.no_cache_store == 1, f"expected 1, got {qstate2.no_cache_store!r}"

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_whitelist_override_not_blocked(self, monkeypatch: Any, log_flag: str) -> None:
        self._enable(monkeypatch)
        self._add_nodata(log_flag)
        add_white("evil.com", wildcard=False)
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        dec = pfb_unbound.decisionDB.get("evil.com")
        assert dec is not None and not _is_block(dec), (
            f"expected dec-not-None and not blocked, got dec={dec!r}, blocked={_is_block(dec)!r}"
        )

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_cname_target_nodata_blocks_and_marks_original(self, monkeypatch: Any, log_flag: str) -> None:
        # Mirrors test_cname_target_blocks_and_marks_original with a NODATA feed entry:
        # the CNAME target is on a "5"/"6" list, so A (orig.com) blocks and the reply
        # (empty answer + SOA) is built for the ORIGINAL name, not the target.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log=log_flag, index=0)
        set_feed_group(0, "F", "G")

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

        entry = pfb_unbound.decisionDB.get("orig.com")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.b_type == "DNSBL_CNAME", f"expected 'DNSBL_CNAME', got {entry.dnsbl.b_type!r}"
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("orig.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_cname_memoized_target_nodata_uses_original_qname(self, monkeypatch: Any, log_flag: str) -> None:
        # Mirrors test_cname_memoized_target_block_uses_original_qname: query the
        # target directly first (memoizing it), then the original with a CNAME chain --
        # the SOA owner must still be the ORIGINAL name, not the already-memoized target.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log=log_flag, index=0)
        set_feed_group(0, "F", "G")

        direct = make_qstate("evil-cname.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, direct, None)
        assert pfb_unbound.decisionDB.get("evil-cname.com") is not None

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("orig.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected orig.com SOA owner, got {msg.authority!r}"
        orig = pfb_unbound.decisionDB.get("orig.com")
        assert orig is not None and orig.dnsbl.is_found, f"expected orig.com memoized as block, got {orig!r}"

    def test_block_sets_no_cache_store(self, monkeypatch: Any) -> None:
        # #43: the synthetic block reply must NOT be stored in Unbound's C message
        # cache. A cached block is served ahead of this module, so repeat queries
        # skip operate() -> the feed-attributed logger never runs (per-feed
        # under-count) and a removed name keeps serving the stale block until TTL.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        assert qstate.no_cache_store == 0, (
            f"expected 0, got {qstate.no_cache_store!r}"
        )  # before-state: default is cacheable
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

        # The memoized re-block path (name already in decisionDB) must set it too --
        # that is the whole point: every blocked query, miss or memo, re-runs here.
        assert _is_block(pfb_unbound.decisionDB.get("evil.com")), (
            f"expected truthy, got {_is_block(pfb_unbound.decisionDB.get('evil.com'))!r}"
        )
        qstate2 = make_qstate("evil.com.", qtype=RR_A)
        assert qstate2.no_cache_store == 0, f"expected 0, got {qstate2.no_cache_store!r}"  # before-state
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate2, None)
        assert qstate2.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate2.ext_state[0]!r}"
        assert qstate2.no_cache_store == 1, f"expected 1, got {qstate2.no_cache_store!r}"

    def test_pass_through_leaves_cache_store_enabled(self, monkeypatch: Any) -> None:
        # A non-blocked name falls through to the resolver and MUST stay cacheable
        # -- no_cache_store is the block path's alone.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("good.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"

    def test_zone_lookup_matches_subdomain(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_zone("example.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("sub.example.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

    def test_whitelist_override_not_blocked(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        add_white("evil.com", wildcard=False)
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        dec = pfb_unbound.decisionDB.get("evil.com")
        assert dec is not None and not _is_block(dec), (
            f"expected dec-not-None and not blocked, got dec={dec!r}, blocked={_is_block(dec)!r}"
        )  # whitelisted -> memoized as an allow

    def test_regex_block(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["regexDB"] = True
        pfb_unbound._snapshot.regex_db["bad-pattern"] = _regex_entry(r"evil")
        qstate = make_qstate("evil-domain.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        entry = pfb_unbound.decisionDB.get("evil-domain.com")
        assert entry.dnsbl.group == "DNSBL_Regex", f"expected 'DNSBL_Regex', got {entry.dnsbl.group!r}"

    def test_idn_alert_overlapping_regex_emits_only_block_log(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
        pfb_unbound.pfb["python_idn_block_malicious"] = False
        pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
        pfb_unbound._snapshot.regex_db["user-overlap"] = _regex_entry(r"xn--bnk-1ce")
        logs: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: logs.append((path, line)))

        qstate = make_qstate("xn--bnk-1ce.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert len(logs) == 1, f"expected one block log, got {logs!r}"
        fields = logs[0][1].split(",")
        assert fields[5] == "Python", f"expected regex block type, got {fields!r}"
        assert fields[6] == "DNSBL_Regex", f"expected regex group, got {fields!r}"
        assert fields[8] == "user-overlap", f"expected user regex feed, got {fields!r}"

    def test_idn_alert_without_block_emits_one_alert_log(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
        pfb_unbound.pfb["python_idn_block_malicious"] = False
        pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
        logs: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: logs.append((path, line)))

        qstate = make_qstate("xn--bnk-1ce.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert len(logs) == 1, f"expected one IDN alert log, got {logs!r}"
        fields = logs[0][1].split(",")
        assert fields[5] == "Homoglyph_Alert", f"expected IDN alert type, got {fields!r}"
        assert fields[6] == pfb_unbound.IDN_GROUP_SUSPECT, f"expected suspect group, got {fields!r}"

    @pytest.mark.parametrize("qtype", [10, 43, 48])
    def test_idn_alert_is_not_logged_for_the_resolvers_own_validation_lookup(
        self, monkeypatch: Any, qtype: int
    ) -> None:
        # Issue #4606: the validator's own DS/DNSKEY/NULL lookup now reaches the DNSBL
        # evaluation; a confusable zone name must not log an alert row that blames the
        # firewall (127.0.0.1) for it.
        self._enable(monkeypatch)
        pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
        pfb_unbound.pfb["python_idn_block_malicious"] = False
        pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
        logs: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: logs.append((path, line)))

        qstate = make_qstate("xn--bnk-1ce.com.", qtype=qtype, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert logs == [], f"expected no dnsbl.log row, got {logs!r}"

    def test_idn_alert_still_logged_for_the_client_after_the_resolvers_own_lookup(self, monkeypatch: Any) -> None:
        # Issue #4606: the validator's lookup must not use up the alert; the first client
        # query for the name still logs it, against that client.
        self._enable(monkeypatch)
        pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
        pfb_unbound.pfb["python_idn_block_malicious"] = False
        pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
        logs: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: logs.append((path, line)))

        pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate("xn--bnk-1ce.com.", qtype=43, is_valrec=1), None)
        qstate = make_qstate("xn--bnk-1ce.com.", qtype=RR_A, q_ip="192.168.1.66")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        rows = [line.split(",") for _, line in logs]
        assert [(row[3], row[5]) for row in rows] == [("192.168.1.66", "Homoglyph_Alert")], (
            f"expected one alert row for the client, got {logs!r}"
        )

    def test_resolvers_own_lookup_of_a_name_without_an_alert_is_decided_once(self, monkeypatch: Any) -> None:
        # Issue #4606: only an unreported IDN alert keeps the validator's verdict out of the
        # memo; any other name is stored at NEW and not evaluated again at MODDONE.
        self._enable(monkeypatch)
        evaluated: list[str] = []
        real = pfb_unbound.evaluate_domain

        def _counting(q_name: str, *args: Any) -> Any:
            evaluated.append(q_name)
            return real(q_name, *args)

        monkeypatch.setattr(pfb_unbound, "evaluate_domain", _counting)
        for event in (MODULE_EVENT_NEW, MODULE_EVENT_MODDONE):
            pfb_unbound.operate(0, event, make_qstate("good.com.", qtype=43, is_valrec=1), None)
        assert evaluated == ["good.com"], f"expected one evaluation, got {evaluated!r}"

    def test_idn_alert_overlapping_whitelisted_regex_emits_alert_log(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
        pfb_unbound.pfb["python_idn_block_malicious"] = False
        pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
        pfb_unbound._snapshot.regex_db["user-overlap"] = _regex_entry(r"xn--bnk-1ce")
        add_white("xn--bnk-1ce.com", wildcard=False)
        logs: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: logs.append((path, line)))

        qstate = make_qstate("xn--bnk-1ce.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        decision = pfb_unbound.decisionDB["xn--bnk-1ce.com"].dnsbl
        assert decision.is_found is True, f"expected True, got {decision.is_found!r}"
        assert decision.in_whitelist is True, f"expected True, got {decision.in_whitelist!r}"
        assert len(logs) == 1, f"expected one whitelisted IDN alert log, got {logs!r}"
        fields = logs[0][1].split(",")
        assert fields[5] == "Homoglyph_Alert", f"expected IDN alert type, got {fields!r}"
        assert fields[6] == pfb_unbound.IDN_GROUP_SUSPECT, f"expected suspect group, got {fields!r}"

    def test_allow_decision_short_circuit(self, monkeypatch: Any) -> None:
        # A cached allow verdict ("let it resolve") short-circuits the matcher -- the
        # unified-cache equivalent of the old excludeDB membership skip.
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        pfb_unbound.decisionDB["evil.com"] = allow_decision()
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_block_decision_reuse_without_reeval(self, monkeypatch: Any) -> None:
        # A cached BLOCK verdict short-circuits the matcher: operate() blocks straight
        # from decisionDB without dataDB/evaluate_domain. The name is NOT on any list,
        # so if it blocks, the memo -- not re-evaluation -- did it.
        self._enable(monkeypatch)
        pfb_unbound.decisionDB["cached-block.com"] = block_decision(b_eval="cached-block.com")
        qstate = make_qstate("cached-block.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(a.startswith("cached-block.com. ") for a in answers), f"expected a match in {answers!r}"

    def test_stale_generation_memo_is_recomputed_not_served(self, monkeypatch: Any) -> None:
        # issue #1074: a query thread that captured the OLD snapshot can memoize its
        # verdict AFTER rebuild_and_swap()'s decisionDB.clear(), re-inserting a verdict
        # the new generation no longer agrees with. Scenario: evil.com was blocked by
        # the old lists, the new snapshot REMOVED it (not in any live list), and the
        # old-snapshot block verdict sits in decisionDB without the live generation's
        # stamp. operate() must recompute against the live snapshot -- the query
        # resolves -- instead of re-serving the stale block.
        self._enable(monkeypatch)
        stale = pfb_unbound.Decision(
            dnsbl=_dnsbl_decision(
                is_found=True, log_type="1", b_type="DNSBL", p_type="Python", feed="F", group="G", b_eval="evil.com"
            )
        )
        pfb_unbound.decisionDB["evil.com"] = stale
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        # Before the fix this served the stale block (MODULE_FINISHED + a reply).
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        # The memo was replaced by a live-generation allow verdict, so the stale one
        # cannot be served on the next query either.
        dec = pfb_unbound.decisionDB.get("evil.com")
        assert dec is not None, f"expected not None, got {dec!r}"
        assert dec.snap_gen == pfb_unbound._snapshot.gen, (
            f"expected {pfb_unbound._snapshot.gen!r}, got {dec.snap_gen!r}"
        )
        assert dec.dnsbl.is_found is False, f"expected False, got {dec.dnsbl.is_found!r}"

    def test_stale_generation_write_cannot_extend_a_live_memo(self, monkeypatch: Any) -> None:
        # issue #1074: a later generation replaces an older resident memo without
        # inheriting its verdict.
        self._enable(monkeypatch)
        stale_gen = next(pfb_unbound._snapshot_gen)
        replacement_gen = next(pfb_unbound._snapshot_gen)
        assert 0 < stale_gen < replacement_gen, (
            f"expected 0<stale<replacement, got stale_gen={stale_gen!r}, replacement_gen={replacement_gen!r}"
        )
        stale = pfb_unbound.Decision(
            dnsbl=_dnsbl_decision(
                is_found=True, log_type="1", b_type="DNSBL", p_type="Python", feed="F", group="G", b_eval="evil.com"
            ),
            snap_gen=stale_gen,
        )
        pfb_unbound.decisionDB["evil.com"] = stale
        replacement = pfb_unbound._decision_for("evil.com", replacement_gen)
        assert replacement is not stale, f"expected not {stale!r}, got {replacement!r}"
        assert pfb_unbound.decisionDB.get("evil.com") is replacement, (
            f"expected {replacement!r}, got {pfb_unbound.decisionDB.get('evil.com')!r}"
        )
        assert replacement.snap_gen == replacement_gen, f"expected {replacement_gen!r}, got {replacement.snap_gen!r}"
        assert replacement.dnsbl is pfb_unbound.UNSET, f"expected {pfb_unbound.UNSET!r}, got {replacement.dnsbl!r}"

    def test_older_generation_straggler_neither_evicts_nor_extends(self, monkeypatch: Any) -> None:
        # issue #1074 hardening: a straggler carrying an OLDER generation gets a
        # throwaway Decision -- the newer resident entry is neither evicted (cache
        # thrash) nor extended, and the straggler's verdict is invisible to readers.
        self._enable(monkeypatch)
        older_gen = pfb_unbound._snapshot.gen
        newer_gen = next(pfb_unbound._snapshot_gen)
        resident = pfb_unbound._decision_for("evil.com", newer_gen)
        resident.dnsbl = _dnsbl_decision()  # a live not-found (allow) verdict
        straggler = pfb_unbound._decision_for("evil.com", older_gen)
        assert straggler is not resident, f"expected not {resident!r}, got {straggler!r}"
        assert straggler.snap_gen == older_gen, f"expected {older_gen!r}, got {straggler.snap_gen!r}"
        straggler.dnsbl = _dnsbl_decision(
            is_found=True, log_type="1", b_type="DNSBL", p_type="Python", feed="F", group="G", b_eval="evil.com"
        )
        stored = pfb_unbound.decisionDB.get("evil.com")
        assert stored is resident, f"expected {resident!r}, got {stored!r}"
        assert stored.dnsbl.is_found is False, f"expected False, got {stored.dnsbl.is_found!r}"

    def test_group_policy_bypass(self, monkeypatch: Any) -> None:
        self._enable(monkeypatch)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        pfb_unbound.pfb["gpListDB"] = True
        pfb_unbound.gpListDB["1.2.3.4"] = 0
        qstate = make_qstate("evil.com.", qtype=RR_A, q_ip="1.2.3.4")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    @staticmethod
    def _cname_reply(orig_qname: str = "orig.com.") -> types.SimpleNamespace:
        # A resolved answer carrying a CNAME chain: a CNAME rrset + an A rrset
        # -- the exact shape operate()'s CNAME walk reads. The
        # CNAME target string comes from convert_other(rr_data) (monkeypatched in the
        # tests to the blocked target). Mirrors a real "orig -> CNAME -> target -> A".
        cname_rrset = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="CNAME"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
        )
        a_rrset = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="A"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
        )
        return types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=2, rrsets=[a_rrset, cname_rrset]),
            qinfo=types.SimpleNamespace(qname_str=orig_qname, qname_list=orig_qname.rstrip(".").split(".")),
        )

    def test_cname_target_blocks_and_marks_original(self, monkeypatch: Any) -> None:
        # CNAME validation ON: domain A (orig.com) CNAMEs to a BLOCKED target B
        # (evil-cname.com, on the blocklist) -> A is blocked. The block is recorded
        # against the ORIGINAL name, the b_type gains the _CNAME suffix, and the reply
        # answer is built for the original name (operate() reassigns q_name =
        # q_name_original on a CNAME hit).
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

        entry = pfb_unbound.decisionDB.get("orig.com")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.b_type == "DNSBL_CNAME", f"expected 'DNSBL_CNAME', got {entry.dnsbl.b_type!r}"
        # Block is keyed on the original name after the q_name reassignment,
        # not on the CNAME target itself.
        assert not _is_block(pfb_unbound.decisionDB.get("evil-cname.com")), (
            f"expected falsy, got {_is_block(pfb_unbound.decisionDB.get('evil-cname.com'))!r}"
        )
        answers = DNSMessage.instances[-1].answer
        assert any(a.startswith("orig.com. ") for a in answers), f"expected a match in {answers!r}"

    @pytest.mark.parametrize(
        ("target", "listed", "validation", "blocked"),
        [
            ("evil-cname.com", True, True, True),
            ("fine-cname.com", False, True, False),
            ("evil-cname.com", True, False, False),
        ],
        ids=["listed-target", "target-not-listed", "validation-off"],
    )
    @pytest.mark.parametrize("qtype", [RR_A, RR_AAAA, RR_TXT])
    def test_answer_that_is_one_cname(
        self, monkeypatch: Any, qtype: int, target: str, listed: bool, validation: bool, blocked: bool
    ) -> None:
        # issue #6071: a target without a record of the asked type leaves an answer of the CNAME alone.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = validation
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        if listed:
            add_data(target, log="1", index=0)
            set_feed_group(0, "F", "G")
        cname = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="CNAME"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[_rr_dname(target)])),
        )
        reply = types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=1, rrsets=[cname], flags=0, ttl=300),
            qinfo=types.SimpleNamespace(qname_str="orig.com.", qname_list=["orig", "com"]),
        )
        qstate = make_qstate("orig.com.", qtype=qtype, q_ip="1.2.3.4", return_msg=reply)

        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)

        assert (qstate.return_msg is not reply) is blocked, f"answer replaced: {qstate.return_msg is not reply!r}"
        entry = pfb_unbound.decisionDB.get("orig.com")
        assert _is_block(entry) is blocked, f"expected block={blocked!r}, got {entry!r}"
        if blocked:
            assert entry.dnsbl.b_type == "DNSBL_CNAME", f"expected 'DNSBL_CNAME', got {entry.dnsbl.b_type!r}"

    @pytest.mark.parametrize(
        ("qname", "qtype", "whitelisted", "blocked"),
        [
            ("orig.com", 5, False, True),
            ("orig.com", RR_A, True, False),
            ("1.2.0.192.in-addr.arpa", 12, False, False),
        ],
        ids=["question-of-type-CNAME", "whitelisted-alias", "reverse-lookup"],
    )
    def test_who_is_judged_by_a_lone_cname(
        self, monkeypatch: Any, qname: str, qtype: int, whitelisted: bool, blocked: bool
    ) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        if whitelisted:
            add_white(qname)
        cname = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="CNAME"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[_rr_dname("evil-cname.com")])),
        )
        reply = types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=1, rrsets=[cname], flags=0, ttl=300),
            qinfo=types.SimpleNamespace(qname_str=f"{qname}.", qname_list=qname.split(".")),
        )
        qstate = make_qstate(f"{qname}.", qtype=qtype, q_ip="1.2.3.4", return_msg=reply)

        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)

        assert (qstate.return_msg is not reply) is blocked, f"answer replaced: {qstate.return_msg is not reply!r}"

    @pytest.mark.parametrize(
        ("qname", "qtype", "is_valrec"),
        [
            ("orig.com", 43, 0),
            ("orig.com", 48, 0),
            ("orig.com", 43, 1),
            ("1.2.0.0.2.0.c.ip6.arpa", 12, 0),
            ("duck.example", RR_TXT, 0),
            ("duck.example", 5, 0),
        ],
        ids=["DS", "DNSKEY", "validators-DS", "reverse-lookup-IPv6", "safesearch-TXT", "safesearch-CNAME"],
    )
    def test_a_lone_cname_that_is_left_alone(self, monkeypatch: Any, qname: str, qtype: int, is_valrec: int) -> None:
        # issue #6071: a validating client needs DS and DNSKEY, reverse lookups stay as they were, and a verdict on
        # another type of a SafeSearch name would end the redirect of its addresses.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        monkeypatch.setitem(pfb_unbound.pfb, "safeSearchDB", True)
        monkeypatch.setitem(pfb_unbound.safeSearchDB, "duck.example", {"A": "cname", "AAAA": "safe.duck.example"})
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        cname = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="CNAME"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[_rr_dname("evil-cname.com")])),
        )
        reply = types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=1, rrsets=[cname], flags=0, ttl=300),
            qinfo=types.SimpleNamespace(qname_str=f"{qname}.", qname_list=qname.split(".")),
        )
        client = None if is_valrec else "1.2.3.4"
        qstate = make_qstate(f"{qname}.", qtype=qtype, q_ip=client, return_msg=reply, is_valrec=is_valrec)

        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)

        assert qstate.return_msg is reply, "the answer was replaced"
        assert not _is_block(pfb_unbound.decisionDB.get(qname)), "a later question of any type would be blocked"

    @pytest.mark.parametrize(
        ("qname", "qtype"),
        [("orig.com", 43), ("orig.com", 48), ("1.2.0.0.2.0.c.ip6.arpa", 12), ("duck.example", RR_TXT)],
        ids=["DS", "DNSKEY", "reverse-lookup-IPv6", "safesearch-TXT"],
    )
    def test_a_cname_with_records_is_judged_for_every_question(self, monkeypatch: Any, qname: str, qtype: int) -> None:
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        monkeypatch.setitem(pfb_unbound.pfb, "safeSearchDB", True)
        monkeypatch.setitem(pfb_unbound.safeSearchDB, "duck.example", {"A": "cname", "AAAA": "safe.duck.example"})
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        reply = self._cname_reply(f"{qname}.")
        reply.rep.flags = 0
        qstate = make_qstate(f"{qname}.", qtype=qtype, q_ip="1.2.3.4", return_msg=reply)

        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)

        assert qstate.return_msg is not reply, "the answer was not judged"

    def test_cname_memoized_target_block_uses_original_qname(self, monkeypatch: Any) -> None:
        # Issue #3222: when the CNAME *target* is already memoized,
        # operate() used to keep q_name as the target, so A/SOA owners were
        # out-of-bailiwick. Query the target first, then the original with a
        # CNAME chain; both the A owner and a type-65 SOA owner must be orig.com.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")

        direct = make_qstate("evil-cname.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, direct, None)
        assert pfb_unbound.decisionDB.get("evil-cname.com") is not None

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        answers = DNSMessage.instances[-1].answer
        assert any(a.startswith("orig.com. ") for a in answers), f"expected orig.com owner, got {answers!r}"
        orig = pfb_unbound.decisionDB.get("orig.com")
        assert orig is not None and orig.dnsbl.is_found, f"expected orig.com memoized as block, got {orig!r}"

        https = make_qstate("orig.com.", qtype=65, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, https, None)
        soa = DNSMessage.instances[-1].authority
        assert soa and soa[0].startswith("orig.com. "), f"expected orig.com SOA owner, got {soa!r}"

    def test_cname_memoized_target_https_soa_owner_without_prior_orig_a(self, monkeypatch: Any) -> None:
        # Target memo, then orig type 65 with a CNAME chain and no intervening
        # orig A, so the elif (not orig's own memo) sets the SOA owner.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate("evil-cname.com.", qtype=RR_A), None)

        https = make_qstate("orig.com.", qtype=65, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, https, None)
        soa = DNSMessage.instances[-1].authority
        assert soa and soa[0].startswith("orig.com. "), f"expected orig.com SOA owner, got {soa!r}"

    def test_cname_memoized_target_respects_original_whitelist(self, monkeypatch: Any) -> None:
        # orig is whitelisted, target already memoized as a block.
        # evaluate_domain's is_cname whitelist set is [target, original]; the
        # hoist must not copy the target memo onto orig. orig HTTPS+CNAME and a
        # later orig A (no CNAME) both WAIT_MODULE.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("evil-cname.com", log="1", index=0)
        add_white("orig.com", wildcard=False)
        set_feed_group(0, "F", "G")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate("evil-cname.com.", qtype=RR_A), None)

        https = make_qstate("orig.com.", qtype=65, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, https, None)
        assert https.ext_state[0] == MODULE_WAIT_MODULE, (
            f"whitelisted orig HTTPS+CNAME must not block, got {https.ext_state[0]!r}"
        )

        follow = make_qstate("orig.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, follow, None)
        assert follow.ext_state[0] == MODULE_WAIT_MODULE, (
            f"follow-up orig A must not inherit the target memo, got {follow.ext_state[0]!r}"
        )
        orig = pfb_unbound.decisionDB.get("orig.com")
        blocked = orig is not None and orig.dnsbl.is_found and not orig.dnsbl.in_whitelist
        assert not blocked, f"orig.com must not be memoized as a block, got {orig!r}"

    def test_cname_target_with_long_interior_label_blocks_without_decoder_stub(self, monkeypatch: Any) -> None:
        # End-to-end proof that operate()'s CNAME walk feeds the REAL convert_other()
        # decoder -- unlike the sibling tests above, convert_other is NOT monkeypatched
        # here. A CNAME target whose interior label is long enough to break the old
        # byte-scrape (16 chars, the real-world googleadservices.com cloak shape) must
        # still resolve to the exact blocked name and block. RED today (#717): the old
        # scrape misdecodes "www.googleadservices.com" to "wwwgoogleadservices.com",
        # which misses the blocklist entry entirely, so the chain falls through to the
        # resolver instead of blocking (ext_state stays MODULE_WAIT_MODULE).
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        add_data("www.googleadservices.com", log="1", index=0)
        set_feed_group(0, "F", "G")

        cname_rrset = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="CNAME"),
            entry=types.SimpleNamespace(
                data=types.SimpleNamespace(count=1, rr_data=[_rr_dname("www.googleadservices.com")])
            ),
        )
        a_rrset = types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str="A"),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
        )
        return_msg = types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=2, rrsets=[a_rrset, cname_rrset]),
            qinfo=types.SimpleNamespace(qname_str="orig.com.", qname_list="orig.com".split(".")),
        )

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=return_msg)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        entry = pfb_unbound.decisionDB.get("orig.com")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.b_type == "DNSBL_CNAME", f"expected 'DNSBL_CNAME', got {entry.dnsbl.b_type!r}"

    def test_cname_disabled_original_not_blocked(self, monkeypatch: Any) -> None:
        # CNAME validation OFF (the default): the SAME setup -- A (orig.com) CNAMEs to
        # the BLOCKED target B (evil-cname.com, still on the blocklist) -- but the
        # chain is NOT walked, so only A itself is validated, and A is not listed ->
        # A is NOT blocked. convert_other is monkeypatched to the blocked target, so
        # the ONLY reason A survives is python_cname=False (if the walk ran it WOULD
        # block). This is the with/without pair for test_cname_target_blocks_*.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = False
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        add_data("evil-cname.com", log="1", index=0)  # B is on the blocklist
        set_feed_group(0, "F", "G")

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        # Not blocked -> passes through to the resolver (no block return_msg set).
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert not _is_block(pfb_unbound.decisionDB.get("orig.com")), (
            f"expected falsy, got {_is_block(pfb_unbound.decisionDB.get('orig.com'))!r}"
        )

    def test_cname_target_blocked_when_queried_directly(self, monkeypatch: Any) -> None:
        # The ERRATA invariant: B (the CNAME target) is genuinely on the blocklist in
        # BOTH scenarios. A DIRECT query for B is blocked regardless of python_cname --
        # the with/without difference is ONLY whether A (which CNAMEs to B) is blocked.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = False  # irrelevant for a direct (non-CNAME) query
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        qstate = make_qstate("evil-cname.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )  # B is blocked
        assert _is_block(pfb_unbound.decisionDB.get("evil-cname.com")), (
            f"expected truthy, got {_is_block(pfb_unbound.decisionDB.get('evil-cname.com'))!r}"
        )

    def test_cname_target_allowed_by_its_own_tld(self, monkeypatch: Any) -> None:
        # #706 red->green: operate() must derive the TLD-Allow tld from the CNAME TARGET
        # being evaluated (a name STRING) using its REAL TLD -- the last label -- not its
        # second-level label. TLD-Allow lists "com" and "net"; the original (orig.com,
        # TLD "com") passes, and its CNAME target (good.net, TLD "net") is ALSO allowed,
        # so the chain must NOT block. With the pre-fix bug get_tld_from_name("good.net")
        # returned the SLD "good", which is not in the allow-list, so the target was
        # falsely blocked. So this asserts the target RESOLVES: red pre-fix (blocked),
        # green post-fix (allowed).
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        pfb_unbound.pfb["tld_allow"] = True
        pfb_unbound.pfb["tld_allow_list"] = ["com", "net"]
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "good.net")
        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        # Neither the original nor its target is blocked -> passes to the resolver.
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert not _is_block(pfb_unbound.decisionDB.get("orig.com")), (
            f"expected falsy, got {_is_block(pfb_unbound.decisionDB.get('orig.com'))!r}"
        )

    def test_cname_target_blocked_by_its_own_tld(self, monkeypatch: Any) -> None:
        # The paired block branch: TLD-Allow lists ONLY "com", so the original (orig.com)
        # passes but its CNAME target (good.net, TLD "net") is NOT allowed -> the chain
        # blocks, keyed on the original, via the target's own TLD. Together with the test
        # above this proves the TLD-Allow check on the target is real and branches on the
        # target's TLD, not an always-pass or a check against the original.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        pfb_unbound.pfb["tld_allow"] = True
        pfb_unbound.pfb["tld_allow_list"] = ["com"]
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "good.net")
        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )  # blocked via the TARGET's TLD
        entry = pfb_unbound.decisionDB.get("orig.com")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.group == "DNSBL_TLD_Allow", f"expected 'DNSBL_TLD_Allow', got {entry.dnsbl.group!r}"

    def test_cname_repeat_short_circuits_without_chain(self, monkeypatch: Any) -> None:
        # The unified-cache CNAME fix: a CNAME-blocked name is keyed on the ORIGINAL in
        # decisionDB, so a later query short-circuits to a block WITHOUT a resolved chain
        # -- no re-resolution, no re-evaluation of the target. Pre-refactor the original
        # sat in excludeDB and could only re-block by re-resolving and re-walking.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "evil-cname.com")
        add_data("evil-cname.com", log="1", index=0)
        set_feed_group(0, "F", "G")

        # First query carries the resolved CNAME chain -> blocks and memoizes orig.
        q1 = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, q1, None)
        assert q1.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {q1.ext_state[0]!r}"
        assert _is_block(pfb_unbound.decisionDB.get("orig.com")), (
            f"expected truthy, got {_is_block(pfb_unbound.decisionDB.get('orig.com'))!r}"
        )

        # Second query has NO resolved chain -- it still blocks, purely from
        # decisionDB[orig], with the answer built for the original name.
        q2 = make_qstate("orig.com.", qtype=RR_A, return_msg=None)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, q2, None)
        assert q2.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {q2.ext_state[0]!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(a.startswith("orig.com. ") for a in answers), f"expected a match in {answers!r}"

    def test_block_sets_return_msg_exactly_once(self, monkeypatch: Any) -> None:
        # The DNSBL block path previously called msg.set_return_msg(qstate)
        # twice (standalone + inside the guard); it must run exactly once.
        self._enable(monkeypatch)
        calls = {"n": 0}
        orig = DNSMessage.set_return_msg

        def counting(self: Any, qstate: Any) -> bool:
            calls["n"] += 1
            return orig(self, qstate)

        monkeypatch.setattr(DNSMessage, "set_return_msg", counting)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert calls["n"] == 1, f"expected 1, got {calls['n']!r}"
        # The synthesized DNSBL block reply is unsigned; it must be stamped
        # non-bogus or the validator SERVFAILs it (issue #149 class).
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"

    def test_cname_unknown_sentinel_is_never_evaluated(self, monkeypatch: Any) -> None:
        # #714 FIX #3: convert_other() returns the is_unknown() decode-failure sentinel
        # "Unknown" (capital U) for a CNAME target it can't parse. The guard filtering it
        # out must compare BEFORE lowering -- lowering first turns "Unknown" into
        # "unknown", which never equals "Unknown", so the (pre-fix) guard was a no-op and
        # the bogus "unknown" string was appended to `validate` and DNSBL-evaluated.
        #
        # Prove it by putting "unknown" itself on the blocklist: pre-fix, the leaked
        # sentinel is evaluated, matches, and blocks the ORIGINAL query (chained through
        # decisionDB.get(q_name_original) reassignment); post-fix, the sentinel is
        # dropped before ever reaching the evaluated `validate` list, so the query
        # resolves clean and "unknown" is never memoized as a decided name.
        self._enable(monkeypatch)
        pfb_unbound.pfb["python_cname"] = True
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "Unknown")
        add_data("unknown", log="1", index=0)
        set_feed_group(0, "F", "G")

        qstate = make_qstate("orig.com.", qtype=RR_A, return_msg=self._cname_reply("orig.com."))
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )  # resolves clean, not blocked
        assert not _is_block(pfb_unbound.decisionDB.get("orig.com")), (
            f"expected falsy, got {_is_block(pfb_unbound.decisionDB.get('orig.com'))!r}"
        )
        # The sentinel itself must never be memoized as an evaluated decision.
        assert pfb_unbound.decisionDB.get("unknown") is None, (
            f"expected None, got {pfb_unbound.decisionDB.get('unknown')!r}"
        )


class TestInitInARootOwnedLogFolder:
    """The log folder is root's: the module owns only dnsbl.log, dns_reply.log and py_error.log,
    and can rename, remove or create nothing in the folder. Its start must neither try (a rename
    of unified.log, which root writes, moved the report history aside on every start) nor fail
    when the folder refuses it."""

    LOG_DIR = "/var/log/pfblockerng/"

    @contextlib.contextmanager
    def _booted(self, tmp_path: Any, monkeypatch: Any, unwritable: set[str]) -> Iterator[dict[str, Any]]:
        import io
        import logging
        import os

        (tmp_path / "pfb_unbound.ini").write_text("[MAIN]\npython_enable = true\n")
        (tmp_path / "pfb_py_sources.json").write_text(json.dumps({"version": 1, "config": {}, "feeds": []}))
        monkeypatch.chdir(tmp_path)
        unbound_stderr = io.StringIO()  # where Unbound sends the module's stderr
        monkeypatch.setattr(sys, "stderr", unbound_stderr)  # init_standard() may replace it
        # As under Unbound: no logging handler until the module installs its own (the test
        # runner's capture handlers would hide a start that depends on one).
        monkeypatch.setattr(logging.root, "handlers", [])
        for key in ("mod_maxminddb_e", "mod_threading_e", "mod_sqlite3_e"):
            pfb_unbound.pfb[key] = "stub"
        pfb_unbound.pfb["mod_sqlite3"] = False
        pfb_unbound.pfb["mod_threading"] = False

        calls: dict[str, Any] = {"rename": [], "remove": [], "stderr": unbound_stderr}
        real_isfile, real_access, real_rename, real_remove = os.path.isfile, os.access, os.rename, os.remove
        real_basic = logging.basicConfig

        def in_folder(path: Any) -> bool:
            return str(path).startswith(self.LOG_DIR)

        def denied(op: str, path: Any) -> None:
            calls[op].append(str(path))
            raise PermissionError(13, "Permission denied", str(path))

        def basic_config(**kwargs: Any) -> None:
            filename = str(kwargs.get("filename", ""))
            if in_folder(filename) and filename.rsplit("/", 1)[1] in unwritable:
                raise PermissionError(13, "Permission denied", filename)
            if in_folder(filename):  # a writable log: open a stand-in for it
                kwargs["filename"] = str(tmp_path / filename.rsplit("/", 1)[1])
            real_basic(**kwargs)

        monkeypatch.setattr(os.path, "isfile", lambda p: True if in_folder(p) else real_isfile(p))
        monkeypatch.setattr(
            os,
            "access",
            lambda p, m, **kw: (
                (str(p).rsplit("/", 1)[1] not in unwritable) if in_folder(p) else real_access(p, m, **kw)
            ),
        )
        monkeypatch.setattr(
            os, "rename", lambda a, b, **kw: denied("rename", a) if in_folder(a) else real_rename(a, b, **kw)
        )
        monkeypatch.setattr(os, "remove", lambda p, **kw: denied("remove", p) if in_folder(p) else real_remove(p, **kw))
        monkeypatch.setattr(logging, "basicConfig", basic_config)
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True, "the module must start"
            yield calls
        finally:
            pfb_unbound.deinit(0)

    def test_a_root_owned_unified_log_is_left_alone(self, tmp_path: Any, monkeypatch: Any) -> None:
        with self._booted(tmp_path, monkeypatch, {"unified.log"}) as calls:
            assert calls["rename"] == [], f"unified.log is root's and must not be moved aside, got {calls!r}"

    def test_an_unwritable_dns_log_does_not_stop_the_start(self, tmp_path: Any, monkeypatch: Any) -> None:
        with self._booted(tmp_path, monkeypatch, {"dnsbl.log", "dns_reply.log"}) as calls:
            assert calls["rename"] == [], f"nothing can be renamed in a root-owned folder, got {calls!r}"
            said = (tmp_path / "py_error.log").read_text()  # the module's own log: a stand-in for py_error.log
            for name in ("dnsbl.log", "dns_reply.log"):
                assert f"Cannot write /var/log/pfblockerng/{name}" in said, (
                    f"the start must say that {name} cannot be written, got {said[:300]!r}"
                )

    def test_a_py_error_log_that_cannot_be_opened_does_not_stop_the_start(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        with self._booted(tmp_path, monkeypatch, {"py_error.log"}) as calls:
            assert calls["remove"] == [], f"nothing can be removed in a root-owned folder, got {calls!r}"
            said = calls["stderr"].getvalue()
            assert "Cannot write /var/log/pfblockerng/py_error.log" in said, (
                f"the start must say, in Unbound's own log, that py_error.log cannot be written, got {said[:300]!r}"
            )


class TestGroupPolicyBypassCidr:
    """issue #3508: the Group Policy bypass list accepts IPv4/IPv6 CIDR entries as well as
    bare IPs. Every verdict is observed through operate() on a name that IS on the
    blocklist: a bypassed client resolves (MODULE_WAIT_MODULE), any other client is
    blocked (MODULE_FINISHED). Row-level cases drive the ini loader with a parsed
    ConfigParser; the file boundary (CRLF, reload, zone ids) drives init_standard()."""

    @staticmethod
    def _config(*rows: str) -> ConfigParser:
        # The default interpolation, which _load_ini_config() has off: the loader copes with both.
        config = ConfigParser()
        config.read_string("[GP_Bypass_List]\n" + "".join(f"{i} = {row}\n" for i, row in enumerate(rows)))
        return config

    def _load(self, *rows: str) -> None:
        pfb_unbound._load_gp_bypass_list(self._config(*rows))

    @staticmethod
    def _verdict(monkeypatch: Any, q_ip: str | None) -> str:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("evil.com.", qtype=RR_A, q_ip=q_ip)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        state = qstate.ext_state[0]
        assert state in (MODULE_FINISHED, MODULE_WAIT_MODULE), (
            f"client {q_ip!r}: expected {MODULE_FINISHED!r} or {MODULE_WAIT_MODULE!r}, got {state!r}"
        )
        return "blocked" if state == MODULE_FINISHED else "bypassed"

    def _assert_verdict(self, monkeypatch: Any, q_ip: str | None, expected: str) -> None:
        got = self._verdict(monkeypatch, q_ip)
        assert got == expected, f"client {q_ip!r}: expected {expected!r}, got {got!r}"

    @contextlib.contextmanager
    def _booted_from_ini(self, tmp_path: Any, monkeypatch: Any, rows: list[str], newline: str = "\n") -> Iterator[None]:
        lines = ["[MAIN]", "python_enable = true", "", "[GP_Bypass_List]"]
        lines += [f"{i} = {row}" for i, row in enumerate(rows)]
        (tmp_path / "pfb_unbound.ini").write_bytes((newline.join(lines) + newline).encode("utf-8"))
        (tmp_path / "pfb_py_sources.json").write_text(json.dumps({"version": 1, "config": {}, "feeds": []}))
        monkeypatch.chdir(tmp_path)
        # init_standard() replaces sys.stderr; register monkeypatch's auto-restore.
        monkeypatch.setattr(sys, "stderr", sys.stderr)
        for key in ("mod_maxminddb_e", "mod_threading_e", "mod_sqlite3_e"):
            pfb_unbound.pfb[key] = "stub"
        pfb_unbound.pfb["mod_sqlite3"] = False
        pfb_unbound.pfb["mod_threading"] = False
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True
            yield
        finally:
            pfb_unbound.deinit(0)

    def test_group_policy_ipv4_cidr_bypasses_members_and_blocks_others(self, monkeypatch: Any) -> None:
        self._load("10.0.0.0/24")
        for outsider in ("9.255.255.255", "10.0.1.0", "10.0.255.1"):
            self._assert_verdict(monkeypatch, outsider, "blocked")
        for member in ("10.0.0.0", "10.0.0.77", "10.0.0.255"):
            self._assert_verdict(monkeypatch, member, "bypassed")

    def test_group_policy_ipv6_cidr_bypasses_members_and_blocks_others(self, monkeypatch: Any) -> None:
        self._load("2001:db8:1::/64")
        for outsider in ("2001:db8:2::1", "2001:db8:1:1::1", "2001:db9:1::1"):
            self._assert_verdict(monkeypatch, outsider, "blocked")
        for member in ("2001:db8:1::", "2001:db8:1::abcd", "2001:db8:1:0:ffff:ffff:ffff:ffff"):
            self._assert_verdict(monkeypatch, member, "bypassed")

    @pytest.mark.parametrize(
        ("row", "client"),
        [
            ("1.2.3.4", "1.2.3.4"),
            ("1.2.3.4/32", "1.2.3.4"),
            ("2001:db8::1/128", "2001:db8::1"),
            ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
        ],
    )
    def test_group_policy_single_host_entry_matches_that_ip_only_and_stays_removable(
        self, monkeypatch: Any, row: str, client: str
    ) -> None:
        self._load(row)
        self._assert_verdict(monkeypatch, "192.0.2.200", "blocked")
        self._assert_verdict(monkeypatch, client, "bypassed")

        applied, _ = pfb_unbound.pfb_apply_control_command(["python_control", "removebypass", client.replace(".", "-")])

        assert applied is True, f"expected True, got {applied!r}"
        self._assert_verdict(monkeypatch, client, "blocked")

    @pytest.mark.parametrize("q_ip", [None, "not-an-address"])
    def test_group_policy_client_without_a_usable_address_is_never_bypassed(
        self, monkeypatch: Any, q_ip: str | None
    ) -> None:
        # The widest possible networks: only the address guard keeps the verdict "blocked".
        self._load("0.0.0.0/0", "::/0")
        self._assert_verdict(monkeypatch, q_ip, "blocked")

    @pytest.mark.parametrize(
        ("row", "member", "other_family"),
        [("0.0.0.0/0", "203.0.113.9", "2001:db8::1"), ("::/0", "2001:db8::1", "203.0.113.9")],
    )
    def test_group_policy_catch_all_prefix_bypasses_its_own_family_only(
        self, monkeypatch: Any, row: str, member: str, other_family: str
    ) -> None:
        self._load(row)
        self._assert_verdict(monkeypatch, other_family, "blocked")
        self._assert_verdict(monkeypatch, member, "bypassed")

    def test_group_policy_cidr_with_host_bits_set_is_accepted_as_its_network(self, monkeypatch: Any) -> None:
        self._load("10.0.0.1/24")
        self._assert_verdict(monkeypatch, "10.0.1.1", "blocked")
        self._assert_verdict(monkeypatch, "10.0.0.77", "bypassed")

    @pytest.mark.parametrize(("qname", "row"), [("evil.com.", "10.0.0.0/24"), ("good.com.", "10.0.0.77")])
    def test_group_policy_bypassed_answer_is_never_stored_in_the_shared_cache(
        self, monkeypatch: Any, qname: str, row: str
    ) -> None:
        # Unbound serves cache hits before operate() runs, so a bypassed answer stored in
        # the shared cache reaches every other client. A name that is not listed is kept
        # out too: a block found later on its CNAME chain comes after the iterator stored it.
        self._load(row)
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate(qname, qtype=RR_A, q_ip="10.0.0.77")
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"

        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("qtype", [10, 257, 43])
    def test_group_policy_bypassed_client_resolves_any_type_without_caching(self, monkeypatch: Any, qtype: int) -> None:
        # The bypass and its cache rule hold for every record type; other clients are blocked.
        self._load("10.0.0.0/24")
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_zone("evil.com")
        set_feed_group(0, "TestFeed", "TestGroup")

        bypassed = make_qstate("evil.com.", qtype=qtype, q_ip="10.0.0.77")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, bypassed, None)
        other = make_qstate("evil.com.", qtype=qtype, q_ip="10.0.1.1")
        pfb_unbound.operate(0, MODULE_EVENT_NEW, other, None)

        assert bypassed.ext_state[0] == MODULE_WAIT_MODULE, (
            f"bypassed: expected {MODULE_WAIT_MODULE!r}, got {bypassed.ext_state[0]!r}"
        )
        assert bypassed.no_cache_store == 1, f"bypassed: expected 1, got {bypassed.no_cache_store!r}"
        assert other.ext_state[0] == MODULE_FINISHED, f"other: expected {MODULE_FINISHED!r}, got {other.ext_state[0]!r}"

    @pytest.mark.parametrize(
        ("clients", "verdict"),
        [
            (["10.0.0.77"], "kept"),
            (["10.0.0.77", "10.0.0.5"], "kept"),
            (["10.0.0.77", "10.0.0.77"], "kept"),
            (["10.0.0.77", "10.0.0.77", "10.0.1.1"], "blocked"),
            (["10.0.1.1", "10.0.0.77"], "blocked"),
            (["10.0.0.77", "10.0.1.1"], "blocked"),
            (["10.0.0.77", None, "10.0.1.1"], "blocked"),
            ([None, "10.0.0.77"], "blocked"),
            (["10.0.0.77", ""], "blocked"),
            ([None], "blocked"),
        ],
        ids=[
            "one",
            "all",
            "same-ip-twice",
            "dup-then-filtered",
            "head-filtered",
            "tail-filtered",
            "gap",
            "head-fails-closed",
            "tail-empty-addr",
            "no-address",
        ],
    )
    def test_group_policy_covers_a_shared_query_only_when_it_covers_every_client(
        self, monkeypatch: Any, clients: list[str | None], verdict: str
    ) -> None:
        """Issue #6074: Unbound joins equal queries; every client must be bypassed, and a client whose
        address cannot be read is treated as filtered (fail closed)."""
        self._load("10.0.0.0/24")
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        answer = types.SimpleNamespace(rep=types.SimpleNamespace(an_numrrsets=1, rrsets=[], security=0, flags=0))
        qstate = make_qstate("evil.com.", qtype=RR_A, return_msg=answer)
        node = None
        for client in reversed(clients):
            reply = None if client is None else types.SimpleNamespace(addr=client)
            node = types.SimpleNamespace(query_reply=reply, next=node)
        qstate.mesh_info.reply_list = node
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert ("kept" if qstate.return_msg is answer else "blocked") == verdict

    BYPASSED, FILTERED = "10.0.0.77", "10.0.0.78"

    def _dns64_ask(self, monkeypatch: Any, dns64: bool = True) -> Callable[..., str]:
        """operate() on a listed name for (event, qtype, client). DNS64 asks for A below this module: that query comes
        only with its answer and without a client."""
        monkeypatch.setitem(pfb_unbound.pfb, "dns64", dns64)
        monkeypatch.setattr(pfb_unbound, "_dns64_aaaa", {}, raising=False)
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        self._load(self.BYPASSED)
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        for name in ("evil.com", "evil2.com"):
            add_data(name, log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")

        last: dict[str, Any] = {}

        def ask(
            event: int,
            qtype: int,
            client: str | None,
            name: str = "evil.com.",
            *,
            reply_list: Any = "default",
            rrset_ttl: int | None = None,
            rrsets_ttl: tuple[int, ...] | None = None,
        ) -> str:
            ttls = rrsets_ttl if rrsets_ttl is not None else ((rrset_ttl,) if rrset_ttl is not None else ())
            rrsets = [
                types.SimpleNamespace(entry=types.SimpleNamespace(data=types.SimpleNamespace(ttl=t))) for t in ttls
            ]
            rep = types.SimpleNamespace(
                an_numrrsets=len(rrsets), rrsets=rrsets, security=0, flags=0, ttl=ttls[0] if ttls else None
            )
            answer = types.SimpleNamespace(rep=rep)
            qstate = make_qstate(name, qtype=qtype, q_ip=client, return_msg=answer)
            if reply_list != "default":
                qstate.mesh_info.reply_list = reply_list
            pfb_unbound.operate(0, event, qstate, None)
            last["qstate"], last["kept"] = qstate, qstate.return_msg is answer
            if not last["kept"]:
                return "blocked"
            assert qstate.no_cache_store == 1, "the cache is shared by every client"
            return "kept"

        ask.last = last  # type: ignore[attr-defined]
        return ask

    @staticmethod
    def _node(*addrs: str | None) -> Any:
        node = None
        for addr in reversed(addrs):
            reply = None if addr is None else types.SimpleNamespace(addr=addr)
            node = types.SimpleNamespace(query_reply=reply, next=node)
        return node

    def test_dns64s_own_answer_is_kept_only_while_a_bypassed_client_waits_for_it(self, monkeypatch: Any) -> None:
        """Issue #6070."""
        ask = self._dns64_ask(monkeypatch)
        new, done = MODULE_EVENT_NEW, MODULE_EVENT_MODDONE
        assert ask(done, RR_A, None) == "blocked", "nobody waits"
        assert ask(new, RR_AAAA, self.BYPASSED) == "kept"
        assert ask(done, RR_A, None) == "kept"
        assert ask(done, RR_A, self.FILTERED) == "blocked", "a filtered client joined it"
        # the entry for evil.com is still open here (only a MODDONE AAAA removes it); these pin the A clause:
        assert ask(done, 257, None) == "blocked", "only an A answer passes, not another type"
        assert ask(new, RR_A, None) == "blocked", "only a MODDONE answer passes, not a NEW event"
        assert ask(done, RR_A, None, "evil2.com.") == "blocked", "only the name that is waited on"
        assert ask(done, RR_A, None) == "kept", "the A answer, entry still open"
        assert ask(done, RR_AAAA, None) == "blocked", "a MODDONE AAAA is judged and removes the entry"
        assert ask(done, RR_A, None) == "blocked", "the entry is gone"
        assert ask(new, RR_AAAA, self.BYPASSED) == "kept"
        assert ask(done, RR_AAAA, self.BYPASSED) == "kept", "the bypassed client's own answer"
        assert ask(done, RR_A, None) == "blocked", "answered and removed"

    @pytest.mark.parametrize(
        ("dns64", "qtype", "client"),
        [(True, 28, "10.0.0.78"), (True, 1, "10.0.0.77"), (False, 28, "10.0.0.77")],
        ids=["filtered-client", "a-query", "no-dns64"],
    )
    def test_no_other_query_keeps_an_answer_without_a_client(
        self, monkeypatch: Any, dns64: bool, qtype: int, client: str
    ) -> None:
        ask = self._dns64_ask(monkeypatch, dns64)
        ask(MODULE_EVENT_NEW, qtype, client)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None) == "blocked"

    def test_a_bypassed_query_that_never_ends_keeps_no_answer_for_long(self, monkeypatch: Any) -> None:
        # Unbound can drop a query without another event.
        ask = self._dns64_ask(monkeypatch)
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        now = pfb_unbound.time.monotonic()
        monkeypatch.setattr(pfb_unbound.time, "monotonic", lambda: now + 120)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None) == "blocked"

    def test_the_names_bypassed_clients_wait_for_are_bounded(self, monkeypatch: Any) -> None:
        ask = self._dns64_ask(monkeypatch)
        now = pfb_unbound.time.monotonic()
        clock = [now]
        monkeypatch.setattr(pfb_unbound.time, "monotonic", lambda: clock[0])
        for i in range(1500):  # queries that never end
            ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED, f"host{i}.net.")
        assert len(pfb_unbound._dns64_aaaa) <= 1000
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None) == "blocked", "no room: the safe answer"
        clock[0] = now + 120
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None) == "kept", "room again once they are stale"

    def test_a_clientless_a_answer_dns64_would_cache_is_given_a_zero_cache_ttl(self, monkeypatch: Any) -> None:
        """Issue #6070: DNS64 maps and caches the A answer of its own subquery as an AAAA. A zero cache TTL keeps it
        from other clients, whether it is let through for a bypassed client or blocked."""
        ask = self._dns64_ask(monkeypatch)
        # let through: a bypassed client waits, the clientless A keeps its real answer -- which must not be cached
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None, rrset_ttl=300) == "kept"
        rep = ask.last["qstate"].return_msg.rep  # type: ignore[attr-defined]
        assert rep.ttl == 0 and rep.rrsets[0].entry.data.ttl == 0, "the kept answer was left cacheable"
        # blocked, with a filtered client on the joined query: the synthesized block must not be cached either
        assert ask(MODULE_EVENT_MODDONE, RR_A, self.FILTERED, rrset_ttl=300) == "blocked"
        assert ask.last["qstate"].return_msg.rep.ttl == 0, "the block was left cacheable"  # type: ignore[attr-defined]
        # a bypassed client's own A answer (a real client, not the clientless subquery) is kept but, under DNS64,
        # must not be left for its mapped AAAA to be cached and read by a filtered client (issue #3508)
        assert ask(MODULE_EVENT_MODDONE, RR_A, self.BYPASSED, rrsets_ttl=(300, 300)) == "kept"
        rep = ask.last["qstate"].return_msg.rep  # type: ignore[attr-defined]
        assert rep.ttl == 0 and [r.entry.data.ttl for r in rep.rrsets] == [0, 0], "every record stayed cacheable"

    def test_a_client_whose_address_cannot_be_read_is_not_taken_for_the_clientless_subquery(
        self, monkeypatch: Any
    ) -> None:
        """Issue #6070 (F2): only a query with no client at all is DNS64's own; a client with an unreadable address is
        a real, filtered client."""
        ask = self._dns64_ask(monkeypatch)
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        assert ask(MODULE_EVENT_MODDONE, RR_A, None, reply_list=self._node("")) == "blocked", "an empty address"
        assert ask(MODULE_EVENT_MODDONE, RR_A, None, reply_list=self._node(None)) == "blocked", "no query_reply"

        class _Raises:
            next = None

            @property
            def query_reply(self) -> Any:
                raise RuntimeError("unreadable mesh node")

        assert ask(MODULE_EVENT_MODDONE, RR_A, None, reply_list=_Raises()) == "blocked", "a node that cannot be read"
        assert ask(MODULE_EVENT_MODDONE, RR_A, None, reply_list=None) == "kept", "the real clientless subquery"

    def test_removing_a_bypass_drops_what_its_client_was_waiting_for(self, monkeypatch: Any) -> None:
        """Issue #6070 (F5): a bypass that is taken away must not keep letting the clientless A through."""
        ask = self._dns64_ask(monkeypatch)
        ask(MODULE_EVENT_NEW, RR_AAAA, self.BYPASSED)
        applied, _ = pfb_unbound.pfb_apply_control_command(
            ["python_control", "removebypass", self.BYPASSED.replace(".", "-")]
        )
        assert applied
        assert ask(MODULE_EVENT_MODDONE, RR_A, None) == "blocked"

    def test_the_waited_on_names_are_cleared_by_lifecycle_events(self, monkeypatch: Any) -> None:
        """Issue #6070: a dropped bypass or a module restart must not keep letting the clientless A through."""
        ask = self._dns64_ask(monkeypatch)
        # MODULE_EVENT_PASS opens an entry too, not only NEW
        assert ask(MODULE_EVENT_PASS, RR_AAAA, self.BYPASSED) == "kept"
        assert pfb_unbound._dns64_aaaa, "a PASS event did not record the waited-on name"
        pfb_unbound._gp_bypass_release(object(), "unused")
        assert not pfb_unbound._dns64_aaaa, "a timed bypass release left the name"
        pfb_unbound._dns64_aaaa["x.net"] = pfb_unbound.time.monotonic() + 30
        pfb_unbound.deinit(0)
        assert not pfb_unbound._dns64_aaaa, "deinit left the name"

    def test_uncaching_an_answer_that_never_came_does_not_raise(self) -> None:
        pfb_unbound._dns64_uncache(types.SimpleNamespace(return_msg=None))
        pfb_unbound._dns64_uncache(types.SimpleNamespace())

    @pytest.mark.parametrize("client", [None, "10.0.0.78"], ids=["clientless", "filtered"])
    def test_an_nxdomain_block_of_a_dns64_a_query_is_not_left_cacheable(
        self, monkeypatch: Any, client: str | None
    ) -> None:
        """Issue #6070: a feed that blocks with NXDOMAIN keeps qstate.return_msg (it only sets the rcode); under DNS64
        its real A answer must still be given a zero cache TTL, like every other blocked A."""
        monkeypatch.setitem(pfb_unbound.pfb, "dns64", True)
        monkeypatch.setattr(pfb_unbound, "_dns64_aaaa", {}, raising=False)  # not waited on: this A is judged, not kept
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "get_details_dnsbl", lambda *a, **k: None)
        self._load("10.0.0.77")
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        add_data("nxd.com", log="3", index=0)  # NXDOMAIN block shape
        set_feed_group(0, "TestFeed", "TestGroup")
        rr = types.SimpleNamespace(entry=types.SimpleNamespace(data=types.SimpleNamespace(ttl=300)))
        rep = types.SimpleNamespace(an_numrrsets=1, rrsets=[rr], security=0, flags=0, ttl=300)
        qstate = make_qstate("nxd.com.", qtype=RR_A, q_ip=client, return_msg=types.SimpleNamespace(rep=rep))
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert qstate.return_rcode == RCODE_NXDOMAIN, "not the NXDOMAIN block"
        assert rep.ttl == 0 and rep.rrsets[0].entry.data.ttl == 0, "the real A was left cacheable for DNS64 to map"

    @pytest.mark.parametrize(
        ("modules", "expected"),
        [
            ("python dns64 validator iterator", True),
            ("python respip dns64 iterator", True),
            ("python validator iterator", False),
            ("dns64 validator python iterator", False),
            ("dns64 python iterator", False),
            (None, False),
        ],
    )
    def test_dns64_counts_only_below_this_module(
        self, tmp_path: Any, monkeypatch: Any, modules: str | None, expected: bool
    ) -> None:
        # Above it, the mapped answer never comes back here to be judged.
        env = types.SimpleNamespace(cfg=types.SimpleNamespace(**({} if modules is None else {"module_conf": modules})))
        monkeypatch.setattr(unboundmodule, "module_env", lambda: env)
        pfb_unbound._dns64_aaaa["stale.net"] = pfb_unbound.time.monotonic() + 30
        with self._booted_from_ini(tmp_path, monkeypatch, [self.BYPASSED]):
            assert pfb_unbound.pfb.get("dns64", False) is expected
            assert "stale.net" not in pfb_unbound._dns64_aaaa, "a fresh load did not clear the waited-on names"

    def test_group_policy_client_outside_the_bypass_list_stays_cacheable(self) -> None:
        # Only bypassed answers are kept out of the cache: a configured list must not turn
        # caching off for every other client.
        self._load("10.0.0.0/24")
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        add_data("evil.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")
        qstate = make_qstate("good.com.", qtype=RR_A, q_ip="10.0.1.1")

        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 0, f"expected 0, got {qstate.no_cache_store!r}"

    def test_group_policy_runtime_removebypass_does_not_carve_a_hole_in_a_configured_cidr(
        self, monkeypatch: Any
    ) -> None:
        # removebypass edits exact-IP entries only; the configured CIDR keeps covering the IP.
        self._load("10.0.0.0/24")
        self._assert_verdict(monkeypatch, "10.0.0.77", "bypassed")

        applied, msg = pfb_unbound.pfb_apply_control_command(["python_control", "removebypass", "10-0-0-77"])

        assert applied is True, f"expected True, got {applied!r}"
        assert "not in Group Policy" in msg, f"expected 'not in Group Policy' in {msg!r}"
        self._assert_verdict(monkeypatch, "10.0.0.77", "bypassed")

    @pytest.mark.parametrize(
        ("row", "probe"),
        [
            ("", "203.0.113.50"),
            ("   ", "203.0.113.50"),
            ("# comment", "203.0.113.50"),
            ("10.0.0.0/33", "10.0.0.5"),
            ("2001:db8:9::/129", "2001:db8:9::1"),
            ("xn--abc", "203.0.113.50"),
            ("example.com", "203.0.113.50"),
            ("10.0.0.0/", "10.0.0.5"),
            ("/24", "203.0.113.50"),
            ("10.0.0.0/-1", "10.0.0.5"),
            ("10.0.0.0/24 extra", "10.0.0.5"),
        ],
    )
    def test_group_policy_unparseable_row_is_skipped_reported_and_never_widens(
        self, monkeypatch: Any, capsys: Any, row: str, probe: str
    ) -> None:
        self._load("192.0.2.0/24", row, "2001:db8:5::/48")

        err = capsys.readouterr().err
        assert "Failed to parse: GP_Bypass_List: row:1" in err, f"expected the row-1 parse failure in {err!r}"
        self._assert_verdict(monkeypatch, probe, "blocked")
        # The rows around the bad one still loaded: one bad row never aborts the load.
        self._assert_verdict(monkeypatch, "192.0.2.9", "bypassed")
        self._assert_verdict(monkeypatch, "2001:db8:5::1", "bypassed")

    def test_group_policy_unparseable_first_row_does_not_abort_the_load(self, monkeypatch: Any, capsys: Any) -> None:
        self._load("example.com", "192.0.2.0/24", "2001:db8:5::/48")

        err = capsys.readouterr().err
        assert "Failed to parse: GP_Bypass_List: row:0" in err, f"expected the row-0 parse failure in {err!r}"
        self._assert_verdict(monkeypatch, "192.0.2.9", "bypassed")
        self._assert_verdict(monkeypatch, "2001:db8:5::1", "bypassed")

    def test_group_policy_gate_stays_off_when_no_row_parses(self) -> None:
        self._load("example.com")
        assert pfb_unbound.pfb["gpListDB"] is False, f"expected False, got {pfb_unbound.pfb['gpListDB']!r}"

    def test_group_policy_cidr_survives_the_real_ini_boot_with_crlf_line_endings(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        with self._booted_from_ini(tmp_path, monkeypatch, ["10.0.0.0/24", "2001:db8:1::/64", "192.0.2.7"], "\r\n"):
            self._assert_verdict(monkeypatch, "10.0.1.1", "blocked")
            for member in ("10.0.0.77", "2001:db8:1::abcd", "192.0.2.7"):
                self._assert_verdict(monkeypatch, member, "bypassed")

    def test_group_policy_zone_id_row_loads_and_matches_its_zoned_client(self, tmp_path: Any, monkeypatch: Any) -> None:
        # '%em0' read as a '%' interpolation raised out of init_standard() on the PHP-accepted
        # link-local form. Unbound reports a link-local client with its zone ('fe80::1%em0').
        with self._booted_from_ini(tmp_path, monkeypatch, ["fe80::1%em0", "10.0.0.0/24"]):
            self._assert_verdict(monkeypatch, "fe80::1", "blocked")
            self._assert_verdict(monkeypatch, "fe80::1%em0", "bypassed")
            self._assert_verdict(monkeypatch, "10.0.0.77", "bypassed")

    def test_group_policy_link_local_cidr_matches_a_zoned_client(self, monkeypatch: Any) -> None:
        self._load("fe80::/10")
        self._assert_verdict(monkeypatch, "fec0::1%em0", "blocked")
        self._assert_verdict(monkeypatch, "fe80::1%em0", "bypassed")

    def test_group_policy_reload_drops_cidr_entries_removed_from_the_ini(self, tmp_path: Any, monkeypatch: Any) -> None:
        with self._booted_from_ini(tmp_path, monkeypatch, ["10.0.0.0/24"]):
            self._assert_verdict(monkeypatch, "10.0.0.77", "bypassed")

        # A reload whose list no longer covers 10.0.0.0/24 must not inherit the old network.
        with self._booted_from_ini(tmp_path, monkeypatch, ["192.0.2.0/24"]):
            self._assert_verdict(monkeypatch, "10.0.0.77", "blocked")
            self._assert_verdict(monkeypatch, "192.0.2.9", "bypassed")


class TestAttributionSurvivesRace:
    """issue #1094: get_details_dnsbl must attribute a served DNSBL block using the
    verdict operate() actually served, never a live re-read of the shared decisionDB
    memo -- a concurrent thread holding a DIFFERENT snapshot generation can overwrite
    or clear the same-name entry in the window between operate() serving the block and
    the logger attributing it, misattributing the feed/group or dropping the line
    entirely. The served DNS answer itself is never affected, only its attribution."""

    def _enable(self, monkeypatch: Any) -> None:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", True)

    def _run_race(
        self,
        monkeypatch: Any,
        name: str,
        foreign_action: Callable[[pfb_unbound._LruCache], None] | None,
    ) -> tuple[bool, Any, list[list[str]], list[Any]]:
        self._enable(monkeypatch)
        add_data(name, log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")

        # Plain decisionDB stand-in -- foreign_action mutates it directly. The race
        # window is anchored on get_details_dnsbl()'s live per-group counter enqueue,
        # immediately before the log write.
        cache = pfb_unbound._LruCache(maxsize=0)
        monkeypatch.setattr(pfb_unbound, "decisionDB", cache)

        window_q: queue.Queue[str] = queue.Queue()
        resume = threading.Event()
        fired = threading.Event()

        lines: list[tuple[str, str]] = []
        enqueued: list[Any] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))

        def enqueue_hook(item: Any) -> None:
            enqueued.append(item)
            if not fired.is_set() and item[0] == "dnsbl":
                fired.set()
                window_q.put("window")
                if not resume.wait(timeout=10):
                    raise AssertionError("resume gate never opened")

        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", enqueue_hook)

        def writer_run() -> None:
            # queue.Empty is deliberately left uncaught: if neither "window" nor "done"
            # ever arrives, the thread dies loudly instead of hanging silently.
            msg = window_q.get(timeout=10)
            if msg == "window":
                if foreign_action is not None:
                    foreign_action(cache)
                resume.set()

        writer = threading.Thread(target=writer_run)
        writer.start()

        qstate = make_qstate(f"{name}.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)

        window_q.put("done")
        writer.join(timeout=10)
        assert not writer.is_alive(), "writer thread failed to terminate"
        # The race hook must observe the per-group dnsbl counter enqueue.
        assert fired.is_set(), "race window never opened -- foreign injection never engaged"

        dnsbl_fields = [line.split(",") for path, line in lines if path.endswith("dnsbl.log")]
        return rcd, qstate, dnsbl_fields, enqueued

    @staticmethod
    def _assert_block_genuinely_served(rcd: bool, qstate: Any) -> None:
        # Before-state: the served DNS answer is never affected by the race -- only
        # its attribution is. Prove the block actually happened before checking that.
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(pfb_unbound.pfb["dnsbl_ipv4"] in a for a in answers), answers

    def test_attribution_survives_foreign_generation_block_overwrite(self, monkeypatch: Any) -> None:
        # Scenario: a thread on a NEWER snapshot generation writes a DIFFERENT block
        # (different feed/group) for the SAME name into decisionDB while this query's
        # block is in flight. Given a served TestFeed/TestGroup block, When a foreign
        # gen+1 block for feed_gen2/grp_gen2 lands mid-flight, Then the logged line must
        # still attribute TestFeed/TestGroup -- the verdict actually served -- never the
        # foreign generation's feed/group.
        live_gen = pfb_unbound._snapshot.gen

        def foreign_overwrite(cache: pfb_unbound._LruCache) -> None:
            cache["race-r1.com"] = pfb_unbound.Decision(
                dnsbl=_dnsbl_decision(
                    is_found=True,
                    log_type="1",
                    b_type="DNSBL",
                    p_type="Python",
                    feed="feed_gen2",
                    group="grp_gen2",
                    b_eval="race-r1.com",
                ),
                snap_gen=live_gen + 1,
            )

        rcd, qstate, dnsbl_fields, enqueued = self._run_race(monkeypatch, "race-r1.com", foreign_overwrite)
        self._assert_block_genuinely_served(rcd, qstate)

        assert len(dnsbl_fields) == 1, f"expected exactly one dnsbl.log line, got {dnsbl_fields}"
        feed, group = dnsbl_fields[0][8], dnsbl_fields[0][6]
        assert (feed, group) == ("TestFeed", "TestGroup"), (
            f"expected feed=TestFeed group=TestGroup (the SERVED verdict), got "
            f"feed={feed} group={group} (line={dnsbl_fields[0]})"
        )
        assert (
            "dnsbl",
            "TestGroup",
            "TestGroup",
            "custom",
            "fixture-epoch",
            "TYPE1",
            "",
            "",
            "",
            "",
            "",
        ) in enqueued, enqueued

    def test_attribution_survives_foreign_generation_allow_overwrite(self, monkeypatch: Any) -> None:
        # Scenario: a foreign-generation thread overwrites the same-name entry with an
        # ALLOW verdict (is_found False) mid-flight. Given a served TestFeed block,
        # When the foreign allow lands before attribution, Then the line must still be
        # logged with TestFeed -- a presence-only re-read would see the allow verdict
        # and silently drop the line (per-feed under-count).
        live_gen = pfb_unbound._snapshot.gen

        def foreign_allow(cache: pfb_unbound._LruCache) -> None:
            cache["race-r2.com"] = pfb_unbound.Decision(dnsbl=_dnsbl_decision(), snap_gen=live_gen + 1)

        rcd, qstate, dnsbl_fields, enqueued = self._run_race(monkeypatch, "race-r2.com", foreign_allow)
        self._assert_block_genuinely_served(rcd, qstate)

        assert len(dnsbl_fields) == 1, f"expected the block to still be logged, got {dnsbl_fields}"
        feed, group = dnsbl_fields[0][8], dnsbl_fields[0][6]
        assert (feed, group) == ("TestFeed", "TestGroup"), (
            f"expected feed=TestFeed group=TestGroup, got feed={feed} group={group} (line={dnsbl_fields[0]})"
        )
        assert (
            "dnsbl",
            "TestGroup",
            "TestGroup",
            "custom",
            "fixture-epoch",
            "TYPE1",
            "",
            "",
            "",
            "",
            "",
        ) in enqueued, enqueued

    def test_attribution_survives_swap_clear(self, monkeypatch: Any) -> None:
        # Scenario: rebuild_and_swap()'s decisionDB.clear() (modelled here as a
        # single-entry delete) removes the same-name entry mid-flight. Given a served
        # TestFeed block, When the entry is deleted before attribution, Then the line
        # must still be logged with TestFeed -- a presence-only re-read would find
        # nothing and silently drop the line.
        def foreign_delete(cache: pfb_unbound._LruCache) -> None:
            del cache["race-r3.com"]

        rcd, qstate, dnsbl_fields, enqueued = self._run_race(monkeypatch, "race-r3.com", foreign_delete)
        self._assert_block_genuinely_served(rcd, qstate)

        assert len(dnsbl_fields) == 1, f"expected the block to still be logged, got {dnsbl_fields}"
        feed, group = dnsbl_fields[0][8], dnsbl_fields[0][6]
        assert (feed, group) == ("TestFeed", "TestGroup"), (
            f"expected feed=TestFeed group=TestGroup, got feed={feed} group={group} (line={dnsbl_fields[0]})"
        )
        assert (
            "dnsbl",
            "TestGroup",
            "TestGroup",
            "custom",
            "fixture-epoch",
            "TYPE1",
            "",
            "",
            "",
            "",
            "",
        ) in enqueued, enqueued


class TestAttributionMemoPath:
    """issue #1094 companion: the by-value plumbing must not regress the ordinary
    (non-racy) memo-hit path -- a repeat query for an already-memoized block still
    attributes the served feed via the local ``dnsbl`` operate() re-reads off its OWN
    memo (line ~6668), not a race."""

    def test_memo_path_repeat_query_logs_served_feed(self, monkeypatch: Any) -> None:
        # Given a block memoized by a first query (fresh-eval branch),
        # When a second query for the SAME name hits the memo short-circuit,
        # Then BOTH dnsbl.log lines attribute the served TestFeed/TestGroup.
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", True)
        add_data("memo-path.com", log="1", index=0)
        set_feed_group(0, "TestFeed", "TestGroup")

        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)

        for _ in range(2):
            qstate = make_qstate("memo-path.com.", qtype=RR_A)
            rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
            assert rcd is True, f"expected True, got {rcd!r}"
            assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

        dnsbl_fields = [line.split(",") for path, line in lines if path.endswith("dnsbl.log")]
        assert len(dnsbl_fields) == 2, f"expected one line per query, got {dnsbl_fields}"
        for fields in dnsbl_fields:
            feed, group = fields[8], fields[6]
            assert (feed, group) == ("TestFeed", "TestGroup"), f"line={fields}"


class TestOperateEvents:
    def test_moddone_logs_and_finishes(self) -> None:
        qstate = make_qstate("example.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

    def test_unknown_event_returns_error(self) -> None:
        qstate = make_qstate("example.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, 99, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_ERROR, f"expected {MODULE_ERROR!r}, got {qstate.ext_state[0]!r}"


class TestOperatePythonControlLegacy:
    """The deprecated DNS-TXT control channel (PFBL-03) is inert unless
    python_control_legacy is explicitly opted in, but when it IS, its
    synthesized TXT reply must go through the same DNSSEC-stamping discipline
    as every other set_return_msg() site (issue #149 class).
    """

    def test_disable_command_answers_txt_and_stamps_security(self) -> None:
        # Given the legacy control channel is enabled and the query comes from
        # loopback, When a valid "python_control.disable" TXT query arrives,
        # Then operate() synthesizes a TXT reply AND stamps rep.security
        # non-bogus -- an unstamped synthesized reply is SERVFAILed by the
        # validator.
        pfb_unbound.pfb["python_control_legacy"] = True
        pfb_unbound.pfb["python_control"] = True
        qstate = make_qstate("python_control.disable.", qtype=RR_TXT, q_ip="127.0.0.1")
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        assert any("IN TXT" in a for a in DNSMessage.instances[-1].answer), (
            f"expected a match in {DNSMessage.instances[-1].answer!r}"
        )
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"


class TestLoadSafeSearchDb:
    """_load_safesearch_db() -- extracted out of init_standard (#714 FIX #6) so the
    SafeSearch CSV load, and its failure diagnostic, are unit-testable."""

    def test_parses_3_and_5_column_rows(self, tmp_path: Any) -> None:
        # Behaviour-preserving: same 3-col (A/AAAA rewrite) and 5-col (CNAME redirect,
        # issue #149) row shapes init_standard always parsed.
        path = tmp_path / "pfb_py_ss.txt"
        path.write_text(
            "forcesafe.com,1.2.3.4,::1\ncname.com,cname,target.com,5.6.7.8,::2\n",
            encoding="utf-8",
        )
        pfb_unbound.pfb["pfb_py_ss"] = str(path)

        pfb_unbound._load_safesearch_db()

        assert pfb_unbound.safeSearchDB["forcesafe.com"] == {"A": "1.2.3.4", "AAAA": "::1"}, (
            f"expected {'A': '1.2.3.4', 'AAAA': '::1'}, got {pfb_unbound.safeSearchDB['forcesafe.com']!r}"
        )
        assert pfb_unbound.safeSearchDB["cname.com"] == {
            "A": "cname",
            "AAAA": "target.com",
            "v4": "5.6.7.8",
            "v6": "::2",
        }, (
            f"expected {'A': 'cname', 'AAAA': 'target.com', 'v4': '5.6.7.8', 'v6': '::2'}, got "
            f"{pfb_unbound.safeSearchDB['cname.com']!r}"
        )
        assert pfb_unbound.pfb["safeSearchDB"] is True, f"expected True, got {pfb_unbound.pfb['safeSearchDB']!r}"

    def test_load_failure_names_the_safesearch_file_not_the_zone_file(
        self, tmp_path: Any, monkeypatch: Any, capsys: Any
    ) -> None:
        # #714 FIX #6: the failure diagnostic must name pfb_py_ss (the SafeSearch
        # source that just failed to load), not pfb_py_zone -- a copy-paste leftover
        # from the neighbouring zone-list loader that pointed a real SafeSearch load
        # failure at the WRONG file. Force the parse to raise so the except path runs,
        # with pfb_py_zone set to a visibly different path (the wrong-file trap), and
        # assert the emitted message carries the right one.
        ss_path = tmp_path / "pfb_py_ss.txt"
        ss_path.write_text("forcesafe.com,1.2.3.4,::1\n", encoding="utf-8")
        pfb_unbound.pfb["pfb_py_ss"] = str(ss_path)
        pfb_unbound.pfb["pfb_py_zone"] = str(tmp_path / "pfb_py_zone.txt")

        def _boom(*a: Any, **k: Any) -> Any:
            raise RuntimeError("csv boom")

        monkeypatch.setattr(pfb_unbound.csv, "reader", _boom)

        pfb_unbound._load_safesearch_db()

        err = capsys.readouterr().err
        assert str(ss_path) in err, f"expected {str(ss_path)!r} in {err!r}"
        assert str(pfb_unbound.pfb["pfb_py_zone"]) not in err, (
            f"expected {str(pfb_unbound.pfb['pfb_py_zone'])!r} not in {err!r}"
        )


class TestSafeSearchEntry:
    """safesearch_entry() lookup + 'www.' fallback + memoization (issue #149)."""

    def test_exact_match_returns_entry(self) -> None:
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["forcesafe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        assert pfb_unbound.safesearch_entry("forcesafe.com") == {"A": "1.2.3.4", "AAAA": ""}, (
            f"expected {'A': '1.2.3.4', 'AAAA': ''}, got {pfb_unbound.safesearch_entry('forcesafe.com')!r}"
        )

    def test_www_fallback_matches_bare_entry(self) -> None:
        # A query for 'x.com' (no www) falls back to the 'www.x.com' entry.
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["www.x.com"] = {"A": "1.2.3.4", "AAAA": ""}
        assert pfb_unbound.safesearch_entry("x.com") == {"A": "1.2.3.4", "AAAA": ""}, (
            f"expected {'A': '1.2.3.4', 'AAAA': ''}, got {pfb_unbound.safesearch_entry('x.com')!r}"
        )

    def test_no_match_memoizes_none(self) -> None:
        # A miss is memoized as None on the Decision so it is decided once.
        pfb_unbound.pfb["safeSearchDB"] = True
        assert pfb_unbound.safesearch_entry("nomatch.com") is None, (
            f"expected None, got {pfb_unbound.safesearch_entry('nomatch.com')!r}"
        )
        assert pfb_unbound.decisionDB.get("nomatch.com").safesearch is None, (
            f"expected None, got {pfb_unbound.decisionDB.get('nomatch.com').safesearch!r}"
        )


class TestSafeSearchAnswerHelpers:
    """The post-restart detectors used by the CNAME redirect (issue #149)."""

    @staticmethod
    def _reply(rrtypes: list[str]) -> types.SimpleNamespace:
        rrsets = [
            types.SimpleNamespace(
                rk=types.SimpleNamespace(type_str=t),
                entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
            )
            for t in rrtypes
        ]
        return types.SimpleNamespace(
            return_msg=types.SimpleNamespace(rep=types.SimpleNamespace(an_numrrsets=len(rrsets), rrsets=rrsets))
        )

    def test_has_cname_to_true_when_target_matches(self, monkeypatch: Any) -> None:
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "safe.duckduckgo.com")
        qstate = self._reply(["CNAME", "A"])
        assert pfb_unbound._ss_answer_has_cname_to(qstate, "safe.duckduckgo.com") is True, (
            f"expected True, got {pfb_unbound._ss_answer_has_cname_to(qstate, 'safe.duckduckgo.com')!r}"
        )

    def test_has_cname_to_false_for_other_target(self, monkeypatch: Any) -> None:
        # A genuine CNAME chain to some OTHER name is not our planted redirect.
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: "cdn.example.net")
        qstate = self._reply(["CNAME"])
        assert pfb_unbound._ss_answer_has_cname_to(qstate, "safe.duckduckgo.com") is False, (
            f"expected False, got {pfb_unbound._ss_answer_has_cname_to(qstate, 'safe.duckduckgo.com')!r}"
        )

    def test_has_cname_to_false_when_no_return_msg(self) -> None:
        qstate = types.SimpleNamespace(return_msg=None)
        assert pfb_unbound._ss_answer_has_cname_to(qstate, "safe.duckduckgo.com") is False, (
            f"expected False, got {pfb_unbound._ss_answer_has_cname_to(qstate, 'safe.duckduckgo.com')!r}"
        )

    def test_has_address_true_with_a(self) -> None:
        assert pfb_unbound._ss_answer_has_address(self._reply(["CNAME", "A"])) is True, (
            f"expected True, got {pfb_unbound._ss_answer_has_address(self._reply(['CNAME', 'A']))!r}"
        )

    def test_has_address_true_with_aaaa(self) -> None:
        assert pfb_unbound._ss_answer_has_address(self._reply(["CNAME", "AAAA"])) is True, (
            f"expected True, got {pfb_unbound._ss_answer_has_address(self._reply(['CNAME', 'AAAA']))!r}"
        )

    def test_has_address_false_bare_cname(self) -> None:
        # The chase produced only a bare CNAME -> no address -> #2 fallback territory.
        assert pfb_unbound._ss_answer_has_address(self._reply(["CNAME"])) is False, (
            f"expected False, got {pfb_unbound._ss_answer_has_address(self._reply(['CNAME']))!r}"
        )


class TestSafeSearchCnameRedirect:
    """SafeSearch CNAME redirect state machine (issue #149): duckduckgo / pixabay.

    Scenario: redirect a CNAME-SafeSearch name to its safe variant.
      Background:
        Given SafeSearch is enabled
        And 'duckduckgo.com' is a CNAME entry -> 'safe.duckduckgo.com'
        And the entry carries baked #2-fallback IPs (v4 203.0.113.7 / v6 2001:db8::7)
      Unbound will not chase a module-handed CNAME (#976), so the redirect runs in two
      phases: phase 1 swaps the upstream's reply for the CNAME, which the iterator then
      chases; phase 2 (MODDONE) finalizes the chased answer (DNSSEC re-stamped), or,
      when there is no chased address, answers from the baked fallback IP.
    """

    TARGET = "safe.duckduckgo.com"

    def _enable(self, *, v4: str = "203.0.113.7", v6: str = "2001:db8::7") -> None:
        pfb_unbound.pfb["safeSearchDB"] = True
        entry = {"A": "cname", "AAAA": self.TARGET}
        if v4 or v6:
            entry["v4"] = v4
            entry["v6"] = v6
        pfb_unbound.safeSearchDB["duckduckgo.com"] = entry

    @staticmethod
    def _reply(qname: str, *, cname: bool, has_a: bool) -> types.SimpleNamespace:
        # A resolved answer: optional CNAME rrset (its target read via convert_other,
        # monkeypatched to TARGET) and/or an A rrset (the chased address).
        rrsets = []
        if has_a:
            rrsets.append(
                types.SimpleNamespace(
                    rk=types.SimpleNamespace(type_str="A"),
                    entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
                )
            )
        if cname:
            rrsets.append(
                types.SimpleNamespace(
                    rk=types.SimpleNamespace(type_str="CNAME"),
                    entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[b"\x00"])),
                )
            )
        return types.SimpleNamespace(
            rep=types.SimpleNamespace(security=0, an_numrrsets=len(rrsets), rrsets=rrsets),
            qinfo=types.SimpleNamespace(qname_str=qname, qname_list=qname.rstrip(".").split(".")),
        )

    def test_cname_deferred_in_new_pass(self) -> None:
        # Given a CNAME entry, When the query first arrives (NEW), Then no answer is
        # synthesized pre-resolution -- the name passes to the resolver (the redirect
        # is deferred to MODDONE). Contrast with test_a_entry_answered_in_new_pass.
        self._enable()
        qstate = make_qstate("duckduckgo.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert DNSMessage.instances == [], f"expected [], got {DNSMessage.instances!r}"

    def test_a_entry_answered_in_new_pass(self) -> None:
        # The with/without pair: a plain A-rewrite SafeSearch entry IS answered in the
        # NEW pass (no resolution needed), proving the CNAME case is specifically the
        # one deferred above.
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["forcesafe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        qstate = make_qstate("forcesafe.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert any(a.startswith("forcesafe.com. ") and " A 1.2.3.4" in a for a in DNSMessage.instances[-1].answer), (
            f"expected a match in {DNSMessage.instances[-1].answer!r}"
        )
        # The synthesized SafeSearch answer is unsigned; it must be stamped
        # non-bogus or the validator SERVFAILs it (issue #149 class).
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"

    def test_aaaa_for_an_ipv4_only_entry_is_nodata(self) -> None:
        # Issue #4679: a row without an IPv6 address (Yandex, Bing) answers an AAAA
        # query with NODATA, not with its A record, and never lets it resolve.
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["forcesafe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        qstate = make_qstate("forcesafe.com.", qtype=RR_AAAA)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected NOERROR, got {qstate.return_rcode!r}"
        assert qstate.return_msg.rep.security == 2, f"expected 2, got {qstate.return_msg.rep.security!r}"
        msg = DNSMessage.instances[-1]
        assert msg.qtype == RR_AAAA, f"expected an AAAA reply, got qtype {msg.qtype!r}"
        assert msg.answer == [], f"expected no answer, got {msg.answer!r}"
        expected_soa = "forcesafe.com. 3600 IN SOA {}".format(pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"

    @pytest.mark.parametrize("qtype", [64, 65], ids=["svcb", "https"])
    @pytest.mark.parametrize(
        "row",
        [{"A": "1.2.3.4", "AAAA": ""}, {"A": "1.2.3.4", "AAAA": "2001:db8::4"}, {"A": "cname", "AAAA": TARGET}],
        ids=["ipv4-only", "both-families", "cname"],
    )
    def test_a_service_binding_question_is_nodata_for_every_kind_of_row(self, row: dict[str, str], qtype: int) -> None:
        # Issue #4682: the real record can carry the site's own addresses, so it is never looked up.
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["www.safe.com"] = row
        for name in ("www.safe.com", "safe.com"):  # a www row covers the bare name too
            qstate = make_qstate(f"{name}.", qtype=qtype)
            pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
            assert qstate.ext_state[0] == MODULE_FINISHED, f"{name}: went on to the resolver"
            assert qstate.return_rcode == RCODE_NOERROR, f"expected NOERROR, got {qstate.return_rcode!r}"
            msg = DNSMessage.instances[-1]
            assert (msg.qtype, msg.answer) == (qtype, []), f"got type {msg.qtype!r} with {msg.answer!r}"
            expected_soa = "{}. 3600 IN SOA {}".format(name, pfb_unbound.DNSBL_NODATA_SOA_RDATA)
            assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"

    @pytest.mark.parametrize("qtype", [64, 65], ids=["svcb", "https"])
    def test_a_service_binding_question_for_another_name_or_an_nxdomain_row_is_as_before(self, qtype: int) -> None:
        pfb_unbound.pfb["safeSearchDB"] = True
        pfb_unbound.safeSearchDB["www.safe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        pfb_unbound.safeSearchDB["doh.com"] = {"A": "nxdomain", "AAAA": "nxdomain"}
        for name in ("other.com.", "mail.safe.com."):
            other = make_qstate(name, qtype=qtype)
            pfb_unbound.operate(0, MODULE_EVENT_NEW, other, None)
            assert other.ext_state[0] == MODULE_WAIT_MODULE, f"{name}: got {other.ext_state[0]!r}"
        doh = make_qstate("doh.com.", qtype=qtype)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, doh, None)
        assert (doh.ext_state[0], doh.return_rcode) == (MODULE_FINISHED, unboundmodule.RCODE_NXDOMAIN)

    @staticmethod
    def _upstream_reply(qname: str, qtype: int) -> types.SimpleNamespace:
        real = types.SimpleNamespace(security=0, an_numrrsets=0, ns_numrrsets=0, rrsets=[], flags=0, ttl=300)
        return types.SimpleNamespace(qinfo=types.SimpleNamespace(qname_str=qname, qtype=qtype), rep=real)

    @pytest.mark.parametrize("qtype", [RR_A, RR_AAAA], ids=["a", "aaaa"])
    def test_phase1_swaps_the_upstream_reply_for_the_cname(self, qtype: int) -> None:
        self._enable()
        qstate, response = make_qstate("duckduckgo.com.", qtype=qtype), self._upstream_reply("DuckDuckGo.com.", qtype)
        assert pfb_unbound.inplace_cb_query_response(qstate, response) is True
        assert response.rep is qstate.return_msg.rep, "the upstream's own reply was kept"
        assert DNSMessage.instances[-1].answer == ["DuckDuckGo.com. 3600 IN CNAME safe.duckduckgo.com"], (
            f"got {DNSMessage.instances[-1].answer!r}"
        )

    @pytest.mark.parametrize("qtype", [RR_A, RR_AAAA], ids=["a", "aaaa"])
    @pytest.mark.parametrize("client", ["10.0.0.77", "10.0.1.77"], ids=["bypassed", "filtered"])
    @pytest.mark.parametrize("name", ["duckduckgo.com", "pixabay.com"])
    def test_phase1_keeps_the_reply_that_an_alias_of_the_name_led_to(self, name: str, client: str, qtype: int) -> None:
        # An alias can be another service, which the safe address does not serve.
        self._enable()
        pfb_unbound.safeSearchDB["pixabay.com"] = {"A": "cname", "AAAA": "safesearch.pixabay.com"}
        pfb_unbound._load_gp_bypass_list(TestGroupPolicyBypassCidr._config("10.0.0.0/24"))
        response = self._upstream_reply(f"{name}.", qtype)
        real = response.rep
        pfb_unbound.inplace_cb_query_response(make_qstate("alias.com.", qtype=qtype, q_ip=client), response)
        assert response.rep is real, f"the reply for {name} was swapped"

    def test_phase1_keeps_every_other_upstream_reply(self) -> None:
        self._enable()
        pfb_unbound.safeSearchDB["forcesafe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        pfb_unbound.safeSearchDB["nx.com"] = {"A": "nxdomain", "AAAA": ""}
        for name, qtype in (
            ("duckduckgo.com.", RR_TXT),
            ("safe.duckduckgo.com.", RR_A),
            ("normal.com.", RR_A),
            ("forcesafe.com.", RR_A),
            ("nx.com.", RR_A),
        ):
            response = self._upstream_reply(name, qtype)
            real = response.rep
            pfb_unbound.inplace_cb_query_response(make_qstate(name, qtype=qtype), response)
            assert response.rep is real, f"{name} type {qtype}: the reply was swapped"

    @pytest.mark.parametrize(
        ("authority", "rcode", "swapped"),
        [("NS", 0, False), ("SOA", 0, True), ("NS", 3, True)],
        ids=["referral", "nodata", "nxdomain"],
    )
    def test_phase1_follows_a_referral_to_the_names_own_servers(
        self, authority: str, rcode: int, swapped: bool
    ) -> None:
        # A parent zone's reply only says whom to ask next. Swapping it makes Unbound retry every parent server.
        self._enable()
        response = self._upstream_reply("duckduckgo.com.", RR_A)
        response.rep.flags = rcode
        response.rep.ns_numrrsets = 1
        response.rep.rrsets = [types.SimpleNamespace(rk=types.SimpleNamespace(type_str=authority))]
        real = response.rep
        pfb_unbound.inplace_cb_query_response(make_qstate("duckduckgo.com.", qtype=RR_A), response)
        assert (response.rep is not real) is swapped

    @pytest.mark.parametrize("name", ["forcesafe.com", "duckduckgo.com", "nx.com"])
    @pytest.mark.parametrize("rcode", [0, 3], ids=["nodata", "nxdomain"])
    def test_only_the_empty_reply_of_the_name_is_kept_back_while_a_name_below_it_is_resolved(
        self, rcode: int, name: str
    ) -> None:
        # Issue #6089: Unbound asks for the parent names first, and serves a stored answer without operate().
        self._enable()
        pfb_unbound.safeSearchDB["forcesafe.com"] = {"A": "1.2.3.4", "AAAA": ""}
        pfb_unbound.safeSearchDB["nx.com"] = {"A": "nxdomain", "AAAA": ""}
        response = self._upstream_reply(f"{name}.", RR_A)
        response.rep.flags = rcode
        qstate = make_qstate(f"below.{name}.", qtype=RR_A)
        qstate.no_cache_lookup = 0
        pfb_unbound.inplace_cb_query_response(qstate, response)
        assert response.rep.ttl == 0, f"got {response.rep.ttl!r}"
        flags = (qstate.no_cache_lookup, qstate.no_cache_store)
        assert flags == (0, 0), f"the name below is not cached either: {flags!r}"

    def test_phase1_still_reports_an_upstream_block_of_the_name(self, monkeypatch: Any) -> None:
        self._enable()
        pfb_unbound.pfb["forwarding"] = True
        logged: list[str] = []
        monkeypatch.setattr(pfb_unbound, "_log_upstream_block", lambda name, *a, **k: logged.append(name))
        response = self._upstream_reply("duckduckgo.com.", RR_A)
        response.rep.flags = 3  # NXDOMAIN without RA
        pfb_unbound.inplace_cb_query_response(make_qstate("duckduckgo.com.", qtype=RR_A), response)
        assert logged == ["duckduckgo.com"], f"got {logged!r}"

    @pytest.mark.parametrize(
        ("qtype", "answer"), [(RR_A, "IN A 203.0.113.7"), (RR_AAAA, "IN AAAA 2001:db8::7")], ids=["a", "aaaa"]
    )
    def test_no_upstream_reply_gets_the_baked_ip(self, qtype: int, answer: str) -> None:
        # Every upstream timed out, so no reply was swapped.
        self._enable()
        qstate = make_qstate("duckduckgo.com.", qtype=qtype, return_msg=None)
        assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert any(answer in a for a in DNSMessage.instances[-1].answer), f"got {DNSMessage.instances[-1].answer!r}"

    @pytest.mark.parametrize(
        ("qtype", "v4", "v6"), [(RR_A, "", ""), (RR_AAAA, "203.0.113.7", "")], ids=["no-baked", "other-family-only"]
    )
    def test_an_answer_that_was_never_redirected_is_an_error_without_a_baked_ip(
        self, qtype: int, v4: str, v6: str
    ) -> None:
        # SafeSearch never hands out the real address just because it has no safe one of that family.
        self._enable(v4=v4, v6=v6)
        qstate = make_qstate(
            "duckduckgo.com.", qtype=qtype, return_msg=self._reply("duckduckgo.com.", cname=False, has_a=True)
        )
        assert pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None) is True
        assert qstate.ext_state[0] == MODULE_ERROR, f"expected {MODULE_ERROR!r}, got {qstate.ext_state[0]!r}"

    def test_phase2_success_restamps_dnssec_and_finishes(self, monkeypatch: Any) -> None:
        # Phase 2 success (the AFTER of phase 1): the iterator chased our CNAME to an
        # address. Force rep.security to insecure (the synthesized hop is unsigned;
        # without this a signed original zone would go bogus -> SERVFAIL) and finish.
        self._enable()
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: self.TARGET)
        qstate = make_qstate(
            "duckduckgo.com.", qtype=RR_A, return_msg=self._reply("duckduckgo.com.", cname=True, has_a=True)
        )
        # Given the chased answer is not yet marked (security 0 = unchecked)...
        assert qstate.return_msg.rep.security == 0, f"expected 0, got {qstate.return_msg.rep.security!r}"
        rcd = pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_msg.rep.security == sec_status_insecure, (
            f"expected {sec_status_insecure!r}, got {qstate.return_msg.rep.security!r}"
        )

    def test_phase2_bypassed_client_finishes_without_storing_the_chased_answer(self, monkeypatch: Any) -> None:
        # issue #3508: the redirected answer a Group Policy bypassed client receives must not
        # enter the shared cache -- a blocked client would get it as a cache hit, ahead of
        # operate(), instead of its block.
        self._enable()
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: self.TARGET)
        pfb_unbound._load_gp_bypass_list(TestGroupPolicyBypassCidr._config("10.0.0.0/24"))
        qstate = make_qstate(
            "duckduckgo.com.",
            qtype=RR_A,
            q_ip="10.0.0.77",
            return_msg=self._reply("duckduckgo.com.", cname=True, has_a=True),
        )
        qstate.no_cache_store = 1  # as the bypassed client's first pass leaves it
        rcd = pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_msg.rep.security == sec_status_insecure, (
            f"expected {sec_status_insecure!r}, got {qstate.return_msg.rep.security!r}"
        )
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    def test_phase2_baked_fallback_when_chase_has_no_address_a(self, monkeypatch: Any) -> None:
        # #2 fallback (When the chase yields only a bare CNAME, no address): answer the
        # A query from the baked v4 fallback IP.
        self._enable()
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: self.TARGET)
        qstate = make_qstate(
            "duckduckgo.com.", qtype=RR_A, return_msg=self._reply("duckduckgo.com.", cname=True, has_a=False)
        )
        rcd = pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert any("IN A 203.0.113.7" in a for a in DNSMessage.instances[-1].answer), (
            f"expected a match in {DNSMessage.instances[-1].answer!r}"
        )

    def test_phase2_baked_fallback_aaaa_uses_v6(self, monkeypatch: Any) -> None:
        # The AAAA leg of the baked fallback uses the v6 column.
        self._enable()
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: self.TARGET)
        qstate = make_qstate(
            "duckduckgo.com.", qtype=RR_AAAA, return_msg=self._reply("duckduckgo.com.", cname=True, has_a=False)
        )
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert any("IN AAAA 2001:db8::7" in a for a in DNSMessage.instances[-1].answer), (
            f"expected a match in {DNSMessage.instances[-1].answer!r}"
        )

    def test_phase2_no_address_no_baked_falls_through(self, monkeypatch: Any) -> None:
        # The without-baked side of the fallback pair: a CNAME entry with NO baked IPs
        # whose chase produced no address falls THROUGH the redirect (synthesizes
        # nothing) to the normal MODDONE logger. Proves the baked-IP branch is real,
        # not an always-answer path.
        self._enable(v4="", v6="")
        monkeypatch.setattr(pfb_unbound, "convert_other", lambda b: self.TARGET)
        monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *a, **k: None)
        qstate = make_qstate(
            "duckduckgo.com.", qtype=RR_A, return_msg=self._reply("duckduckgo.com.", cname=True, has_a=False)
        )
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )  # finished by the generic logger
        assert DNSMessage.instances == [], f"expected [], got {DNSMessage.instances!r}"  # redirect synthesized nothing

    def test_non_address_qtype_not_redirected(self, monkeypatch: Any) -> None:
        # A non-A/AAAA query (e.g. MX) for a CNAME-SafeSearch name is NOT redirected;
        # it falls through to the normal MODDONE logger.
        self._enable()
        monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *a, **k: None)
        qstate = make_qstate("duckduckgo.com.", qtype=RR_TXT, return_msg=None)
        assert (
            pfb_unbound.safesearch_cname_redirect(0, qstate, RR_TXT, pfb_unbound.safeSearchDB["duckduckgo.com"])
            is False
        ), (
            f"expected False, got "
            f"{pfb_unbound.safesearch_cname_redirect(0, qstate, RR_TXT, pfb_unbound.safeSearchDB['duckduckgo.com'])!r}"
        )

    def test_non_safesearch_name_unaffected_at_moddone(self, monkeypatch: Any) -> None:
        # A name with no SafeSearch entry is never touched by the redirect at MODDONE.
        pfb_unbound.pfb["safeSearchDB"] = True
        monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *a, **k: None)
        qstate = make_qstate("normal.com.", qtype=RR_A, return_msg=None)
        pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert DNSMessage.instances == [], f"expected [], got {DNSMessage.instances!r}"


class TestGetDetailsReplyNoaaaa:
    """The reply-x gate in get_details_reply proceeds for an AAAA reply whose name is
    noAAAA-blocked -- exact OR via a wildcard parent. Stage 2 removed the noAAAADB
    query-time memo, so this gate uses ``evaluate_noaaaa`` (exact + wildcard) rather
    than a bare ``noAAAADB.get(name)``, which only saw exact (or memoized) names."""

    def _aaaa_qstate(self, qname: str) -> types.SimpleNamespace:
        qstate = make_qstate(qname, qtype=RR_AAAA)
        qstate.qinfo.qtype_str = "AAAA"  # get_o_type falls back to this when return_msg is None
        qstate.return_msg = None
        return qstate

    def test_reply_x_aaaa_exact_noaaaa_proceeds(self, monkeypatch: Any) -> None:
        calls = []
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a, **k: calls.append(a))
        pfb_unbound.pfb["sqlite3_resolver_con"] = True
        add_noaaaa("blocked.example.com", wildcard=False)
        qstate = self._aaaa_qstate("blocked.example.com.")
        rcd = pfb_unbound.get_details_reply("reply-x", None, qstate, None, {"pfb_addr": "1.2.3.4"})
        assert rcd is True, f"expected True, got {rcd!r}"
        # Gate passed -> proceeds past the reply-x gate to the resolver counter.
        assert len(calls) == 1, f"expected 1, got {len(calls)!r}"

    def test_reply_x_aaaa_without_noaaaa_short_circuits(self, monkeypatch: Any) -> None:
        calls = []
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a, **k: calls.append(a))
        pfb_unbound.pfb["sqlite3_resolver_con"] = True
        qstate = self._aaaa_qstate("notblocked.example.com.")
        rcd = pfb_unbound.get_details_reply("reply-x", None, qstate, None, {"pfb_addr": "1.2.3.4"})
        assert rcd is True, f"expected True, got {rcd!r}"
        # Gate failed -> early return before the resolver counter fires.
        assert calls == [], f"expected [], got {calls!r}"

    def test_reply_x_aaaa_wildcard_child_proceeds(self, monkeypatch: Any) -> None:
        # Stage 2: a wildcard-parent noAAAA child (not an exact entry) now passes the
        # gate via evaluate_noaaaa. Pre-Stage-2 the gate read noAAAADB.get(child), which
        # only saw the child once the (now-removed) query-time memo wrote it.
        calls: list[Any] = []
        assert calls == [], f"expected [], got {calls!r}"  # before-state: no side effect yet
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a, **k: calls.append(a))
        pfb_unbound.pfb["sqlite3_resolver_con"] = True
        add_noaaaa("example.com", wildcard=True)
        assert "sub.example.com" not in pfb_unbound.noAAAADB, (
            f"expected 'sub.example.com' not in {pfb_unbound.noAAAADB!r}"
        )  # not exact -> gate must pass via wildcard
        qstate = self._aaaa_qstate("sub.example.com.")
        rcd = pfb_unbound.get_details_reply("reply-x", None, qstate, None, {"pfb_addr": "1.2.3.4"})
        assert rcd is True, f"expected True, got {rcd!r}"
        assert len(calls) == 1, f"expected 1, got {len(calls)!r}"


class TestStage2UnifiedDecision:
    """Stage 2: one decisionDB[name] = Decision carries every axis (dnsbl / noaaaa /
    safesearch), each filled lazily and cached -- replacing excludeAAAADB / excludeSS
    and the noAAAADB query-time memo."""

    def _enable(self, monkeypatch: Any) -> None:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)

    def test_one_decision_accumulates_axes(self, monkeypatch: Any) -> None:
        # An AAAA query for a DNSBL-listed name that is noAAAA-allow + SafeSearch-no-match
        # leaves ONE decisionDB entry with all three axes filled -- the unification end
        # state (noaaaa False, safesearch None, dnsbl block).
        self._enable(monkeypatch)
        add_data("multi.com", log="1", index=0)
        set_feed_group(0, "F", "G")
        add_noaaaa("unrelated.com", wildcard=False)  # enables the noAAAA path; multi.com unlisted
        pfb_unbound.pfb["safeSearchDB"] = True  # enables the SafeSearch path; multi.com unlisted
        assert "multi.com" not in pfb_unbound.decisionDB, (
            f"expected 'multi.com' not in {dict(pfb_unbound.decisionDB._d)!r}"
        )  # before-state: no Decision yet
        qstate = make_qstate("multi.com.", qtype=RR_AAAA)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, (
            f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        )  # DNSBL blocked
        dec = pfb_unbound.decisionDB["multi.com"]
        assert dec.noaaaa is False, f"expected False, got {dec.noaaaa!r}"  # noAAAA allow, evaluated + cached
        assert dec.safesearch is None, (
            f"expected None, got {dec.safesearch!r}"
        )  # SafeSearch no-match, evaluated + cached
        assert _is_block(dec), f"expected truthy, got {_is_block(dec)!r}"  # DNSBL block

    def test_noaaaa_verdict_reused_without_reeval(self, monkeypatch: Any) -> None:
        # A cached noaaaa=True blocks an AAAA query straight from the Decision, with the
        # name NOT in the noAAAADB source -> the memo, not re-evaluation, did it.
        self._enable(monkeypatch)
        add_noaaaa("unrelated.com", wildcard=False)  # enable the path; x.com unlisted
        assert "x.com" not in pfb_unbound.noAAAADB, (
            f"expected 'x.com' not in {pfb_unbound.noAAAADB!r}"
        )  # absent from source -> only the cache can block
        pfb_unbound.decisionDB["x.com"] = pfb_unbound.Decision(noaaaa=True, snap_gen=pfb_unbound._snapshot.gen)
        qstate = make_qstate("x.com.", qtype=RR_AAAA)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"

    def test_safesearch_verdict_reused_without_reeval(self, monkeypatch: Any) -> None:
        # A cached safesearch entry rewrites straight from the Decision, with the name
        # NOT in the safeSearchDB source -> the memo did it.
        self._enable(monkeypatch)
        pfb_unbound.pfb["safeSearchDB"] = True
        assert "x.com" not in pfb_unbound.safeSearchDB, (
            f"expected 'x.com' not in {pfb_unbound.safeSearchDB!r}"
        )  # absent from source -> only the cache rewrites
        pfb_unbound.decisionDB["x.com"] = pfb_unbound.Decision(
            safesearch={"A": "1.2.3.4", "AAAA": ""}, snap_gen=pfb_unbound._snapshot.gen
        )
        qstate = make_qstate("x.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        answers = DNSMessage.instances[-1].answer
        assert any("1.2.3.4" in a for a in answers), f"expected a match in {answers!r}"

    def test_stale_generation_noaaaa_memo_is_recomputed(self, monkeypatch: Any) -> None:
        # issue #1074 sibling axis: a foreign-generation noaaaa=True memo for a name
        # NOT in the live noAAAADB must be recomputed (query proceeds), not re-served
        # as a block -- same staleness gate as the dnsbl axis.
        self._enable(monkeypatch)
        add_noaaaa("unrelated.com", wildcard=False)  # enable the path; x.com unlisted
        assert "x.com" not in pfb_unbound.noAAAADB, f"expected 'x.com' not in {pfb_unbound.noAAAADB!r}"
        pfb_unbound.decisionDB["x.com"] = pfb_unbound.Decision(noaaaa=True)  # unstamped -> stale
        qstate = make_qstate("x.com.", qtype=RR_AAAA)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_stale_generation_safesearch_memo_is_recomputed(self, monkeypatch: Any) -> None:
        # issue #1074 sibling axis: a foreign-generation safesearch memo for a name
        # NOT in the live safeSearchDB must be recomputed (no rewrite), not re-served.
        self._enable(monkeypatch)
        pfb_unbound.pfb["safeSearchDB"] = True
        assert "x.com" not in pfb_unbound.safeSearchDB, f"expected 'x.com' not in {pfb_unbound.safeSearchDB!r}"
        pfb_unbound.decisionDB["x.com"] = pfb_unbound.Decision(
            safesearch={"A": "1.2.3.4", "AAAA": ""}  # unstamped -> stale
        )
        qstate = make_qstate("x.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )

    def test_operate_respects_decisiondb_cap(self, monkeypatch: Any) -> None:
        # decisionDB is the LRU; with cap 1, querying a second blocked name evicts the
        # first, so the cache never exceeds the configured cap.
        self._enable(monkeypatch)
        monkeypatch.setattr(pfb_unbound, "decisionDB", pfb_unbound._LruCache(1))
        add_data("one.com", log="1", index=0)
        set_feed_group(0, "F1", "G1")
        add_data("two.com", log="1", index=1)
        set_feed_group(1, "F2", "G2")
        assert len(pfb_unbound.decisionDB) == 0, f"expected 0, got {len(pfb_unbound.decisionDB)!r}"  # before-state
        pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate("one.com.", qtype=RR_A), None)
        assert len(pfb_unbound.decisionDB) == 1, f"expected 1, got {len(pfb_unbound.decisionDB)!r}"
        pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate("two.com.", qtype=RR_A), None)
        assert len(pfb_unbound.decisionDB) == 1, (
            f"expected 1, got {len(pfb_unbound.decisionDB)!r}"
        )  # capped; one.com (LRU) evicted
        assert "two.com" in pfb_unbound.decisionDB, f"expected 'two.com' in {dict(pfb_unbound.decisionDB._d)!r}"
        assert "one.com" not in pfb_unbound.decisionDB, f"expected 'one.com' not in {dict(pfb_unbound.decisionDB._d)!r}"


class TestLruCache:
    def test_get_set_contains_len(self) -> None:
        c = pfb_unbound._LruCache(0)
        assert "a" not in c, f"expected 'a' not in {dict(c._d)!r}"
        assert c.get("a") is None, f"expected None, got {c.get('a')!r}"
        c["a"] = 1
        assert "a" in c and c["a"] == 1 and c.get("a") == 1 and len(c) == 1, (
            f"expected a==1 present and len==1, got c={dict(c._d)!r}"
        )

    @pytest.mark.parametrize("maxsize", [0, -1])
    def test_max_of_zero_or_less_still_bounds_the_cache_at_the_default(self, maxsize: int) -> None:
        # issue #4607: there is no "unlimited"; a maximum of 0 or below evicts at the 10,000 default.
        c = pfb_unbound._LruCache(maxsize)
        for i in range(20000):
            c[str(i)] = i
        assert len(c) == 10000, f"maxsize {maxsize}: 20000 distinct names, expected 10000 kept, got {len(c)}"
        assert "19999" in c and "9999" not in c, (
            f"maxsize {maxsize}: expected the newest name kept and the oldest evicted, got {list(c._d)[:3]!r}"
        )

    @pytest.mark.parametrize(("ini_max", "kept"), [("0", 10000), ("1000", 1000)])
    def test_ini_decisiondb_max_bounds_the_cache(
        self, tmp_path: Any, monkeypatch: Any, ini_max: str, kept: int
    ) -> None:
        # issue #4607: an ini written from a saved 0 must not leave the module's cache unbounded,
        # and a configured maximum must still reach it.
        (tmp_path / "pfb_unbound.ini").write_text(f"[MAIN]\npython_enable = false\ndecisiondb_max = {ini_max}\n")
        monkeypatch.chdir(tmp_path)
        # init_standard() replaces sys.stderr; register monkeypatch's auto-restore.
        monkeypatch.setattr(sys, "stderr", sys.stderr)
        pfb_unbound.pfb["mod_maxminddb_e"] = "stub"
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True
            cache = pfb_unbound.decisionDB
            for i in range(20000):
                cache[f"n{i}.example.org"] = i
            assert len(cache) == kept, (
                f"ini decisiondb_max = {ini_max}: 20000 distinct names, expected {kept} kept, got {len(cache)}"
            )
        finally:
            pfb_unbound.deinit(0)

    def test_evicts_lru_at_cap(self) -> None:
        c = pfb_unbound._LruCache(2)
        c["a"] = 1
        c["b"] = 2
        c["c"] = 3  # over cap -> evict the LRU ("a")
        assert "a" not in c and "b" in c and "c" in c and len(c) == 2, (
            f"expected a-absent, b/c-present, len==2, got c={dict(c._d)!r}"
        )

    def test_get_bumps_recency_keeps_hot(self) -> None:
        c = pfb_unbound._LruCache(2)
        c["a"] = 1
        c["b"] = 2
        assert c.get("a") == 1, f"expected 1, got {c.get('a')!r}"  # bump "a" -> MRU, so "b" becomes LRU
        c["c"] = 3
        assert "a" in c and "b" not in c and "c" in c, f"expected a/c-present, b-absent, got c={dict(c._d)!r}"

    def test_setitem_existing_bumps_recency(self) -> None:
        c = pfb_unbound._LruCache(2)
        c["a"] = 1
        c["b"] = 2
        c["a"] = 10  # update bumps "a" -> MRU
        c["c"] = 3
        assert c["a"] == 10 and "b" not in c and "c" in c, f"expected a==10, b-absent, c-present, got c={dict(c._d)!r}"

    def test_clear_and_delitem(self) -> None:
        c = pfb_unbound._LruCache(0)
        c["a"] = 1
        c["b"] = 2
        del c["a"]
        assert "a" not in c, f"expected 'a' not in {dict(c._d)!r}"
        c.clear()
        assert len(c) == 0 and "b" not in c, f"expected empty c without 'b', got c={dict(c._d)!r}"


# ---------------------------------------------------------------------------
# Oracle / property tests for pure domain-match helpers
# ---------------------------------------------------------------------------


class TestIterDomainSuffixes:
    def test_single_label(self) -> None:
        assert list(iter_domain_suffixes("com")) == ["com"], (
            f"expected ['com'], got {list(iter_domain_suffixes('com'))!r}"
        )

    def test_two_labels(self) -> None:
        assert list(iter_domain_suffixes("example.com")) == ["example.com", "com"], (
            f"expected ['example.com', 'com'], got {list(iter_domain_suffixes('example.com'))!r}"
        )

    def test_three_labels(self) -> None:
        assert list(iter_domain_suffixes("sub.example.com")) == ["sub.example.com", "example.com", "com"], (
            f"expected ['sub.example.com', 'example.com', 'com'], got {list(iter_domain_suffixes('sub.example.com'))!r}"
        )

    def test_empty_string(self) -> None:
        # Empty string has no dots; yields one item (the empty string itself)
        assert list(iter_domain_suffixes("")) == [""], f"expected [''], got {list(iter_domain_suffixes(''))!r}"


class TestFindZoneMatch:
    def test_exact_self_match(self) -> None:
        zone_db = {"example.com": {"log": "1", "index": 0, "band": 1}}
        matched, entry = find_zone_match("example.com", zone_db)
        assert matched == "example.com", f"expected 'example.com', got {matched!r}"
        assert entry == {"log": "1", "index": 0, "band": 1}, f"expected {'log': '1', 'index': 0}, got {entry!r}"

    def test_subdomain_matches_parent_zone(self) -> None:
        zone_db = {"example.com": {"log": "1", "index": 0, "band": 1}}
        matched, entry = find_zone_match("sub.example.com", zone_db)
        assert matched == "example.com", f"expected 'example.com', got {matched!r}"
        assert entry is not None, f"expected not None, got {entry!r}"

    def test_deep_subdomain_matches(self) -> None:
        zone_db = {"example.com": {"log": "1", "index": 0, "band": 1}}
        matched, entry = find_zone_match("a.b.example.com", zone_db)
        assert matched == "example.com", f"expected 'example.com', got {matched!r}"

    def test_no_match_returns_none_none(self) -> None:
        zone_db = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        matched, entry = find_zone_match("good.com", zone_db)
        assert matched is None, f"expected None, got {matched!r}"
        assert entry is None, f"expected None, got {entry!r}"

    def test_data_exact_not_wildcard(self) -> None:
        # dataDB uses exact only; simulate: zone_db contains 'evil.com'
        # but query is 'x.evil.com' — zone DOES match (wildcard incl. self),
        # while a separate exact-only check would not.
        # This test pins that find_zone_match IS the wildcard matcher.
        zone_db = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        matched, _ = find_zone_match("x.evil.com", zone_db)
        assert matched == "evil.com", f"expected 'evil.com', got {matched!r}"

    def test_matched_parent_string_correct(self) -> None:
        # b_eval = matched parent string; must be the zone key, not the query name
        zone_db = {"example.com": {"log": "1", "index": 0, "band": 1}}
        matched, _ = find_zone_match("deep.sub.example.com", zone_db)
        assert matched == "example.com", f"expected 'example.com', got {matched!r}"

    def test_most_specific_match_wins(self) -> None:
        # iter_domain_suffixes walks q_name → ... TLD, so first hit is most specific
        zone_db = {
            "sub.example.com": {"log": "1", "index": 1, "band": 1},
            "example.com": {"log": "1", "index": 2, "band": 1},
        }
        matched, entry = find_zone_match("sub.example.com", zone_db)
        assert matched == "sub.example.com", f"expected 'sub.example.com', got {matched!r}"
        assert entry["index"] == 1, f"expected 1, got {entry['index']!r}"


class TestWhitelistCheckDomain:
    def test_exact_match(self) -> None:
        white_db: dict = {"allowed.com": False}
        assert whitelist_check_domain("allowed.com", white_db, tld_seg=2) is True, (
            f"expected True, got {whitelist_check_domain('allowed.com', white_db, tld_seg=2)!r}"
        )

    def test_no_match(self) -> None:
        white_db: dict = {"other.com": False}
        assert whitelist_check_domain("allowed.com", white_db, tld_seg=2) is False, (
            f"expected False, got {whitelist_check_domain('allowed.com', white_db, tld_seg=2)!r}"
        )

    def test_www_strip(self) -> None:
        # "www.allowed.com" → strips "www." → checks "allowed.com"
        white_db: dict = {"allowed.com": False}
        assert whitelist_check_domain("www.allowed.com", white_db, tld_seg=2) is True, (
            f"expected True, got {whitelist_check_domain('www.allowed.com', white_db, tld_seg=2)!r}"
        )

    def test_www_strip_not_triggered_for_non_www(self) -> None:
        white_db: dict = {"allowed.com": False}
        assert whitelist_check_domain("sub.allowed.com", white_db, tld_seg=2) is False, (
            f"expected False, got {whitelist_check_domain('sub.allowed.com', white_db, tld_seg=2)!r}"
        )

    def test_suffix_walk_at_tld_seg_boundary_matches(self) -> None:
        # "sub.evil.com": suffix walk starts at "evil.com" (x=2, tld_seg=2) → match
        white_db: dict = {"evil.com": True}
        assert whitelist_check_domain("sub.evil.com", white_db, tld_seg=2) is True, (
            f"expected True, got {whitelist_check_domain('sub.evil.com', white_db, tld_seg=2)!r}"
        )

    def test_suffix_walk_below_tld_seg_does_not_match(self) -> None:
        # "evil.com": suffix walk starts at "com" (x=1, tld_seg=2) → 1 < 2 → no match
        white_db: dict = {"com": True}
        assert whitelist_check_domain("evil.com", white_db, tld_seg=2) is False, (
            f"expected False, got {whitelist_check_domain('evil.com', white_db, tld_seg=2)!r}"
        )

    def test_suffix_walk_with_high_tld_seg_blocks_intermediate(self) -> None:
        # "a.b.example.com" with tld_seg=3:
        #   suffix walk q starts at "b.example.com", x counts down from 3:
        #   x=3 >= 3 → check "b.example.com" (not in db)
        #   x=2 < 3 → skip "example.com"  (below tld_seg gate)
        white_db: dict = {"example.com": True}
        assert whitelist_check_domain("a.b.example.com", white_db, tld_seg=3) is False, (
            f"expected False, got {whitelist_check_domain('a.b.example.com', white_db, tld_seg=3)!r}"
        )

    def test_suffix_walk_respects_tld_seg_allows_higher(self) -> None:
        # Same domain but entry is at "b.example.com" (x=3 >= 3) → match
        white_db: dict = {"b.example.com": True}
        assert whitelist_check_domain("a.b.example.com", white_db, tld_seg=3) is True, (
            f"expected True, got {whitelist_check_domain('a.b.example.com', white_db, tld_seg=3)!r}"
        )


class TestFindNoaaaaWildcardParent:
    def test_exact_name_not_matched_by_wildcard_fn(self) -> None:
        # find_noaaaa_wildcard_parent starts from PARENT, so self is never checked
        noaaaa_db: dict = {"example.com": True}
        result = find_noaaaa_wildcard_parent("example.com", noaaaa_db)
        assert result is None, f"expected None, got {result!r}"

    def test_direct_parent_matched(self) -> None:
        noaaaa_db: dict = {"example.com": True}
        result = find_noaaaa_wildcard_parent("sub.example.com", noaaaa_db)
        assert result == "example.com", f"expected 'example.com', got {result!r}"

    def test_grandparent_matched(self) -> None:
        noaaaa_db: dict = {"example.com": True}
        result = find_noaaaa_wildcard_parent("a.b.example.com", noaaaa_db)
        assert result == "example.com", f"expected 'example.com', got {result!r}"

    def test_no_match_returns_none(self) -> None:
        noaaaa_db: dict = {"other.com": True}
        result = find_noaaaa_wildcard_parent("sub.example.com", noaaaa_db)
        assert result is None, f"expected None, got {result!r}"

    def test_wildcard_false_value_not_matched(self) -> None:
        # noaaaa_db.get(q) is truthy check; wildcard=False means value is False → not matched
        noaaaa_db: dict = {"example.com": False}
        result = find_noaaaa_wildcard_parent("sub.example.com", noaaaa_db)
        assert result is None, f"expected None, got {result!r}"

    @pytest.mark.parametrize("q_name", ["nas.lan", "printer.floor2.lan"])
    def test_single_label_parent_matched(self, q_name: str) -> None:
        # Issue #4094: a '.lan' row covers every name below it, as the No-AAAA help text says.
        result = find_noaaaa_wildcard_parent(q_name, {"lan": True})
        assert result == "lan", f"expected 'lan', got {result!r}"
        result = find_noaaaa_wildcard_parent(q_name, {"lan": False, "an": True})
        assert result is None, f"expected None, got {result!r}"


def _noaaaa_db(entries: dict[str, bool]) -> dict[str, bool]:
    """A {domain: wildcard} noAAAA dict (the runtime structure for noAAAA)."""
    return dict(entries)


class TestEvaluateNoaaaa:
    def test_exact_match_no_wildcard_flag(self) -> None:
        # wildcard=False → exact branch fires on presence (get(name) is not None)
        db = _noaaaa_db({"example.com": False})
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"

    def test_exact_match_wildcard_flag(self) -> None:
        db = _noaaaa_db({"example.com": True})
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"

    def test_wildcard_parent_matches_subdomain(self) -> None:
        db = _noaaaa_db({"example.com": True})
        assert evaluate_noaaaa("sub.example.com", db) is True, (
            f"expected True, got {evaluate_noaaaa('sub.example.com', db)!r}"
        )

    def test_wildcard_false_does_not_match_subdomain(self) -> None:
        # wildcard=False → wildcard-parent branch skips it (truthy check)
        db = _noaaaa_db({"example.com": False})
        assert evaluate_noaaaa("sub.example.com", db) is False, (
            f"expected False, got {evaluate_noaaaa('sub.example.com', db)!r}"
        )

    def test_no_match(self) -> None:
        db = _noaaaa_db({"other.com": True})
        assert evaluate_noaaaa("example.com", db) is False, (
            f"expected False, got {evaluate_noaaaa('example.com', db)!r}"
        )

    def test_self_not_matched_by_wildcard_branch(self) -> None:
        # wildcard branch is parent-only; exact branch handles self
        db = _noaaaa_db({"example.com": True})
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"


class TestHstsCheckDomain:
    def test_tld_in_hsts_tlds_returns_hsts_tld(self) -> None:
        hsts_db: dict = {}
        assert hsts_check_domain("example.app", hsts_db, ("app",), "app") == (True, "HSTS_TLD"), (
            f"expected (True, 'HSTS_TLD'), got {hsts_check_domain('example.app', hsts_db, ('app',), 'app')!r}"
        )

    def test_tld_not_in_hsts_tlds_falls_through(self) -> None:
        hsts_db: dict = {}
        result = hsts_check_domain("example.com", hsts_db, ("app",), "com")
        assert result == (False, "Python"), f"expected (False, 'Python'), got {result!r}"

    def test_exact_domain_in_hsts_db(self) -> None:
        hsts_db: dict = {"example.com": 0}
        result = hsts_check_domain("example.com", hsts_db, (), "com")
        assert result == (True, "HSTS"), f"expected (True, 'HSTS'), got {result!r}"

    def test_suffix_walk_hits_parent(self) -> None:
        # "sub.example.com" (2 dots): the walk checks "sub.example.com" (miss), steps
        # to "example.com" (hit) -- every parent suffix level is visited in order.
        hsts_db: dict = {"example.com": 0}
        result = hsts_check_domain("sub.example.com", hsts_db, (), "com")
        assert result == (True, "HSTS"), f"expected (True, 'HSTS'), got {result!r}"

    def test_every_parent_suffix_is_checked_for_hsts(self) -> None:
        # issue #713: the walk used to stride by -2, skipping every OTHER parent
        # suffix level. For "a.b.c.d" (3 dots) the buggy walk checked only
        # "a.b.c.d" and "b.c.d" -- it never reached "c.d" -- so a name whose HSTS
        # parent is exactly "c.d" incorrectly fell through to ("Python") instead of
        # ("HSTS"), forcing a VIP block instead of NULL for that HSTS-preloaded
        # parent (wrong TLS cert on the block page). The corrected stride-1 walk
        # checks every level ("a.b.c.d", "b.c.d", "c.d", "d") and finds it.
        hsts_db: dict = {"c.d": 0}
        result = hsts_check_domain("a.b.c.d", hsts_db, (), "d")
        assert result == (True, "HSTS"), f"expected (True, 'HSTS'), got {result!r}"

    def test_second_level_parent_suffix_matches(self) -> None:
        # The second suffix level checked ("b.c.d", one step up from the full name)
        # resolves to HSTS -- confirms the walk isn't only correct at the extremes.
        hsts_db: dict = {"b.c.d": 0}
        result = hsts_check_domain("a.b.c.d", hsts_db, (), "d")
        assert result == (True, "HSTS"), f"expected (True, 'HSTS'), got {result!r}"

    def test_bare_tld_suffix_is_checked(self) -> None:
        # issue #713: the walk must reach the LAST level -- the bare TLD label itself.
        # The buggy stride-2 walk for this 4-label name stopped two levels short of
        # "d" (it only ever reached "b.c.d"), so a parent HSTS entry at the bare TLD
        # was never found. Confirms the loop count now covers every suffix down to
        # (and including) the TLD.
        hsts_db: dict = {"d": 0}
        result = hsts_check_domain("a.b.c.d", hsts_db, (), "d")
        assert result == (True, "HSTS"), f"expected (True, 'HSTS'), got {result!r}"

    def test_no_match_returns_python(self) -> None:
        hsts_db: dict = {"other.com": 0}
        result = hsts_check_domain("example.com", hsts_db, (), "com")
        assert result == (False, "Python"), f"expected (False, 'Python'), got {result!r}"


class TestParseTldAllow:
    """issue #713: the MAIN-ini ``tld_allow_list`` value must parse to a CLEANED list so
    an empty/degenerate value is falsy -- the caller's guard (``tld_allow and
    tld_allow_list``) then correctly skips enabling the TLD-Allow blacklist gate instead
    of force-enabling it (the old ``!= ""`` list-vs-str compare was always True)."""

    def test_empty_value_parses_to_empty_list(self) -> None:
        assert parse_tld_allow("") == [], f"expected [], got {parse_tld_allow('')!r}"

    def test_whitespace_only_value_parses_to_empty_list(self) -> None:
        assert parse_tld_allow("   ") == [], f"expected [], got {parse_tld_allow('   ')!r}"

    def test_populated_value_parses_and_strips_entries(self) -> None:
        assert parse_tld_allow("com, net ,org") == ["com", "net", "org"], (
            f"expected ['com', 'net', 'org'], got {parse_tld_allow('com, net ,org')!r}"
        )

    def test_entries_are_lowercased(self) -> None:
        # issue #720: the value can carry the case-preserved system-domain TLD
        # (free-text `system/domain`, e.g. "MyLab.LOCAL" -> "LOCAL"); the membership
        # test compares against the lowercased qname label (RFC 4343), so the config
        # side must normalise at the same read boundary.
        assert parse_tld_allow("CoM, LOCAL") == ["com", "local"], (
            f"expected ['com', 'local'], got {parse_tld_allow('CoM, LOCAL')!r}"
        )

    def test_empty_parsed_list_does_not_enable_tld_blacklist(self) -> None:
        # Reproduces init_standard's guard verbatim: `if tld_allow and tld_allow_list:`.
        # An empty/degenerate TLD-Allow value must NOT force python_blacklist on.
        tld_allow_list = parse_tld_allow("")
        tld_allow = True
        assert bool(tld_allow and tld_allow_list) is False, (
            f"expected False, got {bool(tld_allow and tld_allow_list)!r}"
        )

    def test_populated_parsed_list_enables_tld_blacklist(self) -> None:
        tld_allow_list = parse_tld_allow("com,net")
        tld_allow = True
        assert bool(tld_allow and tld_allow_list) is True, f"expected True, got {bool(tld_allow and tld_allow_list)!r}"


class TestParseIniInt:
    """issue #713: ``config.getint()`` raises ``ValueError`` on a non-integer ini
    value. init_standard's ``python_tld_seg``/``decisiondb_max`` reads called it
    UNGUARDED, so a malformed ini value crashed the whole Unbound Python module at
    init. ``_parse_ini_int`` guards it (mirrors the existing ``regex_warn_ms``
    try/except-ValueError pattern) and reports failure via
    ``None`` instead of raising, so the caller keeps its current default."""

    def _config(self, value: str) -> ConfigParser:
        config = ConfigParser()
        config.read_string("[MAIN]\npython_tld_seg = {}\n".format(value))
        return config

    def test_malformed_value_returns_none_instead_of_raising(self) -> None:
        config = self._config("not-an-int")
        assert _parse_ini_int(config, "MAIN", "python_tld_seg") is None, (
            f"expected None, got {_parse_ini_int(config, 'MAIN', 'python_tld_seg')!r}"
        )

    def test_well_formed_value_parses_to_int(self) -> None:
        config = self._config("3")
        assert _parse_ini_int(config, "MAIN", "python_tld_seg") == 3, (
            f"expected 3, got {_parse_ini_int(config, 'MAIN', 'python_tld_seg')!r}"
        )

    def test_default_is_preserved_when_parse_fails(self) -> None:
        # Mirrors init_standard's call-site guard: only overwrite the current default
        # when the parse actually succeeded.
        current_default = 2
        config = self._config("garbage")
        parsed = _parse_ini_int(config, "MAIN", "python_tld_seg")
        result = parsed if parsed is not None else current_default
        assert result == current_default, f"expected {current_default!r}, got {result!r}"

    def test_default_is_replaced_when_parse_succeeds(self) -> None:
        current_default = 2
        config = self._config("9")
        parsed = _parse_ini_int(config, "MAIN", "python_tld_seg")
        result = parsed if parsed is not None else current_default
        assert result == 9, f"expected 9, got {result!r}"


class TestFeedSuffixPolicyIniRead:
    """issue #2371: init_standard()'s MAIN-section reads for psl_feed_private_policy /
    psl_feed_icann_policy. Drives the PRODUCTION boundary (a real ini file +
    init_standard()) rather than a copied implementation, mirroring
    test_adr28_cfg_adapters.py's _production_boundary helper for idn_mode."""

    def _read(self, tmp_path: Any, monkeypatch: Any, **options: str) -> tuple[str, str]:
        lines = ["[MAIN]", "python_enable = false"]
        for key, value in options.items():
            lines.append(f"{key} = {value}")
        (tmp_path / "pfb_unbound.ini").write_text("\n".join(lines) + "\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        pfb_unbound.pfb["mod_maxminddb_e"] = "stub"
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True
            return (
                pfb_unbound.pfb["psl_feed_private_policy"],
                pfb_unbound.pfb["psl_feed_icann_policy"],
            )
        finally:
            pfb_unbound.deinit(0)

    def test_absent_options_default_honor(self, tmp_path: Any, monkeypatch: Any) -> None:
        private, icann = self._read(tmp_path, monkeypatch)
        assert private == "honor"
        assert icann == "honor"

    def test_each_canonical_value_round_trips(self, tmp_path: Any, monkeypatch: Any) -> None:
        for value in ("ignore", "apex", "honor"):
            private, icann = self._read(
                tmp_path, monkeypatch, psl_feed_private_policy=value, psl_feed_icann_policy=value
            )
            assert private == value
            assert icann == value

    def test_independent_per_section_values(self, tmp_path: Any, monkeypatch: Any) -> None:
        private, icann = self._read(
            tmp_path, monkeypatch, psl_feed_private_policy="ignore", psl_feed_icann_policy="apex"
        )
        assert private == "ignore"
        assert icann == "apex"

    def test_empty_value_defaults_honor(self, tmp_path: Any, monkeypatch: Any) -> None:
        private, icann = self._read(tmp_path, monkeypatch, psl_feed_private_policy="", psl_feed_icann_policy="")
        assert private == "honor"
        assert icann == "honor"

    def test_garbage_value_defaults_honor(self, tmp_path: Any, monkeypatch: Any) -> None:
        private, icann = self._read(
            tmp_path, monkeypatch, psl_feed_private_policy="BOGUS", psl_feed_icann_policy="also-bogus"
        )
        assert private == "honor"
        assert icann == "honor"

    def test_uppercase_canonical_value_is_normalised(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Hostile-input row: 'APEX' must not be silently accepted as a different token,
        # nor rejected -- it is the recognised value, case-folded, same as idn_mode's read.
        private, icann = self._read(
            tmp_path, monkeypatch, psl_feed_private_policy="APEX", psl_feed_icann_policy="IGNORE"
        )
        assert private == "apex"
        assert icann == "ignore"


class TestResolveFeedGroup:
    def test_hit_returns_feed_and_group(self) -> None:
        fgidb = {0: {"feed": "MyFeed", "group": "MyGroup"}}
        assert resolve_feed_group(0, fgidb) == ("MyFeed", "MyGroup"), (
            f"expected ('MyFeed', 'MyGroup'), got {resolve_feed_group(0, fgidb)!r}"
        )

    def test_miss_returns_unknown_unknown(self) -> None:
        fgidb: dict = {}
        assert resolve_feed_group(99, fgidb) == ("Unknown", "Unknown"), (
            f"expected ('Unknown', 'Unknown'), got {resolve_feed_group(99, fgidb)!r}"
        )

    def test_none_index_returns_unknown(self) -> None:
        fgidb = {0: {"feed": "F", "group": "G"}}
        assert resolve_feed_group(None, fgidb) == ("Unknown", "Unknown"), (
            f"expected ('Unknown', 'Unknown'), got {resolve_feed_group(None, fgidb)!r}"
        )


# ---------------------------------------------------------------------------
# Randomized property test for pure matchers
# Seeded for reproducibility.
# ---------------------------------------------------------------------------


class TestPureMatcherProperties:
    """Fuzz pure matchers against brute-force reference impls; seed=42."""

    SEED = 42
    LABELS = ["a", "bb", "cc", "example", "evil", "sub", "www", "foo", "bar", "xyz"]
    TLDS = ["com", "net", "org", "io"]
    N_ENTRIES = 30
    N_QUERIES = 60

    def _rand_domain(self, rng: random.Random, max_labels: int = 4) -> str:
        n = rng.randint(1, max_labels)
        parts = [rng.choice(self.LABELS) for _ in range(n - 1)] + [rng.choice(self.TLDS)]
        return ".".join(parts)

    def test_find_zone_match_vs_brute_force(self) -> None:
        rng = random.Random(self.SEED)
        zone_db: dict = {}
        entries = [self._rand_domain(rng) for _ in range(self.N_ENTRIES)]
        for d in entries:
            zone_db[d] = {"log": "1", "index": 0, "band": 1}

        def brute_zone(q: str) -> str | None:
            # Check every suffix from most-specific to least-specific
            parts = q.split(".")
            for i in range(len(parts)):
                suffix = ".".join(parts[i:])
                if suffix in zone_db:
                    return suffix
            return None

        for _ in range(self.N_QUERIES):
            q = self._rand_domain(rng)
            expected = brute_zone(q)
            matched, _ = find_zone_match(q, zone_db)
            assert matched == expected, f"find_zone_match({q!r}) -> {matched!r}, expected {expected!r}"

    def test_whitelist_check_domain_vs_brute_force(self) -> None:
        rng = random.Random(self.SEED + 1)
        white_db: dict = {}
        entries = [self._rand_domain(rng) for _ in range(self.N_ENTRIES)]
        for d in entries:
            white_db[d] = False
        tld_seg = 2

        def brute_white(name: str) -> bool:
            if name in white_db:
                return True
            if name.startswith("www.") and name[4:] in white_db:
                return True
            parts = name.split(".")
            # suffix walk: start from parts[1:] down
            for i in range(1, len(parts)):
                suffix = ".".join(parts[i:])
                x = len(parts) - i  # remaining label count
                if x >= tld_seg and white_db.get(suffix):
                    return True
            return False

        for _ in range(self.N_QUERIES):
            q = self._rand_domain(rng)
            expected = brute_white(q)
            result = whitelist_check_domain(q, white_db, tld_seg)
            assert result == expected, f"whitelist_check_domain({q!r}) -> {result}, expected {expected}"

    def test_evaluate_noaaaa_vs_brute_force(self) -> None:
        rng = random.Random(self.SEED + 2)
        noaaaa_db: dict = {}
        entries = [self._rand_domain(rng) for _ in range(self.N_ENTRIES)]
        for d in entries:
            noaaaa_db[d] = rng.choice([True, False])

        def brute_noaaaa(q: str) -> bool:
            # Exact branch: presence check (is not None) — wildcard flag irrelevant
            if noaaaa_db.get(q) is not None:
                return True
            # Wildcard-parent branch: any parent, the last label included; wildcard=False does not match.
            labels = q.split(".")
            return any(noaaaa_db.get(".".join(labels[i:])) for i in range(1, len(labels)))

        for _ in range(self.N_QUERIES):
            q = self._rand_domain(rng)
            expected = brute_noaaaa(q)
            result = evaluate_noaaaa(q, noaaaa_db)
            assert result == expected, f"evaluate_noaaaa({q!r}) -> {result}, expected {expected}"


# ---------------------------------------------------------------------------
# Golden tests for evaluate_domain / evaluate_noaaaa orchestration
# These are the contract the trie-backed implementation must reproduce.
# ---------------------------------------------------------------------------


def _regex_entry(pattern: str) -> dict[str, Any]:
    """A block-regex DB value: every regex DB holds the ``{"re", "important", "band"}`` payload."""
    return {"re": re.compile(pattern), "important": False, "band": pfb_unbound.PRIO_FEED_BLOCK}


def _make_cfg(**overrides: Any) -> dict:
    """Return a minimal cfg dict with safe defaults; caller overrides as needed."""
    base = {
        "python_blocking": True,
        "dataDB": False,
        "zoneDB": False,
        "tld_allow": False,
        "tld_allow_list": [],
        "dnsbl_ipv4": "10.10.10.1",
        "dnsbl_ipv6": "::1",
        "python_idn": False,
        "regexDB": False,
        "userRegexDB": False,
        "allowRegexDB": False,
        "userAllowRegexDB": False,
        "whiteDB": False,
        "python_tld_seg": 2,
        "hstsDB": False,
        "hsts_tlds": ("app", "dev"),
    }
    base.update(overrides)
    return base


def _make_containers(**overrides: Any) -> dict:
    """Return a containers dict of the flat matching structures; the caller
    overrides individual ones (dataDB/zoneDB/whiteDB/hstsDB/regexDB/
    feedGroupIndexDB), matching what evaluate_domain reads."""
    base: dict = {
        "dataDB": {},
        "zoneDB": {},
        "whiteDB": {},
        "hstsDB": {},
        "regexDB": defaultdict(str),
        "userRegexDB": defaultdict(str),
        "allowRegexDB": defaultdict(str),
        "userAllowRegexDB": defaultdict(str),
        "feedGroupIndexDB": defaultdict(list),
    }
    base.update(overrides)
    return base


class TestEvaluateDomainGolden:
    def test_data_hit(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "BadFeed", "group": "BadGroup"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is False, f"expected False, got {dec.in_whitelist!r}"
        assert dec.b_type == "DNSBL", f"expected 'DNSBL', got {dec.b_type!r}"
        assert dec.b_eval == "evil.com", f"expected 'evil.com', got {dec.b_eval!r}"
        assert dec.feed == "BadFeed", f"expected 'BadFeed', got {dec.feed!r}"
        assert dec.group == "BadGroup", f"expected 'BadGroup', got {dec.group!r}"
        assert dec.log_type == "1", f"expected '1', got {dec.log_type!r}"
        assert dec.null_blocking is False, (
            f"expected False, got {dec.null_blocking!r}"
        )  # log_type="1" and not in_hsts -> null_blocking=False
        assert dec.nxdomain is False, (
            f"expected False, got {dec.nxdomain!r}"
        )  # VIP is neither null nor NXDOMAIN (issue #31 contrast)

    def test_data_exact_does_not_match_subdomain(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        containers = _make_containers(dataDB=data_db)
        cfg = _make_cfg(dataDB=True)
        dec = evaluate_domain("sub.evil.com", "sub.evil.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"

    def test_zone_hit_wildcard_incl_self(self) -> None:
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "ZoneFeed", "group": "ZoneGroup"}}
        containers = _make_containers(zoneDB=zone_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(zoneDB=True)
        # Self match
        dec_self = evaluate_domain("example.com", "example.com", "com", False, cfg, containers)
        assert dec_self.is_found is True, f"expected True, got {dec_self.is_found!r}"
        assert dec_self.b_type == "TLD", f"expected 'TLD', got {dec_self.b_type!r}"
        assert dec_self.b_eval == "example.com", f"expected 'example.com', got {dec_self.b_eval!r}"
        # Subdomain match
        dec_sub = evaluate_domain("sub.example.com", "sub.example.com", "com", False, cfg, containers)
        assert dec_sub.is_found is True, f"expected True, got {dec_sub.is_found!r}"
        assert dec_sub.b_type == "TLD", f"expected 'TLD', got {dec_sub.b_type!r}"
        assert dec_sub.b_eval == "example.com", (
            f"expected 'example.com', got {dec_sub.b_eval!r}"
        )  # matched parent, not query name

    def test_zone_b_eval_is_parent_not_query(self) -> None:
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        containers = _make_containers(zoneDB=zone_db)
        cfg = _make_cfg(zoneDB=True)
        dec = evaluate_domain("deep.sub.example.com", "deep.sub.example.com", "com", False, cfg, containers)
        assert dec.b_eval == "example.com", f"expected 'example.com', got {dec.b_eval!r}"

    def test_tld_allow(self) -> None:
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com", "net"])
        containers = _make_containers()
        # "com" NOT in allowed list → block
        dec = evaluate_domain("example.org", "example.org", "example", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "TLD_Allow", f"expected 'TLD_Allow', got {dec.feed!r}"
        assert dec.group == "DNSBL_TLD_Allow", f"expected 'DNSBL_TLD_Allow', got {dec.group!r}"

    def test_tld_allow_passthrough_when_tld_allowed(self) -> None:
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com"])
        containers = _make_containers()
        dec = evaluate_domain("example.com", "example.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"

    def test_tld_allow_empty_list_is_a_noop(self) -> None:
        """issue #713: an empty ``tld_allow_list`` (TLD-Allow enabled but no TLDs
        configured) must NOT block every domain. Pre-fix, ``tld not in []`` is
        always True, so this arm fired for any query regardless of tld -- the
        "empty TLD-Allow blocks all" bug, still reachable here even after the
        config-load ``python_blacklist`` enable guard was fixed, because this
        decision site only gates on ``cfg["tld_allow"]``."""
        cfg = _make_cfg(tld_allow=True, tld_allow_list=[])
        containers = _make_containers()
        dec = evaluate_domain("example.com", "example.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"

    def test_tld_allow_branches_both_ways_on_a_populated_list(self) -> None:
        """With a populated TLD-Allow list, a disallowed tld is still blocked
        (the empty-list guard must not swallow the real case) and an allowed
        tld still passes through."""
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com"])
        containers = _make_containers()

        dec_blocked = evaluate_domain("example.net", "example.net", "net", False, cfg, containers)
        assert dec_blocked.is_found is True, f"expected True, got {dec_blocked.is_found!r}"
        assert dec_blocked.feed == "TLD_Allow", f"expected 'TLD_Allow', got {dec_blocked.feed!r}"
        assert dec_blocked.group == "DNSBL_TLD_Allow", f"expected 'DNSBL_TLD_Allow', got {dec_blocked.group!r}"

        dec_allowed = evaluate_domain("example.com", "example.com", "com", False, cfg, containers)
        assert dec_allowed.is_found is False, f"expected False, got {dec_allowed.is_found!r}"

    def test_tld_allow_mixed_case_query_gets_same_verdict_as_lowercase(self) -> None:
        # #720: tld_allow_list is stored lowercase-only ("com"); operate() derives ``tld``
        # via get_tld(qstate), which reads production Unbound's qname_list -- carrying
        # the CLIENT's wire case (RFC 4343 case-insensitive compare, e.g. dns0x20). A
        # mixed-case query for an ALLOWED tld must resolve exactly like its lowercase
        # form, not be falsely TLD-Allow-blocked because the raw-case label ("CoM")
        # never matched the lowercase list.
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com"])
        containers = _make_containers()

        # Before-state: the lowercase wire form's tld ("com") is allowed -> passes.
        tld_lower = pfb_unbound.get_tld(make_qstate("example.com."))
        dec_lower = evaluate_domain("example.com", "example.com", tld_lower, False, cfg, containers)
        assert dec_lower.is_found is False, f"expected False, got {dec_lower.is_found!r}"

        # A mixed-case wire form of the SAME domain must get the SAME verdict.
        tld_mixed = pfb_unbound.get_tld(make_qstate("ExAmPlE.CoM."))
        assert tld_mixed == "com", f"expected 'com', got {tld_mixed!r}"
        dec_mixed = evaluate_domain("example.com", "example.com", tld_mixed, False, cfg, containers)
        assert dec_mixed.is_found is False, f"expected False, got {dec_mixed.is_found!r}"

    def test_idn_block(self) -> None:
        cfg = _make_cfg(python_idn=True)
        containers = _make_containers()
        dec = evaluate_domain("xn--evil.com", "xn--evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"
        assert dec.group == "DNSBL_IDN", f"expected 'DNSBL_IDN', got {dec.group!r}"

    def test_regex_block(self) -> None:
        regex_db: dict = {"bad-pattern": _regex_entry(r"tracker")}
        cfg = _make_cfg(regexDB=True)
        containers = _make_containers(regexDB=regex_db)
        dec = evaluate_domain("tracker.evil.com", "tracker.evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_Regex", f"expected 'DNSBL_Regex', got {dec.group!r}"
        assert dec.feed == "bad-pattern", f"expected 'bad-pattern', got {dec.feed!r}"

    def test_regex_not_evaluated_for_empty_qname(self) -> None:
        # An empty q_name must not be run against the regex set. This preserves
        # the pre-ADR `pfb_regex_match` guard (`if q_name:`); an empty-matching
        # pattern (e.g. r"") would otherwise spuriously flag an empty query.
        regex_db: dict = {"match-all": _regex_entry(r"")}
        cfg = _make_cfg(regexDB=True)
        containers = _make_containers(regexDB=regex_db)
        dec = evaluate_domain("", "", "", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"

    def test_regex_first_matching_pattern_wins(self) -> None:
        # Linear scan over regex_db.items() in insertion order; first hit wins.
        regex_db: dict = {"first": _regex_entry(r"foo"), "second": _regex_entry(r"bar")}
        cfg = _make_cfg(regexDB=True)
        containers = _make_containers(regexDB=regex_db)
        dec = evaluate_domain("barfoo.com", "barfoo.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "first", f"expected 'first', got {dec.feed!r}"

    def test_whitelist_override(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        white_db: dict = {"evil.com": False}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, whiteDB=white_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, whiteDB=True)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"
        # Whitelisted → null_blocking stays True (default), b_type stays "DNSBL"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"

    def test_hsts_null_blocking(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        hsts_db: dict = {"evil.com": 0}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, hstsDB=hsts_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, hstsDB=True, hsts_tlds=())
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_hsts is True, f"expected True, got {dec.in_hsts!r}"
        assert dec.p_type == "HSTS", f"expected 'HSTS', got {dec.p_type!r}"
        # in_hsts → null_blocking stays True even though log_type="1"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"

    def test_hsts_tld_null_blocking(self) -> None:
        data_db: dict = {"evil.app": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, hstsDB=True, hsts_tlds=("app",))
        dec = evaluate_domain("evil.app", "evil.app", "app", False, cfg, containers)
        assert dec.in_hsts is True, f"expected True, got {dec.in_hsts!r}"
        assert dec.p_type == "HSTS_TLD", f"expected 'HSTS_TLD', got {dec.p_type!r}"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"

    def test_hsts_tld_mixed_case_query_still_null_blocks(self) -> None:
        # #720: hsts_tlds is stored lowercase-only ("app"); a mixed-case query under
        # an HSTS TLD must still trip the NULL-block override (p_type HSTS_TLD, same
        # as its lowercase form) -- not fall through to a VIP block and serve the
        # block page under the wrong certificate (an HSTS violation) because
        # get_tld() returned the raw wire-case label.
        data_db: dict = {"evil.app": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, hstsDB=True, hsts_tlds=("app",))

        # Before-state: the lowercase wire form's tld ("app") trips the override.
        tld_lower = pfb_unbound.get_tld(make_qstate("evil.app."))
        dec_lower = evaluate_domain("evil.app", "evil.app", tld_lower, False, cfg, containers)
        assert dec_lower.in_hsts is True, f"expected True, got {dec_lower.in_hsts!r}"
        assert dec_lower.p_type == "HSTS_TLD", f"expected 'HSTS_TLD', got {dec_lower.p_type!r}"
        assert dec_lower.null_blocking is True, f"expected True, got {dec_lower.null_blocking!r}"

        # A mixed-case wire form of the SAME domain must get the SAME override.
        tld_mixed = pfb_unbound.get_tld(make_qstate("Evil.APP."))
        assert tld_mixed == "app", f"expected 'app', got {tld_mixed!r}"
        dec_mixed = evaluate_domain("evil.app", "evil.app", tld_mixed, False, cfg, containers)
        assert dec_mixed.in_hsts is True, f"expected True, got {dec_mixed.in_hsts!r}"
        assert dec_mixed.p_type == "HSTS_TLD", f"expected 'HSTS_TLD', got {dec_mixed.p_type!r}"
        assert dec_mixed.null_blocking is True, f"expected True, got {dec_mixed.null_blocking!r}"

    def test_cname_b_type_suffix(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True)
        dec = evaluate_domain("evil.com", "original.com", "com", True, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.b_type == "DNSBL_CNAME", f"expected 'DNSBL_CNAME', got {dec.b_type!r}"

    def test_not_found_returns_default_decision(self) -> None:
        containers = _make_containers()
        cfg = _make_cfg()
        dec = evaluate_domain("notblocked.com", "notblocked.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"
        assert dec.in_whitelist is False, f"expected False, got {dec.in_whitelist!r}"
        assert dec.in_hsts is False, f"expected False, got {dec.in_hsts!r}"
        assert dec.feed == "Unknown", f"expected 'Unknown', got {dec.feed!r}"
        assert dec.group == "Unknown", f"expected 'Unknown', got {dec.group!r}"
        assert dec.b_eval == "", f"expected '', got {dec.b_eval!r}"
        assert dec.b_type == "Python", f"expected 'Python', got {dec.b_type!r}"
        assert dec.p_type == "Python", f"expected 'Python', got {dec.p_type!r}"
        # null_blocking stays True when not found (no DNSBL response sent)
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"

    def test_python_blocking_false_skips_data_zone(self) -> None:
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        containers = _make_containers(dataDB=data_db)
        cfg = _make_cfg(dataDB=True, python_blocking=False)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"

    def test_log_type_2_does_not_change_null_blocking(self) -> None:
        # log_type != "1" → null_blocking stays True (default)
        data_db: dict = {"evil.com": {"log": "2", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.null_blocking is True, (
            f"expected True, got {dec.null_blocking!r}"
        )  # log_type="2" != "1" → no null_blocking flip
        assert dec.nxdomain is False, (
            f"expected False, got {dec.nxdomain!r}"
        )  # null block is not NXDOMAIN (issue #31 contrast)


class TestEvaluateDomainNxdomain:
    """Issue #31: log_type "3"/"4" select the NXDOMAIN block shape in evaluate_domain.

    Scenario: a DNSBL data hit whose per-list Logging/Blocking mode is one of the two
    new NXDOMAIN variants.
      Background: a feed entry for evil.com mapped to feed F / group G.
      Given the entry's log flag is "3" (NXDOMAIN logging) or "4" (NXDOMAIN no logging)
      When evaluate_domain resolves the block
      Then dec.nxdomain is True, dec.null_blocking stays True (no 0.0.0.0 reply), and
           dec.log_type carries the raw flag through for the logger to branch on.
    Branch coverage pairs these against the VIP ("1", nxdomain False) and null ("2",
    nxdomain False) cases above, proving "3"/"4" is a real, distinct branch.
    """

    def _dec(self, log: str, **cfg_kw: Any) -> Any:
        # Given a single-entry dataDB whose log flag is `log`
        data_db: dict = {"evil.com": {"log": log, "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, **cfg_kw)
        # When the domain is evaluated
        return evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)

    def test_log_type_3_selects_nxdomain_logging(self) -> None:
        dec = self._dec("3")
        # Then it is a block flagged NXDOMAIN, not a null/VIP reply
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.nxdomain is True, f"expected True, got {dec.nxdomain!r}"
        assert dec.null_blocking is True, (
            f"expected True, got {dec.null_blocking!r}"
        )  # no synthesized 0.0.0.0 / VIP record
        assert dec.log_type == "3", f"expected '3', got {dec.log_type!r}"  # logger logs this variant

    def test_log_type_4_selects_nxdomain_no_logging(self) -> None:
        dec = self._dec("4")
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.nxdomain is True, f"expected True, got {dec.nxdomain!r}"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"
        assert dec.log_type == "4", f"expected '4', got {dec.log_type!r}"  # logger silences this variant

    def test_nxdomain_does_not_inherit_hsts_attribution(self) -> None:
        # NXDOMAIN avoids the TLS handshake HSTS guards, so the HSTS null-override
        # (which forces a VIP "1" block to null) must NOT touch an NXDOMAIN block AND
        # the block must not be MISreported as HSTS in the logs (issue #31 / PR review).
        # Given evil.com is in the HSTS DB AND its mode is NXDOMAIN-logging ("3") --
        # hsts_check_domain WILL match it, so without the clear it would set in_hsts/p_type.
        data_db: dict = {"evil.com": {"log": "3", "index": 0, "band": 1}}
        hsts_db: dict = {"evil.com": 0}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, hstsDB=hsts_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, hstsDB=True, hsts_tlds=())
        # When evaluated
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        # Then the block stays NXDOMAIN (not reshaped to null/VIP) AND reports as a clean
        # Python block -- the HSTS attribution is cleared, not carried into the decision.
        assert dec.nxdomain is True, f"expected True, got {dec.nxdomain!r}"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"
        assert dec.in_hsts is False, (
            f"expected False, got {dec.in_hsts!r}"
        )  # HSTS membership did not influence NXDOMAIN -> cleared
        assert dec.p_type == "Python", (
            f"expected 'Python', got {dec.p_type!r}"
        )  # mislabeled "HSTS"/"HSTS_TLD" before the fix


class TestEvaluateDomainNodata:
    """Issue #3243: log_type "5"/"6" select the NODATA block shape -- RFC 2308 Type-2
    NOERROR/empty-answer/SOA-in-AUTHORITY -- distinct from both the null ("0"/"2") and
    NXDOMAIN ("3"/"4") shapes. NODATA never triggers a TLS handshake either (no address
    RR is ever synthesized for it), so the HSTS null-override that only applies to the
    VIP ("1") shape must not leak HSTS attribution into a "5"/"6" block's p_type/in_hsts
    -- the same reporting-accuracy fix issue #31 made for NXDOMAIN.
    """

    def _dec(self, log: str, **cfg_kw: Any) -> Any:
        data_db: dict = {"evil.com": {"log": log, "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, **cfg_kw)
        return evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_log_type_is_not_reshaped_to_nxdomain(self, log_flag: str) -> None:
        dec = self._dec(log_flag)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"
        assert dec.log_type == log_flag, f"expected {log_flag!r}, got {dec.log_type!r}"

    @pytest.mark.parametrize("log_flag", ["5", "6"])
    def test_nodata_does_not_inherit_hsts_attribution(self, log_flag: str) -> None:
        # Given evil.com is in the HSTS DB AND its mode is NODATA ("5"/"6") --
        # hsts_check_domain WILL match it, so without a clear it sets in_hsts/p_type.
        data_db: dict = {"evil.com": {"log": log_flag, "index": 0, "band": 1}}
        hsts_db: dict = {"evil.com": 0}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, hstsDB=hsts_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, hstsDB=True, hsts_tlds=())
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"
        assert dec.in_hsts is False, f"expected False, got {dec.in_hsts!r}"
        assert dec.p_type == "Python", f"expected 'Python', got {dec.p_type!r}"


class TestEvaluateNoaaaGolden:
    def test_exact_match(self) -> None:
        db = _noaaaa_db({"example.com": False})
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"

    def test_exact_match_wildcard_true(self) -> None:
        db = _noaaaa_db({"example.com": True})
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"

    def test_wildcard_parent_matches_child(self) -> None:
        db = _noaaaa_db({"example.com": True})
        assert evaluate_noaaaa("sub.example.com", db) is True, (
            f"expected True, got {evaluate_noaaaa('sub.example.com', db)!r}"
        )

    def test_wildcard_false_parent_does_not_match_child(self) -> None:
        db = _noaaaa_db({"example.com": False})
        assert evaluate_noaaaa("sub.example.com", db) is False, (
            f"expected False, got {evaluate_noaaaa('sub.example.com', db)!r}"
        )

    def test_no_entry(self) -> None:
        db = _noaaaa_db({})
        assert evaluate_noaaaa("example.com", db) is False, (
            f"expected False, got {evaluate_noaaaa('example.com', db)!r}"
        )

    def test_parent_only_semantics_self_requires_exact_key(self) -> None:
        # Wildcard on "example.com" does NOT match self via wildcard branch;
        # exact branch handles self. Both give True but via different paths.
        db = _noaaaa_db({"example.com": True})
        # "example.com" itself: exact branch fires → True
        assert evaluate_noaaaa("example.com", db) is True, f"expected True, got {evaluate_noaaaa('example.com', db)!r}"
        # "sub.example.com": wildcard-parent branch fires → True
        assert evaluate_noaaaa("sub.example.com", db) is True, (
            f"expected True, got {evaluate_noaaaa('sub.example.com', db)!r}"
        )
        # A domain with only the sub key (wildcard) should match deeper sub
        db2 = _noaaaa_db({"sub.example.com": True})
        # "deep.sub.example.com": parent chain includes "sub.example.com" → True
        assert evaluate_noaaaa("deep.sub.example.com", db2) is True, (
            f"expected True, got {evaluate_noaaaa('deep.sub.example.com', db2)!r}"
        )


# ---------------------------------------------------------------------------
# ADR-02: Python-only DNSBL invariant tests
#
# ADR-02 removes the native Unbound DNSBL mode and pins python_blocking=True
# permanently in the generated .ini config (PHP always emits "python_blocking = on").
# These tests verify:
#   (a) the evaluate_domain contract for the now-invariant python_blocking=True path,
#   (b) that secondary matchers (regex, IDN, TLD-Allow) sit OUTSIDE the
#       python_blocking gate and therefore fire regardless of that flag, and
#   (c) that data-DB lookup takes priority over zone-DB lookup, and that
#       whitelist overrides both data and zone matches.
# ---------------------------------------------------------------------------


class TestADR02PythonOnlyBlocking:
    """Regression tests for the ADR-02 'Python is the sole DNSBL implementation'
    invariant.  python_blocking is always True at runtime after ADR-02; the tests
    below verify the evaluate_domain contract for that path and pin its edge cases."""

    # ------------------------------------------------------------------
    # Positive-path: python_blocking=True (the post-ADR-02 only state)
    # ------------------------------------------------------------------

    def test_python_blocking_true_enables_data_lookup(self) -> None:
        # With python_blocking=True (the ADR-02 invariant), an exact domain in
        # dataDB is found and returned as a DNSBL block.
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "TestFeed", "group": "TestGroup"}}
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True)  # python_blocking defaults to True
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.b_type == "DNSBL", f"expected 'DNSBL', got {dec.b_type!r}"
        assert dec.b_eval == "evil.com", f"expected 'evil.com', got {dec.b_eval!r}"
        assert dec.feed == "TestFeed", f"expected 'TestFeed', got {dec.feed!r}"

    def test_python_blocking_true_enables_zone_lookup(self) -> None:
        # Zone/wildcard lookup is also inside the python_blocking gate.
        # Subdomain of a zone entry → found via zone path.
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "ZoneFeed", "group": "ZoneGroup"}}
        containers = _make_containers(zoneDB=zone_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(zoneDB=True)  # python_blocking defaults to True
        dec = evaluate_domain("deep.sub.example.com", "deep.sub.example.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.b_type == "TLD", f"expected 'TLD', got {dec.b_type!r}"
        assert dec.b_eval == "example.com", f"expected 'example.com', got {dec.b_eval!r}"
        assert dec.feed == "ZoneFeed", f"expected 'ZoneFeed', got {dec.feed!r}"

    def test_data_lookup_takes_priority_over_zone_when_both_match(self) -> None:
        # When a domain appears in BOTH dataDB (exact) and zoneDB (wildcard),
        # data is checked first (evaluate_domain lines 1471 before 1481).
        # After ADR-02 this ordering is always active because python_blocking=True.
        data_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        zone_db: dict = {"example.com": {"log": "1", "index": 1, "band": 1}}
        fgi_db: dict = {
            0: {"feed": "DataFeed", "group": "DataGroup"},
            1: {"feed": "ZoneFeed", "group": "ZoneGroup"},
        }
        containers = _make_containers(dataDB=data_db, zoneDB=zone_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, zoneDB=True)
        dec = evaluate_domain("example.com", "example.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.b_type == "DNSBL", f"expected 'DNSBL', got {dec.b_type!r}"  # data path wins, not zone/TLD
        assert dec.feed == "DataFeed", f"expected 'DataFeed', got {dec.feed!r}"
        assert dec.group == "DataGroup", f"expected 'DataGroup', got {dec.group!r}"

    def test_zone_lookup_fires_only_when_data_misses(self) -> None:
        # If a domain is absent from dataDB (even when the flag is enabled) but
        # present in zoneDB, the zone path fires as a fallback.
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "ZoneFeed", "group": "ZoneGroup"}}
        # dataDB flag enabled but backing dict is empty → miss → falls through to zoneDB
        containers = _make_containers(zoneDB=zone_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, zoneDB=True)
        dec = evaluate_domain("sub.example.com", "sub.example.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.b_type == "TLD", f"expected 'TLD', got {dec.b_type!r}"
        assert dec.b_eval == "example.com", f"expected 'example.com', got {dec.b_eval!r}"

    def test_empty_dbs_with_python_blocking_true_returns_not_found(self) -> None:
        # python_blocking=True does not block anything by itself; it only enables
        # the lookup paths.  With no entries in any DB, the result is not_found.
        containers = _make_containers()
        cfg = _make_cfg(dataDB=True, zoneDB=True)
        dec = evaluate_domain("innocent.com", "innocent.com", "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"
        assert dec.null_blocking is True, (
            f"expected True, got {dec.null_blocking!r}"
        )  # no block sent → null_blocking stays True

    # ------------------------------------------------------------------
    # Whitelist overrides: both data and zone matches are overridable
    # ------------------------------------------------------------------

    def test_whitelist_overrides_data_match(self) -> None:
        # An exact whitelist entry suppresses a data-path block.
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        white_db: dict = {"evil.com": False}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        containers = _make_containers(dataDB=data_db, whiteDB=white_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(dataDB=True, whiteDB=True)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"  # whitelisted → no DNSBL response

    def test_whitelist_overrides_zone_match(self) -> None:
        # A whitelisted subdomain is not blocked even when its parent zone entry
        # would otherwise match.  Confirms the whitelist check runs after is_found
        # regardless of which lookup path (data or zone) set is_found.
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        white_db: dict = {"sub.example.com": False}
        fgi_db: dict = {0: {"feed": "ZoneFeed", "group": "ZoneGroup"}}
        containers = _make_containers(zoneDB=zone_db, whiteDB=white_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(zoneDB=True, whiteDB=True)
        dec = evaluate_domain("sub.example.com", "sub.example.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"

    def test_wildcard_whitelist_overrides_zone_match_for_subdomain(self) -> None:
        # A wildcard whitelist entry (wildcard=True) covers the domain and its
        # children.  A zone match on the parent should still be suppressed for a
        # whitelisted subdomain.
        zone_db: dict = {"example.com": {"log": "1", "index": 0, "band": 1}}
        white_db: dict = {"example.com": True}  # wildcard: covers *.example.com too
        fgi_db: dict = {0: {"feed": "ZF", "group": "ZG"}}
        containers = _make_containers(zoneDB=zone_db, whiteDB=white_db, feedGroupIndexDB=fgi_db)
        cfg = _make_cfg(zoneDB=True, whiteDB=True)
        dec = evaluate_domain("deep.sub.example.com", "deep.sub.example.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"

    # ------------------------------------------------------------------
    # Secondary matchers are OUTSIDE the python_blocking gate
    # They run regardless of python_blocking value.
    # ------------------------------------------------------------------

    def test_regex_still_evaluates_when_python_blocking_is_false(self) -> None:
        # Regex matching sits after the `if cfg["python_blocking"]:` block, so it
        # fires even when python_blocking=False.  (In practice, python_blocking is
        # now always True after ADR-02; this test pins that the gate boundary is
        # not accidentally moved.)
        regex_db: dict = {"bad-pattern": _regex_entry(r"malicious")}
        containers = _make_containers(regexDB=regex_db)
        cfg = _make_cfg(regexDB=True, python_blocking=False)
        dec = evaluate_domain("malicious.tracker.com", "malicious.tracker.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_Regex", f"expected 'DNSBL_Regex', got {dec.group!r}"
        assert dec.feed == "bad-pattern", f"expected 'bad-pattern', got {dec.feed!r}"

    def test_idn_still_evaluates_when_python_blocking_is_false(self) -> None:
        # IDN detection is likewise outside the gate.
        containers = _make_containers()
        cfg = _make_cfg(python_idn=True, python_blocking=False)
        dec = evaluate_domain("xn--test.com", "xn--test.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_IDN", f"expected 'DNSBL_IDN', got {dec.group!r}"
        assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"

    def test_tld_allow_still_evaluates_when_python_blocking_is_false(self) -> None:
        # TLD-Allow also lives outside the python_blocking gate.
        containers = _make_containers()
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com", "net"], python_blocking=False)
        # "org" is not in the allowed list → fires TLD-Allow block
        dec = evaluate_domain("example.org", "example.org", "example", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_TLD_Allow", f"expected 'DNSBL_TLD_Allow', got {dec.group!r}"
        assert dec.feed == "TLD_Allow", f"expected 'TLD_Allow', got {dec.feed!r}"

    def test_data_skipped_but_regex_fires_when_python_blocking_false(self) -> None:
        # Compound case: python_blocking=False disables data/zone lookups but regex
        # still runs, producing a block via a different code path.
        data_db: dict = {"evil.com": {"log": "1", "index": 0, "band": 1}}
        regex_db: dict = {"catch-evil": _regex_entry(r"evil")}
        containers = _make_containers(dataDB=data_db, regexDB=regex_db)
        cfg = _make_cfg(dataDB=True, regexDB=True, python_blocking=False)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_Regex", (
            f"expected 'DNSBL_Regex', got {dec.group!r}"
        )  # regex fired, NOT the data-path DNSBL entry
        assert dec.b_type != "DNSBL", f"expected != 'DNSBL', got {dec.b_type!r}"  # confirm data path was skipped

    # ------------------------------------------------------------------
    # operate() integration: pfb["python_blocking"] is passed into cfg
    # ------------------------------------------------------------------

    def test_operate_blocks_when_python_blocking_true(self, monkeypatch: Any) -> None:
        # ADR-02 guarantee: pfb["python_blocking"] is always True at runtime.
        # operate() copies pfb["python_blocking"] into the cfg dict forwarded to
        # evaluate_domain.  Verify that the end-to-end operate() call blocks a
        # domain in dataDB when python_blocking=True.
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_data("adr02-blocked.com", log="1", index=0)
        set_feed_group(0, "ADR02Feed", "ADR02Group")
        qstate = make_qstate("adr02-blocked.com.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(pfb_unbound.pfb["dnsbl_ipv4"] in a for a in answers), f"expected a match in {answers!r}"

    def test_operate_does_not_block_when_python_blocking_false(self, monkeypatch: Any) -> None:
        # Boundary check: with python_blocking=False in the pfb global (the old
        # native-Unbound state, no longer reachable after ADR-02), operate() must
        # not block an exact-data entry — confirming the gate in evaluate_domain is
        # the single control point.
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = False
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_data("adr02-not-blocked.com", log="1", index=0)
        set_feed_group(0, "ADR02Feed", "ADR02Group")
        qstate = make_qstate("adr02-not-blocked.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        # Without python_blocking, the domain is memoized as an allow and passed through
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        dec = pfb_unbound.decisionDB.get("adr02-not-blocked.com")
        assert dec is not None and not _is_block(dec), (
            f"expected dec-not-None and not blocked, got dec={dec!r}, blocked={_is_block(dec)!r}"
        )

    def test_operate_zone_block_with_python_blocking_true(self, monkeypatch: Any) -> None:
        # Wildcard/zone blocking via operate() with the ADR-02 invariant state.
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda *a: None)
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        add_zone("blocked-zone.net", log="1", index=0)
        set_feed_group(0, "ZoneFeed", "ZoneGroup")
        qstate = make_qstate("any.subdomain.blocked-zone.net.", qtype=RR_A)
        rcd = pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert rcd is True, f"expected True, got {rcd!r}"
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        entry = pfb_unbound.decisionDB.get("any.subdomain.blocked-zone.net")
        assert entry is not None, f"expected not None, got {entry!r}"
        assert entry.dnsbl.b_type == "TLD", f"expected 'TLD', got {entry.dnsbl.b_type!r}"
        assert entry.dnsbl.feed == "ZoneFeed", f"expected 'ZoneFeed', got {entry.dnsbl.feed!r}"


class TestClassifyTldWildcardOffEmptyOracle:
    """issue #1255: DNSBL Wildcard Blocking (TLD) OFF must force EXACT matching
    for every domain, including a bare 2-label registrable name -- the dcnt==2
    branch never consulted ``tlds``, so an empty oracle alone did not gate it.

    Scenario: TLD-Wildcard toggled OFF (empty oracle) vs ON (oracle loaded)
      Given a 2-label domain (evil.com) and a 3-label public-suffix domain
        (example.co.uk)
      When the oracle is empty (OFF)  Then both classify as exact DATA
      When the oracle is populated (ON)  Then both classify as wildcard ZONE
        (unchanged, proving the guard only fires when the oracle is empty)
    """

    def test_tld_wildcard_off_empty_oracle_two_label_is_data(self) -> None:
        # Before the #1255 fix this returned (DNSBL_CLASS_ZONE, "evil.com") --
        # the RED proof: the dcnt==2 branch never consulted tlds.
        assert tld_wildcard_classify("evil.com", pfb_unbound.PslRules(), set()) == (DNSBL_CLASS_DATA, "evil.com"), (
            f"expected {(DNSBL_CLASS_DATA, 'evil.com')!r}, got "
            f"{tld_wildcard_classify('evil.com', pfb_unbound.PslRules(), set())!r}"
        )

    def test_tld_wildcard_off_empty_oracle_public_suffix_is_data(self) -> None:
        assert tld_wildcard_classify("example.co.uk", pfb_unbound.PslRules(), set()) == (
            DNSBL_CLASS_DATA,
            "example.co.uk",
        ), (
            f"expected {(DNSBL_CLASS_DATA, 'example.co.uk')!r}, got "
            f"{tld_wildcard_classify('example.co.uk', pfb_unbound.PslRules(), set())!r}"
        )

    def test_two_label_domain_stays_zone_when_oracle_populated(self) -> None:
        # Before-state proven above (empty oracle -> DATA); with the SAME domain
        # and a populated oracle, the guard must not fire -- ON-side is unchanged.
        tlds = _psl_rules(["com"])
        assert tld_wildcard_classify("evil.com", tlds, set()) == (DNSBL_CLASS_ZONE, "evil.com"), (
            f"expected {(DNSBL_CLASS_ZONE, 'evil.com')!r}, got {tld_wildcard_classify('evil.com', tlds, set())!r}"
        )


class TestAbpWildcardUnaffectedByTldWildcardToggle:
    """issue #1255: reconcile()/ABP explicit-wildcard classification (||host^) is
    driven by the ABP anchor shape (parse_abp), never by ``tlds`` -- the
    TLD-Wildcard toggle (an empty vs. populated oracle) must leave it unchanged
    in BOTH states, proving no ABP regression from the tld_wildcard_classify() guard.

    Scenario: TLD-Wildcard toggled OFF (empty oracle) vs ON (oracle populated)
      Given an ABP feed line ``||evil.com^`` (explicit wildcard anchor)
      When the oracle is empty (OFF)  Then it still lands in zone_db
      When the oracle is populated (ON)  Then it still lands in zone_db (unchanged)
    """

    def _build(self, tld_master: list[str]) -> pfb_unbound.BuildResult:
        manifest = {"feeds": [{"raw": "f.raw", "feed": "F", "group": "G", "log_flag": "1"}]}
        config: dict[str, object] = {
            "psl_rules": _psl_rules(tld_master),
            "tld_wildcard_blacklist": [],
            "tld_wildcard_exclusion": [],
            "user_whitelist": [],
        }
        return pfb_unbound.build(manifest, config, line_reader=lambda raw: ["||evil.com^"])

    def test_abp_explicit_wildcard_is_zone_with_oracle_empty(self) -> None:
        result = self._build([])
        assert "evil.com" in result.zone_db, (
            f"||evil.com^ must stay ZONE with an empty oracle (TLD-Wildcard OFF), got {sorted(result.zone_db)!r}"
        )

    def test_abp_explicit_wildcard_is_zone_with_oracle_populated(self) -> None:
        result = self._build(["com"])
        assert "evil.com" in result.zone_db, (
            f"||evil.com^ must stay ZONE with a populated oracle (TLD-Wildcard ON), got {sorted(result.zone_db)!r}"
        )


class TestTldWildcardClassifyTwoLabelPublicSuffix:
    """A 2-label domain that is ITSELF a known public suffix (com.br, co.uk,
    gov.br, ...) exact-blocks the apex only (DATA) -- never silently skipped,
    never promoted to a wildcard ZONE that would block the WHOLE suffix (every
    registrant under it). Any other 2-label domain still wildcards (#1256).
    """

    # A realistic oracle shape: bare single-label TLDs coexist with 2-label
    # suffixes, exactly as the real PSL-derived dnsbl_psl ships them (see
    # tests/fixtures/adr06_golden/tld_master.txt: com/net/org/co.uk on adjacent
    # lines). "xn--p1ai.xn--80asehdb" is a synthetic-but-PSL-shaped (per-label
    # punycode, ADR-08/#914 "xn-- stays iTLD") 2-label suffix -- classify() treats
    # a suffix as an opaque string, so no real PSL entry is needed to pin this.
    _SUFFIXES = ["com", "net", "org", "uk", "br", "co.uk", "com.br", "gov.br", "xn--p1ai.xn--80asehdb"]

    def _tlds(self) -> pfb_unbound.PslRules:
        return _psl_rules(self._SUFFIXES)

    def test_com_br_bare_suffix_is_exact_data(self) -> None:
        assert tld_wildcard_classify("com.br", self._tlds(), set()) == (DNSBL_CLASS_DATA, "com.br")

    def test_co_uk_bare_suffix_is_exact_data(self) -> None:
        assert tld_wildcard_classify("co.uk", self._tlds(), set()) == (DNSBL_CLASS_DATA, "co.uk")

    def test_gov_br_bare_suffix_is_exact_data(self) -> None:
        assert tld_wildcard_classify("gov.br", self._tlds(), set()) == (DNSBL_CLASS_DATA, "gov.br")

    def test_evil_com_two_label_non_suffix_still_wildcards(self) -> None:
        # evil.com is a registrable domain UNDER the "com" suffix, not a suffix
        # itself -- it must still wildcard.
        assert tld_wildcard_classify("evil.com", self._tlds(), set()) == (DNSBL_CLASS_ZONE, "evil.com")

    def test_three_label_under_two_label_suffix_still_wildcard_registrable(self) -> None:
        # example.co.uk is registrable UNDER co.uk (an actual public suffix) --
        # the dcnt==3 oracle search classifies it registrable -> wildcard ZONE.
        assert tld_wildcard_classify("example.co.uk", self._tlds(), set()) == (DNSBL_CLASS_ZONE, "example.co.uk")

    def test_sub_domain_under_two_label_suffix_stays_exact(self) -> None:
        assert tld_wildcard_classify("sub.example.co.uk", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "sub.example.co.uk",
        )

    def test_oracle_absent_two_label_public_suffix_stays_data(self) -> None:
        # The empty-oracle guard (#1255) returns exact DATA at the top of the
        # function, before the dcnt==2 suffix check is ever reached.
        assert tld_wildcard_classify("com.br", pfb_unbound.PslRules(), set()) == (DNSBL_CLASS_DATA, "com.br")

    def test_two_label_punycode_suffix_is_exact_data(self) -> None:
        # Unicode/xn-- 2-label suffixes are opaque strings to the classifier --
        # no ASCII-only special-casing exists or is needed.
        assert tld_wildcard_classify("xn--p1ai.xn--80asehdb", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "xn--p1ai.xn--80asehdb",
        )

    def test_empty_label_two_label_shape_does_not_false_match(self) -> None:
        # Hostile input: a leading empty label (".uk") is never a real oracle key
        # (the oracle stores "uk"/"co.uk", not ".uk") -- it must not spuriously
        # match and suppress a wildcard. Unreachable through the production
        # build() pipeline (_normalise_verdict rejects an empty label as
        # domain-shape-invalid first); the classifier stays defensive when
        # called directly.
        assert tld_wildcard_classify(".uk", self._tlds(), set()) == (DNSBL_CLASS_DATA, ".uk")

    def test_trailing_dot_form_is_not_a_two_label_shape(self) -> None:
        # str.split(".") on a trailing-dot domain yields a trailing empty label,
        # so "com.br." is dcnt==3, not dcnt==2 -- the dcnt==3 oracle search
        # misses on the empty tld and falls through to DATA. Moot in production:
        # _normalise_verdict() strips the trailing dot (`.strip(".")`) before
        # any domain reaches tld_wildcard_classify().
        assert tld_wildcard_classify("com.br.", self._tlds(), set()) == (DNSBL_CLASS_DATA, "com.br.")


class TestTldWildcardClassifyTwoLabelPublicSuffixViaBuild:
    """Full build() pipeline coverage (#1256): a plain feed line reaching
    tld_wildcard_classify() via build() is pre-normalised (lower-cased, dot-
    stripped) by _normalise_verdict() BEFORE classification -- so the bare
    public-suffix exact-DATA behaviour is case-insensitive end to end without
    tld_wildcard_classify() itself needing to normalise its input.
    """

    def _build(self, raw_lines: list[str]) -> pfb_unbound.BuildResult:
        manifest = {"feeds": [{"raw": "f.raw", "feed": "F", "group": "G", "log_flag": "1"}]}
        config: dict[str, object] = {
            "psl_rules": _psl_rules(["com", "net", "org", "co.uk", "com.br", "gov.br"]),
            "tld_wildcard_blacklist": [],
            "tld_wildcard_exclusion": [],
            "user_whitelist": [],
        }
        return pfb_unbound.build(manifest, config, line_reader=lambda raw: raw_lines)

    def test_mixed_case_bare_suffix_feed_line_is_exact_not_wildcarded(self) -> None:
        result = self._build(["COM.BR"])
        assert "com.br" in result.data_db, "COM.BR must classify as exact DATA (case-insensitive)"
        assert "com.br" not in result.zone_db

    def test_mixed_case_registrable_feed_line_still_wildcards(self) -> None:
        result = self._build(["EVIL.COM"])
        assert "evil.com" in result.zone_db, "EVIL.COM must still wildcard (unchanged, case-insensitive)"
        assert "evil.com" not in result.data_db


class TestTldWildcardClassifyMultiLabelPublicSuffix:
    """issue #1476: the dcnt==2-only bare-suffix protection added by #1256/#1475
    wildcarded a bare N-label feed entry (N=3..5) that is ITSELF a public suffix
    whenever its (N-1)-label parent is ALSO a known suffix -- the identical bug
    class recurred one level deeper (e.g. ``act.edu.au`` blanket-wildcarding
    ``*.act.edu.au``). The apex-protection check is generalized to fire at ANY
    label count, ahead of the dcnt dispatch -- subsuming the old dcnt==2 special
    case rather than living alongside it.

    All suffix chains below are REAL entries from the shipped oracle
    (src/usr/local/pkg/pfblockerng/dnsbl_psl) except the 5-label chain -- the
    real oracle ships zero 4-dot (5-label) suffix lines as of #1476, so that one
    is synthetic but PSL-shaped: one level deeper than the real
    edu.au/act.edu.au and k12.ma.us/pvt.k12.ma.us nesting used below.
    """

    _SUFFIXES = [
        "com",
        "net",
        "org",
        # Real oracle: au -> edu.au -> act.edu.au / nsw.edu.au (3-label suffixes,
        # each with its 2-label parent ALSO a suffix -- the dcnt==3 bug shape).
        "au",
        "edu.au",
        "act.edu.au",
        "nsw.edu.au",
        # Real oracle: us -> ma.us -> k12.ma.us -> pvt.k12.ma.us (4-label
        # suffix, whose 3-label parent k12.ma.us is ALSO a suffix -- the
        # dcnt==4 bug shape; issue #1476's own evidence).
        "us",
        "ma.us",
        "k12.ma.us",
        "pvt.k12.ma.us",
        # Synthetic PSL-shaped 5-label suffix ("e.d.c.b.psltest") whose
        # 4-label parent ("d.c.b.psltest") is ALSO a suffix -- the dcnt==5 bug
        # shape, no real 5-label suffix ships to pin this with real data.
        "d.c.b.psltest",
        "e.d.c.b.psltest",
        # Synthetic PSL-shaped 3-label punycode suffix ("xn--a1.xn--b2.xn--c3")
        # whose 2-label parent ("xn--b2.xn--c3") is ALSO a suffix -- same
        # dcnt==3 bug shape as act.edu.au, opaque-punycode hostile row.
        "xn--b2.xn--c3",
        "xn--a1.xn--b2.xn--c3",
    ]

    def _tlds(self) -> pfb_unbound.PslRules:
        return _psl_rules(self._SUFFIXES)

    # ---- bare N-label suffix apex -> exact DATA, one row per dcnt branch ---- #

    def test_three_label_real_suffix_apex_is_exact_data(self) -> None:
        # act.edu.au is itself a public suffix (real oracle); its parent
        # edu.au is ALSO a suffix -- the pre-#1476 dcnt==3 branch wildcarded it.
        assert tld_wildcard_classify("act.edu.au", self._tlds(), set()) == (DNSBL_CLASS_DATA, "act.edu.au"), (
            f"expected {(DNSBL_CLASS_DATA, 'act.edu.au')!r}, got "
            f"{tld_wildcard_classify('act.edu.au', self._tlds(), set())!r}"
        )

    def test_three_label_real_suffix_apex_is_exact_data_second_entry(self) -> None:
        assert tld_wildcard_classify("nsw.edu.au", self._tlds(), set()) == (DNSBL_CLASS_DATA, "nsw.edu.au"), (
            f"expected {(DNSBL_CLASS_DATA, 'nsw.edu.au')!r}, got "
            f"{tld_wildcard_classify('nsw.edu.au', self._tlds(), set())!r}"
        )

    def test_four_label_real_suffix_apex_is_exact_data(self) -> None:
        # pvt.k12.ma.us is itself a public suffix (real oracle); its parent
        # k12.ma.us is ALSO a suffix -- the pre-#1476 dcnt==4 branch wildcarded
        # it (issue #1476's own pasted evidence: -> ('zone', 'pvt.k12.ma.us')).
        assert tld_wildcard_classify("pvt.k12.ma.us", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "pvt.k12.ma.us",
        ), (
            f"expected {(DNSBL_CLASS_DATA, 'pvt.k12.ma.us')!r}, got "
            f"{tld_wildcard_classify('pvt.k12.ma.us', self._tlds(), set())!r}"
        )

    def test_five_label_synthetic_suffix_apex_is_exact_data(self) -> None:
        # Synthetic PSL-shaped 5-label suffix whose 4-label parent is ALSO a
        # suffix -- the pre-#1476 dcnt==5 branch would wildcard it, same bug
        # class one level deeper still (no real 5-label suffix to pin instead).
        assert tld_wildcard_classify("e.d.c.b.psltest", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "e.d.c.b.psltest",
        ), (
            f"expected {(DNSBL_CLASS_DATA, 'e.d.c.b.psltest')!r}, got "
            f"{tld_wildcard_classify('e.d.c.b.psltest', self._tlds(), set())!r}"
        )

    def test_three_label_punycode_suffix_apex_is_exact_data(self) -> None:
        # Punycode/xn-- multi-label suffix, same dcnt==3 bug shape as
        # act.edu.au (2-label parent also a suffix) -- opaque-string hostile
        # row: no ASCII-only special-casing exists or is needed.
        assert tld_wildcard_classify("xn--a1.xn--b2.xn--c3", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "xn--a1.xn--b2.xn--c3",
        ), (
            f"expected {(DNSBL_CLASS_DATA, 'xn--a1.xn--b2.xn--c3')!r}, got "
            f"{tld_wildcard_classify('xn--a1.xn--b2.xn--c3', self._tlds(), set())!r}"
        )

    # ---- registrable name UNDER a known suffix -> still wildcard ZONE ------- #

    def test_four_label_registrable_under_three_label_suffix_still_wildcards(self) -> None:
        # example.act.edu.au is registrable UNDER the real 3-label suffix
        # act.edu.au -- the dcnt==4 oracle search classifies it registrable ->
        # wildcard ZONE, untouched by the generalized apex check.
        assert tld_wildcard_classify("example.act.edu.au", self._tlds(), set()) == (
            DNSBL_CLASS_ZONE,
            "example.act.edu.au",
        )

    def test_five_label_registrable_under_four_label_suffix_still_wildcards(self) -> None:
        # sub.pvt.k12.ma.us is registrable UNDER the real 4-label suffix
        # pvt.k12.ma.us -- exercises the dcnt==5 oracle-search ZONE side with
        # real data (complements the synthetic apex-DATA row above).
        assert tld_wildcard_classify("sub.pvt.k12.ma.us", self._tlds(), set()) == (
            DNSBL_CLASS_ZONE,
            "sub.pvt.k12.ma.us",
        )

    def test_sub_domain_under_registrable_name_stays_exact(self) -> None:
        # sub.example.act.edu.au is two levels below the suffix apex -- its
        # 4-label truncation (example.act.edu.au) is not itself a known
        # suffix, so it stays exact DATA (unchanged).
        assert tld_wildcard_classify("sub.example.act.edu.au", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            "sub.example.act.edu.au",
        )

    # ---- unchanged controls -------------------------------------------------- #

    def test_dcnt_greater_than_five_stays_unclassified_data(self) -> None:
        # 6-label name under the real au suffix chain -- dcnt>5 is never
        # classified (unconditional dfound="" branch), unchanged by #1476.
        domain = "another.sub.example.act.edu.au"
        assert tld_wildcard_classify(domain, self._tlds(), set()) == (DNSBL_CLASS_DATA, domain)

    def test_oracle_absent_multi_label_suffix_apex_stays_data(self) -> None:
        # The empty-oracle guard (#1255) returns exact DATA at the top of the
        # function, before the generalized apex check is ever reached.
        assert tld_wildcard_classify("act.edu.au", pfb_unbound.PslRules(), set()) == (DNSBL_CLASS_DATA, "act.edu.au")

    def test_exclusion_and_oracle_apex_agree_on_data(self) -> None:
        # act.edu.au is in BOTH the oracle (as a suffix apex) AND the
        # exclusion set -- the two mechanisms must agree, never conflict:
        # still DATA either way.
        assert tld_wildcard_classify("act.edu.au", self._tlds(), {"act.edu.au"}) == (
            DNSBL_CLASS_DATA,
            "act.edu.au",
        )

    # ---- hostile shapes ------------------------------------------------------- #

    def test_leading_empty_label_three_label_suffix_shape_does_not_false_match(self) -> None:
        # Hostile input: a leading empty label on the 3-label suffix
        # act.edu.au (".act.edu.au") is dcnt==4, not dcnt==3, and its own
        # domain string is never a literal oracle key (the oracle stores
        # "act.edu.au", not ".act.edu.au") -- the generalized apex check must
        # not spuriously match. It falls through to the dcnt==4 oracle search,
        # Resolver rejects the malformed empty label and fails closed to DATA --
        # unreachable in production (_normalise_verdict rejects it first).
        assert tld_wildcard_classify(".act.edu.au", self._tlds(), set()) == (
            DNSBL_CLASS_DATA,
            ".act.edu.au",
        )

    def test_trailing_dot_three_label_suffix_form_is_not_a_three_label_shape(self) -> None:
        # str.split(".") on a trailing-dot domain yields a trailing empty
        # label, so "act.edu.au." is dcnt==4, not dcnt==3 -- the dcnt==4
        # oracle search misses on the empty tld and falls through to DATA.
        # Moot in production: _normalise_verdict() strips the trailing dot
        # before any domain reaches tld_wildcard_classify().
        assert tld_wildcard_classify("act.edu.au.", self._tlds(), set()) == (DNSBL_CLASS_DATA, "act.edu.au.")


# --------------------------------------------------------------------------- #
# issue #3291: built-in DNSBL blocks (TLD Allow / IDN / regex / numeric
# re-attribution) inherit the effective global DNSBL response mechanism
# (config.builtin_log_flag) instead of hardcoding VIP+log ("1").
# --------------------------------------------------------------------------- #


def _assert_builtin_shape(dec: Any, flag: str, hsts_on: bool) -> None:
    assert dec.log_type == flag, f"expected {flag!r}, got {dec.log_type!r}"
    if flag == "1":
        if not hsts_on:
            assert dec.null_blocking is False, f"expected False, got {dec.null_blocking!r}"
            assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"
        else:
            assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"
            assert dec.in_hsts is True, f"expected True, got {dec.in_hsts!r}"
    elif flag in ("0", "2"):
        assert dec.null_blocking is True, f"expected True, got {dec.null_blocking!r}"
        assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"
        if hsts_on:
            assert dec.in_hsts is True, f"expected True, got {dec.in_hsts!r}"
    elif flag in ("3", "4"):
        assert dec.nxdomain is True, f"expected True, got {dec.nxdomain!r}"
        assert dec.in_hsts is False, f"expected False, got {dec.in_hsts!r}"
        assert dec.p_type == "Python", f"expected 'Python', got {dec.p_type!r}"
    else:  # "5", "6"
        assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"
        assert dec.in_hsts is False, f"expected False, got {dec.in_hsts!r}"


_BUILTIN_FLAGS = ["0", "1", "2", "3", "4", "5", "6"]


class TestBuiltinLogFlagCoverageMatrix:
    """Every built-in DNSBL path (ADR none -- issue #3291 §4 coverage matrix) must
    log_type == cfg["builtin_log_flag"] and shape its response exactly like a feed
    row already does for that same flag -- one test per path, parametrized over
    every flag and both HSTS states. Each parametrized case FAILS today (pre-fix)
    for every flag != "1": the two evaluate_domain call sites hardcode log_type="1"
    regardless of cfg.
    """

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_tld_allow(self, flag: str, hsts_on: bool) -> None:
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com"], builtin_log_flag=flag, hstsDB=hsts_on, hsts_tlds=())
        containers = _make_containers(hstsDB=({"example.net": 0} if hsts_on else {}))
        dec = evaluate_domain("example.net", "example.net", "net", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "TLD_Allow", f"expected 'TLD_Allow', got {dec.feed!r}"
        _assert_builtin_shape(dec, flag, hsts_on)

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_all_idn(self, flag: str, hsts_on: bool) -> None:
        q = "xn--evil.com"
        cfg = _make_cfg(python_idn=True, builtin_log_flag=flag, hstsDB=hsts_on, hsts_tlds=())
        containers = _make_containers(hstsDB=({q: 0} if hsts_on else {}))
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"
        _assert_builtin_shape(dec, flag, hsts_on)

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_confusable_idn_block(self, flag: str, hsts_on: bool) -> None:
        # xn--pple-43d = "аpple" (Latin+Cyrillic homograph) -- same fixture domain as
        # test_adr08_confusable_matcher.py's MALICIOUS_NAME.
        q = "xn--pple-43d.com"
        cfg = _make_cfg(
            idn_mode=IDN_MODE_CONFUSABLE,
            python_idn_block_malicious=True,
            builtin_log_flag=flag,
            hstsDB=hsts_on,
            hsts_tlds=(),
        )
        containers = _make_containers(hstsDB=({q: 0} if hsts_on else {}))
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == IDN_FEED_MALICIOUS, f"expected {IDN_FEED_MALICIOUS!r}, got {dec.feed!r}"
        assert dec.group == IDN_GROUP_MALICIOUS, f"expected {IDN_GROUP_MALICIOUS!r}, got {dec.group!r}"
        _assert_builtin_shape(dec, flag, hsts_on)

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_user_regex_entry(self, flag: str, hsts_on: bool) -> None:
        q = "tracker.evil.com"
        regex_db: dict = {"bad-pattern": _regex_entry(r"tracker")}
        cfg = _make_cfg(regexDB=True, builtin_log_flag=flag, hstsDB=hsts_on, hsts_tlds=())
        containers = _make_containers(regexDB=regex_db, hstsDB=({q: 0} if hsts_on else {}))
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "bad-pattern", f"expected 'bad-pattern', got {dec.feed!r}"
        _assert_builtin_shape(dec, flag, hsts_on)

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_abp_feed_regex_dict_payload(self, flag: str, hsts_on: bool) -> None:
        q = "tracker.evil.com"
        regex_db: dict = {
            "abp-rule": {"re": re.compile(r"tracker"), "important": True, "band": PRIO_FEED_BLOCK_IMPORTANT}
        }
        cfg = _make_cfg(regexDB=True, builtin_log_flag=flag, hstsDB=hsts_on, hsts_tlds=())
        containers = _make_containers(regexDB=regex_db, hstsDB=({q: 0} if hsts_on else {}))
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "abp-rule", f"expected 'abp-rule', got {dec.feed!r}"
        _assert_builtin_shape(dec, flag, hsts_on)

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_numeric_reattribution_to_higher_band_regex(self, flag: str, hsts_on: bool) -> None:
        # important_rules True: a lower-band data hit is discovered first, but the
        # numeric scan finds a STRICTLY higher-band regex match on the same name and
        # re-attributes feed/group/log_type to the regex rule (issue #47).
        q = "evil.com"
        data_db: dict = {q: {"log": "9", "index": 0, "band": 1}}  # sentinel: must be overridden
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        regex_db: dict = {
            "important-rule": {"re": re.compile(r"evil"), "important": True, "band": PRIO_FEED_BLOCK_IMPORTANT}
        }
        cfg = _make_cfg(
            dataDB=True,
            regexDB=True,
            important_rules=True,
            builtin_log_flag=flag,
            hstsDB=hsts_on,
            hsts_tlds=(),
        )
        containers = _make_containers(
            dataDB=data_db, regexDB=regex_db, feedGroupIndexDB=fgi_db, hstsDB=({q: 0} if hsts_on else {})
        )
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is False, f"expected False, got {dec.in_whitelist!r}"
        assert dec.feed == "important-rule", f"expected 'important-rule', got {dec.feed!r}"
        assert dec.group == "DNSBL_Regex", f"expected 'DNSBL_Regex', got {dec.group!r}"
        _assert_builtin_shape(dec, flag, hsts_on)


class TestBuiltinLogFlagPreservation:
    """Guards, not red proofs (issue #3291 §4 preservation rows): each of these
    passes BEFORE and AFTER the fix -- pinned here so a future change cannot
    silently break what builtin_log_flag threading must never touch.
    The no-key default below is the exception: issue #3539 flips it to '0'."""

    def test_cfg_without_builtin_log_flag_defaults_to_null_blocking(self) -> None:
        regex_db: dict = {"bad-pattern": _regex_entry(r"tracker")}
        cfg = _make_cfg(regexDB=True)  # no builtin_log_flag key at all
        containers = _make_containers(regexDB=regex_db)
        dec = evaluate_domain("tracker.evil.com", "tracker.evil.com", "com", False, cfg, containers)
        assert dec.log_type == "0", f"expected '0', got {dec.log_type!r}"

    def test_whitelisted_builtin_with_flag_three_still_whitelists(self) -> None:
        q = "tracker.evil.com"
        regex_db: dict = {"bad-pattern": _regex_entry(r"tracker")}
        white_db: dict = {q: False}
        cfg = _make_cfg(regexDB=True, whiteDB=True, builtin_log_flag="3")
        containers = _make_containers(regexDB=regex_db, whiteDB=white_db)
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"
        assert dec.nxdomain is False, f"expected False, got {dec.nxdomain!r}"

    def test_confusable_alert_only_flag_three_stays_false_log_type(self) -> None:
        # xn--bnk-1ce = "bաnk" (Latin+Armenian suspicious mix) -- alerts, never blocks,
        # by default (same fixture domain as test_adr08_confusable_matcher.py's
        # SUSPICIOUS_NAME).
        q = "xn--bnk-1ce.com"
        cfg = _make_cfg(idn_mode=IDN_MODE_CONFUSABLE, builtin_log_flag="3")
        containers = _make_containers()
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.is_found is False, f"expected False, got {dec.is_found!r}"
        assert dec.idn_alert is not None, "expected an alert attribution, got None"
        assert dec.log_type is False, f"expected False, got {dec.log_type!r}"

    def test_feed_data_entry_log_not_overridden_by_builtin_log_flag(self) -> None:
        data_db: dict = {"evil.com": {"log": "3", "index": 0, "band": 1}}
        fgi_db: dict = {0: {"feed": "F", "group": "G"}}
        cfg = _make_cfg(dataDB=True, builtin_log_flag="5")
        containers = _make_containers(dataDB=data_db, feedGroupIndexDB=fgi_db)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, containers)
        assert dec.log_type == "3", f"expected '3', got {dec.log_type!r}"


def _write_minimal_dnsbl_manifest(tmp_path: Any, name: str = "pfb_py_sources.json", **config_overrides: Any) -> str:
    manifest = {
        "version": 1,
        "config": {
            "tld_wildcard_blacklist": [],
            "tld_wildcard_exclusion": [],
            "user_whitelist": [],
            "user_unlock": [],
            "top1m_enabled": False,
            **config_overrides,
        },
        "feeds": [],
    }
    path = tmp_path / name
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return str(path)


class TestBuiltinLogFlagTransport:
    """issue #3291 §4 Transport rows: config.builtin_log_flag must reach BuildResult,
    the Snapshot built from it, and _evaluate_cfg -- and a live swap must refresh it
    (decisionDB is already cleared on swap, so no stale-memo re-serve is possible)."""

    def test_manifest_builtin_log_flag_reaches_build_result(self, tmp_path: Any) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path, builtin_log_flag="4")
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        assert result.builtin_log_flag == "4", f"expected '4', got {result.builtin_log_flag!r}"

    def test_manifest_absent_builtin_log_flag_defaults_to_null_blocking(self, tmp_path: Any) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path)
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        assert result.builtin_log_flag == "0", f"expected '0', got {result.builtin_log_flag!r}"

    def test_snapshot_and_evaluate_cfg_carry_builtin_log_flag(self, tmp_path: Any) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path, builtin_log_flag="4")
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        snap = pfb_unbound.Snapshot(
            data_db=result.data_db,
            zone_db=result.zone_db,
            white_db=result.white_db,
            regex_db=result.regex_db,
            allow_regex_db=result.allow_regex_db,
            user_regex_db=result.user_regex_db,
            user_allow_regex_db=result.user_allow_regex_db,
            feed_group_index_db=result.feed_group_index_db,
            hsts_db={},
            builtin_log_flag=result.builtin_log_flag,
        )
        assert snap.builtin_log_flag == "4", f"expected '4', got {snap.builtin_log_flag!r}"
        cfg = pfb_unbound._evaluate_cfg(snap)
        assert cfg["builtin_log_flag"] == "4", f"expected '4', got {cfg['builtin_log_flag']!r}"

    def test_swap_freshness_flips_builtin_log_flag_for_a_regex_block(self, tmp_path: Any) -> None:
        def _snap_from_manifest(name: str, flag: str) -> Any:
            path = _write_minimal_dnsbl_manifest(tmp_path, name=name, builtin_log_flag=flag)
            result = pfb_unbound.dnsbl_build_from_manifest(path)
            assert result is not None
            return pfb_unbound.Snapshot(
                data_db=result.data_db,
                zone_db=result.zone_db,
                white_db=result.white_db,
                regex_db={
                    "builtin-swap": {"re": re.compile(r"evil"), "important": False, "band": pfb_unbound.PRIO_FEED_BLOCK}
                },
                allow_regex_db=result.allow_regex_db,
                user_regex_db=result.user_regex_db,
                user_allow_regex_db=result.user_allow_regex_db,
                feed_group_index_db=result.feed_group_index_db,
                hsts_db={},
                builtin_log_flag=result.builtin_log_flag,
            )

        pfb_unbound.pfb["python_blocking"] = True

        # Before-state: snapshot A carries flag "1".
        assert pfb_unbound.rebuild_and_swap(lambda: _snap_from_manifest("a.json", "1"), emit_counts=False) is True
        cfg = pfb_unbound._evaluate_cfg(pfb_unbound._snapshot)
        dec = evaluate_domain("evil.com", "evil.com", "com", False, cfg, pfb_unbound._snapshot.containers())
        assert dec.log_type == "1", f"expected '1', got {dec.log_type!r}"

        # After the swap to snapshot B (flag "3"), the SAME regex block reflects the
        # new mechanism -- the memo (decisionDB) was cleared by the swap, so this is
        # not a stale re-serve.
        assert pfb_unbound.rebuild_and_swap(lambda: _snap_from_manifest("b.json", "3"), emit_counts=False) is True
        cfg2 = pfb_unbound._evaluate_cfg(pfb_unbound._snapshot)
        dec2 = evaluate_domain("evil.com", "evil.com", "com", False, cfg2, pfb_unbound._snapshot.containers())
        assert dec2.log_type == "3", f"expected '3', got {dec2.log_type!r}"

    def test_real_build_swap_snapshot_carries_builtin_log_flag(self, tmp_path: Any, monkeypatch: Any) -> None:
        # PR #3331 review: catches a mutant that drops builtin_log_flag= from
        # _build_swap_snapshot()'s own Snapshot(...) construction -- every other
        # test above hand-builds the Snapshot or uses dataclasses.replace, so none
        # of them exercise that real call site.
        manifest = tmp_path / "pfb_py_sources.json"
        manifest.write_text(
            json.dumps({"version": 1, "config": {"builtin_log_flag": "4"}, "feeds": []}), encoding="utf-8"
        )
        monkeypatch.setitem(pfb_unbound.pfb, "pfb_py_sources", str(manifest))
        monkeypatch.setitem(pfb_unbound.pfb, "pfb_unbound.ini", str(tmp_path / "absent.ini"))
        pfb_unbound.pfb["python_idn"] = True

        snap = pfb_unbound._build_swap_snapshot()

        assert snap is not None
        assert snap.builtin_log_flag == "4", f"expected '4', got {snap.builtin_log_flag!r}"
        cfg = pfb_unbound._evaluate_cfg(snap)
        dec = evaluate_domain("xn--evil.com", "xn--evil.com", "com", False, cfg, snap.containers())
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"
        assert dec.log_type == "4", f"expected '4', got {dec.log_type!r}"

    def test_real_init_standard_installs_builtin_log_flag_into_live_snapshot(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        # PR #3331 review: catches a mutant that drops builtin_log_flag= from
        # _init_build_snapshot()'s Snapshot(...) construction inside init_standard --
        # drives the REAL init path (tests/test_issue1718_regex_transport.py's
        # _initial_load pattern), not a hand-built Snapshot.
        monkeypatch.chdir(tmp_path)
        (tmp_path / "pfb_unbound.ini").write_text("[MAIN]\npython_enable = true\npython_idn = true\n", encoding="utf-8")
        (tmp_path / "pfb_py_sources.json").write_text(
            json.dumps({"version": 1, "config": {"builtin_log_flag": "4"}, "feeds": []}), encoding="utf-8"
        )
        pfb_unbound.pfb["mod_maxminddb_e"] = "stub"
        pfb_unbound.pfb["mod_threading_e"] = "stub"
        pfb_unbound.pfb["mod_sqlite3_e"] = "stub"
        pfb_unbound.pfb["mod_sqlite3"] = False
        pfb_unbound.pfb["mod_threading"] = False
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True
            assert pfb_unbound._snapshot.builtin_log_flag == "4", (
                f"expected '4', got {pfb_unbound._snapshot.builtin_log_flag!r}"
            )
            cfg = pfb_unbound._evaluate_cfg(pfb_unbound._snapshot)
            dec = evaluate_domain("xn--evil.com", "xn--evil.com", "com", False, cfg, pfb_unbound._snapshot.containers())
            assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
            assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"
            assert dec.log_type == "4", f"expected '4', got {dec.log_type!r}"
        finally:
            pfb_unbound.deinit(0)


class TestBuiltinLogFlagWire:
    """operate()-level (issue #3291 §4 Wire row): a regex BUILT-IN block's wire shape
    and dnsbl.log emission must track builtin_log_flag exactly like a feed row's own
    log flag already does for issues #31/#3222/#3224's shapes."""

    def _set_up_regex_block(self, monkeypatch: Any, flag: str) -> list[tuple[str, str]]:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        pfb_unbound._snapshot.regex_db["builtin-wire"] = _regex_entry(r"evil")
        pfb_unbound.pfb["regexDB"] = True
        pfb_unbound._snapshot = dataclasses.replace(pfb_unbound._snapshot, builtin_log_flag=flag)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        return lines

    def test_flag_one_is_vip_a_answer(self, monkeypatch: Any) -> None:
        lines = self._set_up_regex_block(monkeypatch, "1")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any(pfb_unbound.pfb["dnsbl_ipv4"] in a for a in answers), f"expected a match in {answers!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    def test_flag_zero_is_null_zero_answer(self, monkeypatch: Any) -> None:
        lines = self._set_up_regex_block(monkeypatch, "0")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any("0.0.0.0" in a for a in answers), f"expected a 0.0.0.0 match in {answers!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    def test_flag_three_is_bare_nxdomain(self, monkeypatch: Any) -> None:
        lines = self._set_up_regex_block(monkeypatch, "3")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NXDOMAIN, f"expected {RCODE_NXDOMAIN!r}, got {qstate.return_rcode!r}"
        assert qstate.return_msg is None, f"expected None, got {qstate.return_msg!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    def test_flag_five_is_noerror_empty_answer_with_soa(self, monkeypatch: Any) -> None:
        lines = self._set_up_regex_block(monkeypatch, "5")
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("evil.com", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    @pytest.mark.parametrize("flag", ["2", "4", "6"])
    def test_silent_flags_emit_no_log_line(self, monkeypatch: Any, flag: str) -> None:
        lines = self._set_up_regex_block(monkeypatch, flag)
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert lines == [], f"flag {flag} expected no log line, got {lines!r}"


# --------------------------------------------------------------------------- #
# issue #3332: the synthetic DNSBL_TLD zone entry build() writes for
# config.tld_wildcard_blacklist must inherit config.builtin_log_flag instead of
# hardcoding "1" -- same coverage-matrix pattern as #3291, through the REAL
# dnsbl_build_from_manifest()/build() write path (the bug is at the WRITE site).
# --------------------------------------------------------------------------- #


def _tld_blacklist_snapshot(result: Any, *, hsts_on: bool) -> Any:
    return pfb_unbound.Snapshot(
        data_db=result.data_db,
        zone_db=result.zone_db,
        white_db=result.white_db,
        regex_db=result.regex_db,
        allow_regex_db=result.allow_regex_db,
        user_regex_db=result.user_regex_db,
        user_allow_regex_db=result.user_allow_regex_db,
        feed_group_index_db=result.feed_group_index_db,
        hsts_db=({"x.bad": 0} if hsts_on else {}),
        builtin_log_flag=result.builtin_log_flag,
    )


class TestTldBlacklistLogFlag:
    """issue #3332 coverage matrix: the DNSBL_TLD zone entry's "log" must equal
    config.builtin_log_flag, not the hardcoded "1" -- RED on every flag != "1"."""

    @pytest.mark.parametrize("hsts_on", [False, True])
    @pytest.mark.parametrize("flag", _BUILTIN_FLAGS)
    def test_dnsbl_tld_zone_entry(self, tmp_path: Any, monkeypatch: Any, flag: str, hsts_on: bool) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path, tld_wildcard_blacklist=["bad"], builtin_log_flag=flag)
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        if hsts_on:
            monkeypatch.setitem(pfb_unbound.pfb, "hsts_tlds", ("bad",))
        pfb_unbound.pfb["python_blocking"] = True
        snap = _tld_blacklist_snapshot(result, hsts_on=hsts_on)
        cfg = pfb_unbound._evaluate_cfg(snap)
        dec = evaluate_domain("x.bad", "x.bad", "bad", False, cfg, snap.containers())
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_TLD", f"expected 'DNSBL_TLD', got {dec.group!r}"
        _assert_builtin_shape(dec, flag, hsts_on)


class TestTldBlacklistLogFlagPreservation:
    """Guards (issue #3332), except the absent-flag default, which issue #3539 flips to '0'."""

    def test_manifest_without_builtin_log_flag_zone_entry_defaults_to_null_blocking(self, tmp_path: Any) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path, tld_wildcard_blacklist=["bad"])
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        assert result.zone_db["bad"]["log"] == "0", f"expected '0', got {result.zone_db['bad']['log']!r}"

    def test_whitelisted_blacklisted_tld_is_not_blocked(self, tmp_path: Any) -> None:
        path = _write_minimal_dnsbl_manifest(
            tmp_path, tld_wildcard_blacklist=["bad"], user_whitelist=["x.bad"], builtin_log_flag="3"
        )
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        pfb_unbound.pfb["python_blocking"] = True
        snap = _tld_blacklist_snapshot(result, hsts_on=False)
        cfg = pfb_unbound._evaluate_cfg(snap)
        dec = evaluate_domain("x.bad", "x.bad", "bad", False, cfg, snap.containers())
        # Actual existing contract (fast path, not important_rules): is_found stays
        # True (a zone match happened); in_whitelist overrides it at the caller.
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.in_whitelist is True, f"expected True, got {dec.in_whitelist!r}"

    def test_feed_zone_entry_log_not_overridden_by_builtin_log_flag(self) -> None:
        manifest = {"feeds": [{"raw": "f.raw", "feed": "F", "group": "G", "log_flag": "9"}]}
        config: dict[str, object] = {
            "psl_rules": _psl_rules(["com"]),
            "tld_wildcard_blacklist": ["bad"],
            "builtin_log_flag": "3",
        }
        result = pfb_unbound.build(manifest, config, line_reader=lambda raw: ["evil.com"])
        assert "evil.com" in result.zone_db, "evil.com must classify as wildcard ZONE"
        assert result.zone_db["evil.com"]["log"] == "9", f"expected '9', got {result.zone_db['evil.com']['log']!r}"


class TestTldBlacklistRealBuilders:
    """issue #3332: mirrors #3291's real-builder tests (5185/5208) -- the live
    snapshot a background swap / init_standard installs must decide a blacklisted
    TLD's log_type from config.builtin_log_flag, not the hardcoded "1"."""

    def test_real_build_swap_snapshot_carries_flag_for_tld_blacklist(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = tmp_path / "pfb_py_sources.json"
        manifest.write_text(
            json.dumps(
                {"version": 1, "config": {"tld_wildcard_blacklist": ["bad"], "builtin_log_flag": "4"}, "feeds": []}
            ),
            encoding="utf-8",
        )
        monkeypatch.setitem(pfb_unbound.pfb, "pfb_py_sources", str(manifest))
        monkeypatch.setitem(pfb_unbound.pfb, "pfb_unbound.ini", str(tmp_path / "absent.ini"))
        pfb_unbound.pfb["python_blocking"] = True

        snap = pfb_unbound._build_swap_snapshot()

        assert snap is not None
        cfg = pfb_unbound._evaluate_cfg(snap)
        dec = evaluate_domain("x.bad", "x.bad", "bad", False, cfg, snap.containers())
        assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
        assert dec.group == "DNSBL_TLD", f"expected 'DNSBL_TLD', got {dec.group!r}"
        assert dec.log_type == "4", f"expected '4', got {dec.log_type!r}"

    def test_real_init_standard_installs_flag_for_tld_blacklist(self, tmp_path: Any, monkeypatch: Any) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "pfb_unbound.ini").write_text(
            "[MAIN]\npython_enable = true\npython_blocking = true\n", encoding="utf-8"
        )
        (tmp_path / "pfb_py_sources.json").write_text(
            json.dumps(
                {"version": 1, "config": {"tld_wildcard_blacklist": ["bad"], "builtin_log_flag": "4"}, "feeds": []}
            ),
            encoding="utf-8",
        )
        pfb_unbound.pfb["mod_maxminddb_e"] = "stub"
        pfb_unbound.pfb["mod_threading_e"] = "stub"
        pfb_unbound.pfb["mod_sqlite3_e"] = "stub"
        pfb_unbound.pfb["mod_sqlite3"] = False
        pfb_unbound.pfb["mod_threading"] = False
        try:
            assert pfb_unbound.init_standard(0, unboundmodule.module_env()) is True
            cfg = pfb_unbound._evaluate_cfg(pfb_unbound._snapshot)
            dec = evaluate_domain("x.bad", "x.bad", "bad", False, cfg, pfb_unbound._snapshot.containers())
            assert dec.is_found is True, f"expected True, got {dec.is_found!r}"
            assert dec.group == "DNSBL_TLD", f"expected 'DNSBL_TLD', got {dec.group!r}"
            assert dec.log_type == "4", f"expected '4', got {dec.log_type!r}"
        finally:
            pfb_unbound.deinit(0)


class TestTldBlacklistLogFlagWire:
    """operate()-level (issue #3332): a TLD Blacklist BUILT-IN block's wire shape and
    dnsbl.log emission must track builtin_log_flag exactly like #3291's regex-block
    harness (TestBuiltinLogFlagWire) already proves for other built-ins."""

    def _set_up_tld_block(self, monkeypatch: Any, flag: str) -> list[tuple[str, str]]:
        pfb_unbound.pfb["python_blacklist"] = True
        pfb_unbound.pfb["python_blocking"] = True
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        result = pfb_unbound.build(
            {"feeds": []}, {"tld_wildcard_blacklist": ["bad"], "builtin_log_flag": flag}, line_reader=lambda raw: ()
        )
        pfb_unbound._snapshot.zone_db.update(result.zone_db)
        pfb_unbound._snapshot.feed_group_index_db.update(result.feed_group_index_db)
        pfb_unbound.pfb["zoneDB"] = True
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        return lines

    def test_flag_three_is_bare_nxdomain(self, monkeypatch: Any) -> None:
        lines = self._set_up_tld_block(monkeypatch, "3")
        qstate = make_qstate("x.bad.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NXDOMAIN, f"expected {RCODE_NXDOMAIN!r}, got {qstate.return_rcode!r}"
        assert qstate.return_msg is None, f"expected None, got {qstate.return_msg!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    def test_flag_five_is_noerror_empty_answer_with_soa(self, monkeypatch: Any) -> None:
        lines = self._set_up_tld_block(monkeypatch, "5")
        qstate = make_qstate("x.bad.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("x.bad", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    def test_flag_zero_is_null_zero_answer(self, monkeypatch: Any) -> None:
        lines = self._set_up_tld_block(monkeypatch, "0")
        qstate = make_qstate("x.bad.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any("0.0.0.0" in a for a in answers), f"expected a 0.0.0.0 match in {answers!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"

    @pytest.mark.parametrize(("qtype", "type_text"), [(10, "NULL"), (257, "CAA")])
    def test_tld_blacklist_blocks_any_type(self, monkeypatch: Any, qtype: int, type_text: str) -> None:
        lines = self._set_up_tld_block(monkeypatch, "1")
        monkeypatch.setitem(pfb_unbound.pfb, "python_nolog", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_resolver_con", False)
        monkeypatch.setitem(pfb_unbound.pfb, "sqlite3_dnsbl_con", False)
        qstate = make_qstate("x.bad.", qtype=qtype, q_ip="192.168.1.66")
        qstate.qinfo.qtype_str = type_text
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        msg = DNSMessage.instances[-1]
        assert msg.answer == [], f"expected [], got {msg.answer!r}"
        expected_soa = "{}. 3600 IN SOA {}".format("x.bad", pfb_unbound.DNSBL_NODATA_SOA_RDATA)
        assert msg.authority == [expected_soa], f"expected {[expected_soa]!r}, got {msg.authority!r}"
        rows = [line.split(",") for path, line in lines if path.endswith("dnsbl.log")]
        assert len(rows) == 1, f"expected one dnsbl.log row, got {lines!r}"
        assert rows[0][10] == type_text, f"expected {type_text!r}, got {rows[0][10]!r}"

    def test_tld_blacklist_resolver_dnssec_lookup_resolves_uncached(self, monkeypatch: Any) -> None:
        # The Resolver's own DS lookup for a blacklisted TLD resolves, kept out of the shared cache.
        self._set_up_tld_block(monkeypatch, "1")
        qstate = make_qstate("bad.", qtype=43, is_valrec=1)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_WAIT_MODULE, (
            f"expected {MODULE_WAIT_MODULE!r}, got {qstate.ext_state[0]!r}"
        )
        assert qstate.no_cache_store == 1, f"expected 1, got {qstate.no_cache_store!r}"

    @pytest.mark.parametrize("flag", ["2", "4", "6"])
    def test_silent_flags_emit_no_log_line(self, monkeypatch: Any, flag: str) -> None:
        lines = self._set_up_tld_block(monkeypatch, flag)
        qstate = make_qstate("x.bad.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == MODULE_FINISHED, f"expected {MODULE_FINISHED!r}, got {qstate.ext_state[0]!r}"
        assert lines == [], f"flag {flag} expected no log line, got {lines!r}"


class TestAbpEmptyLogFlagFallsBackToNullBlocking:
    """issue #3539: an ABP block whose feed log_flag is '' builds payload log '0'
    (Null Blocking, logged), never the legacy VIP '1'. log_flag is a required string,
    so '' is the only way a feed reaches the ABP builder without a flag."""

    _FEED = {"raw": "f.raw", "feed": "F", "group": "G", "log_flag": ""}

    def _build(self) -> Any:
        manifest = {"feeds": [dict(self._FEED)]}
        config: dict[str, object] = {"psl_rules": _psl_rules(["com"])}
        return pfb_unbound.build(manifest, config, line_reader=lambda raw: ["||evil.com^"])

    def test_abp_block_with_empty_log_flag_builds_null_blocking_payload(self) -> None:
        result = self._build()
        entries = [db["evil.com"] for db in (result.data_db, result.zone_db) if "evil.com" in db]
        assert len(entries) == 1, f"expected one block entry for evil.com, got {entries!r}"
        assert entries[0]["log"] == "0", f"expected '0', got {entries[0]['log']!r}"

    def test_abp_block_with_empty_log_flag_is_null_zero_answer_and_logged(self, monkeypatch: Any) -> None:
        result = self._build()
        monkeypatch.setitem(pfb_unbound.pfb, "python_blacklist", True)
        monkeypatch.setitem(pfb_unbound.pfb, "python_blocking", True)
        monkeypatch.setitem(pfb_unbound.pfb, "dataDB", True)
        monkeypatch.setitem(pfb_unbound.pfb, "zoneDB", True)
        monkeypatch.setattr(
            pfb_unbound,
            "_snapshot",
            dataclasses.replace(
                pfb_unbound._snapshot,
                data_db=result.data_db,
                zone_db=result.zone_db,
                feed_group_index_db=result.feed_group_index_db,
            ),
        )
        monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
        lines: list[tuple[str, str]] = []
        monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: lines.append((path, line)))
        qstate = make_qstate("evil.com.", qtype=RR_A)
        pfb_unbound.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.return_rcode == RCODE_NOERROR, f"expected {RCODE_NOERROR!r}, got {qstate.return_rcode!r}"
        answers = DNSMessage.instances[-1].answer
        assert any("0.0.0.0" in a for a in answers), f"expected a 0.0.0.0 match in {answers!r}"
        assert any(path.endswith("dnsbl.log") for path, _ in lines), f"expected a log line, got {lines!r}"


class TestManifestAbsentBuiltinLogFlagFallsBackToNullBlocking:
    """issue #3539: a manifest without builtin_log_flag makes every built-in block
    Null Blocking ('0', logged). The flag is read from the real manifest build."""

    def _manifest_flag(self, tmp_path: Any) -> str:
        result = pfb_unbound.dnsbl_build_from_manifest(_write_minimal_dnsbl_manifest(tmp_path))
        assert result is not None
        return result.builtin_log_flag

    def test_tld_allow_block_without_flag_is_null_blocking(self, tmp_path: Any) -> None:
        flag = self._manifest_flag(tmp_path)
        cfg = _make_cfg(tld_allow=True, tld_allow_list=["com"], builtin_log_flag=flag)
        dec = evaluate_domain("example.net", "example.net", "net", False, cfg, _make_containers())
        assert dec.feed == "TLD_Allow", f"expected 'TLD_Allow', got {dec.feed!r}"
        _assert_builtin_shape(dec, "0", False)

    def test_idn_block_without_flag_is_null_blocking(self, tmp_path: Any) -> None:
        flag = self._manifest_flag(tmp_path)
        q = "xn--evil.com"
        cfg = _make_cfg(python_idn=True, builtin_log_flag=flag)
        dec = evaluate_domain(q, q, "com", False, cfg, _make_containers())
        assert dec.feed == "IDN", f"expected 'IDN', got {dec.feed!r}"
        _assert_builtin_shape(dec, "0", False)

    def test_regex_block_without_flag_is_null_blocking(self, tmp_path: Any) -> None:
        flag = self._manifest_flag(tmp_path)
        q = "tracker.evil.com"
        regex_db: dict = {"bad-pattern": _regex_entry(r"tracker")}
        cfg = _make_cfg(regexDB=True, builtin_log_flag=flag)
        dec = evaluate_domain(q, q, "com", False, cfg, _make_containers(regexDB=regex_db))
        assert dec.feed == "bad-pattern", f"expected 'bad-pattern', got {dec.feed!r}"
        _assert_builtin_shape(dec, "0", False)

    def test_tld_blacklist_block_without_flag_is_null_blocking(self, tmp_path: Any, monkeypatch: Any) -> None:
        path = _write_minimal_dnsbl_manifest(tmp_path, tld_wildcard_blacklist=["bad"])
        result = pfb_unbound.dnsbl_build_from_manifest(path)
        assert result is not None
        monkeypatch.setitem(pfb_unbound.pfb, "python_blocking", True)
        snap = _tld_blacklist_snapshot(result, hsts_on=False)
        cfg = pfb_unbound._evaluate_cfg(snap)
        dec = evaluate_domain("x.bad", "x.bad", "bad", False, cfg, snap.containers())
        assert dec.group == "DNSBL_TLD", f"expected 'DNSBL_TLD', got {dec.group!r}"
        _assert_builtin_shape(dec, "0", False)


class TestHandBuiltStructuresAndNumericScanDefaultToNullBlocking:
    """issue #3539: the fail-safe flag '0' (Null Blocking, logged) holds wherever the flag is
    simply absent -- a hand-built BuildResult/Snapshot, and the numeric re-attribution to a regex."""

    def test_hand_built_build_result_carries_null_blocking(self) -> None:
        result = pfb_unbound.BuildResult(
            data_db={},
            zone_db={},
            feed_group_index_db={},
            white_db={},
            counts=0,
            user_regex_db={},
            user_allow_regex_db={},
        )
        assert result.builtin_log_flag == "0", f"expected '0', got {result.builtin_log_flag!r}"

    def test_hand_built_snapshot_carries_null_blocking_into_the_evaluate_cfg(self) -> None:
        snap = pfb_unbound.Snapshot(
            data_db={},
            zone_db={},
            white_db={},
            regex_db={},
            allow_regex_db={},
            user_regex_db={},
            user_allow_regex_db={},
            feed_group_index_db={},
            hsts_db={},
        )
        assert snap.builtin_log_flag == "0", f"expected '0', got {snap.builtin_log_flag!r}"
        cfg = pfb_unbound._evaluate_cfg(snap)
        assert cfg["builtin_log_flag"] == "0", f"expected '0', got {cfg['builtin_log_flag']!r}"

    def test_numeric_reattribution_to_a_higher_band_regex_without_flag_is_null_blocking(self) -> None:
        # A lower-band data hit is discovered first; the numeric scan then finds a strictly higher-band
        # regex on the same name and re-attributes the response to it. No builtin_log_flag key at all.
        q = "evil.com"
        data_db: dict = {q: {"log": "9", "index": 0, "band": 1}}  # sentinel: must be overridden
        regex_db: dict = {
            "important-rule": {"re": re.compile(r"evil"), "important": True, "band": PRIO_FEED_BLOCK_IMPORTANT}
        }
        cfg = _make_cfg(dataDB=True, regexDB=True, important_rules=True)
        containers = _make_containers(
            dataDB=data_db, regexDB=regex_db, feedGroupIndexDB={0: {"feed": "F", "group": "G"}}
        )
        dec = evaluate_domain(q, q, "com", False, cfg, containers)
        assert dec.feed == "important-rule", f"expected 'important-rule', got {dec.feed!r}"
        _assert_builtin_shape(dec, "0", False)

    def test_direct_build_without_flag_writes_a_null_blocking_tld_blacklist_entry(self) -> None:
        # build() is also called with a hand-built config (the manifest reader always supplies the flag).
        config: dict[str, object] = {"psl_rules": _psl_rules(["com"]), "tld_wildcard_blacklist": ["bad"]}
        result = pfb_unbound.build({"feeds": []}, config, line_reader=lambda raw: [])
        assert result.zone_db["bad"]["log"] == "0", f"expected '0', got {result.zone_db['bad']['log']!r}"
        assert result.builtin_log_flag == "0", f"expected '0', got {result.builtin_log_flag!r}"
