"""Issue #6005: a verdict asked through the query channel does not use up a name's IDN alert row.

With IDN Blocking = Confusable, a look-alike name that still resolves gets one ``Homoglyph_Alert`` row
in dnsbl.log, on the query that evaluates it. ``dnsbl_query_answer()`` evaluates names as well, for the
event logger of the DNSBL web server, and logs nothing: the next DNS query must still write the row.
"""

from __future__ import annotations

import types

import pytest

import pfb_unbound
from tests.test_pfb_unbound import MODULE_EVENT_MODDONE, MODULE_EVENT_NEW, RR_A, _rr_dname, add_white, make_qstate

CLIENT = "192.0.2.50"
SUSPICIOUS = "xn--bnk-1ce.com"  # "bաnk": Latin letters with one Armenian letter
LATIN_CYRILLIC = "xn--pple-43d.com"  # "аpple": a Cyrillic first letter

NAME, IP, B_TYPE = 2, 3, 5


@pytest.fixture
def rows(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """DNSBL and CNAME Validation on, IDN Blocking = Confusable, alerts only; the dnsbl.log rows."""
    for key in ("python_blacklist", "python_blocking", "python_cname"):
        pfb_unbound.pfb[key] = True
    pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
    pfb_unbound.pfb["python_idn_block_malicious"] = False
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
    written: list[list[str]] = []
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: written.append(line.split(",")))
    monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
    return written


def _query(name: str) -> None:
    pfb_unbound.operate(0, MODULE_EVENT_NEW, make_qstate(f"{name}.", qtype=RR_A, q_ip=CLIENT), None)


def _alerts(rows: list[list[str]]) -> list[tuple[str, str, str]]:
    return [(row[NAME], row[IP], row[B_TYPE]) for row in rows]


@pytest.mark.parametrize("name", [SUSPICIOUS, LATIN_CYRILLIC])
def test_the_first_dns_query_after_a_channel_question_logs_the_alert_once(rows: list[list[str]], name: str) -> None:
    for _ in range(2):
        assert pfb_unbound.dnsbl_query_answer(name, "A")["blocked"] is False
    assert rows == [], "the channel itself logs nothing"

    _query(name)
    _query(name)

    assert _alerts(rows) == [(name, CLIENT, "Homoglyph_Alert")]


def test_a_channel_question_after_the_alert_does_not_repeat_it(rows: list[list[str]]) -> None:
    _query(SUSPICIOUS)
    pfb_unbound.dnsbl_query_answer(SUSPICIOUS, "A")
    _query(SUSPICIOUS)

    assert _alerts(rows) == [(SUSPICIOUS, CLIENT, "Homoglyph_Alert")]


def test_a_whitelisted_name_keeps_its_alert_after_a_channel_question(rows: list[list[str]]) -> None:
    add_white(SUSPICIOUS, wildcard=False)
    pfb_unbound.dnsbl_query_answer(SUSPICIOUS, "A")

    _query(SUSPICIOUS)

    assert _alerts(rows) == [(SUSPICIOUS, CLIENT, "Homoglyph_Alert")]


def test_a_cname_target_keeps_its_alert_after_a_channel_question(rows: list[list[str]]) -> None:
    pfb_unbound.dnsbl_query_answer(SUSPICIOUS, "A")

    def rrset(kind: str, data: bytes) -> types.SimpleNamespace:
        return types.SimpleNamespace(
            rk=types.SimpleNamespace(type_str=kind),
            entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[data], ttl=300)),
        )

    rrsets = [rrset("CNAME", _rr_dname(SUSPICIOUS)), rrset("A", b"\0\4\xc0\0\2\1")]
    reply = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str="alias.com.", qtype=1),
        rep=types.SimpleNamespace(an_numrrsets=len(rrsets), rrsets=rrsets, ttl=300, flags=0, security=0),
    )
    pfb_unbound.operate(0, MODULE_EVENT_MODDONE, make_qstate("alias.com.", q_ip=CLIENT, return_msg=reply), None)

    assert _alerts(rows) == [("alias.com", CLIENT, "Homoglyph_Alert_CNAME")]
