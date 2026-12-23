"""An IDN alert on a CNAME target is logged under the name the client queried (#5295).

With CNAME Validation on, ``operate()`` checks the queried name and then each CNAME target of the
reply. A CNAME target that is blocked is logged under the queried name with a ``_CNAME`` mode. A
target that only gets an IDN alert (IDN Blocking = Confusable) must be logged the same way: the
queried name in the domain column, the mode ``Homoglyph_Alert_CNAME`` and the target in the
evaluated-domain column. Logged under the target's own name, the row reads like a direct lookup of
the target, and the name the client asked for is in no column.
"""

from __future__ import annotations

import types

import pytest

import pfb_unbound
from tests.test_pfb_unbound import MODULE_EVENT_MODDONE, _rr_dname, make_qstate

CLIENT = "192.0.2.50"
QUERIED = "alias.com"
HOP = "mid.net"
TARGET = "xn--bnk-1ce.com"  # "bաnk": Latin letters with one Armenian letter
TARGET_DUAL_FORM = "xn--bnk-1ce [bաnk] Armenian Latin"

# Columns of a dnsbl.log row read here.
NAME, IP, B_TYPE, GROUP, B_EVAL, FEED, MARK = 2, 3, 5, 6, 7, 8, 9


@pytest.fixture(autouse=True)
def _confusable(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """DNSBL and CNAME Validation on, IDN Blocking = Confusable, alerts only; returns the dnsbl.log rows."""
    for key in ("python_blacklist", "python_blocking", "python_cname"):
        pfb_unbound.pfb[key] = True
    pfb_unbound.pfb["idn_mode"] = pfb_unbound.IDN_MODE_CONFUSABLE
    pfb_unbound.pfb["python_idn_block_malicious"] = False
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = False
    rows: list[list[str]] = []
    monkeypatch.setattr(pfb_unbound, "pfb_log", lambda path, line: rows.append(line.rstrip("\n").split(",")))
    monkeypatch.setattr(pfb_unbound, "pfb_db_enqueue", lambda *a: None)
    return rows


def _rrset(kind: str, data: bytes) -> types.SimpleNamespace:
    return types.SimpleNamespace(
        rk=types.SimpleNamespace(type_str=kind),
        entry=types.SimpleNamespace(data=types.SimpleNamespace(count=1, rr_data=[data], ttl=300)),
    )


def _resolve(name: str, *targets: str) -> tuple[types.SimpleNamespace, types.SimpleNamespace]:
    """Run operate() on the resolved reply for ``name``: a CNAME per target, then an address.

    Returns the query state and the reply it was given.
    """
    rrsets = [_rrset("CNAME", _rr_dname(target)) for target in targets] + [_rrset("A", b"\0\4\xc0\0\2\1")]
    reply = types.SimpleNamespace(
        qinfo=types.SimpleNamespace(qname_str=f"{name}.", qtype=1),
        rep=types.SimpleNamespace(an_numrrsets=len(rrsets), rrsets=rrsets, ttl=300, flags=0, security=0),
    )
    qstate = make_qstate(f"{name}.", q_ip=CLIENT, return_msg=reply)
    pfb_unbound.operate(0, MODULE_EVENT_MODDONE, qstate, None)
    return qstate, reply


@pytest.mark.parametrize("chain", [(TARGET,), (HOP, TARGET)], ids=["one-hop", "two-hops"])
def test_an_alert_on_a_cname_target_is_logged_under_the_queried_name(
    _confusable: list[list[str]], chain: tuple[str, ...]
) -> None:
    qstate, reply = _resolve(QUERIED, *chain)

    assert qstate.return_msg is reply, "an alert must not replace the answer"
    assert [
        (row[NAME], row[IP], row[B_TYPE], row[GROUP], row[B_EVAL], row[FEED], row[MARK]) for row in _confusable
    ] == [
        (
            QUERIED,
            CLIENT,
            "Homoglyph_Alert_CNAME",
            pfb_unbound.IDN_GROUP_SUSPECT,
            TARGET,
            pfb_unbound.IDN_FEED_SUSPECT,
            "+",
        )
    ], f"expected one alert row under the queried name, got {_confusable!r}"


def test_a_direct_lookup_of_the_name_keeps_its_alert_row(_confusable: list[list[str]]) -> None:
    _resolve(TARGET)

    assert [(row[NAME], row[B_TYPE], row[B_EVAL]) for row in _confusable] == [
        (TARGET, "Homoglyph_Alert", TARGET_DUAL_FORM)
    ], f"expected the direct alert row, got {_confusable!r}"


def test_a_cname_target_that_is_blocked_is_still_a_cname_block_row(_confusable: list[list[str]]) -> None:
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = True

    _resolve(QUERIED, TARGET)

    assert [(row[NAME], row[B_TYPE], row[GROUP]) for row in _confusable] == [
        (QUERIED, "Python_CNAME", pfb_unbound.IDN_GROUP_SUSPECT)
    ], f"expected one CNAME block row, got {_confusable!r}"


def test_an_alert_on_the_queried_name_and_on_its_target_gives_one_row_each(_confusable: list[list[str]]) -> None:
    queried = "xn--pple-43d.com"  # "аpple": a Cyrillic first letter

    _resolve(queried, TARGET)

    assert [(row[NAME], row[B_TYPE], row[B_EVAL].split(" ")[0]) for row in _confusable] == [
        (queried, "Homoglyph_Alert", "xn--pple-43d"),
        (queried, "Homoglyph_Alert_CNAME", TARGET),
    ], f"expected the direct alert, then the target's, got {_confusable!r}"


def test_an_idn_block_of_a_cname_target_names_the_target_in_the_evaluated_domain_column(
    _confusable: list[list[str]],
) -> None:
    """#5302: the Alerts page acts on the evaluated-domain column of a ``_CNAME`` row, so it holds the target's name."""
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = True

    _resolve(QUERIED, HOP, TARGET)

    assert [(row[NAME], row[B_TYPE], row[B_EVAL]) for row in _confusable] == [(QUERIED, "Python_CNAME", TARGET)], (
        f"expected the target's name in the evaluated-domain column, got {_confusable!r}"
    )


def test_an_idn_block_of_the_queried_name_keeps_the_dual_form(_confusable: list[list[str]]) -> None:
    """A direct IDN block row still describes the offending label in the evaluated-domain column."""
    pfb_unbound.pfb["python_idn_escalate_suspicious"] = True

    _resolve(TARGET)

    assert [(row[NAME], row[B_TYPE], row[B_EVAL]) for row in _confusable] == [(TARGET, "Python", TARGET_DUAL_FORM)], (
        f"expected the direct block row with the dual form, got {_confusable!r}"
    )
