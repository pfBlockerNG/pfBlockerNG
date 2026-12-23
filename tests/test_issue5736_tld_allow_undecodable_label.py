"""Issue #5736 -- TLD Allow judges a name by its TLD, also when another label is not valid UTF-8.

Unbound's ``qname_list`` raises as a whole when one label is not UTF-8, while its ``qname_str`` prints
each such byte as ``?``. The TLD then comes from the printed name, so ``<0xff>.example.ru`` gets the
verdict of ``example.ru``. The root name has no TLD either way.
"""

from __future__ import annotations

from typing import Any

import pytest

import pfb_unbound as P
from tests.test_pfb_unbound import MODULE_EVENT_NEW, MODULE_FINISHED, MODULE_WAIT_MODULE, make_qstate


class _UndecodableQinfo:
    """A query name with a label that is not UTF-8, as pythonmod gives it."""

    qtype = 1
    qtype_str = ""

    def __init__(self, qname_str: str) -> None:
        self.qname_str = qname_str

    @property
    def qname_list(self) -> list[str]:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


def _undecodable(qname: str) -> Any:
    qstate = make_qstate(qname)
    qstate.qinfo = _UndecodableQinfo(qname)
    return qstate


@pytest.mark.parametrize(
    ("qname", "tld"),
    [
        ("?.example.ru.", "ru"),
        ("?.example.RU.", "ru"),
        ("www.?.com.", "com"),
        ("example.?.", "?"),
        ("?.", "?"),
        (".", ""),
        ("", ""),
    ],
)
def test_the_tld_is_the_last_printed_label(qname: str, tld: str) -> None:
    assert P.get_tld(_undecodable(qname)) == tld


@pytest.mark.parametrize(
    ("qname", "blocked"),
    [("?.example.ru.", True), ("example.?.", True), ("?.example.com.", False), (".", False)],
)
def test_tld_allow_gives_the_name_the_verdict_of_its_tld(
    qname: str, blocked: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Given TLD Allow with com alone, and that it blocks an ordinary .ru name and lets a .com name through
    monkeypatch.setattr(P, "pfb_log", lambda *a: None)
    monkeypatch.setattr(P, "pfb_db_enqueue", lambda *a: None)
    monkeypatch.setitem(P.pfb, "python_blacklist", True)
    monkeypatch.setitem(P.pfb, "tld_allow", True)
    monkeypatch.setitem(P.pfb, "tld_allow_list", ["com"])
    for control, state in (("www.example.ru.", MODULE_FINISHED), ("www.example.com.", MODULE_WAIT_MODULE)):
        qstate = make_qstate(control)
        P.operate(0, MODULE_EVENT_NEW, qstate, None)
        assert qstate.ext_state[0] == state, f"before: {control}"

    # When a name with an undecodable label is queried, then its TLD decides, and no error row is written
    qstate = _undecodable(qname)
    P.operate(0, MODULE_EVENT_NEW, qstate, None)

    assert qstate.ext_state[0] == (MODULE_FINISHED if blocked else MODULE_WAIT_MODULE)
    assert "Failed" not in capsys.readouterr().err
