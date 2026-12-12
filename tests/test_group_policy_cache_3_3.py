"""Issue #4629: a Group Policy bypassed answer stays out of Unbound's shared cache
(release/3.3 Python decider)."""

from __future__ import annotations

import builtins
from types import SimpleNamespace
from typing import Any

import pytest

import pfb_unbound

MODULE_WAIT_MODULE = 2
MODULE_EVENT_MODDONE = 5
BYPASSED = "192.168.1.66"
OTHER = "192.168.1.77"


@pytest.fixture(autouse=True)
def dnsbl(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNSBL on, evil.com listed, BYPASSED on the Group Policy bypass list."""
    for name, value in {
        "MODULE_WAIT_MODULE": MODULE_WAIT_MODULE,
        "MODULE_EVENT_MODDONE": MODULE_EVENT_MODDONE,
        "RR_TYPE_ANY": 255,
    }.items():
        monkeypatch.setattr(builtins, name, value, raising=False)
    for key, value in {
        "rr_types": (1, 28, 255),
        "noAAAADB": False,
        "safeSearchDB": False,
        "python_control": False,
        "python_blacklist": True,
        "gpListDB": True,
        "python_cname": False,
        "python_blocking": True,
        "dataDB": True,
        "zoneDB": False,
        "whiteDB": False,
        "regexDB": False,
        "hstsDB": False,
        "python_tld": False,
        "python_idn": False,
    }.items():
        monkeypatch.setitem(pfb_unbound.pfb, key, value)
    for name, value in {
        "dataDB": {"evil.com": {"log": "1", "index": 0}},
        "gpListDB": {BYPASSED: 0},
        "dnsblDB": {},
        "excludeDB": [],
    }.items():
        monkeypatch.setattr(pfb_unbound, name, value, raising=False)
    monkeypatch.setattr(pfb_unbound, "get_details_reply", lambda *_a: True)


def _qstate(qname: str, client: str) -> Any:
    return SimpleNamespace(
        qinfo=SimpleNamespace(
            qname_str=qname, qtype=1, qtype_str="A", qname_list=[*qname.rstrip(".").split("."), ""]
        ),
        mesh_info=SimpleNamespace(reply_list=SimpleNamespace(query_reply=SimpleNamespace(addr=client), next=None)),
        return_msg=None,
        return_rcode=None,
        ext_state={},
        no_cache_store=0,
        is_valrec=0,
    )


@pytest.mark.parametrize(
    ("event", "ext_state"),
    [
        (builtins.MODULE_EVENT_NEW, MODULE_WAIT_MODULE),
        (builtins.MODULE_EVENT_PASS, MODULE_WAIT_MODULE),
        (MODULE_EVENT_MODDONE, builtins.MODULE_FINISHED),
    ],
)
@pytest.mark.parametrize("qname", ["evil.com.", "good.com."])
def test_bypassed_answer_is_never_stored_in_the_shared_cache(qname: str, event: int, ext_state: int) -> None:
    # Unbound answers cache hits before operate() runs, so a stored bypassed answer reaches
    # every other client. An unlisted name is kept out too: a block on its CNAME chain is
    # only found after the iterator stored the answer.
    qstate = _qstate(qname, BYPASSED)
    pfb_unbound.operate(0, event, qstate, None)
    assert qstate.ext_state.get(0) == ext_state, f"expected ext_state {ext_state!r}, got {qstate.ext_state.get(0)!r}"
    assert qstate.no_cache_store == 1, f"expected no_cache_store 1, got {qstate.no_cache_store!r}"


def test_other_clients_answers_are_still_cached() -> None:
    qstate = _qstate("good.com.", OTHER)
    pfb_unbound.operate(0, builtins.MODULE_EVENT_NEW, qstate, None)
    assert qstate.ext_state.get(0) == MODULE_WAIT_MODULE, f"expected WAIT_MODULE, got {qstate.ext_state.get(0)!r}"
    assert qstate.no_cache_store == 0, f"expected no_cache_store 0, got {qstate.no_cache_store!r}"
