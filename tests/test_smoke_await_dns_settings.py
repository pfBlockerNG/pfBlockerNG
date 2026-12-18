"""``await_pfb_dns_settings()`` returns only once pfB-DNS serves the settings of the notice it sent (issue #4842)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from tests.smoke import helpers as h

VM: Any = object()


def _status(
    generation: int, state: str = "serving", *, of: int | None = None, instance: str = "a" * 32
) -> dict[str, Any]:
    outcome = {"state": state, "generation": generation if of is None else of}
    return {"instance": instance, "generation": generation, "outcome": outcome}


def _arrange(monkeypatch: pytest.MonkeyPatch, *statuses: dict[str, Any] | None, generation: int | None = 7) -> None:
    """Core names ``generation`` for the notice; each ``GetDNSStatus`` gives the next of ``statuses``, then the last."""
    left = list(statuses)
    told = {"reason": None, "generation": generation, "instance": None if generation is None else "a" * 32}
    monkeypatch.setattr(h, "_php_read_scalar", lambda *_a, **_kw: json.dumps(told))
    monkeypatch.setattr(h, "dns_status", lambda _vm: left.pop(0) if len(left) > 1 else left[0])
    monkeypatch.setattr(
        h, "core_update_view", lambda _vm, **_kw: pytest.fail("an Update says nothing about the settings")
    )
    monkeypatch.setattr(h.time, "sleep", lambda _s: None)


@pytest.mark.parametrize(
    "before",
    [
        None,  # Core does not answer for a moment
        _status(6),
        _status(6, "starting"),
        _status(6, "failed", of=6),  # the failure of an earlier generation
        _status(6, "starting", instance="b" * 32),  # a Core started meanwhile, which does not serve yet
    ],
    ids=["no answer", "earlier generation", "restart", "earlier failure", "new Core starting"],
)
@pytest.mark.parametrize("applied", [7, 8])
def test_waits_past_what_is_not_the_notices_generation(
    monkeypatch: pytest.MonkeyPatch, before: dict[str, Any] | None, applied: int
) -> None:
    seen = 0
    _arrange(monkeypatch, before, before, _status(applied))
    read = h.dns_status

    def counted(vm: Any) -> dict[str, Any] | None:
        nonlocal seen
        seen += 1
        return read(vm)

    monkeypatch.setattr(h, "dns_status", counted)

    h.await_pfb_dns_settings(VM)

    assert seen == 3, f"returned after {seen} reads of the status, want 3: the third is the first that shows it served"


def test_a_core_started_meanwhile_serves_the_settings_it_read_at_its_start(monkeypatch: pytest.MonkeyPatch) -> None:
    _arrange(monkeypatch, _status(0, instance="b" * 32))
    h.await_pfb_dns_settings(VM)


@pytest.mark.parametrize("state", ["stopped", "failed"])
def test_raises_at_once_when_the_notice_left_pfb_dns_not_serving(monkeypatch: pytest.MonkeyPatch, state: str) -> None:
    _arrange(monkeypatch, _status(6, state, of=7))
    with pytest.raises(RuntimeError, match=f"does not serve.*'state': '{state}'"):
        h.await_pfb_dns_settings(VM)


def test_raises_when_core_named_no_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    _arrange(monkeypatch, _status(6), generation=None)
    with pytest.raises(RuntimeError, match="named no pfB-DNS generation"):
        h.await_pfb_dns_settings(VM)


def test_raises_with_the_last_status_when_the_generation_is_never_applied(monkeypatch: pytest.MonkeyPatch) -> None:
    _arrange(monkeypatch, _status(6))
    with pytest.raises(RuntimeError, match="stuck/environment.*generation 7.*'generation': 6"):
        h.await_pfb_dns_settings(VM, timeout=0.01)
