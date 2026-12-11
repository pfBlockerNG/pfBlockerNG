"""Off-appliance contract tests for the maintenance smoke runner."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from tests.smoke import helpers as h


def test_run_maintenance_drains_before_the_verb_and_returns_ssh_result(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[Any, ...]] = []
    vm: Any = SimpleNamespace()
    ssh_result: Any = SimpleNamespace(returncode=0, stdout="", stderr="")

    def wait_no_active_pfb_task(received_vm: Any) -> None:
        events.append(("drain", received_vm))

    def ssh(*args: Any, timeout: float = 60.0) -> Any:
        events.append(("ssh", args, timeout))
        return ssh_result

    vm.ssh = ssh
    monkeypatch.setattr(h, "wait_no_active_pfb_task", wait_no_active_pfb_task)

    result = h.run_maintenance(vm)

    # Core's own maintenance verb (issue #4599), never the retired tick, with the 180s budget the runner keeps.
    assert events == [("drain", vm), ("ssh", (h.PHP_BIN, "-f", h.PFB_INC, "core_maintenance"), 180.0)], (
        f"expected drain before the maintenance verb with the 180s budget, got events={events!r}"
    )
    assert result is ssh_result, f"runner must preserve SSH result object, got {result!r}"
