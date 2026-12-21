"""The pinned previous package installs on an image without a package only it declares (issue #5148).

It declares ``py-charset-normalizer``, which the pfSense 26.10 image does not carry and no released package for 26.10
needs. The previous package runs without it: a feed that is not UTF-8 is then read as it came.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.smoke import ha_versions, test_core_scheduled_maintenance


@pytest.fixture
def guest(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A guest that records the commands it gets and answers each with success."""
    commands: list[str] = []

    def ssh(*command: str, **_kw: Any) -> subprocess.CompletedProcess[str]:
        commands.append(" ".join(command))
        return subprocess.CompletedProcess(command, 0, "", "")

    for module in (ha_versions, test_core_scheduled_maintenance):
        monkeypatch.setattr(module.h, "wait_unbound_ready", lambda _vm: None)
        monkeypatch.setattr(module.h, "_write_cron_disable_flag", lambda _vm: None)
    return SimpleNamespace(ssh=ssh, ssh_argv=lambda _command: ["true"], commands=commands)


def _accepts_a_missing_dependency(guest: SimpleNamespace) -> bool:
    (added,) = (command.split() for command in guest.commands if " add " in command)
    return "-M" in added


@pytest.mark.parametrize(("build", "accepts"), [("previous", True), ("branch", False)])
def test_only_the_previous_build_of_an_ha_node_may_miss_a_dependency(
    guest: SimpleNamespace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, build: str, accepts: bool
) -> None:
    (tmp_path / "x.pkg").write_text("")
    monkeypatch.setattr(ha_versions, "announce", lambda *_a: build)

    ha_versions.install_build(guest, tmp_path / "x.pkg", build, node="A", phase="p")  # type: ignore[arg-type]

    assert _accepts_a_missing_dependency(guest) is accepts, guest.commands


@pytest.mark.parametrize(("options", "accepts"), [({"previous": True}, True), ({}, False)])
def test_only_the_previous_build_of_a_forced_install_may_miss_a_dependency(
    guest: SimpleNamespace, tmp_path: Path, options: dict[str, bool], accepts: bool
) -> None:
    (tmp_path / "x.pkg").write_text("")

    test_core_scheduled_maintenance._force_install(guest, tmp_path / "x.pkg", **options)  # type: ignore[arg-type]

    assert _accepts_a_missing_dependency(guest) is accepts, guest.commands


def test_the_maintenance_transition_says_which_package_is_the_previous_one(monkeypatch: pytest.MonkeyPatch) -> None:
    previous, current = Path("/tmp/previous.pkg"), Path("/tmp/current.pkg")
    installed: list[tuple[Path, dict[str, bool]]] = []
    stored = {test_core_scheduled_maintenance.SCHEDULE_HOUR: "4", test_core_scheduled_maintenance.SCHEDULE_MINUTE: "0"}
    monkeypatch.setattr(test_core_scheduled_maintenance.h, "config_get", lambda _vm, path: stored[path])
    monkeypatch.setattr(
        test_core_scheduled_maintenance, "_force_install", lambda _vm, pkg, **options: installed.append((pkg, options))
    )

    test_core_scheduled_maintenance._install_package_transition(SimpleNamespace(), previous, current, "4")  # type: ignore[arg-type]

    assert installed == [(previous, {"previous": True}), (current, {})]
