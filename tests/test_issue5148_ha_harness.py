"""What the HA smoke harness may rely on for a node that runs pfSense 26.10 (issue #5148)."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from tests.smoke import ha_policy, ha_versions


def test_an_empty_list_that_is_live_reads_as_config_xml_stores_it(monkeypatch: pytest.MonkeyPatch) -> None:
    live = {
        "pfblockerngdnsbl": {"config": []},
        "pfblockernglistsv4": {"config": [{"aliasname": "a", "row": []}, {"aliasname": "b", "row": [{"url": ""}]}]},
        "pfblockerngglobal": "",
    }
    monkeypatch.setattr(ha_versions.hp, "php_json", lambda *_a, **_k: live)

    assert ha_versions.pfb_sections(SimpleNamespace()) == {  # type: ignore[arg-type]
        "pfblockerngdnsbl": "",
        "pfblockernglistsv4": {"config": [{"aliasname": "a"}, {"aliasname": "b", "row": [{"url": ""}]}]},
        "pfblockerngglobal": "",
    }


def test_the_quiet_wait_covers_the_run_horizon_on_a_guest_that_logs_no_sync(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr("time.sleep", slept.append)
    guest = SimpleNamespace(ssh=lambda *_a, **_k: subprocess.CompletedProcess([], 0, "none\n", ""))

    ha_policy.core_sync_quiet(guest)  # type: ignore[arg-type]

    # check_reload_status starts a queued run at most five seconds later
    assert sum(slept) > 5
