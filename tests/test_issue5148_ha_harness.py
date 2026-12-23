"""What the HA smoke harness may rely on for a node that runs pfSense 26.10 (issue #5148)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from tests.smoke import ha_policy, ha_versions


def test_an_empty_list_that_is_live_reads_as_config_xml_stores_it(monkeypatch: pytest.MonkeyPatch) -> None:
    live = {
        "pfblockerngdnsbl": {"config": []},
        "pfblockernglistsv4": {"config": [{"aliasname": "a", "row": []}, {"aliasname": "b", "row": [{"url": ""}]}]},
        "pfblockerngglobal": "",
        "pfblockerngsync": [],
    }
    monkeypatch.setattr(ha_versions.hp, "php_json", lambda *_a, **_k: live)

    assert ha_versions.pfb_sections(SimpleNamespace()) == {  # type: ignore[arg-type]
        "pfblockerngdnsbl": "",
        "pfblockernglistsv4": {"config": [{"aliasname": "a"}, {"aliasname": "b", "row": [{"url": ""}]}]},
        "pfblockerngglobal": "",
        "pfblockerngsync": "",
    }


def test_the_quiet_wait_covers_the_run_horizon(monkeypatch: pytest.MonkeyPatch) -> None:
    slept: list[float] = []
    monkeypatch.setattr("time.sleep", slept.append)

    ha_policy.core_sync_quiet()

    # check_reload_status starts a queued run at most five seconds later
    assert sum(slept) > 5
