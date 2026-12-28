from __future__ import annotations

from typing import cast

import pytest

from tests.smoke import test_syslog_export as syslog


def test_syslog_event_expiry_reports_expected_and_observed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(syslog, "_pfb_event_lines", lambda _vm: ["new event line"])
    with pytest.raises(
        RuntimeError, match=r"salvage cap expired / stuck or environment.*want.*missing.*new event line"
    ):
        syslog._wait_for_event(
            cast(syslog.SmokeVM, object()),
            baseline_len=0,
            want=("missing",),
            any_of=("act=block",),
            timeout=0,
            interval=0,
        )
