"""Reports shows the connections that pfB-ZTA's Monitor logged (#5744)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from .test_alerts_render_verify import (
    ALERTS_PAGE,
    IP_MATCH_LOG,
    _append,
    _backup_seeded_files,
    _ip_line,
    _restore_seeded_files,
)
from .webui import row_containing

if TYPE_CHECKING:
    from .. import helpers
    from .webui import WebUI

pytestmark = [pytest.mark.ui_render]
UNANSWERED = "203.0.113.77"


def test_a_monitored_connection_is_shown_as_logged(smoke_vm: helpers.SmokeVM, webui: WebUI) -> None:
    """Given a row as Core writes it for Monitor's rule, When the Alerts page is read, Then the row names pfB-ZTA, says
    why it is there, and is not struck out as an address that no feed lists any more.
    """
    backups = _backup_seeded_files(smoke_vm, (IP_MATCH_LOG,))
    try:
        line = _ip_line(
            src_ip="192.168.1.100",
            dst_ip=UNANSWERED,
            direction="out",
            alias="pfb_zta",
            ip_eval="Unknown",
            feed="pfB-ZTA",
            action="match",
        )
        _append(smoke_vm, IP_MATCH_LOG, line)
        page = webui.get(ALERTS_PAGE)
        assert page.status_code == 200
        row = row_containing(page.text, UNANSWERED)
        assert "pfB-ZTA<br /><small>Unknown</small>" in row, row
        assert "pfB-DNS did not give this client this address" in row, row
        for marker in ("<s>", "Not listed", "PFBIPSUP|", "IPULCK|"):
            assert marker not in row, f"{marker!r}: {row}"
    finally:
        errors = _restore_seeded_files(smoke_vm, backups)
        assert not errors, errors
