"""Issue #4725: a packet pf logs now shows on the pages at once, attributed to the list that blocked it.

The other page tests seed finished log rows. Here the row is made on the box: the filter log's line goes through
syslogd, the Outpost reads it, Core attributes it and writes the logs, and the pages get them from Core.
"""

from __future__ import annotations

import csv
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .test_dns_stats_review import _stats_data
from .test_log import _csrf, _decode_load_body, _post_load
from .webui import row_containing

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_render

ALERTS_PAGE = "/pfblockerng/pfblockerng_alerts.php"
NAME = "uifresh4"
ENTRY = "198.18.0.0/16"  # RFC 2544
BLOCKED = "198.18.6.25"  # listed, and in no feed line itself: only the attribution names its entry
LOCAL_PORT = "42777"


def _tracker(vm: helpers.SmokeVM, table: str) -> str:
    """The rule ID of the list's block rule, as pf numbers it and the filter log names it."""
    rules = vm.ssh("/sbin/pfctl", "-vvsr", timeout=30).stdout
    found = re.search(rf"^@\d+ block .*<{re.escape(table)}:\d+>.* ridentifier (\d+)", rules, re.MULTILINE)
    assert found, f"pf has no block rule of {table}:\n{rules[-2000:]}"
    return found.group(1)


def _ip_block_rows(vm: helpers.SmokeVM) -> list[list[str]]:
    return [
        row for row in csv.reader(helpers.read_log_file(vm, helpers.IP_BLOCK_LOG).splitlines()) if LOCAL_PORT in row
    ]


def test_a_blocked_packet_shows_on_every_page_attributed_to_its_feed(webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    """Given a Deny list whose feed holds 198.18.0.0/16, and no logged event of a host in it,
    When pf logs a packet from that host that the list's rule blocked,
    Then ip_block.log gets one row naming the list, the feed and the feed's entry,
    And the Alerts page, the Reports page's statistics and the Logs page show it."""
    vm = smoke_vm
    feed = helpers.write_local_feed(vm, "ui_fresh4.txt", f"{ENTRY}\n")
    spec = helpers.IpCase(aliasname=NAME, feed_url=feed, header=NAME)
    helpers.inject(vm, spec)
    helpers.reload(vm, "updateip")
    helpers.apply_filter_sync(vm)
    try:
        assert helpers.event_reader_pid(vm), "the Outpost reads no filter log"
        assert _ip_block_rows(vm) == [], "before-state: no event of the host"
        assert BLOCKED not in webui.get(ALERTS_PAGE).text, "before-state: no Alerts row of the host"

        line = (
            f"4,,,{_tracker(vm, spec.alias)},em0,match,block,in,4,0x0,,64,4242,0,DF,6,tcp,60,"
            f"{BLOCKED},192.0.2.15,{LOCAL_PORT},443,0,S,1,,65228,,mss"
        )
        logged = vm.ssh("/usr/bin/logger", "-p", "local0.info", "-t", "filterlog", line, timeout=15)
        assert logged.returncode == 0, f"logger: rc={logged.returncode} {logged.stderr!r}"
        helpers.wait_until(lambda: bool(_ip_block_rows(vm)), timeout=30.0, interval=1.0)

        [row] = _ip_block_rows(vm)
        # [4] action, [8] source, [12] direction, [14] alias, [15] matched entry, [16] feed
        assert (row[4], row[8], row[12], row[14], row[15], row[16]) == (
            "block",
            BLOCKED,
            "in",
            spec.alias,
            ENTRY,
            f"{NAME}_v4",
        ), row

        alert = row_containing(webui.get(ALERTS_PAGE).text, f"pfblockerng_threats.php?host={BLOCKED}")
        assert f"{NAME}_v4" in alert and ENTRY in alert, f"the Alerts row names the feed and its entry: {alert}"
        assert "Not listed" not in alert, f"the feed still lists it: {alert}"

        stats = "".join(panel["html"] for panel in _stats_data(webui, "ip_block_stat")["panels"])
        assert BLOCKED in stats and f"{NAME}_v4" in stats, "Reports counts the host and its feed"

        code, shown = _decode_load_body(_post_load(webui, _csrf(webui), helpers.IP_BLOCK_LOG).text)
        assert code == "0" and ",".join(row[:4]) in shown and BLOCKED in shown, f"Logs page: code={code!r}"
    finally:
        helpers.reset(vm)
