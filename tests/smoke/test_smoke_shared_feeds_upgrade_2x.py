"""Issue #6119: settings that 2.x stored survive the upgrade to shared feeds.

Two of them were steps of the installer alone, and Core can read the settings, and so convert the groups, before the
installer comes to them: the EasyList page (``pfblockerngdnsbleasylist``), which becomes a DNSBL group, and the Advanced
Inbound settings under their former names (``autoports`` with ``aliasports``).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_core_scheduled_maintenance import _force_install
from .test_smoke_core_api import await_core_up
from .test_smoke_shared_feeds_upgrade import _config, _Feeds, _php_value, _row, install_earlier_package

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(60)]

EASYLIST = "installedpackages/pfblockerngdnsbleasylist"
EASYLIST_FEED = "EasyList"  # the header of its first feed, in the page of 2.x and in the package's catalog
PORTS = "up6119ports"
PORT = "6119"


@dataclass
class Upgraded:
    easylist_page: Any  # what is left of the former page's section
    dnsbl: dict[str, list[str]]  # each group with the names of its feeds
    permit: dict[str, Any]
    rules: list[str]  # the loaded pf rules of the Permit group


@pytest.fixture(scope="module")
def upgraded(smoke_vm: SmokeVM, prev_pkg: Path) -> Iterator[Upgraded]:
    vm = smoke_vm
    branch = Path(os.environ["SMOKE_PKG"])
    feeds = _Feeds()
    feeds.files = {"up2first.txt": "198.51.100.61\n", "up2mine.txt": f"{h.unique_domain('up6119mine')}\n"}
    v4 = {
        "aliasname": "Up2Permit",
        "action": "Permit_Inbound",
        "logging": "enabled",
        "cron": "EveryDay",
        "autoports": "on",
        "aliasports": PORTS,
        "autoproto": "tcp",
        "row": [_row(feeds, "up2first", "up2first.txt")],
    }
    mine = {
        "aliasname": "Up2Mine",
        "action": "unbound",
        "order": "default",
        "logging": "disabled_log",
        "cron": "EveryDay",
        "row": [_row(feeds, "up2mine", "up2mine.txt")],
    }
    page = {
        "aliasname": "EasyList",
        "description": "",
        "action": "unbound",
        "cron": "Weekly",
        "dow": "3",
        "logging": "disabled_log",
        "order": "default",
        "row": [{"state": "Enabled", "header": EASYLIST_FEED}],
    }
    ports = {"name": PORTS, "type": "port", "address": PORT, "descr": "", "detail": ""}
    try:
        # Given the earlier package on a box whose configuration still has what 2.x stored
        install_earlier_package(vm, prev_pkg)
        paths = [h.CFG_DNSBL_GROUPS, h.CFG_IP_V4_GROUPS, h.CFG_IP_V6_GROUPS]
        paths += [h.CFG_DNSBL_FEEDS, h.CFG_IP_V4_FEEDS, h.CFG_IP_V6_FEEDS]
        drop = "".join(f"config_del_path({h._php_str(path.rsplit('/', 1)[0])});\n" for path in paths)
        stored = h.php_eval(
            vm,
            f"{drop}"
            f"$g = config_get_path({h._php_str(h.CFG_GLOBAL)}, array());\n"
            "$g['enable_cb'] = 'on'; $g['pfb_keep'] = 'on';\n"
            "$g['pfb_feed_internal_allowlist'] = base64_encode('192.168.89.0/24');\n"
            f"config_set_path({h._php_str(h.CFG_GLOBAL)}, $g);\n"
            f"$ip = config_get_path({h._php_str(h.CFG_IP_SETTINGS)}, array());\n"
            f"$ip['inbound_interface'] = $ip['outbound_interface'] = {h._php_str(h.SMOKE_IP_IFACE)};\n"
            "$ip['suppression'] = 'off';\n"
            f"config_set_path({h._php_str(h.CFG_IP_SETTINGS)}, $ip);\n"
            f"config_set_path('aliases/alias', [...config_get_path('aliases/alias', []), {_php_value(ports)}]);\n"
            f"config_set_path('{EASYLIST}/config', {_php_value([page])});\n"
            f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, {_php_value([mine])});\n"
            f"config_set_path({h._php_str(h.CFG_IP_V4_LISTS)}, {_php_value([v4])});\n"
            "write_config('pfBlockerNG smoke: settings of 2.x');\necho 'OK';",
        )
        assert stored.returncode == 0 and "OK" in stored.stdout, f"the settings of 2.x were not stored: {stored}"

        # When the branch package is installed over it and an IP Update runs
        _force_install(vm, branch)
        await_core_up(vm)
        h.await_core_idle(vm)
        h.reload(vm, "updateip", wait_unbound=False)
        h.apply_filter_sync(vm)

        names = {feed["id"]: feed["name"] for feed in _config(vm, h.CFG_DNSBL_FEEDS) or []}
        dnsbl = {
            group["aliasname"]: [names.get(item.get("feed"), f"unknown {item}") for item in group.get("item") or []]
            for group in _config(vm, h.CFG_DNSBL_GROUPS) or []
        }
        permit: dict[str, Any] = next(
            (g for g in _config(vm, h.CFG_IP_V4_GROUPS) or [] if g["aliasname"] == "Up2Permit"), {}
        )
        loaded = vm.ssh(h.PFCTL, "-sr")
        assert loaded.returncode == 0, f"pfctl -sr failed: {loaded.stderr}"
        rules = [line for line in loaded.stdout.splitlines() if "<pfB_Up2Permit_v4" in line]
        result = Upgraded(_config(vm, EASYLIST), dnsbl, permit, rules)
        print(f"PFB_6119 2.x: {result}", flush=True)
        yield result
    finally:
        h.collect_host_diagnostics(vm)
        feeds.server.shutdown()
        feeds.server.server_close()
        _force_install(vm, branch)  # whatever failed, a later module finds the branch package
        h.php_eval(
            vm,
            "config_set_path('aliases/alias', array_values(array_filter(config_get_path('aliases/alias', []), "
            f"fn($a) => ($a['name'] ?? '') !== '{PORTS}')));\n"
            "write_config('pfBlockerNG smoke: drop the port alias');\necho 'OK';",
        )


def test_the_easylist_page_is_a_group_beside_the_others(upgraded: Upgraded) -> None:
    assert upgraded.dnsbl == {"Up2Mine": ["up2mine"], "EasyList": [EASYLIST_FEED]}
    assert upgraded.easylist_page is None


def test_the_permit_group_keeps_its_port_alias(upgraded: Upgraded) -> None:
    group = {key: upgraded.permit.get(key) for key in ("autoports_in", "aliasports_in", "autoproto_in", "autoports")}
    assert group == {"autoports_in": "on", "aliasports_in": PORTS, "autoproto_in": "tcp", "autoports": None}


def test_the_loaded_rule_of_the_permit_group_has_the_port(upgraded: Upgraded) -> None:
    assert upgraded.rules, "the Permit group has no loaded rule"
    assert all(f"port = {PORT}" in rule for rule in upgraded.rules), upgraded.rules
