"""Issue #6119: the groups of an earlier package after an upgrade, and after its backup is restored on the upgraded box.

The earlier package (``prev_pkg``) stores groups of all three types with their feeds as rows and runs an Update. Then:

* the branch package is installed over it and an Update runs: every group is there with its feeds, and the pf tables and
  the DNS answers are what they were;
* the earlier package's config.xml is restored on that box with config_restore(), as Config History does, and an Update
  runs: that Update's read of the settings starts the install step (issue #6180), which runs an Update of its own. The
  groups, the pf tables and the DNS answers are what they were, the feeds keep their IDs, and no feed on Hold is
  downloaded again, though its source has other content by then;
* the installer of the branch package runs again, as it does at the boot after a restore, and an Update runs: all of
  that still holds, and the DNS answers are what they were.

All VM work runs once, in the module fixture (the smoke workflow caps a test body at 30 s, not fixtures); the tests only
assert on what it observed. Every name is answered by the stub DNS, and every feed is served by this module.
"""

from __future__ import annotations

import base64
import json
import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from . import helpers as h
from .conftest import GUEST_TO_HOST_ALIAS, SmokeVM, _StubDnsServer
from .test_core_scheduled_maintenance import _force_install
from .test_smoke_core_api import await_core_up, php_json

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(60)]

BACKUP = "/root/pfb-smoke-6119-earlier.xml"
EARLIER_VERSION = "4.0.0"
SCHEDULE = {"cron": "EveryDay"}
# What each held source serves once the earlier package has downloaded it
CHANGED = {"up4held.txt": "198.51.100.99\n", "up6held.txt": "2001:db8:6119::99\n"}
TABLES = ("pfB_Up4_v4", "pfB_Up4Permit_v4", "pfB_Up4Names_v4", "pfB_Up6_v6")
GROUP_FEEDS = {
    "v4": {
        "Up4": ["up4first", "up4held", "Up4_custom"],
        "Up4Permit": ["up4first"],  # the same source as Up4's first row: one feed that both groups use
        "Up4Names": ["Up4Names_custom"],
    },
    "v6": {"Up6": ["up6first", "up6held", "Up6_custom"]},
    "dnsbl": {"UpDns": ["updnsfirst", "updnsheld", "UpDns_custom"]},
}


class _Feeds:
    """An HTTP server for the guest that keeps the name of every file it was asked for."""

    def __init__(self) -> None:
        self.files: dict[str, str] = {}
        self.asked: list[str] = []
        feeds = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 (stdlib name)
                name = self.path.lstrip("/")
                feeds.asked.append(name)
                body = feeds.files.get(name, "").encode()
                self.send_response(200 if body else 404)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def url(self, name: str) -> str:
        return f"http://{GUEST_TO_HOST_ALIAS}:{self.server.server_address[1]}/{name}"


@dataclass
class Observed:
    groups: dict[str, dict[str, list[str]]]  # by type, each group with the names of its feeds
    ids: dict[str, dict[str, str]]  # by type, each feed's ID by its name
    former: list[str]  # the sections of an earlier version that are still stored
    tables: dict[str, list[str]]
    answers: dict[str, str]  # each probed name: its rcode and its addresses
    asked: list[str]  # the files the guest asked for in the Update


@dataclass
class Run:
    names: dict[str, str]
    typed_names: str  # the Custom List of Up4Names as the earlier package had it
    before: Observed
    upgraded: Observed
    restored: Observed
    reinstalled: Observed
    converted_names: str  # the text of Up4Names' Custom Source after the upgrade


def install_earlier_package(vm: SmokeVM, prev_pkg: Path, *, stub_upstream: bool = False) -> None:
    """Make the box one that has only ever had the earlier package.

    What the branch package does once, on its first start after an upgrade (it takes over the lists that are there, and
    turns pfB-DNS on for a box with DNSBL on), it does not do again on a box where an earlier module installed it.
    """
    if h.pkg_installed(vm):
        h.release_pfb_dns(vm)
        off = h.php_eval(
            vm,
            f"config_set_path({h._php_str(h.CFG_GLOBAL + '/pfb_keep')}, '');\n"
            "write_config('pfBlockerNG smoke: Keep Settings off');\necho 'OK';",
        )
        assert off.returncode == 0 and "OK" in off.stdout, f"Keep Settings was not turned off: {off}"
        h.undeploy(vm)
    left = vm.ssh(f"/bin/ls -d {h.CORE_STATE_DIR} {h.PFB_DBDIR} 2>/dev/null").stdout.strip()
    assert left == "", f"the box is not clean: {left}"
    assert _config(vm, "installedpackages/pfblockerngdns") is None, "the box is not clean: pfB-DNS has settings"
    if stub_upstream:  # before the package: the helper asks an installed one what only the branch has
        h.use_system_dns_upstream(vm)
    h._write_cron_disable_flag(vm)
    _force_install(vm, prev_pkg, previous=True)


def _php_value(value: Any) -> str:
    return f"json_decode(base64_decode('{base64.b64encode(json.dumps(value).encode()).decode()}'), TRUE)"


def _row(feeds: _Feeds, header: str, file: str, state: str = "Enabled") -> dict[str, str]:
    return {"format": "auto", "state": state, "url": feeds.url(file), "header": header}


def _store_earlier_groups(vm: SmokeVM, feeds: _Feeds, names: dict[str, str], typed_names: str) -> None:
    """Store the settings and the groups the way the earlier package's pages did."""
    ip = {"logging": "enabled", **SCHEDULE}
    v4 = [
        {
            "aliasname": "Up4",
            "action": "Deny_Both",
            "row": [_row(feeds, "up4first", "up4first.txt"), _row(feeds, "up4held", "up4held.txt", "Hold")],
            "custom": h._b64_textarea(["198.51.100.30"]),
            **ip,
        },
        {"aliasname": "Up4Permit", "action": "Permit_Inbound", "row": [_row(feeds, "up4again", "up4first.txt")], **ip},
        {
            "aliasname": "Up4Names",
            "action": "Deny_Both",
            "custom": base64.b64encode(typed_names.encode()).decode(),
            "whois_convert": "on",
            **ip,
        },
    ]
    v6 = [
        {
            "aliasname": "Up6",
            "action": "Deny_Both",
            "row": [_row(feeds, "up6first", "up6first.txt"), _row(feeds, "up6held", "up6held.txt", "Hold")],
            "custom": h._b64_textarea(["2001:db8:6119::30"]),
            **ip,
        }
    ]
    dnsbl = [
        {
            "aliasname": "UpDns",
            "action": "unbound",
            "order": "primary",
            "logging": "disabled_log",
            "row": [_row(feeds, "updnsfirst", "updnsfirst.txt"), _row(feeds, "updnsheld", "updnsheld.txt", "Hold")],
            "custom": h._b64_textarea([names["typed"]]),
            **SCHEDULE,
        }
    ]
    settings = {
        "pfb_dnsbl": "on",
        "tld_wildcard": "on",
        "global_log_mode": "default",
        "global_log": "disabled_log",
        # The earlier package runs no DNSBL without a sinkhole address and its ports
        "pfb_dnsvip_auto": "on",
        "pfb_dnsport": "8081",
        "pfb_dnsport_ssl": "8443",
    }
    drop = "".join(
        f"config_del_path({h._php_str(path.rsplit('/', 1)[0])});\n"
        for path in (h.CFG_DNSBL_GROUPS, h.CFG_IP_V4_GROUPS, h.CFG_IP_V6_GROUPS)
        + (h.CFG_DNSBL_FEEDS, h.CFG_IP_V4_FEEDS, h.CFG_IP_V6_FEEDS)
    )
    stored = h.php_eval(
        vm,
        f"{drop}"
        f"$g = config_get_path({h._php_str(h.CFG_GLOBAL)}, array());\n"
        f"$g['enable_cb'] = 'on'; $g['pfb_keep'] = 'on';\n"
        f"$g['pfb_feed_internal_allowlist'] = base64_encode('192.168.89.0/24');\n"
        f"config_set_path({h._php_str(h.CFG_GLOBAL)}, $g);\n"
        f"$ip = config_get_path({h._php_str(h.CFG_IP_SETTINGS)}, array());\n"
        f"$ip['inbound_interface'] = $ip['outbound_interface'] = {h._php_str(h.SMOKE_IP_IFACE)};\n"
        "$ip['suppression'] = 'off';\n"
        f"config_set_path({h._php_str(h.CFG_IP_SETTINGS)}, $ip);\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, {_php_value(settings)});\n"
        f"config_set_path({h._php_str(h.CFG_IP_V4_LISTS)}, {_php_value(v4)});\n"
        f"config_set_path({h._php_str(h.CFG_IP_V6_LISTS)}, {_php_value(v6)});\n"
        f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, {_php_value(dnsbl)});\n"
        "write_config('pfBlockerNG smoke: the groups of an earlier package');\necho 'OK';",
    )
    assert stored.returncode == 0 and "OK" in stored.stdout, f"the earlier groups were not stored: {stored}"


def _config(vm: SmokeVM, path: str) -> Any:
    raw = h._php_read_scalar(vm, "", f"base64_encode(json_encode(config_get_path({h._php_str(path)}, NULL)))")
    return json.loads(base64.b64decode(raw))


def _answers(vm: SmokeVM, names: dict[str, str]) -> dict[str, str]:
    return {
        key: f"{answer.rcode} {sorted(answer.records)}"
        for key, answer in ((key, h.dns_probe(vm, name, "A")) for key, name in names.items())
    }


def _observe(vm: SmokeVM, feeds: _Feeds, names: dict[str, str], expected: dict[str, str] | None) -> Observed:
    """What the box holds after an Update; ``expected`` answers are waited for: pfB-DNS loads new lists a bit later."""
    groups: dict[str, dict[str, list[str]]] = {}
    ids: dict[str, dict[str, str]] = {}
    paths = {
        "v4": (h.CFG_IP_V4_GROUPS, h.CFG_IP_V4_FEEDS),
        "v6": (h.CFG_IP_V6_GROUPS, h.CFG_IP_V6_FEEDS),
        "dnsbl": (h.CFG_DNSBL_GROUPS, h.CFG_DNSBL_FEEDS),
    }
    for family, (groups_path, feeds_path) in paths.items():
        by_id = {feed["id"]: feed["name"] for feed in _config(vm, feeds_path) or []}
        ids[family] = {name: feed_id for feed_id, name in by_id.items()}
        groups[family] = {
            group["aliasname"]: [by_id.get(item.get("feed"), f"unknown {item}") for item in group.get("item") or []]
            for group in _config(vm, groups_path) or []
        }
    former = [p for p in (h.CFG_IP_V4_LISTS, h.CFG_IP_V6_LISTS, h.CFG_DNSBL_LISTS) if _config(vm, p) is not None]
    tables = {}
    for table in TABLES:
        try:
            tables[table] = sorted(h.pfctl_table_members(vm, table))
        except RuntimeError as exc:
            tables[table] = [f"no table: {exc}"]
    answers = _answers(vm, names)
    if expected is not None and answers != expected:
        try:
            h.wait_until(lambda: _answers(vm, names) == expected, timeout=120.0, interval=5.0, what="the DNS answers")
        except RuntimeError:
            pass  # the test reports the difference
        answers = _answers(vm, names)
    return Observed(groups, ids, former, tables, answers, sorted(set(feeds.asked)))


def _await_revert_upgrade(vm: SmokeVM) -> None:
    """Block until the install step that a read of reverted settings starts has ended, and then its Update."""
    h.wait_until(
        lambda: (
            vm.ssh("/bin/pgrep", "-f", "pfblockerng.inc config_revert").returncode != 0
            and php_json(vm, "pfb_install_step_due() === NULL") is True
        ),
        timeout=600.0,
        interval=2.0,
        what="the install step after the revert",
    )
    await_core_up(vm)
    h.await_core_idle(vm)


@pytest.fixture(scope="module")
def run(smoke_vm: SmokeVM, stub_dns: _StubDnsServer, prev_pkg: Path) -> Iterator[Run]:
    vm = smoke_vm
    branch = Path(os.environ["SMOKE_PKG"])
    feeds = _Feeds()
    listed, held, typed, looked_up = (h.unique_domain(f"up6119{x}") for x in ("feed", "held", "typed", "lookup"))
    names = {
        "listed": listed,
        "below listed": f"www.{listed}",
        "held": held,
        "typed": typed,
        "below typed": f"www.{typed}",
        "held later": h.unique_domain("up6119later"),
        "not listed": h.unique_domain("up6119free"),
    }
    typed_names = f"198.51.100.200\r\n{looked_up}\r\n198.51.100.201 # an address\r\n"
    stub_dns.set_records(looked_up, a=("198.51.100.40",))
    feeds.files = {
        "up4first.txt": "198.51.100.10\n198.51.100.11\n",
        "up4held.txt": "198.51.100.20\n",
        "up6first.txt": "2001:db8:6119::10\n",
        "up6held.txt": "2001:db8:6119::20\n",
        "updnsfirst.txt": f"{listed}\n",
        "updnsheld.txt": f"{held}\n",
    }
    try:
        # Given the earlier package with its groups, updated once
        install_earlier_package(vm, prev_pkg, stub_upstream=True)
        _store_earlier_groups(vm, feeds, names, typed_names)
        h.reload(vm, "update", wait_unbound=False)
        h.apply_filter_sync(vm)
        h.wait_unbound_ready(vm)
        before = _observe(vm, feeds, names, None)
        print(f"PFB_6119 before: {before}", flush=True)
        copied = vm.ssh("/bin/cp", "-p", "/conf/config.xml", BACKUP)
        assert copied.returncode == 0, f"no backup of the earlier configuration: {copied.stderr}"
        # The earlier package is built with the version of the branch package; a real one has its own
        packages = _config(vm, "installedpackages/package")
        version = next(p["version"] for p in packages if p.get("configurationfile") == "pfblockerng.xml")
        stamped = vm.ssh(
            "/usr/bin/sed", "-i", "", f"s|<version>{version}</version>|<version>{EARLIER_VERSION}</version>|", BACKUP
        )
        assert stamped.returncode == 0, f"the backup kept version {version}: {stamped.stderr}"
        feeds.files |= CHANGED | {"updnsheld.txt": f"{names['held later']}\n"}

        # When the branch package is installed over it and an Update runs
        feeds.asked.clear()
        _force_install(vm, branch)
        await_core_up(vm)
        h.await_core_idle(vm)  # the install starts an Update of its own
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        upgraded = _observe(vm, feeds, names, before.answers)
        print(f"PFB_6119 upgraded: {upgraded}", flush=True)
        source: dict[str, str] = next(
            (f for f in _config(vm, h.CFG_IP_V4_FEEDS) or [] if f["name"] == "Up4Names_custom"), {}
        )
        converted_names = base64.b64decode(source.get("text", "")).decode()

        # And when the earlier configuration is restored on that box and an Update runs
        feeds.asked.clear()
        answer = php_json(vm, f"config_restore({BACKUP!r}, 'pfBlockerNG #6119 smoke')")
        assert answer is True, f"pfSense's config_restore({BACKUP}) answered {answer}"
        assert _config(vm, h.CFG_IP_V4_LISTS), "before-state: the restored configuration has the earlier groups"
        assert _config(vm, "installedpackages/pfblockerngdns") is None, "before-state: it has no pfB-DNS settings"
        assert php_json(vm, "pfb_install_step_due() !== NULL") is True, "before-state: it is of another version"
        h.await_core_idle(vm)
        # This Update's read of the settings starts the install step, whose restart of Core ends the Update
        vm.ssh(h.PHP_BIN, h.PFB_CLI, "pfb_trigger", "scope=both", "force=false", "trigger=cron", timeout=600)
        _await_revert_upgrade(vm)
        h.apply_filter_sync(vm)
        restored = _observe(vm, feeds, names, before.answers)
        print(f"PFB_6119 restored: {restored}", flush=True)

        # And when the boot after the restore reinstalls the package and an Update runs
        feeds.asked.clear()
        _force_install(vm, branch)
        await_core_up(vm)
        h.await_core_idle(vm)
        h.reload(vm, "update")
        h.apply_filter_sync(vm)
        reinstalled = _observe(vm, feeds, names, before.answers)
        print(f"PFB_6119 reinstalled: {reinstalled}", flush=True)
        yield Run(names, typed_names, before, upgraded, restored, reinstalled, converted_names)
    finally:
        h.collect_host_diagnostics(vm)
        feeds.server.shutdown()
        feeds.server.server_close()
        vm.ssh("/bin/rm", "-f", BACKUP)
        _force_install(vm, branch)  # whatever failed, a later module finds the branch package


def test_the_earlier_package_ran_its_groups(run: Run) -> None:
    """The before-state that the others compare with: without it, two empty boxes would be equal."""
    assert run.before.tables == {
        "pfB_Up4_v4": ["198.51.100.10", "198.51.100.11", "198.51.100.20", "198.51.100.30"],
        "pfB_Up4Permit_v4": ["198.51.100.10", "198.51.100.11"],
        "pfB_Up4Names_v4": ["198.51.100.40"],
        "pfB_Up6_v6": ["2001:db8:6119::10", "2001:db8:6119::20", "2001:db8:6119::30"],
    }
    blocked = {key for key, answer in run.before.answers.items() if h.NULL_IP4 in answer}
    assert blocked == {"listed", "below listed", "held", "typed", "below typed"}, run.before.answers


@pytest.mark.parametrize("after", ["upgraded", "restored", "reinstalled"])
def test_every_group_is_there_with_its_feeds(run: Run, after: str) -> None:
    seen: Observed = getattr(run, after)
    assert seen.groups == GROUP_FEEDS
    assert seen.former == []


@pytest.mark.parametrize("after", ["upgraded", "restored", "reinstalled"])
def test_the_tables_are_as_before(run: Run, after: str) -> None:
    seen: Observed = getattr(run, after)
    assert seen.tables == run.before.tables


@pytest.mark.parametrize("after", ["upgraded", "restored", "reinstalled"])
def test_the_dns_answers_are_as_before(run: Run, after: str) -> None:
    """The backup is from before DNSBL ran in pfB-DNS (issue #3770): only the installer's migration turns pfB-DNS on."""
    seen: Observed = getattr(run, after)
    assert seen.answers == run.before.answers


@pytest.mark.parametrize("after", ["upgraded", "restored", "reinstalled"])
def test_no_feed_on_hold_is_downloaded_again(run: Run, after: str) -> None:
    seen: Observed = getattr(run, after)
    assert [name for name in seen.asked if "held" in name] == []


@pytest.mark.parametrize("after", ["restored", "reinstalled"])
def test_a_restored_backup_keeps_the_ids_of_the_feeds(run: Run, after: str) -> None:
    seen: Observed = getattr(run, after)
    assert run.upgraded.ids["v4"], "before-state: the upgrade gave the feeds IDs"
    assert seen.ids == run.upgraded.ids


def test_an_address_line_of_a_domain_list_is_a_comment_afterwards(run: Run) -> None:
    """Enable Domain/AS looked every line up as a name: an address line did nothing, and must block nothing now."""
    lines = [line for line in run.converted_names.splitlines() if line.strip()]
    name = run.typed_names.splitlines()[1]
    assert lines == ["# 198.51.100.200", name, "# 198.51.100.201 # an address"]
