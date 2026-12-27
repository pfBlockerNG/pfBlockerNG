"""Issue #6181: an upgrade from a version that ran DNSBL in the DNS Resolver blocks all along.

The earlier package (``prev_pkg``) blocks a name with its Unbound Python Module. The branch package is installed
over it while the box asks itself for that name, again and again, until pfB-DNS serves. The installer cannot see
pfB-DNS serve: the Update that follows turns the module off, once Core has the DNSBL data. So it says that, and
reports no failure; the notice that stands until then says the same.

All VM work runs once, in the module fixture (the smoke workflow caps a test body at 30 s, not fixtures).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .test_core_scheduled_maintenance import _force_install
from .test_smoke_core_api import await_core_up, php_json

pytestmark = pytest.mark.smoke

WATCH = "/root/pfb-smoke-6181"
ERROR_LOG = f"{h.PFB_LOGDIR}/error.log"
OWN_NOTICES = ("pfBlockerNG DNS Resolver move", "pfBlockerNG DNS Proxy startup")


@dataclass
class Handover:
    answers: list[str]  # every distinct answer for the listed name from before the install until pfB-DNS serves
    forwarded: int  # how often the upstream was asked for the listed name
    install: str  # what the installer printed
    errors: str  # what the package's error log gained
    after: list[str]  # the Resolver's script, then the answer for the listed name, with the branch package
    notices: list[str]  # pfB-DNS's notices that stand once pfB-DNS serves


def _state(vm: SmokeVM, name: str) -> list[str]:
    script = php_json(vm, "config_path_enabled('unbound', 'python') ? config_get_path('unbound/python_script') : ''")
    return [script, *h.dns_probe(vm, name, "A").records]


def _answers(vm: SmokeVM) -> int:
    return int(vm.ssh(f"/bin/cat {WATCH}.answers 2>/dev/null | /usr/bin/wc -l").stdout)


def _await_answers(vm: SmokeVM, more_than: int) -> None:
    h.wait_until(lambda: _answers(vm) > more_than, timeout=20.0, interval=0.5, what="an answer of the watch")


@pytest.fixture(scope="module")
def handover(smoke_vm: SmokeVM, stub_dns: _StubDnsServer, prev_pkg: Path) -> Iterator[Handover]:
    vm = smoke_vm
    branch = Path(os.environ["SMOKE_PKG"])
    name = h.unique_domain("up6181")
    upgraded = False
    try:
        # Given the earlier package on a box without pfB-DNS settings, blocking a name in the Resolver
        h.deploy(vm)  # it marks the settings as 4.x; the earlier package refuses unmarked ones
        await_core_up(vm)
        h.release_pfb_dns(vm)
        h.use_system_dns_upstream(vm)
        _force_install(vm, prev_pkg, previous=True)
        group = (
            "array('aliasname' => 'Up6181', 'action' => 'unbound', 'cron' => 'EveryDay', 'order' => 'default',"
            f" 'logging' => 'disabled_log', 'custom' => {h._php_str(h._b64_textarea([name]))})"
        )
        stored = h.php_eval(
            vm,
            "config_del_path('installedpackages/pfblockerngdns');\n"
            f"config_set_path({h._php_str(h.CFG_GLOBAL + '/enable_cb')}, 'on');\n"
            f"config_set_path({h._php_str(h.CFG_GLOBAL + '/pfb_keep')}, 'on');\n"
            f"config_set_path({h._php_str(h.CFG_DNSBL_SETTINGS)}, array('pfb_dnsbl' => 'on',"
            " 'global_log_mode' => 'default', 'global_log' => 'disabled_log', 'pfb_dnsvip_auto' => 'on',"
            " 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443'));\n"
            f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, array({group}));\n"
            "write_config('pfBlockerNG smoke: DNSBL in the Resolver');\necho 'OK';",
        )
        assert stored.returncode == 0 and "OK" in stored.stdout, f"the earlier settings were not stored: {stored}"
        h.reload(vm, "update", wait_unbound=False)
        h.wait_unbound_ready(vm)
        before = _state(vm, name)
        assert before == ["pfb_unbound", h.NULL_IP4], f"before-state: the Resolver's module does not block: {before}"
        logged = int(vm.ssh(f"/bin/cat {ERROR_LOG} 2>/dev/null | /usr/bin/wc -c").stdout)

        # When the branch package is installed over it, with the box asking for the name until pfB-DNS serves
        ask = f"/usr/bin/drill -Q @127.0.0.1 {name} A 2>/dev/null"
        loop = f"while [ -e {WATCH} ]; do {ask}; /bin/sleep 0.2; done >> {WATCH}.answers; /usr/bin/touch {WATCH}.over"
        started = vm.ssh(f"/usr/bin/touch {WATCH}; /usr/sbin/daemon -f timeout 900 /bin/sh -c '{loop}'")
        assert started.returncode == 0, started.stderr
        _await_answers(vm, 0)
        install = _force_install(vm, branch)
        upgraded = True
        await_core_up(vm)
        h.await_core_idle(vm)  # the install starts the Update that hands DNS over
        h._require_pfb_dns_serving(vm)
        _await_answers(vm, _answers(vm))  # the watch ran all along: it still does
        after = _state(vm, name)
        vm.ssh("/bin/rm", "-f", WATCH)
        h.wait_until(
            lambda: vm.ssh("/bin/test", "-f", f"{WATCH}.over").returncode == 0,
            timeout=20.0,
            interval=0.5,
            what="the end of the watch",
        )
        answers = vm.ssh(f"/usr/bin/sort -u {WATCH}.answers").stdout.split()
        errors = vm.ssh(f"/usr/bin/tail -c +{logged + 1} {ERROR_LOG} 2>/dev/null").stdout
        standing = php_json(vm, "array_column(get_notices() ?: [], 'id')")
        notices = [notice for notice in standing if notice in OWN_NOTICES]
        print(f"PFB_6181 after: {after} answers: {answers} notices: {notices}\n{install}\n{errors}", flush=True)
        yield Handover(answers, len(stub_dns.received(name)), install, errors, after, notices)
    finally:
        h.collect_host_diagnostics(vm)
        vm.ssh("/bin/rm", "-f", WATCH, f"{WATCH}.answers", f"{WATCH}.over")
        if not upgraded:  # a later module finds the branch package
            _force_install(vm, branch)
        await_core_up(vm)
        h.await_core_idle(vm)  # the reset after this module writes config.xml: not under the install's Update


def test_the_listed_name_is_blocked_all_along(handover: Handover) -> None:
    """No answer at all, while port 53 changes hands, is no leak; any other address is."""
    assert handover.answers == [h.NULL_IP4]
    assert handover.forwarded == 0


def test_pfb_dns_blocks_after_the_update_with_the_module_off(handover: Handover) -> None:
    assert handover.after == ["", h.NULL_IP4]


def test_neither_the_install_nor_a_notice_reports_a_failure(handover: Handover) -> None:
    assert "pfB-DNS takes over with the Update that follows" in handover.install
    assert "did not become ready" not in handover.install
    assert "turn the Python Module off" not in handover.errors
    assert "the next Update removes" in handover.errors


def test_the_notice_goes_once_pfb_dns_serves(handover: Handover) -> None:
    assert handover.notices == []
