"""issue #6747 — what a package operation does to an Update that runs at the same time.

A removal ends the Update, takes its locks, turns pfBlockerNG off and removes it. It used to wait for each lock up to
300 s, go on without them, and tear down although the pass that turns pfBlockerNG off was skipped: the DNS Resolver's
stored settings then named a script that was gone. An upgrade or reinstall ends no Update.

The Update is a REAL one: a ``pre`` update hook parks it inside the locks. The hook ignores TERM, so a removal has to
end it with KILL.

NOT A SMOKE TEST: like ``test_pkg_op_teardown`` this is a *lifecycle* mechanic, so it
carries the ``repo`` marker and reuses ``repo_vm``. Runs only via::

    python -m pytest tests/smoke -m repo --override-ini="addopts="
"""

from __future__ import annotations

import contextlib
import json
import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_dns_redirect import _set_pfb_keep
from .test_pkg_op_teardown import _KEEP_LIVE_LINE, _TEARDOWN_LINE, _enable_dnsbl

# ``repo_vm`` is re-exported (not just imported): pytest resolves fixtures PER-MODULE, so
# the name must be present here for the cases below to request it.
from .test_repo_install import (  # noqa: F401
    NETGATE_REPO_NAME,
    OURS_REPO_DIR,
    PKG_NAME,
    pkg_delete,
    pkg_install_from_repo,
    pkg_installed_version,
    pkg_update,
    repo_priority,
    repo_vm,
    write_repo_conf,
)

pytestmark = pytest.mark.repo

_DIR = "/tmp/pfb_smoke_6747"
_STARTED = f"{_DIR}/started"  # the parked Update's pre hook is running (locks held)
_GO = f"{_DIR}/go"  # release the parked hook
_PASS_OUT = f"{_DIR}/pass.out"
_PKG_OUT = f"{_DIR}/pkg.out"
_HOLD_OUT = f"{_DIR}/hold.out"
_GEOIP = "/usr/local/share/GeoIP/cc"
_FREE_LOCK = "pkill -fx 'sleep 900'"  # ends the process that is not pfBlockerNG's own and holds a lock

# The parking hook: on an Update it marks itself started and waits for the release file (self-terminating at 1500 s, so
# an orphan can never wedge the box). In a pass of a package operation it exits at once.
_HOOK = {
    "script": "hook_pre_smoke6747.sh",
    "_body": (
        "#!/bin/sh\n"
        '[ "$PFB_PRE_UNINSTALL$PFB_POST_INSTALL" = "00" ] || exit 0\n'
        "trap '' TERM\n"
        f"touch {_STARTED}\n"
        "i=0\n"
        f'while [ ! -f {_GO} ] && [ "$i" -lt 1500 ]; do sleep 1; i=$((i+1)); done\n'
    ),
    "when": "pre",
    "enabled": "on",
    "description": "smoke 6747 parked Update",
    "timeout": "1600",
}

_LEFT_PHP = """
$left = array('python' => config_get_path('unbound/python_script', ''), 'aliases' => array(), 'rules' => array());
foreach (config_get_path('aliases/alias', array()) as $a) {
    if (strpos((string) ($a['name'] ?? ''), 'pfB_') === 0) { $left['aliases'][] = $a['name']; }
}
foreach (array('filter/rule', 'nat/rule') as $s) {
    foreach (config_get_path($s, array()) as $r) {
        if (strpos((string) ($r['descr'] ?? ''), 'pfB_') === 0) { $left['rules'][] = $r['descr']; }
    }
}
echo 'LEFT=' . json_encode($left) . "\\n";
"""


_NOTHING_LEFT: dict[str, object] = {
    "python": "",
    "aliases": [],
    "rules": [],
    "tables": [],
    "pf": [],
    "script_file": False,
    "checkconf": "unbound-checkconf: no errors in /var/unbound/unbound.conf",
    "reload": "runs",
    "resolver": "runs",
}


def _run_in_background(vm: SmokeVM, command: str, out: str) -> None:
    """Start one simple ``command`` on the guest detached from this ssh session; output + ``RC=<n>`` land in ``out``."""
    vm.ssh(f"nohup /bin/sh -c '{command} > {out} 2>&1; echo RC=$? >> {out}' >/dev/null 2>&1 &")


def _finished(vm: SmokeVM, out: str) -> bool:
    """TRUE once the background process behind ``out`` has appended its ``RC=`` line (or never started)."""
    return not h.hook_marker_exists(vm, out) or "RC=" in h.read_log_file(vm, out)


def _parked(vm: SmokeVM) -> list[str]:
    """The live processes of the parked Update: its PHP process and its hook."""
    return vm.ssh(
        "pgrep -fl 'pfblockerng[.]php pfb_trigger|hook_pre_smoke6747' | grep -v pgrep || true"
    ).stdout.splitlines()


def _left(vm: SmokeVM) -> dict[str, object]:
    """What a removal left: config.xml, pf, the Resolver's script, and whether the Resolver starts again."""
    out = h.php_eval(vm, _LEFT_PHP).stdout
    left: dict[str, object] = json.loads(next(line for line in out.splitlines() if line.startswith("LEFT="))[5:])
    left["tables"] = [t for t in h.pfctl_tables(vm) if t.startswith("pfB_")]
    left["pf"] = vm.ssh("pfctl -sr 2>/dev/null | grep pfB_ || true").stdout.splitlines()
    left["script_file"] = h.hook_marker_exists(vm, "/var/unbound/pfb_unbound.py")
    left["checkconf"] = vm.ssh(
        "/usr/local/sbin/unbound-checkconf /var/unbound/unbound.conf 2>&1 | tail -1"
    ).stdout.strip()
    # What pfSense does when a host entry changes: a reload of unbound.conf as it is on disk
    left["reload"] = vm.ssh(
        "/usr/bin/su -m unbound -c '/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf reload' >/dev/null "
        "|| { echo refused; exit 0; }; sleep 5; pgrep -x unbound >/dev/null && echo runs || echo dead"
    ).stdout.strip()
    # pfSense's own full restart of the Resolver, which writes unbound.conf from what config.xml stores now
    vm.ssh("killall -9 unbound; sleep 1; rm -f /var/run/unbound.pid")
    h.php_eval(vm, "require_once('unbound.inc'); services_unbound_configure(); echo 'OK';", timeout=120.0)
    left["resolver"] = vm.ssh(
        "sleep 3; pgrep -x unbound >/dev/null && echo runs || "
        "{ echo dead; /usr/local/sbin/unbound -c /var/unbound/unbound.conf 2>&1 | tail -5; }"
    ).stdout.strip()
    return left


@pytest.fixture
def parked_update(repo_vm: SmokeVM) -> Iterator[tuple[SmokeVM, str]]:
    """A live DNSBL block, a live IP alias, and an Update parked in its pre hook (it holds the locks)."""
    vm = repo_vm
    domain = h.unique_domain("removal6747")
    # Keep Settings carries the lists and their downloaded files into the next test, so each test names its own.
    tag = domain.split("-")[1][:8]
    try:
        pkg_delete(vm)
        write_repo_conf(vm, OURS_REPO_DIR, ours_priority=repo_priority(vm, NETGATE_REPO_NAME) + 100)
        pkg_update(vm)
        h._touch_cron_disable_flag(vm)  # a removal with Keep Settings off takes it along
        pkg_install_from_repo(vm)
        assert pkg_installed_version(vm) is not None, "the from-repo install did not register the package"

        _enable_dnsbl(vm)
        h.ensure_dnsbl_vip(vm)
        h.inject(
            vm,
            h.DnsblCase(
                aliasname=f"Removal{tag}",
                feed_url=h.write_local_feed(vm, f"removal_dnsbl_{tag}.txt", f"{domain}\n"),
                mode=h.DnsblMode.VIP,
                header=f"removal-dnsbl-{tag}",
                hsts=False,
            ),
        )
        h.set_ip_suppression(vm, enabled=False)  # its default drops the documentation ranges
        ip = h.IpCase(
            aliasname=f"Rem{tag}",
            feed_url=h.write_local_feed(vm, f"removal_ip_{tag}.txt", "198.51.100.7\n"),
            header=f"removalip{tag}",
        )
        h.inject(vm, ip)
        h.reload(vm)
        assert h.is_vip(h.dns_probe(vm, domain, "A")), "given: the DNSBL block is live"
        assert ip.alias in h.pfctl_tables(vm), "given: the IP alias is live"

        vm.ssh(f"rm -rf {_DIR} && mkdir -p {_DIR}")
        h.set_update_hooks(vm, [_HOOK])
        h.wait_no_active_pfb_task(vm)
        _run_in_background(vm, f"{h.PHP_BIN} {h.PFB_CLI} pfb_trigger scope=both force=true trigger=force", _PASS_OUT)
        h.wait_until(lambda: h.hook_marker_exists(vm, _STARTED), timeout=120.0, interval=1.0)
        yield vm, domain
    finally:
        # Release anything still parked and let both background processes finish, then leave
        # the box as the sibling modules expect (no hook row, no package).
        vm.ssh(f"mkdir -p {_DIR}; touch {_GO}")
        vm.ssh(_FREE_LOCK)
        with contextlib.suppress(RuntimeError):
            h.wait_until(lambda: _finished(vm, _PASS_OUT) and _finished(vm, _PKG_OUT), timeout=400.0, interval=2.0)
        vm.ssh(f"rm -f {h.HOOK_SCRIPT_DIR}/{_HOOK['script']}; rm -rf {_DIR}")
        h.clear_update_hooks(vm)
        pkg_delete(vm)


@pytest.mark.timeout(2700)
def test_a_removal_ends_the_running_update_and_leaves_nothing(parked_update: tuple[SmokeVM, str]) -> None:
    """Given an Update that holds the locks and never ends, when the package is removed with Keep Settings off, then the
    removal ends that Update, completes, and leaves a Resolver that starts again and no pfB_ alias, rule or table."""
    vm, _domain = parked_update
    unbound_before = h.unbound_pid(vm)
    _set_pfb_keep(vm, keep=False)
    # As an Update that ends in the middle of a GeoIP swap leaves it: every pass of a later install would stop at it.
    vm.ssh(f"mkdir -p {_GEOIP} && touch {_GEOIP}/.pfb_generation_swapping")

    _run_in_background(vm, f"env ASSUME_ALWAYS_YES=yes pkg delete -y {PKG_NAME}", _PKG_OUT)
    # Two locks of 300 s each, in each of the two removal steps of pfSense 26.10, is what it took before the fix.
    h.wait_until(lambda: "RC=" in h.read_log_file(vm, _PKG_OUT), timeout=1400.0, interval=2.0)
    out = h.read_log_file(vm, _PKG_OUT)
    parked = _parked(vm)
    left = _left(vm)
    print(
        f"UNBOUND BEFORE: {unbound_before}\nPKG DELETE:\n{out}\nUPDATE STILL RUNNING: {parked}\n"
        f"LEFT: {json.dumps(left, indent=1)}"
    )

    assert left == _NOTHING_LEFT, f"pkg delete printed:\n{out}"
    assert "pfBlockerNG removal was stopped" not in out, out
    assert parked == [], "the Update still runs after the removal"
    assert _TEARDOWN_LINE in out and out.rstrip().endswith("RC=0"), out
    assert pkg_installed_version(vm) is None, "`pkg delete` did not remove the package"
    assert vm.ssh("test ! -e /var/db/pfblockerng").returncode == 0, "Keep Settings is off, and the folder is left"
    assert vm.ssh(f"test ! -e {_GEOIP}/.pfb_generation_swapping").returncode == 0, "the marker of a GeoIP swap is left"


@pytest.mark.timeout(1200)
def test_a_reinstall_leaves_the_running_update_alone(parked_update: tuple[SmokeVM, str]) -> None:
    """Given an Update that holds the locks, when the package is reinstalled, then the Update runs to its end and
    pfBlockerNG still blocks."""
    vm, domain = parked_update

    _run_in_background(vm, f"env ASSUME_ALWAYS_YES=yes pkg install -f -y {PKG_NAME}", _PKG_OUT)
    h.wait_until(lambda: _KEEP_LIVE_LINE in h.read_log_file(vm, _PKG_OUT), timeout=180.0, interval=1.0)
    assert _parked(vm) != [], "the reinstall ended the Update"

    vm.ssh("touch", _GO)
    h.wait_until(lambda: _finished(vm, _PKG_OUT) and _finished(vm, _PASS_OUT), timeout=600.0, interval=2.0)
    out = h.read_log_file(vm, _PKG_OUT)
    assert h.read_log_file(vm, _PASS_OUT).rstrip().endswith("RC=0"), h.read_log_file(vm, _PASS_OUT)
    assert out.rstrip().endswith("RC=0") and _TEARDOWN_LINE not in out, out
    h.wait_unbound_ready(vm)
    assert h.is_vip(h.dns_probe(vm, domain, "A")), "the DNSBL block was lost in the reinstall"


@pytest.mark.timeout(1200)
def test_a_removal_that_cannot_take_a_lock_stops_and_pfblockerng_still_works(
    parked_update: tuple[SmokeVM, str],
) -> None:
    """Given a process that is not pfBlockerNG's own (as a web server process that runs an Update) and holds the lock of
    an Update, when the package is removed, then the removal stops, says why, and pfBlockerNG blocks and updates as
    before (on pfSense 26.10 its files are deleted all the same). When the lock is free, a second removal completes."""
    vm, domain = parked_update
    vm.ssh(f"touch {_GO}")
    h.wait_until(lambda: _finished(vm, _PASS_OUT), timeout=300.0, interval=1.0)
    _run_in_background(vm, "lockf -k /var/db/pfblockerng/pfb_feed_pass.lock sleep 900", _HOLD_OUT)
    h.wait_until(lambda: vm.ssh("pgrep -fx 'sleep 900'").returncode == 0, timeout=30.0, interval=1.0)

    _run_in_background(vm, f"env ASSUME_ALWAYS_YES=yes pkg delete -y {PKG_NAME}", _PKG_OUT)
    h.wait_until(lambda: "RC=" in h.read_log_file(vm, _PKG_OUT), timeout=400.0, interval=2.0)
    out = h.read_log_file(vm, _PKG_OUT)
    print(out)
    vm.ssh(_FREE_LOCK)
    assert "pfBlockerNG removal was stopped: another process holds a lock of the pfBlockerNG Update" in out, out
    assert "wait until it has ended. Then remove the package again" in out, out
    assert _TEARDOWN_LINE not in out, out
    if os.environ.get("SMOKE_PFSENSE_VERSION", "").startswith("26.10"):
        # pkg of pfSense 26.10 deletes the files though the removal stopped. The way out: install again, then remove.
        assert pkg_installed_version(vm) is None, "pkg keeps a package whose removal stopped again: this case can go"
        left = _left(vm)
        assert left["aliases"] and left["pf"], f"given: the stopped removal left the alias and its rules: {left}"
        pkg_install_from_repo(vm)
    else:
        assert pkg_installed_version(vm) is not None, "the package is still installed"
        h.wait_unbound_ready(vm)
        assert h.is_vip(h.dns_probe(vm, domain, "A")), "the DNSBL block is gone after a removal that stopped"
        h.reload(vm)
        assert h.is_vip(h.dns_probe(vm, domain, "A")), "the DNSBL block is gone after the next Update"

    vm.ssh(f"rm -f {_PKG_OUT}")
    pkg_delete(vm)
    assert pkg_installed_version(vm) is None, "the second removal did not complete"
    left = _left(vm)
    assert left == _NOTHING_LEFT, left
