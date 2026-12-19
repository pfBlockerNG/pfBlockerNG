"""issue #4451: Core's crash-loop safe mode on a real pfSense box.

Core killed five times in a row spends its crash budget (5 exits within 10 minutes). In safe mode the Outpost runs Core
for pfB-DNS alone (issue #4986), also once restarted, files the safe-mode notice naming the last exit, and pf's tables
and config.xml stay as they were. Port 53 answers: pfB-DNS is off here, so the DNS Resolver does
(``test_smoke_dns_proxy.py`` has safe mode with pfB-DNS on).
``php -f pfblockerng.inc core_reset`` ends safe mode: the crash file and the notice go, and Core runs with every part.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable, Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_core_api import CORE_PID, CORE_RC, OUTPOST_PID, await_core_up

# five restarts 5 s apart, an Outpost restart and a reset: past the 30 s default
pytestmark = [pytest.mark.smoke, pytest.mark.timeout(600)]

CRASH_FILE = "/var/run/pfb_core.crashes"
NOTICE = "pfBlockerNG Core safe mode"
INC = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
# Outer bound on a restart or on safe mode's start (each 5 s apart): salvage only, never an assertion about duration.
WATCHDOG = 60.0


@pytest.fixture(scope="module")
def core_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    # A re-deploy over an installed package runs no install hook (#3724), so the exits earlier modules caused stay
    # counted in the crash file; the reset clears them, as a fresh install would.
    smoke_vm.ssh(f"/usr/local/bin/php -f {INC} core_reset", timeout=120)
    await_core_up(smoke_vm)
    yield smoke_vm
    # never leave the box in safe mode for the next module
    smoke_vm.ssh(f"/usr/local/bin/php -f {INC} core_reset", timeout=120)


def _poll(what: str, cond: Callable[[], bool]) -> None:
    h.wait_until(cond, timeout=WATCHDOG, interval=1, what=what)


def _resolver_answers(vm: SmokeVM) -> str:
    """The Resolver's answer on 127.0.0.1:53 for localhost; '' when it answers it as Unbound's local zone does."""
    r = vm.ssh("/usr/bin/drill @127.0.0.1 localhost A 2>&1", timeout=30)
    answer = r.stdout.split("ANSWER SECTION", 1)[-1] if "ANSWER SECTION" in r.stdout else ""
    record = re.search(r"^localhost\.\s+\d+\s+IN\s+A\s+127\.0\.0\.1$", answer, re.M)
    ok = r.returncode == 0 and "rcode: NOERROR" in r.stdout and record
    return "" if ok else f"rc {r.returncode}: {r.stdout}{r.stderr}"


def _pf_and_config(vm: SmokeVM) -> str:
    """A digest of every pf table's addresses and of config.xml."""
    out = vm.ssh(
        'for t in $(/sbin/pfctl -sT 2>/dev/null); do echo "== $t"; /sbin/pfctl -t "$t" -T show 2>/dev/null; done; '
        "/sbin/sha256 -q /conf/config.xml",
        timeout=120,
    ).stdout
    return hashlib.sha256(out.encode()).hexdigest()


def _notices(vm: SmokeVM) -> list[str]:
    out = h.php_eval(
        vm,
        "require_once('notices.inc');\n"
        "echo json_encode(array_values(array_map(fn($n) => html_entity_decode($n['notice']), "
        f"array_filter(get_notices() ?: [], fn($n) => html_entity_decode($n['id']) === '{NOTICE}'))));",
    ).stdout
    return json.loads(out[out.index("[") :])


def _dns_only_core(vm: SmokeVM) -> bool:
    """One Core runs, for DNS only."""
    out = vm.ssh("/bin/pgrep -fl '/pfb-core --link-fd'", timeout=30).stdout
    cores = [line for line in out.splitlines() if "pfb-core --link-fd" in line and "pgrep" not in line]
    return len(cores) == 1 and " --dns-only " in cores[0]


def _refuses_an_update(vm: SmokeVM) -> str:
    """Core answers, and refuses an Update; '' when so."""
    out = h.php_eval(
        vm,
        f"require_once('{INC}');\necho json_encode([pfb_core_call('GetVersion')['status'], "
        "pfb_core_call('StartUpdate', ['requestId' => 'smoke' . uniqid()])['status']]);",
    ).stdout
    last = out.strip().splitlines()[-1] if out.strip() else ""
    return "" if last == "[200,503]" else f"GetVersion and StartUpdate answered {last}, want [200,503]: {out}"


def _core_pid(vm: SmokeVM) -> str:
    return vm.ssh(f"cat {CORE_PID} 2>/dev/null", timeout=30).stdout.strip()


def test_a_core_that_keeps_exiting_ends_in_safe_mode_with_dns_and_the_firewall_untouched_until_reset(
    core_vm: SmokeVM,
) -> None:
    """Given Core serving, when it is killed five times in a row, then safe mode holds; the reset starts Core again."""
    vm = core_vm
    assert vm.ssh(f"test -e {CRASH_FILE}", timeout=30).returncode != 0, "before-state: no crash file after the reset"
    assert _resolver_answers(vm) == "", "before-state: the Resolver answers on 53"
    outpost = vm.ssh(f"cat {OUTPOST_PID}", timeout=30).stdout.strip()

    for i in range(5):
        pid = _core_pid(vm)
        assert pid, f"exit {i + 1}: no Core to kill"
        assert vm.ssh(f"/bin/kill -KILL {pid}", timeout=30).returncode == 0
        assert (answer := _resolver_answers(vm)) == "", (
            f"the Resolver did not answer after Core's exit {i + 1}:\n{answer}"
        )
        if i < 4:
            killed = pid
            _poll(f"Core started again after exit {i + 1}", lambda: _core_pid(vm) not in ("", killed))

    _poll("the safe-mode notice", lambda: len(_notices(vm)) == 1)
    crashes = json.loads(vm.ssh(f"cat {CRASH_FILE}", timeout=30).stdout)
    assert crashes.get("safe", 0) > 0 and crashes.get("last") == "signal: killed", f"crash file: {crashes}"
    assert "signal: killed" in _notices(vm)[0], f"the notice does not name Core's last exit: {_notices(vm)}"
    _poll("the DNS-only Core", lambda: _dns_only_core(vm) and _refuses_an_update(vm) == "")
    assert vm.ssh(f"cat {OUTPOST_PID}", timeout=30).stdout.strip() == outpost, "the Outpost itself restarted"
    assert (answer := _resolver_answers(vm)) == "", f"the Resolver does not answer in safe mode:\n{answer}"

    before = _pf_and_config(vm)
    assert (why := _refuses_an_update(vm)) == "", why
    assert _pf_and_config(vm) == before, "pf's tables or config.xml changed in safe mode"

    # an Outpost restart keeps safe mode
    assert vm.ssh(f"{CORE_RC} restart", timeout=120).returncode == 0
    _poll(
        "the Outpost restarted",
        lambda: vm.ssh(f"cat {OUTPOST_PID}", timeout=30).stdout.strip() not in ("", outpost),
    )
    _poll(
        "the restarted Outpost's API socket",
        lambda: vm.ssh("test -S /var/run/pfb_core/api.sock", timeout=30).returncode == 0,
    )
    _poll("the restarted Outpost's DNS-only Core", lambda: _dns_only_core(vm))
    assert _pf_and_config(vm) == before, "pf's tables or config.xml changed across the Outpost's restart"

    assert vm.ssh(f"/usr/local/bin/php -f {INC} core_reset", timeout=120).returncode == 0
    assert vm.ssh(f"test -e {CRASH_FILE}", timeout=30).returncode != 0, "the reset left the crash file"
    assert _notices(vm) == [], "the reset left the safe-mode notice"
    await_core_up(vm)
    assert _resolver_answers(vm) == ""
