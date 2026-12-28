"""Live-VM smoke: pfBlockerNG sync with DNSBL enabled but the DNS Resolver DISABLED (#703).

``sync_package_pfblockerng()`` derives ``$mode`` from an if/elseif that does not cover
every enable-state: with the master switch ON and DNSBL ON but Unbound disabled
(``$pfb['unbound_state'] == ''``), neither branch matches. Pre-fix ``$mode`` stayed
UNDEFINED (null) and the typed ``pfb_manage_dnsbl_vip(string $mode)`` raised a
``TypeError`` that aborted the whole sync pass — every Update/save-sync crashed until
the resolver was re-enabled. The fix defaults ``$mode = ''`` (a no-op mode for every
consumer).

The Update also keeps DNSBL ready for the Resolver's next start (issue #6207): pfSense starts Unbound from its own
settings when the Resolver is enabled again, and no Update runs then, so the first answer must already be blocked.

Red→green: pre-fix the measured sync exits non-zero with the TypeError on stdout (the
CLI fatal); post-fix it completes cleanly.

The test flips ``unbound/enable`` in config and calls ``services_unbound_configure()``, as the Resolver page does —
and RESTORES it in a ``finally`` with a loud check, so a mid-test failure cannot leave
the shared session VM without its resolver for later modules.

DESELECTED from the default ``python -m pytest`` (smoke-only). Run via::

    python -m pytest tests/smoke/test_smoke_resolver_off_sync.py -m smoke --override-ini="addopts="

Needs the booted ``smoke_vm`` fixture and the branch ``.pkg`` (``SMOKE_PKG``); without
these the cases skip cleanly.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM

pytestmark = pytest.mark.smoke


def _resolver_enabled(vm: SmokeVM, *, timeout: float = 60.0) -> bool:
    """Whether the DNS Resolver is enabled in config — the exact source
    ``$pfb['unbound_state']`` reads (``config_path_enabled('unbound')``)."""
    r = h.php_eval(vm, "echo config_path_enabled('unbound') ? 'ENABLED' : 'DISABLED';", timeout=timeout)
    out = r.stdout
    if "ENABLED" in out and "DISABLED" not in out:
        return True
    if "DISABLED" in out:
        return False
    raise RuntimeError(f"_resolver_enabled: unexpected output rc={r.returncode} {out!r} {r.stderr!r}")


def _set_resolver_enabled(vm: SmokeVM, on: bool, *, timeout: float = 180.0) -> None:
    """Flip the DNS Resolver's enable key and apply it, as Services > DNS Resolver does."""
    stmt = "config_set_path('unbound/enable', '');" if on else "config_del_path('unbound/enable');"
    snippet = f"{stmt}\nwrite_config('pfBlockerNG smoke: resolver toggle');\nservices_unbound_configure();\necho 'OK';"
    r = h.php_eval(vm, snippet, timeout=timeout)
    if r.returncode != 0 or "OK" not in r.stdout:
        raise RuntimeError(f"_set_resolver_enabled({on}) failed: rc={r.returncode} {r.stderr!r} {r.stdout!r}")


@pytest.fixture(scope="module")
def dnsbl_on_vm(smoke_vm: SmokeVM) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg with the #703 trigger preconditions: master ON + DNSBL ON.

    Given: the smoke VM is booted and the branch .pkg is available.
    When:  we deploy, provision the sinkhole VIP, and switch on the master enable and the
           DNSBL component (no lists needed — the $mode derivation crashes before any
           feed work).
    Then:  the module VM is one resolver-disable away from the pre-fix crash state.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")

    h.deploy(smoke_vm)
    h.ensure_dnsbl_vip(smoke_vm)
    h.set_package_enabled(smoke_vm, True)
    h.set_dnsbl_enabled(smoke_vm, True)
    yield smoke_vm


def test_sync_with_resolver_disabled_completes_and_dnsbl_blocks_once_it_is_enabled(dnsbl_on_vm: SmokeVM) -> None:
    """A sync with the Resolver disabled completes (#703), and DNSBL blocks as soon as the Resolver is on again (#6207).

    Given: master ON + DNSBL ON + Resolver ENABLED, one listed name, and an Update after which it is blocked (so what
           fails below is attributable to the Resolver state alone).
    When:  the Resolver is disabled as its page does it, and the same Update runs again.
    Then:  the Update completes with rc 0 and no TypeError/Fatal on its output, and does not start Unbound.
    When:  the Resolver is enabled again as its page does it, with no Update after that.
    Then:  the first answer for the listed name is the block, not the upstream's.
    Finally: the Resolver is restored (loud check) so later modules keep working DNS.
    """
    vm = dnsbl_on_vm
    domain = h.unique_domain("resolveroff")
    feed = h.write_local_feed(vm, "smoke_resolver_off.txt", f"{domain}\n")
    spec = h.DnsblCase(aliasname="smokeresolveroff", feed_url=feed, header="smokeresolveroff", mode=h.DnsblMode.VIP)

    assert _resolver_enabled(vm), "precondition: the DNS Resolver must start ENABLED in config"
    try:
        # The context's own Update is the control: the baseline is green with the Resolver ON.
        with h.CaseContext(vm, spec):
            before = h.dns_probe(vm, domain)
            assert h.is_vip(before), f"before: {domain} must be blocked, got {before}"

            h.unblock_egress()  # an Update needs the network
            _set_resolver_enabled(vm, False)
            assert not _resolver_enabled(vm), "resolver disable did not take in config"

            # Drive the CLI directly so stdout is assertable: a PHP fatal lands on stdout with a non-zero rc.
            scope, force, trigger = h._SCOPE_TO_PFBTRIGGER["update"]
            r = vm.ssh(
                h.PHP_BIN,
                h.PFB_CLI,
                "pfb_trigger",
                f"scope={scope}",
                f"force={force}",
                f"trigger={trigger}",
                timeout=600,
            )
            assert r.returncode == 0, (
                f"sync with the Resolver disabled must complete, got rc={r.returncode}\n"
                f"  stdout: {r.stdout[-2000:]!r}\n  stderr: {r.stderr!r}"
            )
            for marker in ("TypeError", "Fatal error", "Uncaught"):
                assert marker not in r.stdout, (
                    f"sync output must not contain {marker!r} with the Resolver disabled\n"
                    f"  stdout: {r.stdout[-2000:]!r}"
                )
            running = vm.ssh("pgrep -x unbound")
            assert running.returncode != 0, f"the Update started a disabled Resolver: {running.stdout!r}"

            _set_resolver_enabled(vm, True)
            h.wait_unbound_ready(vm)
            after = h.dns_probe(vm, domain)
            assert h.is_vip(after), f"{domain} must be blocked at once after the Resolver is enabled again, got {after}"
    finally:
        # Restore the resolver for the rest of the session VM — and prove it took.
        _set_resolver_enabled(vm, True)
        h.reload(vm, "update")  # waits on unbound readiness — a dead resolver fails here loudly

    assert _resolver_enabled(vm), "teardown: the DNS Resolver must be re-enabled in config"
