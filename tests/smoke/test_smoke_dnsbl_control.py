"""Live-VM smoke for DNSBL runtime control through Core's API (PFBL-03, issue #4459).

DNSBL runtime control (disable / enable / addbypass / removebypass) is driven by a
root-only CLI — ``pfblockerng dnsbl-control …`` (the ``dnsbl-control`` action of the
package shell script, forwarding to ``pfblockerng.php``). PHP validates the command and
calls Core's API (``DNSBLDisable``, ``DNSBLEnable``, ``AddBypass``, ``RemoveBypass``),
which answers once the live decider applied it: the CLI prints ``… applied: …`` and the
next query already sees the change. Core refuses every command (``conflict``) while the
DNSBL Control toggle (``pfb_control``, the ``dns`` projection's ``control``) is off.

A deprecated in-band DNS-TXT control path remains, gated by a separate, default-OFF
sub-toggle (``pfb_control_legacy``, ``controlLegacy``). With it off (the
default) a ``python_control.*`` DNS-TXT query does nothing; with it on the in-band path
is honoured again.

These tests drive the REAL paths on a live VM:

* The CLI disables then re-enables DNSBL blocking (asserting the blocked-name shape
  before and after each command); each command answers once applied, so the probe that
  follows it needs no wait.
* The CLI adds then removes a per-client bypass for the on-box client (127.0.0.1), so a
  blocked name resolves clean for that client while the bypass stands.
* Turning the DNSBL Control toggle OFF makes Core refuse a CLI ``disable`` (the CLI fails)
  and blocking is unchanged, proving the toggle is a real gate, not an always-on path.
* The deprecated DNS-TXT control path is inert by default (a TXT ``python_control.disable``
  leaves blocking unchanged), and turning its sub-toggle on re-enables that path — proving
  it is a real gate, not an always-off branch. Both run once per loopback (``127.0.0.1``,
  ``::1``) the gate accepts.

Probed ON-BOX (``drill @127.0.0.1``): python-mode DNSBL has no localhost exemption, so a
blocked name returns its block shape even from 127.0.0.1; the per-client bypass keys on the
client IP, which an on-box drill presents as 127.0.0.1.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import CLIENT_LAN_IP, SmokeVM

pytestmark = pytest.mark.smoke


@pytest.fixture(scope="module")
def control_vm(smoke_vm: SmokeVM, client_vm: SmokeVM) -> Iterator[tuple[SmokeVM, str]]:
    """Deploy once with DNSBL + DNSBL Control on and a single feed-listed blocked domain.

    DNSBL Control is enabled (``pfb_control`` on) so Core applies control commands; the
    legacy DNS-TXT sub-toggle is left OFF (its default). One local feed
    pins a unique domain to a VIP block; that injection is done ONCE and NOT reloaded
    between control commands, so the domain stays on the blocklist while the CLI flips
    runtime state on the live resolver. Yields ``(vm, blocked_domain)``.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)

    blocked = h.unique_domain("ctlblocked")
    feed = h.write_local_feed(smoke_vm, "smoke_ctl_feed.txt", f"{blocked}\n")
    # DNSBL Control on (Core applies commands), legacy DNS-TXT off (default), carried on the
    # case so inject()'s DNSBL-settings replace writes them with the other toggles. Setting
    # them via a separate pre-inject write would be wiped by that replace (#588).
    spec = h.DnsblCase(
        aliasname="smokectl",
        feed_url=feed,
        header="smokectl",
        control=True,
        control_legacy=False,
    )
    h.inject(smoke_vm, spec)
    h.reload(smoke_vm, "update")

    # pfB-DNS serves the settings config.xml holds (DNSBL Control on, DNS-TXT path inert) and the feed the Update added.
    h.await_pfb_dns_snapshot(smoke_vm)
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    try:
        yield smoke_vm, blocked
    finally:
        h.unblock_egress()
        try:
            h.clear_dnsbl_settings(smoke_vm)
        except Exception as cleanup_exc:  # noqa: BLE001
            print(f"[smoke] clear_dnsbl_settings failed on control teardown (suppressed): {cleanup_exc!r}")
        h.collect_host_diagnostics(smoke_vm)


def test_cli_disable_then_enable_drives_dnsbl(control_vm: tuple[SmokeVM, str], client_vm: SmokeVM) -> None:
    """Scenario: the CLI disable/enable toggles DNSBL blocking at runtime.

    Background: DNSBL Control is on and ``blocked`` is feed-listed.
    Given the domain is null-blocked,
    When ``dnsbl-control disable`` answers applied,
    Then the SAME domain resolves clean (not the block shape) with no wait;
    When ``dnsbl-control enable`` answers applied,
    Then it is null-blocked again.
    """
    vm, blocked = control_vm

    # GIVEN: blocked first (the before-state, so the disable's effect is causal).
    before = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(before), f"{blocked} expected a null block before disable, got {before}"

    # WHEN: disable. THEN: resolves clean (no VIP).
    h.dnsbl_control_cli(vm, "disable")
    h.flush_unbound_cache(vm)
    disabled = h.dns_probe_client(client_vm, blocked, "A")
    assert not h.is_null_ip(disabled), f"{blocked} should resolve clean after disable, still null-blocked: {disabled}"

    # WHEN: enable. THEN: null-blocked again.
    h.dnsbl_control_cli(vm, "enable")
    h.flush_unbound_cache(vm)
    reenabled = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(reenabled), f"{blocked} should be null-blocked again after enable, got {reenabled}"


def test_cli_addbypass_then_removebypass_exempts_client(control_vm: tuple[SmokeVM, str], client_vm: SmokeVM) -> None:
    """Scenario: the CLI add/remove a per-client DNSBL bypass for the civm client.

    Background: DNSBL Control is on and ``blocked`` is feed-listed; the civm queries
    pfSense DNS from CLIENT_LAN_IP (192.168.1.10), and the bypass keys on the client IP.
    Given the domain is null-blocked for that client,
    When ``dnsbl-control addbypass <CLIENT_LAN_IP>`` is applied,
    Then the domain resolves clean for that client (the bypass stands);
    When ``dnsbl-control removebypass <CLIENT_LAN_IP>`` is applied,
    Then it is null-blocked again.
    """
    vm, blocked = control_vm
    client = CLIENT_LAN_IP

    # GIVEN: blocked first for the civm client (the before-state).
    before = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(before), f"{blocked} expected a null block before addbypass, got {before}"

    # WHEN: addbypass the civm client. THEN: resolves clean for it.
    h.dnsbl_control_cli(vm, "addbypass", client)
    h.flush_unbound_cache(vm)
    bypassed = h.dns_probe_client(client_vm, blocked, "A")
    assert not h.is_null_ip(bypassed), (
        f"{blocked} should resolve clean for bypassed client {client}, still null-blocked: {bypassed}"
    )

    # WHEN: removebypass. THEN: null-blocked again.
    h.dnsbl_control_cli(vm, "removebypass", client)
    h.flush_unbound_cache(vm)
    restored = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(restored), f"{blocked} should be null-blocked again after removebypass, got {restored}"


def test_dnsbl_control_off_refuses_cli(control_vm: tuple[SmokeVM, str], client_vm: SmokeVM) -> None:
    """Scenario (branch coverage): with DNSBL Control OFF Core refuses the CLI's commands.

    Background: the fixture runs with DNSBL Control ON, so Core applies CLI commands — that
    is the gate the disable/enable test above relies on. This flips the toggle OFF and
    reloads, proving it is a REAL gate (not always-on): Core answers ``conflict``, the CLI
    prints ``… failed: …`` and exits non-zero, and DNSBL blocking is unchanged. The
    control-ON half is covered above, so together they are the on/off branch pair. Restores
    the fixture baseline (Control ON + reload) so the legacy tests that follow see it on.

    Given DNSBL Control is ON and the domain is null-blocked,
    When Control is turned OFF and reloaded,
    And a ``dnsbl-control disable`` is issued,
    Then the CLI reports it failed and the domain STAYS null-blocked.
    """
    vm, blocked = control_vm

    # GIVEN: the fixture baseline — Control on, domain blocked. Establish it
    # explicitly (don't depend on a sibling test's end state). Nothing mutated yet, so this
    # stays outside the try below.
    h.await_pfb_dns_settings(vm)
    before = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(before), f"{blocked} expected a null block with DNSBL Control on, got {before}"

    # #738 F6: everything from here mutates the MODULE-scoped control_vm's shared baseline
    # (Control OFF). The two legacy tests below don't re-establish Control ON — they ASSERT
    # it via await_pfb_dns_settings as a precondition. An assertion failure anywhere in this OFF
    # phase must not skip the restore, or Control-OFF leaks into those tests and one real
    # regression here reports as three failures. finally runs on every exit path.
    try:
        # WHEN: turn DNSBL Control OFF and reload so Core refuses control commands.
        h.set_dnsbl_control(vm, False)
        h.reload(vm, "update")
        h.await_pfb_dns_settings(vm)

        # AND: issue a disable. Core refuses it: the CLI reports it failed (raises otherwise).
        refused = h.dnsbl_control_cli(vm, "disable", applied=False)
        h.flush_unbound_cache(vm)

        # THEN: blocking is UNCHANGED — the domain stays null-blocked (the disable never applied).
        still = h.dns_probe_client(client_vm, blocked, "A")
        assert h.is_null_ip(still), (
            f"{blocked} should STAY null-blocked — with DNSBL Control OFF Core refuses the CLI disable "
            f"({refused!r}), got {still}"
        )
    finally:
        # Restore the fixture baseline for the legacy tests below: Control back ON + reload. Runs
        # unconditionally — pass, assertion failure, or any other exception (#738 F6).
        # When the try body ALSO failed, keep that primary failure top-line (a restore error
        # would otherwise replace it, #761 review) — but when the body passed, a failed
        # restore MUST raise loudly: it is the only signal before the legacy tests inherit a
        # broken baseline.
        try:
            h.set_dnsbl_control(vm, True)
            h.reload(vm, "update")
            h.await_pfb_dns_settings(vm)
        except Exception as restore_exc:  # noqa: BLE001 -- deliberate: triage-order control
            if sys.exc_info()[1] is not None:
                print(f"[smoke] Control-OFF baseline restore ALSO failed (primary kept): {restore_exc!r}")
            else:
                raise


# The legacy DNS-TXT gate accepts a query from either loopback (pfb_unbound.py operate()).
# The IPv4-mapped ``::ffff:127.0.0.1`` is unit-pinned only: with the appliance's
# net.inet6.ip6.v6only=1, ``drill @::ffff:127.0.0.1`` cannot even open a socket.
LOOPBACKS = pytest.mark.parametrize("loopback", ["127.0.0.1", "::1"], ids=["ipv4", "ipv6"])


@LOOPBACKS
def test_legacy_dns_txt_control_inert_by_default(
    control_vm: tuple[SmokeVM, str], client_vm: SmokeVM, loopback: str
) -> None:
    """Scenario: the deprecated DNS-TXT control path is inert by default.

    Background: DNSBL Control is on but the legacy DNS-TXT sub-toggle is OFF (its default),
    so ``controlLegacy`` is off.
    Given the domain is null-blocked,
    When an in-band ``python_control.disable`` TXT query arrives over ``loopback``,
    Then DNSBL blocking is UNCHANGED — the domain STAYS null-blocked (the DNS-TXT path does
    nothing). The before/after pair proves it is the disabled gate, not a missed query.
    """
    vm, blocked = control_vm

    # GIVEN: the gate is off and the domain is blocked.
    h.await_pfb_dns_settings(vm)
    before = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(before), f"{blocked} expected a null block before the TXT query, got {before}"

    # WHEN: issue the in-band TXT control query. THEN: still null-blocked (path inert).
    h.drill_txt(vm, "python_control.disable", server=loopback)
    h.flush_unbound_cache(vm)
    after = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(after), (
        f"{blocked} should STAY null-blocked — the legacy DNS-TXT control path must be inert by default "
        f"(query over {loopback}), got {after}"
    )


@LOOPBACKS
def test_legacy_dns_txt_control_active_when_enabled(
    control_vm: tuple[SmokeVM, str], client_vm: SmokeVM, loopback: str
) -> None:
    """Scenario (branch coverage): turning the legacy sub-toggle on re-activates DNS-TXT control.

    Background: the same VM, but the legacy DNS-TXT sub-toggle is flipped ON
    (``controlLegacy``) and reloaded — proving the default-off behaviour above
    is a real gate, not an always-off path.
    Given the domain is null-blocked (blocking re-enabled through the CLI channel),
    When an in-band ``python_control.disable`` TXT query arrives over ``loopback``,
    Then DNSBL blocking IS disabled — the domain now resolves clean.

    Run LAST: it mutates the module config + reloads; the fixture finalizer restores the
    baseline DNSBL settings node.
    """
    vm, blocked = control_vm

    h.set_dnsbl_control_legacy(vm, True)
    h.reload(vm, "update")
    h.await_pfb_dns_settings(vm)
    # Re-enable blocking through the CLI channel so the BEFORE state is a fresh block,
    # whatever an earlier run's TXT disable left in the running module.
    h.dnsbl_control_cli(vm, "enable")
    h.flush_unbound_cache(vm)

    # GIVEN: blocked first.
    before = h.dns_probe_client(client_vm, blocked, "A")
    assert h.is_null_ip(before), f"{blocked} expected a null block after legacy-on reload, got {before}"

    # WHEN: the in-band TXT control query. THEN: blocking is disabled — resolves clean.
    h.drill_txt(vm, "python_control.disable", server=loopback)
    h.flush_unbound_cache(vm)
    after = h.dns_probe_client(client_vm, blocked, "A")
    assert not h.is_null_ip(after), (
        f"{blocked} should resolve clean — with the legacy sub-toggle ON the DNS-TXT control path "
        f"must disable DNSBL for a query over {loopback}, still blocked: {after}"
    )
