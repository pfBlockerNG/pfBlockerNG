"""Live-VM smoke: pfBlockerNG "Clear firewall states" (killstates) on an IP block.

Proves the pf state-preservation behaviour and the killstates remedy, end to end on a
real two-VM pfSense CE setup (civm = the LAN client behind the firewall):

  1. killstates OFF ⇒ a firewall state created BEFORE an IP is blocked SURVIVES the
     pfBlockerNG update that blocks it. pf matches established flows by state before
     rules, so that flow keeps bypassing the brand-new block — the classic gotcha
     (a new connection IS rejected; the pre-existing one is not).
  2. killstates ON ⇒ pfBlockerNG kills the state for the newly-blocked IP on Update
     (``pfb_remove_states`` → ``pfctl -k``), so the block takes effect immediately for
     the existing flow too.
  3. killstates ON + the IP ALSO on a 'Permit_*' custom list ⇒ the state SURVIVES the
     Update (issue #705): pfb_remove_states excludes Permit-customlist IPs from
     clearing. Pre-fix, two independent bugs each broke this (a misspelt config path
     left the suppression set empty; the inner-loop ``continue`` skipped nothing) — the
     permitted IP's state was killed like any other.

Non-obvious facts this exercises (each cost a live investigation):

* The pfB Deny_Outbound rule is FLOATING on the Outbound interfaces LAN and WAN, direction
  ``in`` (issue #3382): the client's forwarded traffic ENTERS LAN, so the LAN leg blocks it
  at ingress; WAN stays listed so the states the kill walk validates (its pfB-interface gate,
  ``pfb_rule_interfaces``) are the ones bound to WAN. A NON-floating LAN-interface pfB IP rule was
  found to DROP the baked "Default allow LAN to any" rule on a second reload — cutting the
  client off entirely — while a floating one leaves the LAN ruleset alone, so the client stays
  connected across reloads. killstates kills states by the blocked IP regardless of interface.
* The victim is a PUBLIC IP (RFC 5737 TEST-NET-3). killstates deliberately EXCLUDES
  RFC1918 / reserved IPs, the firewall's own addresses and the networks behind it, so a
  private victim would never be cleared — a public dst is what a real blocked outbound
  connection targets anyway.
* killstates only fires on an update that does NOT rebuild the ruleset
  (``!filter_configure``, inc:15081). Adding an IP to an EXISTING rule's alias is a
  table-content change (no rule change) ⇒ filter_configure stays FALSE ⇒ killstates runs.
  ``force_ip_refetch`` defeats the per-feed reuse gate so the edited local feed is
  actually re-parsed (a plain update reuses the cached copy).
* The state is a pending TCP state (``SYN_SENT``): the harness has no civm-reachable
  responding public target, but the SYN still PASSES the LAN rule and creates the
  state, and killstates behaves identically for pending and established states.

DESELECTED from the default ``python -m pytest`` (smoke-only). Run via::

    python -m pytest tests/smoke/test_smoke_killstates.py -m smoke --override-ini="addopts="

Needs the booted ``smoke_vm`` + ``client_vm`` (civm) fixtures and the branch ``.pkg``
(``SMOKE_PKG``); without these the cases skip cleanly.
"""

from __future__ import annotations

import os
import re
import time
import uuid
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import PFSENSE_LAN_IP, SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

# pfBlockerNG IP settings section (killstates / interface / logging live here).
CFG_IP_SETTINGS = "installedpackages/pfblockerngipsettings/config/0"

# The blocked victim: a PUBLIC IP (RFC 5737 TEST-NET-3, inert/non-routable) — public so
# killstates does not suppress it as local/private. DUMMY keeps the alias non-empty (the
# rule built) while the victim is UNBLOCKED, so the pre-block state can be created.
# PERMIT_VICTIM is a SECOND public victim that additionally sits on a Permit custom list
# (module fixture) — the #705 exclusion subject; it must be a different IP from VICTIM so
# tests 2 and 3 prove kill-vs-spare in the same pass, attributable only to the permit.
VICTIM = "203.0.113.9"
PERMIT_VICTIM = "203.0.113.10"
DUMMY = "203.0.113.77"
HEADER = "pfbkillstates"  # IP feed header → on-disk file pfbkillstates_v4.txt
PERMIT_ALIAS = "pfbkillpermit"  # the Permit custom-list aliasname (config row 1)
ALIAS_TABLE = f"pfB_{HEADER}_v4"  # the pf alias table the rule references
FEED_FILE = "pfb_killstates_ip.txt"

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _set_ipcfg(vm: SmokeVM, kv: dict[str, str], *, timeout: float = 60.0) -> None:
    """Merge key=value pairs into the pfBlockerNG IP settings section + write_config."""
    sets = "".join(f"$ip[{h._php_str(k)}] = {h._php_str(v)};\n" for k, v in kv.items())
    snippet = (
        f"$ip = config_get_path({h._php_str(CFG_IP_SETTINGS)}, array());\n{sets}"
        f"config_set_path({h._php_str(CFG_IP_SETTINGS)}, $ip);\n"
        "write_config('pfBlockerNG smoke: killstates ipcfg');\necho 'OK';"
    )
    r = h.php_eval(vm, snippet, timeout=timeout)
    if r.returncode != 0 or "OK" not in r.stdout:
        raise RuntimeError(f"_set_ipcfg failed: rc={r.returncode} {r.stderr!r} {r.stdout!r}")


def _civm_connect(cl: SmokeVM, ip: str = VICTIM, *, timeout: float = 20.0) -> int:
    """civm attempts a TCP connection to ``ip`` through pfSense; return curl's rc.

    Pins a host route for the victim via pfSense (civm has two equal-metric default
    routes; without the pin the SYN may egress the mgmt NIC). The SYN passes the LAN
    rule (when unblocked) and creates a firewall state, or is rejected (when blocked).
    """
    r = cl.ssh(
        "/bin/sh",
        "-c",
        f"dev=$(ip -4 -o addr show | awk '/192\\.168\\.1\\./{{print $2; exit}}'); "
        f'ip route replace {ip}/32 via {PFSENSE_LAN_IP} dev "$dev" 2>/dev/null || true; '
        f"curl -s -o /dev/null --connect-timeout 3 --max-time 4 http://{ip}/ >/dev/null 2>&1; echo rc=$?",
        timeout=timeout,
    )
    marker = "rc="
    line = next((ln for ln in r.stdout.splitlines() if ln.startswith(marker)), "rc=-1")
    return int(line[len(marker) :] or -1)


def _establish_victim_state(vm: SmokeVM, cl: SmokeVM, ip: str = VICTIM, *, attempts: int = 6) -> str:
    """civm opens a connection to the (unblocked) ``ip`` until a pf state appears.

    The SYN passing the LAN allow creates a SYN_SENT state (pf tcp.first ~120s). A fresh
    reload can briefly leave the WAN gateway re-initialising, so retry until the state is
    observed; once created it persists well past the per-test window. Returns the state
    lines. Raises with rich civm/pfSense diagnostics if no state forms.
    """
    for _ in range(attempts):
        _civm_connect(cl, ip)
        time.sleep(1.0)
        st = _victim_states(vm, ip)
        if ip in st:
            return st
        time.sleep(2.0)
    raise AssertionError(
        f"could not create a firewall state to {ip} from civm after {attempts} attempts.\n"
        f"{_civm_diag(cl, ip)}\n{_state_diag(vm)}"
    )


def _civm_diag(cl: SmokeVM, ip: str = VICTIM) -> str:
    """civm-side reachability diagnostics. Never raises."""
    try:
        out = cl.ssh(
            "/bin/sh",
            "-c",
            "echo rc=$(curl -s -o /dev/null --connect-timeout 3 --max-time 4 -w '%{http_code}' "
            f"http://{ip}/ 2>&1; echo :$?); "
            f"ping -c1 -W2 {PFSENSE_LAN_IP} >/dev/null 2>&1 && echo pf_ping=ok || echo pf_ping=FAIL; "
            "ip route get " + ip + " 2>&1 | head -1",
            timeout=20,
        ).stdout.strip()
    except Exception:
        out = "(error)"
    return f"  civm: {out}"


def _victim_states(vm: SmokeVM, ip: str = VICTIM, *, timeout: float = 30.0) -> str:
    """The pf state-table lines referencing exactly ``ip`` (empty string if none).

    Boundary-anchored: a bare substring grep for 203.0.113.9 ALSO matches the stub-DNS
    answer address 203.0.113.99 (``STUB_DNS_A`` — e.g. a civm NTP state resolved through
    the stub), a false hit observed live that made a killed victim read as surviving.
    """
    pat = ip.replace(".", "\\.")
    cmd = f"pfctl -ss 2>/dev/null | grep -E '(^|[^0-9]){pat}([^0-9]|$)' || true"
    return vm.ssh("/bin/sh", "-c", cmd, timeout=timeout).stdout.strip()


def _rule_block_packets(vm: SmokeVM, *, table: str = ALIAS_TABLE, timeout: float = 30.0) -> int:
    """Packets the floating pfB reject rules have actually dropped (their pf counters, summed).

    ``pfctl -sr -vv`` prints each rule followed by a ``[ Evaluations: N Packets: M ... ]``
    line; M is the count the rule has matched (= blocked, for this `block` rule). The floating
    rule expands per interface (LAN, WAN), so the counters are summed — only the LAN leg sees
    the client's egress, whichever order pf lists them in. Reading it before/after a connection
    attempt proves the rules DROPPED the traffic, not just that the victim is listed in the
    alias. Returns -1 if no counter can be read.
    """
    out = vm.ssh(
        "/bin/sh",
        "-c",
        f"pfctl -sr -vv 2>/dev/null | grep -A1 '{table}' | grep -oE 'Packets: [0-9]+' | grep -oE '[0-9]+'",
        timeout=timeout,
    ).stdout.split()
    return sum(int(n) for n in out) if out else -1


def _state_diag(vm: SmokeVM, *, table: str = ALIAS_TABLE) -> str:
    """On-box diagnostics for a killstates failure. Never raises."""

    def _try(cmd: str) -> str:
        try:
            return vm.ssh("/bin/sh", "-c", cmd, timeout=20).stdout.strip()
        except Exception:
            return "(error)"

    tbl = _try(f"pfctl -t {table} -T show 2>/dev/null | tr -d ' ' || true")
    rule = _try(f"pfctl -sr 2>/dev/null | grep -i {table} || echo '(no rule)'")
    lan_allow = _try("pfctl -sr 2>/dev/null | grep -i 'Default Allow LAN' || echo '(no LAN allow!)'")
    log = _try(
        "grep -iE 'Removed .* state|Kill States|Filter Reload' "
        "/var/log/pfblockerng/pfblockerng.log 2>/dev/null | tail -6 || true"
    )
    return f"  alias {table}: {tbl!r}\n  rule: {rule!r}\n  lan_allow: {lan_allow!r}\n  log:\n{log}"


def _assert_fresh_connection_blocked(vm: SmokeVM, cl: SmokeVM) -> None:
    """Prove the floating reject rule actually DROPS a fresh connection to the victim.

    A brand-new connection (no matching state) must traverse the rules and be dropped as it
    enters LAN, bumping the rule's packet counter. Asserting the delta — not just alias
    membership — is the behavioural proof that the block is live, not inert.
    """
    pkts_before = _rule_block_packets(vm)
    assert pkts_before >= 0, (
        f"could not read the floating reject rule's packet counter before the connection attempt "
        f"— is the rule present and referencing {ALIAS_TABLE}?\n{_state_diag(vm)}"
    )
    _civm_connect(cl)
    pkts_after = _rule_block_packets(vm)
    assert pkts_after >= 0, (
        f"could not read the reject rule's packet counter after the connection attempt.\n{_state_diag(vm)}"
    )
    assert pkts_after > pkts_before, (
        f"a fresh connection to the blocked {VICTIM} did not increment the reject rule's packet "
        f"counter (before={pkts_before}, after={pkts_after}) — the rule is not dropping traffic.\n"
        f"{_state_diag(vm)}"
    )


def _block_victim(vm: SmokeVM, ips: tuple[str, ...] = (VICTIM,), *, timeout: float = 600.0) -> str:
    """Add the given IPs to the existing rule's alias and run an Update; return what it logged.

    Feed CONTENT change only (the rule already exists) ⇒ no rule change ⇒
    ``filter_configure`` stays FALSE ⇒ killstates is eligible to run. ``force_ip_refetch``
    defeats the per-feed reuse gate so the edited feed is actually re-parsed.
    """
    h.write_local_feed(vm, FEED_FILE, "".join(f"{ip}/32\n" for ip in ips))
    h.force_ip_refetch(vm, f"{HEADER}_v4")
    before = h.read_log_file(vm, h.PFB_LOG)
    # h.reload() is the causal barrier: CLI -> sync_package -> table delta ->
    # pfb_remove_states -> pfctl -k completes before it returns.
    h.reload(vm, "update", timeout=timeout)
    return h.read_log_file(vm, h.PFB_LOG)[len(before) :]


def _assert_logged_kill(log: str, ip: str) -> None:
    """The measured Update itself ended a state of ``ip``: a state that merely timed out logs no such line."""
    assert re.search(rf"Removed [1-9][0-9]* state\(s\) for \[ {re.escape(ip)} \]", log), (
        f"the Update must log the states it removed for {ip}, but it logged:\n{log}"
    )


def _unblock_baseline(vm: SmokeVM, *, kill_on: bool, timeout: float = 600.0) -> None:
    """Reset to the per-test baseline: victim UNBLOCKED, killstates flag set as wanted."""
    h.write_local_feed(vm, FEED_FILE, f"{DUMMY}/32\n")
    _set_ipcfg(vm, {"killstates": "on" if kill_on else ""})
    h.force_ip_refetch(vm, f"{HEADER}_v4")
    h.reload(vm, "update", timeout=timeout)


def _append_permit_customlist(
    vm: SmokeVM, aliasname: str, ip: str, *, family: str = "v4", timeout: float = 60.0
) -> None:
    """Append a 'Permit_Inbound' group of ``family`` whose one feed is a Custom Source holding ``ip``.

    pfb_remove_states builds its suppression set from the Custom Sources (feeds with ``text``, a
    base64 textarea) that a group whose ``action`` contains ``Permit_`` uses — the pair is the
    #705 input; no feed that is downloaded is needed. The action is deliberately
    INBOUND: the suppression is direction-agnostic (any ``Permit_*``), but a
    Permit_OUTBOUND list would add a floating ``pass in quick`` rule (direction in on the
    Outbound interfaces, LAN included) that then CREATES the outbound test state — and a
    floating-pass state binds to interface 'all', which the kill walk judges by the
    interface the state was made on: LAN, not the WAN of the non-permitted victim's state,
    so the two would not differ by the suppression alone. With an inbound-only permit rule
    the outbound state is created by the default pass-out path and binds to the WAN
    interface, exactly like the non-permitted victim's — entering the walk, where only the
    suppression can spare it. Idempotent: replaces any prior group and feed of that name.
    """
    feeds, groups = {"v4": (h.CFG_IP_V4_FEEDS, h.CFG_IP_V4_GROUPS), "v6": (h.CFG_IP_V6_FEEDS, h.CFG_IP_V6_GROUPS)}[
        family
    ]
    name, feed_id = f"{aliasname}_custom", str(uuid.uuid4())
    feed = {"id": feed_id, "name": name, "text": h._b64_textarea([ip]), "state": "Enabled", "cron": "Never"}
    group = {
        "aliasname": aliasname,
        "action": "Permit_Inbound",
        "aliaslog": "enabled",
        "description": "pfBlockerNG smoke: killstates permit custom list",
    }
    entry = {"kind": "feed", "state": "Enabled", "feed": feed_id}
    snippet = (
        f"$group = {h._php_kv_array(group)} + array('item' => array({h._php_kv_array(entry)}));\n"
        f"foreach (array(array({h._php_str(feeds)}, 'name', {h._php_kv_array(feed)}),\n"
        f"    array({h._php_str(groups)}, 'aliasname', $group)) as [$path, $key, $new]) {{\n"
        "  $kept = array_filter(config_get_path($path, array()), fn($l) => ($l[$key] ?? '') !== $new[$key]);\n"
        "  config_set_path($path, array(...array_values($kept), $new));\n"
        "}\n"
        "write_config('pfBlockerNG smoke: killstates permit custom list');\n"
        "echo 'OK';"
    )
    r = h.php_eval(vm, snippet, timeout=timeout)
    if r.returncode != 0 or "OK" not in r.stdout:
        raise RuntimeError(f"_append_permit_customlist failed: rc={r.returncode} {r.stderr!r} {r.stdout!r}")


# The permit group's config index: h.inject() REPLACES the family's groups with the one
# deny group (index 0), then _append_permit_customlist appends — so row 1, stably.
PERMIT_ROW = 1


# --------------------------------------------------------------------------- #
# Module fixture: deploy once, wire a floating LAN+WAN Deny_Outbound rule (victim unblocked)
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def ip_block_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg; wire a floating LAN+WAN Deny_Outbound (reject) rule, victim unblocked.

    Given: the smoke VM is booted and the branch .pkg is available; civm is up.
    When:  we deploy and inject one IP block feed (header ``pfbkillstates``) whose alias
           starts with only DUMMY (so the rule is built but the victim is NOT blocked),
           as a floating rule (enable_float) with logging on — plus a 'Permit_Inbound'
           CUSTOM list holding PERMIT_VICTIM (the #705 suppression source; set up HERE so
           the per-test measured Update stays a content-only change: adding the list
           mid-test would rebuild the ruleset, filter_configure would go TRUE, and
           killstates would be skipped — a false pass).
    Then:  the module VM is ready: the reject rule exists, both victims are reachable
           enough for civm to create firewall states to them.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")

    h.deploy(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)

    feed = h.write_local_feed(smoke_vm, FEED_FILE, f"{DUMMY}/32\n")
    h.inject(
        smoke_vm,
        h.IpCase(aliasname=HEADER, feed_url=feed, action="Deny_Outbound", family="v4", header=HEADER),
    )
    _append_permit_customlist(smoke_vm, PERMIT_ALIAS, PERMIT_VICTIM)
    # FLOATING rule on LAN+WAN (inject wired both to wan): enable_float makes Deny_Outbound a
    # floating `block in quick` that catches the client's forwarded traffic as it ENTERS LAN
    # without disturbing the LAN allow; WAN stays selected for the kill walk's interface gate.
    # Global IP logging on so the block is visible in filter.log.
    # outbound_deny_action defaults to 'reject'.
    _set_ipcfg(smoke_vm, {"outbound_interface": "lan,wan", "enable_float": "on", "enable_log": "on"})
    h.reload(smoke_vm, "update")
    yield smoke_vm


# --------------------------------------------------------------------------- #
# Test 1: killstates OFF ⇒ the pre-existing state SURVIVES the block
# --------------------------------------------------------------------------- #


def test_killstates_off_preserves_state_bypassing_new_block(ip_block_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """killstates OFF: a state created before the block SURVIVES the update (the gotcha).

    Given: a floating WAN reject rule whose alias does NOT yet contain the victim, Clear-States
           OFF, and a civm connection that created a firewall state to the victim.
    When:  the victim is added to the block alias and pfBlockerNG runs an Update.
    Then:  the pre-existing state is STILL present — pf matches it before rules, so that
           flow bypasses the brand-new block.
    And:   the victim IS in the live block alias AND a brand-new connection is actively dropped
           by the rule — so the survival above is genuine state-preservation (old flow bypasses,
           new flow blocked), not an inert rule.
    """
    vm = ip_block_vm
    _unblock_baseline(vm, kill_on=False)

    # When: civm creates a state to the still-unblocked victim.
    before = _establish_victim_state(vm, client_vm)

    # When: block the victim (Clear-States OFF).
    _block_victim(vm)

    # Then: the pre-existing state SURVIVED (killstates off) — pf matches it before rules,
    # so that flow keeps bypassing the brand-new block.
    after = _victim_states(vm)
    assert VICTIM in after, (
        f"killstates OFF must PRESERVE the existing state to {VICTIM}, but it was cleared.\n"
        f"  before: {before!r}\n  after: {after!r}\n{_state_diag(vm)}"
    )

    # And: the block is genuinely loaded for NEW flows — the victim is in the live pf alias
    # table the floating reject rule references (so the survival above is state-preservation,
    # not an inert rule).
    table = vm.ssh("/bin/sh", "-c", f"pfctl -t {ALIAS_TABLE} -T show 2>/dev/null | tr -d ' '", timeout=30).stdout
    assert VICTIM in table, (
        f"expected {VICTIM} in the live block alias {ALIAS_TABLE} (the rule is active), got:\n{table}"
    )

    # And: a fresh (un-stated) connection to the victim is actually DROPPED by the rule — the
    # behavioural proof that new flows are blocked while the old state above is preserved.
    _assert_fresh_connection_blocked(vm, client_vm)


# --------------------------------------------------------------------------- #
# Test 2: killstates ON ⇒ the state is CLEARED so the block takes effect
# --------------------------------------------------------------------------- #


def test_killstates_on_clears_state_so_block_takes_effect(ip_block_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """killstates ON: pfBlockerNG kills the state on Update, so the block takes effect.

    Given: a floating WAN reject rule whose alias does NOT yet contain the victim, Clear-States
           ON, and a civm connection that created a firewall state to the victim.
    When:  the victim is added to the block alias and pfBlockerNG runs an Update.
    Then:  the state for the victim is GONE — pfBlockerNG's pfb_remove_states killed it,
           so the existing flow now hits the reject too (no state to bypass the block).
    And:   a connection to the victim is actively dropped by the rule (the block is live).
    """
    vm = ip_block_vm
    _unblock_baseline(vm, kill_on=True)

    # When: civm creates a state to the still-unblocked victim.
    before = _establish_victim_state(vm, client_vm)

    # When: block the victim (Clear-States ON).
    log = _block_victim(vm)

    # Then: the state was KILLED (killstates on) — the block now applies to that flow too.
    after = _victim_states(vm)
    assert VICTIM not in after, (
        f"killstates ON must CLEAR the state to {VICTIM} on update, but it survived.\n"
        f"  before: {before!r}\n  after: {after!r}\n{_state_diag(vm)}"
    )
    _assert_logged_kill(log, VICTIM)

    # And: the block is live — a connection to the victim is actually dropped by the rule.
    _assert_fresh_connection_blocked(vm, client_vm)


# --------------------------------------------------------------------------- #
# Test 3 (#705): killstates ON + Permit custom list ⇒ the permitted IP's state SURVIVES
# --------------------------------------------------------------------------- #


def test_killstates_on_spares_permit_customlist_state(ip_block_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """killstates ON: a Permit-customlist IP's state survives the very pass that kills others (#705).

    Given: Clear-States ON; a 'Permit_Inbound' custom list holding PERMIT_VICTIM (module
           fixture — asserted from config so the suppression input is REAL, not assumed);
           and civm-created firewall states to BOTH victims.
    When:  BOTH victims are added to the block alias and pfBlockerNG runs an Update
           (content-only change, so killstates actually fires).
    Then:  PERMIT_VICTIM is genuinely IN the live block table (the permit-vs-deny conflict
           exists — otherwise survival would be trivial), the non-permitted VICTIM's state
           is KILLED in this same pass (killstates demonstrably ran), and PERMIT_VICTIM's
           state SURVIVES — attributable only to the Permit-customlist exclusion.
           Pre-fix, either #705 bug (empty suppression set from the misspelt config path,
           or the no-op inner 'continue') let the pass kill PERMIT_VICTIM's state too.
    """
    vm = ip_block_vm
    _unblock_baseline(vm, kill_on=True)

    # Given: the Permit custom-list row is present in config — the exact input
    # pfb_remove_states builds its suppression set from (non-theater guard).
    row = f"{h.CFG_IP_V4_GROUPS}/{PERMIT_ROW}"
    name = h.config_get(vm, f"{row}/aliasname")
    action = h.config_get(vm, f"{row}/action")
    custom = h.stored_feed(vm, "v4", f"{PERMIT_ALIAS}_custom").get("text", "")
    assert (name, action) == (PERMIT_ALIAS, "Permit_Inbound") and custom != "", (
        f"expected the module fixture's Permit custom-list row '{PERMIT_ALIAS}' (action "
        f"'Permit_Inbound', non-empty custom) at config row {PERMIT_ROW}, got "
        f"name={name!r} action={action!r} custom={custom!r} — the suppression input is missing"
    )

    # Given: civm creates states to BOTH still-unblocked victims.
    before_victim = _establish_victim_state(vm, client_vm, VICTIM)
    before_permit = _establish_victim_state(vm, client_vm, PERMIT_VICTIM)

    # When: block BOTH victims (Clear-States ON).
    log = _block_victim(vm, (VICTIM, PERMIT_VICTIM))

    # Then: PERMIT_VICTIM is genuinely in the live block table — the deny side of the
    # conflict is real, so its survival below is the EXCLUSION working, not a missing block.
    table = vm.ssh("/bin/sh", "-c", f"pfctl -t {ALIAS_TABLE} -T show 2>/dev/null | tr -d ' '", timeout=30).stdout
    assert PERMIT_VICTIM in table and VICTIM in table, (
        f"expected both {VICTIM} and {PERMIT_VICTIM} in the live block alias {ALIAS_TABLE}, got:\n{table}"
    )

    # Then: the NON-permitted victim's state is gone — killstates ran in this pass.
    after_victim = _victim_states(vm)
    assert VICTIM not in after_victim, (
        f"killstates ON must CLEAR the state to the non-permitted {VICTIM} (proves the kill pass "
        f"ran), but it survived.\n  before: {before_victim!r}\n  after: {after_victim!r}\n{_state_diag(vm)}"
    )
    _assert_logged_kill(log, VICTIM)

    # Then: the PERMITTED victim's state SURVIVES the same pass (#705).
    after_permit = _victim_states(vm, PERMIT_VICTIM)
    assert PERMIT_VICTIM in after_permit, (
        f"killstates must EXCLUDE the Permit-customlist IP {PERMIT_VICTIM} from clearing, but its "
        f"state was killed.\n  before: {before_permit!r}\n  after: {after_permit!r}\n{_state_diag(vm)}"
    )


# --------------------------------------------------------------------------- #
# Test 4: the batched `pfctl -T test -v -f` output format Kill States parses
# --------------------------------------------------------------------------- #

PROBE_TABLE = "pfb_smoke_tprobe"


def test_pfctl_batched_table_test_output_format(smoke_vm: SmokeVM) -> None:
    """The real FreeBSD pfctl counts the matched addresses, and names all of them or none.

    Given: a scratch pf table holding 198.51.100.9 and 3fff::9.
    When:  ``pfctl -t <table> -T test -v -f <file>`` tests a file of three addresses
           (both members and the non-member 198.51.100.10).
    Then:  stderr is the "2/3 addresses match." summary and pfctl exits 2 (not every
           address matched). stdout is the two "M  <address>" lines, or nothing on a
           FreeBSD from 281282e9357b up to f05af59fba69 (CE 2.9, Plus 26.07), where
           Kill States finds the addresses by the count. The PHPUnit fake pfctl mirrors both.
    """
    script = (
        f"t={PROBE_TABLE}; f=/tmp/{PROBE_TABLE}.addrs; "
        "pfctl -t $t -T kill >/dev/null 2>&1; "
        "pfctl -t $t -T add 198.51.100.9 3fff::9 >/dev/null 2>&1; "
        "printf '198.51.100.9\\n198.51.100.10\\n3fff::9\\n' > $f; "
        "pfctl -t $t -T test -v -f $f >$f.out 2>$f.err; echo rc=$?; "
        "echo '--out'; cat $f.out; echo '--err'; cat $f.err; "
        "pfctl -t $t -T kill >/dev/null 2>&1; rm -f $f $f.out $f.err"
    )
    out = smoke_vm.ssh("/bin/sh", "-c", script, timeout=30).stdout
    rc_line, _, rest = out.partition("\n--out\n")
    stdout, _, stderr = rest.partition("--err\n")
    assert rc_line.strip() == "rc=2", f"pfctl exit status changed:\n{out}"
    assert stdout.splitlines() in ([], ["M  198.51.100.9", "M  3fff::9"]), f"pfctl -T test -v stdout changed:\n{out}"
    assert stderr.strip() == "2/3 addresses match.", f"pfctl -T test -v stderr changed:\n{out}"


# --------------------------------------------------------------------------- #
# Test 5: a state the firewall itself opens (6-field, remote end on the right)
# --------------------------------------------------------------------------- #

FW_VICTIM = "203.0.113.11"


def _firewall_connect(vm: SmokeVM, ip: str, *, attempts: int = 6) -> str:
    """The firewall itself opens a TCP connection to ``ip`` until a pf state appears.

    The SYN leaves WAN un-translated, so pf prints the state as a 6-field
    ``<wan>:<port> -> <ip>:80`` line: the remote end is on the RIGHT. ``nc -w 3``
    gives up after 3 s, so no later SYN re-creates the state after a kill.
    """
    for _ in range(attempts):
        vm.ssh("/bin/sh", "-c", f"nc -z -w 3 {ip} 80 >/dev/null 2>&1; true", timeout=20)
        st = _victim_states(vm, ip)
        if ip in st:
            return st
        time.sleep(2.0)
    raise AssertionError(f"the firewall could not create a state to {ip}.\n{_state_diag(vm)}")


def test_killstates_on_clears_a_state_the_firewall_opened(ip_block_vm: SmokeVM) -> None:
    """killstates ON: a state whose blocked address is the RIGHT end of a 6-field line is cleared.

    Given: Clear-States ON and a state the firewall opened to FW_VICTIM (un-translated,
           so the blocked address is the remote, right-hand end of a 6-field line).
    When:  FW_VICTIM is added to the block alias and pfBlockerNG runs an Update.
    Then:  the state is gone, and the Kill States log records what it examined.
    """
    vm = ip_block_vm
    _unblock_baseline(vm, kill_on=True)

    before = _firewall_connect(vm, FW_VICTIM)
    assert "(" not in before and " -> " in before, f"expected an un-translated outbound state, got {before!r}"

    log = _block_victim(vm, (FW_VICTIM,))

    after = _victim_states(vm, FW_VICTIM)
    assert FW_VICTIM not in after, (
        f"killstates ON must CLEAR the firewall's state to {FW_VICTIM}, but it survived.\n"
        f"  before: {before!r}\n  after: {after!r}\n{_state_diag(vm)}"
    )
    _assert_logged_kill(log, FW_VICTIM)
    assert "Kill States examined [" in log, f"the Kill States pass must log what it examined, got {log!r}"


# --------------------------------------------------------------------------- #
# Test 6: a floating state, whose line names no interface
# --------------------------------------------------------------------------- #

STATE_POLICY = "system/statepolicy"


def test_killstates_on_clears_a_floating_state(ip_block_vm: SmokeVM) -> None:
    """killstates ON: a floating state made on an interface with pfB rules is cleared.

    Given: the firewall's state policy is Floating States, Clear-States is ON, and the
           firewall opened a state to FW_VICTIM on WAN: pf prints it with "all" for its
           interface, and ``pfctl -vv`` adds an "origif:" line that names WAN.
    When:  FW_VICTIM is added to the block alias and pfBlockerNG runs an Update.
    Then:  the state is gone.
    """
    vm = ip_block_vm
    wan = h._php_read_scalar(vm, "", "get_real_interface('wan')").strip()
    policy = h.config_get_state(vm, STATE_POLICY)
    try:
        h.config_set(vm, STATE_POLICY, "floating")
        h.apply_filter_sync(vm)
        _unblock_baseline(vm, kill_on=True)
        for kill in (f"pfctl -k {FW_VICTIM}", f"pfctl -k 0.0.0.0/0 -k {FW_VICTIM}"):  # none left from another test
            vm.ssh("/bin/sh", "-c", f"{kill} >/dev/null 2>&1; true", timeout=30)

        before = _firewall_connect(vm, FW_VICTIM)
        assert before.startswith("all "), f"expected a floating state, got {before!r}"
        verbose = vm.ssh("pfctl", "-vv", "-s", "state", timeout=30).stdout
        _, _, detail = verbose.partition(f"-> {FW_VICTIM}:80 ")
        lines = detail.splitlines()[1:]
        own = lines[: next((i for i, ln in enumerate(lines) if not ln.startswith(" ")), len(lines))]
        assert f"origif: {wan}" in [ln.strip() for ln in own], f"pfctl -vv -s state changed:\n{verbose}"

        log = _block_victim(vm, (FW_VICTIM,))

        after = _victim_states(vm, FW_VICTIM)
        assert FW_VICTIM not in after, (
            f"killstates ON must CLEAR the floating state to {FW_VICTIM}, but it survived.\n"
            f"  before: {before!r}\n  after: {after!r}\n{_state_diag(vm)}"
        )
        _assert_logged_kill(log, FW_VICTIM)
    finally:
        h.config_restore_state(vm, STATE_POLICY, policy)
        h.apply_filter_sync(vm)
