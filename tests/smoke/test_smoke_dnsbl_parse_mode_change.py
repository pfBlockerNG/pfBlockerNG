"""Live-VM smoke: a plain Update reparses a DNSBL feed when only the parse mode changes (#4281).

The differing line is the scheme-less path from ``DnsblStrictHostGrammarTest`` (``d.com/a/b``):
Strict skips it, Lenient keeps the host. The feed also holds one bare name, which both modes keep.

A plain Update (``reload`` scope ``update``: ``force=false``, ``trigger=cron``) calls
``sync_package_pfblockerng`` directly, so ``scheduled_runtime_cron`` stays empty and
``pfb_schedule_feed_selected`` selects every feed. The loop then does not take the
``!$scheduled_selected`` branch that forces the staged list to count as current.
``pfb_reuse`` is held off for the same reason a cron tick with reuse on sets ``reuse_dnsbl``
and reparses every pass: that pass would not be the stale-list failure.

On release/4.0 the selected feed is still reused. The staged file's first line is current
NDJSON, and that is the only generation check, so the list stays as the first mode parsed it.

DESELECTED from the default pytest run (``--ignore=tests/smoke``). Run by the smoke workflow::

    python -m pytest tests/smoke -m smoke --override-ini="addopts=" -k parse_mode_change
"""

from __future__ import annotations

import json
import os
import shlex
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

HEADER = "smoke4281pm"
PARSE_MODE = h.CFG_DNSBL_SETTINGS + "/pfb_dnsbl_parse_mode"
RETIRED_LENIENT = h.CFG_DNSBL_SETTINGS + "/pfb_dnsbl_lenient"
REUSE = h.CFG_GLOBAL + "/pfb_reuse"
STAGED = f"{h.PFB_DBDIR}/dnsbl/{HEADER}.txt"


def _list_text(*domains: str) -> str:
    """The staged NDJSON rows a domain list is written as (``["d", host]`` per line)."""
    return "".join(json.dumps(["d", domain], separators=(",", ":")) + "\n" for domain in domains)


def _staged(vm: SmokeVM) -> str:
    result = vm.ssh("/bin/cat", STAGED)
    assert result.returncode == 0, f"staged list {STAGED} missing: rc={result.returncode} stderr={result.stderr!r}"
    return result.stdout


def _header_phrase_count(vm: SmokeVM, phrase: str) -> int:
    """Count main-log lines for this feed that contain ``phrase`` (fixed string, not a regex)."""
    cmd = (
        f"/usr/bin/grep -F {shlex.quote(f'[ {HEADER} ]')} {shlex.quote(h.PFB_LOG)} 2>/dev/null "
        f"| /usr/bin/grep -Fc {shlex.quote(phrase)}"
    )
    res = vm.ssh(cmd)
    try:
        return int(res.stdout.strip())
    except ValueError:
        return 0


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, client_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:
    """Deploy the branch .pkg once, with the DNSBL VIP and System DNS pointed at the stub."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    h.ensure_dnsbl_vip(smoke_vm)
    h.use_system_dns_upstream(smoke_vm)
    h.assert_link_health(client_vm, smoke_vm, control_name=h.unique_domain())
    try:
        yield smoke_vm
    finally:
        h.unblock_egress()
        h.collect_host_diagnostics(smoke_vm)


@pytest.mark.timeout(600)
def test_plain_update_reapplies_parse_mode_then_reuses_the_list(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """Scenario: changing only the parse mode, then a plain Update, restages that mode.

    Given a DNSBL group with one local feed holding a bare name and ``<path>/a/b``,
      loaded by a plain Update in Lenient mode (both names VIP-blocked, both rows staged),
    When only ``pfb_dnsbl_parse_mode`` changes to Strict and a plain Update runs
      (scope ``update``, feed bytes unchanged, not a Force Reload),
    Then ``/var/db/pfblockerng/dnsbl/<header>.txt`` and DNS show Strict:
      the bare name stays blocked, and ``<path>`` resolves via the stub,
    And a second plain Update reuses that list (the log gains ``exists.``)
      while the bare name stays blocked and ``<path>`` still resolves.
    """
    vm = deployed_vm
    normal = h.unique_domain("modekeep")
    path_host = h.unique_domain("modepath")
    # DnsblStrictHostGrammarTest: 'd.com/a/b' is skipped in Strict and kept as 'd.com' in Lenient.
    body = f"{normal}\n{path_host}/a/b\n"
    lenient_list = _list_text(normal, path_host)
    strict_list = _list_text(normal)
    feed_url = h.write_local_feed(vm, "smoke_dnsbl_parse_mode_change.txt", body)
    spec = h.DnsblCase(aliasname=HEADER, feed_url=feed_url, header=HEADER, mode=h.DnsblMode.VIP)
    saved_mode = h.config_get_state(vm, PARSE_MODE)
    saved_retired = h.config_get_state(vm, RETIRED_LENIENT)
    saved_reuse = h.config_get_state(vm, REUSE)
    try:
        h.unblock_egress()
        for name in (normal, path_host):
            before = h.dns_probe_client(client_vm, name, "A")
            assert h.resolves_to(before, h.STUB_DNS_A), (
                f"{name} should resolve via stub before the feed loads, got {before}"
            )
            assert not h.is_vip(before), f"{name} blocked before the feed loads: {before}"

        h.inject(vm, spec)
        h.set_dnsbl_parse_mode(vm, "lenient")
        # Held off so this cron-trigger Update does not force reuse_dnsbl and reparse anyway.
        h.config_set(vm, REUSE, "")
        h.reload(vm, "update")

        h.flush_unbound_name(vm, normal)
        h.flush_unbound_name(vm, path_host)
        ans_normal = h.dns_probe_client(client_vm, normal, "A")
        ans_path = h.dns_probe_client(client_vm, path_host, "A")
        assert h.is_vip(ans_normal), f"Lenient: bare name {normal} expected VIP block, got {ans_normal}"
        assert h.is_vip(ans_path), f"Lenient: {path_host}/a/b expected VIP block of the host, got {ans_path}"
        staged = _staged(vm)
        assert staged == lenient_list, f"Lenient staged list\nexpected:\n{lenient_list!r}\nactual:\n{staged!r}"

        h.set_dnsbl_parse_mode(vm, "strict")
        exists_before = _header_phrase_count(vm, "exists.")
        h.reload(vm, "update")

        staged = _staged(vm)
        assert staged == strict_list, (
            f"Strict after a plain Update: staged list still the previous mode\n"
            f"expected:\n{strict_list!r}\nactual:\n{staged!r}"
        )
        exists_after = _header_phrase_count(vm, "exists.")
        assert exists_after == exists_before, (
            f"the mode-change Update must reparse, not reuse (exists. before={exists_before}, after={exists_after})"
        )
        h.flush_unbound_name(vm, normal)
        h.flush_unbound_name(vm, path_host)
        ans_normal = h.dns_probe_client(client_vm, normal, "A")
        ans_path = h.dns_probe_client(client_vm, path_host, "A")
        assert h.is_vip(ans_normal), f"Strict: bare name {normal} must stay VIP-blocked, got {ans_normal}"
        assert h.resolves_to(ans_path, h.STUB_DNS_A), (
            f"Strict: {path_host}/a/b is skipped, so {path_host} must resolve via stub, got {ans_path}"
        )
        assert not h.is_vip(ans_path), f"Strict: {path_host} must not stay blocked, got {ans_path}"

        exists_before = _header_phrase_count(vm, "exists.")
        h.reload(vm, "update")
        exists_after = _header_phrase_count(vm, "exists.")
        assert exists_after > exists_before, (
            f"the next plain Update must reuse the list (log 'exists.') (before={exists_before}, after={exists_after})"
        )
        staged = _staged(vm)
        assert staged == strict_list, f"reused list changed\nexpected:\n{strict_list!r}\nactual:\n{staged!r}"
        h.flush_unbound_name(vm, normal)
        h.flush_unbound_name(vm, path_host)
        ans_normal = h.dns_probe_client(client_vm, normal, "A")
        ans_path = h.dns_probe_client(client_vm, path_host, "A")
        assert h.is_vip(ans_normal), f"after reuse: bare name {normal} must stay VIP-blocked, got {ans_normal}"
        assert h.resolves_to(ans_path, h.STUB_DNS_A), (
            f"after reuse: {path_host} must still resolve via stub, got {ans_path}"
        )
        assert not h.is_vip(ans_path), f"after reuse: {path_host} must not be blocked, got {ans_path}"
    finally:
        try:
            h.reset(vm)
        finally:
            h.config_restore_state(vm, PARSE_MODE, saved_mode)
            h.config_restore_state(vm, RETIRED_LENIENT, saved_retired)
            h.config_restore_state(vm, REUSE, saved_reuse)
            vm.ssh("/bin/rm", "-f", feed_url)
