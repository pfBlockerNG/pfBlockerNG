"""A DNSBL feed that does not fit in RAM, on a live pfSense: it waits alone (issue #6019).

Scenario:
  Given two DNSBL feeds in use, and RAM for about 200 names,
  when one feed grows to 1000 names and the other one gets a new name, and an Update runs,
  then the resolver blocks the new name of the other feed, the large feed still blocks its last list
  and nothing of its new one, and the sync-status ledger names it;
  and once RAM is large enough, the next Update blocks the new names although no feed changed since.

hw.usermem is read-only, so the RAM check of the installed package reads its figure from a file.
"""

from __future__ import annotations

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .test_smoke_matrix import deployed_vm as deployed_vm

pytestmark = pytest.mark.smoke

PFB_INC = "/usr/local/pkg/pfblockerng/pfblockerng.inc"
RAM_FILE = f"{h.PFB_DBDIR}/smoke_held_usermem"
HEADROOM = 64 * 1024 * 1024
BYTES_PER_NAME = 320


def _sh(vm: SmokeVM, command: str) -> str:
    result = vm.ssh(command)
    assert result.returncode == 0, f"{command}: {result.stderr}"
    return result.stdout.strip()


def _ram_for(vm: SmokeVM, names: int) -> None:
    _sh(vm, f"echo {HEADROOM + names * BYTES_PER_NAME} > {RAM_FILE}")


def _save(vm: SmokeVM, header: str, names: list[str]) -> str:
    """Write a feed's source and mark the feed due, so that the next Update reads it again."""
    url = h.write_local_feed(vm, f"{header}.txt", "".join(f"{name}\n" for name in names))
    _sh(vm, f"mkdir -p {h.PFB_DBDIR}/dnsbl && touch {h.PFB_DBDIR}/dnsbl/{header}.update")
    return url


def _open_entries(vm: SmokeVM) -> str:
    return h._php_read_scalar(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\npfb_global();",
        "implode(' ', array_column(array_filter(pfb_sync_status_list_open($GLOBALS['pfb']['dbdir'], 'dnsbl'), "
        "static fn($e) => ($e['stage'] ?? '') === 'publish'), 'message'))",
    )


@pytest.mark.timeout(300)  # three Updates
def test_a_dnsbl_feed_too_large_for_ram_keeps_its_last_list_and_the_other_feed_goes_out(deployed_vm: SmokeVM) -> None:
    vm = deployed_vm
    last, other, other_new, new, new_late = (h.unique_domain(f"held{i}") for i in range(5))
    grown = [last, new, new_late, *(h.unique_domain("heldbig") for _ in range(997))]
    cases = [
        h.DnsblCase(aliasname=name, header=name, feed_url=_save(vm, name, names), mode=h.DnsblMode.NULL, hsts=False)
        for name, names in (("smokebig", [last]), ("smokeother", [other]))
    ]
    _sh(vm, f"cp -p {PFB_INC} {PFB_INC}.smokeheld")
    try:
        _sh(
            vm,
            "sed -i '' '/^function pfb_unbound_py_new_lists_fit_alone/,/^}/s|get_single_sysctl(.hw.usermem.)|"
            f'trim((string) @file_get_contents("{RAM_FILE}"))|\' {PFB_INC}',
        )
        assert _sh(vm, f"grep -c smoke_held_usermem {PFB_INC}") == "1", "the RAM figure comes from the file"
        _ram_for(vm, 200)
        h.inject_dnsbl_lists(vm, [(case, "Deny") for case in cases])
        h.reload(vm, "update")
        assert h.is_null_ip(h.dns_probe(vm, last)), "before-state: the feed that will grow is in use"
        assert h.is_null_ip(h.dns_probe(vm, other)), "before-state: the other feed is in use"
        assert _open_entries(vm) == "", "before-state: nothing waits"

        _save(vm, "smokebig", grown)
        _save(vm, "smokeother", [other, other_new])
        h.reload(vm, "update")

        assert h.is_null_ip(h.dns_probe(vm, other_new)), "the new name of the feed that fits is blocked"
        assert h.is_null_ip(h.dns_probe(vm, last)), "the feed that waits keeps its last list"
        assert not h.is_null_ip(h.dns_probe(vm, new)), "nothing of its new list is in use"
        assert "smokebig" in _open_entries(vm)
        assert "smokeother" not in _open_entries(vm)

        _ram_for(vm, 5000)
        h.reload(vm, "update")

        assert h.is_null_ip(h.dns_probe(vm, new_late)), "the feed goes out once it fits"
        assert _open_entries(vm) == ""
    finally:
        _sh(vm, f"mv -f {PFB_INC}.smokeheld {PFB_INC}")
        vm.ssh(f"rm -f {RAM_FILE} {h.PFB_DBDIR}/smokebig.txt {h.PFB_DBDIR}/smokeother.txt")
        h.reset(vm)
