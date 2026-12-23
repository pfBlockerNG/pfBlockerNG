"""Live proof (issue #5724): a DNSBL No-AAAA row written with its root dot drops the AAAA answer.

The resolver looks a query name up without its trailing dot. The No-AAAA list was written to
pfb_unbound.ini with the root dot of each row, so ``example.com.`` or ``.wild.example.org.`` never
matched and AAAA queries still got their answer. On a real pfSense VM, with the stub upstream answering
every A and AAAA query, a listed name keeps its A answer and loses its AAAA answer; an unlisted name keeps
both.
"""

from __future__ import annotations

import pytest

from . import helpers as h
from .conftest import SmokeVM
from .stub_responses import STUB_DNS_AAAA
from .test_smoke_dnsbl_policy_default_override import _group_php
from .test_smoke_matrix import deployed_vm as deployed_vm


def _write_noaaaa_config(vm: SmokeVM, *, group: tuple[str, str, str], rows: list[str], timeout: float = 90.0) -> None:
    """DNSBL on with one inert group, and the No-AAAA list holding ``rows``."""
    alias, hdr, url = group
    settings = {
        "pfb_dnsbl": "on",
        "pfb_noaaaa": "on",
        "pfb_noaaaa_list": h._b64_textarea(rows),
    }
    snippet = (
        f"$g = config_get_path({h._php_str(h.CFG_GLOBAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({h._php_str(h.CFG_GLOBAL)}, $g);\n"
        f"{h._dnsbl_settings_replace_php(settings)}"
        f"config_set_path({h._php_str(h.CFG_DNSBL_LISTS)}, "
        f"array({_group_php(aliasname=alias, header=hdr, url=url, logging='default')}));\n"
        "write_config('pfBlockerNG smoke: issue-5724 No-AAAA root dot');\n"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_write_noaaaa_config failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


@pytest.mark.smoke
@pytest.mark.timeout(300)  # one updatednsbl reload, then a few A/AAAA probes.
def test_noaaaa_row_with_its_root_dot_drops_the_aaaa_answer(deployed_vm: SmokeVM, client_vm: SmokeVM) -> None:
    """RED (before the fix): every listed name still resolves AAAA to the stub address.
    GREEN (after): a listed name gets no AAAA answer and keeps its A answer; an unlisted name keeps both.
    """
    plain = h.unique_domain("noaaaadot")
    marked = h.unique_domain("noaaaamark")
    wild = h.unique_domain("noaaaawild")
    unlisted = h.unique_domain("noaaaaother")
    inert_alias = "smokenoaaaainert"
    inert_feed = h.write_local_feed(deployed_vm, "smoke_noaaaa_inert.txt", f"{h.unique_domain('noaaaainert')}\n")

    try:
        _write_noaaaa_config(
            deployed_vm,
            group=(inert_alias, inert_alias, inert_feed),
            rows=[f"{plain}.", f"{marked}.\ufe00", f".{wild}."],
        )
        assert h.config_get(deployed_vm, f"{h.CFG_DNSBL_SETTINGS}/pfb_noaaaa") == "on"
        h.reload(deployed_vm, "updatednsbl")

        control = h.dns_probe_client(client_vm, unlisted, "AAAA")
        assert h.resolves_to(control, STUB_DNS_AAAA), f"premise: {unlisted} AAAA should reach the stub, got {control}"

        kept: list[str] = []
        for name in (plain, marked, wild, f"sub.{wild}"):
            aaaa = h.dns_probe_client(client_vm, name, "AAAA")
            if h.resolves_to(aaaa, STUB_DNS_AAAA):
                kept.append(f"{name}: AAAA={aaaa}")
            a = h.dns_probe_client(client_vm, name, "A")
            assert not h.is_nxdomain(a) and not h.is_vip(a), f"{name}: the A answer must stay, got {a}"
        assert not kept, "No-AAAA rows with their root dot left the AAAA answer:\n" + "\n".join(kept)
    finally:
        h.reset(deployed_vm)
