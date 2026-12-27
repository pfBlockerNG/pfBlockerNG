"""pfSense's own DNS Resolver page writes unbound.conf again; DNSBL stays loaded and settled.

The package counts the DNSBL module as loaded only when unbound.conf is a file of root's with one name that names the
module. The Resolver page, an Update and an installation each leave such a file.
"""

from __future__ import annotations

import os

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer
from .ui.credgate import admin_password_decision
from .ui.webui import WebUI

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

RESOLVER_PAGE = "/services_unbound.php"
STATE = (
    "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc'); pfb_global(); clearstatcache();"
    "$s = lstat('/var/unbound/unbound.conf');"
    "printf(\"uid=%d type=%o mode=%o links=%d\\n\", $s['uid'], $s['mode'] >> 12, $s['mode'] & 07777, $s['nlink']);"
    "echo 'wired=', var_export(pfb_unbound_py_module_wired(), TRUE),"
    " ' converged=', var_export(pfb_dnsbl_converged(), TRUE), \"\\n\";"
)


def _assert_settled(vm: SmokeVM, when: str, blocked: str) -> None:
    h.wait_unbound_ready(vm)
    h.wait_until(lambda: h.resolves_to(h.dns_probe(vm, blocked, "A"), h.NULL_IP4), timeout=240.0, interval=5.0)
    done = h.php_eval(vm, STATE, timeout=120.0)
    print(f"\n[resolver-page] {when}: {done.stdout}{done.stderr}", flush=True)
    assert done.returncode == 0, f"{when}: rc={done.returncode} {done.stdout} {done.stderr}"
    assert "uid=0 type=10 " in done.stdout and " links=1\n" in done.stdout, f"{when}: {done.stdout}"
    assert "wired=true converged=true" in done.stdout, f"{when}: {done.stdout}"


@pytest.fixture
def gui(smoke_vm: SmokeVM) -> WebUI:
    """A logged-in webConfigurator session against the box."""
    action, password = admin_password_decision(os.environ)
    if action == "fail":
        pytest.fail(password)
    https = (h.config_get(smoke_vm, "system/webgui/protocol").strip().lower() or "http") == "https"
    client = WebUI(
        host=smoke_vm.host,
        port=smoke_vm.web_port,
        username=os.environ.get("SMOKE_ADMIN_USER") or "admin",
        password=password,
        scheme="https" if https else "http",
        verify=not https,
    )
    client.login()
    return client


def test_a_save_on_the_resolver_page_leaves_dnsbl_loaded(
    smoke_vm: SmokeVM,
    stub_dns: _StubDnsServer,  # noqa: ARG001
    gui: WebUI,
) -> None:
    """Given DNSBL that blocks a name, When the admin saves and applies the Resolver page without a change, Then
    unbound.conf is root's plain file, the module counts as loaded, and the next scheduled check and Update keep
    it so."""
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    vm = smoke_vm
    h.deploy(vm)
    h.use_system_dns_upstream(vm)
    name = h.unique_domain("resolverpage")
    feed = h.write_local_feed(vm, "resolver_page.txt", f"{name}\n")
    h.inject(vm, h.DnsblCase(aliasname="smokepage", feed_url=feed, header="smokepage", mode=h.DnsblMode.NULL))
    h.reload(vm, "update")
    _assert_settled(vm, "after an Update", name)

    before = vm.ssh("stat -f '%i %c' /var/unbound/unbound.conf").stdout
    assert gui.get(RESOLVER_PAGE).status_code == 200
    assert gui.post(RESOLVER_PAGE, {}).status_code == 200
    assert gui.post(RESOLVER_PAGE, {}, submit=("apply", "Apply Changes")).status_code == 200
    h.wait_until(
        lambda: vm.ssh("stat -f '%i %c' /var/unbound/unbound.conf").stdout != before, timeout=120.0, interval=2.0
    )
    _assert_settled(vm, "after a save on the Resolver page", name)

    h.reload(vm, "tick")
    _assert_settled(vm, "after the scheduled check", name)
    h.reload(vm, "update")
    _assert_settled(vm, "after the next Update", name)
