"""Issue #3515: pfB-DNS and the state of the DNS Resolver it moves, proven live.

While pfB-DNS is on, the Unbound it runs is moved onto loopback (#4303, #4672: at every regeneration, from
config.xml's Resolver with ``active_interface`` lo0, DoT dropped and a marked ``server:`` clause appended to Custom
Options; config.xml itself keeps the Resolver as the admin saved it). What the move does to a Resolver must stay right.
Each case is driven the way an operator drives it: the real apply (``pfb_trigger scope=dnsbl``), pfSense's own
regeneration of Unbound and, for the Resolver page, its own save handler (services_unbound.php over HTTP). Nothing is
faked on the box.

* Automatic EDNS size: pfSense advertises the smallest MTU of the Resolver's Network Interfaces minus 68; on lo0 that
  is 16316, where the LAN gave 1432. While pfB-DNS has the Resolver moved, pfSense's own size line carries its value
  for the interfaces pfB-DNS serves (the Resolver hook sets it, #4303), read on the wire at the stub upstream (the OPT
  UDP size of the query Unbound sends); the marked clause carries none, so the Advanced page's size and the admin's
  Custom Options keep winning.
* The Resolver page's own save never sees pfBlockerNG's clause (config.xml has none), so an admin who saves the page
  stores the Custom Options as they were, and pfB-DNS keeps blocking.

A move the Resolver's settings refuse is test_smoke_dns_proxy.py's (a ``port:`` line in Custom Options).

The module reuses the rig of ``test_smoke_dns_proxy`` (deploy, stub upstream, a DNSBL feed, a LAN client). Every test
ends with Unbound given back, pfB-DNS off and the Resolver keys it changed back.

DESELECTED from the default ``python -m pytest`` (smoke-only). Run via::

    scripts/local-smoke.sh --ref <pushed ref> --filter test_smoke_pfb_dns_resolver_state
"""

from __future__ import annotations

import base64
import contextlib
import os
import re
from collections.abc import Iterator
from typing import Self

import dns.message
import pytest

from . import helpers as h
from .conftest import STUB_DNS_A, SmokeVM, _StubDnsServer
from .test_smoke_dns_proxy import (
    MARKER,
    MARKER_END,
    Rig,
    State,
    _apply,
    _capture,
    _php_ok,
    _query,
    _serve_saved_dns,
    _set_proxy_toggle,
    _toggle_on,
    _wait_proxy_serves,
    proxy_on,  # noqa: F401 -- a fixture of the rig module, requested by name below
    rig,  # noqa: F401 -- the module's fixture
)
from .ui.credgate import admin_password_decision
from .ui.webui import WebUI, scrape_form_fields

pytestmark = [pytest.mark.smoke, pytest.mark.timeout(900)]

CFG_EDNS = "unbound/edns_buffer_size"
CFG_CUSTOM = "unbound/custom_options"
LAN_SIZE = 1432  # a 1500-byte LAN's pfSense-automatic size; the same box with lo0 as its only interface gives 16316
LOOPBACK_SIZE = 16316
RESOLVER_PAGE = "/services_unbound.php"
CLAUSE_SIZE_LINE = re.compile(r"^edns-buffer-size:\s*(\d+)\s*$", re.MULTILINE)
UNBOUND_SIZE_LINE = re.compile(r"^\s*edns-buffer-size:\s*(\d+)\s*$", re.MULTILINE)


class _UpstreamEdns:
    """Records the EDNS buffer size of every query the stub upstream receives (its own log drops the OPT record).

    dnspython moves a query's OPT record out of ``additional`` into ``message.edns`` and ``message.payload``, so the
    size is read from ``payload`` (``edns`` is -1 when the query carried no OPT record).
    """

    def __init__(self, stub: _StubDnsServer) -> None:
        self.stub = stub
        self.sizes: dict[str, int | None] = {}
        self.errors: list[str] = []

    def __enter__(self) -> Self:
        original = self.stub._build_response
        sizes = self.sizes
        errors = self.errors

        def record(data: bytes, client: str = "") -> bytes | None:
            try:
                request = dns.message.from_wire(data)
                if request.question:
                    key = request.question[0].name.to_text().lower().rstrip(".")
                    sizes[key] = request.payload if request.edns >= 0 else None
            except Exception as exc:  # noqa: BLE001 -- the recorder keeps the failure for the test, never breaks the stub
                errors.append(repr(exc))
            return original(data, client)

        self.stub._build_response = record  # type: ignore[method-assign]  # shadows the bound method on the instance
        return self

    def __exit__(self, *exc: object) -> None:
        self.stub.__dict__.pop("_build_response", None)


def _advertised_size(rig: Rig, stub: _StubDnsServer) -> int | None:
    """The EDNS buffer Unbound advertises to its upstream, read on the wire for a name nobody asked before."""

    def unbound_is_asked() -> bool:
        """While pfB-DNS uses its fallback servers, the upstream sees the query of pfB-DNS (issue #6352)."""
        body = h.core_call(rig.vm, "GetUpstreamState")["body"]
        return body is not None and body.get("fallbackActive") is False

    h.wait_until(unbound_is_asked, timeout=60.0, what="the end of pfB-DNS's fallback")
    name = h.unique_domain("edns")
    with _UpstreamEdns(stub) as seen:
        answer, raw = _query(rig.client, name)
    assert h.resolves_to(answer, STUB_DNS_A), f"the stub's answer did not come back through the Resolver: {raw}"
    assert not seen.errors, f"the recorder failed on a query: {seen.errors}"
    print(f"[3515] upstream saw {seen.sizes}", flush=True)
    return seen.sizes.get(name)


def _custom_options(vm: SmokeVM) -> str:
    present, value = h.config_get_state(vm, CFG_CUSTOM)
    return base64.b64decode(value).decode() if present and value else ""


def _put_custom_options(vm: SmokeVM, text: str) -> None:
    encoded = base64.b64encode(text.encode()).decode()
    _php_ok(
        vm,
        f"config_set_path({h._php_str(CFG_CUSTOM)}, {h._php_str(encoded)});\n"
        "write_config('pfBlockerNG smoke: Custom Options for the #3515 Resolver state smoke');",
        "Custom Options",
    )


def _clause(text: str) -> str:
    """Our marked clause, from its marker to its end marker ('' when absent)."""
    start = text.find(MARKER)
    end = text.find(MARKER_END)
    return text[start : end + len(MARKER_END)] if start != -1 and end != -1 else ""


def _unbound_conf(vm: SmokeVM) -> str:
    return vm.ssh("cat", h.UNBOUND_CONF).stdout


def _clause_size(vm: SmokeVM) -> int | None:
    """The size line of our clause in the live unbound.conf: the move exists only there (#4303)."""
    match = CLAUSE_SIZE_LINE.search(_clause(_unbound_conf(vm)))
    return int(match.group(1)) if match else None


def _unbound_conf_sizes(vm: SmokeVM) -> list[int]:
    return [int(v) for v in UNBOUND_SIZE_LINE.findall(_unbound_conf(vm))]


def _moved(rig: Rig) -> State:
    state = _capture(rig.vm)
    assert state.moved and state.service == "running", (
        f"before: Unbound does not run moved under a serving pfB-DNS: {state.service}\n{state.conf}"
    )
    return state


def _regenerate(rig: Rig) -> None:
    """What the Resolver pages' Apply Changes does: pfSense regenerates Unbound, and the Resolver hook moves it from the
    settings as they are now (#4672)."""
    _php_ok(rig.vm, "services_unbound_configure();", "regenerate Unbound")
    h.wait_unbound_ready(rig.vm)
    _wait_proxy_serves(rig)


@contextlib.contextmanager
def _unmoved_afterwards(rig: Rig) -> Iterator[None]:
    """However the test ends: pfB-DNS off and applied (Core gives Unbound back), then the Advanced size and Custom
    Options as the rig left them."""
    vm = rig.vm
    edns = h.config_get_state(vm, CFG_EDNS)
    try:
        yield
    finally:
        _set_proxy_toggle(vm, False)
        _apply(vm)
        h.config_restore_state(vm, CFG_EDNS, edns)
        original = rig.before.resolver["custom_options"]
        h.config_restore_state(vm, CFG_CUSTOM, (original is not None, original or ""))
        _php_ok(vm, "services_unbound_configure();", "regenerate Unbound")
        h.wait_unbound_ready(vm)


# --------------------------------------------------------------------------- #
# Automatic EDNS size
# --------------------------------------------------------------------------- #


def test_a_moved_resolver_advertises_the_size_it_advertised_before_the_move(rig: Rig, stub_dns: _StubDnsServer) -> None:
    """Given a LAN Resolver whose automatic size is the LAN's, When pfB-DNS moves the Unbound it runs onto lo0,
    Then the size Unbound advertises upstream is still the LAN's (not the loopback MTU's): pfSense's own size line
    carries it, and the clause carries none.
    """
    vm = rig.vm
    with _unmoved_afterwards(rig):
        _php_ok(
            vm,
            f"config_del_path({h._php_str(CFG_EDNS)});\nwrite_config('pfBlockerNG smoke: EDNS automatic');",
            "automatic size",
        )
        _set_proxy_toggle(vm, False)
        _apply(vm)
        native = _advertised_size(rig, stub_dns)
        assert native == LAN_SIZE, f"before: the native automatic size on a 1500-byte LAN is {LAN_SIZE}, got {native}"

        _toggle_on(rig)
        _moved(rig)
        moved = _advertised_size(rig, stub_dns)

        assert moved == native, (
            f"the moved Resolver advertises {moved}, native advertised {native} (loopback gives {LOOPBACK_SIZE})"
        )
        assert _clause_size(vm) is None, f"the clause carries a size line: {_clause(_unbound_conf(vm))!r}"
        assert _unbound_conf_sizes(vm)[-1] == native, (
            f"unbound.conf's last size line is not {native}: {_unbound_conf_sizes(vm)}"
        )


def test_an_explicit_size_and_an_admin_directive_keep_winning_while_moved(rig: Rig, stub_dns: _StubDnsServer) -> None:
    """Given a moved Resolver, When the Advanced page sets 1232, then the admin's Custom Options set 4096,
    Then each is what Unbound advertises, and the clause carries no size line of its own.
    """
    vm = rig.vm
    with _unmoved_afterwards(rig):
        _php_ok(
            vm,
            f"config_del_path({h._php_str(CFG_EDNS)});\nwrite_config('pfBlockerNG smoke: EDNS automatic');",
            "automatic size",
        )
        _toggle_on(rig)
        assert _unbound_conf_sizes(vm) == [LAN_SIZE], f"before: the automatic size: {_unbound_conf_sizes(vm)}"

        _php_ok(
            vm,
            f"config_set_path({h._php_str(CFG_EDNS)}, '1232');\nwrite_config('pfBlockerNG smoke: EDNS explicit 1232');",
            "explicit size",
        )
        _regenerate(rig)
        assert _clause_size(vm) is None, (
            f"an explicit size leaves the clause without a line: {_clause(_unbound_conf(vm))!r}"
        )
        assert _advertised_size(rig, stub_dns) == 1232

        _php_ok(
            vm,
            f"config_del_path({h._php_str(CFG_EDNS)});\nwrite_config('pfBlockerNG smoke: EDNS automatic');",
            "automatic size",
        )
        _put_custom_options(vm, f"server:\nedns-buffer-size: 4096\n{_custom_options(vm)}")
        _regenerate(rig)
        assert _clause_size(vm) is None, (
            f"an admin directive leaves the clause without a line: {_clause(_unbound_conf(vm))!r}"
        )
        assert _advertised_size(rig, stub_dns) == 4096


# --------------------------------------------------------------------------- #
# The Resolver page's own save
# --------------------------------------------------------------------------- #


@pytest.fixture
def gui(rig: Rig) -> WebUI:
    """A logged-in webConfigurator session against the rig's box (the credentials the UI tier uses)."""
    action, password = admin_password_decision(os.environ)
    if action == "fail":
        pytest.fail(password)
    https = (h.config_get(rig.vm, "system/webgui/protocol").strip().lower() or "http") == "https"
    client = WebUI(
        host=rig.vm.host,
        port=rig.vm.web_port,
        username=os.environ.get("SMOKE_ADMIN_USER") or "admin",
        password=password,
        scheme="https" if https else "http",
        verify=not https,
    )
    client.login()
    return client


def test_the_resolver_pages_own_save_stores_custom_options_without_our_clause_and_pfb_dns_keeps_blocking(
    rig: Rig, proxy_on: State, gui: WebUI
) -> None:
    """Given pfB-DNS serving (Unbound runs moved, config.xml as the admin saved it), When the admin opens the Resolver
    page and saves it as a browser would (every field as rendered, the textarea with CRLF line ends) then applies,
    Then the page never showed our clause, config.xml's Custom Options hold no clause of ours afterwards, and pfB-DNS
    still answers a listed name with the block (the page neither stores the move nor breaks pfB-DNS), with the Resolver
    hook named again for the next boot and Unbound on loopback again.
    """
    vm = rig.vm
    with _unmoved_afterwards(rig):
        before = _custom_options(vm)
        assert MARKER not in before, f"before: config.xml's Custom Options carry our clause:\n{before}"
        assert MARKER in proxy_on.conf, "before: Unbound does not run moved"
        page = gui.get(RESOLVER_PAGE)
        assert page.status_code == 200
        custom_options = scrape_form_fields(page.text)["custom_options"]
        assert isinstance(custom_options, str) and MARKER not in custom_options, (
            f"the page renders our clause in the Custom Options textarea:\n{custom_options}"
        )

        saved = gui.post(RESOLVER_PAGE, {"custom_options": custom_options.replace("\n", "\r\n")})
        assert saved.status_code == 200
        assert gui.post(RESOLVER_PAGE, {}, submit=("apply", "Apply Changes")).status_code == 200
        h.wait_unbound_ready(vm)

        after = _custom_options(vm)
        assert MARKER not in after, f"the page's save stored our clause:\n{after}"
        # the page's save deletes python_script, so its own regeneration runs no hook: the Outpost has the hook named
        # and Unbound moved again (#4672)
        h.wait_until(
            lambda: MARKER in _unbound_conf(vm) and h.config_get(vm, "unbound/python_script").strip() == "pfb_core",
            timeout=60.0,
            interval=1.0,
            what="the Resolver hook named and Unbound moved again after the page's save",
        )
        h.wait_until(lambda: h.is_null_ip(_query(rig.client, rig.names.blocked)[0]), timeout=120.0, interval=3.0)


def test_a_disabled_resolver_enabled_on_its_own_page_is_moved_at_once(rig: Rig, proxy_on: State, gui: WebUI) -> None:
    """Given pfB-DNS on and the DNS Resolver disabled, so that nothing answers port 53 and Core knows it, When the admin
    enables it on its own page and applies, which deletes the hook's name and tells the package nothing,
    Then within a minute, well before the Outpost's five-minute look at the settings, Unbound is on loopback, the hook
    is named and a listed name gets the block (#4672).
    """
    vm = rig.vm
    with _unmoved_afterwards(rig):
        try:
            _php_ok(
                vm,
                "config_del_path('unbound/enable');\nwrite_config('pfBlockerNG smoke: Resolver off');\n"
                "services_unbound_configure();",
                "disable the Resolver",
            )
            _serve_saved_dns(vm)
            h.wait_until(
                lambda: _query(rig.client, rig.names.blocked)[0].rcode == "UNKNOWN",  # no reply at all
                timeout=60.0,
                interval=1.0,
                what="nothing answers port 53 with the Resolver disabled",
            )

            assert gui.post(RESOLVER_PAGE, {"enable": "yes"}).status_code == 200
            assert h.config_get_state(vm, "unbound/enable")[0], "before: the page's save did not enable the Resolver"
            assert gui.post(RESOLVER_PAGE, {}, submit=("apply", "Apply Changes")).status_code == 200

            h.wait_until(
                lambda: (
                    MARKER in _unbound_conf(vm)
                    and h.config_get(vm, "unbound/python_script").strip() == "pfb_core"
                    and h.is_null_ip(_query(rig.client, rig.names.blocked)[0])
                ),
                timeout=60.0,
                interval=1.0,
                what="the enabled Resolver moved and pfB-DNS blocking",
            )
        finally:
            h.config_restore_state(vm, "unbound/enable", (True, ""))
