"""Tier B (``ui_e2e``): on DNS General one form and one Save button save both parts together (issue #3856).

DNS General is one form (button ``save``, "Save DNS settings") holding the pfB-DNS settings and the DNS General ones
(reply logging, Resolver addresses). One post, as the page's whole-form scrape sends it, saves every changed field in
one write, and a post with an invalid field in either part changes neither part. The oracle is the effective config.xml
read back over SSH, never the HTTP body: the keys that change and the description of the last write_config().
"""

from __future__ import annotations

import contextlib
import json
import re
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import NO_INPUT_ERRORS
from .test_category_edit import _mk_alias, _rm_alias
from .test_dnsbl_follows_pfb_dns import DNSBL_PAGE, PFB_DNS_SIBLINGS, _errors_text
from .test_render_smoke import _read_config_paths, _write_config_paths

if TYPE_CHECKING:
    from collections.abc import Iterator

    from ..conftest import SmokeVM
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

DNS_GENERAL_PAGE = "/pfblockerng/pfblockerng_dns_general.php"
SAVE_TIMEOUT = 300.0
LAST_WRITE = "revision/description"

PFB_DNS_ENABLE = helpers.dns_config_path("pfb_dns")
PFB_DNS_DOT_PORT = helpers.dns_config_path("pfb_dns_dot_port")
REPLY_LOGGING = f"{helpers.CFG_DNSBL_SETTINGS}/pfb_py_reply"
# The pfB-DNS form's stored settings: valid (every interface list Localhost, every transport off), enable Off.
PFB_DNS_SEED = {
    **{helpers.dns_config_path(key): value for key, value in PFB_DNS_SIBLINGS.items()},
    PFB_DNS_ENABLE: "",
}
# The DNS General form's stored settings: reply logging On, Resolver addresses and VIP-only Off (its save adds no VIP).
GENERAL_SEED = {
    REPLY_LOGGING: "on",
    **{
        f"{helpers.CFG_GLOBAL}/{key}": value
        for key, value in {
            "pfb_dns_listen_vip": "",
            "pfb_dns_listen_vip_only": "",
            "pfb_dns_listen_vip4": "",
            "pfb_dns_listen_vip6": "",
            "pfb_dns_listen_interface": "lo0",
        }.items()
    },
}


def _stored(vm: SmokeVM, paths: list[str]) -> dict[str, str]:
    """The stored value of each path, an absent one as the empty string, in one round trip."""
    items = ", ".join(
        f"{helpers._php_str(path)} => (string) config_get_path({helpers._php_str(path)}, '')" for path in paths
    )
    return json.loads(helpers._php_read_scalar(vm, "", f"json_encode(array({items}))"))


@contextlib.contextmanager
def _both_parts_seeded(vm: SmokeVM) -> Iterator[None]:
    """Store both parts' settings directly (the before-state must not depend on the saves under test); restore after."""
    seeds = {**PFB_DNS_SEED, **GENERAL_SEED}
    priors = _read_config_paths(vm, list(seeds))
    try:
        _write_config_paths(vm, seeds)
        assert _stored(vm, list(seeds)) == seeds, "the seed of both forms did not take"
        yield
    finally:
        _write_config_paths(vm, priors)


def test_one_post_with_a_changed_pfb_dns_field_and_a_changed_reply_logging_saves_both(
    webui: WebUI, smoke_vm: SmokeVM
) -> None:
    """Given both parts stored, When one post carries a changed pfB-DNS enable and DoT port beside a changed reply
    logging, Then all three keys are written and the last write is the one "save DNS settings" write.
    """
    vm = smoke_vm
    with _both_parts_seeded(vm):
        cert = helpers.dns_config_path("pfb_dns_sslcertref")
        before = _stored(vm, [*PFB_DNS_SEED, *GENERAL_SEED])
        assert (before[PFB_DNS_ENABLE], before[PFB_DNS_DOT_PORT], before[REPLY_LOGGING], before[cert]) == (
            "",
            "853",
            "on",
            "",
        ), f"before-state: expected pfB-DNS Off, DoT port 853, reply logging On and no certificate, got {before}"

        # The whole-form scrape itself must keep the certificate "": the select's first option is None.
        saved = webui.post(
            DNS_GENERAL_PAGE,
            {"pfb_dns": "on", "pfb_dns_dot_port": "8853", "pfb_py_reply": ""},
            timeout=SAVE_TIMEOUT,
        )

        assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
        after = _stored(vm, list(before))
        changed = {path: (before[path], after[path]) for path in before if before[path] != after[path]}
        assert changed == {
            PFB_DNS_ENABLE: ("", "on"),
            PFB_DNS_DOT_PORT: ("853", "8853"),
            REPLY_LOGGING: ("on", ""),
        }, f"expected the pfB-DNS enable, the DoT port and the reply logging to change, got {changed}"
        last = _stored(vm, [LAST_WRITE])[LAST_WRITE]
        assert "save DNS settings" in last, f"expected the one save's write to be the last, got {last!r}"


def test_the_zero_trust_mode_and_interfaces_are_saved_and_shown_again(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """Issues #5744, #6100: the protected interfaces are on DNS > General, Baseline's Mode and exempt alias on DNSBL.

    Given pfB-ZTA off, When Monitor is saved without an interface, Then the save is refused and changes nothing; When
    the LAN is saved first, Then both are stored, and each page shows its own again.
    """
    vm = smoke_vm
    mode, interfaces = helpers.dns_config_path("pfb_zta_mode"), helpers.dns_config_path("pfb_zta_interfaces")
    exempt = helpers.dns_config_path("pfb_zta_exempt")
    priors = _read_config_paths(vm, [mode, interfaces, exempt])

    def dnsbl(posted: dict[str, str]) -> str:
        return _errors_text(webui.post(DNSBL_PAGE, posted, timeout=SAVE_TIMEOUT).text)

    def section(page: str, title: str) -> str:
        return webui.get(page).text.split(title, 1)[1]

    def opened(page: str) -> bool:
        body = re.search(r'id="dnsbl_zta_panel-body" class="([^"]*)"', page)
        assert body, "the page has no Zero Trust section"
        return "in" in body[1].split()

    _mk_alias(vm, "smoke5744", "network", "198.51.100.0/24")
    try:
        with _both_parts_seeded(vm):
            _write_config_paths(vm, {mode: "off", interfaces: ""})
            refused = dnsbl({"pfb_zta_mode": "monitor"})
            assert "Zero Trust: select Protected interfaces in DNS > General first" in refused, refused
            assert _stored(vm, [mode, interfaces]) == {mode: "off", interfaces: ""}, "a refused save changed config.xml"

            saved = webui.post(DNS_GENERAL_PAGE, {"pfb_zta_interfaces[]": "lan"}, timeout=SAVE_TIMEOUT)
            assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
            assert dnsbl({"pfb_zta_mode": "monitor"}) == NO_INPUT_ERRORS
            assert _stored(vm, [mode, interfaces]) == {mode: "monitor", interfaces: "lan"}
            shown = section(DNS_GENERAL_PAGE, "Zero Trust (pfB-ZTA)")
            assert re.search(r'<option value="lan" selected', shown), "the LAN is not shown as selected"
            assert 'value="wan"' not in shown.split("Advanced Settings", 1)[0], "the WAN is offered for protection"
            shown = section(DNSBL_PAGE, "Baseline Zero Trust (pfB-ZTA)")
            assert re.search(r'<option value="monitor" selected', shown), "Monitor is not shown as selected"
            assert opened(webui.get(DNSBL_PAGE).text), "the section with the status is closed while the Mode is on"

            # Enforce is stored too, and the page says what became of its rules, here with pfB-DNS off. Turned off, it
            # says nothing
            assert dnsbl({"pfb_zta_mode": "enforce"}) == NO_INPUT_ERRORS
            assert _stored(vm, [mode, interfaces]) == {mode: "enforce", interfaces: "lan"}
            helpers.wait_until(
                lambda: 'id="pfb_zta_status">Not active' in webui.get(DNSBL_PAGE).text,
                timeout=60,
                interval=2,
                what="the page does not say that Enforce is not active",
            )
            assert dnsbl({"pfb_zta_mode": "off"}) == NO_INPUT_ERRORS
            page = webui.get(DNSBL_PAGE).text
            assert "pfb_zta_status" not in page, "a status with pfB-ZTA off"
            assert not opened(page), "the section is open with pfB-ZTA off"
            _write_config_paths(vm, {mode: "monitor"})

            # an interface that is disabled now is still offered, so that another save does not end its protection
            _write_config_paths(vm, {interfaces: "lan,opt99"})
            shown = section(DNS_GENERAL_PAGE, "Zero Trust (pfB-ZTA)")
            assert re.search(r'<option value="opt99" selected', shown), "the disabled interface is not on offer"
            kept = webui.post(DNS_GENERAL_PAGE, {}, timeout=SAVE_TIMEOUT)
            assert _errors_text(kept.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(kept.text)}"
            assert _stored(vm, [interfaces]) == {interfaces: "lan,opt99"}

            # the alias of exempt destinations is stored, shown again, and refused when the page does not offer it
            assert dnsbl({"pfb_zta_exempt": "smoke5744"}) == NO_INPUT_ERRORS
            assert _stored(vm, [exempt]) == {exempt: "smoke5744"}
            shown = section(DNSBL_PAGE, "Baseline Zero Trust (pfB-ZTA)")
            assert re.search(r'<option value="smoke5744" selected', shown), "the alias is not shown as selected"
            unknown = dnsbl({"pfb_zta_exempt": "no_such_alias"})
            assert "Zero Trust: select an alias from the list" in unknown, unknown
            assert _stored(vm, [exempt]) == {exempt: "smoke5744"}, "a refused save changed config.xml"
    finally:
        _write_config_paths(vm, priors)
        _rm_alias(vm, "smoke5744")


def _pending_marker(vm: SmokeVM) -> object:
    """The pending-changes marker's bytes (False when there is none): every pending mark writes a fresh token."""
    return json.loads(
        helpers._php_read_scalar(vm, "", "json_encode(@file_get_contents('/usr/local/etc/pfb_pending_changes'))")
    )


def test_a_saved_dns_general_change_takes_effect_with_no_update_left_pending(webui: WebUI, smoke_vm: SmokeVM) -> None:
    """Given both parts stored, When one post changes the reply logging, Then the save is written and leaves the
    pending-changes marker as it was: how pfB-DNS logs takes effect when saved, not at an Update (issues #4798, #6100).
    """
    vm = smoke_vm
    with _both_parts_seeded(vm):
        marker = _pending_marker(vm)
        before = _stored(vm, [REPLY_LOGGING])
        assert before == {REPLY_LOGGING: "on"}, f"before-state: expected reply logging On, got {before}"

        saved = webui.post(DNS_GENERAL_PAGE, {"pfb_py_reply": ""}, timeout=SAVE_TIMEOUT)

        assert _errors_text(saved.text) == NO_INPUT_ERRORS, f"the save was refused: {_errors_text(saved.text)}"
        assert _stored(vm, [REPLY_LOGGING]) == {REPLY_LOGGING: ""}, "the save did not write the reply logging"
        after = _pending_marker(vm)
        assert after == marker, f"the save marked an Update pending: marker {marker!r} became {after!r}"


@pytest.mark.parametrize(
    ("invalid", "valid_change"),
    [
        pytest.param(
            {"pfb_dns_dot_port": "70000"}, {"pfb_py_reply": ""}, id="invalid_pfb_dns_dot_port_beside_reply_logging"
        ),
        pytest.param(
            {"pfb_dns_listen_interface": "nosuchif"},
            {"pfb_dns": "on", "pfb_dns_dot_port": "8853"},
            id="invalid_listen_interface_beside_pfb_dns_fields",
        ),
    ],
)
def test_one_post_with_an_invalid_field_in_either_part_changes_neither_part(
    webui: WebUI, smoke_vm: SmokeVM, invalid: dict[str, str], valid_change: dict[str, str]
) -> None:
    """Given both parts stored, When one post carries an invalid field in one part beside changed fields in the other,
    Then the page answers with the input errors and no key of either part changes.
    """
    vm = smoke_vm
    with _both_parts_seeded(vm):
        before = _stored(vm, [*PFB_DNS_SEED, *GENERAL_SEED])
        assert (before[PFB_DNS_ENABLE], before[PFB_DNS_DOT_PORT], before[REPLY_LOGGING]) == ("", "853", "on"), (
            f"before-state: expected pfB-DNS Off, DoT port 853 and reply logging On, got {before}"
        )

        refused = webui.post(DNS_GENERAL_PAGE, {**invalid, **valid_change}, timeout=SAVE_TIMEOUT)

        assert _errors_text(refused.text) != NO_INPUT_ERRORS, f"the page accepted the invalid post {invalid}"
        after = _stored(vm, list(before))
        changed = {path: (before[path], after[path]) for path in before if before[path] != after[path]}
        assert changed == {}, f"expected no key of either part to change, got {changed}"
