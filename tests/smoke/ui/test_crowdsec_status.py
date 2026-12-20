"""Tier-B proof of the CrowdSec tab's Status subtab (issue #4073; docs/specs/crowdsec-integration.md, D7).

Marker ``ui_e2e``: a new page, read on the smoke VM against the bouncer pfBlockerNG Core runs (#4303) and a stub LAPI.

* Service: running, stopped (Core does not answer: no status), or each reason the bouncer does not run (pfBlockerNG
  off, CrowdSec off, no key on this node).
* LAPI: the URL (never the key), the last successful pull, the last error with its time, the request and error counts.
* Decisions: banned values per family and origin, and each table's contents from ``pfctl -T show``, 100 per page.
* Lookup: ``GET /v1/decisions?ip=`` with the bouncer key shows each matching decision; an address that is not an IP is
  refused before any request.
* Counters: dropped packets and bytes per family. Log: the system log lines tagged ``pfb_crowdsec``.

The settings are written straight into config.xml and Core is told; Core runs the bouncer against the stub, whose
decisions fill both tables, and answers its status (CrowdSecStatus), which the page shows.
"""

from __future__ import annotations

import html as htmllib
import json
import re
import subprocess
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from .. import helpers

if TYPE_CHECKING:
    from .webui import WebUI

pytestmark = pytest.mark.ui_e2e

PAGE = "/pfblockerng/pfblockerng_crowdsec_status.php"
SECTION = "installedpackages/pfblockerngcrowdsec/config/0"
MASTER = f"{helpers.CFG_GLOBAL}/enable_cb"
STUB_DIR = "/root/pfb_crowdsec_stub"
STUB_PORT = 18073

# A stub LAPI for php -S: every request is logged as "<method> <uri> <X-Api-Key>"; a wrong key is refused (403) as
# the LAPI does, with markup in the answer (the bouncer's error repeats it, which the page must escape).
# GET /v1/decisions?ip= answers the decisions in decisions.json whose value is that address (null for none, as the LAPI
# does); the stream answers all of them on startup=true and no change otherwise; usage metrics are accepted.
STUB_LAPI_ROUTER = r"""<?php
$dir = __DIR__;
$key = $_SERVER['HTTP_X_API_KEY'] ?? '';
$line = "{$_SERVER['REQUEST_METHOD']} {$_SERVER['REQUEST_URI']} {$key}\n";
file_put_contents("{$dir}/requests.log", $line, FILE_APPEND);
header('Content-Type: application/json');
if ($key !== trim((string) file_get_contents("{$dir}/key"))) {
	http_response_code(403);
	echo '{"message":"access forbidden <refused>"}';
	return;
}
$decisions = json_decode((string) file_get_contents("{$dir}/decisions.json"), TRUE);
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
parse_str((string) parse_url($_SERVER['REQUEST_URI'], PHP_URL_QUERY), $query);
if ($path === '/v1/decisions') {
	$hits = array_values(array_filter($decisions, fn (array $d): bool => $d['value'] === ($query['ip'] ?? '')));
	echo json_encode($hits === [] ? NULL : $hits);
} elseif ($path === '/v1/decisions/stream') {
	echo json_encode(['new' => ($query['startup'] ?? '') === 'true' ? $decisions : [], 'deleted' => []]);
} elseif ($path === '/v1/usage-metrics') {
	http_response_code(201);
	echo '{}';
} else {
	http_response_code(404);
	echo '{"message":"not found"}';
}
"""

KEY = f"smoke4073-{uuid.uuid4().hex}"
BANNED = "192.0.2.77"
DECISIONS = [
    {
        "id": 1,
        "origin": "crowdsec",
        "type": "ban",
        "scope": "Ip",
        "value": BANNED,
        "duration": "3h59m58s",
        "scenario": "crowdsecurity/ssh-bf",
    },
    {
        "id": 2,
        "origin": "cscli",
        "type": "ban",
        "scope": "Ip",
        "value": BANNED,
        "duration": "23h0m1s",
        "scenario": "manual 'ban' from 'smoke'",
    },
    {
        "id": 3,
        "origin": "CAPI",
        "type": "ban",
        "scope": "Range",
        "value": "198.51.100.0/24",
        "duration": "1h",
        "scenario": "crowdsecurity/http-probing",
    },
]
# Enough decisions that crowdsec_v4 holds 151 values (two pages of the table): BANNED, the range and 149 more addresses
FILLER = [
    {
        "id": 100 + n,
        "origin": "lists:firehol_level1",
        "type": "ban",
        "scope": "Ip",
        "value": f"192.0.2.{n}",
        "duration": "4h",
        "scenario": "firehol_level1",
    }
    for n in range(1, 151)
    if f"192.0.2.{n}" != BANNED
]
V6 = [
    {
        "id": 4,
        "origin": "cscli",
        "type": "ban",
        "scope": "Ip",
        "value": "2001:db8::77",
        "duration": "1h",
        "scenario": "x",
    },
    {
        "id": 5,
        "origin": "cscli",
        "type": "ban",
        "scope": "Range",
        "value": "2001:db8:1::/48",
        "duration": "1h",
        "scenario": "x",
    },
]
V4_TOTAL, V6_TOTAL = 151, 2


@dataclass(frozen=True)
class Stub:
    url: str

    def lookups(self, vm: helpers.SmokeVM) -> list[str]:
        """The page's decision lookups the stub received (the bouncer's own pulls and usage posts left out)."""
        out = vm.ssh("/bin/sh", "-c", f"cat {STUB_DIR}/requests.log 2>/dev/null || true").stdout
        return [line for line in out.splitlines() if line.startswith("GET /v1/decisions?")]


def _write(vm: helpers.SmokeVM, path: str, contents: str) -> None:
    result = subprocess.run(
        vm.ssh_argv("tee", path), input=contents, capture_output=True, text=True, timeout=60, check=False
    )
    assert result.returncode == 0, f"writing {path}: {result.stderr}"


def _sh(vm: helpers.SmokeVM, command: str) -> str:
    result = vm.ssh("/bin/sh", "-c", command)
    assert result.returncode == 0, f"{command}: rc={result.returncode} {result.stderr}"
    return result.stdout


def _stub_answers(vm: helpers.SmokeVM) -> bool:
    return vm.ssh("/bin/sh", "-c", f"/usr/local/bin/curl -s -o /dev/null http://127.0.0.1:{STUB_PORT}/").returncode == 0


@pytest.fixture
def stub(smoke_vm: helpers.SmokeVM) -> Iterator[Stub]:
    """The stub LAPI on the guest's loopback, with its own key and decisions; stopped and removed afterwards."""
    vm = smoke_vm
    _sh(vm, f"rm -rf {STUB_DIR} && mkdir -p {STUB_DIR}")
    _write(vm, f"{STUB_DIR}/router.php", STUB_LAPI_ROUTER)
    _write(vm, f"{STUB_DIR}/key", KEY)
    _write(vm, f"{STUB_DIR}/decisions.json", json.dumps(DECISIONS + FILLER + V6))
    _sh(
        vm,
        f"/usr/sbin/daemon -f -p {STUB_DIR}/pid /usr/local/bin/php -S 127.0.0.1:{STUB_PORT} {STUB_DIR}/router.php",
    )
    try:
        helpers.wait_until(lambda: _stub_answers(vm), timeout=20.0, interval=0.5, what="the stub LAPI answers")
        _sh(vm, f": > {STUB_DIR}/requests.log")
        yield Stub(f"http://127.0.0.1:{STUB_PORT}")
    finally:
        vm.ssh("/bin/sh", "-c", f"pkill -F {STUB_DIR}/pid; rm -rf {STUB_DIR}")


def _crowdsec_status(vm: helpers.SmokeVM) -> dict[str, Any] | None:
    """Core's CrowdSecStatus answer, ``{"running": bool, "status": {...} | None}``; None while Core does not answer."""
    reply = helpers.core_call(vm, "CrowdSecStatus", {})
    if reply["status"] == 0:
        return None
    assert reply["status"] == 200 and isinstance(reply["body"], dict), f"CrowdSecStatus answered {reply}"
    return dict(reply["body"])


def _status(vm: helpers.SmokeVM) -> dict[str, Any]:
    """The running bouncer's status, as Core answers it."""
    state = _crowdsec_status(vm)
    assert state is not None and state["running"] and state["status"], f"a running bouncer's status: {state}"
    return dict(state["status"])


def _table_sizes(vm: helpers.SmokeVM) -> tuple[int, int]:
    out = _sh(vm, "for t in crowdsec_v4 crowdsec_v6; do pfctl -t $t -T show 2>/dev/null | wc -l; done").split()
    return int(out[0]), int(out[1])


@pytest.fixture
def status_page(smoke_vm: helpers.SmokeVM, stub: Stub) -> Iterator[helpers.SmokeVM]:
    """pfBlockerNG on, the bouncer configured against the stub and Core told: Core runs the bouncer, whose first pull
    filled both tables (151 and 2 values) and published its status. Everything is put back afterwards."""
    vm = smoke_vm
    master = helpers.config_get_state(vm, MASTER)
    settings = {"enable": "on", "lapi_url": stub.url, "api_key": KEY, "log_level": "info", "rules_all_interfaces": "on"}
    settings |= {"rule_v4": "on", "rule_v6": "on"}
    section = (
        f"config_set_path({helpers._php_str(SECTION)}, {helpers._php_kv_array(settings)});\n"
        "write_config('pfBlockerNG smoke: CrowdSec status fixture');\necho 'OK';"
    )
    result = helpers.php_eval(vm, section)
    assert result.returncode == 0 and "OK" in result.stdout, result.stderr
    helpers.config_set(vm, MASTER, "on")
    try:
        helpers.tell_core_the_settings_changed(vm)

        def ready() -> bool:
            state = _crowdsec_status(vm)
            pulled = bool(state and state["running"] and state["status"]["last_pull"] > 0)
            return pulled and _table_sizes(vm) == (V4_TOTAL, V6_TOTAL)

        helpers.wait_until(ready, timeout=60.0, interval=1.0, what="Core's bouncer filled both tables from the stub")
        yield vm
    finally:
        helpers.php_eval(
            vm,
            f"config_del_path({helpers._php_str(SECTION)});\n"
            "write_config('pfBlockerNG smoke: remove the CrowdSec fixture');",
        )
        helpers.config_restore_state(vm, MASTER, master)
        helpers.tell_core_the_settings_changed(vm)
        helpers.wait_until(
            lambda: not (_crowdsec_status(vm) or {}).get("running"), timeout=60.0, what="Core runs no bouncer"
        )
        vm.ssh("/bin/sh", "-c", "pfctl -t crowdsec_v4 -T kill; pfctl -t crowdsec_v6 -T kill; true")


def _by_id(page: str, element_id: str) -> str:
    match = re.search(rf'<(\w+)[^>]*\bid="{re.escape(element_id)}"[^>]*>(.*?)</\1>', page, re.S)
    assert match, f'no element id="{element_id}" on the page'
    return match.group(2)


def _text(fragment: str) -> str:
    return htmllib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", fragment))).strip()


def _rows(page: str, css_class: str) -> list[list[str]]:
    rows = re.findall(rf'<tr[^>]*class="{css_class}"[^>]*>(.*?)</tr>', page, re.S)
    return [[_text(cell) for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)] for row in rows]


def _iso(ts: int) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get(webui: WebUI, query: str = "") -> str:
    response = webui.get(PAGE + query, timeout=60.0)
    assert response.status_code == 200, f"{PAGE}{query} answered HTTP {response.status_code}"
    return response.text


def test_the_status_sections_show_cores_status_and_never_the_key(webui: WebUI, status_page: helpers.SmokeVM) -> None:
    """Given Core running the bouncer, whose pulls the stub now refuses (a wrong key: the error repeats markup),
    When the page is read,
    Then it shows Core's status: Running, the LAPI URL (never the key), the last pull and the last error with their
      times, the error escaped, the request and error counts, the banned values per family and origin, the dropped
      counters, and the bouncer's system log lines."""
    vm = status_page
    _sh(vm, f"echo other-key > {STUB_DIR}/key")
    # The next pull fails: the bouncer pulls every 10 s
    helpers.wait_until(
        lambda: _status(vm)["lapi_errors"] > 0, timeout=60.0, interval=1.0, what="a pull the stub refused"
    )
    marker = f"smoke4073-{uuid.uuid4().hex}"
    # A warning: CE 2.9 and Plus keep only notice and up in the system log by default
    _sh(vm, f"/usr/bin/logger -p daemon.warning -t pfb_crowdsec 'level=warning msg={marker}'")
    # pfSense rotates the log at its size limit, so the line may already be in system.log.0: the page shows it all the
    # same (#5131). The forced rotation makes that happen on every run; the images do not compress rotated logs.
    logs = ("/var/log/system.log", "/var/log/system.log.0")
    helpers.wait_until(
        lambda: any(marker in helpers.read_log_file(vm, log) for log in logs),
        interval=0.5,
        what="syslogd wrote the marker",
    )
    # Not when pfSense has just rotated it: a second rotation would move the line on to system.log.1
    _sh(vm, f"if grep -q {marker} {logs[0]}; then /usr/sbin/newsyslog -F {logs[0]}; fi")
    assert marker not in helpers.read_log_file(vm, logs[0]), (
        "before-state: the rotation took the line out of system.log"
    )

    # The status moves with every pull: the page shows what Core answered between these two reads
    before = _status(vm)
    page = _get(webui)
    after = _status(vm)

    def between(field: str) -> bool:
        return before[field] <= int(_text(_by_id(page, f"cs-{field.replace('lapi_', '')}"))) <= after[field]

    assert KEY not in page, "the bouncer key was rendered into the page"
    assert _text(_by_id(page, "cs-service")) == "Running"
    assert _text(_by_id(page, "cs-lapi-url")) == f"http://127.0.0.1:{STUB_PORT}"
    last_pull = _by_id(page, "cs-last-pull")
    assert any(f'datetime="{_iso(s["last_pull"])}"' in last_pull for s in (before, after)), (
        f"the last successful pull, with its time: {last_pull!r}; Core answered {before['last_pull']}, "
        f"{after['last_pull']}"
    )
    last_error = _by_id(page, "cs-last-error")
    assert any(f'datetime="{_iso(s["last_error_time"])}"' in last_error for s in (before, after)), (
        f"the last error's time: {last_error!r}"
    )
    assert after["last_error"] in _text(last_error), f"the last error's text: {after['last_error']!r} in {last_error!r}"
    assert "<refused>" in after["last_error"], f"vacuity guard: the error repeats the markup: {after['last_error']!r}"
    assert "<refused>" not in last_error, "the error text is HTML-escaped"
    assert between("lapi_requests"), f"requests: {_by_id(page, 'cs-requests')!r}, Core {before} .. {after}"
    assert between("lapi_errors"), f"errors: {_by_id(page, 'cs-errors')!r}, Core {before} .. {after}"
    banned: list[list[str]] = []
    spans: list[tuple[str, str]] = []
    for family, label in (("ipv4", "IPv4"), ("ipv6", "IPv6")):
        origins = after["banned"][family]["origins"]
        spans.append((str(len(origins) + 1), label))
        rows = [[origin, str(n)] for origin, n in origins.items()] + [["Total", str(after["banned"][family]["total"])]]
        banned += [[label, *rows[0]], *rows[1:]]
    assert (after["banned"]["ipv4"]["total"], after["banned"]["ipv6"]["total"]) == (V4_TOTAL, V6_TOTAL), after
    assert _rows(page, "cs-banned") == banned, f"the banned values as Core answers them: {after['banned']}"
    family_cells = re.findall(r'<tr class="cs-banned"><td rowspan="(\d+)"[^>]*>([^<]*)</td>', page)
    assert family_cells == spans, "one Family cell spans each family's origins and Total"
    wrapped = page.count('<div class="table-responsive"><table')
    assert wrapped == 2, "the Decisions and Dropped tables scroll sideways on a phone"
    dropped = [
        [label, str(after["dropped"][family]["packets"]), str(after["dropped"][family]["bytes"])]
        for family, label in (("ipv4", "IPv4"), ("ipv6", "IPv6"))
    ]
    assert _rows(page, "cs-dropped") == dropped, f"the dropped counters as Core answers them: {after['dropped']}"
    log = _text(_by_id(page, "cs-log"))
    assert marker in log, f"the pfb_crowdsec system log line is shown: {log[-500:]!r}"


def test_each_table_is_shown_from_pfctl_100_entries_per_page(webui: WebUI, status_page: helpers.SmokeVM) -> None:
    v4_all = [line.strip() for line in _sh(status_page, "pfctl -t crowdsec_v4 -T show").splitlines() if line.strip()]
    assert len(v4_all) == 151, f"before-state: the fixture table holds 151 entries, got {len(v4_all)}"

    first = _get(webui)
    second = _get(webui, "?page_ipv4=2")

    page1 = _text(_by_id(first, "cs-table-ipv4")).split()
    page2 = _text(_by_id(second, "cs-table-ipv4")).split()
    assert page1 == v4_all[:100], "page 1 holds pfctl's first 100 entries"
    assert page2 == v4_all[100:], "page 2 holds the remaining 51"
    assert "151" in _text(_by_id(first, "cs-table-ipv4-count"))
    assert 'href="?page_ipv4=2' in first or "page_ipv4=2" in first, "page 1 links to page 2"
    assert _text(_by_id(first, "cs-table-ipv6")).split() == ["2001:db8::77", "2001:db8:1::/48"]
    assert _text(_by_id(_get(webui, "?page_ipv4=0' OR 1"), "cs-table-ipv4")).split() == v4_all[:100], (
        "a page number that is not one reads as page 1"
    )


def test_the_lookup_shows_each_decision_the_lapi_holds_for_the_address(
    webui: WebUI, status_page: helpers.SmokeVM, stub: Stub
) -> None:
    page = _get(webui, f"?lookup={BANNED}")

    assert stub.lookups(status_page) == [f"GET /v1/decisions?ip={BANNED} {KEY}"], "one LAPI request, with the key"
    assert _rows(page, "cs-decision") == [
        [BANNED, "Ip", "crowdsec", "crowdsecurity/ssh-bf", "ban", "3h59m58s"],
        [BANNED, "Ip", "cscli", "manual 'ban' from 'smoke'", "ban", "23h0m1s"],
    ]
    in_table = r"(?:(?!</table>).)*"  # within one table: never crosses a closing tag into the next
    lookup_table = rf'<div class="table-responsive"><table[^>]*>{in_table}class="cs-decision"{in_table}</table></div>'
    assert re.search(lookup_table, page, re.S), "the lookup table scrolls sideways on a phone"
    assert KEY not in page

    page = _get(webui, "?lookup=203.0.113.9")
    assert _rows(page, "cs-decision") == [], "an address with no decision lists none"
    assert "No decision" in _text(_by_id(page, "cs-lookup-result"))


@pytest.mark.parametrize("hostile", ["192.0.2.300", "192.0.2.0/24", "example.com", "192.0.2.1&scope=range", ""])
def test_a_lookup_that_is_not_an_ip_is_refused_before_any_request(
    webui: WebUI, status_page: helpers.SmokeVM, stub: Stub, hostile: str
) -> None:
    page = _get(webui, "?lookup=" + re.sub(r"[&=/ ]", lambda m: f"%{ord(m.group(0)):02X}", hostile))

    assert stub.lookups(status_page) == [], "no request reaches the LAPI"
    assert _rows(page, "cs-decision") == []
    if hostile:
        assert "not an IP address" in _text(_by_id(page, "cs-lookup-error"))


def test_a_refused_key_is_reported_without_showing_it(webui: WebUI, status_page: helpers.SmokeVM, stub: Stub) -> None:
    _sh(status_page, f"echo other-key > {STUB_DIR}/key")

    page = _get(webui, f"?lookup={BANNED}")

    assert len(stub.lookups(status_page)) == 1, "the request was sent"
    assert "403" in _text(_by_id(page, "cs-lookup-error"))
    assert KEY not in page


def test_a_core_that_does_not_answer_shows_the_bouncer_stopped_with_no_status(
    webui: WebUI, status_page: helpers.SmokeVM
) -> None:
    """Given the bouncer that should run, in a Core that runs it,
    When Core's service is stopped,
    Then the page says Stopped, that there is no status because Core runs no bouncer or does not answer, and shows no
    banned values or counters."""
    vm = status_page
    assert _text(_by_id(_get(webui), "cs-service")) == "Running", "before-state: Core runs the bouncer"

    _sh(vm, f"{helpers.PFB_CORE_RC} stop")
    try:
        assert _crowdsec_status(vm) is None, "vacuity guard: Core does not answer"
        page = _get(webui)
    finally:
        _sh(vm, f"{helpers.PFB_CORE_RC} start")
        helpers.wait_core_api(vm)

    assert _text(_by_id(page, "cs-service")) == "Stopped", "should run, but Core answers no status"
    assert "No status: the bouncer is not running" in _text(_by_id(page, "cs-status-missing"))
    assert _rows(page, "cs-banned") == [] and _rows(page, "cs-dropped") == []


@pytest.mark.parametrize(
    ("reason", "path", "value", "expected"),
    [
        ("pfBlockerNG off", MASTER, "", "pfBlockerNG is disabled"),
        ("CrowdSec off", f"{SECTION}/enable", "", "CrowdSec is disabled"),
        ("no key", f"{SECTION}/api_key", "", "no bouncer API key is stored on this node"),
    ],
)
def test_each_reason_the_bouncer_does_not_run(
    webui: WebUI, status_page: helpers.SmokeVM, reason: str, path: str, value: str, expected: str
) -> None:
    assert _text(_by_id(_get(webui), "cs-service")) == "Running", "before-state: the bouncer runs, as it should"

    helpers.config_set(status_page, path, value)
    service = _text(_by_id(_get(webui), "cs-service"))

    assert service == f"Not running: {expected}", f"{reason}: {service!r}"
