"""Rendered comma-domain actions and malformed CSV totals stay intact."""

from __future__ import annotations

import csv
import io
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .render_oracle import PhpErrorLogGuard, evaluate_render
from .test_alerts_render_verify import _backup_seeded_files, _restore_seeded_files
from .test_browser_stats import _open

if TYPE_CHECKING:
    from playwright.sync_api import Page

    from .webui import WebUI


@contextmanager
def _stats_log(vm: helpers.SmokeVM, log: str, preference: str, contents: str) -> Iterator[None]:
    path = helpers.pfb_log_path(log)
    key = f"installedpackages/pfblockerngglobal/{preference}"
    prior = helpers.config_get_state(vm, key)
    dnsbl_key = "installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl"
    dnsbl_prior = helpers.config_get_state(vm, dnsbl_key) if log == "dnsbl.log" else None
    backups = _backup_seeded_files(vm, (path,))
    try:
        helpers.config_set(vm, key, "")
        if dnsbl_prior is not None:
            helpers.config_set(vm, dnsbl_key, "on")
        seeded = subprocess.run(
            vm.ssh_argv("tee", path), input=contents, text=True, capture_output=True, timeout=30, check=False
        )
        assert seeded.returncode == 0, seeded.stderr
        yield
    finally:
        try:
            try:
                helpers.config_restore_state(vm, key, prior)
            finally:
                if dnsbl_prior is not None:
                    helpers.config_restore_state(vm, dnsbl_key, dnsbl_prior)
        finally:
            errors = _restore_seeded_files(vm, backups)
            assert not errors, errors


def _csv(row: list[str]) -> str:
    stream = io.StringIO()
    csv.writer(stream, lineterminator="\n").writerow(row)
    return stream.getvalue()


def _stats_data(webui: WebUI, view: str) -> dict:
    response = webui.get(f"/pfblockerng/pfblockerng_alerts.php?view={view}&stats_data=1")
    assert response.status_code == 200
    assert "application/json" in response.headers.get("content-type", ""), "Stats data returned HTML"
    assert "no-store" in response.headers.get("cache-control", "")
    return response.json()


def _show_stats_panel(page: Page, stat: str) -> None:
    page.locator(f"#Alert_Stats_{stat}").scroll_into_view_if_needed()
    body = page.locator(f"#Alert_Stats_{stat}_panel-body")
    if not body.is_visible():
        page.locator(f"#Alert_Stats_A_{stat}").click()
    pytest.importorskip("playwright.sync_api").expect(body.locator("tbody")).to_be_attached()


@pytest.mark.ui_browser
def test_dns_stats_comma_domain_cells_and_actions(browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM) -> None:
    domain = "a,b.test"
    row = ["DNSBL", "2030-01-15 09:00:00", domain, "192.0.2.1", "Python", "TLD", "Group", domain, "Feed", "+", "A"]
    with _stats_log(smoke_vm, "dnsbl.log", "pfbdnsblstat", _csv(row)):
        _open(browser_page, webui, "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat")
        for category in ("dnsbldomain", "dnsblevald"):
            _show_stats_panel(browser_page, category)
            cells = browser_page.locator(f"#Alert_Stats_{category} tbody tr").first.locator("td")
            assert cells.last.inner_text() == domain
            assert cells.nth(2).inner_text() == "TLD"
            assert (cells.first.locator("button").get_attribute("value") or "").startswith(r"^a,b\.test$|")
            assert cells.first.locator("a").get_attribute("href") == (
                "/pfblockerng/pfblockerng_threats.php?domain=a%2Cb.test"
            )


@pytest.mark.ui_browser
def test_reply_stats_comma_domain_source_filter_round_trip(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    domain = "a,b.test"
    source = "192.0.2.1"
    row = ["DNS-reply", "2030-01-15 09:00:00", "cache", "A", "A", "300", domain, source, "192.0.2.53", "US"]
    with _stats_log(smoke_vm, "dns_reply.log", "pfbdnsblreplystat", _csv(row)):
        _open(browser_page, webui, "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_reply_stat")
        _show_stats_panel(browser_page, "replysrcipd")
        button = browser_page.locator("#Alert_Stats_replysrcipd tbody button").first
        assert button.get_attribute("value") == r"^a,b\.test$,^192\.0\.2\.1$"
        with browser_page.expect_navigation(wait_until="domcontentloaded"):
            button.click()
        assert browser_page.locator('[name="filterlogentries_replydomain"]').input_value() == r"^a,b\.test$"
        assert browser_page.locator('[name="filterlogentries_replysrcip"]').input_value() == r"^192\.0\.2\.1$"


@pytest.mark.ui_render
@pytest.mark.parametrize("lines", [1, 2])
def test_dns_stats_unterminated_csv_total(webui: WebUI, smoke_vm: helpers.SmokeVM, lines: int) -> None:
    contents = 'DNS-reply,2030-01-15 09:00:00,"unterminated' + "\n" * lines
    with _stats_log(smoke_vm, "dns_reply.log", "pfbdnsblreplystat", contents):
        path = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_reply_stat"
        response = webui.get(path)
        result = evaluate_render(path, response.status_code, response.text, ("DNS Reply Stats",))
        assert result.ok, result.detail
        assert _stats_data(webui, "dnsbl_reply_stat")["total"] == lines


@pytest.mark.ui_render
@pytest.mark.parametrize(
    ("limit", "notice"),
    [
        ("max", "Displaying the [ 10002 ] most frequent of [ 10003 ] entries."),
        ("1000", "Displaying [ 1000 ] entries."),
    ],
)
def test_reply_stats_cut_table_shows_its_distinct_count(
    webui: WebUI, smoke_vm: helpers.SmokeVM, limit: str, notice: str
) -> None:
    """A Reply Stats table cut to its 10002 kept values still shows how many names the log held.

    Scenario:
      Given 10003 distinct names in dns_reply.log and "Max table entries" set to the parametrized limit.
      When  GET the DNS Reply Stats page and its stats data.
      Then  the page renders clean, the domain panel's label shows 10003, its pie's Other slice holds the names the
            pie does not name, and the panel says what it lists.
    """
    names = 10003
    contents = "".join(
        _csv(
            [
                "DNS-reply",
                "2030-01-15 09:00:00",
                "NXDOMAIN",
                "A",
                "A",
                "0",
                f"n{i:05d}.test",
                "192.0.2.1",
                "192.0.2.53",
                "US",
            ]
        )
        for i in range(names)
    )
    key = "installedpackages/pfblockerngglobal/pfbmaxtable"
    prior = helpers.config_get_state(smoke_vm, key)
    try:
        helpers.config_set(smoke_vm, key, limit)
        with _stats_log(smoke_vm, "dns_reply.log", "pfbdnsblreplystat", contents):
            guard = PhpErrorLogGuard(smoke_vm)
            guard.snapshot()
            path = "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_reply_stat"
            response = webui.get(path)
            result = evaluate_render(path, response.status_code, response.text, ("DNS Reply Stats",))
            assert result.ok, result.detail

            payload = _stats_data(webui, "dnsbl_reply_stat")
            assert payload["total"] == names
            panel = next(panel for panel in payload["panels"] if panel["id"] == "replydomain")
            assert f"Found [ {names} ] Reply Domain(s)" in panel["html"]
            assert notice in panel["html"]
            assert panel["pie"]["content"][-1] == {"label": "Other", "value": names - 9, "color": "#6ada6a"}
            guard.assert_no_growth()
    finally:
        helpers.config_restore_state(smoke_vm, key, prior)


@pytest.mark.ui_browser
def test_stats_agent_filter_preserves_the_selected_value(
    browser_page: Page, webui: WebUI, smoke_vm: helpers.SmokeVM
) -> None:
    """The Stats button filters by the counted agent and shows it in the Alerts form."""
    first = "smk-agent-selected.example"
    second = "smk-agent-other.example"
    contents = "".join(
        _csv(["DNSBL", "2030-01-15 09:00:00", domain, "192.0.2.1", agent, "DNSBL", "Group", domain, "Feed", "+", "A"])
        for domain, agent in ((first, "app|device|curl|4"), (second, "app|device|Curl|4"))
    )
    with _stats_log(smoke_vm, "dnsbl.log", "pfbdnsblstat", contents):
        _open(browser_page, webui, "/pfblockerng/pfblockerng_alerts.php?view=dnsbl_stat")
        _show_stats_panel(browser_page, "dnsblagent")
        button = browser_page.locator('#Alert_Stats_dnsblagent tbody button[value="^curl$"]')
        with browser_page.expect_navigation(wait_until="domcontentloaded"):
            button.click()
        assert browser_page.locator('[name="filterlogentries_dnsblagent"]').input_value() == "^curl$"
        assert browser_page.locator("tr").filter(has_text=first).count() > 0
        assert browser_page.locator("tr").filter(has_text=second).count() == 0
