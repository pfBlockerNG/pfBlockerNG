"""Tier-B flow: the Update page's ?wizard=reload link starts a run only with the wizard's token.

The setup wizard's last step ends on ``pfblockerng_update.php?wizard=reload``, which starts a
reparse of every list and prints the wizard's closing message. The wizard's last step is a
checked POST, but the GET it redirects to is not, so the page starts that run only with the
one-shot token the wizard's POST (Finish) keeps in the administrator's PHP session, and only in
that browser. The oracle is
the wizard message, which the page prints only after the dispatch.
A stand-in task named like a pfBlockerNG update holds the page's active-task guard, so the
dispatch is skipped and no real reparse runs on the box. The hermetic leg is
``tests/php/UpdateWizardReloadTokenTest.php``.
"""

from __future__ import annotations

import shlex
from contextlib import contextmanager
from typing import TYPE_CHECKING

import pytest

from .. import helpers
from .webui import WebUI, looks_like_login_page

if TYPE_CHECKING:
    from collections.abc import Iterator

pytestmark = pytest.mark.ui_e2e

UPDATE_PAGE = "/pfblockerng/pfblockerng_update.php"
WIZARD_MESSAGE = "Wizard settings have been saved."
# The apostrophe in "wizard's" may arrive HTML-encoded, so match the rest of the notice.
EXPIRED_NOTICE = "setup token expired. Use Run Now to load the lists."
CFG_ENABLE = "installedpackages/pfblockerng/config/0/enable_cb"
CFG_FAMILY = "installedpackages/pfblockerng/config/0/settings_family"
STAND_IN_PIDFILE = "/var/run/pfb_smoke_wizard_reload.pid"
WIZARD_LOG = "/var/log/pfblockerng/wizard.log"
WIZARD_LOG_BACKUP = "/root/pfb_smoke_wizard_reload.log"
WIZARD_FINISH_PATH = "/wizard.php?xml=pfblockerng_wizard.xml&stepid=4"
PFB_DNS_SAVED_CFG = "installedpackages/pfblockerngdns/config/0/pfb_dns_saved"
CONFIG_BACKUP = "/root/pfb_smoke_wizard_reload_config.xml"
DB_BACKUP = "/root/pfb_smoke_wizard_reload_db.tar"
SAVE_TIMEOUT = 300.0


@contextmanager
def _update_pass_stand_in(vm: helpers.SmokeVM) -> Iterator[None]:
    """Run a sleeping shell whose argv reads as a pfBlockerNG update, so a dispatch is skipped."""

    def _stop() -> None:
        vm.ssh("pkill", "-F", STAND_IN_PIDFILE)  # tolerated: nothing running yet/anymore
        vm.ssh("/bin/rm", "-f", STAND_IN_PIDFILE)

    _stop()
    helpers.wait_no_active_pfb_task(vm)
    start = vm.ssh(
        "/usr/sbin/daemon -f -p "
        + shlex.quote(STAND_IN_PIDFILE)
        + " /bin/sh -c 'sleep 300; :' /usr/local/www/pfblockerng/pfblockerng.php pfb_trigger"
    )
    assert start.returncode == 0, f"could not start the stand-in task: {start.stderr!r}"
    try:
        yield
    finally:
        _stop()


def _finish_wizard(webui: WebUI) -> str:
    """Post the wizard's Finish in this browser and return the query of the Update link it sends."""
    resp = webui.post(WIZARD_FINISH_PATH, {}, submit=("finish", "Finish"), timeout=SAVE_TIMEOUT, allow_redirects=False)
    assert not looks_like_login_page(resp.text), "Finish POST returned the login form (session lost)"
    location = resp.headers.get("Location", "")
    assert resp.status_code in (302, 303) and f"{UPDATE_PAGE}?" in location, (
        f"Finish did not hand over to the Update page: status {resp.status_code}, Location {location!r}"
    )
    query = location.split("?", 1)[1]
    assert query.startswith("wizard=reload&token=") and len(query) == len("wizard=reload&token=") + 32, (
        f"the Update link does not carry a 32-hex token: {query!r}"
    )
    return query


def _package_family(vm: helpers.SmokeVM) -> str:
    """The settings family of the installed package's version, or '' when the version names none."""
    result = helpers.php_eval(
        vm,
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        "echo 'FAMILY=[' . pfb_settings_family_from_version((string) pfb_pkg_ver()) . ']';",
    )
    assert result.returncode == 0 and "FAMILY=[" in result.stdout, f"could not read the family: {result.stdout!r}"
    return result.stdout.split("FAMILY=[", 1)[1].split("]", 1)[0]


def _open_reload(webui: WebUI, query: str) -> str:
    resp = webui.get(f"{UPDATE_PAGE}?{query}")
    assert not looks_like_login_page(resp.text), "the Update page returned the login form (session lost)"
    return resp.text


@pytest.fixture
def enabled_box(smoke_vm: helpers.SmokeVM) -> Iterator[helpers.SmokeVM]:
    """pfBlockerNG enabled (the dispatch needs it), the stand-in task running; config.xml, the
    package's /var/db files and wizard.log put back afterwards (Finish resets them)."""
    vm = smoke_vm
    had_log = vm.ssh("/bin/test", "-f", WIZARD_LOG).returncode == 0
    if had_log:
        assert vm.ssh("/bin/cp", "-p", WIZARD_LOG, WIZARD_LOG_BACKUP).returncode == 0
    assert vm.ssh("/bin/cp", "/conf/config.xml", CONFIG_BACKUP).returncode == 0
    tar = vm.ssh("/usr/bin/tar", "-cf", DB_BACKUP, "-C", "/var/db", "pfblockerng", timeout=SAVE_TIMEOUT)
    assert tar.returncode == 0, f"could not back up /var/db/pfblockerng: {tar.stderr!r}"
    try:
        helpers.config_set(vm, CFG_ENABLE, "on")
        # Finish refuses while a Resolver snapshot is stored; a box pfB-DNS never moved has none.
        helpers.config_set(vm, PFB_DNS_SAVED_CFG, "")
        with _update_pass_stand_in(vm):
            yield vm
    finally:
        try:
            helpers.restore_pfb_config_baseline(vm, snapshot_path=CONFIG_BACKUP)
        finally:
            vm.ssh("/bin/rm", "-rf", "/var/db/pfblockerng")
            vm.ssh("/usr/bin/tar", "-xf", DB_BACKUP, "-C", "/var/db", timeout=SAVE_TIMEOUT)
            vm.ssh("/bin/rm", "-f", DB_BACKUP, CONFIG_BACKUP)
            if had_log:
                vm.ssh("/bin/mv", WIZARD_LOG_BACKUP, WIZARD_LOG)
            else:
                vm.ssh("/bin/rm", "-f", WIZARD_LOG)


@pytest.fixture
def other_browser(deployed_vm: helpers.SmokeVM, admin_credentials: tuple[str, str], webgui_protocol: str) -> WebUI:
    """A second administrator's browser: the same account, logged in with its own session."""
    username, password = admin_credentials
    client = WebUI(
        host=deployed_vm.host,
        port=deployed_vm.web_port,
        username=username,
        password=password,
        scheme=webgui_protocol,
        verify=webgui_protocol != "https",
    )
    client.login()
    return client


def test_wizard_reload_link_without_token_starts_nothing(webui: WebUI, enabled_box: helpers.SmokeVM) -> None:
    """Given pfBlockerNG enabled and no wizard run,
    When the Update page is opened with ?wizard=reload and no token (a link without the wizard's token),
    Then the page does not dispatch the run, so the wizard message is absent, and it says the token expired.
    """
    body = _open_reload(webui, "wizard=reload")
    assert WIZARD_MESSAGE not in body, "a tokenless ?wizard=reload link dispatched the wizard run"
    assert EXPIRED_NOTICE in body, "a rejected wizard link must say the token expired"


def test_wizard_finish_link_runs_once_and_only_in_the_finishing_browser(
    webui: WebUI, other_browser: WebUI, enabled_box: helpers.SmokeVM
) -> None:
    """Given an administrator who posts the wizard's Finish,
    When the Update link it sends is opened with a wrong token, then in another administrator's
      browser, then in the finishing browser, and then there again,
    Then only the finishing browser's first open dispatches the wizard run (the message shows), with no
      expired-token notice; the replayed link shows that notice instead. The settings Finish wrote record the
      installed package's settings family, so the next upgrade keeps them (issue #4095).
    """
    family = _package_family(enabled_box) or helpers.config_get(enabled_box, CFG_FAMILY)
    query = _finish_wizard(webui)
    stored = helpers.config_get(enabled_box, CFG_FAMILY)
    assert stored == family, f"Finish must record the settings family {family!r}; config.xml has {stored!r}"

    assert WIZARD_MESSAGE not in _open_reload(webui, "wizard=reload&token=wrong"), "a wrong token started the run"
    assert WIZARD_MESSAGE not in _open_reload(other_browser, query), (
        "the link started the run without the wizard's token"
    )
    first = _open_reload(webui, query)
    assert WIZARD_MESSAGE in first, "the wizard's link did not start the run"
    assert EXPIRED_NOTICE not in first, "an accepted token must not say it expired"
    replay = _open_reload(webui, query)
    assert WIZARD_MESSAGE not in replay, "a replayed link ran it again"
    assert EXPIRED_NOTICE in replay, "a replayed link must say the token expired"
