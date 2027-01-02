"""The rc.packages install-hook MUST succeed (info.xml <name> regression guard).

Closes a false-pass: ``test_repo_install.py`` only checks files-landed / ``%R`` /
deps, never whether ``rc.packages`` (``install_package_xml``) actually SUCCEEDED.
A regression had templated ``info.xml <name>`` to the FULL ``${PORTNAME}``
(``pfSense-pkg-pfBlockerNG-devel``), but pfSense looks it up by the
``pfSense-pkg-``-PREFIX-STRIPPED name (``get_package_id``) — so the full name made
the hook ABORT ("The pfBlockerNG-devel package is not installed. Installation
aborted."), leaving the menu/config UNregistered while DNSBL (wired from the
on-disk python module) still worked. Netgate ships the SHORT ``<name>``; the fix
(``${PORTNAME:S/pfSense-pkg-//}``) restores it. This test ships the branch
``.pkg`` to the guest, installs it, and asserts the hook ran the FULL pfBlockerNG
install with NO abort.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from . import helpers
from .conftest import SmokeVM
from .ui.credgate import admin_password_decision
from .ui.webui import WebUI

pytestmark = pytest.mark.repo

_ABORT_PHRASES = ("is not installed", "Installation aborted", "Failed to install package")
_SUCCESS_PHRASES = ("Executing custom_php_install_command", "Menu items")

_REMOTE_PKG = "/tmp/pfb-hook-verify.pkg"

# One self-contained script over STDIN (ssh_argv is unquoted — never `sh -c "A; B"`).
# The .pkg is scp'd to a fixed path first; derive its registered NAME from the file so
# the clean-slate delete + the final cleanup target the right package regardless of
# channel (-devel / -nightly / stable).
_HOOK_SH = r"""
set -u
P=/tmp/pfb-hook-verify.pkg
echo "PKG=$P"
NAME=$(pkg query -F "$P" %n 2>/dev/null)
echo "NAME=$NAME"
# Clean slate so the rc.packages POST-INSTALL hook runs FRESH (ignore errors).
env ASSUME_ALWAYS_YES=yes pkg delete -y "$NAME" >/dev/null 2>&1 || true
sleep 2
echo "=== pkg add (runs rc.packages POST-INSTALL) ==="
env ASSUME_ALWAYS_YES=yes pkg add "$P" 2>&1
echo "rc=$?"
# Fresh-install IP suppression must not be planted as empty (schedule-seeded
# General used to trip the General->IP copy and persist suppression off).
php -r '
require_once "config.inc";
$v = config_get_path("installedpackages/pfblockerngipsettings/config/0/suppression", "__ABSENT__");
echo "SUPPRESSION=" . (is_scalar($v) ? (string)$v : "__NONSCALAR__") . "\n";
require_once "/usr/local/pkg/pfblockerng/pfblockerng.inc";
echo "WIZARD_HAS_OPERATOR_SETTINGS=" . (pfb_wizard_settings_stored() ? "yes" : "no") . "\n";
$skip = config_get_path("installedpackages/pfblockerng/pfb_wizard_skip");
echo "WIZARD_SKIP_SET=" . ($skip === "on" ? "yes" : "no") . "\n";
'
"""

_RESYNC_SH = r"""
set -u
NAME=$(pkg query -F /tmp/pfb-hook-verify.pkg %n 2>/dev/null)
# issue #4064: what a pfSense upgrade leaves when it skips our install step is the previous version's registration and
# service scripts. The resync pfSense runs at boot must bring both up to the installed version.
RC=/usr/local/etc/rc.d/pfb_core.sh
echo "# previous version" > "$RC"
SHORT=${NAME#pfSense-pkg-}
cat > /tmp/pfb-rerun.php <<'EOF'
<?php
require_once "config.inc";
require_once "pkg-utils.inc";
$entry = "installedpackages/package/" . get_package_id($argv[1]);
if ($argv[2] === "skip") {
	config_set_path("{$entry}/version", "previous");
	config_set_path("{$entry}/pfb_settings_version", "previous");
	write_config("smoke: an install step that pfSense skipped", false);
} elseif ($argv[2] === "resync") {
	sync_package($argv[1]);
} else {
	$now = array_unique([config_get_path("{$entry}/version"), config_get_path("{$entry}/pfb_settings_version")]);
	$installed = [read_package_config($argv[1])["version"]];
	echo "RERUN_VERSION=" . ($now === $installed ? "installed" : implode(",", $now)) . "\n";
}
EOF
php -f /tmp/pfb-rerun.php "$SHORT" skip
# A resync leaves the step to a later one while a feed pass runs, and the pkg add above has asked for an Update.
for _ in $(seq 30); do
	php -f /tmp/pfb-rerun.php "$SHORT" resync
	php -f /tmp/pfb-rerun.php "$SHORT" show | grep -q '=installed$' && break
	sleep 5
done
php -f /tmp/pfb-rerun.php "$SHORT" show
if [ -x "$RC" ] && grep -q pfb-outpost "$RC"; then echo "RERUN_RC=installed"; else echo "RERUN_RC=previous"; fi
"""


def _scp_to_guest(vm: SmokeVM, local: Path, remote: str, *, timeout: float = 120.0) -> None:
    """Copy a local file to the guest via ``scp`` (mirrors test_repo_install)."""
    argv = [
        "scp",
        "-i",
        vm.ssh_key_path,
        "-P",
        str(vm.ssh_port),
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "BatchMode=yes",
        str(local),
        f"{vm.ssh_target}:{remote}",
    ]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"scp {local} -> {remote} failed: rc={result.returncode} {result.stderr!r}")


@pytest.mark.timeout(600)
def test_install_hook_succeeds(smoke_vm: SmokeVM) -> None:
    """The branch install runs the full pfBlockerNG setup hook (no abort).

    Scenario: a fresh install of the branch .pkg.
      Given the short-name info.xml fix (ports + the builder :S modifier),
      When ``pkg add`` of the branch .pkg runs rc.packages POST-INSTALL,
      Then the hook SUCCEEDS — it runs custom_php_install_command + registers the
        menu (NO "is not installed"/"Installation aborted"/"Failed to install").
    """
    pkg = os.environ.get("SMOKE_PKG")
    if not pkg or not Path(pkg).is_file():
        pytest.skip("SMOKE_PKG not set / not a file — no built .pkg to install")
    assert pkg  # for the type-checker: pytest.skip above is NoReturn
    vm = smoke_vm
    _scp_to_guest(vm, Path(pkg), _REMOTE_PKG)

    try:
        r = subprocess.run(
            vm.ssh_argv("/bin/sh"),
            input=_HOOK_SH,
            capture_output=True,
            text=True,
            timeout=540,
            check=False,
        )
        out = r.stdout
        subprocess.run(
            vm.ssh_argv("/usr/bin/tee", "/var/log/pfb_install_hook_verify.txt"),
            input=out,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        print("\n\n##### ADR-18 INSTALL-HOOK VERIFY #####\n" + out + "\n#####\n")

        assert "NAME=pfSense-pkg-pfBlockerNG" in out, f"branch .pkg not queryable on the VM:\n{out}"
        aborted = [p for p in _ABORT_PHRASES if p in out]
        assert not aborted, (
            f"rc.packages install hook ABORTED ({aborted}) — the full-name info.xml regression "
            f"is NOT fixed (get_package_id looks up the prefix-stripped name):\n{out}"
        )
        ran = [p for p in _SUCCESS_PHRASES if p in out]
        assert ran, f"the install hook did not run the full pfBlockerNG setup:\n{out}"
        supp_lines = [line for line in out.splitlines() if line.startswith("SUPPRESSION=")]
        assert supp_lines, f"fresh-install suppression probe missing:\n{out}"
        supp = supp_lines[-1].split("=", 1)[1]
        # Absence (__ABSENT__) is the intended pass: the General->IP copy did not
        # fire. The registry may later write the registered default ('on'); an
        # empty string is the planted-blank bug.
        assert supp != "", (
            f"fresh install planted ip/suppression as empty (General->IP copy fired on schedule-seeded General):\n{out}"
        )

        action, credential = admin_password_decision(os.environ)
        if action == "fail":
            pytest.fail(credential)
        scheme = helpers.config_get(vm, "system/webgui/protocol").strip().lower() or "http"
        client = WebUI(
            host=vm.host,
            port=vm.web_port,
            username=os.environ.get("SMOKE_ADMIN_USER") or "admin",
            password=credential,
            scheme=scheme,
            verify=scheme != "https",
        )
        client.login()
        general = "/pfblockerng/pfblockerng_general.php"
        response = client.get(general, allow_redirects=False)
        assert response.status_code in (302, 303), (
            f"fresh General returned HTTP {response.status_code}; installer wizard state "
            f"{[line for line in out.splitlines() if line.startswith('WIZARD_')]}"
        )
        assert "/wizard.php?xml=pfblockerng_wizard.xml" in response.headers.get("Location", "")

        schedule = "installedpackages/pfblockerng/config/0/pfb_schedule_hour"
        old_hour = helpers.config_get(vm, schedule)
        new_hour = "4" if old_hour != "4" else "5"
        response = client.post(f"{general}?wizard=skip", {"pfb_schedule_hour": new_hour}, timeout=90.0)
        assert response.status_code == 200
        assert helpers.config_get(vm, schedule) == new_hour, "the schedule-only save did not persist"
        assert client.get(general, allow_redirects=False).status_code == 200, "the wizard reopened after Save"

        resync = subprocess.run(
            vm.ssh_argv("/bin/sh"), input=_RESYNC_SH, capture_output=True, text=True, timeout=220, check=False
        ).stdout
        print("\n##### ADR-18 RESYNC VERIFY #####\n" + resync + "\n#####\n")
        assert "RERUN_VERSION=installed" in resync, f"the resync did not run a skipped install step:\n{resync}"
        assert "RERUN_RC=installed" in resync, f"a skipped install step left the previous service script:\n{resync}"
    finally:
        name = vm.ssh("pkg", "query", "-F", _REMOTE_PKG, "%n").stdout.strip()
        if name.startswith("pfSense-pkg-pfBlockerNG"):
            vm.ssh("env", "ASSUME_ALWAYS_YES=yes", "pkg", "delete", "-y", name, timeout=90.0)
