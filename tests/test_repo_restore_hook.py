"""The restore script that brings a box back onto its own pfBlockerNG catalogue (issue #4586).

pfSense 26.10's pkgbase migration force-reinstalls every package from Netgate's repository,
which replaces our ``pfSense-pkg-pfBlockerNG`` with Netgate's build of the same name and
deletes every file our package owned, the boot hook included. The package-owned hook
``pfblockerng_repo_generate.sh`` therefore writes a second rc.d script that no package
owns, ``pfblockerng_repo_restore.sh``: a copy of itself that, run by ``rc.start_packages``
at boot, regenerates the channel conf for the box's current catalogue and then, in the
background and at most once per boot, reinstalls our build from that catalogue when the
installed package came from another repository or was built for another catalogue.

Every scenario stages a box in a temporary directory and drives the real hook with
``sh``; a recording ``pkg`` double stands in for pkg(8) and keeps the installed package's
repository in a state file, so a reinstall is visible to the hook's own re-read.
"""

from __future__ import annotations

import os
import shutil
import signal
import stat
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from tests.repo_hook import HOOK, write_hook

_ROOT = Path(__file__).resolve().parent.parent
_PKG = "pfSense-pkg-pfBlockerNG"
_BASE = "http://pkg.pfblockerng.com"
_TIMEOUT = shutil.which("timeout")
# A watchdog that only salvages a stuck run; no scenario relies on it elapsing.
_WATCHDOG = 120

# The pkg double. It logs every call, answers the queries the restore makes, and keeps the
# installed package's repository in a state file so a reinstall changes what %R reports.
_PKG_DOUBLE = r"""#!/bin/sh
printf '%s\n' "$*" >> "${STUB_LOG}"
# A successful pkg still writes warnings, for example after an OS upgrade.
if [ -n "${STUB_WARN:-}" ]; then
    printf '%s\n' "pkg: warning: repository ABI differs after an OS upgrade" >&2
fi
case "$1" in
    query)
        [ "$3" = "pfSense-pkg-pfBlockerNG" ] || exit 1
        case "$2" in
            %R)
                if [ -f "${STUB_DIR}/query_fail" ]; then
                    printf '%s\n' "${STUB_QUERY_ERR:-pkg: query failed}" >&2
                    exit 1
                fi
                if [ -n "${STUB_QUERY_RC:-}" ]; then
                    printf '%s\n' "${STUB_QUERY_ERR:-pkg: query failed}" >&2
                    exit "${STUB_QUERY_RC}"
                fi
                [ -s "${STUB_DIR}/installed_repo" ] || exit 1
                cat "${STUB_DIR}/installed_repo"
                ;;
            '%At %Av')
                [ -s "${STUB_DIR}/installed_repo" ] || exit 1
                if [ -n "${STUB_ANNOTATION_RC:-}" ]; then
                    if [ -z "${STUB_ANNOTATION_SILENT:-}" ]; then
                        printf '%s\n' "${STUB_ANNOTATION_ERR:-pkg: annotation query failed}" >&2
                    fi
                    exit "${STUB_ANNOTATION_RC}"
                fi
                [ ! -f "${STUB_DIR}/annotations" ] || cat "${STUB_DIR}/annotations"
                ;;
            *) exit 1 ;;
        esac
        ;;
    update)
        # What the conf says while pkg refreshes the catalogue.
        grep -h 'url:' "${STUB_REPOS}"/*.conf >> "${STUB_DIR}/update_urls" 2>/dev/null
        if [ -n "${STUB_GATE:-}" ]; then
            echo entered > "${STUB_GATE}.in"
            read -r _ < "${STUB_GATE}"
        fi
        exit "${STUB_UPDATE_RC:-0}"
        ;;
    rquery)
        _repo=""
        _prev=""
        for _a in "$@"; do
            if [ "${_prev}" = "-r" ]; then
                _repo="${_a}"
            fi
            _prev="${_a}"
        done
        if [ -n "${STUB_RQUERY_EMPTY:-}" ] && [ "${_repo}" = "${STUB_RQUERY_EMPTY}" ]; then
            exit 1
        fi
        if [ -n "${STUB_RQUERY_FAIL:-}" ] && [ "${_repo}" = "${STUB_RQUERY_FAIL}" ]; then
            printf '%s\n' "${STUB_RQUERY_ERR:-pkg: cannot query the remote catalogue}" >&2
            exit 1
        fi
        if [ -n "${STUB_RQUERY_RC:-}" ]; then
            printf '%s\n' "${STUB_RQUERY_ERR:-pkg: rquery failed}" >&2
            exit "${STUB_RQUERY_RC}"
        fi
        [ ! -f "${STUB_DIR}/offered" ] || cat "${STUB_DIR}/offered"
        ;;
    version)
        if [ -n "${STUB_VERSION_OUT+x}" ]; then
            printf '%s\n' "${STUB_VERSION_OUT}"
            exit "${STUB_VERSION_RC:-0}"
        fi
        if [ -n "${STUB_VERSION_RC:-}" ]; then
            printf '%s\n' "${STUB_VERSION_ERR:-pkg: version comparison failed}" >&2
            exit "${STUB_VERSION_RC}"
        fi
        if [ "$3" = "$4" ]; then
            echo '='
        elif [ "$(printf '%s\n%s\n' "$3" "$4" | sort -V | head -n 1)" = "$3" ]; then
            echo '<'
        else
            echo '>'
        fi
        ;;
    install)
        [ -z "${STUB_INSTALL_ERR:-}" ] || printf '%s\n' "${STUB_INSTALL_ERR}" >&2
        [ -z "${STUB_INSTALL_OUT:-}" ] || printf '%s\n' "${STUB_INSTALL_OUT}"
        # A service of the package keeps the descriptors it was started with.
        if [ -n "${STUB_SERVICE:-}" ]; then
            sleep 100 &
            echo "$!" > "${STUB_SERVICE}"
        fi
        [ "${STUB_INSTALL_RC:-0}" -eq 0 ] || exit "${STUB_INSTALL_RC}"
        printf '%s\n' "${STUB_INSTALLS_FROM}" > "${STUB_DIR}/installed_repo"
        true > "${STUB_DIR}/annotations"
        [ -z "${STUB_DONE:-}" ] || echo done > "${STUB_DONE}"
        ;;
esac
exit 0
"""


@dataclass
class Box:
    """A staged pfSense box: its version files, repo confs, rc.d directory and pkg double."""

    root: Path
    env: dict[str, str] = field(default_factory=dict)

    @property
    def hook(self) -> Path:
        return self.root / "hook" / "pfblockerng_repo_generate.sh"

    @property
    def timeout(self) -> Path:
        return self.root / "pkg" / "timeout"

    @property
    def marker(self) -> Path:
        return self.root / "run" / "pfblockerng_repo_restore.boot"

    @property
    def restore(self) -> Path:
        return self.root / "rc.d" / "pfblockerng_repo_restore.sh"

    @property
    def log(self) -> Path:
        return self.root / "restore.log"

    def conf(self, channel: str) -> Path:
        return self.root / "repos" / f"pfblockerng-{channel}.conf"

    def subscribe(self, channel: str, catalog: str) -> None:
        self.conf(channel).write_text(f'pfblockerng-{channel}: {{\n  url: "{_BASE}/{channel}/{catalog}",\n}}\n')

    def install(self, repo: str, route: str | None = None) -> None:
        (self.root / "pkg" / "installed_repo").write_text(repo + "\n")
        if route is not None:
            record = '{"channel":"x","route":"' + route + '","schema":1}'
            (self.root / "pkg" / "annotations").write_text(f"FreeBSD_version 1600000\npfb_build_record {record}\n")

    def offer(self, *versions: str) -> None:
        (self.root / "pkg" / "offered").write_text("".join(f"{v}\n" for v in versions))

    def installed_repo(self) -> str:
        path = self.root / "pkg" / "installed_repo"
        return path.read_text().strip() if path.exists() else ""

    def pkg_calls(self) -> list[str]:
        path = self.root / "pkg" / "calls.log"
        return path.read_text().splitlines() if path.exists() else []

    def mutations(self) -> list[str]:
        return [call for call in self.pkg_calls() if call.split(" ", 1)[0] in {"update", "install"}]

    def run(self, script: Path, verb: str, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {**self.env, **extra}
        return subprocess.run(
            ["sh", str(script), verb], env=env, capture_output=True, text=True, check=False, timeout=_WATCHDOG
        )


@pytest.fixture
def box(tmp_path: Path) -> Box:
    """A Plus box freshly upgraded to 26.10, with no conf, no restore script and nothing installed."""
    assert _TIMEOUT is not None, "timeout(1) is required to run the restore hook"
    root = tmp_path / "box"
    for sub in ("repos", "rc.d", "pkg", "run"):
        (root / sub).mkdir(parents=True)
    (root / "product_label").write_text("Netgate pfSense Plus\n")
    (root / "version").write_text("26.10-RELEASE\n")
    double = root / "pkg" / "pkg"
    double.write_text(_PKG_DOUBLE)
    double.chmod(0o755)
    env = {key: value for key, value in os.environ.items() if not key.startswith(("PFB_", "STUB_"))}
    env.update(
        PFB_STABLE_CONF=str(root / "repos" / "pfblockerng-stable.conf"),
        PFB_TESTING_CONF=str(root / "repos" / "pfblockerng-testing.conf"),
        PFB_EDGE_CONF=str(root / "repos" / "pfblockerng-edge.conf"),
        PFB_NIGHTLY_CONF=str(root / "repos" / "pfblockerng-nightly.conf"),
        PFB_PRODUCT_LABEL=str(root / "product_label"),
        PFB_VERSION_FILE=str(root / "version"),
        PFB_FINGERPRINT_DIR=str(root / "fingerprints" / "pfblockerng"),
        PFB_RESTORE_HOOK=str(root / "rc.d" / "pfblockerng_repo_restore.sh"),
        PFB_REPAIR_WAIT="1",
        STUB_LOG=str(root / "pkg" / "calls.log"),
        STUB_DIR=str(root / "pkg"),
        STUB_REPOS=str(root / "repos"),
    )
    box = Box(root, env)
    box.timeout.symlink_to(_TIMEOUT)
    write_hook(
        box.hook,
        root / "pkg" / "uname",
        {
            "/usr/local/sbin/pkg": double,
            "/usr/bin/timeout": box.timeout,
            "/var/run/pfblockerng_repo_restore.boot": box.marker,
            "/var/log/pfblockerng_repo_restore.log": box.log,
        },
    )
    return box


@pytest.fixture
def restore(box: Box) -> Path:
    """The restore script as the package's install step leaves it: written by the owned hook."""
    proc = box.run(box.hook, "onestart")
    assert proc.returncode == 0, proc.stderr
    assert box.restore.is_file(), f"the owned hook wrote no restore script:\n{proc.stderr}"
    return box.restore


def _url(box: Box, channel: str) -> str:
    for line in box.conf(channel).read_text().splitlines():
        if line.strip().startswith("url:"):
            return line.split('"')[1]
    raise AssertionError(f"no url in {box.conf(channel)}:\n{box.conf(channel).read_text()}")


# ── The owned hook keeps the restore script current ───────────────────────────


def test_the_install_step_leaves_a_restore_script_no_package_owns(box: Box) -> None:
    """Running the owned hook, as the package's install step and install.sh do, writes the
    restore script beside it: an executable copy of the hook that survives the package."""
    box.subscribe("stable", "plus-26.07")
    assert not box.restore.exists()

    proc = box.run(box.hook, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert box.restore.read_bytes() == box.hook.read_bytes(), "the restore script must be the hook's own copy"
    assert box.restore.stat().st_mode & stat.S_IXUSR, "rc.start_packages runs only an executable script"
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10", "the install step still regenerates the conf"
    assert box.pkg_calls() == [], "the install step must never call pkg: it runs inside a pkg transaction"


def test_a_directory_at_the_restore_script_name_is_left_alone(box: Box) -> None:
    """A directory where the restore script should be must stay empty. The run warns and
    still exits 0, so boot is not failed (issue #4613)."""
    box.restore.mkdir()

    proc = box.run(box.hook, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert "could not write the restore script" in proc.stderr, proc.stderr
    assert box.restore.is_dir()
    assert list(box.restore.iterdir()) == []


def test_each_run_of_the_owned_hook_refreshes_the_restore_script(box: Box) -> None:
    """A later package version can change the restore logic: the owned hook rewrites it."""
    box.restore.write_text("#!/bin/sh\n# restore logic of an older package\nexit 0\n")
    assert box.restore.read_bytes() != box.hook.read_bytes()

    proc = box.run(box.hook, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert box.restore.read_bytes() == box.hook.read_bytes()


def test_an_identical_restore_copy_that_cannot_run_is_made_executable(box: Box) -> None:
    """rc.start_packages starts only an executable script. A copy whose bytes already
    match the hook, but which cannot be run, is made executable (issue #4613)."""
    box.restore.write_bytes(box.hook.read_bytes())
    box.restore.chmod(0o644)

    proc = box.run(box.hook, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert box.restore.read_bytes() == box.hook.read_bytes()
    assert box.restore.stat().st_mode & stat.S_IXUSR, proc.stderr


def test_at_boot_the_owned_hook_leaves_the_conf_to_the_restore_script(box: Box, restore: Path) -> None:
    """rc.start_packages starts both scripts at once; only the restore script may rewrite the
    conf, so two writers never race on it."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")

    proc = box.run(box.hook, "start")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/plus-26.07"
    assert box.pkg_calls() == []


def test_at_boot_the_owned_hook_runs_a_restore_script_it_just_created(box: Box) -> None:
    """rc.start_packages lists the scripts before it starts them, so a restore script the owned
    hook creates at boot would miss that boot; the owned hook runs it instead."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    assert not box.restore.exists()

    proc = box.run(box.hook, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert box.restore.read_bytes() == box.hook.read_bytes()
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert box.installed_repo() == "pfblockerng-stable"


def test_at_boot_the_owned_hook_regenerates_the_conf_when_no_restore_script_can_run(box: Box) -> None:
    """Without a restore copy nothing else would move the conf this boot, so the owned hook
    falls back to regenerating it itself, as it did before the copy existed."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    unwritable = box.root / "no-such-dir" / "pfblockerng_repo_restore.sh"

    proc = box.run(box.hook, "start", PFB_RESTORE_HOOK=str(unwritable))

    assert proc.returncode == 0, proc.stderr
    assert not unwritable.exists()
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert box.pkg_calls() == [], "the owned hook never repairs: only the restore copy does"


# ── The restore script at boot ────────────────────────────────────────────────


@pytest.mark.parametrize("channel", ["stable", "testing", "edge"])
def test_a_package_netgate_replaced_is_reinstalled_from_the_box_catalogue(
    box: Box, restore: Path, channel: str
) -> None:
    """Scenario: the pkgbase migration replaced our package with Netgate's.
    Given a 26.10 box whose conf still names plus-26.07 and whose package came from pfSense,
    When the restore script runs at boot,
    Then the conf names pfsense-26.10 first, and our build is reinstalled from that catalogue."""
    box.subscribe(channel, "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    assert box.installed_repo() == "pfSense"

    proc = box.run(restore, "start", STUB_INSTALLS_FROM=f"pfblockerng-{channel}")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, channel) == f"{_BASE}/{channel}/pfsense-26.10"
    assert box.mutations() == [
        f"update -r pfblockerng-{channel}",
        f"update -r pfblockerng-{channel}-arch",
        f"install -y -f {_PKG}-3.3.12",
    ]
    update_urls = (box.root / "pkg" / "update_urls").read_text()
    assert f"{_BASE}/{channel}/pfsense-26.10" in update_urls and "plus-26.07" not in update_urls, update_urls
    assert f"rquery -r pfblockerng-{channel} %v {_PKG}" in box.pkg_calls()
    assert f"rquery -r pfblockerng-{channel}-arch %v {_PKG}" in box.pkg_calls()
    assert box.installed_repo() == f"pfblockerng-{channel}"
    log = box.log.read_text()
    assert "installed from pfSense" in log, log
    assert f"restored {_PKG}-3.3.12 from pfblockerng-{channel}" in log, log


def test_the_restore_takes_its_tools_and_files_from_itself(box: Box, restore: Path, tmp_path: Path) -> None:
    """Scenario (#6237): the shell that starts the script has variables with the names of its tools and files.
    Given variables that name another pkg, timeout, boot marker, log and architecture,
    When the restore script runs,
    Then it runs as without them, and nothing they name is used."""
    used = tmp_path / "used"
    other = tmp_path / "other"
    other.write_text(f'#!/bin/sh\necho "$*" >> "{used}"\n')
    other.chmod(0o755)
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        PFB_PKG_BIN=str(other),
        PFB_TIMEOUT_BIN=str(other),
        PFB_REPAIR_MARKER=str(tmp_path / "marker"),
        PFB_REPAIR_LOG=str(tmp_path / "log"),
        PFB_MACHINE="aarch64",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    assert [path.name for path in (used, tmp_path / "marker", tmp_path / "log") if path.exists()] == []
    assert "/amd64" in box.conf("stable").read_text()
    assert box.installed_repo() == "pfblockerng-stable"
    assert box.marker.exists()
    assert "restored" in box.log.read_text()


def test_the_restore_log_survives_the_reinstall_it_triggers() -> None:
    """The reinstall uninstalls the package it replaces, and pfBlockerNG's uninstall step
    deletes /var/log/pfblockerng unless its settings are kept: on a 26.07 -> 26.10 upgrade
    that took every line the restore had logged before the install with it. The restore
    therefore logs outside the package's log folder."""
    line = next(ln for ln in HOOK.read_text().splitlines() if ln.startswith("PFB_REPAIR_LOG="))
    log = Path(line.split("=", 1)[1])

    assert log.parent == Path("/var/log"), log


def test_a_build_for_another_catalogue_is_reinstalled(box: Box, restore: Path) -> None:
    """Our own repository, but a build the 26.07 catalogue served: its record's route is not
    this box's catalogue, so it is replaced with the 26.10 catalogue's build."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfblockerng-stable", route="stable/plus-26.07")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == [
        "update -r pfblockerng-stable",
        "update -r pfblockerng-stable-arch",
        f"install -y -f {_PKG}-3.3.12",
    ]
    assert "route stable/plus-26.07" in box.log.read_text()


@pytest.mark.parametrize("repo", ["pfblockerng-stable", "pfblockerng-stable-arch"])
@pytest.mark.parametrize("route", ["stable/pfsense-26.10", None], ids=["matching-route", "no-build-record"])
def test_a_build_from_the_box_catalogue_is_left_alone(box: Box, restore: Path, route: str | None, repo: str) -> None:
    """Either of the channel's two catalogues, the general one and the architecture's
    (issue #4836), is the box's own."""
    box.subscribe("stable", "plus-26.07")
    box.install(repo, route=route)

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []
    assert "nothing to restore" in box.log.read_text()


def test_a_machine_without_its_own_catalogue_restores_from_the_general_one(box: Box, restore: Path) -> None:
    """Its conf lists no architecture repository, and pkg refuses a name it does not know."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", TEST_MACHINE="armv7", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == ["update -r pfblockerng-stable", f"install -y -f {_PKG}-3.3.12"]
    assert f"rquery -r pfblockerng-stable %v {_PKG}" in box.pkg_calls()


@pytest.mark.parametrize("channel", ["testing", "edge"])
def test_a_slower_channel_build_this_catalogue_serves_is_left_alone(box: Box, restore: Path, channel: str) -> None:
    """A Stable release is copied unchanged into the Testing and Edge catalogues (issue #2251),
    so its record names the stable route; only the catalogue segment must match the box."""
    box.subscribe(channel, "plus-26.07")
    box.install(f"pfblockerng-{channel}", route="stable/pfsense-26.10")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == [], "a build of this box's own catalogue must never be reinstalled"


def test_a_nightly_package_netgate_replaced_is_reinstalled_from_the_box_catalogues(box: Box, restore: Path) -> None:
    """Scenario (the issue's box): a Nightly subscriber on nightly/plus-26.07/amd64 upgraded to
    26.10 with Netgate's package. The conf moves to the 26.10 catalogues, and our build is
    reinstalled from the one for the box's architecture, where Nightly's packages are."""
    box.subscribe("nightly", "plus-26.07/amd64")
    box.install("pfSense")
    box.offer("26.12.11.1")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-nightly-arch")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "nightly") == f"{_BASE}/nightly/pfsense-26.10"
    assert box.mutations() == [
        "update -r pfblockerng-nightly",
        "update -r pfblockerng-nightly-arch",
        f"install -y -f {_PKG}-26.12.11.1",
    ]
    assert box.installed_repo() == "pfblockerng-nightly-arch"
    assert f"restored {_PKG}-26.12.11.1 from pfblockerng-nightly-arch" in box.log.read_text()


def test_a_nightly_build_from_the_box_catalogue_is_left_alone(box: Box, restore: Path) -> None:
    """A Nightly build's route names no architecture (nightly/pfsense-26.10) while the
    catalogue does (pfsense-26.10/amd64): it is this box's build and stays."""
    box.subscribe("nightly", "pfsense-26.10/amd64")
    box.install("pfblockerng-nightly", route="nightly/pfsense-26.10")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []


def test_a_nightly_build_shared_with_another_catalogue_is_left_alone(box: Box, restore: Path) -> None:
    """Nightly builds once per runtime tuple and serves that build to every catalogue sharing
    it, so its build record can name another catalogue (nightly/ce-2.9 on a 26.10 box).
    Reinstalling would bring back the same record: only the repository decides on Nightly."""
    box.subscribe("nightly", "pfsense-26.10/amd64")
    box.install("pfblockerng-nightly", route="nightly/ce-2.9")
    box.offer("26.12.11.1")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-nightly")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []


def test_no_installed_package_means_nothing_to_restore(box: Box, restore: Path) -> None:
    """Removing pfBlockerNG leaves the restore script and the conf behind; it must not bring
    the package back."""
    box.subscribe("stable", "plus-26.07")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []


def test_a_build_installed_with_pkg_add_is_left_alone(box: Box, restore: Path) -> None:
    """pkg reports `unknown-repository` for a package added from a file, such as a branch
    build under test. That is not another repository's build, so it stays."""
    box.subscribe("stable", "plus-26.07")
    box.install("unknown-repository")
    box.offer("3.3.12")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []
    assert box.installed_repo() == "unknown-repository"


def test_the_reinstall_runs_without_a_timeout(box: Box, restore: Path, tmp_path: Path) -> None:
    """The install's post-install step starts pfBlockerNG's daemons. FreeBSD's timeout(1)
    reaps and finally kills every descendant, so the install runs bare, like install.sh's;
    only the catalogue update is bounded."""
    record = tmp_path / "timeout.log"
    box.timeout.unlink()
    box.timeout.write_text(f'#!/bin/sh\nprintf \'%s\\n\' "$*" >> "{record}"\nexec "{_TIMEOUT}" "$@"\n')
    box.timeout.chmod(0o755)
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert f"install -y -f {_PKG}-3.3.12" in box.mutations()
    timed = record.read_text().splitlines()
    assert any(" update -r pfblockerng-stable" in line for line in timed), timed
    assert not any(" install " in line for line in timed), timed


def test_at_boot_the_owned_hook_runs_a_restore_script_that_cannot_run_itself(box: Box, restore: Path) -> None:
    """rc.start_packages executes each script directly, so a copy that lost its executable
    bit fails at boot; the owned hook runs it instead of leaving the box unrestored."""
    restore.chmod(0o644)
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(box.hook, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert box.installed_repo() == "pfblockerng-stable"


def test_the_newest_build_the_catalogue_offers_is_installed(box: Box, restore: Path) -> None:
    """Catalogue order is not version order (issue #2393)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.9", "3.3.12", "3.3.10")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations()[-1] == f"install -y -f {_PKG}-3.3.12"


def test_the_check_runs_once_per_boot(box: Box, restore: Path) -> None:
    """rc.start_packages also runs on later package restarts; only the first run of a boot
    checks, so a later run never reinstalls."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    first = box.run(restore, "start", STUB_INSTALLS_FROM="pfSense")
    assert first.returncode == 0, first.stderr
    assert len(box.mutations()) == 3

    again = box.run(restore, "start", STUB_INSTALLS_FROM="pfSense")
    assert again.returncode == 0, again.stderr
    assert len(box.mutations()) == 3, "a second run in the same boot must not check again"

    # pfSense empties /var/run at every boot, which takes the marker with it.
    (box.root / "run" / "pfblockerng_repo_restore.boot").unlink()
    next_boot = box.run(restore, "start", STUB_INSTALLS_FROM="pfSense")
    assert next_boot.returncode == 0, next_boot.stderr
    assert len(box.mutations()) == 6, "the next boot checks again"


def test_a_failed_update_is_logged_and_installs_nothing(box: Box, restore: Path) -> None:
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_UPDATE_RC="3")

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == ["update -r pfblockerng-stable"]
    assert box.installed_repo() == "pfSense"
    assert "update -r pfblockerng-stable failed" in box.log.read_text()


def test_an_install_that_leaves_another_repository_is_reported(box: Box, restore: Path) -> None:
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfSense")

    assert proc.returncode == 0, proc.stderr
    assert "still reports repository pfSense" in box.log.read_text()


def test_install_time_runs_never_touch_pkg(box: Box, restore: Path) -> None:
    """onestart is how the install step and install.sh run the scripts, inside or ahead of a
    pkg transaction: it regenerates the conf and nothing else."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")

    proc = box.run(restore, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert box.pkg_calls() == []


def test_without_a_channel_conf_the_restore_script_is_inert(box: Box, restore: Path) -> None:
    """With our repository gone, the copy is all that is left of the package: it must
    regenerate nothing, restore nothing and write nothing, the trust store included."""
    box.install("pfSense")
    shutil.rmtree(box.root / "fingerprints")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.pkg_calls() == []
    assert not (box.root / "fingerprints").exists(), "the copy outlives the package: it must write no trust store"
    assert not box.log.exists()
    assert not (box.root / "run" / "pfblockerng_repo_restore.boot").exists()


def test_two_channel_confs_are_ambiguous_and_nothing_is_reinstalled(box: Box, restore: Path) -> None:
    box.subscribe("stable", "plus-26.07")
    box.subscribe("testing", "plus-26.07")
    box.install("pfSense")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.pkg_calls() == []


def test_a_conf_the_hook_did_not_write_is_never_restored_from(box: Box, restore: Path) -> None:
    """The restore installs only from a catalogue it just resolved for this box."""
    box.conf("stable").write_text('pfblockerng-stable: {\n  url: "https://mirror.example/pkgs",\n}\n')
    box.install("pfSense")

    proc = box.run(restore, "start")

    assert proc.returncode == 0, proc.stderr
    assert box.pkg_calls() == []


def _fifo(action: Callable[[], str]) -> str:
    """Run one blocking FIFO operation under the salvage watchdog."""
    result: list[str] = []
    worker = threading.Thread(target=lambda: result.append(action()), daemon=True)
    worker.start()
    worker.join(_WATCHDOG)
    assert result, "STUCK/ENVIRONMENT: the FIFO peer never arrived"
    return result[0]


def test_the_restore_runs_in_the_background_and_never_holds_up_boot(box: Box, restore: Path) -> None:
    """Scenario: pkg is slow to reach the catalogue.
    Given a restore that is due and a pkg update that blocks until released,
    When the restore script runs at boot without waiting for its repair,
    Then it exits 0 while the update is still blocked, and the repair finishes afterwards."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    gate = box.root / "pkg" / "gate"
    done = box.root / "pkg" / "done"
    for fifo in (gate, Path(f"{gate}.in"), done):
        os.mkfifo(fifo)
    env = {k: v for k, v in box.env.items() if k != "PFB_REPAIR_WAIT"}
    env.update(STUB_GATE=str(gate), STUB_DONE=str(done), STUB_INSTALLS_FROM="pfblockerng-stable")

    proc = subprocess.run(
        ["sh", str(restore), "start"], env=env, capture_output=True, text=True, check=False, timeout=_WATCHDOG
    )

    assert proc.returncode == 0, proc.stderr
    updates = ["update -r pfblockerng-stable", "update -r pfblockerng-stable-arch"]
    for entered in (updates[:1], updates):
        assert _fifo(Path(f"{gate}.in").read_text) == "entered\n"
        assert box.mutations() == entered, "the update must still be blocked"
        _fifo(lambda: str(gate.write_text("go\n")))
    assert _fifo(done.read_text) == "done\n"
    assert box.mutations() == [*updates, f"install -y -f {_PKG}-3.3.12"]


# ── A released package hook beside the restore script ─────────────────────────

# The boot hook the Stable 3.3.17 and Edge 4.0.0.b8 packages ship, from before the
# restore existed. install.sh leaves the restore script beside it on those boxes.
_RELEASED_HOOK = _ROOT / "tests" / "fixtures" / "pfblockerng_repo_generate_v3.3.17.sh"
_BOOTS = 200


def test_an_older_package_hook_and_the_restore_script_never_tear_the_conf(box: Box, restore: Path) -> None:
    """Scenario: a box whose package ships the pre-restore hook got the restore script from install.sh.
    Given both scripts rewrite the channel conf at boot, and rc.start_packages starts them together,
    When they run concurrently, boot after boot,
    Then the conf is always one writer's whole conf, and the restore script's own rewrite never fails."""
    older = box.root / "rc.d" / "pfblockerng_repo_generate.sh"
    shutil.copy(_RELEASED_HOOK, older)
    box.install("pfblockerng-stable")
    whole: set[str] = set()
    for script in (older, restore):
        box.subscribe("stable", "plus-26.07")
        proc = box.run(script, "start")
        assert proc.returncode == 0, proc.stderr
        whole.add(box.conf("stable").read_text())
    marker = box.marker

    for boot in range(_BOOTS):
        box.subscribe("stable", "plus-26.07")
        marker.unlink(missing_ok=True)
        procs = [
            subprocess.Popen(
                ["sh", str(script), "start"], env=box.env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
            )
            for script in (older, restore)
        ]
        errors = [proc.communicate(timeout=_WATCHDOG)[1] for proc in procs]

        assert [proc.returncode for proc in procs] == [0, 0], errors
        conf = box.conf("stable").read_text()
        assert conf in whole, f"boot {boot}: the conf was torn:\n{conf}"
        assert "could not rewrite" not in errors[1], f"boot {boot}: the restore script lost its rewrite:\n{errors[1]}"
        assert f"INFO: regenerated {box.conf('stable')}" in errors[1], (
            f"boot {boot}: the restore script never rewrote the conf"
        )


@pytest.mark.parametrize(("umask", "mode"), [(0o022, 0o644), (0o077, 0o600)])
def test_the_regenerated_conf_takes_the_mode_the_umask_gives_a_new_file(
    box: Box, restore: Path, umask: int, mode: int
) -> None:
    """The hook always published a freshly created file, so the conf's mode followed the umask;
    staging in a private mktemp file (#4586) must neither widen nor narrow that."""
    box.subscribe("stable", "plus-26.07")

    proc = subprocess.run(
        ["sh", "-c", f'umask {umask:03o}; exec sh "$0" onestart', str(restore)],
        env=box.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=_WATCHDOG,
    )

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert stat.S_IMODE(box.conf("stable").stat().st_mode) == mode


def test_noclobber_never_stops_the_staged_rewrite(box: Box, restore: Path) -> None:
    """mktemp creates the stage before the hook writes into it, so that write must override
    set -C, which a local rc.conf.d fragment for the service can turn on."""
    box.subscribe("stable", "plus-26.07")

    proc = subprocess.run(
        ["sh", "-C", str(restore), "onestart"],
        env=box.env,
        capture_output=True,
        text=True,
        check=False,
        timeout=_WATCHDOG,
    )

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10", proc.stderr


@pytest.mark.parametrize("tool", ["mktemp", "chmod", "mv"])
def test_a_rewrite_that_cannot_be_staged_leaves_the_conf_and_restores_nothing(
    box: Box, restore: Path, tool: str
) -> None:
    """Whichever step of the staged rewrite fails, the live conf keeps its bytes, no staged file
    is left beside it, and the restore never reinstalls from a catalogue it did not publish."""
    box.subscribe("stable", "plus-26.07")
    before = box.conf("stable").read_text()
    box.install("pfSense")
    box.offer("3.3.12")
    shims = box.root / "shims"
    shims.mkdir()
    # The shim fails only on the channel conf and its stage, so the trust store still installs.
    real = shutil.which(tool)
    assert real is not None, f"{tool}(1) is required to run the restore hook"
    (shims / tool).write_text(f'#!/bin/sh\ncase "$*" in *.conf|*.conf.*) exit 1 ;; esac\nexec {real} "$@"\n')
    (shims / tool).chmod(0o755)

    proc = box.run(restore, "start", PATH=f"{shims}{os.pathsep}{box.env['PATH']}")

    assert proc.returncode == 0, proc.stderr
    assert f"could not rewrite {box.conf('stable')}" in proc.stderr
    assert box.conf("stable").read_text() == before
    assert sorted(path.name for path in (box.root / "repos").iterdir()) == ["pfblockerng-stable.conf"]
    assert box.mutations() == []


@pytest.mark.parametrize("version", ["not-a-version", "26", "2.", ".8", "BETA"])
def test_a_version_without_major_and_minor_leaves_the_working_conf(box: Box, version: str) -> None:
    """A /etc/version with no major.minor is not a catalogue name (issue #4613).

    Writing it would replace a working conf. The conf stays as it is, with the
    same warning an empty version already produces, and the run still exits 0.
    """
    box.subscribe("stable", "plus-26.07")
    before = box.conf("stable").read_text()
    (box.root / "version").write_text(version + "\n")

    proc = box.run(box.hook, "onestart")

    assert proc.returncode == 0, proc.stderr
    assert box.conf("stable").read_text() == before
    assert "variant detection failed — leaving" in proc.stderr
    assert "regenerated" not in proc.stderr


def _installs(box: Box) -> list[str]:
    return [call for call in box.mutations() if call.startswith("install ")]


def test_a_failed_post_install_script_is_not_logged_as_restored(box: Box, restore: Path) -> None:
    """pkg can exit 0 after `pkg: POST-INSTALL script failed` (issue #4613).

    That output is not a successful restore. The log keeps pkg's own line.
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_INSTALLS_FROM="pfblockerng-stable",
        STUB_INSTALL_OUT="pkg: POST-INSTALL script failed",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: POST-INSTALL script failed" in log, log
    assert f"restored {_PKG}-" not in log, log
    assert "failed — not restored" in log, log


def test_a_failed_build_record_lookup_is_not_a_matching_build(box: Box, restore: Path) -> None:
    """A failed annotation query is not an older build with no record (issue #4613).

    It must not be logged as nothing to restore, and it must not install.
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfblockerng-stable", route="stable/plus-26.07")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_ANNOTATION_RC="1",
        STUB_ANNOTATION_ERR="pkg: cannot read annotations",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: cannot read annotations" in log, log
    assert "nothing to restore" not in log, log
    assert "build record failed" in log, log
    assert _installs(box) == []


def test_a_failed_build_record_lookup_from_another_repository_installs_nothing(box: Box, restore: Path) -> None:
    """The same failed lookup must not fall through into an install (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_ANNOTATION_RC="1",
        STUB_ANNOTATION_ERR="pkg: cannot read annotations",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: cannot read annotations" in log, log
    assert "nothing to restore" not in log, log
    assert _installs(box) == []


def test_a_failed_version_comparison_installs_nothing(box: Box, restore: Path) -> None:
    """A failed `pkg version` comparison must not install an older build (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.9", "3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_VERSION_RC="1",
        STUB_VERSION_ERR="pkg: version comparison failed",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: version comparison failed" in log, log
    assert "version comparison failed — not restoring" in log, log
    assert "restored" not in log, log
    assert _installs(box) == []


def test_a_failed_installed_package_query_stops_the_restore(box: Box, restore: Path) -> None:
    """A failed query of the installed package is not 'not installed' (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_QUERY_RC="1",
        STUB_QUERY_ERR="pkg: cannot read the package database",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: cannot read the package database" in log, log
    assert "not installed" not in log, log
    assert "nothing to restore" not in log, log
    assert "query of the installed package failed" in log, log
    assert box.mutations() == []


def test_a_failed_remote_query_is_not_an_empty_catalogue(box: Box, restore: Path) -> None:
    """A failed remote query is not a catalogue that offers nothing (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_RQUERY_RC="1",
        STUB_RQUERY_ERR="pkg: cannot query the remote catalogue",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: cannot query the remote catalogue" in log, log
    assert "offers no" not in log, log
    assert "rquery" in log and "failed — not restoring" in log, log
    assert _installs(box) == []


def _sed_shim(box: Box, body: str) -> dict[str, str]:
    """A sed(1) ahead of PATH. ``body`` is the shell that runs before the real sed."""
    shims = box.root / "shims"
    shims.mkdir()
    real = shutil.which("sed")
    assert real is not None
    (shims / "sed").write_text(f'#!/bin/sh\n{body}\nexec {real} "$@"\n')
    (shims / "sed").chmod(0o755)
    return {"PATH": f"{shims}{os.pathsep}{box.env['PATH']}"}


def test_a_base_that_changes_while_the_conf_is_staged_is_left_in_place(box: Box) -> None:
    """The conf's base can move while the new conf is being written (issue #4613).

    The published conf must stay the one that was there, not the base read earlier.
    """
    box.subscribe("stable", "plus-26.07")
    before = box.conf("stable").read_text()
    count = box.root / "sed.count"
    env = _sed_shim(
        box,
        f"""case "$*" in
  *{box.conf("stable")}*)
    n=0
    [ ! -f "{count}" ] || n=$(cat "{count}")
    n=$((n + 1))
    printf '%s\\n' "$n" > "{count}"
    if [ "$n" -ge 2 ]; then
      {shutil.which("sed")} "$@" | {shutil.which("sed")} 's|http://pkg.pfblockerng.com|http://mirror.example|'
      exit $?
    fi
    ;;
esac""",
    )

    proc = box.run(box.hook, "onestart", **env)

    assert proc.returncode == 0, proc.stderr
    assert box.conf("stable").read_text() == before
    assert "base changed" in proc.stderr


def test_a_repair_stays_on_the_channel_this_run_regenerated(box: Box, restore: Path) -> None:
    """A channel switch can retire the conf this run regenerated (issue #4613).

    Repair must not then install from the channel that is left.
    """
    box.subscribe("stable", "plus-26.07")
    box.conf("testing").write_text('pfblockerng-testing: {\n  url: "https://mirror.example/pkgs",\n}\n')
    box.install("pfSense")
    box.offer("3.3.12")
    env = _sed_shim(
        box,
        f"""case "$*" in
  *{box.conf("testing")}*) rm -f "{box.conf("stable")}" ;;
esac""",
    )

    proc = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-testing", **env)

    assert proc.returncode == 0, proc.stderr
    assert box.mutations() == []


def test_a_log_that_cannot_be_opened_does_not_use_up_the_boot(box: Box, restore: Path) -> None:
    """The once-per-boot marker is only for a repair that actually started (issue #4613).

    A log path that cannot be opened leaves no marker, so a later start in the
    same boot can still repair. The run exits 0 either way.
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    box.log.mkdir()

    first = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert first.returncode == 0, first.stderr
    assert not box.marker.exists()
    assert _installs(box) == []
    box.log.rmdir()

    second = box.run(restore, "start", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert second.returncode == 0, second.stderr
    assert box.installed_repo() == "pfblockerng-stable"


def _release_catalogue_updates(gate: Path, on_last: Callable[[], object] | None = None) -> None:
    """Release the two catalogue updates a repair makes, and run on_last inside the second."""
    for index in (1, 2):
        assert _fifo(Path(f"{gate}.in").read_text) == "entered\n"
        if index == 2 and on_last is not None:
            on_last()
        _fifo(lambda: str(gate.write_text("go\n")))


def test_a_package_removed_before_the_install_is_not_put_back(box: Box, restore: Path) -> None:
    """The package can be removed while the catalogue update runs (issue #4613).

    The install looks again and does not put it back.
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    gate = box.root / "pkg" / "gate"
    for fifo in (gate, Path(f"{gate}.in")):
        os.mkfifo(fifo)
    result: list[subprocess.CompletedProcess[str]] = []
    worker = threading.Thread(
        target=lambda: result.append(
            box.run(restore, "start", STUB_GATE=str(gate), STUB_INSTALLS_FROM="pfblockerng-stable")
        ),
        daemon=True,
    )
    worker.start()
    _release_catalogue_updates(gate, lambda: (box.root / "pkg" / "installed_repo").unlink())
    worker.join(_WATCHDOG)

    assert result, "the repair did not finish"
    assert result[0].returncode == 0, result[0].stderr
    assert _installs(box) == []
    assert box.installed_repo() == ""


def test_a_failed_requery_before_the_install_installs_nothing(box: Box, restore: Path) -> None:
    """A failed look at the installed package, just before install, stops the install (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    gate = box.root / "pkg" / "gate"
    for fifo in (gate, Path(f"{gate}.in")):
        os.mkfifo(fifo)
    result: list[subprocess.CompletedProcess[str]] = []
    worker = threading.Thread(
        target=lambda: result.append(
            box.run(
                restore,
                "start",
                STUB_GATE=str(gate),
                STUB_INSTALLS_FROM="pfblockerng-stable",
                STUB_QUERY_ERR="pkg: cannot read the package database",
            )
        ),
        daemon=True,
    )
    worker.start()
    _release_catalogue_updates(gate, lambda: (box.root / "pkg" / "query_fail").write_text("1\n"))
    worker.join(_WATCHDOG)

    assert result, "the repair did not finish"
    assert result[0].returncode == 0, result[0].stderr
    log = box.log.read_text()
    assert "pkg: cannot read the package database" in log, log
    assert "nothing to restore" not in log, log
    assert _installs(box) == []
    assert box.installed_repo() == "pfSense"


def test_a_disabled_restore_service_regenerates_the_conf_itself(box: Box, restore: Path) -> None:
    """With the restore service off, the owned hook still refreshes the conf (issue #4613).

    It does not start a repair, and the run exits 0.
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(box.hook, "start", pfblockerng_repo_restore_enable="NO")

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10"
    assert box.pkg_calls() == []
    assert not box.marker.exists()


@pytest.mark.parametrize("setting", ["NO", "no", "No", "FALSE", "false", "False", "OFF", "off", "Off", "0"])
def test_the_restore_service_is_off_for_every_checkyesno_no(box: Box, restore: Path, setting: str) -> None:
    """rc.subr's checkyesno treats NO, FALSE, OFF and 0, in any case, as off.

    The owned hook then regenerates the conf itself and does not start a repair
    (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(box.hook, "start", pfblockerng_repo_restore_enable=setting)

    assert proc.returncode == 0, proc.stderr
    assert _url(box, "stable") == f"{_BASE}/stable/pfsense-26.10", proc.stderr
    assert box.pkg_calls() == []
    assert not box.marker.exists()


@pytest.mark.parametrize("setting", ["YES", "yes", "TRUE", "true", "ON", "on", "1"])
def test_the_restore_service_stays_on_for_checkyesno_yes(box: Box, restore: Path, setting: str) -> None:
    """YES, TRUE, ON and 1 leave the repair to the restore copy (issue #4613).

    The copy is already in rc.start_packages' list, so this start does not
    regenerate the conf itself and does not call pkg.
    """
    box.subscribe("stable", "plus-26.07")
    before = box.conf("stable").read_text()

    proc = box.run(box.hook, "start", pfblockerng_repo_restore_enable=setting)

    assert proc.returncode == 0, proc.stderr
    assert box.conf("stable").read_text() == before
    assert box.pkg_calls() == []
    assert not box.marker.exists()


def test_a_warning_on_stderr_does_not_hide_the_installed_repository(box: Box, restore: Path) -> None:
    """pkg writes warnings to stderr when it succeeds, which is normal after an upgrade.

    The repository name is on stdout. A warning must not make this box's own
    package look like someone else's, and the repair must not install (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfblockerng-stable", route="stable/pfsense-26.10")

    proc = box.run(restore, "start", STUB_WARN="1", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: warning: repository ABI differs after an OS upgrade" in log, log
    assert box.mutations() == []
    assert "nothing to restore" in log, log
    assert "failed — not restoring" not in log, log


def test_a_warning_on_stderr_still_restores_the_newest_build(box: Box, restore: Path) -> None:
    """The same warning on every pkg command must still leave a completed repair.

    The build record, the offered versions and the `>` from `pkg version -t`
    are stdout. stderr is only the log (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.9", "3.3.12")

    proc = box.run(restore, "start", STUB_WARN="1", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: warning: repository ABI differs after an OS upgrade" in log, log
    assert f"install -y -f {_PKG}-3.3.12" in box.mutations(), box.mutations()
    assert f"restored {_PKG}-3.3.12 from pfblockerng-stable" in log, log
    assert "failed — not restoring" not in log, log
    assert box.installed_repo() == "pfblockerng-stable"


def test_a_package_script_failure_on_stderr_is_not_logged_as_restored(box: Box, restore: Path) -> None:
    """`pkg install` reports a failed package script on stderr, and can still exit 0.

    That text is not a successful restore (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_INSTALLS_FROM="pfblockerng-stable",
        STUB_INSTALL_ERR="pkg: POST-INSTALL script failed",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "pkg: POST-INSTALL script failed" in log, log
    assert f"restored {_PKG}-" not in log, log
    assert "failed — not restored" in log, log


@pytest.mark.parametrize("empty", ["pfblockerng-stable", "pfblockerng-stable-arch"])
def test_an_empty_catalogue_lets_the_other_one_restore(box: Box, restore: Path, empty: str) -> None:
    """One of the two catalogues is empty by design and pkg exits 1 with no output.

    That is not a failed query. The other catalogue still restores (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_RQUERY_EMPTY=empty, STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert f"install -y -f {_PKG}-3.3.12" in box.mutations(), box.mutations()
    assert f"restored {_PKG}-3.3.12 from pfblockerng-stable" in log, log
    assert "failed — not restoring" not in log, log


@pytest.mark.parametrize("failed", ["pfblockerng-stable", "pfblockerng-stable-arch"])
def test_an_error_in_one_catalogue_is_logged_and_the_other_one_is_used(box: Box, restore: Path, failed: str) -> None:
    """pkg exits 1 for an empty catalogue, and right after an OS upgrade it may warn as well.

    One of the two catalogues is empty by design (issue #4836), so an error there must not end the repair (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_RQUERY_FAIL=failed, STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert f"pkg rquery -r {failed} failed" in log, log
    assert _installs(box) == [f"install -y -f {_PKG}-3.3.12"], log


@pytest.mark.parametrize("empty", ["pfblockerng-stable", "pfblockerng-stable-arch"])
def test_an_empty_catalogue_beside_a_warning_does_not_end_the_repair(box: Box, restore: Path, empty: str) -> None:
    """The same with a warning on stderr from every pkg command (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(restore, "start", STUB_WARN="1", STUB_RQUERY_EMPTY=empty, STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    assert _installs(box) == [f"install -y -f {_PKG}-3.3.12"], box.log.read_text()


def test_a_build_record_that_is_simply_absent_does_not_stop_a_restore(box: Box, restore: Path) -> None:
    """pkg query exits non-zero with no message when the package has no annotation.

    That is no build record, not a failed lookup, so a package from another
    repository is still restored (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_ANNOTATION_RC="1",
        STUB_ANNOTATION_SILENT="1",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "build record failed" not in log, log
    assert f"restored {_PKG}-3.3.12 from pfblockerng-stable" in log, log
    assert f"install -y -f {_PKG}-3.3.12" in box.mutations(), box.mutations()


def test_a_version_comparison_that_prints_no_order_installs_nothing(box: Box, restore: Path) -> None:
    """`pkg version -t` is a failure when it prints none of <, = or >.

    An exit status of 0 does not make `?` a reason to install (issue #4613).
    """
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.9", "3.3.12")

    proc = box.run(restore, "start", STUB_VERSION_OUT="?", STUB_INSTALLS_FROM="pfblockerng-stable")

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert "version comparison failed — not restoring" in log, log
    assert "restored" not in log, log
    assert _installs(box) == []


def test_a_service_the_package_starts_does_not_hold_the_repair_up(box: Box, restore: Path) -> None:
    """The post-install step starts services that run on with the output they inherited (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")
    pid = box.root / "service.pid"

    started = time.monotonic()
    try:
        proc = box.run(restore, "start", STUB_SERVICE=str(pid), STUB_INSTALLS_FROM="pfblockerng-stable")
        waited = time.monotonic() - started
    finally:
        os.kill(int(pid.read_text()), signal.SIGTERM)

    assert proc.returncode == 0, proc.stderr
    assert f"restored {_PKG}-3.3.12" in box.log.read_text()
    assert waited < 60, "the repair waited for the service"


def test_a_warning_beside_an_absent_build_record_does_not_stop_the_repair(box: Box, restore: Path) -> None:
    """Right after an OS upgrade pkg warns in every call, also when nothing matches (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    proc = box.run(
        restore,
        "start",
        STUB_WARN="1",
        STUB_ANNOTATION_RC="1",
        STUB_ANNOTATION_SILENT="1",
        STUB_RQUERY_EMPTY="pfblockerng-stable-arch",
        STUB_INSTALLS_FROM="pfblockerng-stable",
    )

    assert proc.returncode == 0, proc.stderr
    log = box.log.read_text()
    assert _installs(box) == [f"install -y -f {_PKG}-3.3.12"], log
    assert "rquery -r pfblockerng-stable-arch failed" not in log, log


def test_a_failed_query_is_judged_by_its_own_message(box: Box, restore: Path) -> None:
    """Asked a second time, pkg can succeed, and the first failure would look like no match (issue #4613)."""
    box.subscribe("stable", "plus-26.07")
    box.install("pfSense")
    box.offer("3.3.12")

    box.run(restore, "start", STUB_QUERY_RC="1", STUB_QUERY_ERR="pkg: sqlite error: database is locked")

    assert [call for call in box.pkg_calls() if call.startswith("query %R")] == [f"query %R {_PKG}"]
    assert "query of the installed package failed" in box.log.read_text()
