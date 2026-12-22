"""Issue #2458: boot readiness must not treat a not-yet-started metadata job as done.

Issue #2242 taught ``wait_boot_complete`` that ``pfSense-upgrade -uf`` only
publishes ``/var/run/pfSense_version.rc`` on SUCCESS, so a finished-but-failed
run leaves the sentinel absent forever. The fix returned on ``gone`` -- which
also matches the FIRST probe of a perfectly healthy boot, because
``is_platform_booting()`` can clear seconds BEFORE ``rc.update_pkg_metadata``
starts (#2242 measured ABI 15 with no metadata process at 10:16:37Z and ABI 16
with the job active at 10:17:03Z). Callers then ran ``pkg add`` straight
through the ABI flip window.

``gone`` is therefore not a verdict on its own: it means "job not started yet"
until a ``running`` probe has been seen, and "job died without the sentinel"
after one. The waiter keeps polling in the first case and RAISES in the second;
only ``present`` is success. The one exception is a refresh that Netgate's server
refuses to a guest that is not Plus: no wait can produce the sentinel then (issue #4491).
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

from tests.smoke import helpers

_PROBE_ARGV = ("/bin/sh", "-c", helpers._METADATA_PROBE_CMD)
_FOREGROUND_REFRESH_ARGV = ("/usr/local/sbin/pfSense-upgrade", "-uf")
_REFUSED = "server returned error response: 400 Bad Request\n10405 0fa8e7b4 device fingerprint not recognized\n"
_WRONG_LICENSE = "server returned error response: 400 Bad Request\n10406 046b79da license does not belong to device\n"


def test_metadata_probe_waits_for_guest_boot_to_finish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    marker = tmp_path / "metadata.rc"
    booting = tmp_path / "booting"
    pgrep = tmp_path / "pgrep"
    pgrep.write_text(
        "#!/bin/sh\n"
        '{ printf "%s\\n" "$PFB_TEST_PROBE_COMMAND"; '
        'if [ "$PFB_TEST_BOOT_PROCESS" = 1 ]; then printf "%s\\n" "/bin/sh /etc/pfSense-rc"; fi; } '
        '| /usr/bin/grep -Eq -- "$2"\n'
    )
    pgrep.chmod(0o755)
    probe = (
        helpers._METADATA_PROBE_CMD.replace("/var/run/pfSense_version.rc", str(marker))
        .replace("/var/run/booting", str(booting))
        .replace("/bin/pgrep", str(pgrep))
    )

    def verdict() -> str:
        return subprocess.check_output(["/bin/sh", "-c", probe], text=True).strip()

    monkeypatch.setenv("PFB_TEST_PROBE_COMMAND", f"/bin/sh -c {probe}")
    booting.touch()
    assert verdict() == "gone"
    booting.unlink()
    monkeypatch.setenv("PFB_TEST_BOOT_PROCESS", "1")
    assert verdict() == "gone"
    monkeypatch.delenv("PFB_TEST_BOOT_PROCESS")
    assert verdict() == "idle"


def _image_job_probe() -> str:
    script = (Path(__file__).resolve().parent.parent / "scripts/image-upgrade.sh").read_text()
    found = re.search(r"^PFB_METADATA_PROBE='([^']+)'$", script, re.MULTILINE)
    assert found, "PFB_METADATA_PROBE not found in image-upgrade.sh"
    return found.group(1)


@pytest.mark.parametrize("probe", [helpers._METADATA_PROBE_CMD, _image_job_probe()], ids=["smoke", "image-job"])
def test_metadata_probe_sees_a_marker_published_while_it_ran(tmp_path: Path, probe: str) -> None:
    """The job can publish the marker and exit after the probe looked for the marker but
    before it looked for the job. That is a finished refresh, not an idle guest."""
    marker = tmp_path / "metadata.rc"
    pgrep = tmp_path / "pgrep"
    pgrep.write_text(f"#!/bin/sh\ntouch {marker}\nexit 1\n")
    pgrep.chmod(0o755)
    probe = (
        probe.replace("/var/run/pfSense_version.rc", str(marker))
        .replace("/var/run/booting", str(tmp_path / "booting"))
        .replace("/bin/pgrep", str(pgrep))
    )

    assert subprocess.check_output(["/bin/sh", "-c", probe], text=True).strip() == "present"


def test_wait_boot_complete_retries_an_idle_refresh_once(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_words = iter(["gone", "idle", "idle", "running", "present"])
    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            word = next(probe_words) if remote == _PROBE_ARGV else ""
            return subprocess.CompletedProcess(remote, 0, word, "")

    monkeypatch.setattr(
        helpers, "php_eval", lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", "")
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)

    helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=5, delay=0)

    assert calls[:3] == [_PROBE_ARGV, _PROBE_ARGV, ("/etc/rc.update_pkg_metadata", "now")]
    assert calls[3:] == [_PROBE_ARGV, _FOREGROUND_REFRESH_ARGV, _PROBE_ARGV, _PROBE_ARGV]


def test_wait_boot_complete_waits_for_boot_metadata_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The metadata job is still running on the first probe; the sentinel
    appears by the second -- the waiter polls again rather than giving up."""
    probe_words = iter(["running", "present"])
    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            if remote == _PROBE_ARGV:
                return subprocess.CompletedProcess(remote, 0, next(probe_words), "")
            return subprocess.CompletedProcess(remote, 1, "", "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", ""),
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)

    helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=2, delay=0)

    assert calls == [_PROBE_ARGV, _PROBE_ARGV]


def test_wait_boot_complete_keeps_polling_when_first_probe_finds_no_metadata_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #2458: ``gone`` on the FIRST probe means rc.update_pkg_metadata has
    not started yet, not that it finished. The waiter must keep polling, and a
    job that never appears must end the wait by RAISING, never by returning and
    letting callers pkg-add through the ABI flip window."""
    ticks = iter([0.0, 0.0] + [float(n) for n in range(1, 200)])

    def fake_monotonic() -> float:
        try:
            return next(ticks)
        except StopIteration:
            return 1000.0

    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            if remote != _PROBE_ARGV:
                return subprocess.CompletedProcess(remote, 1, "", "")
            return subprocess.CompletedProcess(remote, 0, "gone", "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", ""),
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)
    monkeypatch.setattr(helpers.time, "monotonic", fake_monotonic)

    with pytest.raises(RuntimeError, match=r"sentinel /var/run/pfSense_version\.rc was not observed"):
        helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=10, delay=0)

    assert len([c for c in calls if c == _PROBE_ARGV]) >= 2


def test_wait_boot_complete_accepts_a_metadata_job_that_starts_late(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Issue #2458: the #2242 timestamps (absent at 10:16:37Z, active at
    10:17:03Z) are the NORMAL boot, so ``gone`` then ``running`` then
    ``present`` must succeed quietly -- a waiter that treats ``gone`` as
    terminal fails closed on every healthy boot."""
    probe_words = iter(["running", "gone", "running", "present"])
    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            if remote != _PROBE_ARGV:
                return subprocess.CompletedProcess(remote, 1, "", "")
            return subprocess.CompletedProcess(remote, 0, next(probe_words), "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", ""),
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)

    helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=5, delay=0)

    assert calls == [_PROBE_ARGV] * 4


def test_wait_boot_complete_raises_when_retried_job_exits_without_sentinel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A completed retry with no sentinel cannot authorize package operations."""
    probe_words = ["running", "idle", "running", "idle"]
    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def __init__(self) -> None:
            self._n = 0

        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            if remote != _PROBE_ARGV:
                return subprocess.CompletedProcess(remote, 0, "", "")
            word = probe_words[min(self._n, len(probe_words) - 1)]
            self._n += 1
            return subprocess.CompletedProcess(remote, 0, word, "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", ""),
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)

    with pytest.raises(RuntimeError, match="metadata refresh"):
        helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=5, delay=0)

    assert calls[:3] == [_PROBE_ARGV, _PROBE_ARGV, ("/etc/rc.update_pkg_metadata", "now")]
    assert calls[3:] == [_PROBE_ARGV, _PROBE_ARGV, _FOREGROUND_REFRESH_ARGV]


@pytest.mark.parametrize(
    ("variant", "returncode", "output", "accepted"),
    [
        ("pfSense", 1, _REFUSED, True),
        ("CE", 1, _REFUSED, True),
        ("Plus", 1, _REFUSED, False),
        ("pfSense", 1, "server returned error response: 400 Bad Request\n10499 0fa8e7b4 another error\n", False),
        ("pfSense", 0, _REFUSED, False),
        ("pfSense", None, _REFUSED, False),
        ("pfSense", 1, _WRONG_LICENSE, True),
        ("Plus", 1, _WRONG_LICENSE, False),
    ],
    ids=[
        "unified",
        "ce",
        "plus",
        "other-error",
        "refresh-succeeded",
        "refresh-timed-out",
        "unified-wrong-license",
        "plus-wrong-license",
    ],
)
def test_wait_boot_complete_accepts_only_a_refused_device_id(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    variant: str,
    returncode: int | None,
    output: str,
    accepted: bool,
) -> None:
    """Issue #4491: Netgate's server can refuse the guest's device ID, and then the
    marker never appears. Only a finished refresh that failed for that reason, on a
    guest without a Plus license, may go on without it."""
    clock = iter(float(n) for n in range(10_000))
    foreground: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            if remote == _PROBE_ARGV:
                return subprocess.CompletedProcess(remote, 0, "idle", "")
            if remote == _FOREGROUND_REFRESH_ARGV:
                foreground.append(remote)
                if returncode is None:
                    raise subprocess.TimeoutExpired(remote, timeout, output=output)
                return subprocess.CompletedProcess(remote, returncode, "", output)
            return subprocess.CompletedProcess(remote, 0, "", "")

    monkeypatch.setattr(
        helpers, "php_eval", lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", "")
    )
    monkeypatch.setattr(helpers, "own_variant", lambda: SimpleNamespace(variant=variant))
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)
    monkeypatch.setattr(helpers.time, "monotonic", lambda: next(clock))

    vm = cast(helpers.SmokeVM, FakeVM())
    if accepted:
        helpers.wait_boot_complete(vm, timeout=60, delay=0)
    else:
        with pytest.raises(RuntimeError, match=r"pfSense_version\.rc"):
            helpers.wait_boot_complete(vm, timeout=60, delay=0)
    assert foreground == [_FOREGROUND_REFRESH_ARGV], "the foreground refresh must run exactly once"
    if returncode is not None:
        assert output.splitlines()[-1] in capsys.readouterr().out, "pfSense's own error must reach the log"


def test_wait_boot_complete_metadata_job_stuck_running_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    """The job never exits (always ``running``) -- the timeout path must still
    raise, not spin forever or silently return."""
    ticks = iter([0.0, 0.0] + [float(n) for n in range(1, 200)])

    def fake_monotonic() -> float:
        try:
            return next(ticks)
        except StopIteration:
            return 1000.0

    calls: list[tuple[str, ...]] = []

    class FakeVM:
        def ssh(self, *remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            calls.append(remote)
            return subprocess.CompletedProcess(remote, 0, "running", "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", ""),
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)
    monkeypatch.setattr(helpers.time, "monotonic", fake_monotonic)

    with pytest.raises(RuntimeError, match=r"sentinel /var/run/pfSense_version\.rc was not observed"):
        helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=3, delay=0)

    assert _PROBE_ARGV in calls


def test_wait_boot_complete_keeps_per_probe_cap_for_long_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    probe_timeouts: list[float] = []
    metadata_timeouts: list[float] = []

    class FakeVM:
        def ssh(self, *_remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            metadata_timeouts.append(timeout)
            return subprocess.CompletedProcess([], 0, "present", "")

    def fake_php_eval(
        _vm: helpers.SmokeVM,
        _snippet: str,
        *,
        timeout: float,
    ) -> subprocess.CompletedProcess[str]:
        probe_timeouts.append(timeout)
        return subprocess.CompletedProcess([], 0, "<<BOOT>>0<<END>>", "")

    monkeypatch.setattr(helpers, "php_eval", fake_php_eval)
    monkeypatch.setattr(helpers.time, "monotonic", lambda: 0.0)

    helpers.wait_boot_complete(cast(helpers.SmokeVM, FakeVM()), timeout=31)

    assert probe_timeouts == [30.0]
    assert metadata_timeouts == [30.0]


def test_wait_boot_complete_nan_deadline_does_not_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        helpers,
        "php_eval",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("NaN deadline reached platform probe")),
    )
    monkeypatch.setattr(helpers.time, "monotonic", lambda: 0.0)

    with pytest.raises(RuntimeError, match=r"last returned '\?' \(expected '0'\)"):
        helpers.wait_boot_complete(cast(helpers.SmokeVM, object()), timeout=float("nan"))


def test_wait_boot_complete_plain_reboot_needs_only_platform_boot_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    boot_values = iter(["1", "0"])
    php_calls: list[str] = []

    class FakeVM:
        def ssh(self, *_remote: str, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
            raise AssertionError("plain reboot must not probe package metadata")

    def fake_php_eval(_vm: helpers.SmokeVM, snippet: str, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        php_calls.append(snippet)
        return subprocess.CompletedProcess([], 0, f"<<BOOT>>{next(boot_values)}<<END>>", "")

    monkeypatch.setattr(
        helpers,
        "php_eval",
        fake_php_eval,
    )
    monkeypatch.setattr(helpers.time, "sleep", lambda _delay: None)
    monkeypatch.setattr(helpers.time, "monotonic", lambda: 0.0)

    helpers.wait_boot_complete(
        cast(helpers.SmokeVM, FakeVM()),
        timeout=3,
        delay=0,
        require_pkg_metadata=False,
    )

    assert len(php_calls) == 2
    assert all("is_platform_booting" in snippet for snippet in php_calls)
