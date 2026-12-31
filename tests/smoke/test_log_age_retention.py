"""ADR-60 — live-VM smoke: age-based log retention (``log_max_days_<type>``).

Proves the §2.2/§2.3 contract on a real pfSense CE VM:

  1. The driver's own log (``extraslog``): lines older than the configured
     ``log_max_days_<type>`` cutoff are dropped, newer ones kept, inode preserved.
  2. Control: ``log_max_days_<type>='0'`` (the default) is a total no-op for the age
     logic — the log stays byte-identical, proving line-count-only behaviour is
     unchanged for every operator who never opts in (§2.3 item 2).
  3. ``core.log`` (daemon(8)'s output of Core, no Log Settings row) is cut to its fixed
     20000-line cap in place: same inode, and daemon(8) still holds it open for writing.

DESELECTED from the default ``python -m pytest`` (``--ignore=tests/smoke`` in
pyproject.toml). Run only by the smoke workflow::

    python -m pytest tests/smoke -m smoke --override-ini="addopts="

Needs the booted ``smoke_vm`` fixture and the branch ``.pkg`` (``SMOKE_PKG``);
without them all cases skip cleanly. No live DNS or feed server is required: this
feature is purely log-file + config I/O, not DNSBL — mirrors the retired ADR-30
``test_log_rotate.py``'s own rationale for skipping DNSBL setup.

Driven via the quarter-hour maintenance Core runs (``core_maintenance`` -> ``pfblockerng_maintenance()`` ->
``pfb_log_mgmt()``, the only path that runs log maintenance, and only when idle — see
``pfb_update_pass_running()`` in ``pfblockerng.inc``). The maintenance starts no Update (Core plans every
Update, issues #3941 and #4599), so no priming of a schedule is needed.
"""

from __future__ import annotations

import datetime as dt
import os
import shlex
import subprocess
import time
import uuid
from collections.abc import Iterator

import pytest

from . import helpers as h
from .conftest import SmokeVM, _StubDnsServer

pytestmark = pytest.mark.smoke

# --------------------------------------------------------------------------- #
# Paths (mirroring pfblockerng.inc $pfb[] definitions, verified via grep)
# --------------------------------------------------------------------------- #

PFB_LOGDIR = "/var/log/pfblockerng"
PFB_DBDIR = "/var/db/pfblockerng"

# A log the driver writes and trims itself (Core trims its own, #4450): each line starts with its timestamp.
LOG_EXTRAS = f"{PFB_LOGDIR}/extras.log"

CFG_GENERAL = "installedpackages/pfblockerng/config/0"

# The age cutoff exercised by every case here.
_CUTOFF_DAYS = 7

# --------------------------------------------------------------------------- #
# Module-scoped fixture: deploy once, then run all age-retention cases
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def deployed_vm(smoke_vm: SmokeVM, stub_dns: _StubDnsServer) -> Iterator[SmokeVM]:  # noqa: ARG001
    """Deploy the branch .pkg once for this module and set up idle maintenance state.

    Mirrors the retired ADR-30 ``test_log_rotate.py``'s own ``deployed_vm``: age-based
    log retention runs from ``pfblockerng_maintenance()`` and needs neither DNSBL nor feed
    infrastructure, only ``enable_cb=on`` and every maintenance run in this module being
    idle, so ``pfb_log_mgmt()`` runs on every :func:`_maintain` call below.
    """
    if not os.environ.get("SMOKE_PKG"):
        pytest.skip("SMOKE_PKG not set — no built .pkg to deploy")
    h.deploy(smoke_vm)
    _set_enable_cb(smoke_vm)
    smoke_vm.ssh("/bin/mkdir", "-p", PFB_LOGDIR, timeout=30)
    smoke_vm.ssh("/bin/mkdir", "-p", PFB_DBDIR, timeout=30)
    try:
        yield smoke_vm
    finally:
        h.collect_host_diagnostics(smoke_vm)


@pytest.fixture(autouse=True)
def _reset_log_max_days(deployed_vm: SmokeVM) -> None:
    """Per-test isolation: log_max_days_<type> starts at '0' (off) for every case.

    Without this, a sibling test's leftover config could leak into the next one — the
    module VM is shared (CLAUDE.md "self-encapsulated — never order-dependent").
    """
    _set_log_max_days(deployed_vm, {"extraslog": "0"})


# --------------------------------------------------------------------------- #
# Low-level helpers
# --------------------------------------------------------------------------- #


def _set_enable_cb(vm: SmokeVM, *, timeout: float = 60.0) -> None:
    """Set enable_cb=on so pfBlockerNG's cron body executes."""
    snippet = (
        f"$g = config_get_path({h._php_str(CFG_GENERAL)}, array());\n"
        "$g['enable_cb'] = 'on';\n"
        f"config_set_path({h._php_str(CFG_GENERAL)}, $g);\n"
        "write_config('pfBlockerNG smoke: enable_cb on');\n"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_set_enable_cb failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _set_log_max_days(vm: SmokeVM, values: dict[str, str], *, timeout: float = 60.0) -> None:
    """Set one or more log_max_days_<type> config values (numeric string, '0' = off).

    ``values`` maps log type (e.g. ``'extraslog'``) to the day-count string. Mirrors the
    retired ADR-30 ``_set_log_rotate_schedule()``'s config-set shape, adapted for ADR-60's
    numeric key — written directly into the General settings config section so
    PfbConfig::read picks it up on the next maintenance run.
    """
    sets = ""
    for log_type, value in values.items():
        key = f"log_max_days_{log_type}"
        sets += f"$g[{h._php_str(key)}] = {h._php_str(str(value))};\n"
    snippet = (
        f"$g = config_get_path({h._php_str(CFG_GENERAL)}, array());\n"
        f"{sets}"
        f"config_set_path({h._php_str(CFG_GENERAL)}, $g);\n"
        "write_config('pfBlockerNG smoke: set log_max_days');\n"
        "echo 'OK';"
    )
    result = h.php_eval(vm, snippet, timeout=timeout)
    if result.returncode != 0 or "OK" not in result.stdout:
        raise RuntimeError(f"_set_log_max_days failed: rc={result.returncode} {result.stderr!r} {result.stdout!r}")


def _seed_log(vm: SmokeVM, log_path: str, content: str, *, timeout: float = 30.0) -> None:
    """Write ``content`` into ``log_path`` via ``tee`` (replaces the file)."""
    result = subprocess.run(
        vm.ssh_argv("tee", log_path),
        input=content,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"_seed_log({log_path}) failed: rc={result.returncode} {result.stderr!r}")


def _read_file(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> str:
    """Return the contents of a guest file, or '' if absent."""
    result = vm.ssh("cat", path, timeout=timeout)
    return result.stdout if result.returncode == 0 else ""


def _get_inode(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> str:
    """Return the inode number of ``path`` on the guest (via ls -i), or ''."""
    result = vm.ssh("ls", "-i", path, timeout=timeout)
    if result.returncode != 0:
        return ""
    # ``ls -i`` output: ``<inode> <path>``
    parts = result.stdout.strip().split()
    return parts[0] if parts else ""


def _get_file_owner(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> str:
    """Return the owner (user) of ``path`` via ``stat -f '%Su'`` (FreeBSD stat)."""
    result = vm.ssh("stat", "-f", "%Su", path, timeout=timeout)
    return result.stdout.strip() if result.returncode == 0 else ""


def _rm_log(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> None:
    """Remove a log file (cleanup / between-case isolation)."""
    vm.ssh("/bin/rm", "-f", path, timeout=timeout)


_PASS_RUNNING_OPEN = "<<<PFBPASSRUNNING>>>"
_PASS_RUNNING_CLOSE = "<<<PFBPASSRUNNINGEND>>>"


def _update_pass_running(vm: SmokeVM, *, timeout: float = 30.0) -> bool:
    """True iff the real, on-box ``pfb_update_pass_running()`` sees a live update pass.

    Driven via ``pfSsh.php`` (h.php_eval — the established helper for running pkg PHP
    on-box; CLAUDE.md forbids a bare ``php -r``), not an injected ``ps`` snapshot: this
    probes the SAME live process table ``pfblockerng_maintenance()``'s log-maintenance gate
    scans (issue #1769).
    """
    snippet = (
        "require_once('/usr/local/pkg/pfblockerng/pfblockerng.inc');\n"
        f"echo {h._php_str(_PASS_RUNNING_OPEN)} . (pfb_update_pass_running() ? '1' : '0') "
        f". {h._php_str(_PASS_RUNNING_CLOSE)};"
    )
    result = h.php_eval(vm, snippet, timeout=timeout)
    out = result.stdout
    start, end = out.find(_PASS_RUNNING_OPEN), out.find(_PASS_RUNNING_CLOSE)
    if result.returncode != 0 or start == -1 or end == -1:
        raise RuntimeError(f"_update_pass_running probe failed: rc={result.returncode} {result.stderr!r} {out!r}")
    return out[start + len(_PASS_RUNNING_OPEN) : end] == "1"


def _wait_update_pass_idle(vm: SmokeVM, *, timeout: float = 60.0, poll_interval: float = 2.0) -> None:
    """Poll until ``pfb_update_pass_running()`` reports FALSE on-box, or fail loudly.

    issue #1769: ``pfblockerng_maintenance()``'s log-maintenance gate silently skips
    ``pfb_log_mgmt()`` whenever ANY process matches ``pfb_update_pass_running()``'s
    ps-scan (confirmed live: a stray matching process left a seeded log untrimmed with
    zero trace). A maintenance run that races that gate unsynchronized reads
    as a false trim failure. This cap is SALVAGE only (testing.md: a timeout never does
    assertion work) — it bounds how long we wait for the real "idle" event and fails with
    a distinguishable message when the box never reaches it; it never substitutes for
    the event itself.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _update_pass_running(vm):
            return
        time.sleep(poll_interval)
    if not _update_pass_running(vm):
        return
    raise RuntimeError(
        "salvage cap expired / stuck or environment: _wait_update_pass_idle awaited "
        f"pfb_update_pass_running() == False within {timeout}s; observed running=True "
        "(an update pass or stray matching process held the log-maintenance gate "
        "closed; issue #1769)"
    )


def _maintain(vm: SmokeVM) -> None:
    """Run the quarter-hour maintenance Core runs, synchronized on the real idle state.

    issue #1769: EVERY maintenance run in this module is maintenance-sensitive (the assertions that follow depend on
    ``pfb_log_mgmt()`` actually running), so every one of them needs the same ``_wait_update_pass_idle()``
    synchronization -- not just the first. Centralised here so a future case can't reintroduce the race.
    """
    _wait_update_pass_idle(vm)
    result = h.run_maintenance(vm)
    assert result.returncode == 0, f"maintenance rc={result.returncode} {result.stdout!r} {result.stderr!r}"


def _ts(days_ago: float) -> str:
    """A Y-m-d H:i:s timestamp ``days_ago`` days before now (guest clock assumed synced
    with the test runner — same assumption the retired ADR-30 test made for its daily-key
    computation)."""
    return (dt.datetime.now() - dt.timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")


def _extras_line(ts: str, ip: str) -> str:
    """One line as pfb_logger() writes it: the timestamp the age cutoff parses, then its text."""
    return f"{ts} pfBlockerNG smoke line {ip}\n"


# --------------------------------------------------------------------------- #
# Case 1: the driver's own log (extraslog) — age cutoff trims only expired lines
# --------------------------------------------------------------------------- #

# issue #1769: the deferred-maintenance marker pfblockerng_maintenance() emits via
# pfb_syslog_emit() (B3/B4: the openlog('pfblockerng') path is the only one that
# reaches this file) when the pfb_update_pass_running() half of its gate closes
# -- deliberately NOT $pfb['log'], which would grow the very file whose trim is
# being deferred.
_DEFERRED_LOG = "/var/log/pfblockerng_syslog.log"
_DEFERRED_MARKER = "log maintenance deferred (an update pass is running)"


def test_age_cutoff_trims_expired_lines_host_path_extraslog(deployed_vm: SmokeVM) -> None:
    """Scenario 1 — host-path age cutoff: expired lines dropped, current lines kept, inode stable.

    Given:
      - ``extraslog`` seeded with 2 lines older than a 7-day cutoff and 2 lines newer.
      - ``log_max_days_extraslog`` = 7.
      - Inode captured before the cron runs.

    When: the (idle) maintenance runs (``core_maintenance`` -> ``pfblockerng_maintenance()`` ->
          ``pfb_log_mgmt()``'s age-cutoff pass).

    Then:
      - The 2 expired lines are GONE; the 2 current lines remain, in order.
      - Inode is UNCHANGED (in-place truncation preserved it, per §2.3 item 1).
    """
    vm = deployed_vm
    expired = _extras_line(_ts(10), "192.0.2.1") + _extras_line(_ts(8), "192.0.2.2")
    kept = _extras_line(_ts(3), "192.0.2.3") + _extras_line(_ts(1), "192.0.2.4")
    seed = expired + kept

    try:
        # --- Given ---
        _set_log_max_days(vm, {"extraslog": str(_CUTOFF_DAYS)})
        _seed_log(vm, LOG_EXTRAS, seed)

        # --- Before ---
        content_before = _read_file(vm, LOG_EXTRAS)
        assert content_before == seed, f"BEFORE: seed did not land verbatim, got {content_before!r}"
        inode_before = _get_inode(vm, LOG_EXTRAS)
        assert inode_before, "BEFORE: could not read extraslog inode — file may not exist"

        # --- When ---
        # issue #1769: capture the deferred-maintenance marker count BEFORE this
        # maintenance run (_maintain() synchronizes on the real idle state
        # first) so a failure can tell a NEW deferral (this run's own gate closed)
        # apart from a stale line an earlier run left behind -- a raw substring/tail
        # read can't make that distinction (see the failure branch below).
        deferred_before = h.count_log_marker(vm, _DEFERRED_LOG, _DEFERRED_MARKER)
        _maintain(vm)

        # --- Then ---
        content_after = _read_file(vm, LOG_EXTRAS)
        if content_after != kept:
            # issue #1769: self-diagnosing failure -- if the log-maintenance gate was
            # closed by a running update pass, the product now says so; a NEW-since-
            # baseline count (not a raw substring on a truncated tail, which
            # false-positives on a stale line and false-negatives once enough log has
            # accumulated since) tells whether THIS run's own gate closed.
            deferred_after = h.count_log_marker(vm, _DEFERRED_LOG, _DEFERRED_MARKER)
            deferred_seen = deferred_after > deferred_before
        else:
            deferred_seen = False
        assert content_after == kept, (
            f"AFTER: extraslog should hold exactly the 2 non-expired lines.\n"
            f"  expected: {kept!r}\n  got: {content_after!r}\n"
            f"  NEW '{_DEFERRED_MARKER}' line in {_DEFERRED_LOG} since this run: {deferred_seen} "
            "(TRUE would mean an update pass held the gate closed despite the idle wait -- issue #1769)"
        )
        inode_after = _get_inode(vm, LOG_EXTRAS)
        assert inode_after == inode_before, (
            f"AFTER: extraslog inode changed — file was recreated instead of truncated in place "
            f"(before={inode_before!r}, after={inode_after!r})"
        )
    finally:
        _rm_log(vm, LOG_EXTRAS)


# --------------------------------------------------------------------------- #
# Case 2: control — log_max_days_<type>='0' (default) is a no-op for the age logic
# --------------------------------------------------------------------------- #


def test_log_max_days_zero_leaves_only_line_count_trim(deployed_vm: SmokeVM) -> None:
    """Scenario 2 — control: log_max_days_extraslog='0' (default) never engages the age logic.

    Pairs with Scenario 1 (a set cutoff) to prove the OFF default is a true no-op, not just
    a large/inert cutoff (§2.3 item 2: "Default log_max_days_<type> = '0' ⇒ zero behaviour
    change to the existing line-count trim").

    Given:
      - ``extraslog`` seeded with lines far older than any plausible cutoff (400/200 days).
      - ``log_max_days_extraslog`` left at '0' (the autouse fixture's reset value).

    When: the (idle) maintenance runs.

    Then:
      - The file is BYTE-IDENTICAL before and after (well under the default 20000-line cap,
        so line-count trim is also a no-op) — proves the age-cutoff pass never engages when
        the config key is off, even for lines that would fail any age check.
      - Inode is UNCHANGED.
    """
    vm = deployed_vm
    seed = _extras_line(_ts(400), "192.0.2.20") + _extras_line(_ts(200), "192.0.2.21")

    try:
        # --- Given (log_max_days_extraslog already '0' via the autouse fixture) ---
        _seed_log(vm, LOG_EXTRAS, seed)

        # --- Before ---
        content_before = _read_file(vm, LOG_EXTRAS)
        assert content_before == seed, f"BEFORE: seed did not land verbatim, got {content_before!r}"
        inode_before = _get_inode(vm, LOG_EXTRAS)
        assert inode_before, "BEFORE: could not read extraslog inode — file may not exist"

        # --- When ---
        _maintain(vm)

        # --- Then ---
        content_after = _read_file(vm, LOG_EXTRAS)
        assert content_after == content_before, (
            f"AFTER: log_max_days_extraslog='0' should leave the log byte-identical (no age "
            f"trim engaged even for 400/200-day-old lines), but it changed: "
            f"before={content_before!r}, after={content_after!r}"
        )
        inode_after = _get_inode(vm, LOG_EXTRAS)
        assert inode_after == inode_before, (
            f"AFTER: inode changed even though log_max_days='0' should have left the file untouched "
            f"(before={inode_before!r}, after={inode_after!r})"
        )
    finally:
        _rm_log(vm, LOG_EXTRAS)


# --------------------------------------------------------------------------- #
# Case 3: core.log — a fixed line cap, cut in place under daemon(8)'s open file
# --------------------------------------------------------------------------- #

# daemon(8)'s -o output of Core: no Log Settings row, a fixed line cap.
LOG_CORE = f"{PFB_LOGDIR}/core.log"
_CORE_LOG_CAP = 20000


def _writers_of(vm: SmokeVM, path: str, *, timeout: float = 30.0) -> list[str]:
    """fstat(1)'s rows of the processes that hold ``path`` open for writing (its R/W column holds ``w``)."""
    result = vm.ssh("/usr/bin/fstat", path, timeout=timeout)
    if result.returncode != 0:
        raise RuntimeError(f"fstat {path} failed: rc={result.returncode} {result.stderr!r}")
    rows = result.stdout.splitlines()[1:]  # the first row is fstat's header
    return [row for row in rows if len(row.split()) >= 2 and "w" in row.split()[-2]]


def test_core_log_is_cut_to_its_fixed_cap_in_place(deployed_vm: SmokeVM) -> None:
    """Scenario 3 — core.log has no setting: log maintenance cuts it to 20000 lines, in place.

    Given:
      - daemon(8) holds ``core.log`` open for writing (Core's output).
      - 30000 numbered lines appended to ``core.log`` (over the cap with any trim margin up to 50 %).

    When: the (idle) maintenance runs (``pfb_log_mgmt()``).

    Then:
      - The newest seeded line is kept, at most 20000 lines up to it remain, and the oldest seeded line is gone.
      - Inode is UNCHANGED, and daemon(8) still holds that file open for writing, so Core goes on writing to it.
    """
    vm = deployed_vm
    marker = f"pfb-smoke-core-log-{uuid.uuid4().hex}"
    total = _CORE_LOG_CAP + 10000
    seed = "".join(f"{marker} {i}\n" for i in range(1, total + 1))
    backup = f"/tmp/{marker}.bak"
    log = shlex.quote(LOG_CORE)

    writers_before = _writers_of(vm, LOG_CORE)
    assert writers_before, f"BEFORE: no process holds {LOG_CORE} open for writing; is Core running?"
    copied = vm.ssh(f"/bin/cp {log} {shlex.quote(backup)}", timeout=30)
    assert copied.returncode == 0, f"BEFORE: cannot keep a copy of {LOG_CORE}: {copied.stderr!r}"
    try:
        # --- Given ---
        appended = subprocess.run(
            vm.ssh_argv("tee", "-a", LOG_CORE), input=seed, capture_output=True, text=True, timeout=120, check=False
        )
        assert appended.returncode == 0, f"BEFORE: seeding {LOG_CORE} failed: {appended.stderr!r}"
        inode_before = _get_inode(vm, LOG_CORE)
        assert inode_before, f"BEFORE: could not read the inode of {LOG_CORE}"

        # --- When ---
        _maintain(vm)

        # --- Then ---
        lines = _read_file(vm, LOG_CORE).splitlines()
        newest = f"{marker} {total}"
        assert newest in lines, f"AFTER: the newest seeded line {newest!r} is gone; tail={lines[-5:]!r}"
        kept = lines.index(newest) + 1
        assert kept <= _CORE_LOG_CAP, (
            f"AFTER: {kept} lines up to the newest seeded one, want at most {_CORE_LOG_CAP}: core.log was not cut "
            f"(head={lines[:2]!r})"
        )
        assert f"{marker} 1" not in lines, f"AFTER: the oldest seeded line is still there (head={lines[:2]!r})"
        inode_after = _get_inode(vm, LOG_CORE)
        assert inode_after == inode_before, (
            f"AFTER: core.log was replaced, not cut in place (inode before={inode_before!r}, after={inode_after!r})"
        )
        writers_after = _writers_of(vm, LOG_CORE)
        assert writers_after, f"AFTER: no process holds {LOG_CORE} open for writing (before: {writers_before!r})"
    finally:
        # Put back what core.log held before the seed, then what Core wrote after it.
        restore = (
            f"{{ /bin/cat {shlex.quote(backup)}; /usr/bin/awk -v m={shlex.quote(marker)} "
            f"'index($0, m) {{ f = 1; next }} f' {log}; }} "
            f"> {shlex.quote(backup)}.new && /bin/cat {shlex.quote(backup)}.new > {log} && "
            f"/bin/rm -f {shlex.quote(backup)} {shlex.quote(backup)}.new"
        )
        restored = vm.ssh(restore, timeout=60)
        # The later modules on this VM read core.log too.
        assert restored.returncode == 0, f"cannot put {LOG_CORE} back: {restored.stderr!r}"
