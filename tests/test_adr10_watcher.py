"""ADR-10 Phase 4 -- the zero-downtime reload-watcher (daemon thread + background swap).

WHY THIS FILE EXISTS
--------------------
Phase 4 adds a daemon thread (``pfb_reload_watcher``) that waits on a reload SENTINEL
and, on a generation-id ADVANCE, runs the Phase-3 fail-closed ``rebuild_and_swap()``
OFF the query threads -- so a DNSBL data update applies with NO Unbound restart. The
swap is single-flight (coalesced) and RAM-gated (declines fail-closed on a constrained
box, keeping the old snapshot). These tests pin that logic WITHOUT a live Unbound, with
a stubbed builder + a temp sentinel dir.

Per the repo test-coverage rules every transition test asserts the BEFORE-state first
(the OLD snapshot is live) and the AFTER-state second (NEW after a successful swap; OLD
retained after a failed/declined build), so a green proves the trigger CAUSED the change
rather than the end-state happening to hold already. Each branch of every toggle is
covered: RAM gate fits / declines / unknown-RAM; generation absent / non-int / advance /
no-advance; build success / None; kqueue vs the mtime-poll fallback; clean ``deinit``
join. The watcher does NOT auto-run during the normal suite -- it is gated on
``pfb["mod_threading"]`` and only a test that explicitly starts the thread runs it.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import Any

import pytest
import unboundmodule

import pfb_unbound as P

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _snapshot(*, tag: str, counts: int = 0, regex_count: int = 0) -> P.Snapshot:
    """A populated Snapshot with a distinct identity (tag baked into data_db) so a swap
    is observable by object identity AND content."""
    return P.Snapshot(
        data_db={tag: {"log": "1", "index": 0, "important": False}},
        zone_db={},
        white_db={},
        regex_db={},
        allow_regex_db={},
        user_regex_db={},
        user_allow_regex_db={},
        feed_group_index_db={},
        hsts_db={},
        important_rules=False,
        counts=counts,
        regex_count=regex_count,
    )


def _write_generation(path: str, gen: int) -> None:
    """Atomically publish a generation id into the sentinel (mirrors Phase-5 PHP: write
    a temp file then os.replace -- so the watcher's dir-watch sees a RENAME/WRITE)."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write("{}\n".format(gen))
    import os

    os.replace(tmp, path)


def _no_emit(monkeypatch: Any) -> None:
    # rebuild_and_swap re-emits the UI counts on success: it reads pfb["pfb_py_count"] /
    # pfb["pfb_py_regex_count"] (set by init, NOT by the autouse reset fixture) as the
    # emit args, so set them, then stub the writer to a no-op so no file is touched.
    P.pfb["pfb_py_count"] = "pfb_py_count"
    P.pfb["pfb_py_regex_count"] = "pfb_py_regex_count"
    monkeypatch.setattr(P, "dnsbl_emit_count", lambda *a, **k: True)


class _RaisingStderr:
    def write(self, text: str) -> int:
        raise OSError(text)


# The build cost the gate charges per line: a plain line 320 B (the 4.0 decider measured
# 294-302 B traced and 305-313 B of RSS per plain entry), an ABP rule line 828 B. Literal here so
# a change to either charge has to change these tests too (pfblockerng.inc mirrors both).
_PLAIN_LINE_BYTES = 320
_ABP_LINE_BYTES = 828


# --------------------------------------------------------------------------- #
# RAM gate -- fits / declines / unknown-RAM (every branch)
# --------------------------------------------------------------------------- #


class TestRamGate:
    def test_gate_ok_when_ram_fits(self) -> None:
        # 1000 entries -> projected 2 * 1000 * 320 + 64 MiB headroom. Plenty of RAM.
        assert P._reload_ram_gate_ok(1000, total_ram=lambda: 4 * 1024 * 1024 * 1024) is True

    def test_gate_declines_when_ram_insufficient(self) -> None:
        # ABP-scale list on a tiny box: 1.5M entries needs ~786 MiB transient; offer 200 MiB.
        assert P._reload_ram_gate_ok(1_500_000, total_ram=lambda: 200 * 1024 * 1024) is False

    def test_gate_declines_when_ram_unknown(self) -> None:
        # Fail-closed: a platform that cannot report total RAM must NOT build.
        assert P._reload_ram_gate_ok(1000, total_ram=lambda: None) is False

    def test_gate_boundary(self) -> None:
        # Exactly projected + headroom fits; one byte short declines.
        entries = 10
        projected = 2 * entries * _PLAIN_LINE_BYTES + P.RELOAD_RAM_HEADROOM_BYTES
        assert P._reload_ram_gate_ok(entries, total_ram=lambda: projected) is True
        assert P._reload_ram_gate_ok(entries, total_ram=lambda: projected - 1) is False

    def test_total_ram_probe_returns_int_or_none(self) -> None:
        # The real stdlib probe (SC_PHYS_PAGES) must return a non-negative int or None.
        val = P._reload_total_ram_bytes()
        assert val is None or (isinstance(val, int) and val >= 0)


# --------------------------------------------------------------------------- #
# Generation reader -- absent / empty / non-int / integer / first-line-only
# --------------------------------------------------------------------------- #


class TestGenerationReader:
    def test_absent_sentinel_is_none(self, tmp_path: Any) -> None:
        assert P._reload_read_generation(str(tmp_path / "nope")) is None

    def test_empty_sentinel_is_none(self, tmp_path: Any) -> None:
        p = tmp_path / "sentinel"
        p.write_text("")
        assert P._reload_read_generation(str(p)) is None

    def test_non_integer_is_none(self, tmp_path: Any) -> None:
        p = tmp_path / "sentinel"
        p.write_text("not-a-number\n")
        assert P._reload_read_generation(str(p)) is None

    def test_integer_generation_parsed(self, tmp_path: Any) -> None:
        p = tmp_path / "sentinel"
        p.write_text("42\n")
        assert P._reload_read_generation(str(p)) == 42

    def test_only_first_line_used(self, tmp_path: Any) -> None:
        p = tmp_path / "sentinel"
        p.write_text("7\nignored second line\n")
        assert P._reload_read_generation(str(p)) == 7


# --------------------------------------------------------------------------- #
# _reload_run_swap -- gate-ok swaps, gate-declines keeps old, build-fail keeps old
# --------------------------------------------------------------------------- #


class TestRunSwap:
    def test_gate_ok_swaps_old_to_new(self, monkeypatch: Any) -> None:
        _no_emit(monkeypatch)
        monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: 8 * 1024 * 1024 * 1024)
        old = _snapshot(tag="old.example.com", counts=1)
        new = _snapshot(tag="new.example.com", counts=2)
        P._snapshot = old

        assert P._snapshot is old  # BEFORE: old snapshot live.
        assert P._reload_run_swap(lambda: new) is True  # reports the swap happened.
        assert P._snapshot is new  # AFTER: new snapshot installed.
        assert P._snapshot is not old

    def test_gate_declines_keeps_old(self, monkeypatch: Any) -> None:
        # RAM-constrained box: the swap is DECLINED fail-closed; the old snapshot stays
        # live and the builder is NEVER called (no transient build attempted at all).
        _no_emit(monkeypatch)
        monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: 1 * 1024 * 1024)  # 1 MiB
        old = _snapshot(tag="old.example.com", counts=1_000_000)
        P._snapshot = old
        built = {"n": 0}

        def _builder() -> P.Snapshot:
            built["n"] += 1
            return _snapshot(tag="new.example.com")

        assert P._snapshot is old  # BEFORE.
        assert P._reload_run_swap(_builder) is False  # declined -> no swap reported.
        assert P._snapshot is old  # AFTER: declined -> old kept.
        assert built["n"] == 0  # builder never ran (RAM gate is BEFORE the build).

    def test_build_fail_keeps_old(self, monkeypatch: Any) -> None:
        # Gate OK but the builder returns None (bad manifest): rebuild_and_swap is
        # fail-closed, so the old snapshot is retained.
        _no_emit(monkeypatch)
        monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: 8 * 1024 * 1024 * 1024)
        old = _snapshot(tag="old.example.com", counts=1)
        P._snapshot = old

        assert P._snapshot is old  # BEFORE.
        assert P._reload_run_swap(lambda: None) is False  # build failed -> no swap reported.
        assert P._snapshot is old  # AFTER: build failed -> old kept.


# Total RAM that holds exactly 4000 entries (the live set plus the new lists) and the headroom.
_RAM_FOR_4000 = P.RELOAD_RAM_HEADROOM_BYTES + 4000 * _PLAIN_LINE_BYTES
# Total RAM that holds one live entry plus 1333 ABP rule lines and the headroom.
_RAM_FOR_1333_ABP = P.RELOAD_RAM_HEADROOM_BYTES + _PLAIN_LINE_BYTES + 1333 * _ABP_LINE_BYTES


def _publish_lists(tmp_path: Any, feeds: dict[str, int], *, rows: list[str] | None = None, top1m: int = 0) -> str:
    """Publish a manifest naming ``rows`` (default: each feed once) whose raw files hold the given line counts."""
    for raw, lines in feeds.items():
        (tmp_path / raw).write_text("".join("n{}.example.com\n".format(i) for i in range(lines)), encoding="utf-8")
    config: dict[str, Any] = {}
    if top1m:
        config["top1m_enabled"] = True
        (tmp_path / "pfb_py_top1m.txt").write_text(
            "".join("{},t{}.example.com\n".format(i + 1, i) for i in range(top1m)), encoding="utf-8"
        )
    manifest = {
        "version": 1,
        "config": config,
        "feeds": [
            {"raw": raw, "feed": "F{}".format(i), "group": "G", "log_flag": "1"}
            for i, raw in enumerate(rows if rows is not None else list(feeds))
        ],
    }
    path = tmp_path / "pfb_py_sources.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return str(path)


class TestRunSwapSizesTheIncomingLists:
    """The reload's RAM gate projects the live set plus the lists about to be built."""

    def _swap(
        self, monkeypatch: Any, manifest: str, live: int, *, regex: int = 0, ram: int = _RAM_FOR_4000
    ) -> tuple[bool, int]:
        _no_emit(monkeypatch)
        monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: ram)
        P.pfb["pfb_py_sources"] = manifest
        old = P._snapshot = _snapshot(tag="old.example.com", counts=live, regex_count=regex)
        built = {"n": 0}

        def _builder() -> P.Snapshot:
            built["n"] += 1
            return _snapshot(tag="new.example.com")

        swapped = P._reload_run_swap(_builder)
        assert (P._snapshot is not old) == swapped, (
            f"swap reported {swapped}, snapshot replaced {P._snapshot is not old}"
        )
        return swapped, built["n"]

    def test_incoming_lists_that_fit_beside_the_live_set_are_built(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 2000})
        assert self._swap(monkeypatch, manifest, live=2000) == (True, 1)

    def test_incoming_lists_too_big_for_ram_are_declined_while_the_live_set_is_small(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        manifest = _publish_lists(tmp_path, {"big.txt": 4000})
        assert self._swap(monkeypatch, manifest, live=1) == (False, 0)

    def test_a_small_update_is_declined_while_the_live_set_fills_ram(self, tmp_path: Any, monkeypatch: Any) -> None:
        # The live set stays resident while the new one is built.
        manifest = _publish_lists(tmp_path, {"a.txt": 2000})
        assert self._swap(monkeypatch, manifest, live=1_000_000) == (False, 0)

    def test_a_plain_line_is_charged_above_its_measured_cost(self, tmp_path: Any, monkeypatch: Any) -> None:
        # 4000 lines at the old 276 B fit RAM for 3450 lines at 320 B; at 320 B they do not.
        manifest = _publish_lists(tmp_path, {"a.txt": 2000})
        ram = P.RELOAD_RAM_HEADROOM_BYTES + 4000 * 276
        assert self._swap(monkeypatch, manifest, live=2000, ram=ram) == (False, 0)
        assert self._swap(monkeypatch, manifest, live=2000, ram=_RAM_FOR_4000) == (True, 1)

    def test_the_live_regex_count_is_part_of_the_live_set(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 2000})
        assert self._swap(monkeypatch, manifest, live=1999, regex=2) == (False, 0)

    def test_every_raw_file_is_counted(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 1500, "b.txt": 501})
        assert self._swap(monkeypatch, manifest, live=2000) == (False, 0)

    def test_a_raw_file_named_by_two_rows_is_counted_once(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"shared.txt": 1500}, rows=["shared.txt", "shared.txt"])
        assert self._swap(monkeypatch, manifest, live=2500) == (True, 1)

    def test_the_top1m_list_is_counted_when_it_is_on(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 1500}, top1m=501)
        assert self._swap(monkeypatch, manifest, live=2000) == (False, 0)

    def test_an_unterminated_last_line_is_a_line(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 2000})
        with open(tmp_path / "a.txt", "a", encoding="utf-8") as raw:
            raw.write("last.example.com")
        assert self._swap(monkeypatch, manifest, live=2000) == (False, 0)

    def test_a_line_longer_than_its_row_charge_is_charged_its_bytes(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"a.txt": 0})
        (tmp_path / "a.txt").write_bytes(b"||" + b"a" * (3999 * _PLAIN_LINE_BYTES) + b"\n")
        assert self._swap(monkeypatch, manifest, live=1) == (False, 0)

    def test_an_abp_rule_line_is_charged_the_abp_line_cost(self, tmp_path: Any, monkeypatch: Any) -> None:
        manifest = _publish_lists(tmp_path, {"abp.txt": 0})
        rules = "".join("||n{}.example.com^\n".format(i) for i in range(1333))
        (tmp_path / "abp.txt").write_text(rules, encoding="utf-8")
        assert self._swap(monkeypatch, manifest, live=1, ram=_RAM_FOR_1333_ABP) == (True, 1)
        (tmp_path / "abp.txt").write_text(rules + "||last.example.com^\n", encoding="utf-8")
        assert self._swap(monkeypatch, manifest, live=1, ram=_RAM_FOR_1333_ABP) == (False, 0)

    def test_a_subdomain_mask_rule_line_is_classified_without_its_line_end(
        self, tmp_path: Any, monkeypatch: Any
    ) -> None:
        # '.host^' is an ABP rule only as the whole stripped line, as the build reads it.
        manifest = _publish_lists(tmp_path, {"abp.txt": 0})
        rules = "".join(".n{}.example.com^\n".format(i) for i in range(1334))
        (tmp_path / "abp.txt").write_text(rules, encoding="utf-8")
        assert self._swap(monkeypatch, manifest, live=1, ram=_RAM_FOR_1333_ABP) == (False, 0)

    def test_an_unreadable_manifest_keeps_the_live_basis(self, tmp_path: Any, monkeypatch: Any) -> None:
        # The build fails closed on the same manifest; until then the gate charges the live set twice.
        missing = str(tmp_path / "pfb_py_sources.json")
        assert self._swap(monkeypatch, missing, live=2001) == (False, 0)
        assert self._swap(monkeypatch, missing, live=2000) == (True, 1)


# --------------------------------------------------------------------------- #
# The watcher loop -- drive a real thread with a stubbed builder + temp sentinel
# --------------------------------------------------------------------------- #


class _Harness:
    """Run pfb_reload_watcher on a real daemon thread with a counting/blocking stub
    builder and a temp sentinel. Mirrors init's start + deinit's stop/join."""

    def __init__(self, tmp_path: Any, monkeypatch: Any, *, ram_ok: bool = True) -> None:
        import os

        self.sentinel = str(tmp_path / "pfb_py_reload")
        P.pfb["pfb_py_reload"] = self.sentinel
        # ADR-10: the watcher publishes the applied generation here after each swap.
        self.applied = str(tmp_path / "pfb_py_reload.applied")
        P.pfb["pfb_py_reload_applied"] = self.applied
        # Short wait cadence so the kqueue/poll timeout (hence stop observation + the
        # blocking-build release) is prompt and the suite stays fast. Best-effort by
        # design; the generation compare -- not the cadence -- is what drives the swap.
        monkeypatch.setattr(P, "RELOAD_POLL_INTERVAL", 0.05)
        _no_emit(monkeypatch)
        monkeypatch.setattr(
            P,
            "_reload_total_ram_bytes",
            (lambda: 8 * 1024 * 1024 * 1024) if ram_ok else (lambda: 1),
        )
        self.builds: list[int] = []
        self._builder_error: RuntimeError | None = None
        self._gate = threading.Event()
        self._gate.set()  # un-gated by default; tests can clear() to make a build block
        self._lock = threading.Lock()
        # issue #456: the builder SIGNALS each recorded build on this Condition so
        # wait_builds blocks deterministically on the daemon thread instead of polling
        # and hoping -- the latter races (and returns silently) under load.
        self._builds_cond = threading.Condition(self._lock)
        orig_run_swap = P._reload_run_swap
        orig_write_applied = P._reload_write_applied

        def _applied_identity() -> tuple[int, int] | None:
            try:
                stat = os.stat(self.applied)
            except OSError:
                return None
            return stat.st_dev, stat.st_ino

        def _signaling_run_swap(builder: Any) -> bool:
            swapped = orig_run_swap(builder)
            if swapped:
                with self._builds_cond:
                    self._builds_cond.notify_all()
            return swapped

        def _signaling_write_applied(gen: int) -> None:
            before = _applied_identity()
            orig_write_applied(gen)
            after = _applied_identity()
            if after is not None and after != before and self.read_applied() == gen:
                with self._builds_cond:
                    self._builds_cond.notify_all()

        monkeypatch.setattr(P, "_reload_run_swap", _signaling_run_swap)
        monkeypatch.setattr(P, "_reload_write_applied", _signaling_write_applied)
        self.fail = False
        self.os = os
        P.pfb_reload_stop = threading.Event()
        self.thread: Any = None
        # issue #957: count completed reads of the SENTINEL (never the applied-marker
        # path) so a test can wait for "the watcher observed the sentinel >= N times"
        # instead of a fixed sleep and hoping the daemon thread got scheduled in time.
        # Incrementing AFTER orig() returns means "count observed" implies "read done".
        self.sentinel_reads = 0
        orig_read_generation = P._reload_read_generation

        def _counting_read_generation(path: str) -> int | None:
            r = orig_read_generation(path)
            if path == self.sentinel:
                with self._builds_cond:
                    self.sentinel_reads += 1
                    self._builds_cond.notify_all()
            return r

        monkeypatch.setattr(P, "_reload_read_generation", _counting_read_generation)

    def builder(self) -> P.Snapshot | None:
        # Record the generation observed at build time; optionally block to simulate a
        # slow ABP build so a concurrent trigger can be tested for coalescing.
        gen = P._reload_read_generation(self.sentinel) or 0
        with self._builds_cond:
            self.builds.append(gen)
            self._builds_cond.notify_all()  # wake any wait_builds waiter.
        if not self._gate.wait(10.0):
            error = RuntimeError(
                "salvage cap expired / stuck or environment: gated reload-builder release "
                "after 10.0s (observed generation {})".format(gen)
            )
            self._builder_error = error
            raise error
        if self.fail:
            return None
        return _snapshot(tag="gen{}.example.com".format(gen), counts=gen)

    def start(self) -> None:
        # The baseline is read before the thread starts, as init does (issue #5498), so a publish()
        # right after start() is always an advance (issue #957).
        P.pfb["reload_baseline"] = P._reload_read_generation(self.sentinel)
        self.thread = threading.Thread(
            name="pfb_reload_watcher_test", target=P.pfb_reload_watcher, args=(self.builder,), daemon=True
        )
        self.thread.start()

    def publish(self, gen: int) -> None:
        _write_generation(self.sentinel, gen)

    def wait_publish_processed(self, timeout: float = 10.0) -> None:
        # issue #957: block until the watcher has read the sentinel at least twice
        # since this publish. Read c+1 may have STARTED before this publish's
        # os.replace landed (a stale read); read c+2 necessarily started after read
        # c+1's increment, which happened after the counter snapshot below, which
        # happened after the publish -- so read c+2 is guaranteed to observe the
        # post-publish sentinel.
        with self._builds_cond:
            c = self.sentinel_reads
        self.wait_sentinel_reads(c + 2, timeout=timeout)

    def read_applied(self) -> int | None:
        # The applied marker uses the same int-on-first-line format as the sentinel.
        return P._reload_read_generation(self.applied)

    def wait_sentinel_reads(self, n: int, timeout: float = 10.0) -> None:
        # issue #957/#456: block until >= n sentinel reads have completed. The timeout
        # is a deadlock safety-guard only: on expiry FAIL LOUD so a starved daemon
        # surfaces as an honest timeout, not a misleading downstream mismatch.
        with self._builds_cond:
            if not self._builds_cond.wait_for(lambda: self.sentinel_reads >= n, timeout=timeout):
                raise AssertionError(
                    "wait_sentinel_reads timed out after {:.1f}s: expected >= {} sentinel read(s), got {}".format(
                        timeout, n, self.sentinel_reads
                    )
                )

    def wait_snapshot_contains(self, tag: str, timeout: float = 10.0) -> None:
        with self._builds_cond:
            if not self._builds_cond.wait_for(lambda: tag in P._snapshot.data_db, timeout=timeout):
                raise RuntimeError(
                    "wait_snapshot_contains stuck/environment after {:.1f}s: expected {!r} in "
                    "P._snapshot.data_db; actual keys={!r}".format(timeout, tag, sorted(P._snapshot.data_db.keys()))
                )

    def wait_builds(self, n: int, timeout: float = 10.0) -> None:
        # Block on the builder's signal until >= n builds are recorded. The timeout is a
        # deadlock safety-guard only: on expiry FAIL LOUD (issue #456) so a starved daemon
        # surfaces as an honest timeout, not a misleading downstream equality mismatch.
        with self._builds_cond:
            if not self._builds_cond.wait_for(lambda: len(self.builds) >= n, timeout=timeout):
                raise AssertionError(
                    "wait_builds timed out after {:.1f}s: expected >= {} build(s), got {} ({!r})".format(
                        timeout, n, len(self.builds), self.builds
                    )
                )

    def wait_snapshot_changed(self, old: Any, timeout: float = 10.0) -> None:
        with self._builds_cond:
            if not self._builds_cond.wait_for(lambda: P._snapshot is not old, timeout=timeout):
                raise RuntimeError(
                    "wait_snapshot_changed stuck/environment after {:.1f}s: expected P._snapshot "
                    "to differ from {!r}; actual is old snapshot={!r}".format(timeout, old, P._snapshot)
                )

    def wait_applied(self, target: int, timeout: float = 10.0) -> None:
        with self._builds_cond:
            if not self._builds_cond.wait_for(lambda: self.read_applied() == target, timeout=timeout):
                raise RuntimeError(
                    "wait_applied stuck/environment after {:.1f}s: expected applied generation {}; actual={!r}".format(
                        timeout, target, self.read_applied()
                    )
                )

    def stop_join(self, timeout: float = 30.0) -> None:
        P.pfb_reload_stop.set()
        self._gate.set()  # release a blocked build so the thread can exit promptly
        if self.thread is not None:
            self.thread.join(timeout=timeout)
            if self.thread.is_alive():
                raise RuntimeError(
                    "salvage cap expired / stuck or environment: watcher thread {!r} still alive after {:.1f}s".format(
                        self.thread.name, timeout
                    )
                )
        if self._builder_error is not None:
            raise self._builder_error


class TestHarnessWaiterDiagnostics:
    """issue #456: the harness waiters must FAIL LOUD on timeout, never return silently.

    The original flake (TestWatcherLoop::test_single_flight_coalesces_concurrent_triggers)
    came from wait_builds returning silently when the daemon thread was starved, so the
    real symptom -- "the build never happened in time" -- was masked into a misleading
    downstream ``builds == [2, 3]`` equality mismatch. These pin the contract directly:
    snapshot/applied waiters raise descriptive RuntimeErrors; existing build/read waiters
    retain their AssertionError contracts.
    (Against the pre-fix silent-return waiters these tests FAIL -- no exception is raised.)

    issue #957 adds a second contract: start() must not return before the watcher's
    baseline sentinel read, so a publish() immediately after start() can never be
    adopted as the baseline (test_start_waits_for_baseline_read_before_returning pins
    it with a deterministic starved-thread delay).
    """

    def test_wait_builds_raises_on_timeout(self, tmp_path: Any, monkeypatch: Any) -> None:
        # No watcher thread started -> no build is ever recorded. wait_builds must raise.
        h = _Harness(tmp_path, monkeypatch)
        with pytest.raises(AssertionError, match=r"wait_builds timed out.*expected >= 1"):
            h.wait_builds(1, timeout=0.1)

    def test_wait_snapshot_changed_raises_on_timeout(self, tmp_path: Any, monkeypatch: Any) -> None:
        # No swap ever happens -> the snapshot stays the old object. wait_snapshot_changed must raise.
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        with pytest.raises(RuntimeError, match=r"wait_snapshot_changed stuck/environment"):
            h.wait_snapshot_changed(old, timeout=0.1)

    def test_wait_snapshot_changed_returns_when_already_changed(self, tmp_path: Any, monkeypatch: Any) -> None:
        # A swap already visible before waiting must return immediately, even with no wait
        # budget, rather than report a false stuck/environment timeout.
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        new = _snapshot(tag="new.example.com", counts=1)
        P._snapshot = new  # the swap already landed before the waiter is even called.
        h.wait_snapshot_changed(old, timeout=0.0)  # must return, not raise.

    def test_wait_sentinel_reads_raises_on_timeout(self, tmp_path: Any, monkeypatch: Any) -> None:
        # No watcher started -> no sentinel read ever happens. wait_sentinel_reads must raise.
        h = _Harness(tmp_path, monkeypatch)
        with pytest.raises(AssertionError, match=r"wait_sentinel_reads timed out"):
            h.wait_sentinel_reads(1, timeout=0.1)

    def test_wait_snapshot_contains_raises_on_timeout(self, tmp_path: Any, monkeypatch: Any) -> None:
        # No watcher thread -> the tag is never added. wait_snapshot_contains must raise.
        h = _Harness(tmp_path, monkeypatch)
        P._snapshot = _snapshot(tag="old.example.com", counts=0)
        with pytest.raises(RuntimeError, match=r"wait_snapshot_contains stuck/environment"):
            h.wait_snapshot_contains("gen1.example.com", timeout=0.1)

    def test_wait_applied_raises_on_timeout(self, tmp_path: Any, monkeypatch: Any) -> None:
        h = _Harness(tmp_path, monkeypatch)
        with pytest.raises(RuntimeError, match=r"wait_applied stuck/environment"):
            h.wait_applied(1, timeout=0.1)

    def test_applied_write_failure_does_not_signal_stale_marker(self, tmp_path: Any, monkeypatch: Any) -> None:
        h = _Harness(tmp_path, monkeypatch)
        with open(h.applied, "w", encoding="utf-8") as fh:
            fh.write("42\n")
        notifications = 0

        def _record_notification() -> None:
            nonlocal notifications
            notifications += 1

        monkeypatch.setattr(h._builds_cond, "notify_all", _record_notification)

        def _fail_replace(source: str, destination: str) -> None:
            raise OSError("forced marker replace failure")

        monkeypatch.setattr(P.os, "replace", _fail_replace)
        P._reload_write_applied(42)

        assert notifications == 0
        assert h.read_applied() == 42

    def test_wait_snapshot_contains_returns_when_tag_already_present(self, tmp_path: Any, monkeypatch: Any) -> None:
        # An already-present tag must return immediately, even with no wait budget.
        h = _Harness(tmp_path, monkeypatch)
        P._snapshot = _snapshot(tag="gen1.example.com", counts=1)
        h.wait_snapshot_contains("gen1.example.com", timeout=0.0)  # must return, not raise.

    def test_start_waits_for_baseline_read_before_returning(self, tmp_path: Any, monkeypatch: Any) -> None:
        # issue #957: THE PIN for the primary flake. Delay the watcher's FIRST sentinel
        # read (simulating a starved daemon thread under contention) and replay the
        # start()-then-publish() shape every TestWatcherLoop test relies on. Against the
        # pre-fix harness (no start()-blocks-on-baseline-read handshake) this exact
        # sequence FAILS: the publish lands before the delayed baseline read, so the
        # published generation is adopted AS the baseline, no build ever happens, and
        # wait_builds raises its timeout. The handshake makes it deterministic.
        h = _Harness(tmp_path, monkeypatch)
        orig = P._reload_read_generation  # the harness's own counting wrapper.
        delayed_once = threading.Event()

        def _delayed_read(path: str) -> int | None:
            if path == h.sentinel and not delayed_once.is_set():
                delayed_once.set()
                time.sleep(0.15)  # deterministic starved-thread simulation.
            return orig(path)

        monkeypatch.setattr(P, "_reload_read_generation", _delayed_read)  # stacks on the harness wrapper.

        h.start()
        try:
            h.publish(5)
            h.wait_builds(1)
            assert h.builds == [5]
        finally:
            h.stop_join()


class TestWatcherLoop:
    @pytest.mark.parametrize(
        "hostile_stderr",
        [
            pytest.param(None, id="stderr-none"),
            pytest.param(_RaisingStderr(), id="stderr-write-raises"),
        ],
    )
    def test_builder_exception_with_hostile_stderr_keeps_watcher_alive_for_next_generation(
        self, tmp_path: Any, monkeypatch: Any, hostile_stderr: Any
    ) -> None:
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        original_builder = h.builder
        first_failure = threading.Event()
        calls = 0

        def fail_once() -> P.Snapshot:
            nonlocal calls
            calls += 1
            if calls == 1:
                first_failure.set()
                raise RuntimeError("build blew up")
            result = original_builder()
            assert result is not None
            return result

        h.builder = fail_once  # type: ignore[method-assign]
        monkeypatch.setattr(P, "_open_dnsbl_stats_db_if_wanted", lambda: None)
        monkeypatch.setattr(sys, "stderr", hostile_stderr)
        h.start()
        try:
            with h._builds_cond:
                baseline_reads = h.sentinel_reads
            h.publish(1)
            assert first_failure.wait(3.0)
            h.wait_sentinel_reads(baseline_reads + 2, timeout=3.0)
            assert P._snapshot is old
            assert h.read_applied() is None
            assert h.thread.is_alive()

            h.publish(2)
            h.wait_builds(1, timeout=3.0)
            h.wait_snapshot_contains("gen2.example.com", timeout=3.0)
            h.wait_applied(2, timeout=3.0)
            assert h.read_applied() == 2
            assert h.thread.is_alive()
        finally:
            h.stop_join()

    def test_generation_advance_triggers_swap(self, tmp_path: Any, monkeypatch: Any) -> None:
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        h.start()
        try:
            assert P._snapshot is old  # BEFORE: old snapshot live, no advance yet.
            # issue #957: start()'s handshake already waited for the baseline sentinel
            # read (there is no sentinel yet -> baseline None), so no build can have
            # happened -- deterministic immediately, no sleep needed.
            assert h.builds == []  # no sentinel -> no build.

            h.publish(1)  # ADVANCE.
            h.wait_builds(1)
            h.wait_snapshot_changed(old)  # wait_builds returns before the swap completes.
            # AFTER: a new snapshot for generation 1 is installed.
            assert "gen1.example.com" in P._snapshot.data_db
            assert P._snapshot is not old
        finally:
            h.stop_join()
        assert not h.thread.is_alive()  # clean join.

    def test_no_advance_no_swap(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Re-publishing the SAME generation (best-effort duplicate event) must NOT rebuild.
        h = _Harness(tmp_path, monkeypatch)
        h.start()  # no sentinel yet -> baseline generation is None.
        try:
            h.publish(5)  # first ADVANCE (None -> 5): builds once.
            h.wait_builds(1)
            assert h.builds == [5]
            h.publish(5)  # same generation again (duplicate/best-effort event).
            h.wait_publish_processed()  # issue #957: block until the watcher observed it.
            assert h.builds == [5]  # NO additional build for an unchanged generation.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()

    def test_preexisting_generation_adopted_as_baseline_no_build(self, tmp_path: Any, monkeypatch: Any) -> None:
        # A sentinel ALREADY at a generation at startup is the baseline (init loaded the
        # lists synchronously) -- the watcher adopts it WITHOUT a redundant rebuild, and
        # only a FUTURE advance triggers one.
        h = _Harness(tmp_path, monkeypatch)
        h.publish(5)  # sentinel pre-exists at gen 5 BEFORE the watcher starts.
        h.start()
        try:
            # issue #957: start()'s handshake already waited for the baseline sentinel
            # read, so gen 5 was adopted as baseline (no build) before start() returned.
            assert h.builds == []  # baseline adopted, NO build for the pre-existing gen.
            h.publish(6)  # a genuine future advance.
            h.wait_builds(1)
            assert h.builds == [6]  # only the advance past the baseline builds.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()

    def test_single_flight_coalesces_concurrent_triggers(self, tmp_path: Any, monkeypatch: Any) -> None:
        # A trigger arriving DURING a build is coalesced: the build for gen 2 is blocked;
        # gen 3 is published while it runs; after gen 2 completes the watcher re-checks
        # and builds ONCE MORE for gen 3 -- never two builds in parallel.
        h = _Harness(tmp_path, monkeypatch)
        h._gate.clear()  # make builds block until released.
        h.start()
        try:
            h.publish(2)
            h.wait_builds(1)  # the gen-2 build has started and is blocking.
            assert h.builds == [2]

            h.publish(3)  # advance WHILE gen-2 build is in flight.
            # issue #957: the watcher thread is blocked INSIDE the gen-2 builder call on
            # self._gate -- it is the only thread that reads the sentinel or builds, so
            # no further read/build can happen until _gate.set() below releases it. The
            # assert is deterministic the instant publish()'s os.replace returns.
            assert h.builds == [2]  # still single-flight: no parallel gen-3 build.

            h._gate.set()  # release gen-2 build; watcher re-checks -> builds gen-3 once.
            h.wait_builds(2)
            h.wait_snapshot_contains("gen3.example.com")  # wait_builds returns before the swap lands.
            assert h.builds == [2, 3]
            assert "gen3.example.com" in P._snapshot.data_db  # latest generation won.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()

    def test_build_fail_keeps_old_snapshot(self, tmp_path: Any, monkeypatch: Any) -> None:
        h = _Harness(tmp_path, monkeypatch)
        h.fail = True  # builder returns None -> fail-closed.
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        h.start()
        try:
            assert P._snapshot is old  # BEFORE.
            h.publish(9)
            h.wait_builds(1)
            # issue #957: drain_and_swap's NEXT sentinel read only happens once THIS
            # failed build's _reload_run_swap call has returned -- observing one more
            # read proves the fail-closed decision is final, no fixed-time sleep needed.
            with h._builds_cond:
                c = h.sentinel_reads
            h.wait_sentinel_reads(c + 1)
            assert P._snapshot is old  # AFTER: failed build kept the old snapshot.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()

    def test_ram_gate_declines_keeps_old_snapshot(self, tmp_path: Any, monkeypatch: Any) -> None:
        # On a RAM-constrained box the watcher declines: old snapshot kept, builder unused.
        h = _Harness(tmp_path, monkeypatch, ram_ok=False)
        old = _snapshot(tag="old.example.com", counts=1)
        P._snapshot = old
        h.start()
        try:
            assert P._snapshot is old  # BEFORE.
            h.publish(1)
            h.wait_publish_processed()  # issue #957: block until the watcher observed it.
            # The negatives hold at ANY time (the RAM gate declines BEFORE the builder
            # runs) -- the wait only makes them non-vacuous by proving the watcher
            # demonstrably saw the advance rather than never having looked.
            assert P._snapshot is old  # AFTER: declined -> old kept.
            assert h.builds == []  # the builder was never invoked (gate is pre-build).
        finally:
            h.stop_join()
        assert not h.thread.is_alive()

    def test_poll_fallback_path_when_kqueue_absent(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Force the mtime-poll fallback (kqueue unavailable, e.g. Linux/CI) by hiding
        # select.kqueue, and prove the same generation-advance -> swap behaviour holds.
        import select

        monkeypatch.delattr(select, "kqueue", raising=False)
        assert not hasattr(select, "kqueue")
        # Speed the poll so the test does not wait the full default interval.
        monkeypatch.setattr(P, "RELOAD_POLL_INTERVAL", 0.05)
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        h.start()
        try:
            assert P._snapshot is old  # BEFORE.
            h.publish(1)
            h.wait_builds(1)
            h.wait_snapshot_changed(old)  # wait_builds returns before the swap completes.
            assert "gen1.example.com" in P._snapshot.data_db  # AFTER: swapped via poll path.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()  # clean join on the poll path too.

    def test_failed_kqueue_setup_downgrades_to_poll(self, tmp_path: Any, monkeypatch: Any) -> None:
        # kqueue is PRESENT but its setup FAILED (_kq stayed None): the waiter's wait()
        # returns immediately, which would hot-spin the loop. The loop must detect the
        # inactive waiter (is_active() False) and drop to the mtime-poll fallback -- so a
        # generation advance still swaps AND deinit still joins cleanly (no spin).
        monkeypatch.setattr(P._ReloadKqueueWaiter, "is_active", lambda self: False)
        monkeypatch.setattr(P, "RELOAD_POLL_INTERVAL", 0.05)
        h = _Harness(tmp_path, monkeypatch)
        old = _snapshot(tag="old.example.com", counts=0)
        P._snapshot = old
        h.start()
        try:
            assert P._snapshot is old  # BEFORE: failed-kqueue waiter, old snapshot live.
            h.publish(1)
            h.wait_builds(1)
            h.wait_snapshot_changed(old)  # wait_builds returns before the swap completes.
            assert "gen1.example.com" in P._snapshot.data_db  # AFTER: swapped via the poll downgrade.
        finally:
            h.stop_join()
        assert not h.thread.is_alive()  # clean join proves no hot-spin (poll respects stop).

    def test_deinit_joins_watcher_cleanly(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Wire the thread the way init does, then drive deinit's stop/join and assert the
        # thread is gone and the flag cleared (no leaked thread).
        h = _Harness(tmp_path, monkeypatch)
        h.start()
        P.pfb["reload_watcher"] = True
        P.pfb_reload_watcher_thread = h.thread
        P.pfb["python_maxmind"] = False
        try:
            assert h.thread.is_alive()  # BEFORE: watcher running.
            assert P.deinit(0) is True
            # AFTER: deinit set the stop Event, woke + joined the watcher.
            assert not h.thread.is_alive()
            assert P.pfb.get("reload_watcher") is False
        finally:
            h.stop_join()


# --------------------------------------------------------------------------- #
# ADR-10 readiness handshake: the applied-generation marker the watcher publishes
# after each swap (PHP's data fast path waits on it, so the ADR-12 post hook / the
# #51 alert page / the smoke suite observe LIVE lists, not a pending async swap).
# --------------------------------------------------------------------------- #


class TestAppliedMarker:
    def test_write_applied_roundtrips_and_overwrites(self, tmp_path: Any) -> None:
        # The marker is an int on the first line, atomically (re)written in place.
        path = str(tmp_path / "pfb_py_reload.applied")
        P.pfb["pfb_py_reload_applied"] = path
        P._reload_write_applied(5)
        assert P._reload_read_generation(path) == 5
        P._reload_write_applied(9)  # a later swap overwrites.
        assert P._reload_read_generation(path) == 9
        assert not (tmp_path / "pfb_py_reload.applied.tmp").exists()  # no stale temp.

    def test_write_applied_is_noop_when_path_unset(self, monkeypatch: Any) -> None:
        # No marker path configured -> silent no-op, never raises.
        monkeypatch.setitem(P.pfb, "pfb_py_reload_applied", "")
        P._reload_write_applied(3)

    def test_baseline_published_at_startup(self, tmp_path: Any, monkeypatch: Any) -> None:
        # A sentinel already at gen 5 at startup: the watcher adopts it as baseline
        # WITHOUT a rebuild AND publishes 5 as the applied generation, so PHP's first
        # wait-for-apply has a floor (does not block on an absent marker).
        h = _Harness(tmp_path, monkeypatch)
        h.publish(5)
        assert h.read_applied() is None  # BEFORE: no marker yet.
        h.start()
        try:
            h.wait_applied(5)
            assert h.read_applied() == 5  # AFTER: baseline published.
            assert h.builds == []  # baseline adoption did NOT rebuild.
        finally:
            h.stop_join()

    def test_marker_advances_only_on_successful_swap(self, tmp_path: Any, monkeypatch: Any) -> None:
        h = _Harness(tmp_path, monkeypatch)
        P._snapshot = _snapshot(tag="old.example.com", counts=0)
        h.start()
        try:
            assert h.read_applied() is None  # BEFORE: nothing applied (no sentinel yet).
            h.publish(1)
            h.wait_builds(1)
            h.wait_applied(1)
            assert h.read_applied() == 1  # AFTER: marker advanced to the swapped gen.
        finally:
            h.stop_join()

    def test_marker_not_advanced_on_ram_decline(self, tmp_path: Any, monkeypatch: Any) -> None:
        # RAM-constrained box: the swap is DECLINED, so the marker is NOT advanced --
        # PHP's wait then times out and falls back to the restart (fail-safe).
        h = _Harness(tmp_path, monkeypatch, ram_ok=False)
        P._snapshot = _snapshot(tag="old.example.com", counts=1_000_000)
        h.start()
        try:
            h.publish(7)
            h.wait_publish_processed()  # issue #957: block until the watcher observed it.
            assert h.read_applied() is None  # declined -> never written.
        finally:
            h.stop_join()

    def test_marker_not_advanced_on_build_fail(self, tmp_path: Any, monkeypatch: Any) -> None:
        # Gate OK but the build returns None (bad manifest): fail-closed, marker stays.
        h = _Harness(tmp_path, monkeypatch)
        h.fail = True
        P._snapshot = _snapshot(tag="old.example.com", counts=0)
        h.start()
        try:
            h.publish(3)
            h.wait_builds(1)  # the builder ran (returned None).
            # issue #957: same reasoning as test_build_fail_keeps_old_snapshot -- one
            # more sentinel read proves drain_and_swap's fail-closed decision is final.
            with h._builds_cond:
                c = h.sentinel_reads
            h.wait_sentinel_reads(c + 1)
            assert h.read_applied() is None  # build failed -> marker not advanced.
        finally:
            h.stop_join()


class TestReloadPublishedWhileTheModuleStarts:
    """issue #5498: init reads the lists before it starts the watcher. A reload published between the two is built."""

    @pytest.mark.parametrize("before", [None, 4], ids=["no reload yet", "a reload before the start"])
    def test_it_is_built_and_then_marked_applied(self, tmp_path: Any, monkeypatch: Any, before: int | None) -> None:
        def publish_list(domain: str) -> None:
            _publish_lists(tmp_path, {"a.txt": 0})
            (tmp_path / "a.txt").write_text(domain + "\n", encoding="utf-8")

        sentinel = str(tmp_path / "pfb_py_reload")
        if before is not None:
            _write_generation(sentinel, before)
        publish_list("old.example.com")
        (tmp_path / "pfb_unbound.ini").write_text("[MAIN]\npython_enable = true\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(sys, "stderr", sys.stderr)  # init replaces it
        monkeypatch.setattr(P, "RELOAD_POLL_INTERVAL", 0.05)
        monkeypatch.setattr(P, "_reload_total_ram_bytes", lambda: 8 * 1024 * 1024 * 1024)
        for key in ("mod_maxminddb_e", "mod_threading_e", "mod_sqlite3_e"):
            P.pfb[key] = "stub"
        P.pfb["mod_sqlite3"] = False
        P.pfb["mod_threading"] = True

        # The watcher marks a generation once at its start and once after each swap: record what serves at each mark.
        marks: list[tuple[int, list[str]]] = []
        marked = threading.Event()
        write_applied = P._reload_write_applied

        def record_mark(gen: int) -> None:
            write_applied(gen)
            marks.append((gen, sorted(P._snapshot.data_db)))
            if gen == 5:
                marked.set()

        monkeypatch.setattr(P, "_reload_write_applied", record_mark)
        install = P.rebuild_and_swap
        published = False

        def install_then_publish(build: Any, **kwargs: Any) -> bool:
            nonlocal published
            installed = install(build, **kwargs)
            if not published:
                published = True
                assert list(P._snapshot.data_db) == ["old.example.com"], "before-state: init built the old list"
                publish_list("new.example.com")
                _write_generation(sentinel, 5)
            return installed

        monkeypatch.setattr(P, "rebuild_and_swap", install_then_publish)
        try:
            assert P.init_standard(0, unboundmodule.module_env()) is True
            assert marked.wait(10.0), "the watcher never marked generation 5"
        finally:
            P.deinit(0)

        start_mark = [] if before is None else [(before, ["old.example.com"])]
        assert marks == [*start_mark, (5, ["new.example.com"])]
