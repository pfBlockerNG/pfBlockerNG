<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * ADR-43 Phase 2 — Pure due-ledger library.
 *
 * Tests the clock-and-seed-injectable due-ledger helpers defined in
 * pfblockerng_extra.inc. The library is unreferenced by production code this
 * phase; Phase 4 will wire it into the cron tick.
 *
 * Functions under test:
 *   pfb_due_ledger_seeded_jitter(string $job_key, string $seed, int $max): int
 *   pfb_due_ledger_is_due_from_entry(?array $entry, int $now): bool
 *   pfb_due_ledger_read_entry(string $job_key, string $ledger_dir): ?array
 *   pfb_due_ledger_write_entry(string $job_key, array $entry, string $ledger_dir): bool
 *   pfb_due_ledger_is_due(string $job_key, int $interval, int $now,
 *                          string $seed, int $jitter_max, string $ledger_dir): bool
 *   pfb_due_ledger_is_pending(string $job_key, string $ledger_dir): bool
 *   pfb_due_ledger_set_pending(string $job_key, string $ledger_dir, float $timeout_s = 5.0,
 *                          array $io = []): void
 *   pfb_due_ledger_mark_ran(string $job_key, int $interval, int $now,
 *                            string $seed, int $jitter_max, string $ledger_dir): void
 *   pfb_due_ledger_mark_ran_anchored(string $job_key, int $interval, int $now,
 *                            string $seed, int $jitter_max, string $ledger_dir): void
 *
 * Coverage mandate (CLAUDE.md §"Test coverage") — every branch:
 *   seeded_jitter:        max > 0 ⇒ [1, max]; max = 0 ⇒ 0; deterministic; different jobs differ.
 *   is_due_from_entry:    NULL ⇒ TRUE; next_due ≤ now ⇒ TRUE; next_due > now ⇒ FALSE.
 *   read/write round-trip: read(write(x)) == x; second job preserved; corrupt ⇒ NULL.
 *   is_due / mark_ran:   absent ⇒ due with non-zero stable jitter; future ⇒ not due;
 *                         past ⇒ due (catch-up); missed window ⇒ exactly one due;
 *                         two jobs keep independent jitters.
 *   mark_ran_anchored (issue #573 phase-creep fix): missed-by-a-fraction ⇒ anchors
 *                         on the previous next_due (zero cumulative slip, contrasted
 *                         against plain mark_ran's drift); absent entry / next_due=0
 *                         placeholder / future next_due (skew guard) / catch-up
 *                         (> 1 interval late) all fall back to base = now; jitter
 *                         rides the anchored base.
 *
 * All tests use injected now/seed (never time()/rand()) — deterministic on any clock.
 *
 * Fixed constants used throughout (pre-verified by unit, not re-derived at runtime):
 *   seed='test-seed', job='dcc', max=86400  ⇒  seeded_jitter = 35079
 *   seed='test-seed', job='bl',  max=86400  ⇒  seeded_jitter = 79870
 *
 * Readers do not lock pfb_due_ledger.json. Writers replace that file whole by
 * renaming a staged file under the sidecar lock pfb_due_ledger.json.lock, so a
 * LOCK_EX held on the JSON file does not hide it. read_entry returns the
 * on-disk entry, is_due and is_pending answer from that entry, and read_cache
 * returns the stored document. set_pending records pending_apply and keeps
 * last_run, next_due, and jitter; its $timeout_s bounds only the sidecar lock.
 * An absent file and corrupt JSON still return NULL from read_entry. The
 * contended reads below use a real second process that holds LOCK_EX until
 * this process kills it.
 */
final class DueLedgerTest extends TestCase
{
	// -----------------------------------------------------------------------
	// Fixed test constants.
	// -----------------------------------------------------------------------

	/** Per-test seed value — stable across all runs. */
	private const SEED = 'test-seed';

	/** Jitter max: 86400 seconds (24 hours) — matches the dcc/bl spread. */
	private const MAX  = 86400;

	/** Pre-computed seeded_jitter('dcc', SEED, MAX) = 35079. */
	private const JITTER_DCC = 35079;

	/** Pre-computed seeded_jitter('bl', SEED, MAX) = 79870. */
	private const JITTER_BL  = 79870;

	/** Arbitrary fixed "now" epoch (2025-07-15 00:00:00 UTC). */
	private const NOW = 1752537600;

	/** Typical daily interval (86400 s). */
	private const INTERVAL_DAILY = 86400;

	// -----------------------------------------------------------------------
	// Filesystem sandbox for I/O tests.
	// -----------------------------------------------------------------------

	private string $dir;

	/** Pid of a live lock-holder child, reaped on the way out. */
	private ?int $lockHolderPid = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_ledger_test_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		if ($this->lockHolderPid !== NULL) {
			$this->releaseLockHolder($this->lockHolderPid);
		}
		rmdir_recursive($this->dir);
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_seeded_jitter — pure, no I/O.
	// -----------------------------------------------------------------------

	/**
	 * seeded_jitter is deterministic: same (job_key, seed, max) ⇒ same offset.
	 *
	 * Scenario:
	 *   Given job_key='dcc', seed=SEED, max=MAX.
	 *   When  seeded_jitter called twice with identical args.
	 *   Then  both calls return the same value.
	 */
	public function testSeededJitterIsDeterministic(): void
	{
		$j1 = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);
		$j2 = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);

		$this->assertSame($j1, $j2,
			'seeded_jitter must return the same value for identical (job_key, seed, max)');
	}

	/**
	 * seeded_jitter produces the expected value for our test constants.
	 *
	 * This pins the concrete output so a change to the algorithm is visible.
	 * Pre-computed: abs(crc32("test-seed:dcc")) % 86400 + 1 = 35079.
	 *
	 * Scenario:
	 *   Given job_key='dcc', seed=SEED, max=MAX.
	 *   When  seeded_jitter called.
	 *   Then  result = JITTER_DCC = 35079.
	 */
	public function testSeededJitterMatchesPrecomputedValue(): void
	{
		$j = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);

		$this->assertSame(self::JITTER_DCC, $j,
			'seeded_jitter(\'dcc\', SEED, MAX) expected ' . self::JITTER_DCC . ' got ' . $j);
	}

	/**
	 * seeded_jitter returns a non-zero value when max > 0.
	 *
	 * The [1, max] range (not [0, max]) guarantees non-zero jitter for every job:
	 * if some jobs had zero jitter they would all share next_due=now+interval,
	 * producing a stampede at the same time.
	 *
	 * Scenario:
	 *   Given max = MAX (> 0).
	 *   When  seeded_jitter called for any job key.
	 *   Then  result > 0 (never zero).
	 */
	public function testSeededJitterIsNonZeroWhenMaxPositive(): void
	{
		$j = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);

		$this->assertGreaterThan(0, $j,
			'seeded_jitter with max > 0 must return a non-zero offset; got ' . $j);
	}

	/**
	 * seeded_jitter returns 0 when max = 0 (jitter disabled).
	 *
	 * Scenario:
	 *   Given max = 0.
	 *   When  seeded_jitter called.
	 *   Then  result = 0 (jitter disabled).
	 */
	public function testSeededJitterIsZeroWhenMaxIsZero(): void
	{
		$j = pfb_due_ledger_seeded_jitter('dcc', self::SEED, 0);

		$this->assertSame(0, $j,
			'seeded_jitter with max = 0 must return 0; got ' . $j);
	}

	/**
	 * seeded_jitter is within the [1, max] range when max > 0.
	 *
	 * Scenario:
	 *   Given max = MAX.
	 *   When  seeded_jitter called.
	 *   Then  1 ≤ result ≤ max.
	 */
	public function testSeededJitterIsWithinRange(): void
	{
		$j = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);

		$this->assertGreaterThanOrEqual(1, $j,
			'seeded_jitter must be ≥ 1; got ' . $j);
		$this->assertLessThanOrEqual(self::MAX, $j,
			'seeded_jitter must be ≤ max (' . self::MAX . '); got ' . $j);
	}

	/**
	 * Different job keys with the same seed produce different offsets.
	 *
	 * This is the no-stampede guarantee: if all jobs shared the same jitter,
	 * they would all fire at the same minute after a boot, hitting the same
	 * upstream feeds simultaneously. Different offsets spread the load.
	 *
	 * Scenario:
	 *   Given seed=SEED, max=MAX.
	 *   When  seeded_jitter called for 'dcc' and 'bl'.
	 *   Before: verify 'dcc' offset (JITTER_DCC = 35079) is itself non-zero.
	 *   After:  'bl' offset (JITTER_BL = 79870) differs from 'dcc'.
	 */
	public function testSeededJitterDifferentJobsYieldDifferentOffsets(): void
	{
		$j_dcc = pfb_due_ledger_seeded_jitter('dcc', self::SEED, self::MAX);
		$j_bl  = pfb_due_ledger_seeded_jitter('bl',  self::SEED, self::MAX);

		// Before: pin the 'dcc' value first so a change to 'dcc' is caught.
		$this->assertSame(self::JITTER_DCC, $j_dcc,
			'dcc jitter must be JITTER_DCC; got ' . $j_dcc);

		// After: 'bl' must differ from 'dcc' (spread, not stampede).
		$this->assertSame(self::JITTER_BL, $j_bl,
			'bl jitter must be JITTER_BL; got ' . $j_bl);

		$this->assertNotSame($j_dcc, $j_bl,
			'dcc (' . $j_dcc . ') and bl (' . $j_bl . ') must have different jitter offsets');
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_is_due_from_entry — pure, no I/O.
	// -----------------------------------------------------------------------

	/**
	 * Issue #4098: a job recorded as run while the clock was ahead is due, one recorded a moment after this tick started is not.
	 * In the first 30 minutes after a boot it is the clock that may be behind, so nothing is due before its time.
	 */
	public function testAJobRecordedWhileTheClockWasAheadIsDueOnceTheBoxIsUpHalfAnHour(): void
	{
		$now = 1700000000;
		$saved = $GLOBALS['pfb'] ?? NULL;
		try {
			foreach ([0 => FALSE, 1799 => FALSE, 1800 => TRUE, 864000 => TRUE] as $uptime => $due) {
				$GLOBALS['pfb']['uptime'] = $uptime;
				$this->assertSame($due, pfb_due_ledger_is_due_from_entry(['last_run' => $now + 86400, 'next_due' => $now + 87300, 'jitter' => 0], $now), "up {$uptime} s");
				$this->assertFalse(pfb_due_ledger_is_due_from_entry(['last_run' => $now + 5, 'next_due' => $now + 905, 'jitter' => 0], $now));
				$this->assertTrue(pfb_due_ledger_is_due_from_entry(['last_run' => $now - 900, 'next_due' => $now, 'jitter' => 0], $now));
			}
		} finally {
			$GLOBALS['pfb'] = $saved;
		}
	}

	/**
	 * Absent entry (null) ⇒ is_due_from_entry returns TRUE.
	 *
	 * An absent entry represents a new install or a wiped RAM-disk (issue #468).
	 * The job must run on the next tick; the seeded jitter is applied in mark_ran.
	 *
	 * Scenario:
	 *   Given entry = NULL (absent).
	 *   When  is_due_from_entry(NULL, now).
	 *   Then  returns TRUE.
	 */
	public function testIsDueFromNullEntryReturnsTrue(): void
	{
		$result = pfb_due_ledger_is_due_from_entry(NULL, self::NOW);

		$this->assertTrue($result,
			'absent entry (NULL) must return TRUE — job is due; got FALSE');
	}

	/**
	 * Entry with next_due in the past ⇒ is_due_from_entry returns TRUE (catch-up).
	 *
	 * A missed window (e.g. box was offline) means next_due < now. The job catches
	 * up on the next tick — runs once, not repeatedly.
	 *
	 * Scenario:
	 *   Given entry with next_due = now - 1 (one second in the past).
	 *   When  is_due_from_entry(entry, now).
	 *   Then  returns TRUE (catch-up: next_due in the past).
	 */
	public function testIsDueFromEntryWithPastNextDueReturnsTrue(): void
	{
		$entry = ['last_run' => self::NOW - 86400, 'next_due' => self::NOW - 1, 'jitter' => 0];

		$result = pfb_due_ledger_is_due_from_entry($entry, self::NOW);

		$this->assertTrue($result,
			'entry with next_due = now - 1 must be due; got FALSE. ' .
			'next_due=' . $entry['next_due'] . ' now=' . self::NOW);
	}

	/**
	 * Entry with next_due exactly at now ⇒ is_due_from_entry returns TRUE.
	 *
	 * next_due == now means the job is due on this tick (≤ now is the rule).
	 *
	 * Scenario:
	 *   Given entry with next_due = now.
	 *   When  is_due_from_entry(entry, now).
	 *   Then  returns TRUE (boundary: exactly at now is due).
	 */
	public function testIsDueFromEntryAtExactNowReturnsTrue(): void
	{
		$entry = ['last_run' => self::NOW - 86400, 'next_due' => self::NOW, 'jitter' => 0];

		$result = pfb_due_ledger_is_due_from_entry($entry, self::NOW);

		$this->assertTrue($result,
			'entry with next_due = now must be due (boundary ≤); got FALSE');
	}

	/**
	 * Entry with next_due in the future ⇒ is_due_from_entry returns FALSE.
	 *
	 * Before-and-after: first assert past ⇒ TRUE, then assert future ⇒ FALSE,
	 * confirming the boundary is real.
	 *
	 * Scenario:
	 *   Given entry with next_due = now + 3600 (one hour in the future).
	 *   Before: advance now past next_due (next_due - 1 ≤ next_due - 1) ⇒ TRUE.
	 *   After:  now = now (next_due > now) ⇒ FALSE.
	 */
	public function testIsDueFromEntryWithFutureNextDueReturnsFalse(): void
	{
		$next_due = self::NOW + 3600;
		$entry    = ['last_run' => self::NOW - 86400, 'next_due' => $next_due, 'jitter' => 3600];

		// Before: at next_due-1 the entry is still not due... wait, that's same direction.
		// Verify: at now = next_due the entry IS due.
		$this->assertTrue(
			pfb_due_ledger_is_due_from_entry($entry, $next_due),
			'at now = next_due the entry must be due; got FALSE'
		);

		// After: at now = next_due - 1 the entry is NOT due.
		$this->assertFalse(
			pfb_due_ledger_is_due_from_entry($entry, $next_due - 1),
			'at now = next_due - 1 the entry must NOT be due; got TRUE. ' .
			'next_due=' . $next_due . ' now=' . ($next_due - 1)
		);
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_read_entry / pfb_due_ledger_write_entry — I/O.
	// -----------------------------------------------------------------------

	/**
	 * Read from absent directory / file ⇒ read_entry returns NULL.
	 *
	 * Scenario:
	 *   Given no pfb_due_ledger.json in $this->dir.
	 *   When  read_entry('dcc', dir).
	 *   Then  returns NULL.
	 */
	public function testReadEntryAbsentFileReturnsNull(): void
	{
		$result = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNull($result,
			'read_entry on absent file must return NULL; got ' . var_export($result, TRUE));
	}

	/**
	 * Write then read returns the same entry (round-trip).
	 *
	 * Scenario:
	 *   Given a crafted entry for 'dcc'.
	 *   When  write_entry('dcc', entry, dir) then read_entry('dcc', dir).
	 *   Then  read returns the same entry.
	 */
	public function testRoundTripReadAfterWriteEqualsOriginal(): void
	{
		$entry = ['last_run' => self::NOW, 'next_due' => self::NOW + 86400, 'jitter' => 3600];

		pfb_due_ledger_write_entry('dcc', $entry, $this->dir);
		$read = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNotNull($read,
			'read_entry after write_entry must not return NULL');
		$this->assertSame($entry['last_run'], $read['last_run'],
			'round-trip: last_run expected ' . $entry['last_run'] . ' got ' . $read['last_run']);
		$this->assertSame($entry['next_due'], $read['next_due'],
			'round-trip: next_due expected ' . $entry['next_due'] . ' got ' . $read['next_due']);
		$this->assertSame($entry['jitter'], $read['jitter'],
			'round-trip: jitter expected ' . $entry['jitter'] . ' got ' . $read['jitter']);
	}

	/**
	 * Writing a second job preserves the first job's entry.
	 *
	 * Scenario:
	 *   Given 'dcc' entry written.
	 *   When  'bl' entry written to the same ledger file.
	 *   Then  reading 'dcc' still returns the original entry.
	 */
	public function testWriteSecondJobPreservesFirstJob(): void
	{
		$entry_dcc = ['last_run' => self::NOW, 'next_due' => self::NOW + 86400, 'jitter' => 100];
		$entry_bl  = ['last_run' => self::NOW, 'next_due' => self::NOW + 172800, 'jitter' => 200];

		pfb_due_ledger_write_entry('dcc', $entry_dcc, $this->dir);
		pfb_due_ledger_write_entry('bl',  $entry_bl,  $this->dir);

		$read_dcc = pfb_due_ledger_read_entry('dcc', $this->dir);
		$read_bl  = pfb_due_ledger_read_entry('bl',  $this->dir);

		$this->assertNotNull($read_dcc,
			'dcc entry must still exist after writing bl');
		$this->assertSame($entry_dcc['next_due'], $read_dcc['next_due'],
			'dcc next_due preserved; expected ' . $entry_dcc['next_due'] . ' got ' . $read_dcc['next_due']);

		$this->assertNotNull($read_bl,
			'bl entry must be readable after write');
		$this->assertSame($entry_bl['next_due'], $read_bl['next_due'],
			'bl next_due correct; expected ' . $entry_bl['next_due'] . ' got ' . $read_bl['next_due']);
	}

	/**
	 * Absent job key in a populated ledger ⇒ read_entry returns NULL.
	 *
	 * Scenario:
	 *   Given 'dcc' entry exists in the ledger.
	 *   When  read_entry('missing_job', dir).
	 *   Then  returns NULL (key absent).
	 */
	public function testReadEntryMissingKeyReturnsNull(): void
	{
		$entry = ['last_run' => self::NOW, 'next_due' => self::NOW + 86400, 'jitter' => 100];
		pfb_due_ledger_write_entry('dcc', $entry, $this->dir);

		$result = pfb_due_ledger_read_entry('missing_job', $this->dir);

		$this->assertNull($result,
			'read_entry for a key not in the ledger must return NULL; got ' . var_export($result, TRUE));
	}

	/**
	 * Corrupt JSON file ⇒ read_entry returns NULL (fail-safe treated as absent).
	 *
	 * A corrupt or partially-written ledger file (e.g. from a crash between write
	 * and rename) must not cause a fatal error. The fail-safe: treat as absent
	 * and run the job now.
	 *
	 * Scenario:
	 *   Given pfb_due_ledger.json contains non-JSON garbage.
	 *   When  read_entry('dcc', dir).
	 *   Then  returns NULL (corrupt ⇒ absent ⇒ due-now).
	 */
	public function testCorruptLedgerFileReturnsNull(): void
	{
		file_put_contents($this->dir . '/pfb_due_ledger.json', 'not valid json {{{{');

		$result = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNull($result,
			'corrupt JSON ledger must return NULL; got ' . var_export($result, TRUE));
	}

	/**
	 * Partially-written (truncated) JSON ⇒ read_entry returns NULL (fail-safe).
	 *
	 * Scenario:
	 *   Given pfb_due_ledger.json is truncated mid-object.
	 *   When  read_entry('dcc', dir).
	 *   Then  returns NULL.
	 */
	public function testTruncatedLedgerFileReturnsNull(): void
	{
		file_put_contents($this->dir . '/pfb_due_ledger.json', '{"dcc":{"last_run":');

		$result = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNull($result,
			'truncated JSON ledger must return NULL; got ' . var_export($result, TRUE));
	}

	/**
	 * Ledger entry with missing fields ⇒ read_entry returns NULL (malformed).
	 *
	 * An entry written by old code or corrupted in place that lacks one of the
	 * required integer fields must be treated as absent (fail-safe).
	 *
	 * Scenario:
	 *   Given ledger contains a 'dcc' entry missing the 'jitter' field.
	 *   When  read_entry('dcc', dir).
	 *   Then  returns NULL.
	 */
	public function testMalformedEntryMissingFieldReturnsNull(): void
	{
		// Write a ledger with a malformed entry directly (no jitter field).
		file_put_contents(
			$this->dir . '/pfb_due_ledger.json',
			json_encode(['dcc' => ['last_run' => self::NOW, 'next_due' => self::NOW + 86400]])
		);

		$result = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNull($result,
			'entry missing required field must return NULL; got ' . var_export($result, TRUE));
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_is_due + pfb_due_ledger_mark_ran — composite (I/O).
	// -----------------------------------------------------------------------

	/**
	 * Absent ledger ⇒ is_due returns TRUE with non-zero, stable jitter after mark_ran.
	 *
	 * This is the boot-after-wipe scenario (issue #468 RAM-disk): no ledger exists,
	 * so the job is due immediately. After mark_ran the stored jitter is non-zero
	 * (spread) and deterministic (stable same seed ⇒ same jitter on every boot).
	 *
	 * Scenario:
	 *   Given no ledger file.
	 *   When  is_due('dcc', interval, now, seed, max, dir).
	 *   Then  is_due = TRUE.
	 *   When  mark_ran('dcc', interval, now, seed, max, dir).
	 *   Then  stored jitter = JITTER_DCC (non-zero, deterministic).
	 */
	public function testAbsentLedgerIsDueAndMarkRanAppliesNonZeroStableJitter(): void
	{
		// Given: no ledger file.
		$is_due_before = pfb_due_ledger_is_due(
			'dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir
		);

		// Then: due (absent ⇒ TRUE).
		$this->assertTrue($is_due_before,
			'absent ledger: is_due must be TRUE; got FALSE');

		// When: mark_ran.
		pfb_due_ledger_mark_ran(
			'dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir
		);

		// Then: stored jitter is non-zero and matches the pre-computed constant.
		$entry = pfb_due_ledger_read_entry('dcc', $this->dir);
		$this->assertNotNull($entry,
			'entry must exist after mark_ran');
		$this->assertGreaterThan(0, $entry['jitter'],
			'jitter after mark_ran must be non-zero; got ' . $entry['jitter']);
		$this->assertSame(self::JITTER_DCC, $entry['jitter'],
			'jitter must be deterministic (JITTER_DCC); expected ' . self::JITTER_DCC .
			' got ' . $entry['jitter']);
	}

	/**
	 * After mark_ran with a future next_due ⇒ is_due returns FALSE (not double-running).
	 *
	 * Scenario:
	 *   Given no ledger.
	 *   Before: is_due = TRUE (absent).
	 *   When:   mark_ran with large interval.
	 *   After:  is_due = FALSE (next_due is in the future).
	 */
	public function testAfterMarkRanIsDueReturnsFalse(): void
	{
		// Before: absent ⇒ due.
		$this->assertTrue(
			pfb_due_ledger_is_due('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir),
			'before mark_ran: is_due must be TRUE (absent)'
		);

		// When: mark_ran at NOW with a daily interval + jitter.
		pfb_due_ledger_mark_ran('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir);

		// After: next_due = NOW + 86400 + JITTER_DCC = NOW + 121479, which is in the future.
		$still_now = self::NOW;
		$this->assertFalse(
			pfb_due_ledger_is_due('dcc', self::INTERVAL_DAILY, $still_now, self::SEED, self::MAX, $this->dir),
			'after mark_ran: is_due must be FALSE (next_due is in the future at NOW). ' .
			'next_due=' . (self::NOW + self::INTERVAL_DAILY + self::JITTER_DCC) . ' now=' . $still_now
		);
	}

	/**
	 * Missed window ⇒ exactly ONE catch-up run; mark_ran prevents double-run.
	 *
	 * A job whose next_due has passed (simulating a missed cron window) is due
	 * exactly once. After mark_ran, the next_due advances past now, so a second
	 * is_due call returns FALSE — no double-run.
	 *
	 * Scenario:
	 *   Given a ledger entry with next_due = NOW - 1 (past; missed window).
	 *   Before: is_due = TRUE (catch-up).
	 *   When:   mark_ran at NOW.
	 *   After:  is_due = FALSE (next_due advanced past NOW).
	 */
	public function testMissedWindowExactlyOneDue(): void
	{
		// Arrange: write a stale entry with next_due in the past.
		$stale = [
			'last_run' => self::NOW - 2 * 86400,
			'next_due' => self::NOW - 1,	// missed window
			'jitter'   => 0,
		];
		pfb_due_ledger_write_entry('dcc', $stale, $this->dir);

		// Before: catch-up — is_due must be TRUE.
		$this->assertTrue(
			pfb_due_ledger_is_due('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir),
			'missed window: is_due must be TRUE (catch-up). ' .
			'next_due=' . $stale['next_due'] . ' now=' . self::NOW
		);

		// When: mark_ran records the run.
		pfb_due_ledger_mark_ran('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir);

		// After: next_due = NOW + 86400 + JITTER_DCC; is_due must be FALSE (no double-run).
		$this->assertFalse(
			pfb_due_ledger_is_due('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir),
			'after mark_ran: is_due must be FALSE (no double-run). ' .
			'next_due=' . (self::NOW + self::INTERVAL_DAILY + self::JITTER_DCC) . ' now=' . self::NOW
		);
	}

	/**
	 * Corrupt ledger file ⇒ is_due returns TRUE (fail-safe: treat as absent).
	 *
	 * A partially-written ledger (e.g. crash between write and rename, or fs error)
	 * must not block the job. Corruption ⇒ absent ⇒ due-now.
	 *
	 * Scenario:
	 *   Given pfb_due_ledger.json contains invalid JSON.
	 *   When  is_due('dcc', interval, now, seed, max, dir).
	 *   Then  returns TRUE (fail-safe).
	 */
	public function testCorruptLedgerIsDueFailSafe(): void
	{
		file_put_contents($this->dir . '/pfb_due_ledger.json', 'garbage { corrupted }');

		$result = pfb_due_ledger_is_due(
			'dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir
		);

		$this->assertTrue($result,
			'corrupt ledger: is_due must be TRUE (fail-safe absent); got FALSE');
	}

	/**
	 * Two different jobs have different stable jitters (no synchronised stampede).
	 *
	 * Both jobs run now (absent ⇒ due), call mark_ran, and end up with different
	 * next_due values. This is the anti-stampede guarantee: after a boot-wipe, the
	 * tick runs all jobs once (absent ⇒ due), but their next_due values are spread
	 * by the per-job seeded jitter, preventing a future simultaneous hit.
	 *
	 * Scenario:
	 *   Given no ledger (fresh boot after wipe).
	 *   When  mark_ran for 'dcc' and 'bl' at the same NOW.
	 *   Then  dcc.jitter ≠ bl.jitter and dcc.next_due ≠ bl.next_due.
	 */
	public function testTwoDifferentJobsYieldDifferentNextDueAfterMarkRan(): void
	{
		pfb_due_ledger_mark_ran('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir);
		pfb_due_ledger_mark_ran('bl',  self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir);

		$entry_dcc = pfb_due_ledger_read_entry('dcc', $this->dir);
		$entry_bl  = pfb_due_ledger_read_entry('bl',  $this->dir);

		$this->assertNotNull($entry_dcc, 'dcc entry must exist after mark_ran');
		$this->assertNotNull($entry_bl,  'bl  entry must exist after mark_ran');

		// Both jitters must be non-zero.
		$this->assertGreaterThan(0, $entry_dcc['jitter'],
			'dcc jitter must be non-zero; got ' . $entry_dcc['jitter']);
		$this->assertGreaterThan(0, $entry_bl['jitter'],
			'bl jitter must be non-zero; got ' . $entry_bl['jitter']);

		// The two jitters must differ (anti-stampede).
		$this->assertNotSame($entry_dcc['jitter'], $entry_bl['jitter'],
			'dcc jitter (' . $entry_dcc['jitter'] . ') and bl jitter (' .
			$entry_bl['jitter'] . ') must differ to prevent a synchronised stampede');

		// The two next_due values must therefore differ.
		$this->assertNotSame($entry_dcc['next_due'], $entry_bl['next_due'],
			'dcc next_due (' . $entry_dcc['next_due'] . ') and bl next_due (' .
			$entry_bl['next_due'] . ') must differ');
	}

	/**
	 * mark_ran sets last_run = now and next_due = now + interval + jitter.
	 *
	 * Scenario:
	 *   Given no ledger.
	 *   When  mark_ran('dcc', INTERVAL_DAILY, NOW, SEED, MAX, dir).
	 *   Then  entry.last_run = NOW, entry.next_due = NOW + INTERVAL_DAILY + JITTER_DCC.
	 */
	public function testMarkRanSetsCorrectLastRunAndNextDue(): void
	{
		pfb_due_ledger_mark_ran('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir);

		$entry = pfb_due_ledger_read_entry('dcc', $this->dir);
		$this->assertNotNull($entry, 'entry must exist after mark_ran');

		$expected_next_due = self::NOW + self::INTERVAL_DAILY + self::JITTER_DCC;

		$this->assertSame(self::NOW, $entry['last_run'],
			'last_run expected NOW (' . self::NOW . ') got ' . $entry['last_run']);
		$this->assertSame($expected_next_due, $entry['next_due'],
			'next_due expected NOW + interval + jitter (' . $expected_next_due . ') got ' . $entry['next_due']);
	}

	/**
	 * mark_ran with zero jitter_max sets next_due = now + interval (no jitter).
	 *
	 * Scenario:
	 *   Given jitter_max = 0.
	 *   When  mark_ran('dcc', interval, now, seed, 0, dir).
	 *   Then  entry.jitter = 0 and entry.next_due = now + interval.
	 */
	public function testMarkRanWithZeroJitterMaxSetsNoJitter(): void
	{
		pfb_due_ledger_mark_ran('dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, 0, $this->dir);

		$entry = pfb_due_ledger_read_entry('dcc', $this->dir);
		$this->assertNotNull($entry, 'entry must exist after mark_ran');

		$this->assertSame(0, $entry['jitter'],
			'jitter must be 0 when jitter_max = 0; got ' . $entry['jitter']);
		$this->assertSame(self::NOW + self::INTERVAL_DAILY, $entry['next_due'],
			'next_due must be now + interval when jitter = 0; expected ' .
			(self::NOW + self::INTERVAL_DAILY) . ' got ' . $entry['next_due']);
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_mark_ran_anchored — issue #573: cron phase-creep fix.
	//
	// Anchors next_due on the PREVIOUS next_due (not on $now) whenever that
	// previous value represents an on-time or barely-missed occurrence, so a
	// tick that fires a fraction of a second earlier than its predecessor does
	// NOT slip the whole schedule forward by a tick interval.
	// -----------------------------------------------------------------------

	/**
	 * Anchored mark_ran locks the schedule phase across repeated "fires a bit
	 * early" cycles — zero cumulative slip — while plain mark_ran drifts by
	 * each cycle's epsilon (the defect issue #573 fixes).
	 *
	 * Scenario:
	 *   Given a baseline entry anchored at t0 + I (as if one prior cycle already
	 *   ran cleanly), and three further ticks that each fire an epsilon EARLY
	 *   relative to the ideal boundary (ε = 0, 1, 899 s — all < I).
	 *   When  mark_ran_anchored is called once per tick, chained (each call
	 *         reads back the previous call's persisted next_due).
	 *   Then  every resulting next_due lands EXACTLY on t0 + (k+1)*I — no
	 *         cumulative drift, regardless of the epsilon each tick added.
	 *   Contrast: the same epsilon sequence fed to plain mark_ran (unanchored)
	 *   produces next_due = t0 + k*I + ε_k + I — each cycle's epsilon leaks
	 *   straight into the stored schedule, which is exactly how issue #573's
	 *   monotonic creep accumulates in production.
	 */
	public function testMarkRanAnchoredLocksPhaseAcrossCyclesUnlikePlainMarkRan(): void
	{
		$t0       = self::NOW;
		$interval = self::INTERVAL_DAILY;
		$epsilons = [0, 1, 899];	// all strictly < interval — the "fired a bit early" case

		// Given: a baseline entry as if a prior cycle already anchored next_due to t0 + I.
		pfb_due_ledger_write_entry('cron_anchor', [
			'last_run' => $t0,
			'next_due' => $t0 + $interval,
			'jitter'   => 0,
		], $this->dir);

		foreach ($epsilons as $idx => $eps) {
			$k   = $idx + 1;
			$now = $t0 + ($k * $interval) + $eps;

			pfb_due_ledger_mark_ran_anchored('cron_anchor', $interval, $now, self::SEED, 0, $this->dir);

			$entry    = pfb_due_ledger_read_entry('cron_anchor', $this->dir);
			$expected = $t0 + (($k + 1) * $interval);

			$this->assertNotNull($entry, "cron_anchor entry must exist after cycle {$k}");
			$this->assertSame($expected, $entry['next_due'],
				"cycle {$k} (eps={$eps}): anchored next_due expected {$expected} (= t0 + " . ($k + 1)
				. "*I, zero slip) got {$entry['next_due']}");
		}

		// Contrast: the SAME epsilon sequence fed to plain (unanchored) mark_ran
		// drifts by exactly epsilon every cycle — the defect this fix targets.
		foreach ($epsilons as $idx => $eps) {
			$k   = $idx + 1;
			$now = $t0 + ($k * $interval) + $eps;

			pfb_due_ledger_mark_ran('cron_plain', $interval, $now, self::SEED, 0, $this->dir);

			$entry    = pfb_due_ledger_read_entry('cron_plain', $this->dir);
			$expected = $t0 + ($k * $interval) + $eps + $interval;

			$this->assertNotNull($entry, "cron_plain entry must exist after cycle {$k}");
			$this->assertSame($expected, $entry['next_due'],
				"cycle {$k} (eps={$eps}): plain mark_ran next_due expected {$expected} (= now + I, "
				. "drifts by eps) got {$entry['next_due']} — documents the phase-creep issue #573 fixes");
		}
	}

	/**
	 * A schedule missed by more than one full interval is a genuine catch-up,
	 * not a boundary-rounding slip — the anchored variant re-phases from now
	 * rather than dragging a stale anchor forward.
	 *
	 * Scenario:
	 *   Given an entry whose next_due is more than one interval in the past
	 *   (e.g. the box was offline across a whole missed cycle).
	 *   When  mark_ran_anchored runs.
	 *   Then  the new next_due = now + interval (base = now, NOT the stale entry).
	 */
	public function testMarkRanAnchoredCatchUpFromNowWhenMorePastThanOneInterval(): void
	{
		$staleNextDue = self::NOW - self::INTERVAL_DAILY - 100;	// > 1 interval late
		pfb_due_ledger_write_entry('cron', [
			'last_run' => $staleNextDue - self::INTERVAL_DAILY,
			'next_due' => $staleNextDue,
			'jitter'   => 0,
		], $this->dir);

		pfb_due_ledger_mark_ran_anchored('cron', self::INTERVAL_DAILY, self::NOW, self::SEED, 0, $this->dir);

		$entry    = pfb_due_ledger_read_entry('cron', $this->dir);
		$expected = self::NOW + self::INTERVAL_DAILY;

		$this->assertNotNull($entry, 'cron entry must exist after mark_ran_anchored');
		$this->assertSame($expected, $entry['next_due'],
			"catch-up (missed by > 1 interval): expected next_due = now + interval ({$expected}), " .
			"got {$entry['next_due']} — must re-anchor from now, not the stale next_due ({$staleNextDue})");
	}

	/**
	 * An absent ledger entry has nothing to anchor to — behaves exactly like
	 * plain mark_ran (base = now).
	 *
	 * Scenario:
	 *   Given no ledger entry for the job.
	 *   When  mark_ran_anchored runs.
	 *   Then  next_due = now + interval.
	 */
	public function testMarkRanAnchoredAbsentEntryAnchorsFromNow(): void
	{
		pfb_due_ledger_mark_ran_anchored('cron', self::INTERVAL_DAILY, self::NOW, self::SEED, 0, $this->dir);

		$entry    = pfb_due_ledger_read_entry('cron', $this->dir);
		$expected = self::NOW + self::INTERVAL_DAILY;

		$this->assertNotNull($entry, 'cron entry must exist after mark_ran_anchored');
		$this->assertSame($expected, $entry['next_due'],
			"absent entry: expected next_due = now + interval ({$expected}), got {$entry['next_due']}");
	}

	/**
	 * Neither branch of set_pending advances last_run.
	 *
	 * The live smoke test (test_update_runnow_does_not_publish_schedule_cache) holds one
	 * fact across a Run Now: cron.last_run never advances. Everything else in the ledger
	 * is rewritten by the pass tail's own pfb_schedule_cache_refresh_locked(), so it is
	 * not the tick's to own. set_pending is on the deferral path a Run Now can reach, and
	 * it has two branches -- marking an existing entry, and creating a placeholder when
	 * the job has none. Both must leave last_run where it was.
	 *
	 * Scenario:
	 *   Given a published cache with a cron entry, and separately one without.
	 *   When  set_pending marks the job deferred.
	 *   Then  last_run is unchanged in the first case and 0 in the second, the cache
	 *         identity is untouched, and only the deferral marker was added.
	 */
	public function testSetPendingNeverAdvancesLastRun(): void
	{
		$hash    = str_repeat('a', 64);
		$entries = [
			'cron'      => ['last_run' => 1000, 'next_due' => 2000, 'jitter' => 7],
			'extra:dcc' => ['last_run' => 3000, 'next_due' => 4000, 'jitter' => 11],
		];
		$this->assertTrue(pfb_due_ledger_write_cache($entries, $hash, $this->dir),
			'the fixture cache must publish');
		$before = json_decode((string)file_get_contents($this->dir . '/pfb_due_ledger.json'), TRUE);

		$this->assertTrue(pfb_due_ledger_set_pending('cron', $this->dir),
			'set_pending must publish its marker');
		$after = json_decode((string)file_get_contents($this->dir . '/pfb_due_ledger.json'), TRUE);

		$this->assertTrue($after['cron']['pending_apply'], 'the deferral marker must be recorded');
		$this->assertSame($before['cron']['last_run'], $after['cron']['last_run'],
			'set_pending must not advance the last_run the tick owns');
		$this->assertSame($before['_meta'], $after['_meta'],
			'set_pending must not republish the cache identity');
		unset($after['cron']['pending_apply']);
		$this->assertSame($before, $after, 'set_pending must change nothing but the marker');
	}

	/**
	 * The placeholder branch starts last_run at 0, so it cannot advance one either.
	 *
	 * set_pending creates {last_run: 0, next_due: 0, jitter: 0} when the job has no entry.
	 * A ledger with no cron row is reachable on a box that has never completed a pass, and
	 * the smoke oracle must not read that placeholder as the tick having run.
	 */
	public function testSetPendingPlaceholderStartsLastRunAtZero(): void
	{
		$this->assertTrue(pfb_due_ledger_set_pending('cron', $this->dir),
			'set_pending must publish a placeholder when the job has no entry');

		$entry = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertNotNull($entry, 'the placeholder entry must exist');
		$this->assertSame(0, $entry['last_run'],
			'a placeholder must not invent a last_run the tick never recorded');
		$this->assertTrue($entry['pending_apply'], 'the deferral marker must be recorded');
	}

	/**
	 * A set_pending placeholder (next_due=0, no real prior schedule) has nothing
	 * meaningful to anchor to — behaves exactly like plain mark_ran (base = now).
	 *
	 * Scenario:
	 *   Given the job was set_pending with no prior real entry (placeholder
	 *   next_due=0).
	 *   When  mark_ran_anchored runs.
	 *   Then  next_due = now + interval (base = now, not the 0 placeholder), and
	 *         pending_apply is cleared (mark_ran_anchored writes a clean entry).
	 */
	public function testMarkRanAnchoredPendingPlaceholderAnchorsFromNow(): void
	{
		pfb_due_ledger_set_pending('cron', $this->dir);

		// Before: the placeholder has next_due = 0 and pending_apply set.
		$placeholder = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertNotNull($placeholder, 'placeholder entry must exist after set_pending');
		$this->assertSame(0, $placeholder['next_due'],
			"before: placeholder next_due must be 0, got {$placeholder['next_due']}");

		pfb_due_ledger_mark_ran_anchored('cron', self::INTERVAL_DAILY, self::NOW, self::SEED, 0, $this->dir);

		$entry    = pfb_due_ledger_read_entry('cron', $this->dir);
		$expected = self::NOW + self::INTERVAL_DAILY;

		$this->assertNotNull($entry, 'cron entry must exist after mark_ran_anchored');
		$this->assertSame($expected, $entry['next_due'],
			"pending placeholder: expected next_due = now + interval ({$expected}), got " .
			"{$entry['next_due']} — must not anchor onto the 0 placeholder");
		$this->assertArrayNotHasKey('pending_apply', $entry,
			'mark_ran_anchored must clear pending_apply by writing a clean entry');
	}

	/**
	 * next_due in the FUTURE relative to now is never anchored onto (clock skew
	 * / an already-pending future entry) — base = now.
	 *
	 * Scenario:
	 *   Given an entry with next_due 500 s in the future relative to now.
	 *   When  mark_ran_anchored runs at now.
	 *   Then  next_due = now + interval, NOT the future next_due + interval.
	 */
	public function testMarkRanAnchoredSkewGuardNeverAnchorsForward(): void
	{
		$futureNextDue = self::NOW + 500;
		pfb_due_ledger_write_entry('cron', [
			'last_run' => self::NOW - self::INTERVAL_DAILY,
			'next_due' => $futureNextDue,
			'jitter'   => 0,
		], $this->dir);

		pfb_due_ledger_mark_ran_anchored('cron', self::INTERVAL_DAILY, self::NOW, self::SEED, 0, $this->dir);

		$entry    = pfb_due_ledger_read_entry('cron', $this->dir);
		$expected = self::NOW + self::INTERVAL_DAILY;

		$this->assertNotNull($entry, 'cron entry must exist after mark_ran_anchored');
		$this->assertSame($expected, $entry['next_due'],
			"future next_due ({$futureNextDue}) must NOT be anchored onto: expected next_due = " .
			"now + interval ({$expected}), got {$entry['next_due']}");
	}

	/**
	 * Jitter is added on top of the ANCHORED base, not recomputed from now —
	 * proves the anchoring and jitter steps compose correctly.
	 *
	 * Scenario:
	 *   Given a baseline entry anchored at NOW + I (a prior clean cycle), and a
	 *   tick that fires 50 s early relative to the next boundary.
	 *   When  mark_ran_anchored runs with jitter_max = MAX for job 'dcc'.
	 *   Then  next_due = (NOW + I) + I + JITTER_DCC — jitter rides the anchored
	 *         base, not a bare $now + I + jitter.
	 */
	public function testMarkRanAnchoredJitterRidesAnchoredBase(): void
	{
		pfb_due_ledger_write_entry('dcc', [
			'last_run' => self::NOW,
			'next_due' => self::NOW + self::INTERVAL_DAILY,
			'jitter'   => 0,
		], $this->dir);

		$now = self::NOW + self::INTERVAL_DAILY + 50;	// fires 50s early vs. the *next* boundary
		pfb_due_ledger_mark_ran_anchored('dcc', self::INTERVAL_DAILY, $now, self::SEED, self::MAX, $this->dir);

		$entry    = pfb_due_ledger_read_entry('dcc', $this->dir);
		$expected = (self::NOW + self::INTERVAL_DAILY) + self::INTERVAL_DAILY + self::JITTER_DCC;

		$this->assertNotNull($entry, 'dcc entry must exist after mark_ran_anchored');
		$this->assertSame(self::JITTER_DCC, $entry['jitter'],
			'jitter must be JITTER_DCC; expected ' . self::JITTER_DCC . ' got ' . $entry['jitter']);
		$this->assertSame($expected, $entry['next_due'],
			"anchored + jittered next_due expected {$expected} (anchored base + interval + jitter), " .
			"got {$entry['next_due']}");
	}

	/**
	 * A REAL prior entry (genuine last_run/next_due, not the next_due=0 placeholder
	 * covered by testMarkRanAnchoredPendingPlaceholderAnchorsFromNow above) that was
	 * deferred by set_pending still anchors normally on ITS
	 * next_due — set_pending must not collapse a real schedule into the "nothing to
	 * anchor to" placeholder case.
	 *
	 * Scenario:
	 *   Given a real entry (last_run>0, next_due>0) from a prior clean cycle, then
	 *   deferred by set_pending (pending_apply=TRUE, next_due left UNCHANGED).
	 *   When  mark_ran_anchored runs at a now where 0 ≤ now - next_due < interval
	 *         (the ordinary boundary-slip case).
	 *   Then  next_due anchors on the entry's PREVIOUS next_due (not now), exactly
	 *         like an undeferred real entry — AND pending_apply is cleared.
	 */
	public function testMarkRanAnchoredRealPendingEntryAnchorsOnPreviousNextDue(): void
	{
		$priorNextDue = self::NOW;
		pfb_due_ledger_write_entry('cron', [
			'last_run' => self::NOW - self::INTERVAL_DAILY,
			'next_due' => $priorNextDue,
			'jitter'   => 0,
		], $this->dir);

		// Deferred: pending_apply set, next_due left untouched.
		pfb_due_ledger_set_pending('cron', $this->dir);

		$pending = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertNotNull($pending, 'pending entry must exist after set_pending');
		$this->assertSame($priorNextDue, $pending['next_due'],
			"before: set_pending must not touch next_due, expected {$priorNextDue} got {$pending['next_due']}");
		$this->assertTrue($pending['pending_apply'] ?? FALSE, 'before: pending_apply must be set');

		$now = $priorNextDue + 10;	// missed the boundary by 10 s -- the ordinary case
		pfb_due_ledger_mark_ran_anchored('cron', self::INTERVAL_DAILY, $now, self::SEED, 0, $this->dir);

		$entry    = pfb_due_ledger_read_entry('cron', $this->dir);
		$expected = $priorNextDue + self::INTERVAL_DAILY;

		$this->assertNotNull($entry, 'cron entry must exist after mark_ran_anchored');
		$this->assertSame($expected, $entry['next_due'],
			"real pending entry: expected next_due = previous next_due + interval ({$expected}), got " .
			"{$entry['next_due']} -- set_pending must not prevent anchoring on a REAL prior schedule");
		$this->assertArrayNotHasKey('pending_apply', $entry,
			'mark_ran_anchored must clear pending_apply by writing a clean entry');
	}

	// -----------------------------------------------------------------------
	// A LOCK_EX on pfb_due_ledger.json does not hide or drop the on-disk answer.
	// Writers publish by renaming a staged file under the sidecar lock.
	// -----------------------------------------------------------------------

	/**
	 * Hard cap for a lock-holder child. The parent kills the child when the
	 * read returns; this bound only reaps a child the parent never releases.
	 */
	private const LOCK_HOLD_CAP_S = 10.0;

	/**
	 * Fork a child that opens $lockPath itself, takes LOCK_EX, signals readiness
	 * via a marker file, and holds until the parent kills it. The child exits on
	 * its own after LOCK_HOLD_CAP_S so a stuck holder cannot hang the run.
	 *
	 * @return int the child pid (caller must release it).
	 */
	private function forkRealLockHolder(string $lockPath, string $markerPath): int
	{
		if (!function_exists('pcntl_fork') || !function_exists('posix_kill')) {
			$this->markTestSkipped('pcntl_fork() and posix_kill() are required to hold the ledger file from another process.');
		}
		$pid = pcntl_fork();
		if ($pid === -1) {
			$this->markTestSkipped('pcntl_fork() failed.');
		}
		if ($pid === 0) {
			$fp = fopen($lockPath, 'c');
			if ($fp === FALSE || !flock($fp, LOCK_EX)) {
				exit(1);
			}
			touch($markerPath);
			$deadline = microtime(TRUE) + self::LOCK_HOLD_CAP_S;
			while (microtime(TRUE) < $deadline) {
				usleep(20000);
			}
			flock($fp, LOCK_UN);
			fclose($fp);
			exit(0);
		}
		return $pid;
	}

	private function waitForMarker(string $markerPath, int $pid): void
	{
		$deadline = microtime(TRUE) + 2.0;
		while (!file_exists($markerPath)) {
			if (microtime(TRUE) >= $deadline) {
				$this->releaseLockHolder($pid);
				$this->fail('child process never signalled lock acquisition (marker file never appeared)');
			}
			usleep(1000);
		}
	}

	/**
	 * Kill the holder and reap it. The kernel drops its LOCK_EX on exit.
	 */
	private function releaseLockHolder(int $pid): void
	{
		if (function_exists('posix_kill')) {
			@posix_kill($pid, SIGKILL);
		}
		if (function_exists('pcntl_waitpid')) {
			pcntl_waitpid($pid, $status);
		}
		if ($this->lockHolderPid === $pid) {
			$this->lockHolderPid = NULL;
		}
	}

	/**
	 * Run $read while another process holds LOCK_EX on pfb_due_ledger.json.
	 * The holder stays alive for the whole call; this process kills it after.
	 */
	private function whileLedgerFileLocked(callable $read): mixed
	{
		$lockPath = $this->dir . '/pfb_due_ledger.json';
		$markerPath = $this->dir . '/ledger_file_locked.marker';
		$pid = $this->forkRealLockHolder($lockPath, $markerPath);
		$this->lockHolderPid = $pid;
		$this->waitForMarker($markerPath, $pid);
		try {
			return $read();
		} finally {
			$this->releaseLockHolder($pid);
		}
	}

	/**
	 * read_entry returns the entry on disk while the JSON file is locked.
	 *
	 * Scenario:
	 *   Given a dcc entry on disk, confirmed before the lock.
	 *   When  another process holds LOCK_EX on pfb_due_ledger.json and
	 *         read_entry('dcc', dir) runs.
	 *   Then  the returned entry is the on-disk entry.
	 */
	public function testReadEntryReturnsTheOnDiskEntryWhileTheFileIsLocked(): void
	{
		$entry = ['last_run' => self::NOW, 'next_due' => self::NOW + 1, 'jitter' => 0];
		pfb_due_ledger_write_entry('dcc', $entry, $this->dir);
		$before = pfb_due_ledger_read_entry('dcc', $this->dir);
		$this->assertSame($entry, $before,
			'before: expected the on-disk entry ' . json_encode($entry) . ', actual ' . json_encode($before));

		$during = $this->whileLedgerFileLocked(
			fn (): ?array => pfb_due_ledger_read_entry('dcc', $this->dir)
		);

		$this->assertSame($entry, $during,
			'expected the on-disk entry ' . json_encode($entry)
			. ' while the file is locked, actual ' . json_encode($during));
	}

	/**
	 * An absent file and corrupt JSON still read as NULL.
	 *
	 * Scenario:
	 *   Given no ledger file, and a second directory whose ledger is not JSON.
	 *   When  read_entry runs for each.
	 *   Then  both return NULL.
	 */
	public function testReadEntryReturnsNullWhenTheFileIsAbsentOrCorrupt(): void
	{
		$absentDir = $this->dir . '/absent';
		mkdir($absentDir, 0777, TRUE);
		$absent = pfb_due_ledger_read_entry('dcc', $absentDir);
		$this->assertNull($absent,
			'expected NULL for an absent file, actual ' . var_export($absent, TRUE));

		$corruptDir = $this->dir . '/corrupt';
		mkdir($corruptDir, 0777, TRUE);
		file_put_contents($corruptDir . '/pfb_due_ledger.json', 'not valid json {{{{');
		$corrupt = pfb_due_ledger_read_entry('dcc', $corruptDir);
		$this->assertNull($corrupt,
			'expected NULL for corrupt JSON, actual ' . var_export($corrupt, TRUE));
	}

	/**
	 * is_due returns TRUE for a past next_due while the JSON file is locked.
	 *
	 * Scenario:
	 *   Given a dcc entry whose next_due is before now, and is_due is TRUE
	 *         before the lock.
	 *   When  another process holds LOCK_EX and is_due runs.
	 *   Then  is_due is still TRUE.
	 */
	public function testIsDueReturnsTrueForAPastNextDueWhileTheFileIsLocked(): void
	{
		pfb_due_ledger_write_entry('dcc', [
			'last_run' => self::NOW - self::INTERVAL_DAILY - 1,
			'next_due' => self::NOW - 1,
			'jitter'   => 0,
		], $this->dir);
		$before = pfb_due_ledger_is_due(
			'dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir
		);
		$this->assertTrue($before,
			'before: expected is_due TRUE for next_due ' . (self::NOW - 1)
			. ', actual ' . var_export($before, TRUE));

		$during = $this->whileLedgerFileLocked(
			fn (): bool => pfb_due_ledger_is_due(
				'dcc', self::INTERVAL_DAILY, self::NOW, self::SEED, self::MAX, $this->dir
			)
		);

		$this->assertTrue($during,
			'expected is_due TRUE for next_due ' . (self::NOW - 1)
			. ' at now ' . self::NOW . ' while the file is locked, actual ' . var_export($during, TRUE));
	}

	/**
	 * is_pending returns TRUE for a pending entry while the JSON file is locked.
	 *
	 * Scenario:
	 *   Given a cron entry with pending_apply, confirmed before the lock.
	 *   When  another process holds LOCK_EX and is_pending runs.
	 *   Then  is_pending is still TRUE.
	 */
	public function testIsPendingReturnsTrueForAPendingEntryWhileTheFileIsLocked(): void
	{
		pfb_due_ledger_set_pending('cron', $this->dir);
		$before = pfb_due_ledger_is_pending('cron', $this->dir);
		$this->assertTrue($before,
			'before: expected is_pending TRUE, actual ' . var_export($before, TRUE));

		$during = $this->whileLedgerFileLocked(
			fn (): bool => pfb_due_ledger_is_pending('cron', $this->dir)
		);

		$this->assertTrue($during,
			'expected is_pending TRUE while the file is locked, actual ' . var_export($during, TRUE));
	}

	/**
	 * set_pending records pending_apply and keeps the real schedule while the
	 * JSON file is locked.
	 *
	 * Scenario:
	 *   Given a cron entry with real last_run, next_due, and jitter, and no
	 *         pending_apply, confirmed before the lock.
	 *   When  another process holds LOCK_EX and set_pending('cron', dir) runs.
	 *   Then  pending_apply is TRUE and last_run, next_due, and jitter are unchanged.
	 */
	public function testSetPendingRecordsPendingApplyAndKeepsTheScheduleWhileTheFileIsLocked(): void
	{
		$real = ['last_run' => self::NOW, 'next_due' => self::NOW + self::INTERVAL_DAILY, 'jitter' => 4242];
		pfb_due_ledger_write_entry('cron', $real, $this->dir);
		$before = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertSame($real, $before,
			'before: expected the real entry ' . json_encode($real) . ', actual ' . json_encode($before));
		$this->assertArrayNotHasKey('pending_apply', $before ?? [],
			'before: expected no pending_apply, actual ' . json_encode($before));

		$this->whileLedgerFileLocked(
			function (): void {
				pfb_due_ledger_set_pending('cron', $this->dir);
			}
		);

		$after = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertTrue($after['pending_apply'] ?? FALSE,
			'expected pending_apply TRUE, actual ' . var_export($after['pending_apply'] ?? NULL, TRUE));
		$this->assertSame($real['last_run'], $after['last_run'] ?? NULL,
			'expected last_run ' . $real['last_run'] . ', actual ' . var_export($after['last_run'] ?? NULL, TRUE));
		$this->assertSame($real['next_due'], $after['next_due'] ?? NULL,
			'expected next_due ' . $real['next_due'] . ', actual ' . var_export($after['next_due'] ?? NULL, TRUE));
		$this->assertSame($real['jitter'], $after['jitter'] ?? NULL,
			'expected jitter ' . $real['jitter'] . ', actual ' . var_export($after['jitter'] ?? NULL, TRUE));
	}

	/**
	 * read_cache returns the stored document while the JSON file is locked.
	 *
	 * Scenario:
	 *   Given a cache document for a known generation, confirmed before the lock.
	 *   When  another process holds LOCK_EX and read_cache runs for that generation.
	 *   Then  the returned document is the stored one.
	 */
	public function testReadCacheReturnsTheStoredDocumentWhileTheFileIsLocked(): void
	{
		$hash = str_repeat('a', 64);
		$entry = ['last_run' => self::NOW, 'next_due' => self::NOW + 1, 'jitter' => 7];
		$this->assertTrue(pfb_due_ledger_write_cache(['cron' => $entry], $hash, $this->dir),
			'before: expected the cache document to publish');
		$before = pfb_due_ledger_read_cache($this->dir, $hash);
		$this->assertIsArray($before,
			'before: expected the stored document, actual ' . json_encode($before));

		$during = $this->whileLedgerFileLocked(
			fn (): ?array => pfb_due_ledger_read_cache($this->dir, $hash)
		);

		$this->assertSame($before, $during,
			'expected the stored document ' . json_encode($before)
			. ' while the file is locked, actual ' . json_encode($during));
	}

	/** Given a pending apply, when mark_ran() writes the job's entry, then nothing is pending. */
	public function testMarkRanClearsThePendingFlag(): void
	{
		$this->assertTrue(pfb_due_ledger_set_pending('cron', $this->dir));
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));

		pfb_due_ledger_mark_ran('cron', 86400, self::NOW, 'test-seed', 0, $this->dir);

		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
	}
}
