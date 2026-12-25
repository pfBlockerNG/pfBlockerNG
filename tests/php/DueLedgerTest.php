<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * ADR-43 — the due-ledger library (pfblockerng_extra.inc): read_entry/update_entry round-trip, the pending-apply flag
 * (set_pending, is_pending), and corrupt or malformed entries read as NULL.
 *
 * issue #1780 F1/F2/F9 — a bounded lock acquire that EXPIRES is NOT the same as "absent" or "corrupt" (NULL already
 * means both of those): read_entry signals it out-of-band via $unavailable, and is_pending and set_pending fail closed
 * on it. $timeout_s is injectable so every expiry branch below is driven with a REAL second process (pcntl_fork),
 * never a guessed sleep, mirroring PfbFlockBoundedTest.php's harness shape.
 */
final class DueLedgerTest extends TestCase
{
	// -----------------------------------------------------------------------
	// Fixed test constants.
	// -----------------------------------------------------------------------

	/** Arbitrary fixed "now" epoch (2025-07-15 00:00:00 UTC). */
	private const NOW = 1752537600;

	// -----------------------------------------------------------------------
	// Filesystem sandbox for I/O tests.
	// -----------------------------------------------------------------------

	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_ledger_test_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	// -----------------------------------------------------------------------
	// pfb_due_ledger_read_entry / pfb_due_ledger_update_entry — I/O.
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
	 *   When  update_entry('dcc', fn => entry, dir) then read_entry('dcc', dir).
	 *   Then  read returns the same entry.
	 */
	public function testRoundTripReadAfterWriteEqualsOriginal(): void
	{
		$entry = ['last_run' => self::NOW, 'next_due' => self::NOW + 86400, 'jitter' => 3600];

		pfb_due_ledger_update_entry('dcc', static fn (): array => $entry, $this->dir);
		$read = pfb_due_ledger_read_entry('dcc', $this->dir);

		$this->assertNotNull($read,
			'read_entry after update_entry must not return NULL');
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

		pfb_due_ledger_update_entry('dcc', static fn (): array => $entry_dcc, $this->dir);
		pfb_due_ledger_update_entry('bl',  static fn (): array => $entry_bl,  $this->dir);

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
		pfb_due_ledger_update_entry('dcc', static fn (): array => $entry, $this->dir);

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

	/**
	 * Neither branch of set_pending advances last_run.
	 *
	 * cron.last_run never advances across a Run Now (issue #3941: the schedule itself is Core's,
	 * and the `cron` entry stays only as the Outpost's pending-apply flag). set_pending is on
	 * the deferral path a Run Now can reach, and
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
		// a ledger that still carries the retired PHP schedule cache's stamp (issue #3941 retires it, but an upgrade may meet one)
		file_put_contents($this->dir . '/pfb_due_ledger.json', json_encode(['_meta' => ['schema' => 1, 'config_hash' => $hash]] + $entries));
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

	// -----------------------------------------------------------------------
	// issue #1780 F1/F2/F9 — lock-acquire expiry: $unavailable discrimination,
	// and every fail-closed caller (is_pending / set_pending).
	// -----------------------------------------------------------------------

	/**
	 * Fork a child that opens $lockPath fresh (never an inherited fd -- a genuine
	 * second, independent lock holder), takes LOCK_EX, signals readiness via a
	 * marker file, holds for $holdMicros, then releases. Mirrors
	 * PfbFlockBoundedTest::forkRealLockHolder().
	 *
	 * @return int the child pid (caller must pcntl_waitpid it).
	 */
	private function forkRealLockHolder(string $lockPath, string $markerPath, int $holdMicros): int
	{
		if (!function_exists('pcntl_fork')) {
			$this->markTestSkipped('pcntl not available -- cannot spawn a real concurrent process for this test.');
		}
		$pid = pcntl_fork();
		if ($pid === -1) {
			$this->markTestSkipped('pcntl_fork() failed.');
		}
		if ($pid === 0) {
			$fp = fopen($lockPath, 'c');
			if ($fp === FALSE || !flock($fp, LOCK_EX)) {
				exit(1);	// never signal readiness without a REAL hold -- the parent
					// would then run with no contention and a negative assertion
					// ("no dispatch", "entry survived") would pass for the wrong reason
			}
			touch($markerPath);
			usleep($holdMicros);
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
				pcntl_waitpid($pid, $waitStatus);
				$this->fail('child process never signalled lock acquisition (marker file never appeared) -- deadlock or fork failure?');
			}
			usleep(1000);
		}
	}

	/**
	 * $unavailable discriminates: TRUE only on a genuine lock-acquire expiry;
	 * FALSE on every other path (absent file, corrupt JSON, success). An
	 * always-TRUE or always-FALSE flag must fail this test.
	 *
	 * Scenario:
	 *   Given a real second process holding LOCK_EX on pfb_due_ledger.json past
	 *   the parent's small injected budget.
	 *   When  read_entry runs with that small budget.
	 *   Then  it returns NULL (same as absent) AND $unavailable = TRUE.
	 *   And   an absent file / corrupt JSON / a genuine success all set
	 *         $unavailable = FALSE.
	 */
	public function testReadEntryUnavailableDiscriminatesLockTimeoutFromEveryOtherPath(): void
	{
		pfb_due_ledger_update_entry('dcc', static fn (): array => [
			'last_run' => self::NOW, 'next_due' => self::NOW + 1, 'jitter' => 0,
		], $this->dir);

		$lockPath   = $this->dir . '/pfb_due_ledger.json';
		$markerPath = $this->dir . '/read_entry_timeout.marker';
		// Holder keeps the lock for 400ms -- well past the 150ms budget under test.
		$pid = $this->forkRealLockHolder($lockPath, $markerPath, 400000);
		$this->waitForMarker($markerPath, $pid);

		$unavailable = FALSE;
		$entry = pfb_due_ledger_read_entry('dcc', $this->dir, 0.15, $unavailable);
		pcntl_waitpid($pid, $waitStatus);

		$this->assertNull($entry, 'an expired read must still return NULL (same as absent), never a stale/partial entry');
		$this->assertTrue($unavailable, 'a genuine lock-acquire expiry must set $unavailable = TRUE');

		// FALSE: absent ledger file (no is_file() match -- never even attempts the lock).
		$absentDir = $this->dir . '/absent_subdir';
		mkdir($absentDir, 0777, TRUE);
		$absentUnavailable = TRUE;	// deliberately wrong initial value
		$absentEntry = pfb_due_ledger_read_entry('dcc', $absentDir, 5.0, $absentUnavailable);
		$this->assertNull($absentEntry);
		$this->assertFalse($absentUnavailable, 'an absent ledger file must never report $unavailable = TRUE');

		// FALSE: corrupt JSON.
		$corruptDir = $this->dir . '/corrupt_subdir';
		mkdir($corruptDir, 0777, TRUE);
		file_put_contents($corruptDir . '/pfb_due_ledger.json', 'not valid json {{{{');
		$corruptUnavailable = TRUE;
		$corruptEntry = pfb_due_ledger_read_entry('dcc', $corruptDir, 5.0, $corruptUnavailable);
		$this->assertNull($corruptEntry);
		$this->assertFalse($corruptUnavailable, 'a corrupt JSON ledger must never report $unavailable = TRUE');

		// FALSE: genuine success (the lock was released -- read the real entry).
		$successUnavailable = TRUE;
		$successEntry = pfb_due_ledger_read_entry('dcc', $this->dir, 5.0, $successUnavailable);
		$this->assertNotNull($successEntry, 'the lock was released by the child above -- this read must succeed');
		$this->assertFalse($successUnavailable, 'a successful read must never report $unavailable = TRUE');
	}

	/** Given no ledger file, then nothing is pending; when set_pending() runs, then an apply is. */
	public function testAnApplyIsPendingOnlyOnceItIsSet(): void
	{
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertTrue(pfb_due_ledger_set_pending('cron', $this->dir));
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
	}

	/**
	 * is_pending() must return FALSE (not pending) on a lock-acquire expiry: an
	 * unreadable ledger is not evidence of a pending deferred apply.
	 *
	 * Scenario:
	 *   Given a REAL pending entry (pending_apply=TRUE) -- so, absent lock
	 *   contention, is_pending() would return TRUE -- and a real lock holder
	 *   past the injected budget.
	 *   When  is_pending() runs.
	 *   Then  it returns FALSE (fail closed), not the TRUE the on-disk entry
	 *         actually holds -- proving this is genuinely the lock-timeout path,
	 *         not an accidental "never was pending" result.
	 */
	public function testIsPendingReturnsFalseOnLockTimeout(): void
	{
		pfb_due_ledger_set_pending('cron', $this->dir);
		$pending = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertTrue($pending['pending_apply'] ?? FALSE, 'precondition: the entry must genuinely be pending');

		$lockPath   = $this->dir . '/pfb_due_ledger.json';
		$markerPath = $this->dir . '/is_pending_timeout.marker';
		$pid = $this->forkRealLockHolder($lockPath, $markerPath, 400000);
		$this->waitForMarker($markerPath, $pid);

		$result = pfb_due_ledger_is_pending('cron', $this->dir, 0.15);
		pcntl_waitpid($pid, $waitStatus);

		$this->assertFalse($result,
			'is_pending() must return FALSE on a lock-acquire expiry, even though the on-disk entry is '
			. 'genuinely pending_apply=TRUE -- an unreadable ledger must never be reported as pending');
	}

	/**
	 * set_pending() must ABORT (write nothing) on a lock-acquire expiry, never
	 * fall into read_entry's "absent ⇒ NULL" branch and persist a zeroed
	 * {last_run:0, next_due:0, jitter:0, pending_apply:TRUE} placeholder over a
	 * REAL, intact entry that merely could not be read this instant --
	 * update_entry's own unlocked merge-read would otherwise pick the real entry
	 * back up off disk and stomp its next_due/last_run to 0 with the placeholder.
	 *
	 * Scenario:
	 *   Given a REAL entry with non-zero last_run/next_due, and a real lock
	 *   holder past set_pending's injected budget.
	 *   When  set_pending() runs.
	 *   Then  the on-disk entry is BYTE-IDENTICAL afterwards -- no placeholder
	 *         was written, the real schedule survives untouched.
	 */
	public function testSetPendingAbortsWriteOnLockTimeoutPreservingRealEntry(): void
	{
		$real = ['last_run' => self::NOW, 'next_due' => self::NOW + 86400, 'jitter' => 4242];
		pfb_due_ledger_update_entry('cron', static fn (): array => $real, $this->dir);
		$ledgerPath = $this->dir . '/pfb_due_ledger.json';
		$before     = file_get_contents($ledgerPath);

		$markerPath = $this->dir . '/set_pending_timeout.marker';
		$pid = $this->forkRealLockHolder($ledgerPath, $markerPath, 400000);
		$this->waitForMarker($markerPath, $pid);

		pfb_due_ledger_set_pending('cron', $this->dir, 0.15);
		pcntl_waitpid($pid, $waitStatus);

		$after = file_get_contents($ledgerPath);
		$this->assertSame($before, $after,
			'set_pending() must abort its write on a lock-acquire expiry -- the real entry must survive '
			. 'byte-identical, never overwritten by a zeroed placeholder');

		$entry = pfb_due_ledger_read_entry('cron', $this->dir);
		$this->assertSame($real['next_due'], $entry['next_due'] ?? NULL,
			'the real next_due must survive the aborted set_pending() call');
		$this->assertArrayNotHasKey('pending_apply', $entry ?? [],
			'set_pending() must not have applied pending_apply when it aborted');
	}
}
