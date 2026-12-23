<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * ADR-61 — Pure sync-status ledger library.
 *
 * Tests the clock-injectable pfb_sync_status_* helpers defined in
 * pfblockerng_extra.inc, mirroring DueLedgerTest's shape.
 *
 * Functions under test:
 *   pfb_sync_status_open(string $facility, string $item, string $stage,
 *                          string $message, string $ledger_dir, ?callable $clock_fn = null,
 *                          float $timeout_s = 5.0): void
 *   pfb_sync_status_close(string $facility, string $item, string $stage, string $ledger_dir,
 *                          float $timeout_s = 5.0): void
 *   pfb_sync_status_list_open(string $ledger_dir, ?string $facility = null): array
 *   pfb_sync_status_read_all(string $ledger_dir, ?bool &$corrupt = NULL): array
 *   pfb_sync_status_locked(string $ledger_dir, callable $fn, float $timeout_s = 5.0): void
 *
 * Coverage mandate — every branch:
 *   open:  new key creates an entry; an already-open key refreshes message/
 *          last_seen and preserves first_seen (no duplicate); clock is injectable;
 *          an invalid-UTF8 message must not wipe the rest of the ledger.
 *          A lock held on the ledger file does not drop the new entry or the old one.
 *   close: existing key removed; absent key is a safe no-op (no write, no throw).
 *          A lock held on the ledger file does not keep the cleared entry.
 *   list_open: filters by facility; NULL facility returns every facility.
 *          A lock held on the ledger file still returns the open entries.
 *   read:  absent file, corrupt (non-JSON) file, and corrupt (non-object JSON)
 *          file all read as an empty ledger — never throw. $corrupt is TRUE only
 *          when the file is present but damaged. The read takes no lock.
 *   write: stages in its own temporary file in the ledger folder and renames it
 *          into place (mode 0600). A lock on the shared staging name does not
 *          stop the write. A missing or read-only folder fails silently, leaves
 *          the ledger untouched, and leaves nothing in the temp directory.
 *   locked: the read-modify-write span is held under a real cross-process
 *          exclusive lock on pfb_sync_status.json.lock (not on the ledger file).
 *          issue #1780: a still-held sidecar lock past the budget logs a timeout
 *          and still runs $fn().
 */
#[CoversFunction('pfb_sync_status_open')]
#[CoversFunction('pfb_sync_status_close')]
#[CoversFunction('pfb_sync_status_list_open')]
#[CoversFunction('pfb_sync_status_read_all')]
#[CoversFunction('pfb_sync_status_write_all')]
#[CoversFunction('pfb_sync_status_locked')]
#[CoversFunction('pfb_sync_status_close_removed_alias')]
final class PfbSyncStatusLedgerTest extends TestCase
{
	private string $dir;

	private int $savedUmask;

	protected function setUp(): void
	{
		$this->savedUmask = umask(022);
		try {
			$this->dir = sys_get_temp_dir() . '/pfb_sync_status_test_' . getmypid() . '_' . uniqid();
			if (!mkdir($this->dir, 0777, TRUE) && !is_dir($this->dir)) {
				throw new RuntimeException('expected to create ' . $this->dir);
			}
		} catch (Throwable $error) {
			umask($this->savedUmask);
			throw $error;
		}
	}

	protected function tearDown(): void
	{
		// Restore a writable mode in case a read-only folder case ran
		// (chmod 0555), so the recursive cleanup below can actually delete it.
		@chmod($this->dir, 0777);
		if (is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
		umask($this->savedUmask);
	}

	/** @return resource */
	private function holdExclusive(string $path)
	{
		$handle = fopen($path, 'c+');
		if ($handle === FALSE || !flock($handle, LOCK_EX)) {
			if (is_resource($handle)) {
				fclose($handle);
			}
			$this->fail('expected an exclusive lock on ' . $path);
		}
		return $handle;
	}

	/** @param resource $handle */
	private function releaseExclusive($handle): void
	{
		if (is_resource($handle)) {
			flock($handle, LOCK_UN);
			fclose($handle);
		}
	}

	/** @return array<string,mixed> */
	private function decodedLedger(): array
	{
		$path = $this->dir . '/pfb_sync_status.json';
		$raw = file_get_contents($path);
		$data = is_string($raw) ? json_decode($raw, TRUE) : NULL;
		$this->assertIsArray($data, 'expected the ledger to parse, actual ' . var_export($raw, TRUE));
		return $data;
	}

	/** @return list<string> */
	private function entryNames(string $dir): array
	{
		$names = [];
		foreach (scandir($dir) ?: [] as $name) {
			if ($name !== '.' && $name !== '..') {
				$names[] = $name;
			}
		}
		sort($names);
		return $names;
	}

	/**
	 * @param list<string> $args arguments after the code string
	 * @param array<string,string>|null $env the child's environment; NULL inherits this one
	 * @return array{timed_out:bool,exit:int,stdout:string,stderr:string}
	 */
	private function runPhpChild(string $code, array $args, int $deadlineNs, ?array $env = NULL): array
	{
		return $this->runCommand([PHP_BINARY, '-r', $code, ...$args], $deadlineNs, $env);
	}

	/**
	 * @param list<string> $command
	 * @param array<string,string>|null $env the child's environment; NULL inherits this one
	 * @return array{timed_out:bool,exit:int,stdout:string,stderr:string}
	 */
	private function runCommand(array $command, int $deadlineNs, ?array $env = NULL): array
	{
		$process = proc_open(
			$command,
			[0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
			$pipes,
			NULL,
			$env
		);
		$this->assertIsResource($process, 'expected a child process');
		$deadline = hrtime(TRUE) + $deadlineNs;
		do {
			$status = proc_get_status($process);
			if (!$status['running']) {
				break;
			}
			usleep(10000);
		} while (hrtime(TRUE) < $deadline);
		$status = proc_get_status($process);
		$timedOut = $status['running'];
		if ($timedOut) {
			proc_terminate($process, 9);
		}
		$stdout = stream_get_contents($pipes[1]);
		$stderr = stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		$closeExitCode = proc_close($process);
		return [
			'timed_out' => $timedOut,
			'exit'      => $status['exitcode'] !== -1 ? $status['exitcode'] : $closeExitCode,
			'stdout'    => is_string($stdout) ? $stdout : '',
			'stderr'    => is_string($stderr) ? $stderr : '',
		];
	}

	private static function clockAt(int $ts): callable
	{
		return static fn (): int => $ts;
	}

	private function readEvent(mixed $stream, string $awaited, bool $child = FALSE, mixed $report = NULL): string
	{
		$line = @fgets($stream);
		if ($line !== FALSE) {
			if (str_starts_with($line, 'SALVAGE_EXPIRED ')) {
				$this->fail(trim(substr($line, strlen('SALVAGE_EXPIRED '))));
			}
			return $line;
		}
		$meta = stream_get_meta_data($stream);
		$reason = ($meta['timed_out'] ?? FALSE) ? 'timeout' : (feof($stream) ? 'EOF' : 'read failure');
		$message = "salvage cap expired / stuck or environment: awaiting {$awaited}";
		if ($child) {
			$destination = is_resource($report) ? $report : $stream;
			@fwrite($destination, "SALVAGE_EXPIRED {$message} ({$reason})\n");
			exit(2);
		}
		$this->fail("{$message} ({$reason})");
	}

	private function expectChildEvent(mixed $stream, string $expected, string $awaited, mixed $report = NULL): void
	{
		$event = trim($this->readEvent($stream, $awaited, TRUE, $report));
		if ($event !== $expected) {
			$destination = is_resource($report) ? $report : $stream;
			@fwrite($destination, "EVENT_ERROR awaiting {$awaited}; expected {$expected}; got {$event}\n");
			exit(2);
		}
	}

	/** @return array{0:mixed,1:mixed} */
	private function signalPair(): array
	{
		$pair = @stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
		if ($pair === FALSE) {
			$this->markTestSkipped('stream_socket_pair() failed -- cannot signal across the fork.');
		}
		return $pair;
	}

	// -----------------------------------------------------------------------
	// open() — new key, refresh-in-place, injectable clock.
	// -----------------------------------------------------------------------

	public function testOpenNewKeyCreatesOneEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open, 'a brand-new key must create exactly one entry');
		$this->assertSame('ip', $open[0]['facility']);
		$this->assertSame('pfB_Example_v4', $open[0]['item']);
		$this->assertSame('download', $open[0]['stage']);
		$this->assertSame('HTTP 404', $open[0]['message']);
		$this->assertSame(1000, $open[0]['first_seen']);
		$this->assertSame(1000, $open[0]['last_seen']);
	}

	public function testOpenExistingKeyRefreshesWithoutDuplicating(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 500', $this->dir, self::clockAt(2000));

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open, 'reopening the SAME key must refresh, never duplicate');
		$this->assertSame('HTTP 500', $open[0]['message'], 'message must be the LATEST refresh');
		$this->assertSame(1000, $open[0]['first_seen'], 'first_seen must be preserved from the original open');
		$this->assertSame(2000, $open[0]['last_seen'], 'last_seen must advance to the refresh time');
	}

	public function testOpenDefaultsToRealClockWhenNoneInjected(): void
	{
		$before = time();
		pfb_sync_status_open('dnsbl', 'SomeGroup', 'apply', 'stuck', $this->dir);
		$after = time();

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open);
		$this->assertGreaterThanOrEqual($before, $open[0]['first_seen']);
		$this->assertLessThanOrEqual($after, $open[0]['first_seen']);
	}

	// -----------------------------------------------------------------------
	// close() — existing key removed; absent key is a safe no-op.
	// -----------------------------------------------------------------------

	public function testCloseExistingKeyRemovesEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		// Before-state: the entry is genuinely open first, so close() closing it
		// is a real transition, not a no-op that happens to leave zero entries.
		$this->assertCount(1, pfb_sync_status_list_open($this->dir));

		pfb_sync_status_close('ip', 'pfB_Example_v4', 'download', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'closing the open key must remove it');
	}

	public function testCloseAbsentKeyIsSafeNoOp(): void
	{
		// No exception, no warning, no ledger file created at all.
		pfb_sync_status_close('ip', 'never_opened', 'download', $this->dir);

		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_status.json', 'close on an absent key must not write a file');
		$this->assertSame([], pfb_sync_status_list_open($this->dir));
	}

	public function testCloseAbsentKeyAmongOthersLeavesOthersIntact(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));

		// Close a DIFFERENT stage under the same facility/item — must be a no-op.
		pfb_sync_status_close('ip', 'pfB_Example_v4', 'apply', $this->dir);

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open, 'closing an unrelated stage must not touch the real entry');
		$this->assertSame('download', $open[0]['stage']);
	}

	// -----------------------------------------------------------------------
	// list_open() — facility filter.
	// -----------------------------------------------------------------------

	public function testListOpenFiltersByFacility(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'ip fail', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('dnsbl', 'SomeGroup', 'apply', 'dnsbl fail', $this->dir, self::clockAt(2000));

		$ip_only = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $ip_only);
		$this->assertSame('ip', $ip_only[0]['facility']);

		$dnsbl_only = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $dnsbl_only);
		$this->assertSame('dnsbl', $dnsbl_only[0]['facility']);

		$all = pfb_sync_status_list_open($this->dir);
		$this->assertCount(2, $all, 'NULL facility must return every facility');
	}

	// -----------------------------------------------------------------------
	// Fail-safe reads: absent / corrupt file -> empty ledger, never throw.
	// -----------------------------------------------------------------------

	public function testAbsentFileReadsAsEmpty(): void
	{
		$this->assertSame([], pfb_sync_status_list_open($this->dir));
	}

	public function testCorruptNonJsonFileReadsAsEmpty(): void
	{
		file_put_contents($this->dir . '/pfb_sync_status.json', 'this is not json{{{');

		$this->assertSame([], pfb_sync_status_list_open($this->dir));
	}

	public function testCorruptNonObjectJsonReadsAsEmpty(): void
	{
		// Valid JSON, but a scalar, not the expected facility->item->stage object.
		file_put_contents($this->dir . '/pfb_sync_status.json', '"just a string"');

		$this->assertSame([], pfb_sync_status_list_open($this->dir));
	}

	// -----------------------------------------------------------------------
	// Unwritable ledger dir — chosen contract: silent no-op, never an uncaught
	// exception. The harness helper gives root runs the same effective permission
	// boundary as an unprivileged runner.
	// -----------------------------------------------------------------------

	public function testUnwritableLedgerDirFailsSafely(): void
	{

		chmod($this->dir, 0555);

		// Must not throw / must not emit an uncaught error up to the caller.
		pfb_test_as_unprivileged(
			fn () => pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000)),
			[$this->dir]
		);

		// The chosen contract is a silent no-op: nothing observable changed.
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_status.json', 'an unwritable dir must not produce a ledger file');
	}

	// -----------------------------------------------------------------------
	// write_all() — an invalid-UTF8 message must never wipe the WHOLE ledger.
	// json_encode() returns FALSE on invalid UTF-8; file_put_contents(FALSE, ...)
	// casts to "" and SUCCEEDS (verified: it returns int(0), never FALSE), so a
	// naive "=== FALSE" guard on file_put_contents() alone never fires and an
	// empty file gets renamed over the real ledger.
	// -----------------------------------------------------------------------

	public function testOpenWithInvalidUtf8MessageDoesNotWipeExistingLedger(): void
	{
		pfb_sync_status_open('ip', 'pfB_Existing_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir), 'pre-condition: one entry exists before the bad write');

		// \xFF is never valid UTF-8 -- json_encode() of the WHOLE ledger (including
		// this new key) fails once this key is merged in.
		$badMessage = "pfctl: \xFF garbled stderr";
		pfb_sync_status_open('ip', 'pfB_Bad_v4', 'apply', $badMessage, $this->dir, self::clockAt(2000));

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(
			1,
			$open,
			'an invalid-UTF8 message must not silently wipe the pre-existing entry -- the bad write must be a no-op, not an empty-ledger rename'
		);
		$this->assertSame('pfB_Existing_v4', $open[0]['item']);
	}

	// -----------------------------------------------------------------------
	// pfb_sync_status_locked() — the read-modify-write span is held under a REAL
	// cross-process exclusive lock, not just the final write. Proven against an
	// actual second process (pcntl_fork), not a single-process simulation.
	// -----------------------------------------------------------------------

	public function testOpenBlocksUntilARealConcurrentProcessReleasesTheLedgerLock(): void
	{
		$this->assertOpenerBlocksWhileTheLedgerLockIsHeld(0);
	}

	/**
	 * @param int $openerStartDelayUs microseconds the opener waits, after proving the lock is
	 *                                contended, before it calls into the ledger -- the window in
	 *                                which the opener is running but has not reached the lock yet.
	 */
	private function assertOpenerBlocksWhileTheLedgerLockIsHeld(int $openerStartDelayUs): void
	{
		if (!function_exists('pcntl_fork') || !function_exists('pcntl_async_signals')
			|| !function_exists('pcntl_signal') || !function_exists('posix_kill') || !defined('SIGUSR1')) {
			$this->markTestSkipped('pcntl not available -- cannot spawn a real concurrent process for this test.');
		}

		$lockPath   = $this->dir . '/pfb_sync_status.json.lock';
		$controlParent = NULL;
		$controlChild = NULL;
		$eventParent = NULL;
		$eventChild = NULL;
		$holderPid = NULL;
		$openerPid = NULL;
		try {
			[$controlParent, $controlChild] = $this->signalPair();
			stream_set_timeout($controlParent, 5);
			stream_set_timeout($controlChild, 5);
			[$eventParent, $eventChild] = $this->signalPair();
			stream_set_timeout($eventParent, 5);
			stream_set_timeout($eventChild, 5);
			$holderPid = pcntl_fork();
			if ($holderPid === -1) {
				$this->markTestSkipped('pcntl_fork() failed.');
			}
			if ($holderPid === 0) {
				fclose($controlParent);
				fclose($eventParent);
				$fp = @fopen($lockPath, 'c');
				if ($fp === FALSE || !@flock($fp, LOCK_EX)) {
					@fwrite($eventChild, "HOLDER_ERROR\n");
					exit(1);
				}
				fwrite($eventChild, "LOCKED\n");
				$this->expectChildEvent($controlChild, 'RELEASE', 'ledger lock holder release', $eventChild);
				fwrite($eventChild, "RELEASING\n");
				@flock($fp, LOCK_UN);
				fclose($fp);
				fclose($controlChild);
				fclose($eventChild);
				exit(0);
			}
			fclose($controlChild);
			$controlChild = NULL;
			$this->assertSame("LOCKED\n", $this->readEvent($eventParent, 'ledger lock holder acquisition'));

			$openerPid = pcntl_fork();
			if ($openerPid === -1) {
				$this->markTestSkipped('pcntl_fork() failed.');
			}
			if ($openerPid === 0) {
				fclose($controlParent);
				fclose($eventParent);
				pcntl_async_signals(TRUE);
				pcntl_signal(SIGUSR1, static function () use ($eventChild): void {
					$functions = array_values(array_filter(array_map(
						static fn(array $frame): string => (string) ($frame['function'] ?? ''),
						debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS)
					), static fn(string $name): bool => $name !== ''));
					$required = ['pfb_flock_bounded', 'pfb_sync_status_locked', 'pfb_sync_status_open'];
					$blocked = count(array_intersect($required, $functions)) === count($required)
						&& !in_array('pfb_sync_status_read_all', $functions, TRUE);
					$event = $blocked ? 'BLOCKED' : 'NOT_BLOCKED ' . implode('|', array_slice($functions, 0, 24));
					@fwrite($eventChild, $event . "\n");
				});
				$probe = @fopen($lockPath, 'c');
				$wouldBlock = 0;
				$contended = $probe !== FALSE
					&& !@flock($probe, LOCK_EX | LOCK_NB, $wouldBlock)
					&& $wouldBlock === 1;
				if (is_resource($probe)) {
					fclose($probe);
				}
				if (!$contended) {
					fwrite($eventChild, "PROBE_FAILED\n");
					exit(1);
				}
				fwrite($eventChild, "CONTENDED\n");
				// Signal delivery cuts usleep() short, so hold the window against a
				// monotonic deadline -- the opener stays runnable and answers every probe,
				// and a wall-clock step cannot shorten or extend the window.
				$startAt = hrtime(TRUE) + ($openerStartDelayUs * 1000);
				while (hrtime(TRUE) < $startAt) {
					usleep(1000);
				}
				pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
				fwrite($eventChild, "RETURNED\n");
				fclose($eventChild);
				exit(0);
			}
			fclose($eventChild);
			$eventChild = NULL;
			$this->assertSame("CONTENDED\n", $this->readEvent($eventParent, 'concurrent opener contention'));
			$blocked = FALSE;
			$notBlockedSignals = [];
			// The wait ends on the observed BLOCKED state. A budget counted in signal
			// round trips is not a wait: an opener that is merely slow to reach the lock
			// answers NOT_BLOCKED as fast as the CPU allows and exhausts it in milliseconds
			// (#2183). The cap below is monotonic and generous -- its only job is reaping
			// a stuck run, and the pause between probes leaves the opener CPU to advance.
			$salvageDeadline = hrtime(TRUE) + (30 * 1000000000);
			while (hrtime(TRUE) < $salvageDeadline) {
				if (!@posix_kill($openerPid, SIGUSR1)) {
					$this->fail('salvage cap expired / stuck or environment: awaiting BLOCKED signal before release; opener exited');
				}
				$signalEvent = trim($this->readEvent($eventParent, 'opener blocked-state signal'));
				if ($signalEvent === 'BLOCKED') {
					$blocked = TRUE;
					break;
				}
				if (!str_starts_with($signalEvent, 'NOT_BLOCKED ')) {
					$this->fail('unexpected opener signal event: expected BLOCKED or NOT_BLOCKED, got ' . $signalEvent);
				}
				$notBlockedSignals[$signalEvent] = ($notBlockedSignals[$signalEvent] ?? 0) + 1;
				usleep(1000);
			}
			$observed = [];
			foreach ($notBlockedSignals as $signalEvent => $count) {
				$observed[] = $signalEvent . ' (x' . $count . ')';
			}
			$this->assertTrue($blocked,
				'salvage cap expired / stuck or environment: awaiting BLOCKED opener state until the salvage cap; '
				. 'observed=' . implode(';', $observed));
			fwrite($controlParent, "RELEASE\n");
			$this->assertSame("RELEASING\n", $this->readEvent($eventParent, 'ledger lock holder release while still locked'));
			$this->assertSame("RETURNED\n", $this->readEvent($eventParent, 'concurrent opener return after unlock'));
			fclose($controlParent);
			$controlParent = NULL;
			fclose($eventParent);
			$eventParent = NULL;
			pcntl_waitpid($holderPid, $holderStatus);
			$holderPid = NULL;
			pcntl_waitpid($openerPid, $openerStatus);
			$openerPid = NULL;
			$this->assertTrue(pcntl_wifexited($holderStatus) && pcntl_wexitstatus($holderStatus) === 0,
				'ledger lock holder must exit cleanly after the release event');
			$this->assertTrue(pcntl_wifexited($openerStatus) && pcntl_wexitstatus($openerStatus) === 0,
				'concurrent opener must return cleanly after the release event');
		} finally {
			if (is_resource($controlParent)) {
				@fwrite($controlParent, "RELEASE\n");
			}
			foreach ([$controlParent, $controlChild, $eventParent, $eventChild] as $stream) {
				if (is_resource($stream)) {
					@fclose($stream);
				}
			}
			foreach ([$holderPid, $openerPid] as $pid) {
				if (is_int($pid) && $pid > 0) {
					if (pcntl_waitpid($pid, $childStatus, WNOHANG) === 0 && function_exists('posix_kill')) {
						@posix_kill($pid, SIGKILL);
					}
					pcntl_waitpid($pid, $childStatus);
				}
			}
		}
	}

	// -----------------------------------------------------------------------
	// issue #2183 — the blocked-state observation must survive an opener that is
	// slow to reach the lock: it waits for the opener to BE blocked. A budget
	// counted in signal round trips is not that wait — it is spent in milliseconds
	// while the opener is still on its way, and reports the opener as NOT_BLOCKED.
	// -----------------------------------------------------------------------

	public function testOpenerIsObservedBlockedEvenWhenItIsSlowToReachTheLedgerLock(): void
	{
		$this->assertOpenerBlocksWhileTheLedgerLockIsHeld(250000);
	}

	// -----------------------------------------------------------------------
	// issue #1780 — pfb_sync_status_locked()'s EX acquire must be BOUNDED: on a
	// real, still-held lock it logs the timeout loudly (observable) and still
	// runs $fn() (fail-open contract unchanged), and that signal must
	// DISCRIMINATE -- never fire on an ordinary uncontended success.
	// -----------------------------------------------------------------------

	public function testSyncStatusLockedExpiryIsObservableAndStillRunsFn(): void
	{
		if (!function_exists('pcntl_fork') || !function_exists('posix_kill')) {
			$this->markTestSkipped('pcntl_fork() and posix_kill() required for fork cleanup.');
		}

		$originalPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb'] = array_merge($originalPfb, [
			'log'    => $this->dir . '/pfblockerng.log',
			'errlog' => $this->dir . '/error.log',
		]);

		$lockPath   = $this->dir . '/pfb_sync_status.json.lock';
		$holderParent = NULL;
		$holderChild = NULL;
		$pid = NULL;
		$primaryError = NULL;
		$cleanupError = NULL;
		try {
			[$holderParent, $holderChild] = $this->signalPair();
			stream_set_timeout($holderParent, 5);
			stream_set_timeout($holderChild, 5);
			$pid = pcntl_fork();
			if ($pid === -1) {
				$this->markTestSkipped('pcntl_fork() failed.');
			}

			if ($pid === 0) {
				fclose($holderParent);
				$fp = @fopen($lockPath, 'c');
				if ($fp === FALSE || !@flock($fp, LOCK_EX)) {
					@fwrite($holderChild, "HOLDER_ERROR\n");
					@fclose($holderChild);
					exit(1);
				}
				fwrite($holderChild, "LOCKED\n");
				$this->expectChildEvent($holderChild, 'RELEASE', 'sync-status expiry holder release');
				@flock($fp, LOCK_UN);
				fclose($fp);
				fwrite($holderChild, "UNLOCKED\n");
				fclose($holderChild);
				exit(0);
			}

			fclose($holderChild);
			$holderChild = NULL;
			$this->assertSame("LOCKED\n", $this->readEvent($holderParent, 'sync-status expiry holder acquisition'));

			$fnRan = FALSE;
			pfb_sync_status_locked($this->dir, function () use (&$fnRan) {
				$fnRan = TRUE;
			}, 0.1);

			$this->assertTrue($fnRan,
				'the callable must still run under the fail-open contract even after the lock acquire times out');

			$log = (string) file_get_contents($GLOBALS['pfb']['log']);
			$this->assertStringContainsString('sync-status ledger lock timed out', $log,
				'a timed-out acquire must be logged loudly -- an operator-observable signal, never silent');
		} catch (Throwable $error) {
			$primaryError = $error;
		}
		$released = FALSE;
		if (is_resource($holderParent)) {
			@fwrite($holderParent, "RELEASE\n");
			try {
				$event = trim($this->readEvent($holderParent, 'sync-status expiry holder cleanup'));
				if ($event !== 'UNLOCKED') {
					throw new RuntimeException("sync-status expiry holder cleanup expected UNLOCKED, got {$event}");
				}
				$released = TRUE;
			} catch (Throwable $error) {
				$cleanupError = $error;
			}
			@fclose($holderParent);
			$holderParent = NULL;
		}
		if (is_int($pid) && $pid > 0) {
			if ($released) {
				$waited = pcntl_waitpid($pid, $waitStatus);
			} else {
				$waited = pcntl_waitpid($pid, $waitStatus, WNOHANG);
				if ($waited === 0 && function_exists('posix_kill')) {
					@posix_kill($pid, SIGKILL);
					$waited = pcntl_waitpid($pid, $waitStatus);
				} elseif ($waited === 0 && $cleanupError === NULL) {
					$cleanupError = new RuntimeException('sync-status expiry holder cannot be reaped: posix_kill unavailable');
				}
			}
			if ($waited < 0 && $cleanupError === NULL) {
				$cleanupError = new RuntimeException('sync-status expiry holder waitpid failed');
			} elseif ($waited > 0 && (!pcntl_wifexited($waitStatus) || pcntl_wexitstatus($waitStatus) !== 0)
				&& $cleanupError === NULL) {
				$cleanupError = new RuntimeException('sync-status expiry holder exited unsuccessfully');
			}
			$pid = NULL;
		}
		if (is_resource($holderChild)) {
			@fclose($holderChild);
		}
		$GLOBALS['pfb'] = $originalPfb;
		if ($primaryError !== NULL) {
			throw $primaryError;
		}
		if ($cleanupError !== NULL) {
			throw $cleanupError;
		}
	}

	public function testSyncStatusLockedSuccessDoesNotEmitTimeoutSignal(): void
	{
		$originalPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb'] = array_merge($originalPfb, [
			'log'    => $this->dir . '/pfblockerng_success.log',
			'errlog' => $this->dir . '/error_success.log',
		]);

		try {
			$fnRan = FALSE;
			pfb_sync_status_locked($this->dir, function () use (&$fnRan) {
				$fnRan = TRUE;
			}, 5.0);

			$this->assertTrue($fnRan, 'the callable must run on the ordinary uncontended success path');

			$log = file_exists($GLOBALS['pfb']['log']) ? (string) file_get_contents($GLOBALS['pfb']['log']) : '';
			$this->assertStringNotContainsString('lock timed out', $log,
				'the timeout signal must DISCRIMINATE -- it must never fire on an uncontended success');
		} finally {
			$GLOBALS['pfb'] = $originalPfb;
		}
	}

	// -----------------------------------------------------------------------
	// pfb_sync_status_close_removed_alias() — issue #1014/#1019/#2060: close an
	// alias's orphaned alias-pass-managed entries (download, script) on rename/delete.
	// -----------------------------------------------------------------------

	public function testCloseRemovedAliasIpv4ClosesDownloadEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		// Before-state: the download entry is genuinely open first.
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'ipv4 removal must close pfB_Foo_v4/download');
	}

	public function testCloseRemovedAliasIpv6ClosesDownloadEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v6', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv6', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'ipv6 removal must close pfB_Foo_v6/download');
	}

	public function testCloseRemovedAliasDnsblClosesDownloadEntry(): void
	{
		pfb_sync_status_open('dnsbl', 'DNSBL_Foo', 'download', 'timeout', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		pfb_sync_status_close_removed_alias('dnsbl', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'dnsbl removal must close DNSBL_Foo/download');
	}

	public function testCloseRemovedAliasEmptyAliasnameIsNoOp(): void
	{
		// pfb_sync_status_close() already no-ops on an absent key, so the ONLY fixture that
		// discriminates "empty-guard present" from "absent" is a pre-opened pfB__v4 entry --
		// the exact key the un-guarded switch ('ipv4' + '') would build and wrongly close.
		pfb_sync_status_open('ip', 'pfB__v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', '', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $open, 'an empty aliasname must be a no-op even when pfB__v4 happens to be open');
		$this->assertSame('pfB__v4', $open[0]['item']);
	}

	public function testCloseRemovedAliasUnknownGtypeIsNoOp(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		// 'geoip' has no download ledger key shape -- must no-op, never crash.
		pfb_sync_status_close_removed_alias('geoip', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open, 'an unknown gtype must leave an unrelated open entry untouched');
		$this->assertSame('pfB_Foo_v4', $open[0]['item']);
	}

	public function testCloseRemovedAliasNeverClosesTheTickManagedApplyStage(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'apply', '[pfctl] failed', $this->dir, self::clockAt(1000));
		// Before-state: both stages genuinely open.
		$this->assertCount(2, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $open, 'the tick-managed apply stage must survive alias removal');
		$this->assertSame('apply', $open[0]['stage'], 'the surviving entry must be the apply stage');
	}

	public function testCloseRemovedAliasKeyPrecisionLeavesOtherAliasesOpen(): void
	{
		// Prefix-adjacent sibling proves EXACT-key match, not a prefix/substring match:
		// closing 'Foo' must close only pfB_Foo_v4 and leave pfB_FooBar_v4 open.
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_FooBar_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(2000));
		$this->assertCount(2, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $open, 'closing Foo must close only its exact key, leaving prefix-adjacent FooBar open');
		$this->assertSame('pfB_FooBar_v4', $open[0]['item']);
	}

	// -----------------------------------------------------------------------
	// issue #2060: stage='script' (#1958) is alias-pass-managed like 'download'
	// -- removal must close it too, else no later pass runs its paired clear.
	// -----------------------------------------------------------------------

	public function testCloseRemovedAliasIpv4ClosesScriptEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'script', 'Pre-script FAIL - serving last known-good', $this->dir, self::clockAt(1000));
		// Before-state: the script entry is genuinely open first.
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'ipv4 removal must close pfB_Foo_v4/script');
	}

	public function testCloseRemovedAliasIpv6ClosesScriptEntry(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v6', 'script', 'Pre-script FAIL - serving last known-good', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv6', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'ipv6 removal must close pfB_Foo_v6/script');
	}

	public function testCloseRemovedAliasDnsblClosesScriptEntry(): void
	{
		pfb_sync_status_open('dnsbl', 'DNSBL_Foo', 'script', 'Pre-script FAIL - serving last known-good', $this->dir, self::clockAt(1000));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		pfb_sync_status_close_removed_alias('dnsbl', 'Foo', $this->dir);

		$this->assertSame([], pfb_sync_status_list_open($this->dir), 'dnsbl removal must close DNSBL_Foo/script');
	}

	public function testCloseRemovedAliasClosesEveryAliasPassManagedStageAndLeavesApplyOpen(): void
	{
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'script', 'Post-script FAIL', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'apply', '[pfctl] failed', $this->dir, self::clockAt(1000));
		// Before-state: all three stages genuinely open for the same item.
		$this->assertCount(3, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $open,
			'download and script are alias-pass-managed and must close; apply is tick-managed and must survive');
		$this->assertSame('apply', $open[0]['stage'], 'the surviving entry must be the apply stage');
	}

	public function testCloseRemovedAliasScriptStageMatchesTheExactKeyOnly(): void
	{
		// Prefix-adjacent sibling proves EXACT-key match for the script stage too:
		// deleting 'Foo' must never sweep the live pfB_FooBar_v4's own entry.
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'script', 'Pre-script FAIL', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('ip', 'pfB_FooBar_v4', 'script', 'Pre-script FAIL', $this->dir, self::clockAt(2000));
		$this->assertCount(2, pfb_sync_status_list_open($this->dir, 'ip'));

		pfb_sync_status_close_removed_alias('ipv4', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir, 'ip');
		$this->assertCount(1, $open, 'closing Foo must close only its exact script key, leaving prefix-adjacent FooBar open');
		$this->assertSame('pfB_FooBar_v4', $open[0]['item']);
	}

	public function testCloseRemovedAliasScriptStageDoesNotCrossFacilities(): void
	{
		// A DNSBL group and an IP alias may carry the same aliasname; removing
		// one must never close the other facility's script entry.
		pfb_sync_status_open('ip', 'pfB_Foo_v4', 'script', 'Pre-script FAIL', $this->dir, self::clockAt(1000));
		pfb_sync_status_open('dnsbl', 'DNSBL_Foo', 'script', 'Pre-script FAIL', $this->dir, self::clockAt(1000));
		$this->assertCount(2, pfb_sync_status_list_open($this->dir));

		pfb_sync_status_close_removed_alias('dnsbl', 'Foo', $this->dir);

		$open = pfb_sync_status_list_open($this->dir);
		$this->assertCount(1, $open, 'removing the DNSBL group must leave the same-named IP alias untouched');
		$this->assertSame('ip', $open[0]['facility']);
		$this->assertSame('pfB_Foo_v4', $open[0]['item']);
	}

	// A lock on each ledger file still returns that file's entries. The due read
	// returns the seeded entry while pfb_due_ledger.json is locked.
	public function testExtraOnlyLockTimeoutDoesNotRequireMain(): void
	{
		$syncRaw = '{"ip":{"pfB_Example_v4":{"download":{"message":"HTTP 404","first_seen":1000,"last_seen":1000}}}}';
		$dueEntry = ['last_run' => 1000, 'next_due' => 500, 'jitter' => 7];
		$files = [
			'pfb_due_ledger.json'       => json_encode(['dcc' => $dueEntry], JSON_THROW_ON_ERROR),
			'pfb_sync_status.json'      => $syncRaw,
			'pfb_sync_status.json.lock' => '',
		];
		foreach ($files as $name => $contents) {
			file_put_contents($this->dir . '/' . $name, $contents);
		}
		$before = pfb_due_ledger_read_entry('dcc', $this->dir);
		$this->assertSame($dueEntry, $before,
			'before: expected the seeded due entry ' . json_encode($dueEntry) . ', actual ' . json_encode($before));

		$holders = [];
		foreach (array_keys($files) as $name) {
			$path = $this->dir . '/' . $name;
			$holder = fopen($path, 'c');
			$this->assertNotFalse($holder, 'expected to open ' . $name);
			$this->assertTrue(flock($holder, LOCK_EX), 'expected an exclusive lock on ' . $name);
			$holders[] = $holder;
		}

		$extraPath = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$childCode = <<<'PHP'
require $argv[1];
if (function_exists('pfb_logger') || !function_exists('logger')) {
	exit(3);
}
$due = pfb_due_ledger_read_entry('dcc', $argv[2]);
$corrupt = FALSE;
$sync = pfb_sync_status_read_all($argv[2], $corrupt);
$callbackRan = FALSE;
pfb_sync_status_locked($argv[2], static function () use (&$callbackRan): void {
	$callbackRan = TRUE;
}, 0.05);
echo json_encode([
	'due' => $due,
	'sync' => $sync,
	'corrupt' => $corrupt,
	'callback_ran' => $callbackRan,
], JSON_THROW_ON_ERROR), "\n";
PHP;
		// Outer cap. The due read takes no lock; the cap only bounds a read that would block.
		$child = $this->runPhpChild($childCode, [$extraPath, $this->dir], 15_000_000_000);
		foreach ($holders as $holder) {
			flock($holder, LOCK_UN);
			fclose($holder);
		}

		$this->assertFalse($child['timed_out'], 'expected the child to finish, actual blocked');
		$this->assertSame(0, $child['exit'], 'expected exit 0, actual ' . $child['exit'] . ' stderr=' . $child['stderr']);
		$output = $child['stdout'];
		$result = json_decode($output, TRUE);
		$this->assertIsArray($result, 'expected JSON from the child, actual ' . $output);
		$expectedSync = json_decode($syncRaw, TRUE);
		$this->assertTrue(
			$result['callback_ran'] ?? FALSE,
			'expected the sidecar callback to run, actual ' . var_export($result['callback_ran'] ?? NULL, TRUE)
		);
		$this->assertFalse(
			$result['corrupt'] ?? TRUE,
			'expected corrupt FALSE, actual ' . var_export($result['corrupt'] ?? NULL, TRUE)
		);
		$this->assertSame(
			$expectedSync,
			$result['sync'] ?? NULL,
			'expected the sync ledger while its file is locked, actual ' . json_encode($result['sync'] ?? NULL)
		);
		$this->assertSame(
			$dueEntry,
			$result['due'] ?? NULL,
			'expected the seeded due entry ' . json_encode($dueEntry)
			. ' while the file is locked, actual ' . json_encode($result['due'] ?? NULL)
		);
	}

	/**
	 * An exclusive lock on the ledger file does not hide the open entries.
	 */
	public function testListOpenReturnsEntriesWhileTheLedgerFileIsLocked(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$handle = $this->holdExclusive($this->dir . '/pfb_sync_status.json');
		try {
			$open = pfb_sync_status_list_open($this->dir);
		} finally {
			$this->releaseExclusive($handle);
		}

		$actual = array_map(static fn (array $entry): array => [
			'facility' => $entry['facility'] ?? NULL,
			'item'     => $entry['item'] ?? NULL,
			'stage'    => $entry['stage'] ?? NULL,
			'message'  => $entry['message'] ?? NULL,
		], $open);
		$this->assertSame(
			[['facility' => 'ip', 'item' => 'pfB_Example_v4', 'stage' => 'download', 'message' => 'HTTP 404']],
			$actual,
			'expected the open failure, actual ' . json_encode($actual)
		);
	}

	/**
	 * Opening a second failure while the ledger file is locked keeps the first and records the new one.
	 */
	public function testOpenRecordsTheNewEntryAndKeepsTheOldOneWhileTheLedgerFileIsLocked(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$handle = $this->holdExclusive($this->dir . '/pfb_sync_status.json');
		try {
			pfb_sync_status_open('dnsbl', 'SomeGroup', 'apply', 'apply failed', $this->dir, self::clockAt(2000));
			$data = $this->decodedLedger();
		} finally {
			$this->releaseExclusive($handle);
		}

		$expected = [
			'ip' => [
				'pfB_Example_v4' => [
					'download' => ['message' => 'HTTP 404', 'first_seen' => 1000, 'last_seen' => 1000],
				],
			],
			'dnsbl' => [
				'SomeGroup' => [
					'apply' => ['message' => 'apply failed', 'first_seen' => 2000, 'last_seen' => 2000],
				],
			],
		];
		$this->assertSame($expected, $data, 'expected both failures, actual ' . json_encode($data));
	}

	/**
	 * Closing an entry while the ledger file is locked clears that entry.
	 */
	public function testCloseClearsItsEntryWhileTheLedgerFileIsLocked(): void
	{
		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));
		$handle = $this->holdExclusive($this->dir . '/pfb_sync_status.json');
		try {
			pfb_sync_status_close('ip', 'pfB_Example_v4', 'download', $this->dir);
			$data = $this->decodedLedger();
		} finally {
			$this->releaseExclusive($handle);
		}

		$this->assertSame([], $data, 'expected the entry to be cleared, actual ' . json_encode($data));
	}

	/**
	 * A lock on the shared staging name does not stop a write. issue #5363.
	 */
	public function testWriteCompletesWhileTheSharedStagingFileIsLocked(): void
	{
		$staging = $this->dir . '/pfb_sync_status.json.tmp';
		file_put_contents($staging, 'old');
		$handle = $this->holdExclusive($staging);
		$payload = [
			'ip' => [
				'pfB_Example_v4' => [
					'download' => ['message' => 'HTTP 404', 'first_seen' => 1000, 'last_seen' => 1000],
				],
			],
		];
		$extraPath = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$childCode = <<<'PHP'
require $argv[1];
$data = json_decode($argv[3], TRUE, 512, JSON_THROW_ON_ERROR);
pfb_sync_status_write_all($data, $argv[2]);
echo "done\n";
PHP;
		try {
			$result = $this->runPhpChild($childCode, [$extraPath, $this->dir, json_encode($payload)], 5_000_000_000);
		} finally {
			$this->releaseExclusive($handle);
		}

		$actual = $result['timed_out'] ? 'blocked' : trim($result['stdout']);
		$this->assertSame(
			'done',
			$actual,
			'expected the write to finish, actual ' . $actual
				. ($result['stderr'] !== '' ? ' stderr=' . $result['stderr'] : '')
		);
		$this->assertSame(0, $result['exit'], 'expected exit 0, actual ' . $result['exit']);
		$this->assertSame($payload, $this->decodedLedger(), 'expected the written ledger, actual ' . json_encode($this->decodedLedger()));
	}

	/**
	 * A finished write leaves a ledger that parses and no staging file in the folder.
	 */
	public function testWriteLeavesNoStagingFileAndTheLedgerParses(): void
	{
		$payload = [
			'ip' => [
				'pfB_Example_v4' => [
					'download' => ['message' => 'HTTP 404', 'first_seen' => 1000, 'last_seen' => 1000],
				],
			],
		];
		pfb_sync_status_write_all($payload, $this->dir);

		$names = $this->entryNames($this->dir);
		$this->assertSame(['pfb_sync_status.json'], $names, 'expected only the ledger file, actual ' . implode(', ', $names));
		$this->assertSame($payload, $this->decodedLedger(), 'expected the written ledger, actual ' . json_encode($this->decodedLedger()));
	}

	/**
	 * The ledger file is mode 0600 when the process umask is 022.
	 */
	public function testWriteStoresTheLedgerAsMode0600(): void
	{
		pfb_sync_status_write_all([
			'ip' => [
				'pfB_Example_v4' => [
					'download' => ['message' => 'HTTP 404', 'first_seen' => 1000, 'last_seen' => 1000],
				],
			],
		], $this->dir);

		$mode = fileperms($this->dir . '/pfb_sync_status.json') & 0777;
		$this->assertSame('0600', sprintf('%04o', $mode), 'expected mode 0600, actual ' . sprintf('%04o', $mode));
	}

	/** A ledger folder reached through a symbolic link is still the ledger's own folder. */
	public function testAWriteThroughALinkedFolderIsRecorded(): void
	{
		$real = $this->dir . '/real';
		$link = $this->dir . '/link';
		$this->assertTrue(mkdir($real, 0700));
		$this->assertTrue(symlink($real, $link));

		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $link, self::clockAt(1000));

		$this->assertCount(1, pfb_sync_status_list_open($real), 'expected the failure in the folder behind the link');
	}

	/** A change removes the staged files that an interrupted write left long ago, and only those. */
	public function testAChangeRemovesOldStagedFilesAndKeepsRecentOnes(): void
	{
		$old = $this->dir . '/.pfb_sync_status.old';
		$shared = $this->dir . '/pfb_sync_status.json.tmp';	// the one staging name an earlier version used
		$recent = $this->dir . '/.pfb_sync_status.recent';	// another writer may still be about to rename it
		$other = $this->dir . '/.pfb_schedule.old';
		foreach ([$old, $shared, $recent, $other] as $file) {
			file_put_contents($file, '{}');
		}
		touch($old, time() - 7200);
		touch($shared, time() - 7200);
		touch($other, time() - 7200);

		pfb_sync_status_open('ip', 'pfB_Example_v4', 'download', 'HTTP 404', $this->dir, self::clockAt(1000));

		$this->assertFileDoesNotExist($old);
		$this->assertFileDoesNotExist($shared);
		$this->assertFileExists($recent);
		$this->assertFileExists($other);
		$this->assertCount(1, pfb_sync_status_list_open($this->dir));
	}

	/** A write whose rename fails (a folder is at the ledger's path) removes its staged file. */
	public function testAWriteWhoseRenameFailsLeavesNoStagedFile(): void
	{
		$this->assertTrue(mkdir($this->dir . '/pfb_sync_status.json'));

		pfb_sync_status_write_all(['ip' => []], $this->dir);

		$this->assertSame(['pfb_sync_status.json'], $this->entryNames($this->dir));
	}

	/** A write that the system cuts short (a file size limit here) leaves the ledger as it was and no staged file. */
	public function testAWriteThatIsCutShortKeepsTheLedger(): void
	{
		$kept = ['ip' => ['pfB_Keep_v4' => ['download' => ['message' => 'keep', 'first_seen' => 1, 'last_seen' => 1]]]];
		pfb_sync_status_write_all($kept, $this->dir);
		$extraPath = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$childCode = <<<'PHP'
require $argv[1];
$message = str_repeat('x', 65536);
echo file_put_contents($argv[2] . '/limit', $message) === FALSE ? 'limited' : 'unlimited';
unlink($argv[2] . '/limit');
pfb_sync_status_write_all(['ip' => ['pfB_New_v4' => ['download' => ['message' => $message]]]], $argv[2]);
PHP;
		// The limit is one block; the signal it raises is ignored, so the write returns a short count instead
		$result = $this->runCommand(
			['/bin/sh', '-c', 'trap "" 25; ulimit -f 1; exec "$@"', 'sh', PHP_BINARY, '-d', 'display_errors=stderr', '-r', $childCode, $extraPath, $this->dir],
			5_000_000_000
		);

		$this->assertSame('limited', $result['stdout'], "before: the file size limit did not apply; stderr={$result['stderr']}");
		$this->assertSame($kept, $this->decodedLedger());
		$this->assertSame(['pfb_sync_status.json'], $this->entryNames($this->dir));
	}

	/** tempnam() can stage in the system temp folder instead: that copy never replaces the ledger's contents in place. */
	public function testAFileStagedInAnotherFolderNeverReachesTheLedger(): void
	{
		$kept = ['ip' => ['pfB_Keep_v4' => ['download' => ['message' => 'keep', 'first_seen' => 1, 'last_seen' => 1]]]];
		pfb_sync_status_write_all($kept, $this->dir);
		$temp = '/dev/shm/pfb_sync_status_test_' . getmypid() . '_' . uniqid();	// another filesystem: a rename from it is a copy
		$this->assertTrue(mkdir($temp, 0777));
		chmod($temp, 0777);
		chmod($this->dir . '/pfb_sync_status.json', 0666);
		chmod($this->dir, 0555);
		$extraPath = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$childCode = <<<'PHP'
require $argv[1];
if (posix_geteuid() === 0) {
	posix_seteuid(65534);	// root may write into a read-only folder
}
pfb_sync_status_write_all(['ip' => []], $argv[2]);
echo sys_get_temp_dir();
PHP;
		try {
			$result = $this->runPhpChild($childCode, [$extraPath, $this->dir], 5_000_000_000, ['TMPDIR' => $temp]);
			$left = $this->entryNames($temp);
		} finally {
			chmod($this->dir, 0777);
			rmdir_recursive($temp);
		}

		$this->assertSame($temp, $result['stdout'], "expected the child to finish with its own temp folder; stderr={$result['stderr']}");
		$this->assertSame($kept, $this->decodedLedger());
		$this->assertSame([], $left, 'expected nothing left in the temp folder');
	}

	/** A write into a read-only folder leaves the ledger there as it was. */
	public function testWriteIntoAReadOnlyFolderLeavesTheLedgerUntouched(): void
	{
		$kept = ['ip' => ['pfB_Keep_v4' => ['download' => ['message' => 'keep', 'first_seen' => 1, 'last_seen' => 1]]]];
		pfb_sync_status_write_all($kept, $this->dir);
		$before = $this->entryNames($this->dir);
		$dir = $this->dir;
		$this->assertTrue(chmod($dir, 0555), 'expected to make the ledger folder read-only');
		try {
			pfb_test_as_unprivileged(static function () use ($dir): void {
				pfb_sync_status_write_all(['ip' => []], $dir);
			}, [$dir]);
		} finally {
			chmod($dir, 0777);
		}

		$this->assertSame($kept, $this->decodedLedger());
		$this->assertSame($before, $this->entryNames($dir));
	}

	/** tempnam() falls back to the system temp folder when the ledger folder is missing: nothing may stay there. */
	public function testWriteIntoAMissingFolderLeavesNothingInTheTempFolder(): void
	{
		$temp = $this->dir . '/temp';
		$this->assertTrue(mkdir($temp, 0700));
		$extraPath = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$childCode = <<<'PHP'
require $argv[1];
pfb_sync_status_write_all(['ip' => []], $argv[2]);
echo sys_get_temp_dir();
PHP;

		$result = $this->runPhpChild($childCode, [$extraPath, $this->dir . '/missing'], 5_000_000_000, ['TMPDIR' => $temp]);

		$this->assertSame($temp, $result['stdout'], "expected the child to finish with its own temp folder; stderr={$result['stderr']}");
		$this->assertSame([], $this->entryNames($temp), 'expected nothing left in the temp folder');
		$this->assertDirectoryDoesNotExist($this->dir . '/missing');
	}

	/** @return array<string,array{0:string,1:array<mixed>}> raw file bytes, then what read_all() returns for them */
	public static function damagedLedgerProvider(): array
	{
		return [
			'not JSON'        => ['not valid json {{{{', []],
			'JSON scalar'     => ['5', []],
			'JSON null'       => ['null', []],
			'whitespace only' => ["\n", []],
			'JSON list'       => ['[{"ip":{"Alias_v4":{"download":{"message":"m"}}}}]', [['ip' => ['Alias_v4' => ['download' => ['message' => 'm']]]]]],
		];
	}

	/** @param array<mixed> $returned */
	#[DataProvider('damagedLedgerProvider')]
	public function testReadAllFlagsADamagedLedgerWithoutChangingWhatItReturns(string $raw, array $returned): void
	{
		file_put_contents($this->dir . '/pfb_sync_status.json', $raw);
		$corrupt = FALSE;

		$data = pfb_sync_status_read_all($this->dir, corrupt: $corrupt);

		$this->assertTrue($corrupt, 'expected $corrupt TRUE, actual ' . var_export($corrupt, TRUE));
		$this->assertSame($returned, $data, 'expected ' . json_encode($returned) . ', actual ' . json_encode($data));
	}

	/** @return array<string,array{0:?string}> raw file bytes; NULL leaves the file absent */
	public static function intactLedgerProvider(): array
	{
		return [
			'absent file'  => [NULL],
			'empty file'   => [''],
			'empty list'   => ['[]'],
			'empty object' => ['{}'],
			'object'       => ['{"ip":{"Alias_v4":{"download":{"message":"m"}}}}'],
		];
	}

	#[DataProvider('intactLedgerProvider')]
	public function testReadAllDoesNotFlagAnAbsentEmptyOrObjectLedger(?string $raw): void
	{
		if ($raw !== NULL) {
			file_put_contents($this->dir . '/pfb_sync_status.json', $raw);
		}
		$corrupt = TRUE;	// deliberately wrong initial value

		pfb_sync_status_read_all($this->dir, corrupt: $corrupt);

		$this->assertFalse($corrupt, 'expected $corrupt FALSE, actual ' . var_export($corrupt, TRUE));
	}

	public function testReadAllFlagsANonFileAtTheLedgerPath(): void
	{
		mkdir($this->dir . '/pfb_sync_status.json');
		$corrupt = FALSE;

		$data = pfb_sync_status_read_all($this->dir, corrupt: $corrupt);

		$this->assertSame([], $data, 'expected an empty ledger, actual ' . json_encode($data));
		$this->assertTrue($corrupt, 'expected $corrupt TRUE, actual ' . var_export($corrupt, TRUE));
	}
}
