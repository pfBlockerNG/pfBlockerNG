<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The DNS config lock is one file in the run folder, mode 0600, with no group or other bits.
 * Another open that already holds that file makes the call give up after its wait, without reading config.xml.
 * unlock() releases the file. A file left readable becomes owner-only. A fresh read that fails releases it too.
 * Another process sees the file held, and a program started while it is held does not keep it (close-on-exec).
 */
#[CoversFunction('pfb_dns_config_lock')]
final class DnsConfigLockFileTest extends TestCase
{
	private const TOUCHED = [
		'pfb_test_dns_config_lock',
		'pfb_test_lock_events',
		'pfb_test_lock_held',
		'pfb_test_try_lock_fail',
		'pfb_test_try_lock_busy_for',
		'pfb_test_config_read_calls',
		'pfb_test_config_read_fails',
		'pfb_test_config_read_hook',
		'pfb_test_config_read_lock_held',
	];

	private string $dir = '';

	private bool $pathsSaved = FALSE;

	private bool $hadRun = FALSE;

	private bool $hadTmp = FALSE;

	private mixed $savedRun = NULL;

	private mixed $savedTmp = NULL;

	/** @var list<resource> */
	private array $handles = [];

	/** @var array<string, array{set: bool, value: mixed}> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::TOUCHED as $name) {
			$this->savedGlobals[$name] = [
				'set' => array_key_exists($name, $GLOBALS),
				'value' => $GLOBALS[$name] ?? NULL,
			];
			unset($GLOBALS[$name]);
		}
		$this->hadRun = array_key_exists('varrun_path', $GLOBALS['g']);
		$this->savedRun = $GLOBALS['g']['varrun_path'] ?? NULL;
		$this->hadTmp = array_key_exists('tmp_path', $GLOBALS['g']);
		$this->savedTmp = $GLOBALS['g']['tmp_path'] ?? NULL;
		$this->pathsSaved = TRUE;

		$this->dir = sys_get_temp_dir() . '/pfb_dns_config_lock_' . bin2hex(random_bytes(6));
		$run = $this->dir . '/run';
		$tmp = $this->dir . '/tmp';
		$this->assertTrue(mkdir($run, 0700, TRUE), "expected to create the run folder {$run}, got false");
		$this->assertTrue(mkdir($tmp, 0700, TRUE), "expected to create the temporary folder {$tmp}, got false");
		$GLOBALS['g']['varrun_path'] = $run;
		$GLOBALS['g']['tmp_path'] = $tmp;
	}

	protected function tearDown(): void
	{
		foreach ($this->handles as $handle) {
			if (is_resource($handle)) {
				flock($handle, LOCK_UN);
				fclose($handle);
			}
		}
		$this->handles = [];
		if ($this->dir !== '' && is_dir($this->dir)) {
			rmdir_recursive($this->dir);
		}
		foreach ($this->savedGlobals as $name => $saved) {
			if ($saved['set']) {
				$GLOBALS[$name] = $saved['value'];
			} else {
				unset($GLOBALS[$name]);
			}
		}
		if ($this->pathsSaved) {
			if ($this->hadRun) {
				$GLOBALS['g']['varrun_path'] = $this->savedRun;
			} else {
				unset($GLOBALS['g']['varrun_path']);
			}
			if ($this->hadTmp) {
				$GLOBALS['g']['tmp_path'] = $this->savedTmp;
			} else {
				unset($GLOBALS['g']['tmp_path']);
			}
		}
	}

	public function testTheLockFileIsOwnerOnlyInTheRunFolder(): void
	{
		// The lock file is created in the run folder and only its owner can open it.
		$lock = pfb_dns_config_lock();
		try {
			$path = $this->lockPath();
			$mode = is_file($path) ? sprintf('%04o', fileperms($path) & 0777) : 'absent';
			$tryLock = $this->tryLockEvents();
			$this->assertSame([], $tryLock, "expected no try_lock event and lock file {$path} mode 0600, got try_lock "
				. json_encode($tryLock) . ", mode {$mode}");
			$this->assertFileExists($path, "expected the lock file {$path} to exist, got absent");
			$this->assertSame('0600', $mode, "expected mode 0600, got {$mode}");
			$other = fileperms($path) & 0077;
			$this->assertSame(0, $other, 'expected no group or other bits, got ' . sprintf('%04o', $other));
			$tmpLock = $GLOBALS['g']['tmp_path'] . '/pfb_dns_config.lock';
			$tmpState = is_file($tmpLock) ? 'present' : 'absent';
			$this->assertFileDoesNotExist($tmpLock, "expected no lock file in the temporary folder {$tmpLock}, got {$tmpState}");
		} finally {
			$this->release($lock);
		}
	}

	public function testTheLockFileGivesUpWhileAnotherOpenHoldsIt(): void
	{
		// Another open already holds the lock file, so this call gives up and does not read config.xml.
		$holder = $this->openLockFile();
		$this->assertTrue(flock($holder, LOCK_EX), 'expected to hold the lock file, got false');
		$started = hrtime(TRUE);
		$lock = pfb_dns_config_lock();
		$elapsed = (hrtime(TRUE) - $started) / 1e9;
		try {
			$shown = sprintf('%.3f', $elapsed);
			$reads = $GLOBALS['pfb_test_config_read_calls'] ?? [];
			$this->assertNull($lock, 'expected NULL while the lock file is held, got ' . $this->describe($lock)
				. " after {$shown} seconds; try_lock " . json_encode($this->tryLockEvents())
				. '; config reads ' . json_encode($reads));
			$this->assertGreaterThanOrEqual(9, $elapsed, "expected the wait to be at least 9 seconds, got {$shown}");
			$this->assertLessThan(20, $elapsed, "expected the wait to be under 20 seconds, got {$shown}");
			$this->assertSame([], $reads, 'expected config.xml not to be read, got ' . json_encode($reads));
		} finally {
			$this->release($lock);
		}
	}

	public function testUnlockReleasesTheLockFile(): void
	{
		// The returned handle holds the lock file. After unlock(), another open can take it.
		$lock = pfb_dns_config_lock();
		try {
			$this->assertIsResource($lock, 'expected a handle for the lock file, got ' . $this->describe($lock));
			$this->assertFalse($this->otherOpenTakesTheLock(), 'expected the lock file to be held, got a lock that was free');
			unlock($lock);
			$lock = NULL;
			$this->assertTrue($this->otherOpenTakesTheLock(), 'expected the lock file to be free after unlock, got held');
		} finally {
			$this->release($lock);
		}
	}

	public function testALockFileLeftReadableBecomesOwnerOnly(): void
	{
		// A lock file left at 0644 is mode 0600 once the lock is taken.
		$path = $this->lockPath();
		$created = $this->openLockFile();
		$this->assertTrue(chmod($path, 0644), "expected to leave {$path} at 0644, got false");
		fclose($created);
		$before = sprintf('%04o', fileperms($path) & 0777);
		$this->assertSame('0644', $before, "expected the lock file to start at 0644, got {$before}");

		$lock = pfb_dns_config_lock();
		try {
			$after = sprintf('%04o', fileperms($path) & 0777);
			$this->assertSame('0600', $after, "expected mode 0600, got {$after}");
		} finally {
			$this->release($lock);
		}
	}

	public function testAFailedFreshReadReleasesTheLockFile(): void
	{
		// The fresh read fails. The call returns NULL and the lock file is free again.
		$whileReading = 'not read';
		$GLOBALS['pfb_test_config_read_fails'] = TRUE;
		$GLOBALS['pfb_test_config_read_hook'] = function () use (&$whileReading): void {
			$whileReading = $this->lockFileState();
		};

		$lock = pfb_dns_config_lock();
		$this->assertNull($lock, 'expected NULL when the fresh read fails, got ' . $this->describe($lock));
		$this->assertSame('held', $whileReading, "expected the lock file to be held while config.xml is read, got {$whileReading}");
		$this->assertTrue($this->otherOpenTakesTheLock(), 'expected the lock file to be free after the failed read, got held');
	}

	public function testAnotherProcessSeesTheLockFileHeldUntilUnlock(): void
	{
		// The lock is the file lock itself: a separate process finds it held, then free once unlock() ran.
		$lock = pfb_dns_config_lock();
		try {
			$this->assertIsResource($lock, 'expected a handle for the lock file, got ' . $this->describe($lock));
			$held = $this->probeFromAnotherProcess();
			$this->assertSame('NULL', $held, "expected another process to find the lock file held, got {$held}");
			unlock($lock);
			$lock = NULL;
			$free = $this->probeFromAnotherProcess();
			$this->assertSame('ACQUIRED', $free, "expected another process to take the lock file after unlock, got {$free}");
		} finally {
			$this->release($lock);
		}
	}

	public function testAProgramStartedUnderTheLockDoesNotKeepIt(): void
	{
		// The lock file is opened close-on-exec: a program started while the lock is held does not inherit it, so the
		// lock is free once this process closes its handle, even while that program still runs.
		$lock = pfb_dns_config_lock();
		$this->assertIsResource($lock, 'expected a handle for the lock file, got ' . $this->describe($lock));
		$child = proc_open(['sleep', '5'], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		$this->assertIsResource($child, 'expected the program to start, got ' . get_debug_type($child));
		try {
			// Closed without LOCK_UN: a copy of the open file in the program would keep the lock held.
			fclose($lock);
			$state = $this->lockFileState();
			$this->assertSame('free', $state, "expected the lock file to be free while the program runs, got {$state}");
		} finally {
			proc_terminate($child, 9);
			proc_close($child);
		}
	}

	/** ACQUIRED or NULL: a fresh PHP process tries the lock file once without waiting. */
	private function probeFromAnotherProcess(): string
	{
		$script = '$f = fopen($argv[1], "c"); echo ($f !== FALSE && flock($f, LOCK_EX | LOCK_NB)) ? "ACQUIRED" : "NULL";';
		$process = proc_open([PHP_BINARY, '-r', $script, $this->lockPath()], [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process, 'expected the probe process to start, got ' . get_debug_type($process));
		$out = trim((string) stream_get_contents($pipes[1]));
		$err = trim((string) stream_get_contents($pipes[2]));
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);
		return $out !== '' ? $out : "no output (stderr: {$err})";
	}

	private function lockPath(): string
	{
		return $GLOBALS['g']['varrun_path'] . '/pfb_dns_config.lock';
	}

	/** @return resource */
	private function openLockFile()
	{
		$path = $this->lockPath();
		$handle = fopen($path, 'ce');
		$this->assertIsResource($handle, "expected to open the lock file {$path}, got false");
		$this->handles[] = $handle;
		return $handle;
	}

	/** Another open of the lock file takes LOCK_EX without waiting. */
	private function otherOpenTakesTheLock(): bool
	{
		$path = $this->lockPath();
		$this->assertFileExists($path, "expected the lock file {$path} to exist, got absent");
		$probe = fopen($path, 'ce');
		$this->assertIsResource($probe, "expected to open the lock file {$path}, got false");
		$taken = flock($probe, LOCK_EX | LOCK_NB);
		if ($taken) {
			flock($probe, LOCK_UN);
		}
		fclose($probe);
		return $taken;
	}

	/** held, free, absent, or unopenable. */
	private function lockFileState(): string
	{
		$path = $this->lockPath();
		if (!is_file($path)) {
			return 'absent';
		}
		$probe = fopen($path, 'ce');
		if ($probe === FALSE) {
			return 'unopenable';
		}
		$taken = flock($probe, LOCK_EX | LOCK_NB);
		if ($taken) {
			flock($probe, LOCK_UN);
		}
		fclose($probe);
		return $taken ? 'free' : 'held';
	}

	/** @return list<array<int, mixed>> */
	private function tryLockEvents(): array
	{
		$events = [];
		foreach ($GLOBALS['pfb_test_lock_events'] ?? [] as $event) {
			if (is_array($event) && ($event[0] ?? NULL) === 'try_lock') {
				$events[] = $event;
			}
		}
		return $events;
	}

	private function release(mixed $lock): void
	{
		if (is_resource($lock)) {
			unlock($lock);
		}
	}

	private function describe(mixed $value): string
	{
		if (is_resource($value)) {
			$uri = stream_get_meta_data($value)['uri'] ?? '';
			return $uri === '' ? 'a handle' : 'a handle on ' . $uri;
		}
		return get_debug_type($value);
	}
}
