<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Name 'pfbmade://file': another process makes the file between the look and the open. */
final class MadeMeanwhileStream
{
	/** @var resource */
	public $context;
	public static bool $made = FALSE;
	/** @var list<string> */
	public static array $modes = [];

	private const FILE = ['dev' => 1, 'ino' => 1, 'mode' => 0100600, 'nlink' => 1, 'uid' => 0, 'gid' => 0, 'rdev' => 0,
		'size' => 0, 'atime' => 0, 'mtime' => 0, 'ctime' => 0, 'blksize' => -1, 'blocks' => -1];

	/** @return array<string, int>|false */
	public function url_stat(string $path, int $flags): array|false
	{
		return self::$made ? self::FILE : FALSE;
	}

	/** @return array<string, int> */
	public function stream_stat(): array
	{
		return self::FILE;
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		self::$modes[] = $mode;
		$free = !self::$made;
		self::$made = TRUE;
		return !($free && $mode[0] === 'x');
	}
}

/**
 * issue #5362: a lock file the package opens is readable and writable by its owner only.
 *
 * A new file is mode 0600 while the caller's umask is 022. A file that is already 0644
 * becomes 0600 in place: the same inode and the same bytes. The umask is unchanged.
 * Anything else than a regular file is not opened as a lock, and the file a link names stays as it is.
 */
final class LockFileModeTest extends TestCase
{
	private const BODY = "lock-body\n";

	private string $dir;

	private int $previousUmask;

	/** @var array<string, array{0: bool, 1: mixed}> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach ([
			'pfb', 'config', 'g',
			'pfb_schedule_dispatch_lock', 'pfb_schedule_dispatch_shutdown_registered',
			'pfb_feed_pass_lock', 'pfb_feed_pass_lock_shutdown_registered',
			'pfb_geoip_generation_read_lock', 'pfb_geoip_generation_read_depth',
		] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_lock_mode_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE), "mkdir failed: {$this->dir}");
		$this->previousUmask = umask(0022);
	}

	protected function tearDown(): void
	{
		umask($this->previousUmask);
		if (isset($GLOBALS['pfb_geoip_generation_read_lock']) && is_resource($GLOBALS['pfb_geoip_generation_read_lock'])) {
			pfb_geoip_generation_read_unlock($GLOBALS['pfb_geoip_generation_read_lock']);
		}
		pfb_schedule_dispatch_release();
		pfb_feed_pass_release();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		rmdir_recursive($this->dir);
	}

	/**
	 * One row per lock the package opens. The closure takes that lock and releases it.
	 * Its result is TRUE when the call reached the lock and finished normally.
	 *
	 * @return array<string, array{0: Closure(string): bool, 1: Closure(string): string}>
	 */
	public static function lockSites(): array
	{
		$reached = static function (string $dir, Closure $call, string $name): bool {
			$GLOBALS['pfb']['log'] = $dir . '/pfblockerng.log';
			$GLOBALS['pfb']['errlog'] = $dir . '/error.log';
			$ok = $call();
			return $ok === TRUE && is_file($dir . '/' . $name);
		};

		return [
			'scheduler dispatch' => [
				static function (string $dir) use ($reached): bool {
					$GLOBALS['pfb']['schedule_state_dir'] = $dir;
					unset($GLOBALS['pfb_schedule_dispatch_lock']);
					return $reached($dir, static function (): bool {
						$ok = pfb_schedule_dispatch_begin(0.0);
						pfb_schedule_dispatch_release();
						return $ok;
					}, 'pfb_schedule_dispatch.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_schedule_dispatch.lock',
			],
			'feed pass' => [
				static function (string $dir) use ($reached): bool {
					$GLOBALS['pfb']['dbdir'] = $dir;
					unset($GLOBALS['pfb_feed_pass_lock']);
					return $reached($dir, static function (): bool {
						$ok = pfb_feed_pass_acquire();
						pfb_feed_pass_release();
						return $ok;
					}, 'pfb_feed_pass.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_feed_pass.lock',
			],
			'feed pass busy check' => [
				static function (string $dir): bool {
					$GLOBALS['pfb']['dbdir'] = $dir;
					$GLOBALS['pfb']['log'] = $dir . '/pfblockerng.log';
					$GLOBALS['pfb']['errlog'] = $dir . '/error.log';
					unset($GLOBALS['pfb_feed_pass_lock']);
					// Not busy is the result of a probe that opened the lock and let it go.
					return pfb_feed_pass_busy() === FALSE && is_file($dir . '/pfb_feed_pass.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_feed_pass.lock',
			],
			'metrics' => [
				static function (string $dir) use ($reached): bool {
					$GLOBALS['pfb']['metrics_lock'] = $dir . '/pfb_metrics.lock';
					return $reached($dir, static function (): bool {
						$lock = pfb_metrics_lock(0.0);
						$ok = is_resource($lock);
						if ($ok) {
							flock($lock, LOCK_UN);
							fclose($lock);
						}
						return $ok;
					}, 'pfb_metrics.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_metrics.lock',
			],
			'schedule publish' => [
				static function (string $dir) use ($reached): bool {
					return $reached($dir, static function () use ($dir): bool {
						return pfb_schedule_atomic_json_publish(
							$dir . '/schedule.json',
							['ready' => TRUE],
							static fn (mixed $decoded): bool => is_array($decoded),
							[],
							0.0
						);
					}, 'schedule.json.lock');
				},
				static fn (string $dir): string => $dir . '/schedule.json.lock',
			],
			'sync status' => [
				static function (string $dir) use ($reached): bool {
					return $reached($dir, static function () use ($dir): bool {
						pfb_sync_status_open('ip', 'mode', 'apply', 'opened', $dir, static fn (): int => 1000, 0.0);
						foreach (pfb_sync_status_list_open($dir) as $entry) {
							if ($entry['facility'] === 'ip' && $entry['item'] === 'mode' && $entry['stage'] === 'apply') {
								return TRUE;
							}
						}
						return FALSE;
					}, 'pfb_sync_status.json.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_sync_status.json.lock',
			],
			'geoip publication' => [
				static function (string $dir) use ($reached): bool {
					return $reached($dir, static function () use ($dir): bool {
						$lock = pfb_geoip_generation_publication_lock($dir);
						$ok = is_resource($lock);
						if ($ok) {
							pfb_geoip_generation_publication_unlock($lock);
						}
						return $ok;
					}, '.pfb_generation.lock');
				},
				static fn (string $dir): string => $dir . '/.pfb_generation.lock',
			],
			'geoip read' => [
				static function (string $dir) use ($reached): bool {
					// No swap marker: the generation is ready to read.
					$GLOBALS['pfb']['ccdir'] = $dir;
					unset($GLOBALS['pfb_geoip_generation_read_lock'], $GLOBALS['pfb_geoip_generation_read_depth']);
					return $reached($dir, static function (): bool {
						$lock = pfb_geoip_generation_read_lock();
						$ok = is_resource($lock);
						if ($ok) {
							pfb_geoip_generation_read_unlock($lock);
						}
						return $ok;
					}, '.pfb_generation.lock');
				},
				static fn (string $dir): string => $dir . '/.pfb_generation.lock',
			],
			'dnsbl publication' => [
				static function (string $dir) use ($reached): bool {
					$GLOBALS['pfb']['unbound_py_sources'] = $dir . '/pfb_sources.json';
					return $reached($dir, static function (): bool {
						$lock = pfb_unbound_py_publication_lock(0.0);
						$ok = is_resource($lock);
						if ($ok) {
							pfb_unbound_py_publication_unlock($lock);
						}
						return $ok;
					}, 'pfb_py_sources.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_py_sources.lock',
			],
			'control channel' => [
				static function (string $dir) use ($reached): bool {
					$GLOBALS['pfb']['dnsbldir'] = $dir;
					$GLOBALS['pfb']['supp'] = 'off';
					return $reached($dir, static function (): bool {
						$seq = pfb_unbound_py_write_control('enable', '', '', 0);
						return is_int($seq) && $seq >= 1;
					}, 'pfb_py_control.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_py_control.lock',
			],
			'dnsbl query' => [
				static function (string $dir): bool {
					$GLOBALS['pfb']['dnsbldir'] = $dir;
					$GLOBALS['pfb']['supp'] = 'off';
					$GLOBALS['pfb']['log'] = $dir . '/pfblockerng.log';
					$GLOBALS['pfb']['errlog'] = $dir . '/error.log';
					// No reply is waiting. A zero budget still opens the lock, then returns no verdict.
					return pfb_dnsbl_query('example.com', 'A', 0.0) === NULL && is_file($dir . '/pfb_py_query.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_py_query.lock',
			],
			'safesearch refresh' => [
				static function (string $dir): bool {
					self::prepareTick($dir, 'ss_refresh');
					$ran = FALSE;
					pfblockerng_tick(['pfblockerng.php dcc'], static function () use (&$ran): void {
						$ran = TRUE;
					});
					return $ran && is_file($dir . '/pfb_ss_refresh.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_ss_refresh.lock',
			],
			'apply reconciliation' => [
				static function (string $dir): bool {
					self::prepareTick($dir, 'apply_reconcile');
					$ran = FALSE;
					pfblockerng_tick(NULL, NULL, NULL, 5.0, static function () use (&$ran): void {
						$ran = TRUE;
					}, NULL, 5.0);
					return $ran && is_file($dir . '/pfb_apply_reconcile.lock');
				},
				static fn (string $dir): string => $dir . '/pfb_apply_reconcile.lock',
			],
		];
	}

	#[DataProvider('lockSites')]
	public function testANewLockFileIsOwnerReadWriteOnly(Closure $take, Closure $lockPath): void
	{
		$this->assertUmask(0022);
		$path = $lockPath($this->dir);
		$this->assertFileDoesNotExist($path);

		$reached = $take($this->dir);

		$this->assertTrue($reached, "the call did not reach its lock: {$path}");
		$this->assertMode($path, 0600);
		$this->assertUmask(0022);
	}

	#[DataProvider('lockSites')]
	public function testAnExistingWorldReadableLockFileBecomesOwnerOnlyInPlace(Closure $take, Closure $lockPath): void
	{
		$this->assertUmask(0022);
		$path = $lockPath($this->dir);
		$this->assertNotFalse(file_put_contents($path, self::BODY), "could not plant {$path}");
		$this->assertTrue(chmod($path, 0644), "could not set 0644 on {$path}");
		$this->assertMode($path, 0644);
		$inode = fileinode($path);
		$this->assertNotFalse($inode, "could not read the inode of {$path}");

		$reached = $take($this->dir);

		$this->assertTrue($reached, "the call did not reach its lock: {$path}");
		$after = fileinode($path);
		$this->assertSame($inode, $after, "inode of {$path}: expected {$inode}, actual " . var_export($after, TRUE));
		$actualBody = (string) file_get_contents($path);
		$this->assertSame(self::BODY, $actualBody, "contents of {$path}: expected " . self::BODY . ", actual {$actualBody}");
		$this->assertMode($path, 0600);
		$this->assertUmask(0022);
	}

	/** @return array<string, array{callable(string, string):mixed, string}> */
	public static function noLockFiles(): array
	{
		return [
			'a link'                 => [static fn (string $path, string $other) => file_put_contents($other, self::BODY) && symlink($other, $path), 'link'],
			'a link to a missing file' => [static fn (string $path, string $other) => symlink($other, $path), 'link'],
			'a folder'               => [static fn (string $path) => mkdir($path), 'dir'],
			'a pipe'                 => [static fn (string $path) => posix_mkfifo($path, 0600), 'fifo'],
		];
	}

	/** Only a regular file is a lock file. Another file's content and mode stay, none is made, and the error log tells why there is no lock. */
	#[DataProvider('noLockFiles')]
	public function testOnlyARegularFileIsOpenedAsALock(callable $make, string $type): void
	{
		$path = $this->dir . '/some.lock';
		$other = $this->dir . '/other';
		$GLOBALS['pfb']['log'] = $this->dir . '/pfblockerng.log';
		$GLOBALS['pfb']['errlog'] = $this->dir . '/error.log';
		$make($path, $other);
		$there = file_exists($other);
		if ($there) {
			chmod($other, 0644);
		}
		$reader = pcntl_fork();
		$this->assertNotSame(-1, $reader);
		if ($reader === 0) {
			pcntl_alarm(60);	// ends it also when the test run was stopped
			while (TRUE) {	// an open of the pipe does not wait
				if (filetype($path) === 'fifo') {
					$fh = fopen($path, 'r');
					fclose($fh);
				}
				usleep(1000);
			}
		}

		try {
			$handle = pfb_lock_open($path);
		} finally {
			posix_kill($reader, SIGKILL);
			pcntl_waitpid($reader, $status);
		}

		$this->assertFalse($handle);
		$this->assertSame($type, filetype($path), 'the name keeps what it has');
		$this->assertSame($there, file_exists($other));
		if ($there) {
			$this->assertSame(self::BODY, file_get_contents($other));
			$this->assertMode($other, 0644);
		}
		$this->assertMatchesRegularExpression('~\Q' . $path . '\E.*\(' . $type . '\)~', (string) @file_get_contents($this->dir . '/error.log'));
		$this->assertUmask(0022);
	}

	/** pfSense's alias page loads pfblockerng_extra.inc alone: a lock and the module status work there too, and a refusal goes to the system log. */
	public function testTheExtraFileAloneNamesARefusedLockInTheSystemLog(): void
	{
		$extra = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_extra.inc';
		$this->assertTrue(symlink($this->dir . '/other', $this->dir . '/some.lock'));
		file_put_contents($this->dir . '/pfb_py_status.json', '[{"facility":"dnsbl","item":"i","stage":"parse"}]');
		$code = '$told = [];'
			. 'function logger(...$line) { $GLOBALS["told"][] = $line; }'
			. 'require $argv[1];'
			. 'echo json_encode([pfb_lock_open("$argv[2]/some.lock"), count(pfb_py_sync_status_list_open($argv[2])), $told, function_exists("pfb_logger")]);';

		exec(escapeshellarg(PHP_BINARY) . ' -r ' . escapeshellarg($code) . ' -- ' . escapeshellarg($extra) . ' ' . escapeshellarg($this->dir) . ' 2>&1', $out, $status);

		$this->assertSame(0, $status, implode("\n", $out));
		$this->assertSame([FALSE, 1, [[LOG_ERR, "[ {$this->dir}/some.lock ] is not used: not a regular file (link)", 'pfBlockerNG']], FALSE],
			json_decode((string) end($out), TRUE), implode("\n", $out));
	}

	/** The new file belongs to the process that made it first. The other one opens that file. */
	public function testAFileMadeAfterTheLookIsOpened(): void
	{
		$this->assertTrue(stream_wrapper_register('pfbmade', MadeMeanwhileStream::class));
		MadeMeanwhileStream::$made = FALSE;
		MadeMeanwhileStream::$modes = [];
		try {
			$handle = pfb_lock_open('pfbmade://file');
			$this->assertIsResource($handle);
			fclose($handle);
		} finally {
			stream_wrapper_unregister('pfbmade');
		}
		$this->assertCount(2, MadeMeanwhileStream::$modes);
	}

	/** A lock file that is there is opened again, not replaced. */
	public function testTheFileAnotherProcessMadeIsUsed(): void
	{
		$path = $this->dir . '/some.lock';
		$first = pfb_lock_open($path);
		$second = pfb_lock_open($path, 'ce');
		$this->assertIsResource($first);
		$this->assertIsResource($second);
		$this->assertSame(fstat($first)['ino'], fstat($second)['ino']);
		$this->assertTrue(flock($first, LOCK_EX | LOCK_NB));
		$this->assertFalse(flock($second, LOCK_EX | LOCK_NB));
	}

	public function testTheModeIsLeftAloneWhenTheFileHasASecondName(): void
	{
		$first = $this->dir . '/first-name';
		$this->assertNotFalse(file_put_contents($first, self::BODY));
		$this->assertTrue(chmod($first, 0644));
		$this->assertTrue(link($first, $this->dir . '/pfb_feed_pass.lock'));
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		unset($GLOBALS['pfb_feed_pass_lock']);

		$acquired = pfb_feed_pass_acquire();
		pfb_feed_pass_release();

		$this->assertTrue($acquired, 'the feed pass did not take its lock');
		$this->assertMode($first, 0644);
	}

	private function assertMode(string $path, int $expected): void
	{
		clearstatcache();
		$this->assertFileExists($path);
		$actual = fileperms($path) & 0777;
		$this->assertSame(
			sprintf('%04o', $expected),
			sprintf('%04o', $actual),
			"{$path} mode: expected " . sprintf('%04o', $expected) . ', actual ' . sprintf('%04o', $actual)
		);
	}

	private function assertUmask(int $expected): void
	{
		$actual = umask();
		$this->assertSame(
			sprintf('%04o', $expected),
			sprintf('%04o', $actual),
			'umask: expected ' . sprintf('%04o', $expected) . ', actual ' . sprintf('%04o', $actual)
		);
	}

	/** One tick job is due and the others are not. The lock openers are the package's own. */
	private static function prepareTick(string $dir, string $due): void
	{
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], [
			'dbdir' => $dir,
			'pending_marker' => $dir . '/pfb_pending_changes',
			'schedule_state_dir' => $dir,
			'log' => $dir . '/pfblockerng.log',
			'errlog' => $dir . '/error.log',
			'runlog' => $dir . '/run.log',
			'extraslog' => $dir . '/extras.log',
		]);
		$GLOBALS['config'] = [];
		$gen = 'installedpackages/pfblockerng/config/0';
		config_set_path("{$gen}/pfb_interval", 'Disabled');
		foreach (['pfb_min', 'pfb_hour', 'pfb_dailystart', 'skipfeed'] as $key) {
			config_set_path("{$gen}/{$key}", '0');
		}
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		foreach (['suppression', 'database_cc', 'asn_token', 'maxmind_account', 'maxmind_key'] as $key) {
			config_set_path("{$ip}/{$key}", '');
		}
		config_set_path("{$ip}/maxmind_locale", 'en');
		config_set_path("{$ip}/asn_reporting", 'disabled');
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		foreach ([
			'pfb_dnsvip4', 'pfb_dnsvip6', 'top1m_enable', 'pfb_py_reply', 'pfb_regex',
			'pfb_regex_list', 'pfb_cname', 'tld_allow', 'pfb_py_nolog', 'pfb_noaaaa', 'pfb_noaaaa_list',
			'pfb_gp', 'pfb_gp_bypass_list',
		] as $key) {
			config_set_path("{$dnsbl}/{$key}", '');
		}
		config_set_path("{$dnsbl}/pfb_dnsport", '8081');
		config_set_path("{$dnsbl}/pfb_dnsport_ssl", '8443');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$now = time();
		foreach (array_diff(['cron', 'dcc', 'bl', 'ss_refresh', 'apply_reconcile'], [$due]) as $job) {
			pfb_due_ledger_write_entry($job, ['last_run' => $now - 3600, 'next_due' => $now + 3600, 'jitter' => 0], $dir);
		}
	}
}
