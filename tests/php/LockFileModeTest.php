<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #5362: a lock file the package opens is readable and writable by its owner only.
 *
 * A new file is mode 0600 while the caller's umask is 022. A file that is already 0644
 * becomes 0600 in place: the same inode and the same bytes. The umask is unchanged.
 * A lock path that is a symbolic link does not change the mode of the file it names.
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

	public function testASymbolicLinkLockPathLeavesTheTargetModeAlone(): void
	{
		$this->assertUmask(0022);
		$target = $this->dir . '/feed-pass-target';
		$link = $this->dir . '/pfb_feed_pass.lock';
		$this->assertNotFalse(file_put_contents($target, self::BODY));
		$this->assertTrue(chmod($target, 0644));
		$this->assertMode($target, 0644);
		$this->assertTrue(symlink($target, $link));
		$inode = fileinode($target);
		$this->assertNotFalse($inode);
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		unset($GLOBALS['pfb_feed_pass_lock']);

		$acquired = pfb_feed_pass_acquire();
		pfb_feed_pass_release();

		$this->assertTrue($acquired, 'the feed pass did not take its lock');
		$this->assertTrue(is_link($link), 'the lock path is no longer a symbolic link');
		$this->assertMode($target, 0644);
		$after = fileinode($target);
		$this->assertSame($inode, $after, "target inode: expected {$inode}, actual " . var_export($after, TRUE));
		$this->assertSame(self::BODY, (string) file_get_contents($target));
		$this->assertUmask(0022);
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

	public function testOnlyTheModeOfARegularFileIsCorrected(): void
	{
		// A terminal of this test's own: a device whose owner may change its mode
		$process = proc_open(['/bin/sh', '-c', 'tty; read -r _'], [['pty'], ['pty'], ['pty']], $pipes);
		$this->assertIsResource($process);
		try {
			$terminal = trim((string) fgets($pipes[1]));
			$this->assertSame('char', filetype($terminal), "before: no terminal at {$terminal}");
			$this->assertTrue(chmod($terminal, 0644));

			$handle = pfb_lock_open($terminal, 'r+');

			$this->assertIsResource($handle);
			fclose($handle);
			$this->assertMode($terminal, 0644);
		} finally {
			proc_terminate($process);
			proc_close($process);
		}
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
		config_set_path("{$gen}/pfb_quiet_hours", '');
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
