<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3558 -- the wizard's reset reads config.xml under the DNS config lock and keeps it through the reset's write, so a pfB-DNS
 * enable another save makes meanwhile waits for it instead of being overwritten; a reset that cannot take the lock is refused and
 * sweeps nothing, and the package's files are deleted only once the lock is released. config.xml never records the Resolver moved
 * (issue #4303), so there is nothing to put back first.
 */
#[CoversFunction('step4_submitphpaction')]
final class WizardDnsProxyResetGuardTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const TOGGLE = 'installedpackages/pfblockerngdns/config/0/pfb_dns';
	/** The directories and files a reset unlinks; each is pointed at the temp dir, never at the host's root. */
	private const SWEPT = [
		'asn_cache', 'dbdir', 'denydir', 'dnsbl_cache', 'dnsbl_info', 'dnsbl_resolver', 'dnsbl_supptxt', 'dnsdir',
		'dnsorigdir', 'etdir', 'ip_cache', 'matchdir', 'nativedir', 'origdir', 'permitdir', 'snapdir', 'supptxt', 'supptxt_v6',
	];
	private const GLOBALS = ['pfb', 'config', 'input_errors', 'stepid', 'pfb_test_file_notices', 'pfb_test_write_config_hook', 'pfb_test_write_config_calls',
		'pfb_test_write_config_result', 'pfb_test_config_read_hook', 'pfb_test_config_read_calls', 'pfb_test_config_read_lock_held', 'pfb_test_lock_held', 'pfb_test_try_lock_fail',
		'pfb_test_lock_events', 'pfb_test_config_read_fails'];
	/** What the doubled write_config() throws: the reset that got past every guard and the sweep stops here, before it restarts services and exits the process. */
	private const RESET_WRITE = 'pfBlockerNG: Default Wizard configuration saved';

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_wizard_reset_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		file_put_contents("{$this->dir}/feeds.json", '[]');
		$GLOBALS['pfb'] = [
			'feeds'  => "{$this->dir}/feeds.json",
			'logdir' => $this->dir,
			'log'    => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'php'    => PHP_BINARY,
			// pfB-DNS runs in Core (#4303): its paths are the sandbox's, never /var/run
			'core_socket' => "{$this->dir}/api.sock", 'core_state' => "{$this->dir}/core", 'core_log' => "{$this->dir}/core.log",
			'core_pidfile' => "{$this->dir}/core.pid", 'core_outpost_pidfile' => "{$this->dir}/outpost.pid", 'core_daemon_pidfile' => "{$this->dir}/core_daemon.pid",
			'core_lockfile' => "{$this->dir}/core.lock", 'dbdir' => $this->dir, 'geoipshare' => $this->dir, 'ccdir' => $this->dir,
			'curl_defaults' => [CURLOPT_USERAGENT => 'phpunit'], 'dns_proxy_pidfile' => "{$this->dir}/core.pid",
			'dns_proxy_ready' => "{$this->dir}/ready",
		];
		foreach (self::SWEPT as $key) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$key}";
		}
		$GLOBALS['config'] = [];
		$GLOBALS['input_errors'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $description): void {
			if ($description === self::RESET_WRITE) {
				throw new \RuntimeException(self::RESET_WRITE);
			}
		};
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		if (in_array(WizardSweepProbeStream::SCHEME, stream_get_wrappers(), TRUE)) {
			stream_wrapper_unregister(WizardSweepProbeStream::SCHEME);
		}
		rmdir_recursive($this->dir);
	}

	public function testAResetWhoseLockIsFreeSweepsThePackageSections(): void
	{
		// Given a Resolver on loopback and a package section
		$GLOBALS['config']['unbound'] = ['active_interface' => 'lo0', 'custom_options' => base64_encode('do-ip6: no')];
		config_set_path('installedpackages/pfblockerngdns/config/0/canary', 'x');
		// the two default feed groups the reset adds
		file_put_contents("{$this->dir}/feeds.json", (string) json_encode([
			'ipv4'  => ['PRI1' => ['description' => 'Primary', 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => 'Ads', 'feeds' => []]],
		]));

		// When the wizard resets, up to the write of its default configuration
		try {
			step4_submitphpaction();
			$this->fail('the reset must reach its configuration write');
		} catch (\RuntimeException $stop) {
			$this->assertSame(self::RESET_WRITE, $stop->getMessage());
		}

		// Then the guard did not refuse, and the package sections were swept before that write
		$refusals = array_filter($GLOBALS['input_errors'], static fn ($e): bool => is_string($e) && str_contains($e, 'was not reset'));
		$this->assertSame([], array_values($refusals));
		$this->assertNull(config_get_path('installedpackages/pfblockerngdns/config/0/canary'), 'the old package section is gone');
	}

	/**
	 * Another save enabling pfB-DNS, as a lock holder does it: it takes the DNS config lock, and only with it turns pfB-DNS on in
	 * config.xml (another process: this request's copy is not touched).
	 *
	 * @return bool TRUE iff it got the lock and wrote; FALSE when the lock was taken, so it waits for the holder
	 */
	private function anotherSaveEnablesPfbDns(): bool
	{
		$lock = try_lock(PFB_DNS_CONFIG_LOCK, PFB_DNS_CONFIG_LOCK_WAIT);
		if (!is_resource($lock)) {
			return FALSE;
		}
		$this->disk['installedpackages']['pfblockerngdns']['config'][0]['pfb_dns'] = 'on';
		unlock($lock);
		return TRUE;
	}

	public function testAPfbDnsEnableAnotherSaveMakesDuringTheResetSurvivesTheResetsWrite(): void
	{
		// Given pfB-DNS off, in this request's copy and in config.xml
		$GLOBALS['config']['unbound'] = ['active_interface' => 'lan'];
		foreach (['dns_proxy_pidfile', 'dns_proxy_ready', 'dns_proxy_rc_kept', 'dns_proxy_cert', 'dns_proxy_cert_legacy', 'dns_proxy_ctl'] as $file) {
			$GLOBALS['pfb'][$file] = "{$this->dir}/{$file}";
		}
		file_put_contents("{$this->dir}/feeds.json", (string) json_encode([
			'ipv4'  => ['PRI1' => ['description' => 'Primary', 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => 'Ads', 'feeds' => []]],
		]));
		$this->configXmlOnDisk();
		// and another save enabling pfB-DNS that arrives during the reset: it gets in at the last instant
		// before the reset's write if the lock lets it, and otherwise waits for the lock and enables once the reset let go
		$enabled = FALSE;
		$disk = $GLOBALS['pfb_test_write_config_hook'];
		$GLOBALS['pfb_test_write_config_hook'] = function (string $description) use ($disk, &$enabled): void {
			if ($description === self::RESET_WRITE) {
				$enabled = $this->anotherSaveEnablesPfbDns();
				$disk($description);
				throw new \RuntimeException(self::RESET_WRITE);
			}
			$disk($description);
		};
		$this->assertSame('', (string) $this->onDisk(self::TOGGLE, ''), 'before: config.xml has pfB-DNS off');

		// When the wizard resets, up to and including the write of its default configuration
		try {
			step4_submitphpaction();
			$this->fail('the reset must reach its configuration write');
		} catch (\RuntimeException $stop) {
			$this->assertSame(self::RESET_WRITE, $stop->getMessage());
		}
		if (!$enabled) {
			$this->assertTrue($this->anotherSaveEnablesPfbDns(), 'the save that waited gets the lock once the reset has written');
		}

		// Then config.xml holds both: the reset's default configuration, and the pfB-DNS enable the other save made
		$this->assertSame('on', $this->onDisk('installedpackages/pfblockerng/config/0/enable_cb'), 'the reset was written');
		$this->assertSame('ADs_Basic', $this->onDisk('installedpackages/pfblockerngdnsbl/config/0/aliasname'), 'with its default DNSBL group');
		$this->assertSame('on', $this->onDisk(self::TOGGLE), 'the pfB-DNS enable the other save made survives the reset');
	}

	public function testARefusedResetLetsGoOfTheConfigLock(): void
	{
		// Given package settings, and a config.xml that cannot be read afresh once the reset holds the lock
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');
		$GLOBALS['pfb_test_config_read_fails'] = TRUE;

		// When the wizard resets
		try {
			step4_submitphpaction();
		} catch (\Throwable $e) {
			$this->fail('the reset ran past the lock it could not take: ' . $e->getMessage());
		}

		// Then it is refused, nothing was swept, and the lock is free for the next save
		$this->assertCount(1, $GLOBALS['input_errors'], json_encode($GLOBALS['input_errors']));
		$this->assertStringStartsWith('pfBlockerNG: ', (string) $GLOBALS['input_errors'][0], 'the error names the package, as its other errors do');
		$this->assertStringContainsString('could not be read, so pfBlockerNG was not reset', (string) $GLOBALS['input_errors'][0]);
		$this->assertStringContainsString('click Finish again', (string) $GLOBALS['input_errors'][0], 'the re-rendered step offers Finish, not a new run');
		$this->assertSame('on', config_get_path('installedpackages/pfblockerng/config/0/enable_cb'), 'nothing was swept');
		$this->assertEmpty($GLOBALS['pfb_test_lock_held'] ?? FALSE, 'the refused reset still holds the DNS config lock');
	}

	/** A Resolver in this request's copy and in config.xml, a masterfile, and the two default feed groups. */
	private function seedResolverOnDisk(): void
	{
		$GLOBALS['config']['unbound'] = ['active_interface' => 'lan'];
		foreach (['dns_proxy_pidfile', 'dns_proxy_ready', 'dns_proxy_rc_kept', 'dns_proxy_cert', 'dns_proxy_cert_legacy', 'dns_proxy_ctl'] as $file) {
			$GLOBALS['pfb'][$file] = "{$this->dir}/{$file}";
		}
		mkdir($GLOBALS['pfb']['dbdir']);
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/masterfile", 'x');
		file_put_contents("{$this->dir}/feeds.json", (string) json_encode([
			'ipv4'  => ['PRI1' => ['description' => 'Primary', 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => 'Ads', 'feeds' => []]],
		]));
		$this->configXmlOnDisk();
	}

	public function testTheResetDeletesThePackageFilesOnlyAfterItsWriteLetGoOfTheLock(): void
	{
		// Given a Resolver, and the package's database directory behind a probe that records, for each file
		// the reset deletes there, whether the DNS config lock was held, and stops the reset at its first deletion
		$this->seedResolverOnDisk();
		stream_wrapper_register(WizardSweepProbeStream::SCHEME, WizardSweepProbeStream::class);
		WizardSweepProbeStream::$unlinks = [];
		$GLOBALS['pfb']['dbdir'] = WizardSweepProbeStream::SCHEME . '://db';
		$atWrite = NULL;
		$disk = $GLOBALS['pfb_test_write_config_hook'];
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $description) use ($disk, &$atWrite): void {
			if ($description === self::RESET_WRITE) {
				$atWrite = ['lock held' => !empty($GLOBALS['pfb_test_lock_held']), 'files deleted' => count(WizardSweepProbeStream::$unlinks)];
			}
			$disk($description);
		};

		// When the wizard resets, through its write and up to the first file it deletes
		try {
			step4_submitphpaction();
			$this->fail('the reset must reach its file sweep');
		} catch (\RuntimeException $stop) {
			$this->assertSame(WizardSweepProbeStream::STOP, $stop->getMessage());
		}

		// Then the write ran under the lock before any file was deleted, and the first deletion came once the lock was free
		$this->assertSame(['lock held' => TRUE, 'files deleted' => 0], $atWrite);
		$this->assertSame([[WizardSweepProbeStream::SCHEME . '://db/masterfile', FALSE]], WizardSweepProbeStream::$unlinks,
			'the first file deleted, and whether the DNS config lock was held then');
	}
}

/**
 * A directory whose files the reset deletes: every unlink() is recorded with whether the DNS config lock was held at that instant,
 * and the first one stops the reset (what follows the sweep restarts services and exits the process). Nothing exists in it.
 */
final class WizardSweepProbeStream
{
	public const SCHEME = 'pfbwizsweep';
	public const STOP = 'the reset reached its file sweep';

	/** @var resource|null set by PHP for every stream wrapper */
	public $context;

	/** @var list<array{string,bool}> each path unlinked, with whether the DNS config lock was held */
	public static array $unlinks = [];

	public function unlink(string $path): bool
	{
		self::$unlinks[] = [$path, !empty($GLOBALS['pfb_test_lock_held'])];
		throw new \RuntimeException(self::STOP);
	}

	/** @return array<int|string,int>|false */
	public function url_stat(string $path, int $flags): array|false
	{
		return FALSE;
	}
}
