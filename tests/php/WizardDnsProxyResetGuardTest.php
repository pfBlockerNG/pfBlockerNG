<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3558 -- the wizard's reset sweeps the package sections and writes its default configuration, and the package's files are
 * deleted only after that write. config.xml never records the Resolver moved (issue #4303), so there is nothing to put back first.
 * The reset takes no lock (issue #5330): like every pfSense page, its write replaces config.xml whole.
 */
#[CoversFunction('step4_submitphpaction')]
final class WizardDnsProxyResetGuardTest extends TestCase
{
	use ConfigXmlDiskTrait;

	/** The directories and files a reset unlinks; each is pointed at the temp dir, never at the host's root. */
	private const SWEPT = [
		'dbdir', 'outpostdir', 'denydir', 'dnsbl_cache', 'dnsbl_supptxt', 'dnsdir',
		'dnsorigdir', 'etdir', 'matchdir', 'nativedir', 'origdir', 'permitdir', 'snapdir', 'supptxt', 'supptxt_v6',
	];
	private const GLOBALS = ['pfb', 'config', 'input_errors', 'stepid', 'pfb_test_file_notices', 'pfb_test_write_config_hook', 'pfb_test_write_config_calls',
		'pfb_test_write_config_result', 'pfb_test_config_read_hook', 'pfb_test_config_read_calls'];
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
		file_put_contents("{$this->dir}/feeds.bundle", '[]');
		$GLOBALS['pfb'] = [
			'feeds'  => "{$this->dir}/feeds.bundle",
			'logdir' => $this->dir,
			'log'    => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'php'    => PHP_BINARY,
			// pfB-DNS runs in Core (#4303): its paths are the sandbox's, never /var/run
			'core_socket' => "{$this->dir}/api.sock", 'core_state' => "{$this->dir}/core", 'core_log' => "{$this->dir}/core.log",
			'core_pidfile' => "{$this->dir}/core.pid", 'core_outpost_pidfile' => "{$this->dir}/outpost.pid", 'core_daemon_pidfile' => "{$this->dir}/core_daemon.pid",
			'core_lockfile' => "{$this->dir}/core.lock", 'dbdir' => $this->dir, 'outpostdir' => $this->dir, 'geoipshare' => $this->dir, 'ccdir' => $this->dir,
			'curl_defaults' => [CURLOPT_USERAGENT => 'phpunit'], 'dns_proxy_pidfile' => "{$this->dir}/core.pid",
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
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_unbound_configure_hook']);
		rmdir_recursive($this->dir);
	}

	public function testAResetSweepsThePackageSections(): void
	{
		// Given a Resolver on loopback and a package section
		$GLOBALS['config']['unbound'] = ['active_interface' => 'lo0', 'custom_options' => base64_encode('do-ip6: no')];
		config_set_path('installedpackages/pfblockerngdns/config/0/canary', 'x');
		// the two default feed groups the reset adds
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle([
			'ipv4'  => ['PRI1' => ['description' => ['i18n' => 'p'], 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => ['i18n' => 'a'], 'feeds' => []]],
		], ['en' => ['p' => 'Primary', 'a' => 'Ads']]));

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

	/** A catalog without a group that the wizard adds is refused before the reset sweeps anything. */
	#[DataProvider('missingGroups')]
	public function testACatalogWithoutADefaultGroupRefusesTheReset(array $catalog): void
	{
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle($catalog, ['en' => ['t' => 'T']]));
		config_set_path('installedpackages/pfblockerngdns/config/0/canary', 'x');
		step4_submitphpaction();
		$this->assertStringContainsString('Feeds database missing', (string) $GLOBALS['input_errors'][0]);
		$this->assertSame(3, $GLOBALS['stepid']);
		$this->assertSame('x', config_get_path('installedpackages/pfblockerngdns/config/0/canary'));
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function missingGroups(): array
	{
		$group = ['description' => ['i18n' => 't'], 'feeds' => []];
		return ['no PRI1' => [['ipv4' => [], 'dnsbl' => ['ADs_Basic' => $group]]], 'no ADs_Basic' => [['ipv4' => ['PRI1' => $group], 'dnsbl' => []]]];
	}

	/** A Resolver in this request's copy and in config.xml and the two default feed groups. */
	private function seedResolverOnDisk(): void
	{
		$GLOBALS['config']['unbound'] = ['active_interface' => 'lan'];
		foreach (['dns_proxy_pidfile', 'dns_proxy_rc_kept', 'dns_proxy_cert', 'dns_proxy_cert_legacy'] as $file) {
			$GLOBALS['pfb'][$file] = "{$this->dir}/{$file}";
		}
		mkdir($GLOBALS['pfb']['dbdir']);
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle([
			'ipv4'  => ['PRI1' => ['description' => ['i18n' => 'p'], 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => ['i18n' => 'a'], 'feeds' => []]],
		], ['en' => ['p' => 'Primary', 'a' => 'Ads']]));
		$this->configXmlOnDisk();
	}

	public function testTheResetClearsTheListsOnlyAfterItsWrite(): void
	{
		// Given a Resolver, and a Core that records when the reset asks it to clear the lists (issue #4450: they are Core's) and
		// stops the reset there
		$this->seedResolverOnDisk();
		$clears = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use (&$clears): array {
			if ($method === 'ClearFeedData') {
				$clears[] = $method;
				throw new \RuntimeException('the reset reached its clear');
			}
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		$atWrite = NULL;
		$disk = $GLOBALS['pfb_test_write_config_hook'];
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $description) use ($disk, &$atWrite, &$clears): void {
			if ($description === self::RESET_WRITE) {
				$atWrite = ['lists cleared' => count($clears)];
			}
			$disk($description);
		};

		// When the wizard resets, through its write and up to its clear
		try {
			step4_submitphpaction();
			$this->fail('the reset must reach its clear');
		} catch (\RuntimeException $stop) {
			$this->assertSame('the reset reached its clear', $stop->getMessage());
		}

		// Then the write ran before the lists were cleared, and the clear came after it
		$this->assertSame(['lists cleared' => 0], $atWrite, 'the write was made, with no list cleared yet');
		$this->assertSame(['ClearFeedData'], $clears, 'the lists were cleared once, after the write');
	}

	/** issue #5148: a reset whose write is refused clears, restarts and redirects nothing, and the wizard's own step comes back. */
	#[DataProvider('refusedWrites')]
	public function testAResetWhoseWriteIsRefusedStopsThere(mixed $answer): void
	{
		$this->seedResolverOnDisk();
		config_set_path('pfblockerng_wizard/step2/inbound_interface', 'wan');
		$this->configXmlOnDisk($answer, self::RESET_WRITE);
		$before = $GLOBALS['config'];
		$GLOBALS['pfb_test_core_call'] = static fn (string $method): array => $method === 'GetFeedCatalog' ? ['status' => 0, 'body' => NULL, 'error' => 'no service']
			: throw new \RuntimeException("the refused reset asked Core for {$method}");
		$GLOBALS['pfb_test_unbound_configure_hook'] = static fn () => throw new \RuntimeException('the refused reset restarted Unbound');

		step4_submitphpaction();

		$this->assertCount(1, $GLOBALS['input_errors']);
		$this->assertStringContainsString('the configuration could not be written, so pfBlockerNG was not reset', (string) $GLOBALS['input_errors'][0]);
		$this->assertSame(3, $GLOBALS['stepid']);
		$this->assertSame($before, $GLOBALS['config'], "the package's settings and the wizard's answers are still there");
	}
}
