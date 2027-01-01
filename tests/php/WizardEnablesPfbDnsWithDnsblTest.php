<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3770 -- DNSBL runs only through pfB-DNS, and the setup wizard turns DNSBL on when a DNS feed is chosen, so it then also stores
 * the pfB-DNS enable (the Update that follows moves the Resolver). The reset is run up to its configuration write, where the
 * doubled write_config() stops it, and the stored sections are read back.
 */
#[CoversFunction('step4_submitphpaction')]
final class WizardEnablesPfbDnsWithDnsblTest extends TestCase
{
	private const GLOBALS = ['pfb', 'config', 'input_errors', 'stepid', 'pfb_test_file_notices', 'pfb_test_write_config_hook', 'pfb_test_write_config_calls',
		'pfb_test_config_read_hook', 'pfb_test_config_read_calls'];
	private const SWEPT = [
		'dbdir', 'outpostdir', 'denydir', 'dnsbl_cache', 'dnsbl_supptxt', 'dnsdir',
		'dnsorigdir', 'etdir', 'matchdir', 'nativedir', 'origdir', 'permitdir', 'snapdir', 'supptxt', 'supptxt_v6',
	];
	private const RESET_WRITE = 'pfBlockerNG: Default Wizard configuration saved';

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_wizard_pfbdns_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle(['dnsbl' => ['ADs' => ['feeds' => [
			['id' => '3bec9ade-1f21-4419-8b82-7ceb9367c43c', 'header' => 'OISD', 'url' => 'https://oisd.example/', 'categories' => ['cat.dnsbl.ads']]]]]]));
		$GLOBALS['pfb'] = [
			'feeds'  => "{$this->dir}/feeds.bundle",
			'core_socket' => "{$this->dir}/api.sock",
			'logdir' => $this->dir,
			'log'    => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'php'    => PHP_BINARY,
			// whether pfB-DNS runs is its ready file beside Core's pidfile (#4303): the sandbox's, never /var/run
			'dns_proxy_pidfile' => "{$this->dir}/core.pid",
		];
		foreach (self::SWEPT as $key) {
			$GLOBALS['pfb'][$key] = "{$this->dir}/{$key}";
		}
		$GLOBALS['config'] = ['pfblockerng_wizard' => ['step2' => ['outbound_interface' => 'lan'], 'step3' => ['feeds' => 'oisd']]];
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
		rmdir_recursive($this->dir);
	}

	/** A pfB-DNS Off saved after the wizard is the administrator's choice: the next upgrade's migrations do not turn it back on. */
	public function testAPfbDnsOffSavedAfterTheWizardSurvivesTheNextMigrationRun(): void
	{
		// Given the wizard's reset ran, and the administrator then saved pfB-DNS off beside DNSBL on
		try {
			step4_submitphpaction();
			$this->fail('the reset must reach its configuration write');
		} catch (\RuntimeException $stop) {
			$this->assertSame(self::RESET_WRITE, $stop->getMessage());
		}
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns', '');

		// When the next upgrade's migrations run
		pfb_run_migrations();

		// Then pfB-DNS is still off
		$this->assertNotSame('on', config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns'), 'the saved Off is the administrator\'s choice');
	}
}
