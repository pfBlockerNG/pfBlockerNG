<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5076: pfb_log_mgmt() applies the log caps that are stored now.
 * The section array it already copied can still hold the previous cap.
 * The debug log has no registered cap, so that one still comes from the copy.
 */
final class LogMgmtConfigReadTest extends TestCase
{
	private const GEN = 'installedpackages/pfblockerng/config/0';

	private array $savedPfb = [];

	private array $savedConfig = [];

	private array $savedG = [];

	private bool $hadConfig = FALSE;

	/** @var array<string, string|null> */
	private array $savedFiles = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? [];
		$this->savedG = $GLOBALS['g'] ?? [];
		Pfb5076StoredCapProbe::$fired = FALSE;
		if (!in_array('pfbcap5076', stream_get_wrappers(), TRUE)) {
			stream_wrapper_register('pfbcap5076', Pfb5076StoredCapProbe::class);
		}
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		$GLOBALS['g'] = $this->savedG;
		if (in_array('pfbcap5076', stream_get_wrappers(), TRUE)) {
			stream_wrapper_unregister('pfbcap5076');
		}
		foreach ($this->savedFiles as $path => $bytes) {
			if ($bytes === NULL) {
				if (is_file($path)) {
					unlink($path);
				}
				continue;
			}
			file_put_contents($path, $bytes);
		}
	}

	/**
	 * The line cap and the age cap are read after the section was copied.
	 * A newer stored value still trims. The debug log follows the copy.
	 */
	public function testACapStoredAfterTheSectionCopyStillTrims(): void
	{
		$this->seedMinimalConfig();
		config_set_path(self::GEN . '/log_max_log', '3');
		config_set_path(self::GEN . '/log_max_days_log', '0');
		config_set_path(self::GEN . '/log_max_errlog', 'nolimit');
		config_set_path(self::GEN . '/log_max_days_errlog', '0');
		config_set_path(self::GEN . '/log_max_extraslog', 'nolimit');
		config_set_path(self::GEN . '/log_max_days_extraslog', '0');
		pfb_global();
		$logdir = $GLOBALS['pfb']['logdir'];
		if (!is_dir($logdir)) {
			mkdir($logdir, 0755, TRUE);
		}

		$err = $GLOBALS['pfb']['errlog'];
		$extras = $GLOBALS['pfb']['extraslog'];
		$debug = $GLOBALS['pfb']['debuglog'];
		$this->keep($err);
		$this->keep($extras);
		$this->keep($debug);

		file_put_contents($err, "e1\ne2\ne3\ne4\ne5\ne6\n");
		$old = date('Y-m-d H:i:s', time() - (40 * 86400)) . ' old-extra';
		$fresh = date('Y-m-d H:i:s') . ' new-extra';
		file_put_contents($extras, $old . "\n" . $fresh . "\n");
		file_put_contents($debug, "d1\nd2\nd3\nd4\nd5\nd6\n");

		// The package log is checked first. That check writes the caps the later logs must use.
		$GLOBALS['pfb']['log'] = 'pfbcap5076://probe';

		pfb_log_mgmt();

		$this->assertTrue(Pfb5076StoredCapProbe::$fired, 'the package log was not checked, so no newer cap was stored');
		$this->assertSame('2', PfbConfig::read('gen/log_max_errlog'), 'the stored error-log line cap is 2');
		$this->assertSame('1', PfbConfig::read('gen/log_max_days_extraslog'), 'the stored extras-log age cap is 1 day');
		$this->assertSame('nolimit', $GLOBALS['pfb']['config']['log_max_errlog'] ?? '', 'the copied section still has the old error-log cap');
		$this->assertSame('0', (string) ($GLOBALS['pfb']['config']['log_max_days_extraslog'] ?? ''), 'the copied section still has the old extras-log age');
		$this->assertSame(
			['e5', 'e6'],
			$this->lines($err),
			'the error log is cut to the line cap stored after the section was copied'
		);
		$this->assertSame(
			[$fresh],
			$this->lines($extras),
			'the extras log drops the old row for the age cap stored after the section was copied'
		);
		$this->assertSame(
			['d5', 'd6'],
			$this->lines($debug),
			'the debug log follows the cap on the copied section'
		);
		$section = config_get_path(self::GEN, []);
		$this->assertIsArray($section);
		$this->assertArrayNotHasKey('log_max_debuglog', $section, 'the debug cap was not stored as a setting');
	}

	private function seedMinimalConfig(): void
	{
		$GLOBALS['config'] = [];
		$gen = self::GEN;
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

		config_set_path("{$gen}/pfb_min", '0');
		config_set_path("{$gen}/pfb_hour", '0');
		config_set_path("{$gen}/pfb_dailystart", '0');
		config_set_path("{$gen}/skipfeed", '0');

		config_set_path("{$ip}/suppression", '');
		config_set_path("{$ip}/database_cc", '');
		config_set_path("{$ip}/maxmind_locale", 'en');
		config_set_path("{$ip}/asn_reporting", 'disabled');
		config_set_path("{$ip}/asn_token", '');
		config_set_path("{$ip}/maxmind_account", '');
		config_set_path("{$ip}/maxmind_key", '');

		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');

		config_set_path("{$dnsbl}/pfb_dnsvip4", '');
		config_set_path("{$dnsbl}/pfb_dnsvip6", '');
		config_set_path("{$dnsbl}/pfb_dnsport", '8081');
		config_set_path("{$dnsbl}/pfb_dnsport_ssl", '8443');
		config_set_path("{$dnsbl}/top1m_enable", '');
		config_set_path("{$dnsbl}/pfb_py_reply", '');
		config_set_path("{$dnsbl}/pfb_regex", '');
		config_set_path("{$dnsbl}/pfb_regex_list", '');
		config_set_path("{$dnsbl}/pfb_cname", '');
		config_set_path("{$dnsbl}/tld_allow", '');
		config_set_path("{$dnsbl}/pfb_py_nolog", '');
		config_set_path("{$dnsbl}/pfb_noaaaa", '');
		config_set_path("{$dnsbl}/pfb_noaaaa_list", '');
		config_set_path("{$dnsbl}/pfb_gp", '');
		config_set_path("{$dnsbl}/pfb_gp_bypass_list", '');

		if (!isset($GLOBALS['g']['unbound_chroot_path'])) {
			$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		}
	}

	private function keep(string $path): void
	{
		$this->savedFiles[$path] = is_file($path) ? (string) file_get_contents($path) : NULL;
	}

	/** @return list<string> */
	private function lines(string $path): array
	{
		clearstatcache(TRUE, $path);
		return array_values(array_filter(
			explode("\n", (string) file_get_contents($path)),
			static function (string $line): bool {
				return $line !== '';
			}
		));
	}
}

/**
 * While the package log is checked, write the caps the later logs must follow.
 * The copied section is left as it was.
 */
final class Pfb5076StoredCapProbe
{
	public static bool $fired = FALSE;

	/** Set by the engine when the wrapper is used. */
	public $context;

	public function url_stat(string $path, int $flags): array|false
	{
		if (!self::$fired) {
			self::$fired = TRUE;
			PfbConfig::write('gen/log_max_errlog', '2');
			PfbConfig::write('gen/log_max_days_extraslog', '1');
			$GLOBALS['pfb']['config']['log_max_debuglog'] = '2';
		}
		return FALSE;
	}
}
