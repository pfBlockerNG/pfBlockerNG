<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfb_log_mgmt() keeps core.log from growing without bound. core.log is daemon(8)'s -o output of pfb_core: it has no Log
 * Settings row, so it gets a fixed cap of 20000 lines and no age cap. It is cut in place: daemon(8) holds the file open for
 * appending, and must keep writing to the same file.
 *
 * Drives the REAL pfb_log_mgmt() against real temp files: setUp() points every log it trims at a fresh folder per test.
 */
final class LogMgmtCoreLogTest extends TestCase
{
	private const CONFIGURED = ['log', 'errlog', 'extraslog', 'debuglog'];
	private const CAP = 20000;

	private mixed $savedPfb = NULL;
	private string $dir = '';

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_log_mgmt_core_log_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0755, TRUE);
		$this->seedMinimalConfig();
		pfb_global();
		foreach (self::CONFIGURED as $logtype) {
			$GLOBALS['pfb'][$logtype] = "{$this->dir}/{$logtype}.log";
		}
		$GLOBALS['pfb']['core_log'] = "{$this->dir}/core.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** The config keys pfb_global() reads (as LogMgmtDebugLogTest seeds them), with no log cap configured. */
	private function seedMinimalConfig(): void
	{
		$GLOBALS['config'] = [];
		$gen   = 'installedpackages/pfblockerng/config/0';
		$ip    = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

		config_set_path("{$gen}/pfb_min",        '0');
		config_set_path("{$gen}/pfb_hour",       '0');
		config_set_path("{$gen}/pfb_dailystart", '0');
		config_set_path("{$gen}/skipfeed",       '0');

		config_set_path("{$ip}/suppression",     '');
		config_set_path("{$ip}/database_cc",     '');
		config_set_path("{$ip}/maxmind_locale",  'en');
		config_set_path("{$ip}/asn_reporting",   'disabled');
		config_set_path("{$ip}/asn_token",       '');
		config_set_path("{$ip}/maxmind_account", '');
		config_set_path("{$ip}/maxmind_key",     '');

		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');

		config_set_path("{$dnsbl}/pfb_dnsvip4",        '');
		config_set_path("{$dnsbl}/pfb_dnsvip6",        '');
		config_set_path("{$dnsbl}/pfb_dnsport",        '8081');
		config_set_path("{$dnsbl}/pfb_dnsport_ssl",    '8443');
		config_set_path("{$dnsbl}/top1m_enable",       '');
		config_set_path("{$dnsbl}/pfb_py_reply",       '');
		config_set_path("{$dnsbl}/pfb_regex",          '');
		config_set_path("{$dnsbl}/pfb_regex_list",     '');
		config_set_path("{$dnsbl}/pfb_cname",          '');
		config_set_path("{$dnsbl}/tld_allow",          '');
		config_set_path("{$dnsbl}/pfb_py_nolog",       '');
		config_set_path("{$dnsbl}/pfb_noaaaa",         '');
		config_set_path("{$dnsbl}/pfb_noaaaa_list",    '');
		config_set_path("{$dnsbl}/pfb_gp",             '');
		config_set_path("{$dnsbl}/pfb_gp_bypass_list", '');

		if (!isset($GLOBALS['g']['unbound_chroot_path'])) {
			$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		}
	}

	/** "line 1\n" .. "line $last\n" */
	private static function numberedLines(int $last): string
	{
		$out = '';
		for ($i = 1; $i <= $last; $i++) {
			$out .= "line {$i}\n";
		}
		return $out;
	}

	/**
	 * Scenario:
	 *   Given core.log holds 5 lines more than the cap.
	 *   When  pfb_log_mgmt() runs.
	 *   Then  it holds the newest 20000 lines, in the same file (inode).
	 */
	public function testCoreLogIsCutToItsFixedLineCapInPlace(): void
	{
		$path = $GLOBALS['pfb']['core_log'];
		file_put_contents($path, self::numberedLines(self::CAP + 5));
		$inode = fileinode($path);

		pfb_log_mgmt();

		clearstatcache(TRUE, $path);
		$lines = file($path, FILE_IGNORE_NEW_LINES);
		$this->assertCount(self::CAP, $lines, 'core.log: line count after maintenance');
		$this->assertSame(['line 6', 'line ' . (self::CAP + 5)], [$lines[0], $lines[count($lines) - 1]],
			'core.log: the oldest lines go, the newest stay');
		$this->assertSame($inode, fileinode($path), 'core.log must be cut in place, not replaced');
	}

	/**
	 * Scenario:
	 *   Given a writer holds core.log open for appending, as daemon(8) -o does, and the log is over the cap.
	 *   When  pfb_log_mgmt() cuts it, and the writer then writes a line.
	 *   Then  that line lands right after the kept lines of the same file: no gap, no lost write.
	 */
	public function testAWriterHoldingCoreLogOpenKeepsAppendingToTheCutLog(): void
	{
		$path = $GLOBALS['pfb']['core_log'];
		file_put_contents($path, self::numberedLines(self::CAP + 5));
		$writer = fopen($path, 'ab');
		$this->assertIsResource($writer);

		pfb_log_mgmt();
		fwrite($writer, "after the cut\n");
		fclose($writer);

		clearstatcache(TRUE, $path);
		$content = (string) file_get_contents($path);
		$this->assertStringNotContainsString("\0", $content, 'core.log: the writer must not leave a hole of NUL bytes');
		$this->assertStringStartsWith("line 6\n", $content, 'core.log: the cut keeps the newest lines');
		$this->assertStringEndsWith('line ' . (self::CAP + 5) . "\nafter the cut\n", $content,
			"core.log: the writer's next line follows the kept lines");
		$this->assertSame(self::CAP + 1, substr_count($content, "\n"), 'core.log: line count after the write');
	}

	/**
	 * Scenario:
	 *   Given every log setting is "nolimit" and core.log is over the cap.
	 *   When  pfb_log_mgmt() runs.
	 *   Then  core.log is still cut: no setting applies to it.
	 */
	public function testNoLogSettingLiftsCoreLogsCap(): void
	{
		foreach (self::CONFIGURED as $logtype) {
			config_set_path('installedpackages/pfblockerng/config/0/log_max_' . $logtype, 'nolimit');
		}
		$path = $GLOBALS['pfb']['core_log'];
		file_put_contents($path, self::numberedLines(self::CAP + 5));

		pfb_log_mgmt();

		clearstatcache(TRUE, $path);
		$this->assertSame(self::CAP, substr_count((string) file_get_contents($path), "\n"), 'core.log: line count after maintenance');
	}

	/**
	 * Scenario:
	 *   Given a stored log_max_core_log ("nolimit", or a smaller cap), which no page writes but a hand-edited or
	 *         restored config can hold, and core.log is over the cap.
	 *   When  pfb_log_mgmt() runs.
	 *   Then  core.log is cut to its fixed cap all the same.
	 */
	public function testAStoredCoreLogSettingDoesNotApply(): void
	{
		$path = $GLOBALS['pfb']['core_log'];
		foreach (['nolimit', '100'] as $stored) {
			config_set_path('installedpackages/pfblockerng/config/0/log_max_core_log', $stored);
			file_put_contents($path, self::numberedLines(self::CAP + 5));

			pfb_log_mgmt();

			clearstatcache(TRUE, $path);
			$this->assertSame(self::CAP, substr_count((string) file_get_contents($path), "\n"),
				"core.log with log_max_core_log = {$stored}: line count after maintenance");
		}
	}

	/** A core.log under the cap is left byte for byte as it is. */
	public function testCoreLogUnderTheCapIsLeftAsItIs(): void
	{
		$path = $GLOBALS['pfb']['core_log'];
		$content = self::numberedLines(3);
		file_put_contents($path, $content);

		pfb_log_mgmt();

		clearstatcache(TRUE, $path);
		$this->assertSame($content, file_get_contents($path), 'core.log under the cap must not change');
	}
}
