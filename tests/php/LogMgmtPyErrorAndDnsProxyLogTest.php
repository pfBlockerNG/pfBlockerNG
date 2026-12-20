<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_log_mgmt() keeps py_error.log and dns_proxy.log from growing without bound.
 * Neither has a Log Settings row: each gets a fixed cap of 20000 lines and no age
 * cap, and each is cut in place because its writer holds the file open.
 *
 * Drives the real pfb_log_mgmt() against the bootstrap sandbox.
 */
final class LogMgmtPyErrorAndDnsProxyLogTest extends TestCase
{
	private const CAP = 20000;

	/** @return array<string, array{0: string}> */
	public static function cappedLogs(): array
	{
		return [
			'py_error.log' => ['pyerrlog'],
			'dns_proxy.log' => ['dns_proxy_log'],
		];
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

	private function prepare(): void
	{
		$this->seedMinimalConfig();
		pfb_global();
		$logdir = $GLOBALS['pfb']['logdir'];
		if (!is_dir($logdir)) {
			mkdir($logdir, 0755, TRUE);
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
	 * Given the log holds 5 lines more than the cap.
	 * When  pfb_log_mgmt() runs.
	 * Then  it holds the newest 20000 lines, in the same file.
	 */
	#[DataProvider('cappedLogs')]
	public function testLogOverTheCapIsCutTo20000LinesInPlace(string $key): void
	{
		$this->prepare();
		$path = $GLOBALS['pfb'][$key];
		file_put_contents($path, self::numberedLines(self::CAP + 5));
		$inode = fileinode($path);

		pfb_log_mgmt();

		clearstatcache(TRUE, $path);
		$lines = file($path, FILE_IGNORE_NEW_LINES);
		$this->assertIsArray($lines, "{$key}: the log must still be readable");
		$this->assertCount(self::CAP, $lines, "{$key}: line count after maintenance, expected " . self::CAP . ', got ' . count($lines));
		$this->assertSame(
			['line 6', 'line ' . (self::CAP + 5)],
			[$lines[0], $lines[count($lines) - 1]],
			"{$key}: the oldest lines go, the newest stay"
		);
		$this->assertSame($inode, fileinode($path), "{$key} must be cut in place, not replaced");
	}

	/**
	 * Given a writer holds the log open for appending and the log is over the cap.
	 * When  pfb_log_mgmt() cuts it and the writer then writes a line.
	 * Then  that line lands right after the kept lines of the same file.
	 */
	#[DataProvider('cappedLogs')]
	public function testAWriterHoldingTheLogOpenKeepsAppendingToTheCutLog(string $key): void
	{
		$this->prepare();
		$path = $GLOBALS['pfb'][$key];
		file_put_contents($path, self::numberedLines(self::CAP + 5));
		$writer = fopen($path, 'ab');
		$this->assertIsResource($writer, "{$key}: the writer must hold the file open");

		pfb_log_mgmt();
		fwrite($writer, "after the cut\n");
		fclose($writer);

		clearstatcache(TRUE, $path);
		$content = (string) file_get_contents($path);
		$this->assertStringNotContainsString("\0", $content, "{$key}: the writer must not leave a hole of NUL bytes");
		$head = substr($content, 0, 7);
		$this->assertSame("line 6\n", $head, "{$key}: expected the cut to keep the newest lines, got {$head}");
		$this->assertStringEndsWith('line ' . (self::CAP + 5) . "\nafter the cut\n", $content, "{$key}: the writer's next line follows the kept lines");
		$this->assertSame(self::CAP + 1, substr_count($content, "\n"), "{$key}: line count after the write, expected " . (self::CAP + 1) . ', got ' . substr_count($content, "\n"));
	}

	/**
	 * Given every configured log setting is "nolimit" and this log is over the cap.
	 * When  pfb_log_mgmt() runs.
	 * Then  the log is still cut: no setting applies to it.
	 */
	#[DataProvider('cappedLogs')]
	public function testNoLogSettingLiftsTheCap(string $key): void
	{
		$this->prepare();
		foreach (['log', 'errlog', 'extraslog', 'debuglog', 'pyerrlog', 'dns_proxy_log'] as $logtype) {
			config_set_path('installedpackages/pfblockerng/config/0/log_max_' . $logtype, 'nolimit');
		}
		$path = $GLOBALS['pfb'][$key];
		file_put_contents($path, self::numberedLines(self::CAP + 5));

		pfb_log_mgmt();

		clearstatcache(TRUE, $path);
		$got = substr_count((string) file_get_contents($path), "\n");
		$this->assertSame(self::CAP, $got, "{$key}: line count after maintenance, expected " . self::CAP . ", got {$got}");
	}

	/**
	 * Given a stored line cap for this log ("nolimit", or a smaller cap) and the log is over the fixed cap.
	 * When  pfb_log_mgmt() runs.
	 * Then  the log is cut to 20000 lines all the same.
	 */
	#[DataProvider('cappedLogs')]
	public function testAStoredLineCapDoesNotApply(string $key): void
	{
		$this->prepare();
		$path = $GLOBALS['pfb'][$key];
		foreach (['nolimit', '100'] as $stored) {
			config_set_path('installedpackages/pfblockerng/config/0/log_max_' . $key, $stored);
			file_put_contents($path, self::numberedLines(self::CAP + 5));

			pfb_log_mgmt();

			clearstatcache(TRUE, $path);
			$got = substr_count((string) file_get_contents($path), "\n");
			$this->assertSame(self::CAP, $got, "{$key} with log_max_{$key} = {$stored}: expected " . self::CAP . " lines, got {$got}");
		}
	}
}
