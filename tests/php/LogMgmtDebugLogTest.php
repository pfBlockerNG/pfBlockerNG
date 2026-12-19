<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfb_log_mgmt() bounds the level-5 debug log ({logdir}/debug.log) like the
 * other package logs.
 *
 * The debug log lives in the persistent package log folder, so without a cap
 * it grows across reboots. These tests drive the real pfb_log_mgmt() against
 * real files under the bootstrap sandbox, with no cap configured, and compare
 * debug.log with the main package log ('log'), which uses the default line cap.
 */
final class LogMgmtDebugLogTest extends TestCase
{
	private const DEFAULT_MAX_LINES = 20000;

	/** Seed the config keys pfb_global() reads (as LogMgmtAgeCutoffTest does). */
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
			@mkdir($logdir, 0755, TRUE);
		}
	}

	/** Write $count numbered lines ("{$tag} 1" .. "{$tag} $count") to $path. */
	private function writeLines(string $path, string $tag, int $count): void
	{
		$lines = [];
		for ($i = 1; $i <= $count; $i++) {
			$lines[] = "{$tag} {$i}";
		}
		file_put_contents($path, implode("\n", $lines) . "\n");
	}

	/** @return list<string> */
	private function readLines(string $path): array
	{
		clearstatcache(TRUE, $path);
		return array_values(array_filter(explode("\n", (string) file_get_contents($path)), 'strlen'));
	}

	/**
	 * Given debug.log and the package log each hold 5 lines over the default
	 * cap, with no cap configured, pfb_log_mgmt() cuts both to the newest
	 * 20000 lines, in place (same inode).
	 */
	public function testDebugLogIsTrimmedToTheDefaultLineCapLikeThePackageLog(): void
	{
		$this->prepare();
		$debugLog = $GLOBALS['pfb']['debuglog'];
		$mainLog  = $GLOBALS['pfb']['log'];
		$total    = self::DEFAULT_MAX_LINES + 5;

		$this->writeLines($debugLog, 'debug', $total);
		$this->writeLines($mainLog, 'main', $total);
		$this->assertCount($total, $this->readLines($debugLog), 'Before: debug.log holds every seeded line');
		$inode = fileinode($debugLog);

		pfb_log_mgmt();

		$main  = $this->readLines($mainLog);
		$debug = $this->readLines($debugLog);
		$this->assertCount(self::DEFAULT_MAX_LINES, $main, 'The package log is cut to the default line cap');
		$this->assertCount(count($main), $debug, 'debug.log is cut to the same line count as the package log');
		$this->assertSame('debug 6', $debug[0], 'The oldest lines of debug.log are dropped');
		$this->assertSame("debug {$total}", $debug[count($debug) - 1], 'The newest line of debug.log is kept');
		clearstatcache(TRUE, $debugLog);
		$this->assertSame($inode, fileinode($debugLog), 'debug.log is trimmed in place (same inode)');
	}

	/**
	 * Given debug.log holds fewer lines than the default cap, pfb_log_mgmt()
	 * leaves it byte-identical.
	 */
	public function testDebugLogUnderTheCapIsLeftUnchanged(): void
	{
		$this->prepare();
		$debugLog = $GLOBALS['pfb']['debuglog'];
		$content  = "d1\nd2\nd3\n";
		file_put_contents($debugLog, $content);

		pfb_log_mgmt();

		clearstatcache(TRUE, $debugLog);
		$this->assertSame($content, file_get_contents($debugLog));
	}
}
