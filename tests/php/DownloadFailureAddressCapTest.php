<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5630 -- after a failed download, pfb_download_failure() checks whether the firewall lists, DNSBL or the IDS
 * table block the feed host. It checks the first 16 addresses the host name and its CNAME answers resolve to, and logs
 * one line with the number of addresses it did not check.
 *
 * Resolution runs through the resolve_host_addresses() double ($GLOBALS['pfb_test_resolve_map']); pfctl is a stand-in
 * script that records each address it is asked to test and answers "1/1 addresses match." for one chosen address.
 */
#[CoversFunction('pfb_download_failure')]
final class DownloadFailureAddressCapTest extends TestCase
{
	private const HOST = 'many-addresses.example';

	private string $dir = '';

	/** @var array<string,mixed> */
	private array $savedPfb = [];

	/** @var array<string,array{bool,mixed}> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map'] as $g) {
			$this->savedGlobals[$g] = [array_key_exists($g, $GLOBALS), $GLOBALS[$g] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dlfail_cap_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->dir}/deny", 0755, TRUE));
		file_put_contents("{$this->dir}/pfctl.sh", "#!/bin/sh\necho \"\$5\" >> '{$this->dir}/tested'\n"
		    . "[ \"\$5\" = \"\${PFB_TEST_BLOCKED:-none}\" ] && echo '1/1 addresses match.' || echo '0/1 addresses match.'\n");
		$this->assertTrue(chmod("{$this->dir}/pfctl.sh", 0755));

		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active'], $GLOBALS['pfb']['failed']);
		$GLOBALS['pfb']['log']       = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']    = "{$this->dir}/error.log";
		$GLOBALS['pfb']['pfctl']     = "{$this->dir}/pfctl.sh";
		$GLOBALS['pfb']['grep']      = trim((string) shell_exec('command -v grep'));
		$GLOBALS['pfb']['dnsbl_vip4'] = '10.10.10.1';
		$GLOBALS['pfb']['dnsbl_vip6'] = '::1';
		$GLOBALS['pfb']['skipfeed']  = 0;
		putenv('PFB_TEST_BLOCKED');
	}

	protected function tearDown(): void
	{
		putenv('PFB_TEST_BLOCKED');
		$GLOBALS['pfb'] = $this->savedPfb;
		foreach ($this->savedGlobals as $g => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$g] = $value;
			} else {
				unset($GLOBALS[$g]);
			}
		}
		rmdir_recursive($this->dir);
	}

	/** @return list<array{type:string,data:string}> */
	private static function aRecords(int $from, int $count): array
	{
		$records = [];
		for ($i = $from; $i < $from + $count; $i++) {
			$records[] = ['type' => 'A', 'data' => "203.0.113.{$i}"];
		}
		return $records;
	}

	/** Run the failure report for a feed on HOST; return the addresses pfctl was asked to test. */
	private function reportFailure(array $resolveMap): array
	{
		// The feed-host check looks names up with a trailing dot; the failure report without one.
		foreach ($resolveMap as $name => $records) {
			$resolveMap["{$name}."] = $records;
		}
		$GLOBALS['pfb_test_resolve_map'] = $resolveMap;
		pfb_download_failure('pfB_CapList', 'cap_feed', "{$this->dir}/deny", 'https://' . self::HOST . '/list.txt', 'auto', '_v4');
		return @file("{$this->dir}/tested", FILE_IGNORE_NEW_LINES) ?: [];
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/**
	 * Scenario: the feed host resolves to 40 addresses.
	 * Then the first 16 are checked, in the order they resolved, and one line names the 24 not checked.
	 */
	public function testOnlyTheFirstSixteenAddressesAreChecked(): void
	{
		$tested = $this->reportFailure([self::HOST => self::aRecords(1, 40)]);

		$this->assertSame(array_column(self::aRecords(1, 16), 'data'), $tested, 'pfctl tested: ' . implode(' ', $tested));
		$this->assertStringContainsString(' 24 more addresses not checked for HOST:' . self::HOST, $this->log());
	}

	/**
	 * Scenario: the feed host resolves to exactly 16 addresses.
	 * Then all of them are checked and no "not checked" line is logged.
	 */
	public function testSixteenAddressesAreAllCheckedWithNoExtraLine(): void
	{
		$tested = $this->reportFailure([self::HOST => self::aRecords(1, 16)]);

		$this->assertCount(16, $tested);
		$this->assertStringNotContainsString('not checked', $this->log());
	}

	/**
	 * Scenario: the feed host resolves to three addresses.
	 * Then all three are checked, as before.
	 */
	public function testAFewAddressesAreAllChecked(): void
	{
		$tested = $this->reportFailure([self::HOST => self::aRecords(1, 3)]);

		$this->assertSame(['203.0.113.1', '203.0.113.2', '203.0.113.3'], $tested);
		$this->assertStringNotContainsString('not checked', $this->log());
	}

	/**
	 * Scenario: the feed host answers with a CNAME that resolves to 30 addresses, and with two addresses of its own.
	 * Then the limit counts the addresses after the CNAME answers are added: 16 are checked, 16 are not.
	 */
	public function testTheLimitCountsTheAddressesBehindACname(): void
	{
		$cname = 'cdn-target.example';
		$tested = $this->reportFailure([
			self::HOST => array_merge([['type' => 'CNAME', 'data' => $cname]], self::aRecords(101, 2)),
			$cname     => array_map(static fn (array $r): array => $r + ['host' => 'cdn-target.example'], self::aRecords(1, 30)),
		]);

		$this->assertCount(16, $tested, 'pfctl tested: ' . implode(' ', $tested));
		$this->assertSame(array_column(self::aRecords(1, 16), 'data'), $tested, 'the CNAME answers come first, in order');
		$this->assertStringContainsString(' 16 more addresses not checked for HOST:' . self::HOST, $this->log());
	}

	/**
	 * Scenario: one of the first 16 addresses is in the IDS table.
	 * Then the report still names that block.
	 */
	public function testABlockAmongTheCheckedAddressesIsStillReported(): void
	{
		putenv('PFB_TEST_BLOCKED=203.0.113.7');

		$this->reportFailure([self::HOST => self::aRecords(1, 40)]);

		$this->assertStringContainsString(' [ 203.0.113.7 ] IDS IP block found for HOST:' . self::HOST, $this->log());
	}

	/**
	 * Scenario: the feed host resolves to 17 addresses.
	 * Then 16 are checked and the line names the one left, in the singular.
	 */
	public function testSeventeenAddressesLeaveOneUnchecked(): void
	{
		$tested = $this->reportFailure([self::HOST => self::aRecords(1, 17)]);

		$this->assertCount(16, $tested);
		$this->assertStringContainsString(' 1 more address not checked for HOST:' . self::HOST, $this->log());
	}

	/**
	 * Scenario: addresses were left unchecked, and the only block is on the 17th address.
	 * Then the report does not say that nothing blocks the download: it says only the checked addresses are clear.
	 */
	public function testAReportCutShortDoesNotSayNothingBlocksTheDownload(): void
	{
		putenv('PFB_TEST_BLOCKED=203.0.113.17');

		$this->reportFailure([self::HOST => self::aRecords(1, 20)]);

		$log = $this->log();
		$this->assertStringNotContainsString('are not blocking download.', $log, "log: {$log}");
		$this->assertStringContainsString('are not blocking the 16 checked addresses.', $log, "log: {$log}");
	}

	/**
	 * Scenario: every address was checked and none is blocked.
	 * Then the report says nothing blocks the download, as before.
	 */
	public function testACompleteCheckWithNoBlockSaysNothingBlocksTheDownload(): void
	{
		$this->reportFailure([self::HOST => self::aRecords(1, 3)]);

		$this->assertStringContainsString('are not blocking download.', $this->log());
	}
}
