<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5655 -- after a failed download, pfb_download_failure() looks the feed host's addresses up in the feed
 * lists of the folder. Only the .txt lists are read: a temp file beside a list (`<member>.txt.pfbv6.<hex>`) is not a
 * feed, so a hit in it is not reported under its file name. A DNSBL feed's addresses are blocked through
 * pfB_DNSBLIP, so with DNSBL IP on its lookup also reads the DNSBLIP_v4 and DNSBLIP_v6 lists.
 *
 * Resolution runs through the resolve_host_addresses() double ($GLOBALS['pfb_test_resolve_map']); pfctl is a stand-in
 * that finds no IDS block.
 */
#[CoversFunction('pfb_download_failure')]
final class DownloadFailureListFilesTest extends TestCase
{
	private const HOST = 'feed.example';

	private const ADDR = '2001:db8:ab::10';

	private string $dir = '';

	/** @var array<string,mixed> */
	private array $savedPfb = [];

	/** @var array<string,array{bool,mixed}> */
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		foreach (['config', 'pfb_test_configured_ips', 'pfb_test_resolve_map', 'pfbarr'] as $g) {
			$this->savedGlobals[$g] = [array_key_exists($g, $GLOBALS), $GLOBALS[$g] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dlfail_lists_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->dir}/deny", 0755, TRUE));
		file_put_contents("{$this->dir}/pfctl.sh", "#!/bin/sh\necho '0/1 addresses match.'\n");
		$this->assertTrue(chmod("{$this->dir}/pfctl.sh", 0755));

		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [];
		$records = [['type' => 'AAAA', 'data' => self::ADDR]];
		$GLOBALS['pfb_test_resolve_map'] = [self::HOST => $records, self::HOST . '.' => $records];
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active'], $GLOBALS['pfb']['failed']);
		$GLOBALS['pfb']['log']        = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$this->dir}/error.log";
		$GLOBALS['pfb']['pfctl']      = "{$this->dir}/pfctl.sh";
		$GLOBALS['pfb']['grep']       = trim((string) shell_exec('command -v grep'));
		$GLOBALS['pfb']['dnsbl_vip4'] = '10.10.10.1';
		$GLOBALS['pfb']['dnsbl_vip6'] = '::1';
		$GLOBALS['pfb']['skipfeed']   = 0;
		$GLOBALS['pfb']['denydir']    = "{$this->dir}/deny";
		$GLOBALS['pfb']['nativedir']  = "{$this->dir}/native";
		$GLOBALS['pfb']['dnsbl_ip']   = 'Disabled';
		$GLOBALS['pfb']['origdir']    = "{$this->dir}/orig";
		$GLOBALS['pfb']['reuse']      = '';
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfbarr']);
		foreach ($this->savedGlobals as $g => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$g] = $value;
			} else {
				unset($GLOBALS[$g]);
			}
		}
		rmdir_recursive($this->dir);
	}

	private function report(): string
	{
		pfb_download_failure('pfB_List_v6', 'List_v6', "{$this->dir}/deny", 'https://' . self::HOST . '/list.txt', 'auto', '_v6');
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/**
	 * Scenario: only a leftover temp file beside a list holds the feed host's address.
	 * Then no firewall block is reported, and the report says nothing blocks the download.
	 */
	public function testATempFileBesideAListIsNotReportedAsABlock(): void
	{
		file_put_contents("{$this->dir}/deny/List_v6.txt", "2001:db8:ff::/64\n");
		file_put_contents("{$this->dir}/deny/List_v6.txt.pfbv6.0123456789abcdef", self::ADDR . "\n");

		$log = $this->report();

		$this->assertStringNotContainsString('Firewall IP block found', $log);
		$this->assertStringContainsString('are not blocking download', $log);
	}

	/**
	 * Scenario: a list holds the address, and so does a leftover temp file of that list, which sorts after it.
	 * Then the block is reported under the list's name and entry.
	 */
	public function testAListIsNamedOverItsTempFile(): void
	{
		file_put_contents("{$this->dir}/deny/List_v6.txt", self::ADDR . "\n");
		file_put_contents("{$this->dir}/deny/List_v6.txt.pfbv6.0123456789abcdef", self::ADDR . "\n");

		$log = $this->report();

		$this->assertStringContainsString(' [ ' . self::ADDR . ' ] Firewall IP block found in: [ List_v6 | ' . self::ADDR . ' ] for HOST:' . self::HOST, $log);
	}

	/** Run the failure report for a DNSBL feed, whose folder is dnsbl/ and whose list type is empty. */
	private function reportDnsbl(): string
	{
		$this->assertTrue(mkdir("{$this->dir}/dnsbl", 0755, TRUE));
		file_put_contents("{$this->dir}/dnsbl/Ads.txt", "ads.example\n");
		file_put_contents("{$this->dir}/dnsbl/Ads_v6.ip", self::ADDR . "\n");
		file_put_contents("{$this->dir}/deny/DNSBLIP_v6.txt", self::ADDR . "\n");
		pfb_download_failure('DNSBL_Ads', 'Ads', "{$this->dir}/dnsbl", 'https://' . self::HOST . '/list.txt', 'auto', '');
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/**
	 * Scenario: DNSBL IP is on (Deny Both), and the DNSBL feed host's address is in the DNSBLIP_v6 list.
	 * Then the report names that list as the block.
	 */
	public function testADnsblFeedHostInTheDnsblIpListIsReported(): void
	{
		$GLOBALS['pfb']['dnsbl_ip'] = 'Deny_Both';

		$log = $this->reportDnsbl();

		$this->assertStringContainsString(' [ ' . self::ADDR . ' ] Firewall IP block found in: [ DNSBLIP_v6 | ' . self::ADDR . ' ] for HOST:' . self::HOST, $log);
	}

	/**
	 * Scenario: DNSBL IP is off, and a DNSBLIP_v6 list is still on disk with the address.
	 * Then no block is reported: nothing blocks with that list.
	 */
	public function testADnsblFeedHostIsNotLookedUpInTheDnsblIpListWhenDnsblIpIsOff(): void
	{
		$log = $this->reportDnsbl();

		$this->assertStringNotContainsString('Firewall IP block found', $log);
	}

	/**
	 * Scenario: DNSBL IP is off, its Advanced Inbound "Invert" setting is still on (which routes DNSBL IP
	 * to the native folder), and a DNSBLIP_v6 list is still on disk there with the address.
	 * Then no block is reported: nothing blocks with that list.
	 */
	public function testADnsblFeedHostIsNotLookedUpInTheNativeDnsblIpListWhenDnsblIpIsOff(): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerngdnsblsettings']['config'][0] = ['autoaddrnot_in' => 'on'];
		$this->assertTrue(mkdir("{$this->dir}/native", 0755, TRUE));
		file_put_contents("{$this->dir}/native/DNSBLIP_v6.txt", self::ADDR . "\n");

		$log = $this->reportDnsbl();

		$this->assertStringNotContainsString('Firewall IP block found', $log);
	}

	/**
	 * Scenario: the DNSBL loop that reports the failure holds its own list detail in $pfbarr.
	 * Then the report leaves it as it was.
	 */
	public function testTheDnsblLookupLeavesTheCallersListDetail(): void
	{
		$GLOBALS['pfb']['dnsbl_ip'] = 'Deny_Both';
		$GLOBALS['pfbarr'] = ['adv' => FALSE, 'folder' => "{$this->dir}/dnsbl", 'orig' => 'orig', 'reuse' => 'reuse'];

		$this->reportDnsbl();

		$this->assertSame(['adv' => FALSE, 'folder' => "{$this->dir}/dnsbl", 'orig' => 'orig', 'reuse' => 'reuse'], $GLOBALS['pfbarr']);
	}
}
