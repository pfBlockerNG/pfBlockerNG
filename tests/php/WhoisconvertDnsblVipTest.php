<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5227: whoisconvert() resolves Domain/AS and Whois entries through the
 * firewall's own resolver, which answers a name DNSBL lists with the DNSBL VIP.
 * Both launch sites pass the VIP of the list's family, written as host(1) prints
 * it, so the shell can treat that answer as a failed lookup.
 */
#[CoversFunction('pfb_whois_dnsbl_vip_arg')]
#[CoversFunction('pfb_download_fetch')]
final class WhoisconvertDnsblVipTest extends TestCase
{
	private const APPLY = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';

	private string $tmp;
	private bool $hadPfb = FALSE;
	private array $originalPfb = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->tmp = sys_get_temp_dir() . '/pfb_whoisvip_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($this->tmp, 0700, TRUE));
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		foreach (glob("{$this->tmp}/*") ?: [] as $path) {
			@unlink($path);
		}
		@rmdir($this->tmp);
	}

	private function setDnsbl(PfbToggle $state, string $vip4, string $vip6): void
	{
		$GLOBALS['pfb']['dnsbl']      = $state;
		$GLOBALS['pfb']['dnsbl_vip4'] = $vip4;
		$GLOBALS['pfb']['dnsbl_vip6'] = $vip6;
	}

	/** @return array<string, array{PfbToggle, string, string, string, string}> */
	public static function vipCases(): array
	{
		return [
			'IPv4 list gets the IPv4 VIP'           => [PfbToggle::On, '10.10.10.1', 'fd00::a0a:a01', '_v4', "'10.10.10.1'"],
			'IPv6 list gets the IPv6 VIP'           => [PfbToggle::On, '10.10.10.1', 'fd00::a0a:a01', '_v6', "'fd00::a0a:a01'"],
			'IPv6 VIP in host(1) form'              => [PfbToggle::On, '10.10.10.1', 'FD00:0:0:0::0A0A:0A01', '_v6', "'fd00::a0a:a01'"],
			'DNSBL off passes no VIP'               => [PfbToggle::Off, '10.10.10.1', 'fd00::a0a:a01', '_v4', "''"],
			'no IPv6 VIP passes none'               => [PfbToggle::On, '10.10.10.1', '', '_v6', "''"],
			'a VIP of the other family is not used' => [PfbToggle::On, 'fd00::1', '10.10.10.1', '_v4', "''"],
			'a value that is no address is not used' => [PfbToggle::On, '10.10.10.1; true', '', '_v4', "''"],
		];
	}

	#[DataProvider('vipCases')]
	public function testVipArgumentForTheListFamily(PfbToggle $state, string $vip4, string $vip6, string $vtype, string $expected): void
	{
		$this->setDnsbl($state, $vip4, $vip6);
		$this->assertSame($expected, pfb_whois_dnsbl_vip_arg($vtype));
	}

	/** The Whois feed launch passes the VIP as the fifth script argument. */
	public function testWhoisFeedLaunchPassesTheVip(): void
	{
		$this->setDnsbl(PfbToggle::On, '10.10.10.1', 'fd00::a0a:a01');
		$GLOBALS['pfb']['log']    = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/error.log";
		$shim = "{$this->tmp}/pfblockerng-shim";
		file_put_contents($shim, "#!/bin/sh\nprintf '%s|' \"\$@\" > '{$this->tmp}/argv'\n");
		chmod($shim, 0755);
		$GLOBALS['pfb']['script'] = $shim;

		$request = new PfbDownloadRequest(
			listUrl: 'd1.example',
			downloadPath: "{$this->tmp}/d1",
			flex: FALSE,
			header: 'SiteOne',
			format: 'whois',
			logType: 1,
			versionType: '_v4',
		);
		$this->assertTrue(pfb_download_fetch($request)->success);
		$this->assertSame('whoisconvert|SiteOne|_v4|d1.example|10.10.10.1|',
			(string) file_get_contents("{$this->tmp}/argv"));
	}

	/**
	 * The custom-list launch sits inside sync_package_pfblockerng(), which has no
	 * safe off-appliance driver (#993): pin that its whoisconvert call passes the
	 * VIP of the list's family. Comments are stripped first.
	 */
	public function testCustomListLaunchPassesTheVip(): void
	{
		$source = php_strip_whitespace(self::APPLY);
		$this->assertSame(1, preg_match_all('/whoisconvert \{\$header_esc\}[^;]*;/', $source, $m));
		$this->assertSame(
			'whoisconvert {$header_esc} {$list[\'vtype\']} {$custom_list} " . '
			. 'pfb_whois_dnsbl_vip_arg($list[\'vtype\']) . " {$elog}");',
			$m[0][0]
		);
	}
}
