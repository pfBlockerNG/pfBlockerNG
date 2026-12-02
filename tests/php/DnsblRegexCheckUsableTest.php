<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4322: the DNSBL save checks the Regex List whenever this machine's pfb-core can run the check (with no pfb-core,
 * only while the Regex List is on, so an unloaded list never makes the page unsavable). Python has no part in it.
 */
#[CoversFunction('pfb_dnsbl_regex_check_usable')]
final class DnsblRegexCheckUsableTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_regex_usable_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir("{$this->dir}/core/bin/freebsd-amd64", 0o755, TRUE);
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testTheCheckIsUsableExactlyWhenThisMachinesPfbCoreIsThere(): void
	{
		$this->assertFalse(pfb_dnsbl_regex_check_usable("{$this->dir}/core", 'amd64'), 'no pfb-core');

		file_put_contents("{$this->dir}/core/bin/freebsd-amd64/pfb-core", "#!/bin/sh\nexit 0\n");
		chmod("{$this->dir}/core/bin/freebsd-amd64/pfb-core", 0o755);

		$this->assertTrue(pfb_dnsbl_regex_check_usable("{$this->dir}/core", 'amd64'));
		$this->assertFalse(pfb_dnsbl_regex_check_usable("{$this->dir}/core", 'arm64'), 'none for another machine');
	}
}
