<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A whois Source Definition row with an invisible character after its root dot passes the save check, so the
 * download looks up the name as the check returns it, with the root dot alone.
 */
#[CoversFunction('pfb_download')]
final class WhoisSourceRootDotTest extends TestCase
{
	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_whois_root_dot_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		file_put_contents("{$this->tmp}/pfblockerng.sh", "#!/bin/sh\nprintf '%s|' \"\$@\" >> {$this->tmp}/args\n");
		chmod("{$this->tmp}/pfblockerng.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->tmp}/pfblockerng.sh";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	public function testTheLookupGetsTheNameWithTheRootDotAlone(): void
	{
		$result = pfb_download(new PfbDownloadRequest("example.com.\u{FE00}", "{$this->tmp}/out", FALSE, 'WhoisSite',
			'whois', 1, '_v4'));

		$this->assertTrue($result->success);
		$this->assertSame('whoisconvert|WhoisSite|_v4|example.com.||', (string) @file_get_contents("{$this->tmp}/args"));
	}
}
