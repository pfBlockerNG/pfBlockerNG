<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The temporary DNSBL unlock store sits in /tmp, so a row in it is not trusted on read: the Alerts page takes only rows
 * whose first column is a domain and whose second is a type word, the shape the Unlock action writes. Anything else is
 * left out of the Unlocked panel and of the next rewrite of the store. A leading '.' or '-' domain kept from before the
 * Unlock action refused those is still read (DnsblUnlockLegacyRowTest), but the build manifest's user_unlock takes only
 * a single host name. A rewrite replaces the store with a new file, so a link at its path is never written through.
 */
#[CoversFunction('pfb_unlock')]
#[CoversFunction('pfb_dnsbl_unlock_lines')]
final class DnsblUnlockStoreReadTest extends TestCase
{
	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dnsbl_unlock_read_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['dnsbl_unlock'] = "{$this->tmp}/dnsbl_unlock";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	public function testOnlyDomainAndTypeRowsAreRead(): void
	{
		$store = "ads.example,python\n"
			. "<b>.example,DNSBL\n"
			. "a|b.example,python\n"
			. ".com,python\n"
			. "-x.example,DNSBL\n"
			. "www.example.org,DNSBL_TLD\n"
			. "c.example,DNS|x\n"
			. "d.example\n";
		file_put_contents($GLOBALS['pfb']['dnsbl_unlock'], $store);

		$this->assertSame(
			['ads.example' => 'python', '.com' => 'python', '-x.example' => 'DNSBL', 'www.example.org' => 'DNSBL_TLD'],
			pfb_unlock('read', 'dnsbl', '', '', ''));
	}

	public function testValidStoreIsReadWhole(): void
	{
		file_put_contents($GLOBALS['pfb']['dnsbl_unlock'], "ads.example,python\ntrack.example.net,DNSBL\n");

		$this->assertSame(['ads.example' => 'python', 'track.example.net' => 'DNSBL'],
			pfb_unlock('read', 'dnsbl', '', '', ''));
	}

	public function testUnlockReplacesALinkAtTheStorePathInsteadOfWritingThroughIt(): void
	{
		$target = "{$this->tmp}/target";
		file_put_contents($target, "kept\n");
		$this->assertTrue(symlink($target, $GLOBALS['pfb']['dnsbl_unlock']), 'could not create the link');

		pfb_unlock('unlock', 'dnsbl', [], 'ads.example', 'python');

		$this->assertSame("kept\n", file_get_contents($target), 'the link target must never be written');
		$this->assertFalse(is_link($GLOBALS['pfb']['dnsbl_unlock']), 'the store must be a file of its own');
		$this->assertSame(['ads.example' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));
	}

	public function testLockRewritesTheStoreWithoutTheLockedRow(): void
	{
		file_put_contents($GLOBALS['pfb']['dnsbl_unlock'], "ads.example,python\ntrack.example.net,DNSBL\n");
		$before = pfb_unlock('read', 'dnsbl', '', '', '');
		$this->assertSame(['ads.example' => 'python', 'track.example.net' => 'DNSBL'], $before);

		pfb_unlock('lock', 'dnsbl', $before, 'ads.example', '');

		$this->assertSame(['track.example.net' => 'DNSBL'], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame([], glob("{$this->tmp}/dnsbl_unlock?*") ?: [], 'no scratch file may be left beside the store');
	}

	public function testManifestUnlockLinesTakeOnlyTheValidRows(): void
	{
		file_put_contents($GLOBALS['pfb']['dnsbl_unlock'], "ads.example,python\n.com,python\n");

		$this->assertSame(['ads.example'], pfb_dnsbl_unlock_lines(), 'a wildcard row must never reach user_unlock');
	}
}
