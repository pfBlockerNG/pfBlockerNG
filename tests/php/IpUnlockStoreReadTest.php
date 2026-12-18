<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The temporary IP unlock store sits in /tmp, so a row in it is not trusted on read: the Alerts page lists only rows
 * whose first column is an IP address and whose second is a table name (a word), the same shape the Unlock action
 * writes. Anything else is left out of the Unlocked panel and of the next rewrite of the store. A rewrite replaces the
 * store with a new file, so a link at its path is never written through.
 */
#[CoversFunction('pfb_unlock')]
final class IpUnlockStoreReadTest extends TestCase
{
	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_ip_unlock_read_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['ip_unlock'] = "{$this->tmp}/ip_unlock";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	public function testOnlyIpAndTableRowsAreRead(): void
	{
		$store = "192.0.2.1,pfB_A_v4\n"
			. "<b>.example,pfB_B_v4\n"
			. "2001:db8::1,pfB_C_v6\n"
			. "198.51.100.0/24,pfB_D_v4\n"
			. "203.0.113.5,pfB_E|x\n"
			. "203.0.113.6\n";
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $store);

		$this->assertSame(['192.0.2.1' => 'pfB_A_v4', '2001:db8::1' => 'pfB_C_v6'], pfb_unlock('read', 'ip', '', '', ''));
	}

	public function testValidStoreIsReadWhole(): void
	{
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "192.0.2.1,pfB_A_v4\n198.51.100.7,pfB_B_v4\n");

		$this->assertSame(['192.0.2.1' => 'pfB_A_v4', '198.51.100.7' => 'pfB_B_v4'], pfb_unlock('read', 'ip', '', '', ''));
	}

	public function testUnlockReplacesALinkAtTheStorePathInsteadOfWritingThroughIt(): void
	{
		$target = "{$this->tmp}/target";
		file_put_contents($target, "kept\n");
		$this->assertTrue(symlink($target, $GLOBALS['pfb']['ip_unlock']), 'could not create the link');

		pfb_unlock('unlock', 'ip', [], '192.0.2.1', 'pfB_A_v4');

		$this->assertSame("kept\n", file_get_contents($target), 'the link target must never be written');
		$this->assertFalse(is_link($GLOBALS['pfb']['ip_unlock']), 'the store must be a file of its own');
		$this->assertSame(['192.0.2.1' => 'pfB_A_v4'], pfb_unlock('read', 'ip', '', '', ''));
	}

	public function testLockRewritesTheStoreWithoutTheLockedRow(): void
	{
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "192.0.2.1,pfB_A_v4\n198.51.100.7,pfB_B_v4\n");
		$before = pfb_unlock('read', 'ip', '', '', '');
		$this->assertSame(['192.0.2.1' => 'pfB_A_v4', '198.51.100.7' => 'pfB_B_v4'], $before);

		pfb_unlock('lock', 'ip', $before, '192.0.2.1', 'pfB_A_v4');

		$this->assertSame(['198.51.100.7' => 'pfB_B_v4'], pfb_unlock('read', 'ip', '', '', ''));
		$this->assertSame([], glob("{$this->tmp}/ip_unlock?*") ?: [], 'no scratch file may be left beside the store');
	}
}
