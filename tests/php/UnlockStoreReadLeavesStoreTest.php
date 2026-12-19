<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Reading an unlock store never writes it. A row the read leaves out (not the shape the Unlock action writes) is only
 * left out of what the read returns; the store keeps it, with its inode and mode, until the next Lock or Unlock action
 * writes the store from the rows that were read. A page load is a read, so it changes no file.
 */
#[CoversFunction('pfb_unlock')]
final class UnlockStoreReadLeavesStoreTest extends TestCase
{
	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_unlock_read_leaves_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['dnsbl_unlock'] = "{$this->tmp}/dnsbl_unlock";
		$GLOBALS['pfb']['ip_unlock'] = "{$this->tmp}/ip_unlock";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	/** @return array<string, array{string, string, array<string, string>}> store type, store content, rows read */
	public static function stores(): array
	{
		return [
			'ip non-address row'     => ['ip', "192.0.2.1,pfB_A_v4\n<b>.example,pfB_B_v4\n", ['192.0.2.1' => 'pfB_A_v4']],
			'dnsbl non-domain row'   => ['dnsbl', "ads.example,python\n<b>.example,DNSBL\n", ['ads.example' => 'python']],
			'dnsbl blank line'       => ['dnsbl', "ads.example,python\n\ntrack.example.net,DNSBL\n",
				['ads.example' => 'python', 'track.example.net' => 'DNSBL']],
		];
	}

	#[DataProvider('stores')]
	public function testReadLeavesTheStoreAsWritten(string $type, string $content, array $rows): void
	{
		$store = $GLOBALS['pfb']["{$type}_unlock"];
		file_put_contents($store, $content);
		chmod($store, 0600);
		$inode = fileinode($store);

		$this->assertSame($rows, pfb_unlock('read', $type, '', '', ''));

		clearstatcache();
		$this->assertSame($content, file_get_contents($store), 'the read must not rewrite the store');
		$this->assertSame($inode, fileinode($store), 'the read must not replace the store');
		$this->assertSame(0600, fileperms($store) & 0777, 'the read must not change the store mode');
		$this->assertSame([], glob("{$store}?*") ?: [], 'no scratch file may be left beside the store');
	}
}
