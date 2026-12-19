<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The temporary DNSBL unlock store is read only when its path holds a regular file with a single link, owned by the
 * user the page runs as (root on the appliance), the file the Unlock action itself writes. A hard link to another file
 * reads as an empty store.
 *
 * The owner rule itself is pinned on pfb_unlock_store_stat_ok() in IpUnlockStoreOwnerTest (the same reader serves both
 * stores); the hard link and the store the Unlock action writes are real files.
 */
#[CoversFunction('pfb_unlock')]
final class DnsblUnlockStoreOwnerTest extends TestCase
{
	private string $tmp;

	private string $store;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dnsbl_unlock_owner_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->store = "{$this->tmp}/dnsbl_unlock";
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['dnsbl_unlock'] = $this->store;
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	public function testHardLinkAtTheStorePathReadsAsAnEmptyStore(): void
	{
		$target = "{$this->tmp}/elsewhere";
		file_put_contents($target, "ads.example,python\n");
		$this->assertTrue(link($target, $this->store));

		$this->assertSame([], pfb_unlock('read', 'dnsbl', '', '', ''));
		$this->assertSame("ads.example,python\n", file_get_contents($target), 'the link target is left alone');
	}

	public function testStoreTheUnlockActionWritesStillReads(): void
	{
		pfb_unlock('unlock', 'dnsbl', pfb_unlock('read', 'dnsbl', '', '', ''), 'ads.example', 'python');

		$st = lstat($this->store);
		$this->assertSame(1, $st['nlink']);
		$this->assertSame(posix_geteuid(), $st['uid']);
		$this->assertSame(['ads.example' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));
	}

	public function testOwnRegularStoreStillReads(): void
	{
		file_put_contents($this->store, "ads.example,python\n");

		$this->assertSame(['ads.example' => 'python'], pfb_unlock('read', 'dnsbl', '', '', ''));
	}
}
