<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The temporary IP unlock store is read only when its path holds a regular file with a single link, owned by the user
 * the page runs as (root on the appliance), the file the Unlock action itself writes. A hard link to another file, or a
 * file another user put there, reads as an empty store.
 *
 * The owner rule is pinned on pfb_unlock_store_stat_ok() with synthetic stat arrays (a test cannot create a file owned by
 * another user); the hard link and the store the Unlock action writes are real files.
 */
#[CoversFunction('pfb_unlock')]
#[CoversFunction('pfb_unlock_store_stat_ok')]
final class IpUnlockStoreOwnerTest extends TestCase
{
	private string $tmp;

	private string $store;

	/** @var array<string, mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_ip_unlock_owner_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		$this->store = "{$this->tmp}/ip_unlock";
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['ip_unlock'] = $this->store;
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfblockerng.errlog";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->tmp);
	}

	/** @return array<string, array{array<string, int>, bool}> */
	public static function stats(): array
	{
		$own = ['mode' => 0100600, 'nlink' => 1, 'uid' => 0];
		return [
			'own regular file'       => [$own, TRUE],
			'another user\'s file'    => [['uid' => 65534] + $own, FALSE],
			'hard link'              => [['nlink' => 2] + $own, FALSE],
			'FIFO'                   => [['mode' => 0010600] + $own, FALSE],
			'symbolic link'          => [['mode' => 0120777] + $own, FALSE],
		];
	}

	/** @param array<string, int> $st */
	#[DataProvider('stats')]
	public function testStoreStat(array $st, bool $expected): void
	{
		$this->assertSame($expected, pfb_unlock_store_stat_ok($st, 0));
	}

	public function testNoStatIsRefused(): void
	{
		$this->assertFalse(pfb_unlock_store_stat_ok(FALSE, 0));
	}

	public function testHardLinkAtTheStorePathReadsAsAnEmptyStore(): void
	{
		$target = "{$this->tmp}/elsewhere";
		file_put_contents($target, "192.0.2.1,pfB_A_v4\n");
		$this->assertTrue(link($target, $this->store));

		$this->assertSame([], pfb_unlock('read', 'ip', '', '', ''));
		$this->assertSame("192.0.2.1,pfB_A_v4\n", file_get_contents($target), 'the link target is left alone');
	}

	public function testStoreTheUnlockActionWritesStillReads(): void
	{
		pfb_unlock('unlock', 'ip', pfb_unlock('read', 'ip', '', '', ''), '192.0.2.1', 'pfB_A_v4');

		$st = lstat($this->store);
		$this->assertSame(1, $st['nlink']);
		$this->assertSame(posix_geteuid(), $st['uid']);
		$this->assertSame(['192.0.2.1' => 'pfB_A_v4'], pfb_unlock('read', 'ip', '', '', ''));
	}

	public function testOwnRegularStoreStillReads(): void
	{
		file_put_contents($this->store, "192.0.2.1,pfB_A_v4\n");

		$this->assertSame(['192.0.2.1' => 'pfB_A_v4'], pfb_unlock('read', 'ip', '', '', ''));
	}
}
