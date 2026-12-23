<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #5478: pfb_ip_cache_id() tells one filter-log lookup cache file from the next one.
 */
#[CoversFunction('pfb_ip_cache_id')]
final class IpCacheIdTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_ip_cache_id_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir), 'fixture: create the work folder');
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	public function testTheSameFileKeepsItsIdAcrossOpens(): void
	{
		$path = $this->dir . '/ip_cache.sqlite';
		$first = $this->idOf($path);
		$this->assertIsInt($first, 'a new file gets an id');
		$this->assertGreaterThan(0, $first, 'the id is not the unset value 0');
		$this->assertSame($first, $this->idOf($path), 'opening the same file again gives the same id');
	}

	public function testADeletedAndNewFileGetsAnotherId(): void
	{
		$path = $this->dir . '/ip_cache.sqlite';
		$first = $this->idOf($path);
		foreach (['', '-wal', '-shm'] as $suffix) {
			@unlink($path . $suffix);
		}
		$second = $this->idOf($path);
		$this->assertIsInt($second, 'the new file gets an id');
		$this->assertNotSame($first, $second, 'the new file has another id than the deleted one');
	}

	public function testAFileWhoseIdCannotBeSetGivesNoId(): void
	{
		$path = $this->dir . '/ip_cache.sqlite';
		$db = new SQLite3($path);
		$this->assertTrue($db->exec('CREATE TABLE ipcache ( host TEXT );'), 'fixture: create the file');
		$db->close();
		$db = new SQLite3($path, SQLITE3_OPEN_READONLY);
		try {
			$this->assertSame(0, $db->querySingle('PRAGMA user_version;'), 'fixture: the file has no id yet');
			$this->assertNull($this->quietly(static fn (): ?int => pfb_ip_cache_id($db)), 'a file that cannot take an id gives NULL');
		} finally {
			$db->close();
		}
	}

	private function idOf(string $path): ?int
	{
		$db = new SQLite3($path);
		try {
			return pfb_ip_cache_id($db);
		} finally {
			$db->close();
		}
	}

	private function quietly(callable $fn): mixed
	{
		set_error_handler(static fn (): bool => TRUE);
		try {
			return $fn();
		} finally {
			restore_error_handler();
		}
	}
}
