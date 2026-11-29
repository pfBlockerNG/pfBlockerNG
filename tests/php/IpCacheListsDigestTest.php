<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3977 (owner, 2026-11-29): the filterlog daemon's attribution cache (ip_cache.sqlite) names the feed list that holds
 * a blocked address. Core writes one digest over the published lists (ip_lists.xxhash128); the cache records the digest it
 * was built under and is dropped when the digest moves, or when either is missing. The daemon reads the digest file again
 * only when its inode changed, so a run of events reads it once.
 */
#[CoversFunction('pfb_ip_cache_lists_check')]
final class IpCacheListsDigestTest extends TestCase
{
	private string $dir;
	private string $digest;
	private string $cache;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_ip_cache_digest_' . uniqid('', TRUE);
		mkdir($this->dir, 0777, TRUE);
		$this->digest = "{$this->dir}/ip_lists.xxhash128";
		$this->cache = "{$this->dir}/ip_cache.sqlite";
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $file) {
			unlink($file);
		}
		rmdir($this->dir);
	}

	/** Core's write: a new file renamed over the old one, so a new inode */
	private function publish(string $digest): void
	{
		file_put_contents("{$this->digest}.new", $digest);
		rename("{$this->digest}.new", $this->digest);
	}

	private function check(?string &$seen): void
	{
		pfb_ip_cache_lists_check($seen, $this->digest, $this->cache);
	}

	public function testTheCacheStaysOnTheDigestItWasBuiltUnderAndGoesWhenItMoves(): void
	{
		$this->publish(str_repeat('a', 32));
		$seen = NULL;
		$this->check($seen);	// the first check records the digest the cache is built under
		file_put_contents($this->cache, 'cache');

		$this->check($seen);
		$this->assertFileExists($this->cache, 'the same digest keeps the cache');
		$this->publish(str_repeat('a', 32));	// Core rewrote the file with the same digest
		$this->check($seen);
		$this->assertFileExists($this->cache, 'a rewrite with the same digest keeps the cache');

		$this->publish(str_repeat('b', 32));
		$this->check($seen);
		$this->assertFileDoesNotExist($this->cache, 'a moved digest drops the cache');

		file_put_contents($this->cache, 'rebuilt');
		$this->check($seen);
		$this->assertFileExists($this->cache, 'the cache rebuilt under the new digest stays');
	}

	public function testACacheWithNoRecordedDigestOrAMissingDigestFileIsDroppedOnce(): void
	{
		$this->publish(str_repeat('a', 32));
		file_put_contents($this->cache, 'from before the upgrade');	// a cache that recorded no digest
		$seen = NULL;
		$this->check($seen);
		$this->assertFileDoesNotExist($this->cache, 'a cache with no recorded digest is dropped');

		file_put_contents($this->cache, 'rebuilt');
		unlink($this->digest);	// no digest file: as just after an upgrade, before Core's first Update
		$this->check($seen);
		$this->assertFileDoesNotExist($this->cache, 'a missing digest file drops the cache');
		file_put_contents($this->cache, 'rebuilt again');
		$this->check($seen);
		$this->assertFileExists($this->cache, 'once: the digest file still missing keeps the cache');
	}

	public function testTheDigestFileIsReadAgainOnlyWhenItsInodeChanged(): void
	{
		$this->publish(str_repeat('a', 32));
		$seen = NULL;
		$this->check($seen);
		file_put_contents($this->cache, 'cache');

		file_put_contents($this->digest, str_repeat('b', 32));	// written in place: the same inode, which Core never does
		$this->check($seen);
		$this->assertFileExists($this->cache, 'the same inode is not read again');
	}
}
