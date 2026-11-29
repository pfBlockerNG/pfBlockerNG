<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3977: the filterlog daemon reads the lists' digest Core writes (ip_lists.xxhash128, a new file on each change) for the
 * IP cache rows (pfb_ip_cache_entry()), and reads it again only when the file's inode changed, so not for each event.
 */
#[CoversFunction('pfb_ip_lists_digest')]
final class IpListsDigestTest extends TestCase
{
	private string $dir;
	private string $file;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_ip_lists_digest_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
		$this->file = "{$this->dir}/ip_lists.xxhash128";
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	/** Core's write: a new file renamed over the old one */
	private function publish(string $digest): void
	{
		file_put_contents("{$this->file}.new", $digest);
		rename("{$this->file}.new", $this->file);
	}

	public function testTheDigestIsReadAgainOnlyWhenTheFilesInodeChanged(): void
	{
		$seen = $value = NULL;
		$this->assertSame('', pfb_ip_lists_digest($seen, $value, $this->file), 'no file: no digest');

		$this->publish(str_repeat('a', 32) . "\n");
		$this->assertSame(str_repeat('a', 32), pfb_ip_lists_digest($seen, $value, $this->file));

		file_put_contents($this->file, str_repeat('b', 32));	// in place: the same inode, which Core never writes
		$this->assertSame(str_repeat('a', 32), pfb_ip_lists_digest($seen, $value, $this->file), 'the same inode is not read again');

		$this->publish(str_repeat('c', 32));
		$this->assertSame(str_repeat('c', 32), pfb_ip_lists_digest($seen, $value, $this->file), 'a new file is read');
	}
}
