<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4261 -- the Outpost reads the GeoIP share and its country folder as the Core Updater publishes them
 * (go/pfb_core/geoip Conversion.publish, go/pfb_core/feedfetch mergeIntoDir): the country folder `cc` is a link to its
 * current generation `.cc.<pid>.<8 hex>`, published under the lock `.cc.lock` beside the link; a MaxMind archive merged
 * into the share leaves each member as a link `.<archive>/<member>` to its archive's generation. A country folder from
 * before the cutover is a real folder, locked on `cc/.pfb_generation.lock`; the generation lock works on both.
 */
#[CoversFunction('pfb_geoip_generation_read_lock')]
final class GeoipGoLayoutTest extends TestCase
{
	private string $dir;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_go_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir("{$this->dir}/share/.cc.123.0123abcd", 0755, TRUE));
		$this->assertTrue(mkdir("{$this->dir}/db", 0755));
		file_put_contents("{$this->dir}/share/.cc.123.0123abcd/.geoip_isos", 'AU [ Australia ],AU_rep [ Australia ],');
		file_put_contents("{$this->dir}/share/.cc.123.0123abcd/AU_v4.txt", "192.0.2.0/24\n");
		$this->assertTrue(symlink('.cc.123.0123abcd', "{$this->dir}/share/cc"));
		$GLOBALS['pfb']['ccdir'] = "{$this->dir}/share/cc";
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
		$GLOBALS['pfb']['outpostdir'] = "{$this->dir}/db";
	}

	protected function tearDown(): void
	{
		if (isset($GLOBALS['pfb_geoip_generation_read_lock']) && is_resource($GLOBALS['pfb_geoip_generation_read_lock'])) {
			fclose($GLOBALS['pfb_geoip_generation_read_lock']);
		}
		unset($GLOBALS['pfb_geoip_generation_read_lock'], $GLOBALS['pfb_geoip_generation_read_depth']);
		$GLOBALS['pfb'] = $this->savedPfb;
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	/** @return resource the publisher's lock file, held exclusively */
	private function publisherHolds(string $path)
	{
		$lock = fopen($path, 'c');
		$this->assertIsResource($lock);
		$this->assertTrue(flock($lock, LOCK_EX | LOCK_NB));
		return $lock;
	}

	public function testAReaderTakesTheGoPublishersLockBesideTheLink(): void
	{
		$publisher = $this->publisherHolds("{$this->dir}/share/.cc.lock");
		$this->assertFalse(pfb_geoip_generation_read_lock(), 'a reader runs while the Core Updater publishes');
		flock($publisher, LOCK_UN);

		$lock = pfb_geoip_generation_read_lock();
		$this->assertIsResource($lock, 'with the publication over, the reader takes its lock');
		$this->assertSame('r', stream_get_meta_data($lock)['mode'], 'the reader opens the lock read-only (issue #4450)');
		$this->assertFalse(flock($publisher, LOCK_EX | LOCK_NB), "the reader's lock is not the one the Core Updater takes");
		pfb_geoip_generation_read_unlock($lock);
		$this->assertTrue(flock($publisher, LOCK_EX | LOCK_NB), 'the unlock released it');
		fclose($publisher);
		$this->assertFileDoesNotExist("{$this->dir}/share/.cc.123.0123abcd/.pfb_generation.lock",
			'nothing is written into a Go generation');
	}

	public function testOnPhpsLayoutAReaderStillTakesTheLockInTheFolder(): void
	{
		unlink("{$this->dir}/share/cc");
		$this->assertTrue(mkdir("{$this->dir}/share/cc"));
		$publisher = $this->publisherHolds("{$this->dir}/share/cc/.pfb_generation.lock");

		$this->assertFalse(pfb_geoip_generation_read_lock());
		fclose($publisher);
	}

	/** issue #4450: the lock is the publisher's file in Core's share; a reader opens it read-only and never creates it. */
	public function testAReaderCreatesNoLockFile(): void
	{
		$this->assertFalse(pfb_geoip_generation_read_lock(), 'no publisher has made its lock yet');
		$this->assertFileDoesNotExist("{$this->dir}/share/.cc.lock");

		unlink("{$this->dir}/share/cc");
		$this->assertTrue(mkdir("{$this->dir}/share/cc"));
		$this->assertFalse(pfb_geoip_generation_read_lock());
		$this->assertFileDoesNotExist("{$this->dir}/share/cc/.pfb_generation.lock");
	}

	/** issue #4450: a lock that is no regular file (a link, a FIFO another user planted) is refused, without opening it. */
	public function testAReaderRefusesALockThatIsNoRegularFile(): void
	{
		$outside = "{$this->dir}/outside";
		file_put_contents($outside, 'sentinel');
		$this->assertTrue(symlink($outside, "{$this->dir}/share/.cc.lock"));
		$this->assertFalse(pfb_geoip_generation_read_lock(), 'a link is followed to a foreign file');

		unlink("{$this->dir}/share/.cc.lock");
		$this->assertTrue(posix_mkfifo("{$this->dir}/share/.cc.lock", 0644));
		$this->assertFalse(pfb_geoip_generation_read_lock(), 'a FIFO is opened');
	}
}
