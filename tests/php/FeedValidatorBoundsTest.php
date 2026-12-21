<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A feed's stored validators must be ones the next change check can send back.
 *
 * The change check sends the stored ETag as If-None-Match and, without one, the stored Last-Modified as
 * If-Modified-Since (pfb_download_fetch() reads both through pfb_validator_read()). An ETag longer than a host
 * accepts in a request header, or one holding a control byte, makes every later check fail (400/431); an ETag
 * of `*`, a list of several tags, or a date more than a day later than now can earn a 304 for content the stored
 * copy is not. Such a value is not stored and one already stored is not returned for sending, so a feed holding
 * one recovers at its next check. An unusable ETag also removes the stored one; a refused date keeps the stored
 * date, which is older and so can only turn a 304 into a full download. One day of clock difference between
 * the firewall and the feed host is allowed, so a firewall running behind keeps its dates.
 */
#[CoversFunction('pfb_validator_read')]
#[CoversFunction('pfb_validator_write')]
final class FeedValidatorBoundsTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_validator_bounds_' . getmypid() . '_' . mt_rand(0, 0xffff);
		if (!mkdir($this->dir, 0777, TRUE)) {
			$this->fail("Could not create temp dir: {$this->dir}");
		}
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: array() as $file) {
			unlink($file);
		}
		rmdir($this->dir);
	}

	/** @return array<string, array{string}> */
	public static function unusableEtags(): array
	{
		return array(
			'longer than 1 KiB'     => array('"' . str_repeat('a', 9000) . '"'),
			'one byte past 1 KiB'   => array('"' . str_repeat('b', 1023) . '"'),
			'wildcard'              => array('*'),
			'two tags'              => array('"v1", "v2"'),
			'tag then wildcard'     => array('"v1", *'),
			'control byte inside'   => array("\"a\"\x01\"b\""),
			'DEL after the tag'     => array("\"abc\"\x7f"),
		);
	}

	/** @return array<string, array{string}> */
	public static function usableEtags(): array
	{
		return array(
			'strong'                => array('"strongETag"'),
			'weak'                  => array('W/"weak-1"'),
			'suffix after quotes'   => array('"v1"-gzip'),
			'comma inside quotes'   => array('"a,b"'),
			'star inside quotes'    => array('"a*b"'),
			'bare'                  => array('abc123'),
			'exactly 1 KiB'         => array('"' . str_repeat('c', 1022) . '"'),
			'tab inside the quotes' => array("\"a\tb\""),
			'UTF-8 inside quotes'   => array("\"caf\xc3\xa9\""),
		);
	}

	#[DataProvider('unusableEtags')]
	public function test_an_unusable_etag_is_not_stored(string $etag): void
	{
		$base = "{$this->dir}/feed.orig";

		pfb_validator_write($base, $etag, 0);

		$this->assertFileDoesNotExist("{$base}.etag", 'an ETag the next check cannot send back must not be stored');
	}

	#[DataProvider('unusableEtags')]
	public function test_an_unusable_etag_removes_the_one_stored_before(string $etag): void
	{
		$base = "{$this->dir}/feed.orig";
		file_put_contents("{$base}.etag", '"previous"');

		pfb_validator_write($base, $etag, 0);

		$this->assertFalse(pfb_validator_read($base)['etag'],
		    'the earlier ETag describes an older copy than the one just fetched, so it must not be sent either');
	}

	#[DataProvider('unusableEtags')]
	public function test_an_unusable_etag_already_stored_is_not_sent(string $etag): void
	{
		$base = "{$this->dir}/feed.orig";
		file_put_contents("{$base}.etag", $etag);
		file_put_contents("{$base}.lastmod", '1750000000');

		$validators = pfb_validator_read($base);

		$this->assertFalse($validators['etag'], 'a feed already holding an unusable ETag must recover at its next check');
		$this->assertSame(1750000000, $validators['lastmod'], 'a usable stored date is still returned');
	}

	#[DataProvider('usableEtags')]
	public function test_a_usable_etag_is_stored_and_sent_as_received(string $etag): void
	{
		$base = "{$this->dir}/feed.orig";

		pfb_validator_write($base, $etag, 0);

		$this->assertSame($etag, pfb_validator_read($base)['etag']);
	}

	public function test_a_future_last_modified_is_not_stored_and_keeps_the_one_stored_before(): void
	{
		$base = "{$this->dir}/feed.orig";
		file_put_contents("{$base}.lastmod", '1750000000');

		pfb_validator_write($base, FALSE, time() + 365 * 86400);

		$this->assertSame(1750000000, pfb_validator_read($base)['lastmod'],
		    'a far-future date must not be stored; the older stored date can only earn a 200 for a newer copy');
	}

	public function test_a_future_last_modified_is_not_stored_without_one_before(): void
	{
		$base = "{$this->dir}/feed.orig";

		pfb_validator_write($base, FALSE, time() + 86400 + 600);

		$this->assertFileDoesNotExist("{$base}.lastmod", 'a date more than a day ahead must not be stored');
	}

	public function test_a_last_modified_within_a_day_ahead_is_stored(): void
	{
		// The firewall's clock may run behind the feed host's.
		$base  = "{$this->dir}/feed.orig";
		$stamp = time() + 86400 - 600;

		pfb_validator_write($base, FALSE, $stamp);

		$this->assertSame($stamp, pfb_validator_read($base)['lastmod']);
	}

	public function test_a_future_last_modified_already_stored_is_not_sent(): void
	{
		$base = "{$this->dir}/feed.orig";
		file_put_contents("{$base}.lastmod", (string) (time() + 86400 + 600));

		$this->assertFalse(pfb_validator_read($base)['lastmod'], 'a feed already holding a future date must recover at its next check');
	}

	public function test_a_past_last_modified_is_stored(): void
	{
		$base  = "{$this->dir}/feed.orig";
		$stamp = time() - 60;

		pfb_validator_write($base, FALSE, $stamp);

		$this->assertSame($stamp, pfb_validator_read($base)['lastmod']);
	}

	public function test_a_response_without_validators_keeps_the_stored_ones(): void
	{
		// A 304 may omit the ETag and the date; the stored ones still describe the stored copy.
		$base = "{$this->dir}/feed.orig";
		file_put_contents("{$base}.etag", '"kept"');
		file_put_contents("{$base}.lastmod", '1750000000');

		pfb_validator_write($base, '', 0);

		$this->assertSame(array('etag' => '"kept"', 'lastmod' => 1750000000), pfb_validator_read($base));
	}
}
