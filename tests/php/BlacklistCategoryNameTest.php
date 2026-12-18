<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A Blacklist archive names its categories by the folders inside it, and each becomes a file
 * named <feed>_<category> in the feed's folder, which the Log Browser then lists. A provider
 * controls those names, so only a category whose file name is made of letters, digits, '_' and
 * '.' is published; a dash is mapped to '_' as before.
 */
#[CoversFunction('pfb_blacklist_tar_finalize_staged')]
final class BlacklistCategoryNameTest extends TestCase
{
	private string $staged;

	protected function setUp(): void
	{
		$this->staged = sys_get_temp_dir() . '/pfb_catname_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir($this->staged, 0700, true);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->staged);
	}

	/** @return list<string> every entry left in the staging folder, sorted */
	private function names(): array
	{
		$names = array_values(array_diff(scandir($this->staged) ?: [], ['.', '..']));
		sort($names);
		return $names;
	}

	public function testOnlyCategoriesWithSafeNamesAreKept(): void
	{
		foreach (['ut1_adult', 'ut1_social-networks', 'ut1_<img src=x title=t>', 'ut1_a"b', "ut1_new\nline", 'ut1_semi;colon'] as $name) {
			touch($this->staged . '/' . $name);
		}

		$this->assertSame(0, pfb_blacklist_tar_finalize_staged($this->staged, 'ut1', 0));

		$this->assertSame(['ut1_adult', 'ut1_social_networks'], $this->names());
	}

	public function testAnArchiveWhoseCategoriesAllHaveUnsafeNamesPublishesNothing(): void
	{
		touch($this->staged . '/ut1_<b>');

		$this->assertSame(
			pfb_download_initial_retval(),
			pfb_blacklist_tar_finalize_staged($this->staged, 'ut1', 0),
			'no safe category is the empty-tree refusal, so the live folder is kept'
		);
	}

	public function testTheFeedPrefixIsCheckedOnTheNameAsExtracted(): void
	{
		// A flat member 'ut1-newsdomains' is not flattened by tar; only its category part may have a dash mapped.
		touch($this->staged . '/ut1_adult');
		touch($this->staged . '/ut1-newsdomains');
		touch($this->staged . '/ut1_');

		$this->assertSame(0, pfb_blacklist_tar_finalize_staged($this->staged, 'ut1', 0));

		$this->assertSame(['ut1_adult'], $this->names(), 'a name without the literal <feed>_ prefix or with no category is not published');
	}

	public function testNamesWithDotsAndDigitsAreKept(): void
	{
		touch($this->staged . '/ut1_ads.v2_1');

		$this->assertSame(0, pfb_blacklist_tar_finalize_staged($this->staged, 'ut1', 0));
		$this->assertSame(['ut1_ads.v2_1'], $this->names());
	}
}
