<?php

declare(strict_types=1);

require_once __DIR__ . '/StagedDirFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A crash leaves its staging directory behind.
 *
 * Both staged directory publications extract into a `.pfbstagedir_*` entry: beside the
 * target for a whole-directory publication, inside it for a merge. A failed extraction
 * removes its own; a pass killed part-way (power loss, OOM, a kill after the time limit)
 * does not, and no later pass ever did -- recovery only knew the `.pfbstagebak2_*`
 * backups. Each crash therefore stranded up to a whole category tree on disk for good.
 *
 * Every caller publishes under the feed-pass lock, so when a publication starts no other
 * one is staging in that directory: every `.pfbstagedir_*` there is a leftover. The
 * sweep removes them, never follows a link out of the directory, and leaves the
 * publications in service and every other entry alone.
 */
#[CoversFunction('pfb_stage_publish_dir_recover')]
#[CoversFunction('pfb_stage_publish_dir')]
#[CoversFunction('pfb_stage_publish_dir_merge')]
final class StagePublishLeftoverSweepTest extends TestCase
{
	use StagedDirFixtureTrait;

	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_stage_leftover_' . getmypid() . '_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
	}

	protected function tearDown(): void
	{
		if ($this->dir !== '') {
			$this->removeTree($this->dir);
		}
	}

	/**
	 * Plants, in $parent, what a crashed pass leaves: a staged tree with a member in it,
	 * and the bare file tempnam() creates before it is turned into a directory.
	 *
	 * @return string[] the leftover paths
	 */
	private function plantLeftovers(string $parent): array
	{
		$tree = "{$parent}/.pfbstagedir_Ab12Cd";
		$this->assertTrue(mkdir("{$tree}/nested", 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$tree}/nested/cat_ads", str_repeat("stranded.example\n", 64)));
		$bare = "{$parent}/.pfbstagedir_Ef34Gh";
		$this->assertNotFalse(file_put_contents($bare, ''));
		return array($tree, $bare);
	}

	/**
	 * Scenario: the next publication removes what a crashed one staged
	 *
	 * Given  a category in service, and beside it the staging leftovers of a pass killed
	 *        part-way through its extraction
	 * When   the next pass publishes that category
	 * Then   the new contents are published and no `.pfbstagedir_*` entry remains.
	 */
	public function test_the_next_publication_removes_a_crashed_passs_staging_leftovers(): void
	{
		$target = "{$this->dir}/category";
		$this->assertTrue(mkdir($target, 0755));
		$this->assertNotFalse(file_put_contents("{$target}/cat_ads", "last-good\n"));
		$this->plantLeftovers($this->dir);

		$this->assertTrue(pfb_stage_publish_dir($target, static function (string $staged): int {
			return file_put_contents("{$staged}/cat_ads", "fresh\n") === FALSE ? 1 : 0;
		}));

		$this->assertSame("fresh\n", file_get_contents("{$target}/cat_ads"));
		$this->assertSame(array('category'), $this->entries($this->dir),
			'only the published category may remain beside it');
	}

	/**
	 * Scenario: recovery alone sweeps the leftovers, and touches nothing else
	 *
	 * Given  the database folder a sync recovers before it starts, holding two published
	 *        categories, a crashed pass's staging leftovers, an unrelated dot entry, and a
	 *        link named like a leftover that points at a directory outside
	 * When   recovery runs
	 * Then   it succeeds, the leftovers and the link are gone, the link's target keeps
	 *        its contents, and the categories and the unrelated entry are untouched.
	 */
	public function test_recovery_sweeps_leftovers_without_touching_publications_or_following_links(): void
	{
		$db = "{$this->dir}/db";
		$outside = "{$this->dir}/outside";
		$this->assertTrue(mkdir("{$db}/adv", 0755, TRUE));
		$this->assertTrue(mkdir("{$db}/gambling", 0755));
		$this->assertTrue(mkdir($outside, 0755));
		$this->assertNotFalse(file_put_contents("{$db}/adv/domains", "adv\n"));
		$this->assertNotFalse(file_put_contents("{$db}/gambling/domains", "gambling\n"));
		$this->assertNotFalse(file_put_contents("{$db}/.pfbunrelated", "keep\n"));
		$this->assertNotFalse(file_put_contents("{$outside}/keep", "outside\n"));
		$this->assertTrue(symlink($outside, "{$db}/.pfbstagedir_Link01"));
		$this->plantLeftovers($db);

		$this->assertTrue(pfb_stage_publish_dir_recover($db));

		$remaining = $this->entries($db);
		sort($remaining);
		$this->assertSame(array('.pfbunrelated', 'adv', 'gambling'), $remaining);
		$this->assertSame("adv\n", file_get_contents("{$db}/adv/domains"));
		$this->assertSame("gambling\n", file_get_contents("{$db}/gambling/domains"));
		$this->assertSame("outside\n", file_get_contents("{$outside}/keep"),
			'a link named like a leftover must be removed, never followed');
	}

	/**
	 * Scenario: a merge publication removes what a crashed merge staged inside its target
	 *
	 * Given  a GeoIP share in service, holding the published country-code folder and a
	 *        database, plus the staging leftovers a crashed merge left inside it
	 * When   the next merge publishes a new database there
	 * Then   the database is replaced, no `.pfbstagedir_*` entry remains, and the
	 *        country-code folder is untouched.
	 */
	public function test_a_merge_publication_removes_leftovers_inside_its_target(): void
	{
		$share = "{$this->dir}/GeoIP";
		$this->assertTrue(mkdir("{$share}/cc", 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$share}/cc/US_v4.txt", "192.0.2.0/24\n"));
		$this->assertNotFalse(file_put_contents("{$share}/GeoLite2-Country.mmdb", "last-good\n"));
		$this->plantLeftovers($share);

		$this->assertTrue(pfb_stage_publish_dir_merge($share, static function (string $staged): int {
			return file_put_contents("{$staged}/GeoLite2-Country.mmdb", "fresh\n") === FALSE ? 1 : 0;
		}));

		$this->assertSame("fresh\n", file_get_contents("{$share}/GeoLite2-Country.mmdb"));
		$remaining = $this->entries($share);
		sort($remaining);
		$this->assertSame(array('GeoLite2-Country.mmdb', 'cc'), $remaining);
		$this->assertSame("192.0.2.0/24\n", file_get_contents("{$share}/cc/US_v4.txt"));
	}
}
