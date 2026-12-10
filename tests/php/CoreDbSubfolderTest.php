<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4450, the owner's layout (issuecomment-7585929159): /var/db/pfblockerng stays root's, for the settings snapshots the
 * released packages restore from it, and Core's data is in its subfolder core/, Core's --db-dir. Core moves its data there at
 * start (--db-from); the driver names the subfolder wherever it means Core's data, and the top level, $pfb['pkgdbdir'], wherever
 * it means root's. A local feed stored by the path of a file Core moved follows it into the subfolder.
 */
final class CoreDbSubfolderTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	private static function source(string $file): string
	{
		return (string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/{$file}");
	}

	public function testCoresDatabaseFolderIsTheSubfolderOfRootsFolder(): void
	{
		$inc = self::source('pfblockerng.inc');
		$this->assertMatchesRegularExpression('~^\$pfb\[\'pkgdbdir\'\]\s*=\s*"\{\$g\[\'vardb_path\'\]\}/pfblockerng";~m', $inc,
			"root's folder is the one the released packages use");
		$this->assertMatchesRegularExpression('~^\$pfb\[\'dbdir\'\]\s*=\s*"\{\$pfb\[\'pkgdbdir\'\]\}/core";~m', $inc,
			"Core's database folder is its subfolder");
	}

	/** The 4.0 driver files the install copies once are at the top of root's folder, where 4.0 kept them. */
	public function testTheInstallCopies40sDriverFilesFromRootsFolder(): void
	{
		$this->assertStringContainsString("pfb_outpost_adopt_once(\$pfb['pkgdbdir'], \$pfb['outpostdir'])", self::source('pfblockerng_install.inc'));
	}

	public function testALocalFeedOfAFileCoreMovedFollowsItIntoTheSubfolder(): void
	{
		$sections = [
			self::V4 => [['aliasname' => 'Mine', 'row' => [
				['format' => 'auto', 'url' => '/var/db/pfblockerng/deny/pfB_PRI1_v4.txt', 'header' => 'Deny'],
				['format' => 'auto', 'url' => 'file:///var/db/pfblockerng/original/PRI1.orig', 'header' => 'Orig'],
				['format' => 'auto', 'url' => 'file://localhost/var/db/pfblockerng/ET/ET_v4.txt', 'header' => 'ET'],
				['format' => 'auto', 'url' => '/var/db/pfblockerng/DNSBLIP_v4.txt', 'header' => 'DNSBLIP'],
				['format' => 'auto', 'url' => '/var/db/pfblockerng/mine.txt', 'header' => 'Root'],
				['format' => 'auto', 'url' => '/var/db/pfblockerng/core/deny/pfB_PRI1_v4.txt', 'header' => 'Moved'],
				['format' => 'auto', 'url' => 'https://h.example/var/db/pfblockerng/deny/x.txt', 'header' => 'Remote'],
			]]],
			self::V6 => [['aliasname' => 'Six', 'row' => [
				['format' => 'auto', 'url' => '/var/db/pfblockerng/match/generated/pfB_Match_ET_v6.txt', 'header' => 'Match'],
			]]],
			self::DNSBL => [['aliasname' => 'Cats', 'row' => [
				['format' => 'auto', 'url' => '/var/db/pfblockerng/ut1/adult/domains', 'header' => 'UT1'],
			]]],
		];
		$lines = [];

		$result = pfb_core_db_feed_migrate($sections, static function (string $line) use (&$lines): void {
			$lines[] = $line;
		});

		$this->assertIsArray($result);
		$v4 = array_column($result[self::V4][0]['row'], 'url', 'header');
		$this->assertSame('/var/db/pfblockerng/core/deny/pfB_PRI1_v4.txt', $v4['Deny']);
		$this->assertSame('file:///var/db/pfblockerng/core/original/PRI1.orig', $v4['Orig']);
		$this->assertSame('file://localhost/var/db/pfblockerng/core/ET/ET_v4.txt', $v4['ET']);
		$this->assertSame('/var/db/pfblockerng/core/DNSBLIP_v4.txt', $v4['DNSBLIP']);
		$this->assertSame('/var/db/pfblockerng/mine.txt', $v4['Root'], "an admin's file at the top is root's, and stays");
		$this->assertSame('/var/db/pfblockerng/core/deny/pfB_PRI1_v4.txt', $v4['Moved'], 'a moved path is not moved again');
		$this->assertSame('https://h.example/var/db/pfblockerng/deny/x.txt', $v4['Remote'], 'a remote URL is no local path');
		$this->assertSame('/var/db/pfblockerng/core/match/generated/pfB_Match_ET_v6.txt', $result[self::V6][0]['row'][0]['url']);
		$this->assertSame('/var/db/pfblockerng/core/ut1/adult/domains', $result[self::DNSBL][0]['row'][0]['url']);
		$this->assertCount(6, $lines, 'each moved feed is reported');
	}

	public function testNothingToMoveWritesNothing(): void
	{
		$log = static function (string $line): void {
		};
		$this->assertNull(pfb_core_db_feed_migrate([], $log), 'a fresh install');
		$this->assertNull(pfb_core_db_feed_migrate([self::V4 => [['row' => [['url' => '/var/db/pfblockerng/core/deny/x.txt']]]]], $log),
			'a second run');
	}

	public function testTheUpgradeRunsIt(): void
	{
		$ids = array_column(pfb_migration_registry(), 'apply', 'id');
		$this->assertSame('pfb_core_db_feed_migrate', $ids['issue4450-core-db-feeds'] ?? NULL);
	}
}
