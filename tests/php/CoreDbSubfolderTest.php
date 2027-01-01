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

	/**
	 * A feed file directly in Core's folder (a DNSBL IP list, the top-1m allowlist), or in the match folder's generated/ that the
	 * reputation help names, is admissible however early the rc script is written: before Core's first start makes the folder,
	 * the real path of the database folder does not resolve yet.
	 */
	public function testCoresFolderTakesLocalFeedsBeforeItExists(): void
	{
		$dbdir = $GLOBALS['pfb']['dbdir'] ?? NULL;
		$GLOBALS['pfb']['dbdir'] = sys_get_temp_dir() . '/pfb-no-such-core-' . getmypid();
		try {
			$dirs = pfb_feed_local_dirs();
		} finally {
			$GLOBALS['pfb']['dbdir'] = $dbdir;
		}
		$this->assertContains('/var/db/pfblockerng/core/', $dirs);
		$this->assertContains('/var/db/pfblockerng/core/match/generated/', $dirs);
		$this->assertContains('/var/db/pfblockerng/', $dirs, "an admin's own file at the top stays admissible");
	}

	/** @return array<string, array{string, string}> a 4.0 local feed path, and where it is after the upgrade */
	public static function feedPaths(): array
	{
		$rows = [];
		foreach (['deny', 'permit', 'match', 'native', 'original', 'dnsbl', 'dnsblorig', 'ET', 'ut1', 'shallalist', 'other'] as $folder) {
			$rows["{$folder}/"] = ["/var/db/pfblockerng/{$folder}/list.txt", "/var/db/pfblockerng/core/{$folder}/list.txt"];
		}
		foreach (['DNSBLIP_v6.txt', 'pfbalexawhitelist.txt', 'top-1m.csv', 'masterfile', 'mastercat', 'ut1.tar.gz', 'shallalist.tar'] as $file) {
			$rows[$file] = ["file:///var/db/pfblockerng/{$file}", "file:///var/db/pfblockerng/core/{$file}"];
		}
		foreach (['mine.txt', 'blocklist.tar.gz', 'settings-4.0.xml', 'core/deny/list.txt', '../etc/hosts'] as $stays) {
			$rows["stays {$stays}"] = ["/var/db/pfblockerng/{$stays}", "/var/db/pfblockerng/{$stays}"];
		}
		return $rows;
	}

	/** Core moves every folder at the top and its own files there (pfb-core moveCoreDB()); a feed of any of them follows it. */
	#[\PHPUnit\Framework\Attributes\DataProvider('feedPaths')]
	public function testEveryFeedOfWhatCoreMovesFollowsIt(string $before, string $after): void
	{
		$log = static function (string $line): void {
		};
		$result = pfb_core_db_feed_migrate([self::V4 => [['row' => [['url' => $before]]]]], $log);
		$this->assertSame($after, $result[self::V4][0]['row'][0]['url'] ?? $before);
	}

	/**
	 * A keep-off uninstall removes root's folder, as 4.0's did: no settings snapshot outlives it. Core's subfolder goes once Core
	 * has stopped (slice 5, PfbCoreInstallRemoveTest).
	 */
	public function testTheKeepOffUninstallRemovesRootsFolder(): void
	{
		$source = self::source('pfblockerng.inc');
		$guard = "if (\$pfb['keep'] !== PfbToggle::On) {\n\t\tupdate_status(\" Removing all customizations/data...\");";
		$start = strpos($source, $guard);
		$this->assertNotFalse($start, 'the keep-off branch of the removal');
		$end = strpos($source, "\n\t}\n\telse {\n\t\tupdate_status(\" All customizations/data will be retained...\");", $start);
		$this->assertNotFalse($end, 'the keep-on branch after it');
		$keepOff = substr($source, $start, $end - $start);
		$this->assertStringContainsString("if (\$pfb_folder_made) {\n\t\tpfb_remove_nofollow(\$pfb['outpostdir']);", $source, 'the second call is for a folder the removal made');
		// not rmdir_recursive(), which stops at an entry named "0", as an apply's first work folder is (issue #5087)
		foreach (["pfb_remove_nofollow(\$pfb['outpostdir']);", "pfb_remove_all_but(\$pfb['pkgdbdir'], \$pfb['dbdir']);", "pfb_remove_all_but(\$pfb['logdir'], \$pfb['corelogdir']);"] as $call) {
			$this->assertSame(1, substr_count($keepOff, $call), "{$call} in the keep-off branch");
			// but for the outpost folder, which the removal also deletes when it had to make it for the lock (issue #6747)
			$this->assertSame(str_contains($call, 'outpostdir') ? 2 : 1, substr_count($source, $call), "{$call} nowhere else");
		}
	}
}
