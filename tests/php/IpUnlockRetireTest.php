<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Review of #4702: the IP unlocks a release before issue #1508 kept in /tmp/ip_unlock took the address out of the live table
 * alone, and its next Update put every one back. Core does not know them, so the upgrade blocks each address again where its
 * table's alias file still holds it, and removes the file.
 */
#[CoversFunction('pfb_ip_unlock_retire')]
#[CoversFunction('pfb_dnsbl_unlock_retire')]
#[CoversFunction('pfb_ip_unlock_reblock_retire')]
#[CoversFunction('pfb_ip_unlock_upgrade_retire')]
final class IpUnlockRetireTest extends TestCase
{
	/** What the error log says of an unlock that was neither put back nor kept. */
	private const NOT_KEPT = 'were not kept for the next install';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedLogs = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_ip_unlock_retire_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir("{$this->tmp}/alias", 0777, TRUE);
		mkdir("{$this->tmp}/db", 0700);
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\necho '1/1 addresses added.'\n");
		chmod("{$this->tmp}/pfctl", 0755);
		foreach (['log', 'errlog'] as $key) {
			$this->savedLogs[$key] = $GLOBALS['pfb'][$key] ?? NULL;
			$GLOBALS['pfb'][$key] = "{$this->tmp}/{$key}.txt";
		}
	}

	protected function tearDown(): void
	{
		pfb_feed_pass_release();
		foreach ($this->savedLogs as $key => $value) {
			$GLOBALS['pfb'][$key] = $value;
		}
		foreach (glob("{$this->tmp}/*", GLOB_ONLYDIR) ?: [] as $dir) {
			@chmod($dir, 0700);
		}
		rmdir_recursive($this->tmp);
	}

	/** What the run wrote to the package's error log. */
	private function errorLog(): string
	{
		return is_file("{$this->tmp}/errlog.txt") ? (string) file_get_contents("{$this->tmp}/errlog.txt") : '';
	}

	/** A pfctl that fails every put-back into a table named in $bad and records each call. */
	private function pfctlFailing(string ...$bad): void
	{
		$cases = implode('|', array_map(static fn (string $t): string => "*{$t}*", $bad));
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\n"
			. "case \"\$*\" in {$cases}) echo 'pfctl: Table does not exist.'; exit 1;; esac\necho '1/1 addresses added.'\n");
	}

	/**
	 * The live table $table after the pfctl calls made, from $start: each add and delete replayed in order.
	 *
	 * @param  list<string> $start
	 * @return list<string>
	 */
	private function liveAfter(string $table, array $start): array
	{
		$live = $start;
		foreach (file("{$this->tmp}/calls.log", FILE_IGNORE_NEW_LINES) ?: [] as $call) {
			[, $t, , $op, $entry] = explode(' ', $call);
			if ($t !== $table) {
				continue;
			}
			$live = $op === 'add' ? [...$live, $entry] : array_values(array_diff($live, [$entry]));
		}
		sort($live);
		return array_values(array_unique($live));
	}

	public function testEachOldUnlockIsBlockedAgainWhereItsAliasFileHoldsItAndTheFileGoes(): void
	{
		// review round 2 of #4702: the old punch replaced each containing entry by the rest of it in the live table alone, so
		// the live table is put back entry for entry, as the alias file holds it. The alias file is the body the Outpost's
		// cursor records, so a feed that later drops the /24 sends `-T delete 203.0.113.0/24`, which must leave none of it
		// blocked.
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v6.txt", "2001:db8::/64\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n198.51.100.9,pfB_Deny_v4\n2001:db8::7,pfB_Deny_v6\n"
			. "192.0.2.1,pfB_Gone_v4\n192.0.2.2,x; rm -rf /\n");
		$v4 = pfb_live_punch_plan('203.0.113.5', ['203.0.113.0/24'])['add'];
		$v6 = pfb_live_punch_plan('2001:db8::7', ['2001:db8::/64'])['add'];

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertSame(['203.0.113.0/24'], $this->liveAfter('pfB_Deny_v4', $v4), 'the v4 table is not what its alias file holds');
		$this->assertSame(['2001:db8::/64'], $this->liveAfter('pfB_Deny_v6', $v6), 'the v6 table is not what its alias file holds');
		$this->assertDoesNotMatchRegularExpression('/pfB_Gone_v4|rm -rf/', (string) file_get_contents("{$this->tmp}/calls.log"));
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
		$this->assertSame('', $this->errorLog(), 'a retire with nothing left over logged an error');
	}

	public function testAnOldUnlockWhoseTableCannotBePutBackStaysForTheNextTry(): void
	{
		// Codex review of #4702: a failed put-back must not lose the record. Core never learns of these unlocks, and the alias
		// file still matches the Outpost's cursor, so no later Update replaces the table: the record is the only trace left.
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\n"
			. "case \"\$*\" in *pfB_Bad_v4*) echo 'pfctl: Table does not exist.'; exit 1;; esac\necho '1/1 addresses added.'\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Bad_v4.txt", "198.51.100.0/24\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n198.51.100.9,pfB_Bad_v4\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertFileExists("{$this->tmp}/db/ip_unlock.pending", 'the unlock whose put-back failed was dropped');
		$this->assertSame(['198.51.100.9,pfB_Bad_v4'], file("{$this->tmp}/db/ip_unlock.pending", FILE_IGNORE_NEW_LINES),
			'only the unlock whose put-back failed stays');
		// It stays in the package's own folder, never written back by name into the shared temp folder
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
		$this->assertSame('0600', substr(sprintf('%o', fileperms("{$this->tmp}/db/ip_unlock.pending")), -4));
		$this->assertStringNotContainsString(self::NOT_KEPT, $this->errorLog(), 'a kept unlock logged that it was not kept');

		// The next try reads it from there: once the table can be put back, nothing is left
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\necho '1/1 addresses added.'\n");
		unlink("{$this->tmp}/calls.log");
		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");
		$this->assertStringContainsString('pfB_Bad_v4', (string) file_get_contents("{$this->tmp}/calls.log"), 'the kept unlock was tried again');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.pending");
	}

	/** A store at the old name that is not root's own single file: the file it names holds a row the retire would act on. */
	public static function unexpectedStores(): array
	{
		return [
			'a link to another file' => ['symlink'],
			'a second name of another file' => ['link'],
			'a file not owned by root' => ['foreign'],
			'a folder' => ['folder'],
			'a link to a folder' => ['dirlink'],
			'a pipe' => ['fifo'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('unexpectedStores')]
	public function testAStoreThatIsNotRootsOwnFileIsNeitherReadNorWrittenThrough(string $kind): void
	{
		// Every put-back fails, so a store that is read would be written back
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\nexit 1\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		$target = "{$this->tmp}/target";
		file_put_contents($target, "203.0.113.5,pfB_Deny_v4\n");
		$path = "{$this->tmp}/ip_unlock";
		$root = posix_geteuid();
		match ($kind) {
			'symlink' => symlink($target, $path),
			'link' => link($target, $path),
			'foreign' => copy($target, $path) && ($root = posix_geteuid() + 1),
			'folder' => mkdir($path),
			'dirlink' => symlink($this->tmp . '/alias', $path),
			'fifo' => posix_mkfifo($path, 0600),
		};
		// A writer that opens the pipe without creating it (read-write, so it never waits for a reader), holds a row in it, says
		// so, and keeps it open until the test closes its input
		$writer = NULL;
		if ($kind === 'fifo') {
			$writer = proc_open([PHP_BINARY, '-r', '$f = fopen($argv[1], "r+"); fwrite($f, $argv[2]); echo "ready\n"; fgets(STDIN);',
				$path, "203.0.113.5,pfB_Deny_v4\n"], [0 => ['pipe', 'r'], 1 => ['pipe', 'w']], $pipes);
			$this->assertIsResource($writer);
			$this->assertSame("ready\n", fgets($pipes[1]), 'the writer did not open the pipe');
		}

		try {
			pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $path, "{$this->tmp}/db/ip_unlock.pending", $root);
		} finally {
			if ($writer !== NULL) {
				fclose($pipes[0]);
				fclose($pipes[1]);
				proc_close($writer);
			}
		}

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log", 'the unexpected store was read');
		$this->assertSame("203.0.113.5,pfB_Deny_v4\n", file_get_contents($target), 'the file behind the store was changed');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.pending", 'a row of the unexpected store was kept');
		if ($kind !== 'folder') {
			$this->assertFalse(is_link($path) || file_exists($path), 'the unexpected name is left for the next install');
		}
		$this->assertDirectoryExists("{$this->tmp}/alias", 'the folder a link at the store names was removed');
	}

	/** Where the package's folder cannot take the unlock that failed: the old store is the only copy left. */
	public static function unwritableKeeps(): array
	{
		return [
			'a folder no one can write to' => ['readonly'],
			'a folder at the store name' => ['folder'],
			'a link at the package folder' => ['linkdir'],
			'a package folder others can write to' => ['writable'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('unwritableKeeps')]
	public function testAnUnlockThatCannotBeKeptLeavesTheOldStoreAsItWas(string $kind): void
	{
		// Round 2 of the review: the old store went before the new one was written, so a failed write lost the only record
		if ($kind === 'readonly' && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes through mode 0555');
		}
		$this->pfctlFailing('pfB_Bad_v4');
		file_put_contents("{$this->tmp}/alias/pfB_Bad_v4.txt", "198.51.100.0/24\n");
		$old = "198.51.100.9,pfB_Bad_v4\n";
		file_put_contents("{$this->tmp}/ip_unlock", $old);
		$db = "{$this->tmp}/db";
		match ($kind) {
			'readonly' => chmod($db, 0555),
			'folder' => mkdir("{$db}/ip_unlock.pending"),
			'linkdir' => rmdir($db) && mkdir("{$this->tmp}/elsewhere") && symlink("{$this->tmp}/elsewhere", $db),
			'writable' => chmod($db, 0777),
		};
		$path = "{$this->tmp}/ip_unlock";

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $path, "{$db}/ip_unlock.pending");

		$this->assertSame($old, @file_get_contents($path), 'the old store went although the unlock was not kept anywhere else');
		$this->assertSame([], glob("{$db}/.ip_unlock.*") ?: [], 'a half-written store was left in the package folder');
		$this->assertFalse(is_file("{$db}/ip_unlock.pending"), 'the unlock was kept in a folder others can change');
		$this->assertSame([], glob("{$this->tmp}/elsewhere/*") ?: [], 'the store was written through a link');
		$this->assertMatchesRegularExpression('/' . self::NOT_KEPT . '.*198\.51\.100\.9,pfB_Bad_v4/', $this->errorLog(),
			'the unlock that was not kept was not logged');
	}

	public function testAMissingPackageFolderIsMadeToKeepTheUnlock(): void
	{
		$this->pfctlFailing('pfB_Bad_v4');
		file_put_contents("{$this->tmp}/alias/pfB_Bad_v4.txt", "198.51.100.0/24\n");
		file_put_contents("{$this->tmp}/ip_unlock", "198.51.100.9,pfB_Bad_v4\n");
		rmdir("{$this->tmp}/db");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertSame(['198.51.100.9,pfB_Bad_v4'], file("{$this->tmp}/db/ip_unlock.pending", FILE_IGNORE_NEW_LINES));
		$this->assertSame(0, fileperms("{$this->tmp}/db") & 0022, 'the folder made for it is writable by others');
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
	}

	public function testEveryUnlockNotPutBackIsKeptOnItsOwnLineOnce(): void
	{
		$this->pfctlFailing('pfB_A_v4', 'pfB_B_v4');
		file_put_contents("{$this->tmp}/alias/pfB_A_v4.txt", "198.51.100.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_B_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/ip_unlock", "198.51.100.9,pfB_A_v4\n203.0.113.5,pfB_B_v4\n");
		// the same unlock in both stores (a crash between the keep and the removal) is one unlock
		file_put_contents("{$this->tmp}/db/ip_unlock.pending", "198.51.100.9,pfB_A_v4\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertSame(['198.51.100.9,pfB_A_v4', '203.0.113.5,pfB_B_v4'],
			file("{$this->tmp}/db/ip_unlock.pending", FILE_IGNORE_NEW_LINES));
		$this->assertSame(1, substr_count((string) file_get_contents("{$this->tmp}/calls.log"), 'pfB_A_v4 -T add'),
			'an unlock in both stores was put back twice');
	}

	public function testAKeptStoreIsReadOnlyWhenItIsTheCallersOwn(): void
	{
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/db/ip_unlock.pending", "203.0.113.5,pfB_Deny_v4\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending",
			posix_geteuid() + 1);

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log", 'a kept store not owned by root was read');
	}

	/** Rows no release wrote: each names something other than one address in one of our tables with an alias file. */
	public static function rowsNotOurs(): array
	{
		return [
			'no table' => ['203.0.113.5'],
			'not an address' => ['203.0.113.5/32,pfB_Deny_v4'],
			'not one of our tables' => ['203.0.113.5,Deny_v4'],
			'a table name with a path in it' => ['203.0.113.5,pfB_Deny_v4/../Deny_v4'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('rowsNotOurs')]
	public function testARowThatIsNotOursIsSkipped(string $row): void
	{
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/ip_unlock", "{$row}\n");

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log", 'a row that is not ours reached pfctl');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.pending");
	}

	public function testNoFileChangesNothing(): void
	{
		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock.pending");

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log");
	}

	public function testTheInstallLeavesThePutBackToTheFeedPassLockHolder(): void
	{
		// pfblockerng_install.inc cannot be run off the appliance, so its source is read: the put-back of the old IP unlocks and
		// of the re-block marker runs only through pfb_ip_unlock_upgrade_retire(), which checks the feed-pass lock first
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$hold = strpos($source, 'pfb_install_feed_pass_hold()');
		$retire = strpos($source, 'pfb_ip_unlock_upgrade_retire();');
		$this->assertNotFalse($hold, 'the install no longer takes the feed-pass lock');
		$this->assertNotFalse($retire, 'the install does not hand the old unlocks to pfb_ip_unlock_upgrade_retire()');
		$this->assertGreaterThan($hold, $retire, 'the put-back runs before the install asks for the feed-pass lock');
		$this->assertStringNotContainsString('pfb_ip_unlock_retire(', $source, 'the install puts old unlocks back without the lock check');
		$this->assertStringNotContainsString('pfb_ip_unlock_reblock_retire(', $source, 'the install puts tables back without the lock check');
		$this->assertStringContainsString("pfb_dnsbl_unlock_retire(\$pfb['pkgdbdir']);", $source);
		$this->assertSame('/tmp/ip_unlock', $GLOBALS['pfb']['ip_unlock_tmp'] ?? NULL, 'the old IP unlock store in /tmp is not the one read');
	}

	/** $GLOBALS['pfb'] paths the upgrade retire reads, pointed at this test's folder (put back in tearDown()). */
	private function sandboxPaths(): void
	{
		$paths = ['pfctl' => "{$this->tmp}/pfctl", 'aliasdir' => "{$this->tmp}/alias", 'pkgdbdir' => "{$this->tmp}/db",
			'ip_unlock_tmp' => "{$this->tmp}/ip_unlock", 'outpostdir' => "{$this->tmp}/outpost"];
		@mkdir("{$this->tmp}/outpost", 0700);
		foreach ($paths as $key => $path) {
			$this->savedLogs[$key] = $GLOBALS['pfb'][$key] ?? NULL;
			$GLOBALS['pfb'][$key] = $path;
		}
	}

	/** An old unlock in /tmp, one in the database folder and a re-block marker, over two loaded tables. */
	private function upgradeLeftovers(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4', 'pfB_Deny_v6']);
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n");
		file_put_contents("{$this->tmp}/db/ip_unlock", "2001:db8::7,pfB_Deny_v6\n");
		file_put_contents("{$this->tmp}/db/ip_unlock.reblock", "\n");
	}

	/**
	 * Review of #4994: holding the feed-pass lock (the install that took it, or an Update's apply), the upgrade retire puts back
	 * the old unlocks and every loaded table of the re-block marker, and both stores and the marker go.
	 */
	public function testUnderTheFeedPassLockTheUpgradeRetirePutsBackAndClearsTheLeftovers(): void
	{
		$this->sandboxPaths();
		$this->upgradeLeftovers();
		$this->assertTrue(pfb_feed_pass_acquire(), 'the test could not take the feed-pass lock');

		$this->assertTrue(pfb_ip_unlock_upgrade_retire(), 'the retire did not run under the lock');

		$this->assertSame([
			"-t pfB_Deny_v4 -T replace -f {$this->tmp}/alias/pfB_Deny_v4.txt",
			"-t pfB_Deny_v6 -T replace -f {$this->tmp}/alias/pfB_Deny_v6.txt",
		], $this->replaces(), 'the re-block marker\'s tables were not put back');
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock", 'the old store in /tmp was left');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock", 'the old store in the database folder was left');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.reblock", 'the re-block marker was left');
		$this->assertSame('', $this->errorLog());
	}

	/**
	 * Review of #4994: an install that did not get the feed-pass lock (a feed pass still runs) changes no table: a feed pass may be
	 * writing the same tables and alias files. The stores and the marker stay as they were for the next Update's apply, and one
	 * line says so.
	 */
	public function testWithoutTheFeedPassLockTheUpgradeRetireChangesNothingAndSaysItIsDeferred(): void
	{
		$this->sandboxPaths();
		$this->upgradeLeftovers();
		pfb_feed_pass_release();

		$this->assertFalse(pfb_ip_unlock_upgrade_retire(), 'the retire ran without the lock');

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log", 'pfctl ran without the feed-pass lock');
		$this->assertSame("203.0.113.5,pfB_Deny_v4\n", file_get_contents("{$this->tmp}/ip_unlock"));
		$this->assertSame("2001:db8::7,pfB_Deny_v6\n", file_get_contents("{$this->tmp}/db/ip_unlock"));
		$this->assertSame("\n", file_get_contents("{$this->tmp}/db/ip_unlock.reblock"), 'the re-block marker was changed');
		$log = is_file("{$this->tmp}/log.txt") ? (string) file_get_contents("{$this->tmp}/log.txt") : '';
		$this->assertSame(1, substr_count($log, 'deferred to the next Update'), "the deferral is not logged once: {$log}");
	}

	public function testAStoreInThePackagesDatabaseFolderIsReadAsWellAndGoes(): void
	{
		// A 4.0 release keeps its IP unlock store in the package's database folder, not in /tmp: an address unlocked there
		// before the upgrade is blocked again the same way, and that store goes as well
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v6.txt", "2001:db8::/64\n");
		file_put_contents("{$this->tmp}/ip_unlock", "203.0.113.5,pfB_Deny_v4\n");
		file_put_contents("{$this->tmp}/db/ip_unlock", "2001:db8::7,pfB_Deny_v6\n");
		$v4 = pfb_live_punch_plan('203.0.113.5', ['203.0.113.0/24'])['add'];
		$v6 = pfb_live_punch_plan('2001:db8::7', ['2001:db8::/64'])['add'];

		pfb_ip_unlock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", ["{$this->tmp}/ip_unlock", "{$this->tmp}/db/ip_unlock"],
			"{$this->tmp}/db/ip_unlock.pending");

		$this->assertSame(['203.0.113.0/24'], $this->liveAfter('pfB_Deny_v4', $v4), 'the v4 table is not what its alias file holds');
		$this->assertSame(['2001:db8::/64'], $this->liveAfter('pfB_Deny_v6', $v6), 'the unlock in the database folder was not blocked again');
		$this->assertFileDoesNotExist("{$this->tmp}/ip_unlock");
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock", 'the store in the database folder was left');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.pending");
		$this->assertSame('', $this->errorLog(), 'a retire with nothing left over logged an error');
	}

	/** The DNSBL unlock files a 4.0 release keeps in the package's database folder: Core holds the DNSBL unlocks now. */
	public static function dnsblStores(): array
	{
		return [
			'the DNSBL unlock store' => ['dnsbl_unlock'],
			'its data file' => ['dnsbl_unlock.data'],
			'its re-block marker' => ['dnsbl_unlock.reblock'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('dnsblStores')]
	public function testAnEarlierReleasesDnsblUnlockFileInTheDatabaseFolderGoes(string $name): void
	{
		file_put_contents("{$this->tmp}/db/{$name}", "unlocked.example,DNSBL\n");
		file_put_contents("{$this->tmp}/db/ip_unlock.pending", "198.51.100.9,pfB_Bad_v4\n");

		pfb_dnsbl_unlock_retire("{$this->tmp}/db");

		$this->assertFileDoesNotExist("{$this->tmp}/db/{$name}", "{$name} was left in the database folder");
		$this->assertFileExists("{$this->tmp}/db/ip_unlock.pending", 'a file that is not a DNSBL unlock store was removed');
	}

	/**
	 * A pfctl that lists $live as the loaded tables, records each call, and fails every replace of a table named in $bad.
	 */
	private function pfctlTables(array $live, string ...$bad): void
	{
		$list = implode('\n', $live);
		$cases = $bad === [] ? '' : 'case "$*" in ' . implode('|', array_map(static fn (string $t): string => "*'-t {$t} -T replace'*", $bad))
			. ") echo 'pfctl: Table does not exist.'; exit 1;; esac\n";
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\n"
			. "if [ \"\$*\" = '-s Tables' ]; then printf '{$list}\\n'; exit 0; fi\n{$cases}echo '1 addresses added.'\n");
	}

	/** The replace calls the run made, in order. @return list<string> */
	private function replaces(): array
	{
		$calls = is_file("{$this->tmp}/calls.log") ? file("{$this->tmp}/calls.log", FILE_IGNORE_NEW_LINES) : [];
		return array_values(array_filter($calls ?: [], static fn (string $c): bool => str_contains($c, '-T replace')));
	}

	/** Alias files of two loaded tables, one not loaded, and one that is not ours. */
	private function aliasFiles(): void
	{
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "203.0.113.0/24\n");
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v6.txt", "2001:db8::/64\n");
		file_put_contents("{$this->tmp}/alias/pfB_Idle_v4.txt", "192.0.2.0/24\n");
		file_put_contents("{$this->tmp}/alias/Deny_v4.txt", "198.51.100.0/24\n");
	}

	public function testAReblockMarkerOfRootsPutsBackEveryLoadedTableFromItsAliasFileAndGoes(): void
	{
		// A 4.0 release leaves "ip_unlock.reblock" when it could not trust an old store: some unknown addresses may be out of
		// any of its tables, so each loaded table with an alias file gets the alias file back whole
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4', 'pfB_Deny_v6', 'Deny_v4']);
		file_put_contents("{$this->tmp}/db/ip_unlock.reblock", "\n");

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/db/ip_unlock.reblock");

		$this->assertSame([
			"-t pfB_Deny_v4 -T replace -f {$this->tmp}/alias/pfB_Deny_v4.txt",
			"-t pfB_Deny_v6 -T replace -f {$this->tmp}/alias/pfB_Deny_v6.txt",
		], $this->replaces(), 'each loaded table with an alias file gets one replace, and no other table any');
		$this->assertFileDoesNotExist("{$this->tmp}/db/ip_unlock.reblock", 'the marker stayed after every table was put back');
		$this->assertSame('', $this->errorLog(), 'a put-back with nothing left over logged an error');
	}

	public function testAFailedPutBackKeepsTheMarkerAndLogsTheTable(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4', 'pfB_Deny_v6'], 'pfB_Deny_v4');
		file_put_contents("{$this->tmp}/db/ip_unlock.reblock", "\n");

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/db/ip_unlock.reblock");

		$this->assertCount(2, $this->replaces(), 'a failed table stopped the put-back of the others');
		$this->assertFileExists("{$this->tmp}/db/ip_unlock.reblock", 'the marker went although a table was not put back');
		$this->assertMatchesRegularExpression('/not put back.*pfB_Deny_v4/', $this->errorLog(), 'the table that failed was not logged');
		$this->assertStringNotContainsString('pfB_Deny_v6', $this->errorLog());
	}

	/** A marker that is not root's own regular file: its content is not read either way, so the put-back runs all the same. */
	public static function otherMarkers(): array
	{
		return [
			'a link to another file' => ['symlink'],
			'a file not owned by root' => ['foreign'],
			'a link that names nothing' => ['dangling'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('otherMarkers')]
	public function testAMarkerThatIsNotRootsOwnFileIsRemovedAndThePutBackStillRuns(string $kind): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4']);
		$target = "{$this->tmp}/target";
		file_put_contents($target, "keep\n");
		$marker = "{$this->tmp}/db/ip_unlock.reblock";
		$root = posix_geteuid();
		match ($kind) {
			'symlink' => symlink($target, $marker),
			'foreign' => copy($target, $marker) && ($root = posix_geteuid() + 1),
			'dangling' => symlink("{$this->tmp}/missing", $marker),
		};

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $marker, $root);

		$this->assertSame(["-t pfB_Deny_v4 -T replace -f {$this->tmp}/alias/pfB_Deny_v4.txt"], $this->replaces(),
			'the put-back did not run for a marker that is not root\'s own file');
		$this->assertFalse(is_link($marker) || file_exists($marker), 'the marker name is left');
		$this->assertSame("keep\n", file_get_contents($target), 'the file a link at the marker names was changed');
	}

	public function testNoMarkerPutsBackNothing(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4']);

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/db/ip_unlock.reblock");

		$this->assertFileDoesNotExist("{$this->tmp}/calls.log", 'pfctl ran with no marker');
		$this->assertSame('', $this->errorLog());
	}

	public function testATableListThatFailsKeepsTheMarkerAndLogsIt(): void
	{
		// Without the list no table is put back, so the marker is all that is left of the re-block
		$this->aliasFiles();
		file_put_contents("{$this->tmp}/pfctl", "#!/bin/sh\necho \"\$*\" >> {$this->tmp}/calls.log\n"
			. "if [ \"\$*\" = '-s Tables' ]; then echo 'pfctl: /dev/pf: Permission denied' >&2; exit 1; fi\necho '1 addresses added.'\n");
		file_put_contents("{$this->tmp}/db/ip_unlock.reblock", "\n");

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", "{$this->tmp}/db/ip_unlock.reblock");

		$this->assertSame([], $this->replaces());
		$this->assertFileExists("{$this->tmp}/db/ip_unlock.reblock", 'the marker went although no table was put back');
		$this->assertStringContainsString('the loaded tables could not be listed', $this->errorLog());
	}

	public function testAMarkerThatIsNotRootsOwnFileIsWrittenAgainWhenAPutBackFails(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4'], 'pfB_Deny_v4');
		$target = "{$this->tmp}/target";
		file_put_contents($target, "keep\n");
		$marker = "{$this->tmp}/db/ip_unlock.reblock";
		symlink($target, $marker);

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $marker);

		$this->assertTrue(is_file($marker) && !is_link($marker), 'the marker was not written again as root\'s own file');
		$this->assertSame("keep\n", file_get_contents($target), 'the marker was written through the link');
		$this->assertMatchesRegularExpression('/not put back.*pfB_Deny_v4/', $this->errorLog());
		$this->assertStringNotContainsString('could not be written again', $this->errorLog());
	}

	/**
	 * Review of #4994: a marker that is a link, whose put-back fails in a package folder others can write to (so it cannot be
	 * written again as root's own file), stays as it was: the next run still finds it and tries again. The link is never followed.
	 */
	public function testALinkMarkerThatCannotBeWrittenAgainStaysForTheNextTry(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4'], 'pfB_Deny_v4');
		$target = "{$this->tmp}/target";
		file_put_contents($target, "keep\n");
		$marker = "{$this->tmp}/db/ip_unlock.reblock";
		symlink($target, $marker);
		chmod("{$this->tmp}/db", 0770);

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $marker);

		$this->assertTrue(is_link($marker), 'the marker is gone although its tables were not put back');
		$this->assertSame($target, readlink($marker));
		$this->assertSame("keep\n", file_get_contents($target), 'the marker was written through the link');
		$this->assertMatchesRegularExpression('/re-block marker could not be written again.*ip_unlock\.reblock/', $this->errorLog());
	}

	/** Review of #4994: the same for a marker not owned by root: it stays, unread and unchanged, for the next try. */
	public function testAMarkerNotOwnedByRootThatCannotBeWrittenAgainStays(): void
	{
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4'], 'pfB_Deny_v4');
		$marker = "{$this->tmp}/db/ip_unlock.reblock";
		file_put_contents($marker, "other\n");

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $marker, posix_geteuid() + 1);

		$this->assertSame("other\n", @file_get_contents($marker), 'the marker is gone or changed although its tables were not put back');
	}

	public function testAMarkerThatCannotBeWrittenAgainIsLogged(): void
	{
		// The package folder is not the given owner's, so the marker cannot be written again: the log is all that is left
		$this->aliasFiles();
		$this->pfctlTables(['pfB_Deny_v4'], 'pfB_Deny_v4');
		$marker = "{$this->tmp}/db/ip_unlock.reblock";
		file_put_contents($marker, "\n");

		pfb_ip_unlock_reblock_retire("{$this->tmp}/pfctl", "{$this->tmp}/alias", $marker, posix_geteuid() + 1);

		$this->assertMatchesRegularExpression('/re-block marker could not be written again.*ip_unlock\.reblock/', $this->errorLog(),
			'a marker that was not written again was not logged');
	}
}
