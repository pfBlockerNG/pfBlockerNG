<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The member-list record survives a RAM-disk reboot.
 *
 * On a RAM-disk /var the boot restores the alias files and the due ledger from the aliastables archive, but not the
 * member files. The record of the last applied pass (its member lists and the members that had a member file) is what
 * tells the first pass after the boot that a member's file is missing rather than never there. It is archived with the
 * alias files, as the due ledger is. The pass archives once, after it writes the record; a pass that does not write it
 * (a save pass, a filter reload that did not launch, a failed write) leaves the archive as it is, so the archive never
 * holds alias files newer than its record.
 *
 * The reboot is simulated: the archive is written by the shipped pfb_compress helper, the database and list folders
 * are wiped, and the archive is restored by the shipped pfb_archive_extract helper, as the boot's earlyshellcmd does.
 */
final class AliasMembersRamDiskArchiveTest extends TestCase
{
	private const ALIAS = 'pfB_Boot_v4';

	private static string $region = '';
	private static string $src = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private bool $hadConfig = FALSE;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		self::$src = $src;
		$start = strpos($src, "\t\t\t\t\t\$pfbupdate\t= FALSE;\n");
		$end = strpos($src, "// Define firewall rule settings", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		// The region ends inside the open else of the empty-alias check, after the alias registration; close it.
		self::$region = substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_member_boot_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'save', 'weblocal', 'aliasarchive', 'script', 'dnsbl_file', 'log', 'errlog', 'logdir'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['save']);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		// The table holds entries, so it is not empty: only the member-list check can rebuild it.
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\necho '   192.0.2.1'\necho '   192.0.2.2'\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['dbdir'] = "{$this->tmp}/db";
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
		$GLOBALS['pfb']['supp_update'] = FALSE;
		$GLOBALS['pfb']['dup'] = PfbToggle::Off;
		$GLOBALS['pfb']['weblocal'] = '/pfblockerng/pfblockerng.php';
		$this->assertTrue(mkdir("{$this->tmp}/etc"));
		$GLOBALS['pfb']['aliasarchive'] = "{$this->tmp}/etc/aliastables.tar";
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->tmp}/db/pfb_dnsbl";
		$GLOBALS['pfb']['script'] = "{$this->tmp}/script.sh";
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfb.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/pfb.err";
		$GLOBALS['pfb']['logdir'] = $this->tmp;
		$script = "#!/bin/sh\nPFB_SOURCED=1\n. " . escapeshellarg(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.sh') . "\n"
			. 'pathtar=' . escapeshellarg(pfb_test_tar()) . "\n"
			. "case \"\$1\" in\npfb_compress) shift; pfb_archive_compress \"\$@\" ;;\npfb_extract) shift; pfb_archive_extract \"\$@\" ;;\n*) exit 2 ;;\nesac\n";
		$this->assertNotFalse(file_put_contents($GLOBALS['pfb']['script'], $script));
		$this->assertTrue(chmod($GLOBALS['pfb']['script'], 0755));
		$GLOBALS['config'] = [];
		config_set_path('system/use_mfs_tmpvar', '');

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
		file_put_contents("{$this->tmp}/deny/Boot_custom_v4.txt", "192.0.2.9\n");
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		rmdir_recursive($this->tmp);
	}

	/** @param list<string> $had the members that had a member file in the last applied pass */
	private function recordFiles(array $had): void
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json";
		$record = json_decode((string) @file_get_contents($path), TRUE);
		$record = is_array($record) ? $record : [];
		$record['member_files'][self::ALIAS] = $had;
		$this->assertNotFalse(file_put_contents($path, json_encode($record) . "\n"));
	}

	/**
	 * Run the region for one Deny group.
	 *
	 * @param list<array{string, string}> $rows [header, state] per configured row
	 * @return array{lists: list<string>, prev: array<string, list<string>>, now: array<string, string>, mirror: string|false, registered: list<string>, held: list<string>, files: array<string, list<string>>}
	 */
	private function runRegion(?string $lastMembers, array $rows, string $custom, ?string $mirror, bool $crossList = FALSE, bool $feedChanged = FALSE, ?array $had = NULL): array
	{
		if ($lastMembers !== NULL) {
			$this->assertTrue(pfb_alias_members_settle([self::ALIAS => $lastMembers], TRUE));
		}
		if ($had !== NULL) {
			$this->recordFiles($had);
		}
		if ($mirror !== NULL) {
			file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);
		}

		$list = ['aliasname' => 'Boot', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
		foreach ($rows as [$header, $state]) {
			$list['row'][] = ['header' => $header, 'url' => "/var/db/pfblockerng/{$header}.txt", 'state' => $state];
		}

		$run = static function (array $list, string $folder) use ($crossList, $feedChanged): array {
			global $pfb;
			$vtype = '_v4';
			$alias = self::ALIAS;
			$pfbfolder = $folder;
			$pfbadv = TRUE;
			$pfb_cross_list = $crossList;
			$final_alias_old = $feedChanged ? [self::ALIAS] : [];
			$pfbdescr = 'Deny';
			$new_aliases_list = [];
			$new_aliases = [];
			$pfbrunonce = TRUE;
			$pfb_recompute_ran_v4 = FALSE;
			$pfb_recompute_ran_v6 = FALSE;
			$pfb_alias_prev_sets = [];
			$pfb_alias_lists = [];
			$pfb_alias_members_now = [];
			$pfb_alias_members_held = [];
			$pfb_alias_member_files_now = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_prev_sets, $pfb_alias_members_now, $new_aliases_list, $pfb_alias_members_held, $pfb_alias_member_files_now];
		};
		[$lists, $prev, $now, $registered, $held, $files] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'prev'   => $prev,
			'now'    => $now,
			'mirror'     => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'registered' => $registered,
			'held'       => $held,
			'files'      => $files,
		];
	}

	private function archive(): string
	{
		return "{$GLOBALS['pfb']['aliasarchive']}.zst";
	}

	/** @return list<string> member basenames of the archive */
	private function members(): array
	{
		$listing = (string) shell_exec(escapeshellarg(pfb_test_tar()) . ' -tf ' . escapeshellarg($this->archive()) . ' 2>/dev/null');
		return array_map('basename', array_values(array_filter(array_map('trim', explode("\n", $listing)), static fn (string $l): bool => $l !== '')));
	}

	private function recordPath(): string
	{
		return "{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json";
	}

	/** The boot: /var is empty again, then the earlyshellcmd restores the archive. */
	private function reboot(): void
	{
		foreach (['deny', 'aliases', 'db'] as $d) {
			rmdir_recursive("{$this->tmp}/{$d}");
			$this->assertTrue(mkdir("{$this->tmp}/{$d}"));
		}
		exec(escapeshellarg($GLOBALS['pfb']['script']) . ' pfb_extract ' . escapeshellarg($GLOBALS['pfb']['aliasarchive']) . ' 2>&1', $out, $rc);
		$this->assertSame(0, $rc, implode("\n", $out));
	}

	public function testTheArchiveHoldsTheRecord(): void
	{
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', "192.0.2.1\n");
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));

		pfb_aliastables('update');

		$this->assertContains('pfb_alias_members.json', $this->members());
		$this->assertContains(self::ALIAS . '.txt', $this->members());
	}

	/** The content of one archived file, '' when the archive or the file is absent. */
	private function archived(string $path): string
	{
		$tar = escapeshellarg(pfb_test_tar()) . ' -PxOf ' . escapeshellarg($this->archive()) . ' ';
		$out = (string) shell_exec($tar . escapeshellarg($path) . ' 2>/dev/null');
		return $out !== '' ? $out : (string) shell_exec($tar . escapeshellarg(ltrim($path, '/')) . ' 2>/dev/null');
	}

	private function aliasPath(): string
	{
		return "{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt';
	}

	/** An earlier applied pass wrote the record and archived it with its alias file. */
	private function earlierPair(): string
	{
		file_put_contents($this->aliasPath(), "192.0.2.1\n");
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));
		$this->assertTrue(touch($this->recordPath(), time() - 600));
		pfb_aliastables('update');
		$this->assertSame("192.0.2.1\n", $this->archived($this->aliasPath()));
		return (string) file_get_contents($this->recordPath());
	}

	public function testARewrittenRecordIsArchivedWithItsAliasFiles(): void
	{
		$before = $this->earlierPair();
		$since = time();
		file_put_contents($this->aliasPath(), "192.0.2.1\n192.0.2.2\n");
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], TRUE, [self::ALIAS => ['feeda_v4', 'feedb_v4']]));

		$this->assertTrue(pfb_alias_members_archive(FALSE, $before, $since));

		$this->assertSame(file_get_contents($this->recordPath()), $this->archived($this->recordPath()), 'the archive holds the record just written');
		$this->assertSame("192.0.2.1\n192.0.2.2\n", $this->archived($this->aliasPath()), 'with the alias files of the same pass');
	}

	/** An applied pass that changed an alias file archives it, with the record it just wrote, even when the record reads the same. */
	public function testAnAliasChangeIsArchivedWithTheRecordJustWritten(): void
	{
		$before = $this->earlierPair();
		$since = time();
		file_put_contents($this->aliasPath(), "192.0.2.9\n");
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));

		$this->assertTrue(pfb_alias_members_archive(TRUE, $before, $since));
		$this->assertSame("192.0.2.9\n", $this->archived($this->aliasPath()));
	}

	public function testNoAliasChangeAndAnUnchangedRecordArchivesNothing(): void
	{
		$before = $this->earlierPair();
		$since = time();
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));
		$mtime = filemtime($this->archive());
		$this->assertTrue(touch($this->archive(), $mtime - 60));

		$this->assertFalse(pfb_alias_members_archive(FALSE, $before, $since));
		clearstatcache();
		$this->assertSame($mtime - 60, filemtime($this->archive()), 'the archive is not written again');
	}

	/** @return array<string, array{bool}> */
	public static function unsettledProvider(): array
	{
		return [
			'a save pass, a filter reload that did not launch or a failed write (older record left)' => [FALSE],
			'no record on disk' => [TRUE],
		];
	}

	/**
	 * A pass that did not write the record (a save pass that changed rules, a filter reload that did not launch, a failed
	 * record write) leaves the archive as it is: the new alias files are never archived beside an older record.
	 */
	#[DataProvider('unsettledProvider')]
	public function testAPassThatDidNotWriteTheRecordLeavesTheArchiveAsItIs(bool $noRecord): void
	{
		$before = $this->earlierPair();
		$since = time();
		file_put_contents($this->aliasPath(), "192.0.2.7\n");
		if ($noRecord) {
			$this->assertTrue(unlink($this->recordPath()));
		} else {
			$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feedc_v4,'], FALSE, [self::ALIAS => ['feedc_v4']]));
		}

		$this->assertFalse(pfb_alias_members_archive(TRUE, $before, $since));
		$this->assertSame("192.0.2.1\n", $this->archived($this->aliasPath()), 'the archive keeps the alias file of its record');
		$this->assertSame($before, $this->archived($this->recordPath()));
	}

	public function testADiskVarArchivesNothing(): void
	{
		unset($GLOBALS['config']['system']['use_mfs_tmpvar']);
		$since = time();
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));

		$this->assertFalse(pfb_alias_members_archive(TRUE, '', $since));
		$this->assertFileDoesNotExist($this->archive());
	}

	/**
	 * The pass archives once, after it writes the record: its alias-table updates only mark the archive due, and the
	 * record is read and the time taken before the record is written.
	 */
	public function testThePassArchivesOnceAfterItWritesTheRecord(): void
	{
		$this->assertSame(0, substr_count(self::$src, "pfb_aliastables('update')"), 'no archive before the record is written');
		$this->assertSame(2, substr_count(self::$src, "\$pfb_archive_due = TRUE;"), 'both alias-table updates mark the archive due');
		$this->assertSame(1, preg_match('/\n\t\$pfb_archive_due = FALSE;\n/', self::$src, $init, PREG_OFFSET_CAPTURE));
		$this->assertLessThan(strpos(self::$src, "\$pfb_archive_due = TRUE;"), $init[0][1], 'cleared at the start of the pass');

		$this->assertSame(1, preg_match('/\n\t(\$pfb_alias_members_before = .+?;)\n/', self::$src, $before, PREG_OFFSET_CAPTURE));
		$this->assertSame(1, preg_match('/\n\t(\$pfb_alias_members_since = .+?;)\n/', self::$src, $since, PREG_OFFSET_CAPTURE));
		$this->assertSame(1, preg_match('/\n\tpfb_alias_members_settle\(\$pfb_alias_members_now, /', self::$src, $settle, PREG_OFFSET_CAPTURE));
		$this->assertSame(1, preg_match('/\n\tpfb_alias_members_archive\(\$pfb_archive_due, \$pfb_alias_members_before, \$pfb_alias_members_since\);/', self::$src, $archive, PREG_OFFSET_CAPTURE));
		$this->assertLessThan($settle[0][1], $before[0][1], 'the record is read before it is written');
		$this->assertLessThan($settle[0][1], $since[0][1], 'the time is taken before the record is written');
		$this->assertGreaterThan($settle[0][1], $archive[0][1], 'and archived after');

		file_put_contents($this->recordPath(), "OLD\n");
		$pfb_alias_members_before = NULL;
		$pfb_alias_members_since = NULL;
		eval($before[1][0]);
		eval($since[1][0]);
		$this->assertSame("OLD\n", $pfb_alias_members_before);
		$this->assertIsInt($pfb_alias_members_since);
		$this->assertEqualsWithDelta(time(), $pfb_alias_members_since, 5);
	}

	/** @return array<string, array{bool}> */
	public static function tableProvider(): array
	{
		return ['the table loaded from the restored alias file' => [FALSE], 'an empty table' => [TRUE]];
	}

	/**
	 * Applied pass, archive, reboot, then a pass whose members are not due (no member file is staged): the alias file
	 * and the table are held, not shortened or deleted, and the alias keeps its rules.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('tableProvider')]
	public function testAfterARebootAnAliasWhoseMembersAreNotDueIsHeld(bool $emptyTable): void
	{
		$applied = "192.0.2.1\n192.0.2.2\n";
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $applied);
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], TRUE, [self::ALIAS => ['feeda_v4', 'feedb_v4']]));
		pfb_aliastables('update');

		$this->reboot();
		$this->assertFileDoesNotExist("{$this->tmp}/deny/feeda_v4.txt", 'the member files are not');
		if ($emptyTable) {
			file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
		}

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL);

		$this->assertSame($applied, $out['mirror'], 'the restored alias file is not shortened or deleted');
		$this->assertSame([], $out['lists'], 'the table is not replaced');
		$this->assertSame([self::ALIAS], $out['registered'], 'the alias keeps its rules');
		$this->assertSame([self::ALIAS], $out['held']);
		$this->assertFileExists($this->recordPath(), 'the record was restored by the boot');
	}

	/** One member staged again after the boot, the other not due: still held. */
	public function testAfterARebootOneMemberNotDueStillHoldsTheAlias(): void
	{
		$applied = "192.0.2.1\n192.0.2.2\n";
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $applied);
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], TRUE, [self::ALIAS => ['feeda_v4', 'feedb_v4']]));
		pfb_aliastables('update');

		$this->reboot();
		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL, FALSE, TRUE); // feeda was staged again

		$this->assertSame($applied, $out['mirror']);
		$this->assertSame([], $out['lists']);
		$this->assertSame([self::ALIAS], $out['held']);
	}
}
