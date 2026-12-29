<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Follow-ups on an alias kept because a member file is missing or cannot be read (issue #5086).
 *
 * An empty kept alias file is not loaded again. A save that did not load tables reports only alias files it wrote.
 * The log names an unreadable member file, speaks of several files, and says when the empty table is loaded.
 * The alias-build region and the post-update report run extracted from the real source.
 */
final class AliasKeptFollowUpTest extends TestCase
{
	private const ALIAS = 'pfB_Kept_v4';

	private static string $region = '';
	private static string $report = '';

	private string $tmp;

	/** @var array<string, mixed> */
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private bool $hadConfig = FALSE;

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		self::assertIsString($src);
		$start = strpos($src, "\t\t\t\t\t\$pfbupdate\t= FALSE;\n");
		$end = strpos($src, "// Define firewall rule settings", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		self::$region = substr($src, $start, $end - $start) . "\n}\n";

		$report = strpos($src, "\tif (!empty(\$pfb_alias_lists) && is_array(\$pfb_alias_lists)) {\n");
		$reportEnd = strpos($src, "\tpfb_run_hooks('post'", $report === FALSE ? 0 : $report);
		self::assertNotFalse($report, 'changed-alias report not found');
		self::assertNotFalse($reportEnd, 'changed-alias report end not found');
		self::$report = substr($src, $report, $reportEnd - $report);
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_kept_follow_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'save', 'weblocal', 'log', 'errlog', 'filter_configure'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['save'], $GLOBALS['pfb']['filter_configure']);
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/error.log";
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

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

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
		file_put_contents("{$this->tmp}/deny/feedc_v4.txt", "192.0.2.3\n");
	}

	protected function tearDown(): void
	{
		$stand = "{$this->tmp}/deny/feedb_v4.txt";
		if (is_dir($stand)) {
			rmdir($stand);
		}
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
		foreach (['deny', 'aliases', 'db'] as $d) {
			foreach (glob("{$this->tmp}/{$d}/{,.}*", GLOB_BRACE) ?: [] as $f) {
				if (is_file($f)) {
					unlink($f);
				}
			}
			rmdir("{$this->tmp}/{$d}");
		}
		foreach (["{$this->tmp}/pfctl.sh", "{$this->tmp}/pfblockerng.log", "{$this->tmp}/error.log"] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		rmdir($this->tmp);
	}

	/** @param list<string> $had */
	private function recordFiles(array $had): void
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json";
		$record = json_decode((string) @file_get_contents($path), TRUE);
		$record = is_array($record) ? $record : [];
		$record['member_files'][self::ALIAS] = $had;
		$this->assertNotFalse(file_put_contents($path, json_encode($record) . "\n"));
	}

	/**
	 * @param list<array{string, string}> $rows
	 * @param list<string>|null $had
	 * @return array{lists: list<string>, written: list<string>, mirror: string|false}
	 */
	private function runRegion(?string $lastMembers, array $rows, ?string $mirror, bool $crossList, ?array $had, bool $emptyTable): array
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
		if ($emptyTable) {
			file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
		}

		$list = ['aliasname' => 'Kept', 'action' => 'Deny_Both', 'custom' => '', 'stateremoval' => 'enabled', 'row' => []];
		foreach ($rows as [$header, $state]) {
			$list['row'][] = ['header' => $header, 'url' => "/var/db/pfblockerng/{$header}.txt", 'state' => $state];
		}

		$run = static function (array $list, string $folder) use ($crossList): array {
			global $pfb;
			$vtype = '_v4';
			$alias = self::ALIAS;
			$pfbfolder = $folder;
			$pfbadv = TRUE;
			$pfb_cross_list = $crossList;
			$final_alias_old = [];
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
			$pfb_alias_files_written = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_files_written];
		};
		[$lists, $written] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'   => $lists,
			'written' => $written,
			'mirror'  => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
		];
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/**
	 * @param list<string> $lists
	 * @param list<string> $written
	 * @return list<string>
	 */
	private function reported(bool $save, bool $applied, array $lists, array $written): array
	{
		$report = static function (bool $save, bool $applied, array $lists, array $written): array {
			global $pfb;
			$pfb['save'] = $save;
			$pfb['filter_configure'] = $applied;
			$pfb['changed_ip_aliases'] = [];
			$pfb_alias_lists = $lists;
			$pfb_alias_files_written = $written;
			eval(self::$report);
			return $pfb['changed_ip_aliases'];
		};
		return $report($save, $applied, $lists, $written);
	}

	public function testAnEmptyKeptAliasFileIsNotLoadedAgain(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', FALSE, ['feeda_v4', 'feedb_v4'], TRUE);

		$this->assertSame([], $out['lists'], 'an empty kept alias file is not replaced into the empty table');
		$this->assertSame('', $out['mirror'], 'the alias file stays empty');
	}

	public function testAKeptAliasFileWithEntriesStillLoadsAnEmptyTable(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", FALSE, ['feeda_v4', 'feedb_v4'], TRUE);

		$this->assertSame([self::ALIAS], $out['lists'], 'a kept alias file that holds addresses still loads the empty table');
	}

	public function testASavePassReportsOnlyAliasFilesItWrote(): void
	{
		$reported = $this->reported(TRUE, FALSE, [self::ALIAS, 'pfB_Wrote_v4'], ['pfB_Wrote_v4']);

		$this->assertSame(['pfB_Wrote_v4'], $reported, 'a save that did not load tables leaves out an alias whose file it did not write');
	}

	public function testASaveThatLoadedTablesStillReportsThem(): void
	{
		$reported = $this->reported(TRUE, TRUE, [self::ALIAS, 'pfB_Wrote_v4'], ['pfB_Wrote_v4']);

		$this->assertSame([self::ALIAS, 'pfB_Wrote_v4'], $reported, 'a save that loaded the tables reports them');
	}

	public function testAnUpdatePassStillReportsAnEmptyTableItLoads(): void
	{
		$reported = $this->reported(FALSE, FALSE, [self::ALIAS], []);

		$this->assertSame([self::ALIAS], $reported);
	}

	public function testASaveThatWritesAnAliasFileRecordsIt(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n", TRUE, ['feeda_v4', 'feedb_v4'], FALSE);

		$this->assertSame([self::ALIAS], $out['written'], 'the save records the alias file it wrote');
		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$GLOBALS['pfb']['save'] = FALSE;
	}

	public function testTheLogNamesAnUnreadableMemberFile(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		$this->assertTrue(mkdir("{$this->tmp}/deny/feedb_v4.txt"));

		$this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", FALSE, ['feeda_v4', 'feedb_v4'], FALSE);

		$this->assertStringContainsString('member file for feedb_v4 cannot be read', $this->log());
		$this->assertStringNotContainsString('no member file for', $this->log());
	}

	public function testTheLogReadsCorrectlyForSeveralMembers(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		$this->assertTrue(unlink("{$this->tmp}/deny/feedc_v4.txt"));

		$this->runRegion('feeda_v4,feedb_v4,feedc_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled'], ['feedc', 'Enabled']], "192.0.2.1\n192.0.2.2\n192.0.2.3\n", FALSE, ['feeda_v4', 'feedb_v4', 'feedc_v4'], FALSE);

		$this->assertStringContainsString('no member file for feedb_v4, feedc_v4', $this->log());
		$this->assertStringContainsString('until those files are back', $this->log());
		$this->assertStringNotContainsString('that file is back', $this->log());
	}

	public function testTheLogSaysWhenTheEmptyTableIsLoadedFromTheAliasFile(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", FALSE, ['feeda_v4', 'feedb_v4'], TRUE);

		$this->assertStringContainsString('the empty table is loaded from the alias file', $this->log());
		$this->assertStringContainsString('until that file is back', $this->log());
		$this->assertSame([self::ALIAS], $out['lists']);
	}

	public function testASaveSaysThatTheNextUpdateLoadsTheEmptyTable(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		$saved = $GLOBALS['pfb']['save'] ?? NULL;
		$GLOBALS['pfb']['save'] = TRUE;
		try {
			$this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", FALSE, ['feeda_v4', 'feedb_v4'], TRUE);
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['pfb']['save']);
			} else {
				$GLOBALS['pfb']['save'] = $saved;
			}
		}

		$this->assertStringContainsString('the next Update loads the empty table from the alias file', $this->log());
	}

	public function testASaveDoesNotNameAnAliasWhoseFileAlreadyHoldsTheSet(): void
	{
		$saved = $GLOBALS['pfb']['save'] ?? NULL;
		$GLOBALS['pfb']['save'] = TRUE;
		try {
			$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", TRUE, ['feeda_v4', 'feedb_v4'], FALSE);
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['pfb']['save']);
			} else {
				$GLOBALS['pfb']['save'] = $saved;
			}
		}
		$this->assertSame([], $out['written']);
	}

	/** Only a list that had a file in the last Update is missing one. */
	public function testTheLogDoesNotNameAListThatNeverHadAFile(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		$this->assertTrue(unlink("{$this->tmp}/deny/feedc_v4.txt"));

		$this->runRegion('feeda_v4,feedb_v4,feedc_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled'], ['feedc', 'Enabled']], "192.0.2.1\n192.0.2.2\n", FALSE, ['feeda_v4', 'feedb_v4'], FALSE);

		$this->assertStringContainsString('no member file for feedb_v4;', $this->log());
		$this->assertStringNotContainsString('feedc_v4', $this->log());
	}
}
