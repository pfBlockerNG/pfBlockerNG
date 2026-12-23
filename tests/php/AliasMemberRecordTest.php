<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The member list an IP alias was last applied with lives in a local record, written only once the tables are applied.
 *
 * Two passes used the pfSense alias description as that record, and both lose a member-list change:
 *   - a save pass (General page Save, package resync) writes the description and the alias file but applies no table,
 *     so the next update pass found nothing changed and left the old members in the table;
 *   - on an HA secondary, pfSense's alias sync copies the description from the primary, so the secondary can find
 *     nothing changed for a change it never applied.
 *
 * The local record (not synced) is written at the end of an update pass that applied its tables; a save pass, or a
 * pass whose filter reload could not be launched, leaves it alone. A changed member list replaces the table, even when
 * the alias file already matches.
 *
 * The alias-build region runs extracted from the real source, for one Deny group whose table is not empty and whose
 * feeds did not change this pass.
 */
#[CoversFunction('pfb_alias_members_changed')]
#[CoversFunction('pfb_alias_members_settle')]
final class AliasMemberRecordTest extends TestCase
{
	private const ALIAS = 'pfB_Record_v4';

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
		$end = strpos($src, "// Add '[s]' to Alias descriptions", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		// The region ends inside the open else of the empty-alias check; close it.
		self::$region = substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_member_record_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'runlog', 'runlog_active', 'save'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active'], $GLOBALS['pfb']['save']);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		// The table holds entries, so it is not empty: only a member-list change can rebuild it.
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\necho '   192.0.2.1'\necho '   192.0.2.2'\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['dbdir'] = "{$this->tmp}/db";
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
		$GLOBALS['pfb']['supp_update'] = FALSE;
		$GLOBALS['pfb']['dup'] = PfbToggle::Off;
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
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
		foreach (['deny', 'aliases', 'db'] as $d) {
			foreach (glob("{$this->tmp}/{$d}/{,.}*", GLOB_BRACE) ?: [] as $f) {
				if (is_file($f)) {
					unlink($f);
				}
			}
			@chmod("{$this->tmp}/{$d}", 0777);
			@rmdir("{$this->tmp}/{$d}");
		}
		@unlink("{$this->tmp}/db");
		unlink("{$this->tmp}/pfctl.sh");
		rmdir($this->tmp);
	}

	/** Write the local record as an applied update pass leaves it: alias => its sorted member list. */
	private function record(string $members): void
	{
		$list = array_values(array_filter(explode(',', $members), static fn (string $m): bool => $m !== ''));
		sort($list);
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json", json_encode([self::ALIAS => $list]));
	}

	/**
	 * Run the region for one Deny group with both feeds enabled.
	 *
	 * @return array{lists: list<string>, prev: array<string, list<string>>, now: array<string, string>, mirror: string|false, update: bool}
	 */
	private function runRegion(string $descrMembers, ?string $mirror, bool $crossList = FALSE): array
	{
		if (!is_array($GLOBALS['config'] ?? NULL)) {
			$GLOBALS['config'] = [];
		}
		$GLOBALS['config']['aliases']['alias'] = [
			['name' => self::ALIAS, 'type' => 'urltable', 'descr' => "pfBlockerNG Deny Alias [ {$descrMembers} ]"],
		];
		if ($mirror !== NULL) {
			file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);
		}

		$list = ['aliasname' => 'Record', 'action' => 'Deny_Both', 'custom' => '', 'row' => []];
		foreach (['feeda', 'feedb'] as $header) {
			$list['row'][] = ['header' => $header, 'url' => "/var/db/pfblockerng/{$header}.txt", 'state' => 'Enabled'];
		}

		$run = static function (array $list, string $folder) use ($crossList): array {
			global $pfb;
			$vtype = '_v4';
			$alias = self::ALIAS;
			$pfbfolder = $folder;
			$pfbadv = TRUE;
			$pfb_cross_list = $crossList;
			$final_alias_old = [];
			$pfbrunonce = TRUE;
			$pfb_recompute_ran_v4 = FALSE;
			$pfb_recompute_ran_v6 = FALSE;
			$pfb_alias_prev_sets = [];
			$pfb_alias_replace_whole = [];
			$pfb_alias_lists = [];
			$pfb_alias_members_now = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_prev_sets, $pfb_alias_members_now, $pfbupdate, $pfb_alias_replace_whole];
		};
		[$lists, $prev, $now, $update, $whole] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'prev'   => $prev,
			'whole'  => $whole,
			'now'    => $now,
			'mirror' => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'update' => $update,
		];
	}

	public function testAChangeASavePassWroteButDidNotApplyReplacesTheTable(): void
	{
		// The last applied pass had feed A only; a save pass then added feed B, wrote the description and the alias
		// file, and applied nothing.
		$this->record('feeda_v4,');
		$both = "192.0.2.1\n192.0.2.2\n";

		$out = $this->runRegion('feeda_v4,feedb_v4,', $both);

		$this->assertSame([self::ALIAS], $out['lists'], 'the member list changed since the last applied pass: apply the alias');
		$this->assertReplacedWhole($out, 'the table may not match the alias file: replace it, never a delta from the file');
		$this->assertSame($both, $out['mirror']);
	}

	public function testASyncedDescriptionDoesNotStandInForTheLocalRecord(): void
	{
		// HA secondary: the description synced from the primary names one member; this box applied both.
		$this->record('feeda_v4,feedb_v4,');
		$mirror = "192.0.2.1\n";

		$out = $this->runRegion('feeda_v4,', $mirror);

		$this->assertSame([], $out['lists'], 'the local record matches the member list: nothing to rebuild');
		$this->assertSame($mirror, $out['mirror'], 'the alias must not be rebuilt from its members');
	}

	public function testTheRegionHandsTheCurrentMemberListToTheRecord(): void
	{
		$this->record('feeda_v4,feedb_v4,');

		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
	}

	/**
	 * With no record (the first pass after an upgrade, or a record lost), the alias file is compared with the alias's
	 * current member files: one that disagrees is rebuilt and its table replaced, one that agrees is left alone, so an
	 * upgrade replaces no table needlessly.
	 */
	public function testAnAliasWithNoRecordIsRebuiltOnlyWhenItsFileDisagreesWithItsMembers(): void
	{
		$both = "192.0.2.1\n192.0.2.2\n";

		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n");

		$this->assertSame([self::ALIAS], $out['lists'], 'the alias file lacks a member: apply the alias');
		$this->assertReplacedWhole($out, 'replace the table, never a delta from the file');
		$this->assertSame($both, $out['mirror']);

		$out = $this->runRegion('feeda_v4,feedb_v4,', $both);

		$this->assertSame([], $out['lists'], 'the alias file already holds the members: nothing to replace');
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now'], 'and the list is recorded as applied');
	}

	/**
	 * A save pass (General page Save, package resync) applies no table. With no record, it leaves an alias file that
	 * disagrees with the members as it is, so the next applying pass still sees the disagreement and replaces the table.
	 */
	public function testASavePassWithNoRecordLeavesTheAliasFileForTheApplyingPass(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;
		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n");

		$this->assertSame([], $out['lists'], 'a save pass with no record publishes nothing');
		$this->assertSame("192.0.2.1\n", $out['mirror'], 'the alias file is left for the applying pass');

		$GLOBALS['pfb']['save'] = FALSE;
		$out = $this->runRegion('feeda_v4,feedb_v4,', NULL);

		$this->assertSame([self::ALIAS], $out['lists'], 'the applying pass sees the disagreement: apply the alias');
		$this->assertReplacedWhole($out, 'replace the table, never a delta from the file');
		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
	}

	/** With dedup or reputation on, every member is read on every pass: a save with no record still leaves the file. */
	public function testASavePassWithNoRecordLeavesTheAliasFileWhenEveryMemberIsRead(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;
		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n", TRUE);

		$this->assertSame([], $out['lists'], 'a save pass with no record publishes nothing');
		$this->assertSame("192.0.2.1\n", $out['mirror'], 'the alias file is left for the applying pass');

		$GLOBALS['pfb']['save'] = FALSE;
		$out = $this->runRegion('feeda_v4,feedb_v4,', NULL, TRUE);

		$this->assertSame([self::ALIAS], $out['lists'], 'the applying pass sees the disagreement: apply the alias');
		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
	}

	public function testASavePassWithNoRecordStillRefillsAnEmptyTable(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");

		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n", TRUE);

		$this->assertSame([self::ALIAS], $out['lists'], 'an empty table is refilled, as before');
		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
	}

	/** The members are not rebuilt for a file the save pass will not publish: the pass is not flagged as an update. */
	public function testASavePassWithNoRecordDoesNotRebuildTheMembers(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;
		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n");

		$this->assertFalse($out['update'], 'nothing is rebuilt for an alias file that stays as it is');
	}

	public function testASavePassWithARecordStillPublishesAMemberChange(): void
	{
		$GLOBALS['pfb']['save'] = TRUE;
		$this->record('feeda_v4,');

		$out = $this->runRegion('feeda_v4,feedb_v4,', "192.0.2.1\n");

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'the record still marks the change for the applying pass');
	}

	public function testAnAliasWhoseFileCannotBeWrittenIsNeitherAppliedNorRecorded(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$this->record('feeda_v4,');
		$mirror = "192.0.2.1\n";
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);
		$this->assertTrue(chmod($GLOBALS['pfb']['aliasdir'], 0555));
		try {
			$out = $this->runRegion('feeda_v4,feedb_v4,', NULL);
		} finally {
			chmod($GLOBALS['pfb']['aliasdir'], 0777);
		}

		$this->assertSame($mirror, $out['mirror'], 'the alias file is left as it was');
		$this->assertSame([], $out['lists'], 'a table is never replaced from an alias file that was not written');
		$this->assertSame([], $out['prev']);
		$this->assertSame([], $out['whole']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['now'], 'the old record entry stays, so the next pass retries the change');
		$open = array_filter(pfb_sync_status_list_open($GLOBALS['pfb']['dbdir'], 'ip'),
			static fn (array $e): bool => $e['item'] === self::ALIAS && $e['stage'] === 'apply');
		$this->assertCount(0, $open, 'no apply entry: its retry would replace the table from the old file and close it');
	}

	/** The alias file already holds the new members (a save pass wrote it): nothing to write, so nothing can fail. */
	public function testAMemberChangeWhoseFileAlreadyMatchesIsAppliedWithoutAWrite(): void
	{
		$this->record('feeda_v4,');
		$both = "192.0.2.1\n192.0.2.2\n";
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $both);
		$this->assertTrue(chmod($GLOBALS['pfb']['aliasdir'], 0555));
		try {
			$out = $this->runRegion('feeda_v4,feedb_v4,', NULL);
		} finally {
			chmod($GLOBALS['pfb']['aliasdir'], 0777);
		}

		$this->assertSame([self::ALIAS], $out['lists'], 'the member list changed: the table is replaced from the file');
		$this->assertReplacedWhole($out, 'replace, never a delta');
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now'], 'and the list is recorded once applied');
		$this->assertSame($both, $out['mirror']);
	}

	/** Every member emptied and no alias file: the set is empty, but the empty file is still written for the table. */
	public function testAnEmptiedAliasWithNoFileGetsItsEmptyFile(): void
	{
		$this->record('feeda_v4,');
		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", '');
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", '');

		$out = $this->runRegion('feeda_v4,feedb_v4,', NULL);

		$this->assertSame([self::ALIAS], $out['lists'], 'the member list changed: the table is replaced');
		$this->assertSame('', $out['mirror'], 'the table is never replaced from an alias file that does not exist');
	}

	public function testAnEmptyTableIsRefilledThoughItsMemberListIsUnchanged(): void
	{
		$this->record('feeda_v4,feedb_v4,');
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
		$both = "192.0.2.1\n192.0.2.2\n";

		$out = $this->runRegion('feeda_v4,feedb_v4,', $both);

		$this->assertSame([self::ALIAS], $out['lists'], 'an empty table is refilled from its alias file');
		$this->assertReplacedWhole($out, 'an empty table is replaced, never given a delta');
	}

	public function testThePassStartsWithNoMemberListRecorded(): void
	{
		$this->assertSame(1, preg_match('/\n\t\$pfb_alias_members_now\t= (.+?);/', self::$src, $m), 'the pass start sets the member lists');
		$this->assertSame([], eval("return {$m[1]};"));
	}

	public function testOnlyAnAppliedPassWritesTheRecord(): void
	{
		$this->record('feeda_v4,');

		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], FALSE));
		$this->assertTrue(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,feedb_v4,'), 'a pass that applied nothing keeps the old record');

		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], TRUE));
		$this->assertFalse(pfb_alias_members_changed(self::ALIAS, 'feedb_v4,feeda_v4,'), 'the order of the members does not matter');
		$this->assertTrue(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,'));
	}

	public function testTheRecordHoldsOnlyTheAliasesOfTheLastAppliedPass(): void
	{
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,', 'pfB_Other_v4' => 'feedc_v4,'], TRUE));
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE));

		$this->assertNull(pfb_alias_members_changed('pfB_Other_v4', 'feedd_v4,'), 'a removed alias has no record left');
	}

	/** @return array<string, array{string}> */
	public static function unusableRecordProvider(): array
	{
		return [
			'not JSON'        => ['{not json'],
			'not a map'       => ['"feeda_v4"'],
			'no list for it'  => ['{"pfB_Record_v4":"feeda_v4"}'],
		];
	}

	#[DataProvider('unusableRecordProvider')]
	public function testAnUnusableRecordHasNoListForTheAlias(string $content): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json", $content);

		$this->assertNull(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,'), 'the alias file decides, as with no record');
	}

	public function testMembersCompareAsASet(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json", json_encode([self::ALIAS => ['feedb_v4', 'feeda_v4', 7]]));

		$this->assertFalse(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,feedb_v4,feeda_v4,'),
			'order, a repeated member and a non-name entry in the record change nothing');
		$this->assertTrue(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,'));
	}

	public function testTheRecordIsWrittenInOneCanonicalForm(): void
	{
		$this->assertTrue(pfb_alias_members_settle(['pfB_Z_v4' => 'b,a,a,', 'pfB_A_v4' => 'c,'], TRUE));

		$this->assertSame("{\"pfB_A_v4\":[\"c\"],\"pfB_Z_v4\":[\"a\",\"b\"]}\n",
			file_get_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json"));
	}

	public function testARecordWrittenShortIsReported(): void
	{
		if (!in_array('pfbshort', stream_get_wrappers(), TRUE)) {
			stream_wrapper_register('pfbshort', AliasMemberRecordShortStream::class);
		}
		AliasMemberRecordShortStream::$dir = "{$this->tmp}/db";
		$GLOBALS['pfb']['dbdir'] = 'pfbshort://db';

		$this->assertFalse(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE), 'a record written short is not a record');
		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_alias_members.json");
	}

	public function testARecordThatCannotBeWrittenIsLoggedAndReported(): void
	{
		// The database folder is a plain file, so nothing can be written under it.
		foreach (glob("{$this->tmp}/db/{,.}*", GLOB_BRACE) ?: [] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		rmdir("{$this->tmp}/db");
		file_put_contents("{$this->tmp}/db", '');
		$before = file_exists($GLOBALS['pfb']['log']) ? (int) filesize($GLOBALS['pfb']['log']) : 0;

		$this->assertFalse(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE));

		$logged = (string) substr((string) @file_get_contents($GLOBALS['pfb']['log']), $before);
		$this->assertStringContainsString('pfb_alias_members.json', $logged);
	}

	/**
	 * The pass records only after its tables are applied: never on a save pass, never when the filter reload that
	 * applies them could not be launched. The gate is read from the real call site and evaluated.
	 */
	public function testThePassRecordsOnlyAfterItAppliedItsTables(): void
	{
		$this->assertSame(1, preg_match('/pfb_alias_members_settle\(\$pfb_alias_members_now, (.+?), \$pfb_alias_member_files_now\);/', self::$src, $m, PREG_OFFSET_CAPTURE));
		$this->assertGreaterThan((int) strpos(self::$src, '$reload_status = pfb_filter_reload_exec();'), $m[0][1], 'the record is written after the filter reload is launched');

		$gate = static function (bool $save, bool $unknown) use ($m): bool {
			$pfb = ['save' => $save];
			$pfb_filter_reload_unknown = $unknown;
			return (bool) eval("return {$m[1][0]};");
		};
		$this->assertTrue($gate(FALSE, FALSE), 'an update pass that applied its tables records');
		$this->assertFalse($gate(TRUE, FALSE), 'a save pass applies no table');
		$this->assertFalse($gate(FALSE, TRUE), 'a filter reload that could not be launched applied nothing');
	}
	/**
	 * The alias's table is replaced whole this pass, never given a delta from its alias file: it is stashed with no
	 * previous set, or marked to be replaced whole.
	 *
	 * @param array{prev: array<string, list<string>>, whole: array<string, true>} $out
	 */
	private function assertReplacedWhole(array $out, string $why): void
	{
		$this->assertArrayHasKey(self::ALIAS, $out['prev'], "{$why}: the alias is applied this pass");
		$this->assertTrue($out['prev'][self::ALIAS] === [] || isset($out['whole'][self::ALIAS]),
		    "{$why}: prev " . json_encode($out['prev']) . ', whole ' . json_encode($out['whole']));
	}

}

/** A filesystem whose writes land one byte short (a full disk), over a real folder. */
final class AliasMemberRecordShortStream
{
	public static string $dir = '';

	/** @var resource|null */
	public $context;

	/** @var resource|false */
	private $fh = FALSE;

	private static function real(string $url): string
	{
		return self::$dir . '/' . basename(substr($url, strlen('pfbshort://')));
	}

	public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
	{
		$this->fh = fopen(self::real($path), $mode);
		return $this->fh !== FALSE;
	}

	public function stream_write(string $data): int
	{
		return (int) fwrite($this->fh, substr($data, 0, max(0, strlen($data) - 1)));
	}

	public function stream_close(): void
	{
		fclose($this->fh);
	}

	public function rename(string $from, string $to): bool
	{
		return rename(self::real($from), self::real($to));
	}

	public function unlink(string $path): bool
	{
		return unlink(self::real($path));
	}

	/** @return array<int|string, int>|false */
	public function url_stat(string $path, int $flags): array|false
	{
		return @stat(self::real($path));
	}

}
