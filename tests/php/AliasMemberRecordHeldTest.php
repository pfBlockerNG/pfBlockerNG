<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An alias left as it is this pass keeps its last applied member list in the record.
 *
 * The record holds the member list each alias was last applied with, and is rewritten at the end of every applied pass
 * from that pass's aliases. An alias the pass left as it is (a member file missing, or an alias file that could not be
 * written) applied nothing, so its previous entry is kept: dropping it would make the next pass compare the alias file
 * with the member files instead, and an alias file that a save pass already rewrote without applying it would then
 * match, leaving a removed member's entries in the table.
 *
 * A member file that exists but cannot be read is missing too: reading it as empty would drop its entries.
 */
final class AliasMemberRecordHeldTest extends TestCase
{
	private const ALIAS = 'pfB_Held_v4';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_held_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'save', 'weblocal'] as $k) {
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

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
		file_put_contents("{$this->tmp}/deny/Held_custom_v4.txt", "192.0.2.9\n");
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
			rmdir("{$this->tmp}/{$d}");
		}
		unlink("{$this->tmp}/pfctl.sh");
		rmdir($this->tmp);
	}

	/**
	 * The last applied pass found a member file for every current member: record that beside the member lists, as
	 * pfb_alias_members_settle() does, keeping whatever else the record holds.
	 *
	 * @param list<array{string, string}> $rows
	 */
	private function hadFiles(array $rows, string $custom): void
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json";
		$record = json_decode((string) @file_get_contents($path), TRUE);
		$record = is_array($record) ? $record : [];
		$had = [];
		foreach ($rows as [$header, $state]) {
			if ($state === 'Enabled') {
				$had[] = "{$header}_v4";
			}
		}
		if ($custom !== '') {
			$had[] = 'Held_custom_v4';
		}
		sort($had);
		$record['member_files'][self::ALIAS] = $had;
		$this->assertNotFalse(file_put_contents($path, json_encode($record) . "\n"));
	}

	/**
	 * Run the region for one Deny group.
	 *
	 * @param list<array{string, string}> $rows [header, state] per configured row
	 * @return array{lists: list<string>, prev: array<string, list<string>>, now: array<string, string>, mirror: string|false, registered: list<string>, held: list<string>}
	 */
	private function runRegion(?string $lastMembers, array $rows, string $custom, ?string $mirror, bool $crossList = FALSE, bool $feedChanged = FALSE): array
	{
		if ($lastMembers !== NULL) {
			$this->assertTrue(pfb_alias_members_settle([self::ALIAS => $lastMembers], TRUE));
		}
		$this->hadFiles($rows, $custom);
		if ($mirror !== NULL) {
			file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);
		}

		$list = ['aliasname' => 'Held', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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
			$pfb_alias_replace_whole = [];
			$pfb_alias_lists = [];
			$pfb_alias_members_now = [];
			$pfb_alias_members_held = [];
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_prev_sets, $pfb_alias_members_now, $new_aliases_list, $pfb_alias_members_held, $pfb_alias_replace_whole];
		};
		[$lists, $prev, $now, $registered, $held, $whole] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'prev'   => $prev,
			'whole'  => $whole,
			'now'    => $now,
			'mirror'     => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'registered' => $registered,
			'held'       => $held,
		];
	}

	/** Write the record as an applied pass leaves it. @param array<string, string> $lists alias => member list */
	private function record(array $lists): void
	{
		$this->assertTrue(pfb_alias_members_settle($lists, TRUE));
	}

	public function testAnAliasWithAMissingMemberFileIsHeld(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame([self::ALIAS], $out['held'], 'the alias keeps its last applied member list');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
	}

	public function testAnAliasWhoseFileCannotBeWrittenIsHeld(): void
	{
		$this->record([self::ALIAS => 'feeda_v4,']);
		// A folder in the alias file's place: the whole-file publish cannot rename over it, for root as well.
		$path = "{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt';
		$this->assertTrue(mkdir($path));
		$this->assertNotFalse(file_put_contents("{$path}/keep", "x\n"));
		try {
			$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL);
		} finally {
			rmdir_recursive($path);
		}

		$this->assertSame([], $out['lists']);
		$this->assertSame([self::ALIAS], $out['held'], 'the old entry stays, so the next pass retries the change');
	}

	public function testAnAliasWithEveryMemberFileIsNotHeld(): void
	{
		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame([], $out['held']);
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
	}

	public function testAMemberFileThatCannotBeReadIsMissing(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root reads a member file of mode 0000; the ci image runs as root');
		}
		$this->assertTrue(chmod("{$this->tmp}/deny/feedb_v4.txt", 0000));
		try {
			$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n");
		} finally {
			chmod("{$this->tmp}/deny/feedb_v4.txt", 0644);
		}

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'an unreadable member is not read as empty');
		$this->assertSame([], $out['lists']);
		$this->assertSame([self::ALIAS], $out['held']);
	}

	public function testThePassStartsWithNoAliasHeld(): void
	{
		$this->assertSame(1, preg_match('/\n\t\$pfb_alias_members_held\t= (.+?);/', self::$src, $m), 'the pass start sets the held aliases');
		$this->assertSame([], eval("return {$m[1]};"));
	}

	/** The held aliases join the record write, after the tables are applied. */
	public function testTheHeldAliasesKeepTheirEntryInTheRecordWrite(): void
	{
		$this->assertSame(1, preg_match('/\n\t(\$pfb_alias_members_now \+= .+?;)\n\tpfb_alias_members_settle\(\$pfb_alias_members_now, /', self::$src, $m),
			'the held aliases are merged right before the record is written');

		$this->record([self::ALIAS => 'feeda_v4,feedb_v4,feedc_v4,', 'pfB_Gone_v4' => 'feedz_v4,']);
		$pfb_alias_members_now = ['pfB_Other_v4' => 'feedd_v4,'];
		$pfb_alias_members_held = [self::ALIAS, 'pfB_New_v4'];
		eval($m[1]);

		$this->assertSame(['pfB_Other_v4' => 'feedd_v4,', self::ALIAS => 'feeda_v4,feedb_v4,feedc_v4,'], $pfb_alias_members_now,
			'a held alias keeps its recorded list; one with no entry adds nothing; an alias not in this pass is dropped');
	}

	/**
	 * A save pass rewrote the alias file for a removed member without applying it; the next applied pass found a member
	 * file missing and held the alias. Once every file is back, the kept record still shows the change, so the table is
	 * replaced rather than compared with the alias file the save pass wrote.
	 */
	public function testAHeldAliasStillReplacesItsTableForAChangeASavePassWrote(): void
	{
		$this->record([self::ALIAS => 'feeda_v4,feedb_v4,feedc_v4,']);
		$this->assertSame(['pfB_Held_v4' => 'feeda_v4,feedb_v4,feedc_v4,'], pfb_alias_members_recorded([self::ALIAS, 'pfB_None_v4']));
		$this->assertTrue(pfb_alias_members_settle(pfb_alias_members_recorded([self::ALIAS]), TRUE));

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame([self::ALIAS], $out['lists'], 'the member list changed since the last applied pass: replace the table');
		$this->assertReplacedWhole($out, 'a replace, never a delta from the alias file');
	}

	/** With no alias file, no member file and an empty table there is nothing to keep: no file, no rules, no record. */
	public function testNoAliasFileNoMemberFileAndAnEmptyTableCreateNothing(): void
	{
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
		$this->assertTrue(unlink("{$this->tmp}/deny/feeda_v4.txt"));
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL);

		$this->assertFalse($out['mirror'], 'no empty alias file is created');
		$this->assertSame([], $out['registered'], 'an empty urltable alias is not created');
		$this->assertSame([], $out['lists']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
	}

	/** An unusable record has nothing to keep. */
	public function testAnUnusableRecordKeepsNothing(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json", '{not json');

		$this->assertSame([], pfb_alias_members_recorded([self::ALIAS]));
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
