<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A member file that is missing is not an empty member, on every path that reads member files.
 *
 * Besides the member-list check, the alias-build region reads an alias's member files when deduplication or reputation
 * is on, when one of its feeds changed this pass, or when its table is empty. A member with no file then left the alias
 * built from the files that are left: the alias file was rewritten short and the table replaced from it, or, with every
 * file missing and an empty table (a RAM-disk boot before the tables are loaded), the alias file was deleted and the
 * alias dropped from the rules.
 *
 * With a member file missing and an alias file to keep, the alias file is kept, the alias stays registered, the table is
 * not built from the member files that are left (an empty table is loaded from the kept alias file) and the member
 * list is not recorded. With no alias file at all there is nothing to keep, and the members
 * that are present are published as before.
 *
 * The alias-build region runs extracted from the real source, up to the alias registration.
 */
final class AliasMissingMemberFileReadTest extends TestCase
{
	private const ALIAS = 'pfB_Unread_v4';

	private static string $region = '';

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
		// The region ends inside the open else of the empty-alias check, after the alias registration; close it.
		self::$region = substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_missing_read_' . getmypid() . '_' . uniqid();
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
		file_put_contents("{$this->tmp}/deny/Unread_custom_v4.txt", "192.0.2.9\n");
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
			$had[] = 'Unread_custom_v4';
		}
		sort($had);
		$record['member_files'][self::ALIAS] = $had;
		$this->assertNotFalse(file_put_contents($path, json_encode($record) . "\n"));
	}

	/**
	 * Run the region for one Deny group.
	 *
	 * @param list<array{string, string}> $rows [header, state] per configured row
	 * @return array{lists: list<string>, prev: array<string, list<string>>, now: array<string, string>, mirror: string|false, registered: list<string>}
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

		$list = ['aliasname' => 'Unread', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_prev_sets, $pfb_alias_members_now, $new_aliases_list];
		};
		[$lists, $prev, $now, $registered] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'prev'   => $prev,
			'now'    => $now,
			'mirror'     => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'registered' => $registered,
		];
	}

	/** Makes the table empty: pfctl lists no entry. */
	private function emptyTable(): void
	{
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
	}

	/** @return array<string, array{bool, bool, bool, list<string>, string}> */
	public static function readPathProvider(): array
	{
		$both = "192.0.2.1\n192.0.2.2\n";
		return [
			'cross-list scope, one member file missing'      => [TRUE, FALSE, FALSE, ['feedb_v4'], ''],
			'a feed changed, one member file missing'        => [FALSE, TRUE, FALSE, ['feedb_v4'], ''],
			'an empty table, one member file missing'        => [FALSE, FALSE, TRUE, ['feedb_v4'], ''],
			'an empty table, every member file missing'      => [FALSE, FALSE, TRUE, ['feeda_v4', 'feedb_v4'], ''],
			'cross-list scope, every member file missing'    => [TRUE, FALSE, FALSE, ['feeda_v4', 'feedb_v4'], ''],
			'cross-list scope, the Custom List file missing' => [TRUE, FALSE, FALSE, ['Unread_custom_v4'], 'Y3VzdG9t'],
		];
	}

	/** @param list<string> $missing member files removed before the pass */
	#[DataProvider('readPathProvider')]
	public function testAMissingMemberFileKeepsTheAliasOnEveryReadPath(bool $crossList, bool $feedChanged, bool $emptyTable, array $missing, string $custom): void
	{
		$mirror = $custom === '' ? "192.0.2.1\n192.0.2.2\n" : "192.0.2.1\n192.0.2.2\n192.0.2.9\n";
		if ($emptyTable) {
			$this->emptyTable();
		}
		foreach ($missing as $member) {
			$this->assertTrue(unlink("{$this->tmp}/deny/{$member}.txt"));
		}

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], $custom, $mirror, $crossList, $feedChanged);

		$this->assertSame($mirror, $out['mirror'], 'the alias file is kept, not rebuilt from the member files that are left');
		// An empty table is loaded from the kept alias file (the last applied set) by a full replace; a table with
		// entries is left as it is. Neither is built from the member files that are left.
		$this->assertSame($emptyTable ? [self::ALIAS] : [], $out['lists'], 'the table is not replaced from members that could not be read');
		$this->assertSame($emptyTable ? [self::ALIAS => []] : [], $out['prev']);
		$this->assertSame([self::ALIAS], $out['registered'], 'the alias stays registered, so its rules stay');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now'], 'the member list is not recorded as applied');
	}

	/** With no alias file to keep, the members that are present are published as before. */
	public function testAMissingMemberFileWithNoAliasFilePublishesTheMembersThatArePresent(): void
	{
		$this->emptyTable();
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL);

		$this->assertSame("192.0.2.1\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['now'], 'the member list is still not recorded');
	}

	/** Control: cross-list scope with every member file present still rebuilds a stale alias file. */
	public function testCrossListWithEveryMemberFilePresentRebuildsTheAlias(): void
	{
		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n", TRUE);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
	}

	/** Control: an empty table with every member file present is refilled. */
	public function testAnEmptyTableWithEveryMemberFilePresentIsRefilled(): void
	{
		$this->emptyTable();

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([self::ALIAS => []], $out['prev'], 'an empty table is replaced, never given a delta');
	}

	/** Control: an alias with every row turned off and an empty table still loses its alias file. */
	public function testAnAliasWithEveryRowOffAndAnEmptyTableLosesItsAliasFile(): void
	{
		$this->emptyTable();

		$out = $this->runRegion(NULL, [['feeda', 'Disabled'], ['feedb', 'Disabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertFalse($out['mirror']);
		$this->assertSame([], $out['registered']);
	}
}
