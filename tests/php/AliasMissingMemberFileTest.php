<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A member file that is missing is not an empty member.
 *
 * The member-list check rebuilds an IP alias from its member files when its member list changed since the last applied
 * pass, or, with no recorded list, when the alias file disagrees with the member files. A member that should have a file
 * can have none: a RAM-disk boot restores the alias files but not the member files, and a list that is not due, held, at
 * its failure threshold or whose download failed is not staged again. Reading such a member as empty would rewrite the
 * alias file without its entries, replace the table from it, and record the member list as applied, so the table would
 * stay short until the list is next due.
 *
 * With a member file missing, the alias file and the table are kept as they are and the member list is not recorded; the
 * next pass that finds every member file checks again. An alias with every row turned off has no member that should have
 * a file, so it is still emptied.
 *
 * The alias-build region runs extracted from the real source, for one Deny group whose table is not empty and whose
 * feeds did not change this pass.
 */
final class AliasMissingMemberFileTest extends TestCase
{
	private const ALIAS = 'pfB_Missing_v4';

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
		$end = strpos($src, "// Add '[s]' to Alias descriptions", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'alias-build region start not found');
		self::assertNotFalse($end, 'alias-build region end not found');
		// The region ends inside the open else of the empty-alias check; close it.
		self::$region = substr($src, $start, $end - $start) . "\n}\n";
	}

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_missing_member_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'save'] as $k) {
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

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
		file_put_contents("{$this->tmp}/deny/Missing_custom_v4.txt", "192.0.2.9\n");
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
			$had[] = 'Missing_custom_v4';
		}
		sort($had);
		$record['member_files'][self::ALIAS] = $had;
		$this->assertNotFalse(file_put_contents($path, json_encode($record) . "\n"));
	}

	/**
	 * Run the region for one Deny group.
	 *
	 * @param list<array{string, string}> $rows [header, state] per configured row
	 * @return array{lists: list<string>, prev: array<string, list<string>>, now: array<string, string>, mirror: string, update: bool}
	 */
	private function runRegion(?string $lastMembers, array $rows, string $custom, string $mirror): array
	{
		if ($lastMembers !== NULL) {
			$this->assertTrue(pfb_alias_members_settle([self::ALIAS => $lastMembers], TRUE));
		}
		$this->hadFiles($rows, $custom);
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);

		$list = ['aliasname' => 'Missing', 'action' => 'Deny_Both', 'custom' => $custom, 'row' => []];
		foreach ($rows as [$header, $state]) {
			$list['row'][] = ['header' => $header, 'url' => "/var/db/pfblockerng/{$header}.txt", 'state' => $state];
		}

		$run = static function (array $list, string $folder): array {
			global $pfb;
			$vtype = '_v4';
			$alias = self::ALIAS;
			$pfbfolder = $folder;
			$pfbadv = TRUE;
			$pfb_cross_list = FALSE;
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
			'mirror' => (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'update' => $update,
		];
	}

	/** @return array<string, array{?string, list<array{string, string}>, string, string, list<string>}> */
	public static function missingMemberProvider(): array
	{
		$both = "192.0.2.1\n192.0.2.2\n";
		$rows = [['feeda', 'Enabled'], ['feedb', 'Enabled']];
		return [
			'no member-list entry, every member file missing'       => [NULL, $rows, '', $both, ['feeda_v4', 'feedb_v4']],
			'no member-list entry, one member file missing'         => [NULL, $rows, '', $both, ['feedb_v4']],
			'no member-list entry, the Custom List file missing'    => [NULL, $rows, 'Y3VzdG9t', "{$both}192.0.2.9\n", ['Missing_custom_v4']],
			'a changed member list, a member file missing' => ['feeda_v4,', $rows, '', "192.0.2.1\n", ['feedb_v4']],
			'a changed member list, every file missing'  => ['feeda_v4,', $rows, '', "192.0.2.1\n", ['feeda_v4', 'feedb_v4']],
		];
	}

	/**
	 * @param list<array{string, string}> $rows
	 * @param list<string>                $missing member files removed before the pass
	 */
	#[DataProvider('missingMemberProvider')]
	public function testAMissingMemberFileKeepsTheAliasAndItsTable(?string $last, array $rows, string $custom, string $mirror, array $missing): void
	{
		foreach ($missing as $member) {
			$this->assertTrue(unlink("{$this->tmp}/deny/{$member}.txt"));
		}

		$out = $this->runRegion($last, $rows, $custom, $mirror);

		$this->assertSame($mirror, $out['mirror'], 'a missing member file is not an empty member: the alias file stays as it is');
		$this->assertSame([], $out['lists'], 'the table is not replaced from members that could not be read');
		$this->assertSame([], $out['prev']);
		$this->assertSame([], $out['whole']);
		$this->assertFalse($out['update'], 'nothing is rebuilt from the members that are left');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now'], 'the member list is not recorded as applied');
	}

	/** Control: with every member file present and no record, an alias file that lacks a member is still rebuilt. */
	public function testWithEveryMemberFilePresentTheDisagreeingAliasIsRebuilt(): void
	{
		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n");

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
	}

	/** Control: a changed member list with every file present is still rebuilt and recorded. */
	public function testAChangedMemberListWithEveryFilePresentIsRebuilt(): void
	{
		$out = $this->runRegion('feeda_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n");

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertReplacedWhole($out, 'replace the table, never a delta');
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
	}

	/** Control: an alias with every row turned off has no member that should have a file, so it is still emptied. */
	public function testAnAliasWithEveryRowTurnedOffIsStillEmptied(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feeda_v4.txt"));
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion(NULL, [['feeda', 'Disabled'], ['feedb', 'Disabled']], '', "192.0.2.1\n192.0.2.2\n");

		$this->assertSame('', $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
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
