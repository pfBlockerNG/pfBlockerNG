<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An IP alias is rebuilt when its member list changes, not only when a member's content changes.
 *
 * The alias-build region of sync_package_pfblockerng() reads the member lists only for an alias whose feed changed this
 * pass, whose pf table is empty, or under cross-list scope. A row turned off, deleted or moved to another group, or a
 * Custom List emptied, changes none of those, so the alias file (the table's mirror) kept the old member's entries.
 *
 * The region runs extracted from the real source, for one Deny group whose table is not empty and whose feeds did not
 * change this pass. The last applied pass's member list is the local record (pfb_alias_members_settle()).
 */
final class AliasMemberListChangeTest extends TestCase
{
	private const ALIAS = 'pfB_Probe_v4';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_list_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		// The table holds entries, so it is not empty: only a member-list change can rebuild it.
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\necho '   192.0.2.1'\necho '   192.0.2.2'\n");
		$this->assertTrue(chmod($pfctl, 0755));
		$GLOBALS['pfb']['pfctl'] = $pfctl;
		$GLOBALS['pfb']['aliasdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['dbdir'] = "{$this->tmp}/aliases";
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
		$GLOBALS['pfb']['supp_update'] = FALSE;
		$GLOBALS['pfb']['dup'] = PfbToggle::Off;

		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", "192.0.2.1\n");
		file_put_contents("{$this->tmp}/deny/feedb_v4.txt", "192.0.2.2\n");
		file_put_contents("{$this->tmp}/deny/Probe_custom_v4.txt", "192.0.2.9\n");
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
		foreach (['deny', 'aliases'] as $d) {
			foreach (glob("{$this->tmp}/{$d}/*") ?: [] as $f) {
				unlink($f);
			}
			rmdir("{$this->tmp}/{$d}");
		}
		unlink("{$this->tmp}/pfctl.sh");
		rmdir($this->tmp);
	}

	/**
	 * Run the region for one Deny group.
	 *
	 * @param list<array{string, string}> $rows   [header, state] per configured row
	 * @return array{lists: list<string>, mirror: string, prev: array<string, list<string>>, whole: array<string, true>}
	 */
	private function runRegion(?string $lastMembers, array $rows, string $custom, string $mirror): array
	{
		if ($lastMembers !== NULL) {
			$this->assertTrue(pfb_alias_members_settle([self::ALIAS => $lastMembers], TRUE));
		}
		file_put_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt', $mirror);

		$list = ['aliasname' => 'Probe', 'action' => 'Deny_Both', 'custom' => $custom, 'row' => []];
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
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_prev_sets, $pfb_alias_replace_whole];
		};
		[$lists, $prev, $whole] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'mirror' => (string) file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'prev'   => $prev,
			'whole'  => $whole,
		];
	}

	/** @return array<string, array{?string, list<array{string, string}>, string, string, string}> */
	public static function memberChangeProvider(): array
	{
		$both = "192.0.2.1\n192.0.2.2\n";
		return [
			'a row turned off'            => ['feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Disabled']], '', $both, "192.0.2.1\n"],
			'a row deleted'               => ['feeda_v4,feedb_v4,', [['feeda', 'Enabled']], '', $both, "192.0.2.1\n"],
			'a row moved in'              => ['feeda_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n", $both],
			'the Custom List emptied'     => ['feeda_v4,Probe_custom_v4,', [['feeda', 'Enabled']], '', "192.0.2.1\n192.0.2.9\n", "192.0.2.1\n"],
			'every row turned off'        => ['feeda_v4,feedb_v4,', [['feeda', 'Disabled'], ['feedb', 'Disabled']], '', $both, ''],
			'no record, a row turned off' => [NULL, [['feeda', 'Enabled'], ['feedb', 'Disabled']], '', $both, "192.0.2.1\n"],
			'no record, every row off'    => [NULL, [['feeda', 'Disabled'], ['feedb', 'Disabled']], '', $both, ''],
		];
	}

	/** @param list<array{string, string}> $rows */
	#[DataProvider('memberChangeProvider')]
	public function testAChangedMemberListRebuildsTheAlias(?string $last, array $rows, string $custom, string $mirror, string $expected): void
	{
		$out = $this->runRegion($last, $rows, $custom, $mirror);

		$this->assertSame($expected, $out['mirror'], 'the alias file must hold exactly the current members');
		$this->assertSame([self::ALIAS], $out['lists'], 'the rebuilt alias must be applied to its table this pass');
		// The table held the old alias file, so the De-Duplication family load knows what it held without reading it.
		$this->assertSame([self::ALIAS => pfb_canonical_alias_set($mirror)], $out['prev'], 'the set the alias file held before this pass is kept');
		$this->assertSame([self::ALIAS => TRUE], $out['whole'], 'the rebuilt alias is replaced whole in its table, never by a delta');
	}

	/**
	 * Only a member-list change may rebuild, never a reordered list, and an alias with no recorded list only when its
	 * alias file disagrees with its members.
	 *
	 * @return array<string, array{?string, string}>
	 */
	public static function noRebuildProvider(): array
	{
		return [
			// The member files hold an entry the mirror lacks, so a needless rebuild would show in the mirror.
			'the same members in another order'          => ['feedb_v4,feeda_v4,', "192.0.2.1\n"],
			'no record, the alias file holds its members' => [NULL, "192.0.2.1\n192.0.2.2\n"],
		];
	}

	#[DataProvider('noRebuildProvider')]
	public function testAnUnchangedMemberListDoesNotRebuild(?string $last, string $mirror): void
	{
		$out = $this->runRegion($last, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', $mirror);

		$this->assertSame($mirror, $out['mirror'], 'the alias must not be rebuilt from its members');
		$this->assertSame([], $out['lists'], 'no feed and no member changed: the content gate skips the alias');
		$this->assertSame([], $out['whole'], 'an alias that is not rebuilt is not marked to be replaced whole');
	}

	public function testAnAliasWithNoRecordHasNoRecordedList(): void
	{
		$this->assertTrue(pfb_alias_members_settle(['pfB_Other_v4' => 'feeda_v4,'], TRUE));

		$this->assertNull(pfb_alias_members_changed(self::ALIAS, 'feeda_v4,'));
	}
}
