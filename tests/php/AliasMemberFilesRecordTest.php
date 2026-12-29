<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A member whose file is gone counts as missing only when it had a member file in the last applied pass.
 *
 * The record of the last applied pass lists, beside each alias's member list, the members that had a member file. A
 * member that had one and has none now (a RAM-disk boot, a list not staged again) is missing, and the alias is kept as
 * it is. A member that had none (a Custom List that yields no addresses, a feed row whose download holds no addresses,
 * a member just added) is not missing: the alias is built from the files that exist, as before. With no record at all
 * (the first pass) a member whose file is absent is not missing. A file that is there but cannot be read is missing.
 */
final class AliasMemberFilesRecordTest extends TestCase
{
	private const ALIAS = 'pfB_Files_v4';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_files_' . getmypid() . '_' . uniqid();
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
		file_put_contents("{$this->tmp}/deny/Files_custom_v4.txt", "192.0.2.9\n");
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

		$list = ['aliasname' => 'Files', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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

	private function feedChangedTo(string $content): void
	{
		file_put_contents("{$this->tmp}/deny/feeda_v4.txt", $content);
	}

	/** (a) A Custom List that yields no addresses has no file; the alias still takes a feed change. */
	public function testACustomListWithNoAddressesDoesNotHoldTheAlias(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/Files_custom_v4.txt"), 'setup: the Custom List yields no addresses, so it has no file');
		$this->feedChangedTo("192.0.2.1\n192.0.2.3\n");

		$out = $this->runRegion('feeda_v4,feedb_v4,Files_custom_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], 'Y3VzdG9t',
			"192.0.2.1\n192.0.2.2\n", FALSE, TRUE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n192.0.2.2\n192.0.2.3\n", $out['mirror'], 'the feed change reaches the alias file');
		$this->assertSame([self::ALIAS], $out['lists'], 'and its table');
		$this->assertSame([], $out['held']);
		$this->assertSame([self::ALIAS => ['feeda_v4', 'feedb_v4']], $out['files'], 'the Custom List is recorded with no file');
	}

	/** (a) The same alias takes a member-list change. */
	public function testACustomListWithNoAddressesLetsAMemberChangeThrough(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/Files_custom_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,Files_custom_v4,', [['feeda', 'Enabled'], ['feedb', 'Disabled']], 'Y3VzdG9t',
			"192.0.2.1\n192.0.2.2\n", FALSE, FALSE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n", $out['mirror'], 'the row turned off leaves the alias file');
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([self::ALIAS => 'feeda_v4,Files_custom_v4,'], $out['now']);
	}

	/** (b) A feed row whose download held no addresses has no file; the alias still takes a feed change and a member change. */
	public function testAFeedRowWithNoAddressesDoesNotHoldTheAlias(): void
	{
		$rows = [['feeda', 'Enabled'], ['feedb', 'Enabled'], ['feedc', 'Enabled']];
		$this->feedChangedTo("192.0.2.1\n192.0.2.3\n");

		$out = $this->runRegion('feeda_v4,feedb_v4,feedc_v4,', $rows, '', "192.0.2.1\n192.0.2.2\n", FALSE, TRUE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n192.0.2.2\n192.0.2.3\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([], $out['held']);

		$out = $this->runRegion('feeda_v4,feedb_v4,feedc_v4,', [['feeda', 'Enabled'], ['feedc', 'Enabled']], '', NULL, FALSE, FALSE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n192.0.2.3\n", $out['mirror'], 'a row turned off still leaves the alias file');
		$this->assertSame([self::ALIAS], $out['lists']);
	}

	/** (c) A member that had a file in the last applied pass and has none now holds the alias. */
	public function testAMemberThatLostItsFileHoldsTheAlias(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n", TRUE, FALSE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([], $out['lists']);
		$this->assertSame([self::ALIAS], $out['held']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['files']);
	}

	/** (d) With no record at all (the first pass), no member is missing. */
	public function testWithNoRecordNoMemberIsMissing(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n", TRUE);

		$this->assertSame([], $out['held'], 'nothing recorded a file for it');
		$this->assertSame([self::ALIAS => 'feeda_v4,feedb_v4,'], $out['now']);
		$this->assertSame([self::ALIAS => ['feeda_v4']], $out['files'], 'only the member with a file is recorded with one');
	}

	public function testTheRecordHoldsTheMembersThatHadFiles(): void
	{
		$this->assertTrue(pfb_alias_members_settle(['pfB_Z_v4' => 'b,a,', 'pfB_A_v4' => 'c,'], TRUE, ['pfB_Z_v4' => ['b', 'a', 'a'], 'pfB_A_v4' => []]));

		$this->assertSame("{\"pfB_A_v4\":[\"c\"],\"pfB_Z_v4\":[\"a\",\"b\"],\"member_files\":{\"pfB_A_v4\":[],\"pfB_Z_v4\":[\"a\",\"b\"]}}\n",
			file_get_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json"));
		$this->assertSame(['pfB_Z_v4' => ['a', 'b']], pfb_alias_member_files_recorded(['pfB_Z_v4', 'pfB_None_v4']));
		$this->assertTrue(pfb_alias_members_settle(['pfB_Z_v4' => 'a,'], FALSE, ['pfB_Z_v4' => []]));
		$this->assertSame(['pfB_Z_v4' => ['a', 'b']], pfb_alias_member_files_recorded(['pfB_Z_v4']), 'a pass that applied nothing keeps the files');
	}

	public function testAMissingMemberIsOneThatHadAFile(): void
	{
		$folder = "{$this->tmp}/deny";
		$this->assertTrue(unlink("{$folder}/feedb_v4.txt"));

		$this->assertFalse(pfb_alias_members_missing($folder, 'feeda_v4,feedb_v4,', []), 'nothing had a file');
		$this->assertFalse(pfb_alias_members_missing($folder, 'feeda_v4,feedb_v4,', ['feeda_v4']), 'feedb had no file');
		$this->assertTrue(pfb_alias_members_missing($folder, 'feeda_v4,feedb_v4,', ['feeda_v4', 'feedb_v4']));
		$this->assertSame(['feeda_v4'], pfb_alias_members_with_files($folder, 'feedb_v4,feeda_v4,'));
	}

	public function testThePassStartsWithNoMemberFilesRecorded(): void
	{
		$this->assertSame(1, preg_match('/\n\t\$pfb_alias_member_files_now\t= (.+?);/', self::$src, $m));
		$this->assertSame([], eval("return {$m[1]};"));
	}

	/** Held aliases keep their recorded files too, and the files go into the same record write. */
	public function testHeldAliasesKeepTheirFilesInTheRecordWrite(): void
	{
		$this->assertSame(1, preg_match('/\n\t(\$pfb_alias_member_files_now \+= .+?;)\n/', self::$src, $m));
		$this->assertSame(1, preg_match('/pfb_alias_members_settle\(\$pfb_alias_members_now, .+?, \$pfb_alias_member_files_now\);/', self::$src));
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,feedb_v4,'], TRUE, [self::ALIAS => ['feeda_v4', 'feedb_v4']]));
		$pfb_alias_member_files_now = ['pfB_Other_v4' => ['x']];
		$pfb_alias_members_held = [self::ALIAS, 'pfB_New_v4'];
		eval($m[1]);

		$this->assertSame(['pfB_Other_v4' => ['x'], self::ALIAS => ['feeda_v4', 'feedb_v4']], $pfb_alias_member_files_now);
	}
}
