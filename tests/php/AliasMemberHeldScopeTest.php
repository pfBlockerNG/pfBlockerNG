<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Only an alias that is kept as it is holds its recorded member list and member files.
 *
 * With a member file missing and no alias file to keep, the members present are published and the table replaced from
 * them. That alias applied something, so it does not keep its old entry: the next pass has no entry for it and compares
 * the alias file with the member files, which brings back the missing member once its file returns. An alias whose file
 * could not be written records neither its member list nor its member files this pass, and a member file that cannot be
 * read is not recorded as a file.
 */
final class AliasMemberHeldScopeTest extends TestCase
{
	private const ALIAS = 'pfB_Scope_v4';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_scope_' . getmypid() . '_' . uniqid();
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
		file_put_contents("{$this->tmp}/deny/Scope_custom_v4.txt", "192.0.2.9\n");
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

		$list = ['aliasname' => 'Scope', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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

	private function emptyTableNow(): void
	{
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\nexit 0\n");
	}

	public function testAnAliasPublishedFromThePresentMembersIsNotHeld(): void
	{
		$this->emptyTableNow();
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', NULL, FALSE, FALSE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n", $out['mirror'], 'no alias file to keep: the members present are published');
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([], $out['held'], 'it applied something, so it does not keep its old entry');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['files']);
	}

	/** The next pass, with every file back, has no entry and compares the alias file with the member files. */
	public function testThePublishedAliasRegainsTheMissingMemberOnceItsFileReturns(): void
	{
		file_put_contents("{$GLOBALS['pfb']['dbdir']}/pfb_alias_members.json", "{}\n");

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n");

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['lists']);
	}

	public function testAnAliasFileThatCannotBeWrittenRecordsNoMemberFiles(): void
	{
		$this->assertTrue(pfb_alias_members_settle([self::ALIAS => 'feeda_v4,'], TRUE, [self::ALIAS => ['feeda_v4']]));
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
		$this->assertSame([self::ALIAS], $out['held']);
		$this->assertArrayNotHasKey(self::ALIAS, $out['files'], 'the files of this pass are not recorded; the held entry is carried at the end');
	}

	public function testAMemberFileThatCannotBeReadIsNotRecordedAsAFile(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root reads a member file of mode 0000; the ci image runs as root');
		}
		$this->assertTrue(chmod("{$this->tmp}/deny/feedb_v4.txt", 0000));
		try {
			$out = $this->runRegion('feeda_v4,', [['feeda', 'Enabled']], '', "192.0.2.1\n");
			$files = pfb_alias_members_with_files("{$this->tmp}/deny", 'feeda_v4,feedb_v4,');
		} finally {
			chmod("{$this->tmp}/deny/feedb_v4.txt", 0644);
		}

		$this->assertSame([self::ALIAS => ['feeda_v4']], $out['files']);
		$this->assertSame(['feeda_v4'], $files, 'an unreadable member file is not a file');
	}
}
