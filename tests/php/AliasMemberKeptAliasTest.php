<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An alias kept as it is, because a member that had a member file in the last applied pass has none now.
 *
 * Its table is never shortened from the members that are left. When the table is empty (flushed or killed outside a
 * pass), it is loaded from the kept alias file, the last applied state, by a full replace. Each pass that keeps an alias
 * names it and its missing members in the log and the error log, since the other members' updates wait for that file.
 *
 * The alias-build region runs extracted from the real source, up to the alias registration.
 */
final class AliasMemberKeptAliasTest extends TestCase
{
	private const ALIAS = 'pfB_Kept_v4';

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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_kept_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/deny", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		$this->assertTrue(mkdir("{$this->tmp}/db", 0777, TRUE));
		foreach (['pfctl', 'aliasdir', 'dbdir', 'supp', 'supp_update', 'dup', 'save', 'weblocal', 'log', 'errlog'] as $k) {
			$this->savedPfb[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['save']);
		$GLOBALS['pfb']['log'] = "{$this->tmp}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->tmp}/error.log";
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
		file_put_contents("{$this->tmp}/deny/Kept_custom_v4.txt", "192.0.2.9\n");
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
		foreach (["{$this->tmp}/pfctl.sh", "{$this->tmp}/pfblockerng.log", "{$this->tmp}/error.log"] as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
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

		$list = ['aliasname' => 'Kept', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** The last applied pass had both member files; feedb's is gone now, and the alias file holds the applied set. */
	private function keptRun(bool $emptyTable): array
	{
		if ($emptyTable) {
			$this->emptyTableNow();
		}
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		return $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n", FALSE, TRUE, ['feeda_v4', 'feedb_v4']);
	}

	public function testAKeptAliasWithAnEmptyTableIsLoadedFromItsAliasFile(): void
	{
		$out = $this->keptRun(TRUE);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'the kept alias file is not rewritten');
		$this->assertSame([self::ALIAS], $out['lists'], 'the empty table is loaded from it');
		$this->assertSame([self::ALIAS => []], $out['prev'], 'by a full replace, never a delta');
		$this->assertSame([self::ALIAS], $out['held'], 'the alias still keeps its recorded entry');
		$this->assertArrayNotHasKey(self::ALIAS, $out['now']);
	}

	public function testAKeptAliasWithEntriesInItsTableIsLeftAsItIs(): void
	{
		$out = $this->keptRun(FALSE);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror']);
		$this->assertSame([], $out['lists'], 'the table already holds the applied set');
		$this->assertSame([], $out['prev']);
		$this->assertSame([self::ALIAS], $out['held']);
	}

	/** @return array<string, array{bool}> */
	public static function tableProvider(): array
	{
		return ['entries in the table' => [FALSE], 'an empty table' => [TRUE]];
	}

	#[DataProvider('tableProvider')]
	public function testEachPassThatKeepsAnAliasNamesItAndItsMissingMembersInTheLogs(bool $emptyTable): void
	{
		$this->keptRun($emptyTable);

		$this->assertSame(1, preg_match('/^.*\[ ' . self::ALIAS . ' \] Kept as it is: no member file for (.+?);.*$/m', $this->log(), $m), $this->log());
		$this->assertSame('feedb_v4', $m[1], 'it names the member whose file is missing, and only that one');
		$this->assertStringContainsString($m[0], (string) @file_get_contents($GLOBALS['pfb']['errlog']), 'also in the error log');
	}

	public function testAnAliasThatIsNotKeptLogsNoHold(): void
	{
		$this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n", FALSE, TRUE, ['feeda_v4', 'feedb_v4']);

		$this->assertStringNotContainsString('Kept as it is', $this->log());
	}

	public function testAMemberWithNoFileInTheLastAppliedPassIsNotNamed(): void
	{
		$this->assertTrue(unlink("{$this->tmp}/deny/feedb_v4.txt"));
		$this->assertTrue(unlink("{$this->tmp}/deny/feeda_v4.txt"));
		$this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], '', "192.0.2.1\n192.0.2.2\n", FALSE, TRUE, ['feedb_v4']);

		$this->assertSame(1, preg_match('/\[ ' . self::ALIAS . ' \] Kept as it is: no member file for (.+?);/', $this->log(), $m), $this->log());
		$this->assertSame('feedb_v4', $m[1], 'feeda had no member file in the last applied pass, so it is not missing');
	}
}
