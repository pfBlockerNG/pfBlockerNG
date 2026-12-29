<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A member file that is there but cannot be read keeps the alias (issue #5083).
 *
 * A directory stands in for the member file: it exists, and a directory can be read, but it is not a file of addresses.
 * The alias file and the table stay as they are, with or without an earlier record, and the log names that member.
 * The alias-build region runs extracted from the real source, up to the alias registration.
 */
final class AliasUnreadableMemberTest extends TestCase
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
		$this->tmp = sys_get_temp_dir() . '/pfb_member_unread_' . getmypid() . '_' . uniqid();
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

		// The table holds entries, so only the member-list check can rebuild it.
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

	/** A directory in the member file's place: it exists, and it is not a list of addresses. */
	private function standInForMemberFile(): void
	{
		$path = "{$this->tmp}/deny/feedb_v4.txt";
		$this->assertTrue(unlink($path));
		$this->assertTrue(mkdir($path));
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
	 * @param list<string>|null $had
	 * @return array{lists: list<string>, now: array<string, string>, mirror: string|false, held: list<string>, files: array<string, list<string>>}
	 */
	private function runRegion(?string $lastMembers, array $rows, ?string $mirror, bool $crossList, ?array $had, string $custom = ''): array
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

		$list = ['aliasname' => 'Unread', 'action' => 'Deny_Both', 'custom' => $custom, 'stateremoval' => 'enabled', 'row' => []];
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
			foreach ([0] as $pfb_test_iter) {
				eval(self::$region);
			}
			return [$pfb_alias_lists, $pfb_alias_members_now, $pfb_alias_members_held, $pfb_alias_member_files_now];
		};
		[$lists, $now, $held, $files] = $run($list, "{$this->tmp}/deny");

		return [
			'lists'  => $lists,
			'now'    => $now,
			'mirror' => @file_get_contents("{$GLOBALS['pfb']['aliasdir']}/" . self::ALIAS . '.txt'),
			'held'   => $held,
			'files'  => $files,
		];
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	public function testAnUnreadableMemberFileWithNoRecordKeepsTheAlias(): void
	{
		$this->standInForMemberFile();
		$folder = "{$this->tmp}/deny";
		$members = 'feeda_v4,feedb_v4,';

		$this->assertTrue(pfb_alias_members_missing($folder, $members, []),
			'a member file that is there but cannot be read is missing even with no earlier record');
		$this->assertSame(['feeda_v4'], pfb_alias_members_with_files($folder, $members),
			'a member file that cannot be read is not stored as one that had a file');

		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", TRUE, NULL);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'the alias file is not rebuilt without that member');
		$this->assertSame([], $out['lists'], 'the table is left as it is');
		$this->assertSame([self::ALIAS], $out['held'], 'the alias keeps its last recorded entry');
		$this->assertArrayNotHasKey(self::ALIAS, $out['files']);
		$this->assertStringContainsString('feedb_v4', $this->log(), 'the log names the file');
	}

	public function testAnUnreadableMemberFileWithARecordKeepsTheAlias(): void
	{
		$this->standInForMemberFile();
		$folder = "{$this->tmp}/deny";

		$this->assertTrue(pfb_alias_members_missing($folder, 'feeda_v4,feedb_v4,', ['feeda_v4', 'feedb_v4']),
			'a member file that is there but cannot be read is missing when an earlier pass recorded it too');

		$out = $this->runRegion('feeda_v4,feedb_v4,', [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n192.0.2.2\n", TRUE, ['feeda_v4', 'feedb_v4']);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'the alias file is not rebuilt without that member');
		$this->assertSame([], $out['lists'], 'the table is left as it is');
		$this->assertSame([self::ALIAS], $out['held']);
		$this->assertStringContainsString('feedb_v4', $this->log(), 'the log names the file');
	}

	public function testAReadableMemberFileStillUpdatesTheAlias(): void
	{
		$out = $this->runRegion(NULL, [['feeda', 'Enabled'], ['feedb', 'Enabled']], "192.0.2.1\n", TRUE, NULL);

		$this->assertSame("192.0.2.1\n192.0.2.2\n", $out['mirror'], 'a member file that can be read still updates the alias');
		$this->assertSame([self::ALIAS], $out['lists']);
		$this->assertSame([], $out['held']);
		$this->assertStringNotContainsString('Kept as it is', $this->log());
	}

	/** The Custom List of a group has a member file of its own. */
	public function testACustomListIsReadAndAnUnreadableOneKeepsTheAlias(): void
	{
		$rows   = [['feeda', 'Enabled']];
		$custom = base64_encode("192.0.2.77\n");
		$file   = "{$this->tmp}/deny/Unread_custom_v4.txt";
		file_put_contents($file, "192.0.2.77\n");
		$out = $this->runRegion(NULL, $rows, "192.0.2.1\n", TRUE, NULL, $custom);
		$this->assertSame("192.0.2.1\n192.0.2.77\n", $out['mirror']);

		$this->assertTrue(unlink($file) && mkdir($file));
		$out = $this->runRegion(NULL, $rows, "192.0.2.1\n192.0.2.77\n", TRUE, NULL, $custom);
		$this->assertSame("192.0.2.1\n192.0.2.77\n", $out['mirror']);
		$this->assertSame([self::ALIAS], $out['held']);
		rmdir($file);
	}
}
