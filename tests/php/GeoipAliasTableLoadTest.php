<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5211: a GeoIP alias whose alias file changed, or whose table is empty, is loaded into its table in the same
 * update pass, as an IP-list alias is, also when no firewall rule changed and the pass launches no filter reload.
 *
 * Real update passes on a temp tree (UpdatePassTrait): the continent Africa as an Alias Deny group of the country file
 * ZZ_v4, beside the IP-list group Watch. Neither makes a firewall rule, so no pass here changes a rule.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class GeoipAliasTableLoadTest extends TestCase
{
	use UpdatePassTrait;

	private const CONTINENT = 'pfB_Africa_v4';
	private const ALIAS     = 'pfB_Watch_v4';

	private function africa(string $address, string $action = 'Alias_Deny'): void
	{
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		@mkdir("{$this->dir}/cc");
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "{$address}\n");
		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => $action, 'countries4' => 'ZZ', 'countries6' => '',
			'aliaslog' => 'enabled', 'stateremoval' => 'enabled', 'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '',
			'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '']);
	}

	/** pf lists $tables, and each of them holds $address. */
	private function tablesHold(string $address, string ...$tables): void
	{
		file_put_contents("{$this->dir}/tables", implode("\n", $tables) . "\n");
		$dir = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> {$dir}/pfctl.log\n"
			. "[ \"\$1\" = -s ] && cat {$dir}/tables 2>/dev/null\n"
			. "[ \"\$1\" = -t ] && [ \"\$4\" = show ] && grep -qx \"\$2\" {$dir}/tables 2>/dev/null && echo {$address}\nexit 0\n");
	}

	private function pfctlLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}

	/** The pfctl call that loads the continent's table from its alias file. */
	private function continentLoad(): string
	{
		return '-t ' . self::CONTINENT . " -T replace -f {$this->dir}/aliastables/" . self::CONTINENT . '.txt';
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	public function testAChangedContinentIsLoadedIntoItsTableWhenNoRuleChanged(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'before: nothing changed, no reload; log: ' . $this->log());
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(), 'before: an unchanged continent is not loaded again');

		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertSame('192.0.2.9', trim((string) file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'given: the pass wrote the changed continent file');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the changed continent is loaded into its table in the same pass; log: ' . $this->log());
	}

	public function testAContinentWhoseTableIsEmptyIsLoadedWhenNoRuleChanged(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		// pf holds the group's table but not the continent's (flushed outside a pass).
		$this->tablesHold('192.0.2.1', self::ALIAS);

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the continent\'s empty table is loaded from its alias file in the same pass; log: ' . $this->log());
	}

	/**
	 * pf lists $tables; each table shows what "{$this->dir}/show.<table>" holds, and a table with a "refuse.<table>"
	 * file refuses its load.
	 */
	private function pfPerTable(string ...$tables): void
	{
		file_put_contents("{$this->dir}/tables", implode("\n", $tables) . "\n");
		$dir = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> {$dir}/pfctl.log\n"
			. "[ \"\$1\" = -s ] && cat {$dir}/tables 2>/dev/null\n"
			. "[ \"\$1\" = -t ] && [ \"\$4\" = show ] && cat {$dir}/show.\"\$2\" 2>/dev/null\n"
			. "[ \"\$1\" = -t ] && [ \"\$4\" = replace ] && [ -e {$dir}/refuse.\"\$2\" ] && { echo 'pfctl: Table does not exist.' >&2; exit 1; }\n"
			. "exit 0\n");
	}

	private function deDuplicationOn(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_dup', 'on');
	}

	public function testAContinentThatKeptEntriesForARefusedTableIsPublishedAgainOnceTheTableLoads(): void
	{
		// With De-Duplication on, the family load adds to a continent's alias file what its table held and a refused
		// table of its family lacks. Once that table loads, the continent's alias file goes back to its own data.
		$this->deDuplicationOn();
		$this->africa('192.0.2.7', 'Deny_Both');
		$group = self::group('Watch', 'Deny_Both', '192.0.2.7');
		$this->updatePass(TRUE, $group);
		// The group's table is gone and refuses its load; the continent's table holds its old data.
		$this->pfPerTable(self::CONTINENT);
		file_put_contents("{$this->dir}/show." . self::CONTINENT, "192.0.2.7\n");
		file_put_contents("{$this->dir}/refuse." . self::ALIAS, '');
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		$this->assertSame(['192.0.2.7', '192.0.2.9'], pfb_canonical_alias_set((string) file_get_contents($file)),
		    'given: the continent keeps the entry the refused table lacks; log: ' . $this->log());

		unlink("{$this->dir}/refuse." . self::ALIAS);
		$this->pfPerTable(self::CONTINENT, self::ALIAS);
		file_put_contents("{$this->dir}/show." . self::CONTINENT, "192.0.2.7\n192.0.2.9\n");
		file_put_contents("{$this->dir}/show." . self::ALIAS, "192.0.2.7\n");
		$this->updatePass(TRUE, $group);
		$this->assertSame('192.0.2.9', trim((string) file_get_contents($file)), 'the alias file holds the continent\'s data again; log: ' . $this->log());
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(), 'the continent\'s table is loaded from it; log: ' . $this->log());

		@unlink("{$this->dir}/pfctl.log");
		$this->updatePass(TRUE, $group);
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(), 'the next quiet pass leaves the continent as it is');
	}

	public function testAQuietPassLeavesAContinentAsItIsWhenDeDuplicationRewroteItsFile(): void
	{
		// The De-Duplication pass rewrites a continent's file sorted, after its alias file was published from it.
		$this->deDuplicationOn();
		$script = "{$this->dir}/bin/pfblockerng.sh";
		$file   = escapeshellarg("{$this->dir}/deny/" . self::CONTINENT . '.txt');
		file_put_contents($script, "#!/bin/sh\n[ \"\$1\" = recompute ] && [ -e {$file} ] && sort -r {$file} > {$file}.t && mv {$file}.t {$file}\nexit 0\n");
		chmod($script, 0755);
		$GLOBALS['pfb']['script'] = $script;
		$this->africa("192.0.2.8\n192.0.2.9");
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->assertSame("192.0.2.9\n192.0.2.8\n", (string) @file_get_contents("{$this->dir}/deny/" . self::CONTINENT . '.txt'),
		    'given: the De-Duplication pass rewrote the continent file; log: ' . $this->log());
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);

		$this->updatePass(TRUE, $group);

		$this->assertStringNotContainsString('Changes found', $this->log(), 'nothing changed, so the continent is not published again');
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(), 'nor loaded again');
	}

	public function testAChangedContinentWhoseAliasFileCannotBePublishedIsNotLoadedUntilItIs(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		unlink($file);
		$this->assertTrue(mkdir($file), 'setup: a folder in the alias file\'s place makes its publication fail');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(),
		    'a continent whose alias file was not published is not loaded from it; log: ' . $this->log());
		$this->assertNotContains(self::CONTINENT, $GLOBALS['pfb']['changed_ip_aliases'], 'nor reported as changed');

		rmdir($file);
		$this->updatePass(TRUE, $group);
		$this->assertSame('192.0.2.9', trim((string) @file_get_contents($file)), 'the next pass publishes the change; log: ' . $this->log());
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(), 'and loads it; log: ' . $this->log());
	}

	public function testAChangedContinentWhoseAliasFileCannotBePublishedIsNotLoadedBeforeARuleChangeReload(): void
	{
		$this->africa('192.0.2.8', 'Deny_Inbound');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		$this->updatePass(TRUE, $group);
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		unlink($file);
		$this->assertTrue(mkdir($file), 'setup: a folder in the alias file\'s place makes its publication fail');
		config_set_path('installedpackages/pfblockerngafrica/config/0/aliaslog', 'disabled');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'given: the rule changed, so the pass reloads the filter; log: ' . $this->log());
		$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(),
		    'a continent whose alias file was not published is not loaded from it before the reload; log: ' . $this->log());
	}

	public function testAContinentGivenThePlaceholderIsLoadedWhenNoRuleChanged(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		// The continent's data cannot be built this pass, and its file is gone, so it gets the placeholder.
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/missing/pfb_continent";
		unlink("{$this->dir}/deny/" . self::CONTINENT . '.txt');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertStringContainsString('Found no unique IPs', $this->log(), 'given: the continent got the placeholder');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(), 'its table is loaded from it; log: ' . $this->log());
	}

	public function testAContinentWhoseTableIsEmptyIsLoadedWhenItsDataCannotBeBuiltThisPass(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		// pf holds the group's table but not the continent's, and the continent's data cannot be built this pass.
		$this->tablesHold('192.0.2.1', self::ALIAS);
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/missing/pfb_continent";

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertSame('192.0.2.8', trim((string) @file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'given: the alias file holds the continent\'s last data');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the continent\'s empty table is loaded from its alias file in the same pass; log: ' . $this->log());
	}

	public function testAContinentWhoseTableIsEmptyIsLoadedFromItsLastDataWhenItsNewDataCannotBeSaved(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		// pf holds the group's table but not the continent's; the continent's new data cannot be saved this pass.
		$this->tablesHold('192.0.2.1', self::ALIAS);
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		$orig = "{$this->dir}/orig/" . self::CONTINENT . '.orig';
		@unlink($orig);
		$this->assertTrue(mkdir($orig), 'setup: a folder in the place of the saved data makes the save fail');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertSame('192.0.2.8', trim((string) @file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'given: the alias file holds the continent\'s last data');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the continent\'s empty table is loaded from its last data in the same pass; log: ' . $this->log());
	}

	public function testAnEmptyContinentTableIsLoadedFromItsAliasFileWhenThePublicationFails(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		// pf holds the group's table but not the continent's; the alias file holds the continent's data.
		$this->tablesHold('192.0.2.1', self::ALIAS);
		$folder = "{$this->dir}/deny/" . self::CONTINENT . '.txt';
		unlink($folder);
		$this->assertTrue(mkdir($folder), 'setup: a folder in the place of the list makes the publication fail');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'given: no rule changed, so no filter reload; log: ' . $this->log());

		$this->assertSame('192.0.2.8', trim((string) @file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'given: the alias file still holds the continent\'s data');
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(),
		    'the empty table is loaded from the alias file it already has; log: ' . $this->log());

		rmdir($folder);
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.9\n");
		@unlink("{$this->dir}/pfctl.log");
		$this->updatePass(TRUE, $group);
		$this->assertSame('192.0.2.9', trim((string) @file_get_contents("{$this->dir}/aliastables/" . self::CONTINENT . '.txt')),
		    'the next pass publishes again; log: ' . $this->log());
		$this->assertStringContainsString($this->continentLoad(), $this->pfctlLog(), 'and loads it; log: ' . $this->log());
	}

	public function testAZeroByteAliasFileBesideAPopulatedTableIsPublishedAgain(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		file_put_contents($file, '');
		@unlink("{$this->dir}/pfctl.log");

		$reload = $this->updatePass(TRUE, $group);

		$this->assertSame('192.0.2.8', trim((string) @file_get_contents($file)),
		    'a 0-byte alias file is published again, as a missing one is; log: ' . $this->log());
		// A filled alias file that was empty before the pass also starts a filter reload (issue #5460), which loads the table too.
		$this->assertTrue($reload === 1 || str_contains($this->pfctlLog(), $this->continentLoad()),
		    'and the table is loaded from it; log: ' . $this->log());
	}

	/**
	 * issue #4929: a list file that cannot be written keeps the earlier list. That is no saved empty continent: the alias
	 * keeps its last good file, and the next pass tries again. The file is a link to a read-only file of /sys, which not even root can write.
	 */
	public function testAnEmptyContinentWhoseListCannotBeWrittenIsTriedAgainOnTheNextPass(): void
	{
		$this->africa('192.0.2.8');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.8', self::CONTINENT, self::ALIAS);
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		$list = "{$this->dir}/deny/" . self::CONTINENT . '.txt';
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", '');
		unlink($list);
		$this->assertTrue(symlink('/sys/kernel/uevent_seqnum', $list), 'setup: a list file that no write reaches');

		$this->updatePass(TRUE, $group);

		$this->assertStringNotContainsString('Found no unique IPs', $this->log(), 'given: the earlier list is still in place');
		$this->assertSame('192.0.2.8', trim((string) @file_get_contents($file)), 'the alias keeps its last good file; log: ' . $this->log());

		unlink($list);
		file_put_contents($list, "192.0.2.8\n");
		$this->updatePass(TRUE, $group);

		$this->assertStringContainsString('Found no unique IPs', $this->log(), 'the next pass saves the empty continent');
		$this->assertSame($GLOBALS['pfb']['ip_ph'], trim((string) @file_get_contents($file)), 'and publishes the placeholder; log: ' . $this->log());
	}

	public function testAContinentWithoutAddressesIsNotPublishedAgainEachPass(): void
	{
		$this->africa('192.0.2.8');
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", '');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::CONTINENT . '.txt';
		$placeholder = trim((string) @file_get_contents($file));
		$this->assertNotSame('', $placeholder, 'given: the continent without addresses got the placeholder');
		$this->tablesHold($placeholder, self::CONTINENT, self::ALIAS);

		foreach ([1, 2] as $pass) {
			@unlink("{$this->dir}/pfctl.log");
			$this->updatePass(TRUE, $group);
			$this->assertStringNotContainsString('Changes found', $this->log(), "pass {$pass}: nothing changed");
			$this->assertStringNotContainsString($this->continentLoad(), $this->pfctlLog(), "pass {$pass}: the table is not loaded again");
		}
		$this->assertSame($placeholder, trim((string) @file_get_contents($file)), 'the alias file keeps the placeholder');
	}
}
