<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * An `Alias_*` group makes no rule of its own: its alias and pf table serve the user's own filter and NAT rules, so an
 * update pass must keep both usable for them.
 *
 * - issue #5412: a pass that changes another group's rules, or removes another group, keeps the pf table of every alias
 *   it registers. Only the tables of aliases that are no longer registered are removed.
 * - issue #5413: a pass that adds an alias to config.xml launches a filter reload, because pfSense left every rule that
 *   names the missing alias out of the loaded ruleset.
 * - issue #5460: a pass that writes the missing file of an alias already in config.xml launches a filter reload too: a
 *   reload that ran while the file was missing may have left a rule that names the alias out of the ruleset. A missing
 *   file is written again whatever its table holds, for a group and for a continent.
 *
 * Real update passes on a temp tree (UpdatePassTrait).
 */
#[CoversFunction('sync_package_pfblockerng')]
final class AliasUserRuleApplyTest extends TestCase
{
	use UpdatePassTrait;

	private const ALIAS = 'pfB_Watch_v4';

	private const FILTER_RULE = ['type' => 'block', 'interface' => 'wan', 'ipprotocol' => 'inet', 'source' => ['address' => self::ALIAS],
		'destination' => ['any' => ''], 'descr' => 'user block rule', 'tracker' => '1700000001'];

	private const PORT_FORWARD = ['interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp', 'source' => ['address' => self::ALIAS, 'not' => ''],
		'destination' => ['network' => 'wanip', 'port' => '443'], 'target' => '192.0.2.10', 'local-port' => '443',
		'associated-rule-id' => 'pass', 'descr' => 'user port forward'];

	/** The pf tables pf lists during the next passes. */
	private function loadTables(string ...$tables): void
	{
		file_put_contents("{$this->dir}/tables", implode("\n", $tables) . "\n");
	}

	/** @return list<string> the tables the last pass removed from pf */
	private function removedTables(): array
	{
		preg_match_all('/^-t (\S+) -T kill$/m', (string) @file_get_contents("{$this->dir}/pfctl.log"), $m);
		sort($m[1]);
		return $m[1];
	}

	/** @return list<string> the pfB aliases in config.xml */
	private static function aliases(): array
	{
		return array_column(config_get_path('aliases/alias', []), 'name');
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** @return array<string, array{string, bool}> what names the alias, and whether the pass adds (TRUE) or removes (FALSE) the other group */
	public static function otherGroupProvider(): array
	{
		return [
			'port forward, another group added'   => ['nat', TRUE],
			'port forward, another group removed' => ['nat', FALSE],
			'filter rule, another group added'    => ['filter', TRUE],
			'filter rule, another group removed'  => ['filter', FALSE],
			'no rule, another group added'        => ['', TRUE],
			'no rule, another group removed'      => ['', FALSE],
		];
	}

	#[DataProvider('otherGroupProvider')]
	public function testARuleChangeKeepsTheTableOfARegisteredAlias(string $user, bool $add): void
	{
		$nat    = $user === 'nat' ? [self::PORT_FORWARD] : [];
		$filter = $user === 'filter' ? [self::FILTER_RULE] : [];
		config_set_path('nat/rule', $nat);
		config_set_path('filter/rule', $filter);
		$watch = self::group('Watch', 'Alias_Deny');
		$other      = self::group('Other', 'Deny_Inbound', '198.51.100.1');
		$this->updatePass(TRUE, ...($add ? [$watch] : [$watch, $other]));
		$this->loadTables(self::ALIAS, 'pfB_Gone_v4');

		$reloads = $this->updatePass(TRUE, ...($add ? [$watch, $other] : [$watch]));

		$this->assertSame(1, $reloads, 'given: the rule change launches a reload; log: ' . $this->log());
		$this->assertContains(self::ALIAS, self::aliases(), 'given: the alias stays registered');
		$this->assertSame(['pfB_Gone_v4'], $this->removedTables(), 'only the table of an alias that is not registered is removed');
		$this->assertSame($nat, config_get_path('nat/rule', []), 'the user\'s NAT rules are unchanged');
		$this->assertSame($filter, array_values(array_filter(config_get_path('filter/rule', []),
			static fn(array $rule): bool => !str_starts_with($rule['descr'], 'pfB_'))), 'the user\'s filter rules are unchanged');
	}

	public function testARuleChangeKeepsTheTableOfASelectedAggregate(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_agg_types', 'Deny');
		$watch = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $watch);
		$this->loadTables('pfB_Deny_Aggregated_v4', 'pfB_Permit_Aggregated_v4');

		$this->updatePass(TRUE, $watch, self::group('Other', 'Deny_Inbound', '198.51.100.1'));

		$this->assertContains('pfB_Deny_Aggregated_v4', self::aliases(), 'given: the aggregate is registered');
		$this->assertSame(['pfB_Permit_Aggregated_v4'], $this->removedTables(), 'an aggregate that is not selected is removed, a selected one stays');
	}

	public function testAnAliasThatComesBackReloadsTheFilterOnce(): void
	{
		config_set_path('filter/rule', [self::FILTER_RULE]);
		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));
		$this->assertSame([self::ALIAS], self::aliases(), 'before: the alias is registered');
		$this->assertSame(1, $this->updatePass(TRUE, self::group('Watch', 'Disabled')), 'before: the pass that removes the alias reloads the filter');
		$this->assertSame([], self::aliases(), 'before: that reload ran without the alias');

		$this->assertSame(1, $this->updatePass(TRUE, self::group('Watch', 'Alias_Deny')), 'the alias is back: the filter is reloaded; log: ' . $this->log());
		$this->assertSame([self::ALIAS], self::aliases());
		$this->assertSame([self::FILTER_RULE], config_get_path('filter/rule'), 'the user\'s rule is unchanged');
		$this->assertStringNotContainsString('skipping Filter Reload', $this->log());

		$this->assertSame(0, $this->updatePass(TRUE, self::group('Watch', 'Alias_Deny')), 'an unchanged alias needs no reload; log: ' . $this->log());
		$this->assertStringContainsString('skipping Filter Reload', $this->log());
	}

	public function testAnAliasThatComesBackWithThePackageReloadsTheFilter(): void
	{
		$enable = 'installedpackages/pfblockerng/config/0/enable_cb';
		$group  = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		config_set_path($enable, '');
		$this->updatePass(TRUE, $group);
		$this->assertSame([], self::aliases(), 'before: turning pfBlockerNG off removes the alias');

		config_set_path($enable, 'on');
		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the alias is back: the filter is reloaded; log: ' . $this->log());
		$this->assertSame([self::ALIAS], self::aliases());
	}

	public function testAPassThatWritesTheMissingFileOfARegisteredAliasReloadsTheFilterOnce(): void
	{
		config_set_path('filter/rule', [self::FILTER_RULE]);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::ALIAS . '.txt';
		$this->assertSame([self::ALIAS], self::aliases(), 'before: the alias is registered');
		$this->assertTrue(unlink($file), 'before: the alias file is gone, as on a node that received the alias with the configuration');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the file is back: the filter is reloaded; log: ' . $this->log());
		$this->assertSame('192.0.2.1', $this->aliasFile(), 'given: the pass wrote the alias file');
		$this->assertSame([self::ALIAS], self::aliases(), 'given: the alias stayed registered');
		$this->assertSame([self::FILTER_RULE], config_get_path('filter/rule'), 'the user\'s rule is unchanged');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'a file that is there needs no reload; log: ' . $this->log());
		$this->assertStringContainsString('skipping Filter Reload', $this->log());
	}

	/**
	 * A filter reload that finds no alias file has pfSense refresh the alias from the package's local URL, which prints
	 * nothing then: pfSense leaves a 0-byte file, which holds no address either.
	 */
	public function testAPassThatFillsTheEmptyFileOfARegisteredAliasReloadsTheFilterOnce(): void
	{
		config_set_path('filter/rule', [self::FILTER_RULE]);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::ALIAS . '.txt';
		$this->assertTrue(unlink($file));
		$this->assertTrue(touch($file), 'before: the alias file is empty, as pfSense leaves it after a reload that found none');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the file is filled: the filter is reloaded; log: ' . $this->log());
		$this->assertSame('192.0.2.1', $this->aliasFile(), 'given: the pass wrote the alias file');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'a filled file needs no reload; log: ' . $this->log());
	}

	public function testAnAliasFileThatStaysEmptyNeedsNoReload(): void
	{
		file_put_contents("{$this->dir}/deny/Feed_v4.txt", "198.51.100.9\n");
		$group = ['row' => [['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/feed-source.txt", 'header' => 'Feed']]]
			+ self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::ALIAS . '.txt';
		$this->assertTrue(file_put_contents($file, '') === 0, 'before: the alias file is empty');
		$this->assertTrue(unlink("{$this->dir}/deny/Feed_v4.txt"), 'given: a member file is missing, so the alias is kept as it is');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'a file that stays empty needs no reload; log: ' . $this->log());
		$this->assertSame(0, (int) filesize($file), 'given: the file is still empty');
		$this->assertSame([self::ALIAS], self::aliases(), 'given: the alias stays registered');
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'nor on the next pass; log: ' . $this->log());
	}

	public function testAPassThatRewritesAFileThatHeldAddressesNeedsNoReload(): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		file_put_contents("{$this->dir}/aliastables/" . self::ALIAS . '.txt', "198.51.100.200\n");

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'a file that held addresses was in the last reload; log: ' . $this->log());
		$this->assertSame('192.0.2.1', $this->aliasFile(), 'given: the pass rewrote the alias file');
	}

	/** pf lists $address in the table of each alias in "{$this->dir}/tables", and lists those tables. */
	private function tablesHold(string $address): void
	{
		$dir = escapeshellarg($this->dir);
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> {$dir}/pfctl.log\n"
			. "[ \"\$1\" = -s ] && cat {$dir}/tables 2>/dev/null\n"
			. "[ \"\$1\" = -t ] && [ \"\$4\" = show ] && grep -qx \"\$2\" {$dir}/tables 2>/dev/null && echo {$address}\nexit 0\n");
	}

	public function testAMissingFileOfARegisteredAliasWhoseTableHoldsAddressesIsWrittenAndReloadsTheFilter(): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->tablesHold('192.0.2.1');
		$this->loadTables(self::ALIAS);
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'before: with the file and the table in place, nothing to do');
		$this->assertTrue(unlink("{$this->dir}/aliastables/" . self::ALIAS . '.txt'));

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the file is written again and the filter reloaded; log: ' . $this->log());
		$this->assertSame('192.0.2.1', $this->aliasFile());
	}

	/** The missing member's addresses come back on the first pass after its file is back. */
	public function testAMissingFileOfAnAliasWithAMissingMemberFileIsRebuiltFromTheMembersLeftAndReloadsTheFilter(): void
	{
		file_put_contents("{$this->dir}/deny/Feed_v4.txt", "198.51.100.9\n");
		$group = ['row' => [['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/feed-source.txt", 'header' => 'Feed']]]
			+ self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->assertSame("192.0.2.1\n198.51.100.9", $this->aliasFile(), 'before: the alias holds the feed and the Custom List');
		$this->tablesHold('192.0.2.1');
		$this->loadTables(self::ALIAS);
		$this->assertTrue(unlink("{$this->dir}/aliastables/" . self::ALIAS . '.txt'));
		$this->assertTrue(unlink("{$this->dir}/deny/Feed_v4.txt"), 'given: a member file is missing too');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the rule must not stay out of pf: the filter is reloaded; log: ' . $this->log());
		$this->assertSame('192.0.2.1', $this->aliasFile(), 'the alias file holds the members that are left');
		$this->assertStringContainsString('-t ' . self::ALIAS . ' -T replace', (string) @file_get_contents("{$this->dir}/pfctl.log"),
			'the table is loaded with that set');
	}

	public function testAnAliasRegisteredDuringThePassWhoseFileThePassWritesReloadsTheFilter(): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$registered = config_get_path('aliases/alias');
		$file       = "{$this->dir}/aliastables/" . self::ALIAS . '.txt';
		$this->assertTrue(unlink($file));
		// The pass starts before the alias reaches the configuration; it is there when the pass reads the configuration again.
		config_set_path('aliases/alias', []);
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($registered, $file): void {
			if (is_file($file)) {
				config_set_path('aliases/alias', $registered);
			}
		};

		try {
			$this->assertSame(1, $this->updatePass(TRUE, $group), 'the file is back: the filter is reloaded; log: ' . $this->log());
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}
		$this->assertSame([self::ALIAS], self::aliases());
	}

	public function testAPassThatCannotWriteTheMissingFileLaunchesNoReload(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/" . self::ALIAS . '.txt';
		$this->assertTrue(unlink($file));
		$this->assertTrue(chmod("{$this->dir}/aliastables", 0555));

		try {
			$this->assertSame(0, $this->updatePass(TRUE, $group), 'a reload now would run without the file; log: ' . $this->log());
		} finally {
			chmod("{$this->dir}/aliastables", 0755);
		}
		$this->assertFileDoesNotExist($file, 'given: the file could not be written');
		$this->assertSame([self::ALIAS], self::aliases(), 'given: the alias stays registered');
	}

	/** The continent Africa as an Alias Deny group of the country file ZZ_v4, which holds $address. */
	private function africa(string $address = '192.0.2.8'): void
	{
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		@mkdir("{$this->dir}/cc");
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "{$address}\n");
		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => 'Alias_Deny', 'countries4' => 'ZZ', 'countries6' => '',
			'aliaslog' => 'enabled', 'stateremoval' => 'enabled', 'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '',
			'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '']);
	}

	/** @return array<string, array{bool}> whether pf lists an address in the continent's table */
	public static function continentTableProvider(): array
	{
		return ['empty table' => [FALSE], 'table holds addresses' => [TRUE]];
	}

	#[DataProvider('continentTableProvider')]
	public function testAPassThatWritesTheMissingFileOfARegisteredContinentAliasReloadsTheFilter(bool $tableHolds): void
	{
		$this->africa();
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$file = "{$this->dir}/aliastables/pfB_Africa_v4.txt";
		$this->assertContains('pfB_Africa_v4', self::aliases(), 'before: the continent alias is registered');
		if ($tableHolds) {
			$this->tablesHold('192.0.2.8');
			$this->loadTables('pfB_Africa_v4', self::ALIAS);
			$this->assertSame(0, $this->updatePass(TRUE, $group), 'before: with the file and the table in place, nothing to do; log: ' . $this->log());
		}
		$this->assertTrue(unlink($file), 'before: the continent file is gone');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'the file is back: the filter is reloaded; log: ' . $this->log());
		$this->assertSame('192.0.2.8', trim((string) file_get_contents($file)), 'given: the pass wrote the continent file');

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'a file that is there needs no reload; log: ' . $this->log());
	}

	/** The group Watch with a changed Custom List, marked as changed as the group editor does. @return array<string, mixed> */
	private function watchWithNewAddress(): array
	{
		touch("{$this->dir}/deny/Watch_custom_v4.update");
		return self::group('Watch', 'Alias_Deny', '198.51.100.7');
	}

	private function aliasFile(): string
	{
		return trim((string) file_get_contents("{$this->dir}/aliastables/" . self::ALIAS . '.txt'));
	}

	public function testARuleChangeAlsoLoadsTheNewAddressesOfARegisteredAlias(): void
	{
		config_set_path('nat/rule', [self::PORT_FORWARD]);
		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));
		$this->assertSame('192.0.2.1', $this->aliasFile(), 'before: the old address');
		$this->loadTables(self::ALIAS);

		$this->updatePass(TRUE, $this->watchWithNewAddress(), self::group('Other', 'Deny_Inbound', '198.51.100.1'));

		$this->assertSame('198.51.100.7', $this->aliasFile(), 'given: this pass changes the addresses');
		$this->assertStringContainsString('-t ' . self::ALIAS . " -T replace -f {$this->dir}/aliastables/" . self::ALIAS . '.txt',
			(string) file_get_contents("{$this->dir}/pfctl.log"), 'the table holds them even if pfSense refuses the new ruleset');
	}

	public function testChangedAddressesOrDescriptionOfAnAliasNeedNoReload(): void
	{
		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));
		$before = config_get_path('aliases/alias');

		$changed = ['stateremoval' => 'disabled'] + $this->watchWithNewAddress();
		$this->assertSame(0, $this->updatePass(TRUE, $changed), 'a registered alias is updated through its table; log: ' . $this->log());
		$this->assertNotSame($before, config_get_path('aliases/alias'), 'given: the description changed');
		$this->assertSame('198.51.100.7', $this->aliasFile(), 'given: the addresses changed');
	}

	/** @return array<string, array{string}> */
	public static function userRuleKinds(): array
	{
		return ['port forward' => ['nat/rule'], 'filter rule' => ['filter/rule']];
	}

	/**
	 * Issue #5404: the two aliases of the DNSBL VIP are not registered while the VIP or its permit rule is off. One a user's rule
	 * names stays as it is, pass after pass; one that only pfBlockerNG's own rule names goes.
	 */
	#[DataProvider('userRuleKinds')]
	public function testAnUnregisteredDnsblAliasStaysWhileAUsersRuleNamesIt(string $path): void
	{
		$vips  = ['name' => 'pfB_DNSBL_VIPs', 'address' => '10.10.10.1 fd00::1', 'descr' => 'pfBlockerNG DNSBL VIPs', 'type' => 'host', 'detail' => 'x||x'];
		$ports = ['name' => 'pfB_DNSBL_Ports', 'address' => '8081 8443', 'descr' => 'pfBlockerNG DNSBL VIP Ports', 'type' => 'port', 'detail' => 'x||x'];
		$own   = ['type' => 'pass', 'interface' => 'lan', 'source' => ['any' => ''], 'destination' => ['address' => 'pfB_DNSBL_VIPs', 'port' => 'pfB_DNSBL_Ports'],
			'descr' => 'pfB_DNSBL_Permit', 'tracker' => '1700000002'];
		$users = ['destination' => ['address' => 'pfB_DNSBL_VIPs']] + ($path === 'nat/rule' ? self::PORT_FORWARD : self::FILTER_RULE);
		$mine  = ['name' => 'Office', 'address' => '192.0.2.50', 'descr' => '', 'type' => 'host', 'detail' => ''];
		config_set_path('aliases/alias', [$ports, $vips, $mine]);
		config_set_path('filter/rule', [$own]);
		config_set_path($path, [...config_get_path($path, []), $users]);
		$watch = self::group('Watch', 'Alias_Deny');

		$this->updatePass(TRUE, $watch);

		$this->assertSame([self::ALIAS, 'pfB_DNSBL_VIPs', 'Office'], self::aliases());
		$this->assertSame($vips, config_get_path('aliases/alias/1'), 'the alias is unchanged');
		$after = config_get_path('aliases/alias');

		$this->updatePass(TRUE, $watch);

		$this->assertSame($after, config_get_path('aliases/alias'), 'the next pass changes no alias');
		$this->assertArrayNotHasKey('aliases', pfb_sync_copied_read($this->dir)['findings'], 'a kept alias is no copied one');

		config_set_path($path, []);
		$this->updatePass(TRUE, $watch);

		$this->assertSame([self::ALIAS, 'Office'], self::aliases(), 'without the rule the alias goes');
	}
}
