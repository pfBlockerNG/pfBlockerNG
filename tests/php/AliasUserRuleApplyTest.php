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
 *   reload that ran while the file was missing may have left a rule that names the alias out of the ruleset.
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
}
