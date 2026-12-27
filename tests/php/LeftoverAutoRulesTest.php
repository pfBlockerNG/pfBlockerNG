<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Scenario: the last group that made firewall rules is switched to an Alias action (issue #4105).
 *
 * The next Update removes the pfB_ rules that no group makes any more and reloads the filter once. Every other rule stays as it
 * is and where it is. An Update that finds no such rule writes no rules and reloads nothing.
 *
 * Real update passes on a temp tree (UpdatePassTrait).
 */
#[CoversFunction('sync_package_pfblockerng')]
final class LeftoverAutoRulesTest extends TestCase
{
	use UpdatePassTrait;

	private const SAVED = 'pfBlockerNG: saving Firewall rules';

	/** The user's rules in an order of their own: each Rule Order but 'order_0' would move one of them. */
	private const USER_RULES = [
		['type' => 'block', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => '198.51.100.7'],
			'descr' => 'user block', 'tracker' => '1700000101', 'created' => ['time' => '1', 'username' => 'admin']],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => 'pfB_Watch_v4'],
			'descr' => 'user pass over an alias', 'tracker' => '1700000102'],
		['type' => 'match', 'floating' => 'yes', 'interface' => 'wan,lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['any' => ''], 'descr' => 'user floating match', 'tracker' => '1700000103'],
		['type' => 'pass', 'interface' => 'wan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => '127.0.0.1'],
			'associated-rule-id' => 'nat_1', 'descr' => PFB_DNS_REDIR_DESCR_V4_PFX . 'wan_v4', 'tracker' => '1700000104'],
		['type' => 'block', 'interface' => 'wan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'other tool: pfB_ inside the text', 'tracker' => '1700000105'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''], 'tracker' => '1700000106'],
	];

	/** @return list<string> the descriptions of the pfB_ rules an Update manages */
	private static function managedRules(): array
	{
		return array_column(array_filter(config_get_path('filter/rule', []), 'pfb_rule_is_pfb_owned'), 'descr');
	}

	private static function ruleWrites(): int
	{
		return count(array_keys($GLOBALS['pfb_test_write_config_calls'], self::SAVED, TRUE));
	}

	private function log(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/** @return array<string, array{string, string}> the rule action => the Alias action it is switched to */
	public static function actions(): array
	{
		return [
			'pass rule'          => ['Permit_Outbound', 'Alias_Permit'],
			'block rules'        => ['Deny_Both', 'Alias_Deny'],
			'match rule'         => ['Match_Inbound', 'Alias_Match'],
			'pass rule, Native'  => ['Permit_Inbound', 'Alias_Native'],
		];
	}

	#[DataProvider('actions')]
	public function testTheRulesOfTheLastRuleMakingGroupGoWithTheNextUpdate(string $rule, string $alias): void
	{
		$this->updatePass(TRUE, self::group('Watch', $rule));
		$this->assertNotSame([], self::managedRules(), 'before: the group made its rules');
		$writes = self::ruleWrites();

		$reloads = $this->updatePass(TRUE, self::group('Watch', $alias));

		$this->assertSame([], self::managedRules(), 'no group makes these rules any more; log: ' . $this->log());
		$this->assertSame([1, 1], [$reloads, self::ruleWrites() - $writes], 'one reload and one write; log: ' . $this->log());
		$this->assertStringContainsString(' Removed: pfB_Watch_v4 auto rule', $this->log(), 'the log names the rule');
		$this->assertContains('pfB_Watch_v4', array_column(config_get_path('aliases/alias', []), 'name'), 'the alias stays');

		$this->assertSame(0, $this->updatePass(TRUE, self::group('Watch', $alias)), 'the next Update reloads nothing; log: ' . $this->log());
		$this->assertSame(1, self::ruleWrites() - $writes, 'nor does it write the rules');
	}

	public function testTheRulesOfTheLastRuleMakingContinentGoWithTheNextUpdate(): void
	{
		$GLOBALS['pfb']['ccdir']     = "{$this->dir}/cc";
		$GLOBALS['pfb']['geoip_tmp'] = "{$this->dir}/pfb_continent";
		mkdir("{$this->dir}/cc");
		file_put_contents("{$this->dir}/cc/ZZ_v4.txt", "192.0.2.8\n");
		$africa = ['action' => 'Deny_Inbound', 'countries4' => 'ZZ', 'countries6' => '', 'aliaslog' => 'enabled', 'stateremoval' => 'enabled',
			'autoproto_in' => '', 'agateway_in' => 'default', 'aaddr_in' => '', 'aports_in' => '', 'autoproto_out' => '',
			'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => ''];
		config_set_path('installedpackages/pfblockerngafrica/config/0', $africa);
		$this->updatePass(TRUE);
		$this->assertSame(['pfB_Africa_v4 auto rule'], self::managedRules(), 'before: the continent made its rule; log: ' . $this->log());

		config_set_path('installedpackages/pfblockerngafrica/config/0', ['action' => 'Alias_Deny'] + $africa);
		$this->assertSame(1, $this->updatePass(TRUE), 'log: ' . $this->log());

		$this->assertSame([], self::managedRules());
	}

	/** @return array<string, array{string, string}> Rule Order, Floating Rules */
	public static function ruleOrders(): array
	{
		$orders = [];
		foreach (['order_0', 'order_1', 'order_2', 'order_3', 'order_4'] as $order) {
			$orders[$order] = [$order, ''];
			$orders["{$order}, floating"] = [$order, 'on'];
		}
		return $orders;
	}

	/** A hand-written rule with the prefix counts as pfBlockerNG's, as the group page says and as beside a rule-making group. */
	#[DataProvider('ruleOrders')]
	public function testOnlyTheLeftoverRulesGoAndEveryOtherRuleKeepsItsPlace(string $order, string $float): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', $order);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_float', $float);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$leftover = ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['address' => 'pfB_Old_v4'], 'descr' => 'pfB_Old_v4 auto rule', 'tracker' => '1770000001'];
		$rules = self::USER_RULES;
		array_splice($rules, 3, 0, [['descr' => 'pfB_ by hand', 'tracker' => '1700000107'] + $leftover]);
		config_set_path('filter/rule', [$leftover, ...$rules]);
		$this->assertCount(2, self::managedRules(), 'before: two rules with the prefix');

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'log: ' . $this->log());

		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'), 'the other rules are the same, in the same order');
	}

	#[DataProvider('ruleOrders')]
	public function testAnUpdateWithoutLeftoverRulesWritesNoRulesAndReloadsNothing(string $order, string $float): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', $order);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_float', $float);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		config_set_path('filter/rule', self::USER_RULES);
		$writes = self::ruleWrites();

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'log: ' . $this->log());

		$this->assertStringContainsString('No changes to Firewall rules, skipping Filter Reload', $this->log());
		$this->assertSame($writes, self::ruleWrites());
		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'));
	}
}
