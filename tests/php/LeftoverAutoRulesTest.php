<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Scenario: the last group that made firewall rules is switched to an Alias action (issues #4105 and #6208).
 *
 * The next Update removes the rules pfBlockerNG made itself and no group makes any more, names them in a notice and reloads the filter once. Every other rule stays as it
 * is and where it is, also one that someone described with 'pfB_' first. An Update that finds no such rule writes no rules and reloads nothing. A Save, or the settings pass of an
 * install, leaves such rules to the next Update.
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
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'pfB_ by hand', 'tracker' => '1700000107'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => 'pfB_Watch_v4'],
			'descr' => 'pfB_Watch_v4 for the office', 'tracker' => '1700000108'],
		['type' => 'block', 'interface' => 'wan', 'ipprotocol' => 'inet', 'source' => ['address' => 'pfB_Watch_v4'], 'destination' => ['any' => ''],
			'descr' => 'pfB_Watch auto rule', 'tracker' => '1700000109'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => '192.0.2.53'],
			'descr' => 'pfB_DNSBL_Permit for the office', 'tracker' => '1700000110'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => 'pfB_Watch_v4'],
			'descr' => 'pfB_Watch_v4 Auto Rule', 'tracker' => '1700000111'],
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

	/** @return list<string> the notices about rules no group makes any more */
	private static function notices(): array
	{
		return array_values(array_filter(array_column($GLOBALS['pfb_test_file_notices'], 'notice'),
			static fn(string $notice): bool => str_contains($notice, 'no longer made by any group')));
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

	public function testOneNoticeNamesTheRemovedRules(): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, self::group('Watch', 'Deny_Both'));
		config_set_path('filter/rule', [...config_get_path('filter/rule'), self::ownRule('pfB_Old_v4 AR', 'source', 'pfB_Old_v4'), ...self::USER_RULES]);
		$this->assertSame([], self::notices(), 'before: no notice');

		$this->updatePass(TRUE, $group);

		$notices = self::notices();
		$this->assertCount(1, $notices);
		$this->assertStringEndsWith(': pfB_Watch_v4 auto rule, pfB_Old_v4 AR', $notices[0], 'each description once, and only the removed rules');

		$this->updatePass(TRUE, $group);
		$this->assertCount(1, self::notices(), 'the next Update files no other notice');
	}

	public function testASaveLeavesTheRulesToTheNextUpdate(): void
	{
		$group = self::group('Watch', 'Alias_Permit');
		$this->updatePass(TRUE, self::group('Watch', 'Permit_Outbound'));
		$rules = config_get_path('filter/rule');
		$this->assertNotSame([], self::managedRules(), 'before: the group made its rule');
		$writes = self::ruleWrites();

		$GLOBALS['pfb']['save'] = TRUE;
		$reloads = $this->updatePass(TRUE, $group);

		$this->assertSame($rules, config_get_path('filter/rule'), 'a Save keeps the rule');
		$this->assertSame([0, FALSE], [$reloads, $GLOBALS['pfb']['filter_configure']], 'and asks for no reload');
		$this->assertSame($writes, self::ruleWrites());
		$this->assertStringNotContainsString("-t pfB_Watch_v4 -T kill", (string) @file_get_contents("{$this->dir}/pfctl.log"));
		$this->assertSame([], self::notices());

		$GLOBALS['pfb']['save'] = FALSE;
		$this->assertSame(1, $this->updatePass(TRUE, $group), 'log: ' . $this->log());
		$this->assertSame([], self::managedRules(), 'the next Update removes it');
		$this->assertCount(1, self::notices());
	}

	public function testAGroupThatMakesRulesKeepsThemOverTwoUpdates(): void
	{
		$group = self::group('Watch', 'Deny_Both');
		$this->updatePass(TRUE, $group);
		$rules  = config_get_path('filter/rule');
		$writes = self::ruleWrites();
		$this->assertSame(['pfB_Watch_v4 auto rule'], array_values(array_unique(self::managedRules())), 'before: the group made its rules');

		foreach (['first', 'second'] as $pass) {
			$this->assertSame(0, $this->updatePass(TRUE, $group), "{$pass} Update; log: " . $this->log());
			$this->assertSame($rules, config_get_path('filter/rule'), "{$pass} Update: the same rules");
			$this->assertSame($writes, self::ruleWrites(), "{$pass} Update: no write");
		}
		$this->assertSame([], self::notices());
	}

	public function testTurningThePackageOffRemovesTheRulesWithoutANotice(): void
	{
		$this->updatePass(TRUE, self::group('Watch', 'Deny_Both'));
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');

		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));

		$this->assertSame([], self::managedRules());
		$this->assertSame([], self::notices());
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

	/** @param array<string, mixed> $with @return array<string, mixed> a rule as an Update writes it */
	private static function ownRule(string $descr, string $side, string $address, array $with = []): array
	{
		return $with + [$side => ['address' => $address]] + ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['any' => ''], 'descr' => $descr, 'tracker' => '1770000001'];
	}

	/** @return array<string, array{array<string, mixed>}> */
	public static function ownRules(): array
	{
		return [
			'suffix auto rule, the alias is the source' => [self::ownRule('pfB_Old_v4 auto rule', 'source', 'pfB_Old_v4')],
			'suffix AR'                                 => [self::ownRule('pfB_Old_v4 AR', 'destination', 'pfB_Old_v4')],
			'no suffix'                                 => [self::ownRule('pfB_Old_v4', 'destination', 'pfB_Old_v4')],
			'IPv6'                                      => [self::ownRule('pfB_Old_v6 auto rule', 'source', 'pfB_Old_v6', ['ipprotocol' => 'inet6'])],
			'an old version, a name without _v4'        => [self::ownRule('pfB_Old auto rule', 'source', 'pfB_Old')],
			'floating match rule'                       => [self::ownRule('pfB_Old_v4 auto rule', 'source', 'pfB_Old_v4',
				['type' => 'match', 'floating' => 'yes', 'direction' => 'in', 'interface' => 'wan,lan'])],
			'Invert, with ports and an own destination' => [self::ownRule('pfB_Old_v4 auto rule', 'source', 'pfB_Old_v4',
				['source' => ['address' => 'pfB_Old_v4', 'not' => ''], 'destination' => ['address' => 'Servers', 'port' => 'Ports']])],
			'DNSBL IP'                                  => [self::ownRule('pfB_DNSBLIP_v4 auto rule', 'destination', 'pfB_DNSBLIP_v4')],
			'DNSBL ping'                                => [self::ownRule('pfB_DNSBL_Ping auto rule', 'destination', '10.10.10.1')],
			'DNSBL permit, both VIPs'                   => [self::ownRule('pfB_DNSBL_Permit AR', 'destination', 'pfB_DNSBL_VIPs')],
			'DNSBL permit, no suffix'                   => [self::ownRule('pfB_DNSBL_Permit', 'destination', '10.10.10.1')],
		];
	}

	/** @param array<string, mixed> $rule */
	#[DataProvider('ownRules')]
	public function testEveryKindOfOwnRuleCounts(array $rule): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		config_set_path('filter/rule', [$rule, ...self::USER_RULES]);

		$this->assertSame(1, $this->updatePass(TRUE, $group), 'log: ' . $this->log());

		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'));
		$this->assertStringEndsWith(": {$rule['descr']}", self::notices()[0] ?? 'no notice');
	}

	public function testAnOwnRuleThatSomeoneEditedCounts(): void
	{
		$this->updatePass(TRUE, self::group('Watch', 'Permit_Outbound'));
		$this->assertSame('pfB_Watch_v4 auto rule', config_get_path('filter/rule/0/descr'), 'before: the group made its rule');
		foreach (['type' => 'block', 'protocol' => 'tcp', 'destination/port' => '443', 'interface' => 'wan'] as $key => $value) {
			config_set_path("filter/rule/0/{$key}", $value);
		}

		$this->updatePass(TRUE, self::group('Watch', 'Alias_Permit'));

		$this->assertSame([], config_get_path('filter/rule'));
	}

	public function testAGroupThatMakesRulesStillRemovesEveryRuleWithThePrefix(): void
	{
		config_set_path('filter/rule', self::USER_RULES);

		$this->updatePass(TRUE, self::group('Watch', 'Deny_Inbound'));

		$this->assertCount(1, self::managedRules(), 'only the rule the group makes');
		$left = array_intersect(array_column(self::USER_RULES, 'tracker'), array_column(config_get_path('filter/rule'), 'tracker'));
		$this->assertSame(['1700000101', '1700000102', '1700000103', '1700000104', '1700000105', '1700000106'], array_values($left),
			'the hand-written rules without the prefix, and the DNS redirect rule');
		$this->assertSame([], self::notices());
	}

	/** The Update that finds a list gone goes through the rules too: with Alias actions only, it keeps to the same. */
	#[DataProvider('ruleOrders')]
	public function testRemovingAnAliasGroupKeepsTheOtherRulesAtTheirPlace(string $order, string $float): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', $order);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_float', $float);
		$watch = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $watch, self::group('Gone', 'Alias_Deny', '198.51.100.1'));
		config_set_path('filter/rule', self::USER_RULES);

		$this->updatePass(TRUE, $watch);

		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias', []), 'name'), 'given: the group is gone');
		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'));
		$this->assertSame([], self::notices());
		$this->assertSame([], pfb_sync_copied_read($this->dir)['recorded']['filter'] ?? NULL, 'the Sync check records no hand-written rule');
	}

	public function testASaveThatFindsAListGoneKeepsTheRulesToo(): void
	{
		$watch = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $watch, self::group('Gone', 'Alias_Deny', '198.51.100.1'));
		$rules = [self::ownRule('pfB_Old_v4 auto rule', 'source', 'pfB_Old_v4'), ...self::USER_RULES];
		config_set_path('filter/rule', $rules);

		$GLOBALS['pfb']['save'] = TRUE;
		$this->updatePass(TRUE, $watch);

		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias', []), 'name'), 'given: the group is gone');
		$this->assertSame($rules, config_get_path('filter/rule'));
		$this->assertSame([], self::notices());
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

	#[DataProvider('ruleOrders')]
	public function testOnlyTheLeftoverRulesGoAndEveryOtherRuleKeepsItsPlace(string $order, string $float): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', $order);
		config_set_path('installedpackages/pfblockerngipsettings/config/0/enable_float', $float);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$leftover = self::ownRule('pfB_Old_v4 auto rule', 'destination', 'pfB_Old_v4');
		$rules = self::USER_RULES;
		array_splice($rules, 3, 0, [['tracker' => '1770000002'] + $leftover]);
		config_set_path('filter/rule', [$leftover, ...$rules]);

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
