<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5462: an update leaves the alias a user's filter rule names as the user wrote it.
 *
 * Very old versions named an IPv4 alias without the `_v4` suffix, and an update added the suffix to every such `pfB_`
 * name in a user's IPv4 rule, whether or not an alias of that name existed.
 *
 * Real update passes on a temp tree (UpdatePassTrait), with the group Watch as an Alias group, which has the alias
 * `pfB_Watch_v4` and no rule of its own, and as a group with an auto rule.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_build_autorule_list')]
final class FilterRuleAliasNameTest extends TestCase
{
	use UpdatePassTrait;

	/** @param array<string, string> $with @return array<string, mixed> a user's filter rule */
	private static function userRule(string $side, string $address, array $with = []): array
	{
		return $with + [$side => ['address' => $address]] + ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''],
			'destination' => ['any' => ''], 'descr' => 'user rule', 'tracker' => '1700000001'];
	}

	/** @return array<string, array{array<string, mixed>, string}> the user's rule, and the action of the group Watch */
	public static function ruleProvider(): array
	{
		$rows = [];
		foreach (['Alias_Deny', 'Deny_Outbound'] as $action) {
			foreach (['source', 'destination'] as $side) {
				$rows["{$action}, {$side}, an old name, the alias has the suffix now"] = [self::userRule($side, 'pfB_Watch'), $action];
				$rows["{$action}, {$side}, the DNSBL VIP alias, which has no suffix"]  = [self::userRule($side, 'pfB_DNSBL_VIPs'), $action];
				$rows["{$action}, {$side}, a name with no alias"]                      = [self::userRule($side, 'pfB_Gone'), $action];
			}
			$rows["{$action}, a floating rule"]                                    = [self::userRule('source', 'pfB_Watch', ['floating' => 'yes']), $action];
			$rows["{$action}, IPv6 only"]                                          = [self::userRule('source', 'pfB_Watch', ['ipprotocol' => 'inet6']), $action];
			$rows["{$action}, IPv4 and IPv6"]                                      = [self::userRule('source', 'pfB_Watch', ['ipprotocol' => 'inet46']), $action];
		}
		return $rows;
	}

	/** @param array<string, mixed> $rule */
	#[DataProvider('ruleProvider')]
	public function testAnUpdateKeepsTheUsersRuleAndWritesNothing(array $rule, string $action): void
	{
		$group = self::group('Watch', $action);
		$this->updatePass(TRUE, $group);
		// The order an update keeps: floating rules, then the package's rule, then the user's.
		$own   = config_get_path('filter/rule', []);
		$rules = isset($rule['floating']) ? [$rule, ...$own] : [...$own, $rule];
		config_set_path('filter/rule', $rules);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$this->assertSame(0, $this->updatePass(TRUE, $group), 'the filter is not reloaded');

		$this->assertSame($rules, config_get_path('filter/rule'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'the configuration is not written');
	}

	public function testAnOldNameDoesNotBringTheRuleOrderIn(): void
	{
		// With no rule of its own, the package leaves the user's rules in their order, whatever order the IP page sets.
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', 'order_4');
		$rules = [self::userRule('source', 'pfB_Watch'), self::userRule('source', '192.0.2.8', ['type' => 'block'])];
		config_set_path('filter/rule', $rules);

		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));

		$this->assertSame($rules, config_get_path('filter/rule'));
	}

	public function testTurningThePackageOffKeepsTheUsersRules(): void
	{
		$group = self::group('Watch', 'Deny_Outbound');
		$this->updatePass(TRUE, $group);
		$rules = [self::userRule('destination', 'pfB_DNSBL_VIPs'), self::userRule('source', 'pfB_Watch')];
		config_set_path('filter/rule', array_merge(config_get_path('filter/rule'), $rules));
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');

		$this->updatePass(TRUE, $group);

		$this->assertSame($rules, config_get_path('filter/rule'), 'only the package\'s own rule is removed');
	}

	public function testThePackagesOwnRuleWithAnOldNameIsBuiltAgain(): void
	{
		$own = ['descr' => 'pfB_Watch auto rule'] + self::userRule('destination', 'pfB_Watch', ['type' => 'reject']);
		config_set_path('filter/rule', [$own, self::userRule('source', 'pfB_Watch')]);

		$this->updatePass(TRUE, self::group('Watch', 'Deny_Outbound'));

		$this->assertSame(['pfB_Watch_v4 auto rule', 'user rule'], array_column(config_get_path('filter/rule'), 'descr'));
		$this->assertSame('pfB_Watch_v4', config_get_path('filter/rule/0/destination/address'));
		$this->assertSame(self::userRule('source', 'pfB_Watch'), config_get_path('filter/rule/1'), 'the user\'s rule next to it is not');
	}
}
