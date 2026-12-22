<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5462: an update gives the `pfB_` alias name in a user's filter rule the `_v4` suffix only when that finds the
 * alias.
 *
 * Very old versions named an IPv4 alias without the suffix. A user's IPv4 rule that still has such a name is updated
 * when the alias with the suffix exists and the one it names does not. Every other user rule stays as it was written.
 *
 * Real update passes on a temp tree (UpdatePassTrait). The group Watch is an Alias group: it has the alias
 * `pfB_Watch_v4` and no rule of its own.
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

	/** @return list<array<string, mixed>> the user's rules in config.xml */
	private static function userRules(): array
	{
		return array_values(array_filter(config_get_path('filter/rule', []), static fn(array $rule): bool => $rule['descr'] === 'user rule'));
	}

	/** @return array<string, array{string, array<string, string>}> */
	public static function oldNameProvider(): array
	{
		return [
			'source'         => ['source', []],
			'destination'    => ['destination', []],
			'floating rule'  => ['destination', ['floating' => 'yes']],
		];
	}

	/** @param array<string, string> $with */
	#[DataProvider('oldNameProvider')]
	public function testAnOldNameWhoseAliasNowHasTheSuffixIsUpdatedOnce(string $side, array $with): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		config_set_path('filter/rule', [self::userRule($side, 'pfB_Watch', $with)]);

		$this->updatePass(TRUE, $group);

		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias'), 'name'), 'given: this pass registers the alias');
		$updated = [self::userRule($side, 'pfB_Watch_v4', $with)];
		$this->assertSame($updated, config_get_path('filter/rule'));

		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->assertSame(0, $this->updatePass(TRUE, $group), 'the next pass has nothing to reload');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'and nothing to write');
		$this->assertSame($updated, config_get_path('filter/rule'));
	}

	/** @return array<string, array{array<string, mixed>, string}> the user's rule, and the action of the group Watch */
	public static function keptRuleProvider(): array
	{
		$rows = [];
		foreach (['Alias_Deny', 'Deny_Outbound'] as $action) {
			foreach (['source', 'destination'] as $side) {
				$rows["{$action}, {$side}, the DNSBL VIP alias while it is not served"] = [self::userRule($side, 'pfB_DNSBL_VIPs'), $action];
				$rows["{$action}, {$side}, no alias with either name"]                 = [self::userRule($side, 'pfB_Gone'), $action];
			}
			$rows["{$action}, a floating rule, no alias with either name"] = [self::userRule('source', 'pfB_Gone', ['floating' => 'yes']), $action];
			$rows["{$action}, IPv6 only"]                                  = [self::userRule('source', 'pfB_Watch', ['ipprotocol' => 'inet6']), $action];
			$rows["{$action}, IPv4 and IPv6"]                              = [self::userRule('source', 'pfB_Watch', ['ipprotocol' => 'inet46']), $action];
		}
		return $rows;
	}

	/** @param array<string, mixed> $rule */
	#[DataProvider('keptRuleProvider')]
	public function testEveryOtherUserRuleStaysAndNothingIsWritten(array $rule, string $action): void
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

	/** @return array<string, array{list<string>, string}> the configured pfB aliases, the name the rule has afterwards */
	public static function aliasNamesProvider(): array
	{
		return [
			'only the alias it names'      => [['pfB_DNSBL_VIPs'], 'pfB_DNSBL_VIPs'],
			'both aliases'                 => [['pfB_DNSBL_VIPs', 'pfB_DNSBL_VIPs_v4'], 'pfB_DNSBL_VIPs'],
			'only the one with the suffix' => [['pfB_DNSBL_VIPs_v4'], 'pfB_DNSBL_VIPs_v4'],
		];
	}

	/** @param list<string> $aliases */
	#[DataProvider('aliasNamesProvider')]
	public function testARuleIsUpdatedOnlyWhenItsOwnAliasIsGone(array $aliases, string $name): void
	{
		$none = array_fill_keys(['permit_inbound', 'permit_outbound', 'deny_inbound', 'deny_outbound', 'match_inbound', 'match_outbound', 'dnsbl_float'], [])
			+ ['inbound_floating' => '', 'outbound_floating' => ''];

		$built = pfb_build_autorule_list([self::userRule('destination', 'pfB_DNSBL_VIPs')], $none, 'order_0', PfbToggle::Off, ['wan'], ['lan'], $aliases);

		$this->assertSame([self::userRule('destination', $name)], $built);
	}

	public function testARuleStaysWhenThePassRemovesTheAliasWithTheSuffix(): void
	{
		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));
		$rules = [self::userRule('source', 'pfB_Watch')];
		config_set_path('filter/rule', $rules);

		$this->updatePass(TRUE, self::group('Watch', 'Disabled'));

		$this->assertSame([], config_get_path('aliases/alias'), 'given: this pass removes the alias');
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
		config_set_path('filter/rule', [$own, self::userRule('source', 'pfB_Gone')]);

		$this->updatePass(TRUE, self::group('Watch', 'Deny_Outbound'));

		$this->assertSame(['pfB_Watch_v4 auto rule', 'user rule'], array_column(config_get_path('filter/rule'), 'descr'));
		$this->assertSame('pfB_Watch_v4', config_get_path('filter/rule/0/destination/address'));
		$this->assertSame([self::userRule('source', 'pfB_Gone')], self::userRules());
	}
}
