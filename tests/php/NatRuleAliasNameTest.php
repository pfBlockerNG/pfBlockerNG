<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * issue #5394: an update leaves the alias a user's NAT rule names as the user wrote it.
 *
 * Very old versions named an IPv4 alias without the `_v4` suffix, and an update added the suffix to every such `pfB_`
 * name in a NAT rule, whether or not an alias of that name existed.
 *
 * Real update passes on a temp tree (UpdatePassTrait). The group Watch is an Alias group, so its alias is
 * `pfB_Watch_v4`.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class NatRuleAliasNameTest extends TestCase
{
	use UpdatePassTrait;

	/** @return array<string, mixed> a user's port forward */
	private static function natRule(string $side, string $address): array
	{
		return [$side => ['address' => $address, 'port' => '443']] + ['interface' => 'wan', 'ipprotocol' => 'inet', 'protocol' => 'tcp',
			'source' => ['any' => ''], 'destination' => ['network' => 'wanip', 'port' => '443'], 'target' => '192.0.2.10',
			'local-port' => '443', 'descr' => 'user port forward'];
	}

	/** @return array<string, array{string, string}> side, the name the rule has */
	public static function nameProvider(): array
	{
		$rows = [];
		foreach (['source', 'destination'] as $side) {
			$rows["{$side}, an old name, the alias has the suffix now"]  = [$side, 'pfB_Watch'];
			$rows["{$side}, the DNSBL VIP alias, which has no suffix"]   = [$side, 'pfB_DNSBL_VIPs'];
			$rows["{$side}, a name with no alias"]                       = [$side, 'pfB_Gone'];
			$rows["{$side}, an IPv4 name"]                               = [$side, 'pfB_Watch_v4'];
			$rows["{$side}, an IPv6 name"]                               = [$side, 'pfB_Watch_v6'];
		}
		return $rows;
	}

	#[DataProvider('nameProvider')]
	public function testAnUpdateKeepsTheNameAndWritesNothing(string $side, string $name): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$this->assertSame(['pfB_Watch_v4'], array_column(config_get_path('aliases/alias'), 'name'), 'given: the alias with the suffix exists');
		$rules = [self::natRule($side, $name)];
		config_set_path('nat/rule', $rules);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		$this->updatePass(TRUE, $group);

		$this->assertSame($rules, config_get_path('nat/rule'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'the configuration is not written');
	}

	#[DataProvider('nameProvider')]
	public function testTurningThePackageOffAsAnUninstallDoesKeepsTheName(string $side, string $name): void
	{
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$rules = [self::natRule($side, $name)];
		config_set_path('nat/rule', $rules);
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');

		$this->updatePass(TRUE, $group);

		$this->assertSame([], config_get_path('aliases/alias'), 'given: the package\'s aliases are gone');
		$this->assertSame($rules, config_get_path('nat/rule'));
	}
}
