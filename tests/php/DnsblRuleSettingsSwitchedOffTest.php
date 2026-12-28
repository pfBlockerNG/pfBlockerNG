<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Scenario (issue #6233): the DNSBL page keeps the interfaces of 'Permit Firewall Rules' and the IP List Action when DNSBL, or the permit
 * rule, is switched off. Nothing makes a rule then, so on a box whose groups have Alias actions only, an Update leaves the
 * user's rules where they are, also one described with 'pfB_' first. The rules DNSBL made before go.
 *
 * Real update passes on a temp tree (UpdatePassTrait).
 */
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblRuleSettingsSwitchedOffTest extends TestCase
{
	use UpdatePassTrait;

	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';

	/** Rule Order 'order_1' would move the pass rule before the block rule. */
	private const USER_RULES = [
		['type' => 'block', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => '198.51.100.7'],
			'descr' => 'user block', 'tracker' => '1700000101'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'pfB_ by hand', 'tracker' => '1700000102'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'user pass', 'tracker' => '1700000103'],
	];

	/** @return array<string, array{array<string, string>}> */
	public static function switchedOff(): array
	{
		return [
			'DNSBL off, permit rule interfaces stored' => [['pfb_dnsbl' => '', 'pfb_dnsbl_rule' => 'on', 'dnsbl_allow_int' => 'lan', 'action' => 'Disabled']],
			'DNSBL off, IP List Action stored'         => [['pfb_dnsbl' => '', 'pfb_dnsbl_rule' => '', 'dnsbl_allow_int' => '', 'action' => 'Deny_Both']],
			'permit rule off, its interfaces stored'   => [['pfb_dnsbl' => 'on', 'pfb_dnsbl_rule' => '', 'dnsbl_allow_int' => 'lan', 'action' => 'Disabled']],
		];
	}

	/** @param array<string, string> $settings */
	#[DataProvider('switchedOff')]
	public function testTheUsersRulesStayWhereTheyAre(array $settings): void
	{
		$this->dnsblSettings($settings);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		config_set_path('filter/rule', self::USER_RULES);

		$reloads = $this->updatePass(TRUE, $group);

		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'));
		$this->assertSame(0, $reloads, 'no rule changed, so nothing is reloaded');
	}

	/** @param array<string, string> $settings */
	#[DataProvider('switchedOff')]
	public function testTheRulesDnsblMadeBeforeGo(array $settings): void
	{
		$this->dnsblSettings($settings);
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		$made = [];
		foreach (['pfB_DNSBL_Ping' => '10.10.10.1', 'pfB_DNSBL_Permit' => '10.10.10.1', 'pfB_DNSBLIP_v4' => 'pfB_DNSBLIP_v4'] as $name => $address) {
			$made[] = ['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => $address],
				'descr' => "{$name} auto rule", 'tracker' => '1770000001'];
		}
		config_set_path('filter/rule', [...$made, ...self::USER_RULES]);

		$this->assertSame(1, $this->updatePass(TRUE, $group));

		$this->assertSame(self::USER_RULES, config_get_path('filter/rule'));
	}

	public function testWithDnsblAndItsPermitRuleOnTheRuleOrderAppliesAsBefore(): void
	{
		$this->dnsblSettings(['pfb_dnsbl' => 'on', 'pfb_dnsbl_rule' => 'on', 'dnsbl_allow_int' => 'lan', 'action' => 'Disabled']);
		config_set_path('filter/rule', self::USER_RULES);

		$this->updatePass(TRUE, self::group('Watch', 'Alias_Deny'));

		$this->assertSame(['user pass', 'user block'], array_values(array_filter(array_column(config_get_path('filter/rule'), 'descr'),
			static fn (string $descr): bool => !str_starts_with($descr, 'pfB_'))));
	}

	/** @param array<string, string> $settings */
	private function dnsblSettings(array $settings): void
	{
		foreach ($settings as $key => $value) {
			config_set_path(self::DNSBL . "/{$key}", $value);
		}
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', 'order_1');
	}
}
