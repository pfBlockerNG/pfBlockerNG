<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_rule_alias_packets(): the widget's per-alias rule and packet aggregation
 * over the pfB filter rules and the pf tracker counters.
 */
#[CoversFunction('pfb_rule_alias_packets')]
final class RuleAliasPacketsTest extends TestCase
{
	public function testAggregatesEnabledDisabledAndSkipsDnsblAndNonPfbRules(): void
	{
		$filter_rules = [
			// enabled pfB deny on the source side
			['descr' => 'pfB_Alpha', 'tracker' => 101, 'type' => 'block',
				'source' => ['address' => 'pfB_Alpha_v4'], 'destination' => ['address' => 'any']],
			// disabled pfB rule on the destination side
			['descr' => 'pfB_Beta', 'tracker' => 102, 'type' => 'pass', 'disabled' => '',
				'source' => ['address' => 'any'], 'destination' => ['address' => 'pfB_Beta_v4']],
			// DNSBL Ping rule: skipped entirely, its tracker is never counted
			['descr' => 'pfB_DNSBL_Ping', 'tracker' => 103, 'type' => 'pass',
				'source' => ['address' => 'pfB_Gamma_v4'], 'destination' => ['address' => 'any']],
			// not a pfB rule: tracked, but names no pfB alias
			['descr' => 'LAN to any', 'tracker' => 104, 'type' => 'pass',
				'source' => ['address' => 'lan_net'], 'destination' => ['address' => 'any']],
		];
		$pf_rules = [
			['tracker' => 101, 'packets' => 40],
			'pfctl: rule lookup failed',          // non-array entry
			['tracker' => 102, 'packets' => 15],
			['tracker' => 103, 'packets' => 999], // Ping tracker: not tracked
			['tracker' => 104, 'packets' => 7],
			['tracker' => 101, 'packets' => -5], // negative packets: no contribution
		];

		$this->assertSame(
			[
				'pfB_Alpha_v4' => ['rule' => 1, 'packets' => 40, 'type' => 'Block'],
				'pfB_Beta_v4'  => ['rule' => 0, 'packets' => 15, 'type' => ''],
			],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}

	public function testTwoEnabledRulesOnOneAliasCountTwoAndTheirTrackersSumTheirPackets(): void
	{
		$filter_rules = [
			['descr' => 'pfB_Alpha in', 'tracker' => 201, 'type' => 'block',
				'source' => ['address' => 'pfB_Alpha_v4'], 'destination' => ['address' => 'any']],
			['descr' => 'pfB_Alpha out', 'tracker' => 202, 'type' => 'block',
				'source' => ['address' => 'any'], 'destination' => ['address' => 'pfB_Alpha_v4']],
		];
		$pf_rules = [
			['tracker' => 201, 'packets' => 30],
			['tracker' => 202, 'packets' => 12],
		];

		$this->assertSame(
			['pfB_Alpha_v4' => ['rule' => 2, 'packets' => 42, 'type' => 'Block']],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}

	public function testDnsblPermitRuleIsSkippedLikeThePingRule(): void
	{
		$filter_rules = [
			['descr' => 'pfB_DNSBL_Permit', 'tracker' => 301, 'type' => 'pass',
				'source' => ['address' => 'pfB_Delta_v4'], 'destination' => ['address' => 'any']],
		];
		$pf_rules = [['tracker' => 301, 'packets' => 500]];

		$this->assertSame([], pfb_rule_alias_packets($filter_rules, $pf_rules));
	}

	public function testRuleWithAnEmptyTypeIsLabelledUnknown(): void
	{
		$filter_rules = [
			['descr' => 'pfB_Epsilon', 'tracker' => 401, 'type' => '',
				'source' => ['address' => 'pfB_Epsilon_v4'], 'destination' => ['address' => 'any']],
		];
		$pf_rules = [['tracker' => 401, 'packets' => 5]];

		$this->assertSame(
			['pfB_Epsilon_v4' => ['rule' => 1, 'packets' => 5, 'type' => 'unknown']],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}

	/**
	 * IP groups named DNSBL_Permit, DNSBL_Ping, DNSBL_Permitted, or DNSBL_Pinger
	 * (v4 and v6; suffix " auto rule", " AR", or none). Each row is that group's
	 * own rule: descr is its alias plus the suffix, and the alias sits on source
	 * or destination.
	 *
	 * @return array<string, array{string, string, string, string, string, int, int}>
	 */
	public static function ipGroupRulesNamedLikeDnsblPingOrPermit(): array
	{
		$rows = [];
		$tracker = 1000;
		foreach (['DNSBL_Permit', 'DNSBL_Ping', 'DNSBL_Permitted', 'DNSBL_Pinger'] as $group) {
			foreach (['v4', 'v6'] as $family) {
				foreach ([' auto rule', ' AR', ''] as $suffix) {
					foreach (['source', 'destination'] as $side) {
						$alias = "pfB_{$group}_{$family}";
						$type = $side === 'source' ? 'block' : 'reject';
						$type_label = $side === 'source' ? 'Block' : 'Reject';
						$packets = $tracker - 900;
						$suffix_label = $suffix === '' ? 'no suffix' : trim($suffix);
						$rows["{$alias} {$suffix_label} on {$side}"] = [
							"{$alias}{$suffix}",
							$alias,
							$side,
							$type,
							$type_label,
							$packets,
							$tracker,
						];
						$tracker++;
					}
				}
			}
		}

		return $rows;
	}

	/**
	 * Issue #5466: a group's own rule is counted when its name only starts like
	 * the DNSBL ping or permit rule. One rule, that rule's packets, its type.
	 *
	 * @param 'source'|'destination' $side
	 */
	#[DataProvider('ipGroupRulesNamedLikeDnsblPingOrPermit')]
	public function testCountsAnIpGroupRuleWhoseNameStartsLikeTheDnsblPingOrPermitRule(
		string $descr,
		string $alias,
		string $side,
		string $type,
		string $type_label,
		int $packets,
		int $tracker
	): void {
		$filter_rules = [[
			'descr' => $descr,
			'tracker' => $tracker,
			'type' => $type,
			'source' => ['address' => $side === 'source' ? $alias : 'any'],
			'destination' => ['address' => $side === 'destination' ? $alias : 'any'],
		]];
		$pf_rules = [['tracker' => $tracker, 'packets' => $packets]];

		$this->assertSame(
			[$alias => ['rule' => 1, 'packets' => $packets, 'type' => $type_label]],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}

	/**
	 * The ping and permit rules DNSBL itself writes, for every suffix form.
	 *
	 * @return array<string, array{string}>
	 */
	public static function dnsblMadePingAndPermitRules(): array
	{
		$rows = [];
		foreach ([
			'pfB_DNSBL_Ping',
			'pfB_DNSBL_Ping auto rule',
			'pfB_DNSBL_Ping AR',
			'pfB_DNSBL_Permit',
			'pfB_DNSBL_Permit auto rule',
			'pfB_DNSBL_Permit AR',
		] as $descr) {
			$rows[$descr] = [$descr];
		}

		return $rows;
	}

	/**
	 * Those DNSBL-made rules stay out of the widget totals. The rule names
	 * pfB_Delta_v4 and carries packets, so an empty result means it was left out.
	 */
	#[DataProvider('dnsblMadePingAndPermitRules')]
	public function testDnsblMadePingAndPermitRulesStayOutForEverySuffix(string $descr): void
	{
		$filter_rules = [[
			'descr' => $descr,
			'tracker' => 301,
			'type' => 'pass',
			'source' => ['address' => 'pfB_Delta_v4'],
			'destination' => ['address' => 'any'],
		]];
		$pf_rules = [['tracker' => 301, 'packets' => 500]];

		$this->assertSame([], pfb_rule_alias_packets($filter_rules, $pf_rules));
	}

	/**
	 * Aliases that are not pfBlockerNG's: their names only contain pfb_ in another
	 * letter case, or not at the start. pfBlockerNG names its own aliases pfB_.
	 *
	 * @return array<string, array{string}>
	 */
	public static function adminAliasesThatOnlyContainPfb(): array
	{
		return [
			'lower-case prefix' => ['pfb_mylist'],
			'upper-case prefix' => ['PFB_list'],
			'mixed-case prefix' => ['Pfb_hosts'],
			'pfb_ inside the name' => ['my_pfb_hosts'],
			'pfB_ inside the name' => ['office_pfB_hosts'],
		];
	}

	/** A rule over such an alias alone is not counted. */
	#[DataProvider('adminAliasesThatOnlyContainPfb')]
	public function testARuleOverAnAliasThatOnlyContainsPfbIsNotCounted(string $alias): void
	{
		$filter_rules = [
			['descr' => 'admin rule', 'tracker' => 501, 'type' => 'block',
				'source' => ['address' => $alias], 'destination' => ['address' => 'any']],
		];
		$pf_rules = [['tracker' => 501, 'packets' => 70]];

		$this->assertSame([], pfb_rule_alias_packets($filter_rules, $pf_rules));
	}

	/** A rule with such an alias and a pfBlockerNG alias is counted once, under the pfBlockerNG alias. */
	#[DataProvider('adminAliasesThatOnlyContainPfb')]
	public function testARuleWithAnAdminAliasAndAPfbAliasIsCountedOnlyUnderThePfbAlias(string $alias): void
	{
		$filter_rules = [
			['descr' => 'admin rule', 'tracker' => 502, 'type' => 'block',
				'source' => ['address' => $alias], 'destination' => ['address' => 'pfB_Alpha_v4']],
		];
		$pf_rules = [['tracker' => 502, 'packets' => 25]];

		$this->assertSame(
			['pfB_Alpha_v4' => ['rule' => 1, 'packets' => 25, 'type' => 'Block']],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}

	/**
	 * Every kind of alias pfBlockerNG builds keeps its count: feed aliases (v4, v6),
	 * a GeoIP alias, and an aggregate alias in a rule of the admin's own.
	 *
	 * @return array<string, array{string, string}>
	 */
	public static function pfblockerngAliasKinds(): array
	{
		return [
			'feed alias, IPv4' => ['pfB_Ads_v4', 'block'],
			'feed alias, IPv6' => ['pfB_Ads_v6', 'reject'],
			'Permit feed alias' => ['pfB_Allow_v4', 'pass'],
			'Match feed alias' => ['pfB_Watch_v4', 'match'],
			'GeoIP alias' => ['pfB_NAmerica_v4', 'block'],
			'aggregate alias' => ['pfB_Deny_Aggregated_v4', 'block'],
		];
	}

	#[DataProvider('pfblockerngAliasKinds')]
	public function testEveryKindOfPfblockerngAliasKeepsItsCount(string $alias, string $type): void
	{
		$filter_rules = [
			['descr' => 'rule', 'tracker' => 601, 'type' => $type,
				'source' => ['address' => 'any'], 'destination' => ['address' => $alias]],
		];
		$pf_rules = [['tracker' => 601, 'packets' => 9]];

		$this->assertSame(
			[$alias => ['rule' => 1, 'packets' => 9, 'type' => ucfirst($type)]],
			pfb_rule_alias_packets($filter_rules, $pf_rules)
		);
	}
}
