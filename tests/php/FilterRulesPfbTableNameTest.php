<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Which firewall rules the filter-log daemon lists as pfBlockerNG's, and under which table name.
 *
 * Feature: a rule is pfBlockerNG's through a table whose name starts with pfB_ in that exact case
 *
 *   pfb_filterrules() reads `pfctl -vvsr` and keeps, per tracker id, the table name the IP logs
 *   and the Alerts page show for the rule. Every table pfBlockerNG creates carries the pfB_ prefix:
 *   the feed aliases (Deny, Permit, Match, Native; IPv4 and IPv6), the GeoIP aliases, the aggregate
 *   aliases and pfB_DNSBL_VIPs (the DNSBL VIP host alias of the Ping and Permit rules; its port
 *   alias pfB_DNSBL_Ports is written inline by pf, never as a table). A rule the admin writes over
 *   one of them is listed too. Another table whose name matches the prefix only in another letter
 *   case (pfb_mylist, PFB_list) is not pfBlockerNG's and never names the rule.
 *
 *   Scenario: each kind of pfBlockerNG table names its rule, with the rule's action and interface
 *   Scenario: a rule naming another-case table first is listed under the pfBlockerNG table
 *   Scenario: a rule with only another-case tables is not pfBlockerNG's
 */
#[CoversFunction('pfb_filterrules')]
final class FilterRulesPfbTableNameTest extends TestCase
{
	private string $root;

	/** @var array<string, mixed> */
	private array $savedPfb;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_filterrules_' . bin2hex(random_bytes(6));
		mkdir($this->root, 0777, TRUE);
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb']['pfctl'] = __DIR__ . '/fixtures/fake_pfctl.sh';
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		putenv('PFB_FAKE_RULES');
		@unlink("{$this->root}/rules.txt");
		@rmdir($this->root);
	}

	/** The rule map pfb_filterrules() builds from these `pfctl -vvsr` rule lines. */
	private function ruleMap(string ...$lines): array
	{
		file_put_contents("{$this->root}/rules.txt", implode("\n", $lines) . "\n");
		putenv("PFB_FAKE_RULES={$this->root}/rules.txt");
		// Reading a new tracker id warns once inside pfb_filterrules(); the rule is still stored.
		set_error_handler(static function (int $errno, string $message): bool {
			return str_contains($message, 'Undefined array key');
		});
		try {
			return pfb_filterrules();
		} finally {
			restore_error_handler();
		}
	}

	/** The table name and the rule type of one rule's entry; the alias side ('dir') is FilterlogRuleSideTest's. */
	private static function nameAndType(?array $entry): ?array
	{
		return $entry === NULL ? NULL : ['name' => $entry['name'] ?? NULL, 'type' => $entry['type'] ?? NULL];
	}

	/**
	 * One rule line per kind of table pfBlockerNG creates, as `pfctl -vvsr` prints it.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string, 3: string}> line, tracker, table, type
	 */
	public static function pfbTables(): array
	{
		return [
			'Deny feed, IPv4' => [
				'@1(1770000001) block drop in log quick on em0 inet from <pfB_Ads_v4:12> to any label "USER_RULE: pfB_Ads_v4 auto rule" ridentifier 1770000001',
				'1770000001', 'pfB_Ads_v4', 'block'],
			'Deny feed, IPv6' => [
				'@2(1770000002) block drop in log quick on em0 inet6 from <pfB_Ads_v6:3> to any label "USER_RULE: pfB_Ads_v6 auto rule" ridentifier 1770000002',
				'1770000002', 'pfB_Ads_v6', 'block'],
			'Permit feed' => [
				'@3(1770000003) pass in log quick on em1 inet from any to <pfB_Allow_v4:4> flags S/SA keep state label "USER_RULE: pfB_Allow_v4 auto rule" ridentifier 1770000003',
				'1770000003', 'pfB_Allow_v4', 'pass'],
			'Match feed' => [
				'@4(1770000004) match in log on em0 inet from <pfB_Watch_v4:7> to any label "USER_RULE: pfB_Watch_v4 auto rule" ridentifier 1770000004',
				'1770000004', 'pfB_Watch_v4', 'unkn(%u)'],
			'GeoIP alias' => [
				'@5(1770000005) block drop in log quick on em0 inet from <pfB_Top_v4:250> to any label "USER_RULE: pfB_Top_v4 auto rule" ridentifier 1770000005',
				'1770000005', 'pfB_Top_v4', 'block'],
			"aggregate alias in the admin's own rule" => [
				'@6(1770000006) block drop in log quick on em2 inet from <pfB_Deny_Aggregated_v4:90> to any label "USER_RULE: my rule" ridentifier 1770000006',
				'1770000006', 'pfB_Deny_Aggregated_v4', 'block'],
			"feed alias in the admin's own rule, as destination" => [
				'@7(1770000007) block return out log quick on em1 inet from any to <pfB_Ads_v4:12> label "USER_RULE: my outbound rule" ridentifier 1770000007',
				'1770000007', 'pfB_Ads_v4', 'block'],
			'DNSBL VIP Ping rule' => [
				'@8(1770000008) pass in quick on em1 inet6 proto ipv6-icmp from any to <pfB_DNSBL_VIPs:2> keep state label "USER_RULE: pfB_DNSBL_Ping" ridentifier 1770000008',
				'1770000008', 'pfB_DNSBL_VIPs', 'pass'],
			'DNSBL VIP Permit rule (inline port list)' => [
				'@9(1770000009) pass in quick on em1 inet6 proto tcp from any to <pfB_DNSBL_VIPs:2> port = 443 flags S/SA keep state label "USER_RULE: pfB_DNSBL_Permit" ridentifier 1770000009',
				'1770000009', 'pfB_DNSBL_VIPs', 'pass'],
		];
	}

	#[DataProvider('pfbTables')]
	public function test_each_kind_of_pfblockerng_table_names_its_rule(string $line, string $tracker, string $table, string $type): void
	{
		$map = $this->ruleMap($line);

		$this->assertSame(['name' => $table, 'type' => $type], self::nameAndType($map[$tracker] ?? NULL));
		$this->assertSame([$tracker], $map['id']);
		$this->assertSame([], $map['other']);
	}

	public static function otherCaseFirst(): array
	{
		return [
			'lower-case table first' => [
				'@10(1770000010) block drop in log quick on em0 inet from <pfb_mylist:5> to <pfB_Ads_v4:12> label "USER_RULE: my rule" ridentifier 1770000010'],
			'upper-case table first' => [
				'@10(1770000010) block drop in log quick on em0 inet from <PFB_list:5> to <pfB_Ads_v4:12> label "USER_RULE: my rule" ridentifier 1770000010'],
		];
	}

	#[DataProvider('otherCaseFirst')]
	public function test_a_rule_naming_another_case_table_first_is_listed_under_the_pfblockerng_table(string $line): void
	{
		$map = $this->ruleMap($line);

		$this->assertSame(['name' => 'pfB_Ads_v4', 'type' => 'block'], self::nameAndType($map['1770000010'] ?? NULL));
	}

	public function test_a_rule_with_only_another_case_table_is_not_pfblockerngs(): void
	{
		$map = $this->ruleMap(
			'@11(1770000011) block drop in log quick on em0 inet from <pfb_mylist:5> to any label "USER_RULE: my rule" ridentifier 1770000011',
		);

		$this->assertArrayNotHasKey('1770000011', $map);
		$this->assertSame([], $map['id']);
		$this->assertArrayHasKey('1770000011', $map['other']);
	}

	public function test_every_kind_together_keeps_one_entry_per_rule_and_its_interfaces(): void
	{
		$rows = self::pfbTables();
		$map = $this->ruleMap(...array_column($rows, 0));

		foreach ($rows as $kind => [$line, $tracker, $table, $type]) {
			$this->assertSame(['name' => $table, 'type' => $type], self::nameAndType($map[$tracker] ?? NULL), $kind);
		}
		$this->assertSame(array_column($rows, 1), $map['id']);
		$this->assertSame(['em0' => '', 'em1' => '', 'em2' => ''], $map['int']);
	}
}
