<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * pfb_diff_managed_rules() — pure diff helper that classifies pfBlockerNG-owned
 * filter rules as created / modified / removed between two rule arrays, and sets
 * 'reordered' = TRUE when the rules differ and no pfB rule changed content (only order or user rules differ).
 */
#[CoversFunction('pfb_diff_managed_rules')]
#[CoversFunction('pfb_rules_differ')]
final class ManagedRuleDiffTest extends TestCase
{
	private const APPLY = 'src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc';

	/** Minimal pfB rule with a given descr and optional extra field. */
	private static function rule(string $descr, array $extra = []): array
	{
		return array_merge(['descr' => $descr, 'type' => 'block', 'interface' => 'wan'], $extra);
	}

	public function testEmptyInputsReturnsEmptyDiff(): void
	{
		$result = pfb_diff_managed_rules([], []);

		$this->assertSame([], $result['created'],  'created must be empty for empty inputs');
		$this->assertSame([], $result['modified'], 'modified must be empty for empty inputs');
		$this->assertSame([], $result['removed'],  'removed must be empty for empty inputs');
		$this->assertFalse($result['reordered'],   'nothing changed, so nothing is in another order');
	}

	public function testCreatedDetectedWhenPfbRuleAddedToNew(): void
	{
		$old = [];
		$new = [self::rule('pfB_Deny_Inbound_WAN')];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertContains('pfB_Deny_Inbound_WAN', $result['created'],
			'a pfB rule present in new but absent in old must appear in created');
		$this->assertSame([], $result['modified']);
		$this->assertSame([], $result['removed']);
		$this->assertFalse($result['reordered']);
	}

	public function testRemovedDetectedWhenPfbRuleDroppedFromNew(): void
	{
		$old = [self::rule('pfB_PRI4_Outbound')];
		$new = [];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertContains('pfB_PRI4_Outbound', $result['removed'],
			'a pfB rule present in old but absent in new must appear in removed');
		$this->assertSame([], $result['created']);
		$this->assertSame([], $result['modified']);
		$this->assertFalse($result['reordered']);
	}

	public function testModifiedDetectedWhenPfbRuleContentChanges(): void
	{
		$old = [self::rule('pfB_DNSBL_Permit', ['interface' => 'lan'])];
		$new = [self::rule('pfB_DNSBL_Permit', ['interface' => 'opt1'])];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertContains('pfB_DNSBL_Permit', $result['modified'],
			'same descr with differing content must appear in modified, not created/removed');
		$this->assertSame([], $result['created']);
		$this->assertSame([], $result['removed']);
		$this->assertFalse($result['reordered']);
	}

	public function testReorderedTrueWhenPfbRulesSwapOrderOnly(): void
	{
		$rule_a = self::rule('pfB_Deny_Inbound_WAN');
		$rule_b = self::rule('pfB_PRI4_Outbound');
		$old    = [$rule_a, $rule_b];
		$new    = [$rule_b, $rule_a];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertSame([], $result['created'],  'no pfB rule created on a pure reorder');
		$this->assertSame([], $result['modified'], 'no pfB rule modified on a pure reorder');
		$this->assertSame([], $result['removed'],  'no pfB rule removed on a pure reorder');
		$this->assertTrue($result['reordered'],    'reordered must be TRUE when pfB sets are identical');
	}

	public function testUserRulesNeverAppearInDiff(): void
	{
		// Only a non-pfB rule changes — the pfB diff must be empty and reordered TRUE.
		$old = [self::rule('My LAN rule', ['type' => 'pass'])];
		$new = [self::rule('My LAN rule', ['type' => 'block'])];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertSame([], $result['created'],
			'a changed user rule must not appear in created');
		$this->assertSame([], $result['modified'],
			'a changed user rule must not appear in modified');
		$this->assertSame([], $result['removed'],
			'a changed user rule must not appear in removed');
		$this->assertTrue($result['reordered'],
			'reordered TRUE when only user rules differ (pfB set is unchanged)');
	}

	public function testUserRuleAddedOnlyYieldsReorderedTrue(): void
	{
		// Adding a user rule: pfB diff empty, reordered TRUE.
		$old = [self::rule('pfB_Deny_Inbound_WAN')];
		$new = [self::rule('pfB_Deny_Inbound_WAN'), self::rule('User block rule')];

		$result = pfb_diff_managed_rules($old, $new);

		$this->assertSame([], $result['created']);
		$this->assertSame([], $result['modified']);
		$this->assertSame([], $result['removed']);
		$this->assertTrue($result['reordered'],
			'adding only a user rule leaves the pfB set unchanged → reordered TRUE');
	}

	/** @return array<string, array{list<array<string, mixed>>, list<array<string, mixed>>, bool, bool}> the old rules, the new ones, whether one is modified, and whether the order changed */
	public static function rulesOfOneAlias(): array
	{
		$out  = self::rule('pfB_Test_v4', ['interface' => 'lan', 'tracker' => '1770000001']);
		$wan  = self::rule('pfB_Test_v4', ['gateway' => 'WAN1', 'tracker' => '1770000002']);
		$wan2 = ['gateway' => 'WAN2'] + $wan;
		$opt  = self::rule('pfB_Test_v4', ['interface' => 'opt1', 'tracker' => '1770000003']);
		$other = self::rule('pfB_Other_v4', ['tracker' => '1770000004']);
		return [
			'the first one changes'      => [[$wan, $out], [$wan2, $out], TRUE, FALSE],
			'beside another alias'       => [[$other, $wan, $out], [$other, $wan2, $out], TRUE, FALSE],
			'the last one changes'       => [[$out, $wan], [$out, $wan2], TRUE, FALSE],
			'one more interface'         => [[$wan, $out], [$opt, $wan, $out], TRUE, FALSE],
			'one interface less'         => [[$opt, $wan, $out], [$wan, $out], TRUE, FALSE],
			'one twice, another gone'    => [[$opt, $wan, $wan], [$opt, $opt, $wan], TRUE, FALSE],
			'another order'              => [[$wan, $out], [$out, $wan], FALSE, TRUE],
			'no change'                  => [[$wan, $out], [$wan, $out], FALSE, FALSE],
			'a tracker that is a number' => [[$wan, $out], [['tracker' => 1770000002] + $wan, $out], FALSE, FALSE],
		];
	}

	/** Issue #6037: the rules of an alias share one description, for both directions and for each interface. */
	#[DataProvider('rulesOfOneAlias')]
	public function testEachRuleOfAnAliasCounts(array $old, array $new, bool $modified, bool $reordered): void
	{
		$this->assertSame(
			['created' => [], 'modified' => $modified ? ['pfB_Test_v4'] : [], 'removed' => [], 'reordered' => $reordered],
			pfb_diff_managed_rules($old, $new)
		);
	}

	/** What the Update logs before it reloads the filter, as its source stands. */
	#[DataProvider('rulesOfOneAlias')]
	public function testTheUpdateLogsWhatChanged(array $old, array $new, bool $modified, bool $reordered): void
	{
		$prior = $GLOBALS['pfb'] ?? [];
		$file  = (string) tempnam(sys_get_temp_dir(), 'pfb_rule_log_');
		$GLOBALS['pfb'] = ['log' => $file, 'run_stdout_override' => FALSE] + $prior;
		try {
			pfb_test_page_eval(
				pfb_test_page_region(self::APPLY, '$log = "\n===[  Aliastables / Rules  ]', 'if (!empty($pfb_alias_lists)) {'),
				['orig_rules_nocreated' => $old, 'new_rules_nocreated' => $new]
			);
			$logged = (string) file_get_contents($file);
		} finally {
			$GLOBALS['pfb'] = $prior;
			unlink($file);
		}

		$changed = $modified || $reordered;
		$this->assertStringContainsStringIgnoringCase('applying Filter Reload', $logged);
		$this->assertSame($changed, str_contains($logged, 'Firewall rule changes found'), $logged);
		$this->assertSame($modified, str_contains($logged, 'Modified: pfB_Test_v4'), $logged);
		$this->assertSame($reordered, str_contains($logged, 'Rule order changed'), $logged);
	}

	/** @return array<string, array{array<string, mixed>, array<string, mixed>, bool}> the stored rule, the generated one, and whether that is a change */
	public static function ruleChanges(): array
	{
		$nested = static fn (string $port): array => ['destination' => ['address' => 'pfB_Test_v4', 'port' => $port]];
		return [
			'gateways that are equal numbers' => [['gateway' => '1e1'], ['gateway' => '10e0'], TRUE],
			'a zero in front'                 => [['gateway' => '1'], ['gateway' => '01'], TRUE],
			'equal numbers one level down'    => [$nested('1e1'), $nested('10e0'), TRUE],
			'other gateways'                  => [['gateway' => 'WAN_DHCP'], ['gateway' => 'WAN2_DHCP'], TRUE],
			'a gateway more'                  => [[], ['gateway' => 'WAN_DHCP'], TRUE],
			'a gateway less'                  => [['gateway' => 'WAN_DHCP'], [], TRUE],
			'one empty field for another'     => [['log' => ''], ['quick' => ''], TRUE],
			'a text for a nested field'       => [['source' => 'any'], ['source' => ['any' => '']], TRUE],
			'the same'                        => [['gateway' => '1e1'], ['gateway' => '1e1'], FALSE],
			'a tracker as a number'           => [['tracker' => '1770012345'], ['tracker' => 1770012345], FALSE],
			'nested keys in another order'    => [$nested('80'), ['destination' => ['port' => '80', 'address' => 'pfB_Test_v4']], FALSE],
			'the keys in another order'       => [['log' => '', 'gateway' => 'WAN_DHCP'], ['gateway' => 'WAN_DHCP', 'log' => ''], FALSE],
		];
	}

	/** Issue #5959: PHP's != takes two numeric strings of equal value for the same. */
	#[DataProvider('ruleChanges')]
	public function testARuleIsModifiedByTheTextOfItsFields(array $stored, array $generated, bool $changed): void
	{
		$result = pfb_diff_managed_rules([self::rule('pfB_Test_v4', $stored)], [self::rule('pfB_Test_v4', $generated)]);

		$this->assertSame($changed ? ['pfB_Test_v4'] : [], $result['modified']);
	}

	/** The two decisions of the Update that follow from the rules, as they stand in its source. */
	#[DataProvider('ruleChanges')]
	public function testTheUpdateWritesAndReloadsAChangedRule(array $stored, array $generated, bool $changed): void
	{
		$write  = strstr(pfb_test_page_source(self::APPLY), "config_set_path('filter/rule', \$new_rules);", TRUE);
		$write  = substr($write, strrpos($write, 'if ('));
		$reload = pfb_test_page_region(self::APPLY, 'if ($pfb_reload || ', "if (!\$pfb['save'])");
		$decide = static function (string $condition) use ($stored, $generated): bool {
			$pfb = ['autorules' => TRUE, 'enable' => PfbToggle::On, 'remove' => FALSE];
			$pfb_reload = FALSE;
			$orig_rules_nocreated = [self::rule('My rule'), self::rule('pfB_Test_v4', $stored)];
			$new_rules_nocreated  = [self::rule('My rule'), self::rule('pfB_Test_v4', $generated)];
			return eval("{$condition} return TRUE; } return FALSE;");
		};

		$this->assertSame($changed, $decide($write), 'the rules are written to config.xml');
		$this->assertSame($changed, $decide($reload), 'the filter is reloaded');
	}

	public function testRulesInAnotherOrderDiffer(): void
	{
		$rules = [self::rule('My rule'), self::rule('pfB_Test_v4')];

		$this->assertTrue(pfb_rules_differ($rules, array_reverse($rules)));
		$this->assertTrue(pfb_rules_differ($rules, [$rules[0]]));
		$this->assertTrue(pfb_rules_differ([], $rules));
		$this->assertFalse(pfb_rules_differ($rules, $rules));
	}
}
