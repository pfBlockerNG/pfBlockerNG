<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Issue #4597 on release/4.0 (scope recorded on #4598): a firewall reload that fails to launch stays owed until a
 * later pass actually launches one.
 *
 * The pass writes the new rules to config.xml before it launches the reload. When the launch fails, the change stays
 * pending, but the next pass compares config.xml's rules, which already match, with the rules it builds, and so skips
 * the reload and settles the change as applied. pf then keeps the old ruleset.
 *
 * Scenario: three real update passes on a temp tree
 *   Given an IPv4 group whose Deny_Inbound rules were applied
 *   When  it changes to Deny_Both and the pass cannot launch the reload
 *   And   the next pass runs with the reload available
 *   Then  that pass launches the reload, and only then settles the pending change.
 *
 * The owed reload alone does not take the rule-change path: that path kills every pfB table no auto rule uses, and an
 * Alias_* group's table is used only by the user's own rules.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class FilterReloadRetryTest extends TestCase
{
	use UpdatePassTrait;

	/** One update pass of the IPv4 group Abuse with $action; see updatePass(). */
	private function pass(string $action, bool $reloadPresent): int
	{
		return $this->updatePass($reloadPresent, self::group('Abuse', $action));
	}

	/** @return list<string> the descriptions of the pfB rules in config.xml */
	private static function ruleDescriptions(): array
	{
		return array_values(array_map(static fn(array $rule): string => (string) ($rule['descr'] ?? ''), config_get_path('filter/rule', [])));
	}

	/** Reaches a state where the Deny_Both rules are in config.xml but the reload that loads them failed to launch. */
	private function failALaunch(): void
	{
		$this->assertSame(1, $this->pass('Deny_Inbound', TRUE), 'given: the first pass applies the inbound rules with a reload; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$inbound = self::ruleDescriptions();
		$this->assertSame(0, $this->pass('Deny_Both', FALSE), 'when: the reload script is missing, nothing is launched');
		$this->assertNotSame($inbound, self::ruleDescriptions(), 'before: config.xml already holds the Deny_Both rules');
		$this->assertTrue(pfb_pending_changes(), 'before: the failed launch keeps the change pending');
	}

	public function testAReloadThatFailedToLaunchIsLaunchedByTheNextPassOnce(): void
	{
		$this->failALaunch();

		$this->assertSame(1, $this->pass('Deny_Both', TRUE), 'the next pass launches the reload the failed pass owed; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$this->assertFalse(pfb_pending_changes(), 'once the reload is launched, the change is settled');
		$this->assertSame(0, $this->pass('Deny_Both', TRUE), 'a launched reload is no longer owed, so an unchanged pass launches none');
	}

	public function testTheOwedReloadKillsNoTableOfAnAliasOnlyGroup(): void
	{
		$this->failALaunch();
		file_put_contents("{$this->dir}/tables", "pfB_Abuse_v4\n");

		$this->assertSame(1, $this->pass('Alias_Deny', TRUE), 'the owed reload is launched; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$calls = (string) @file_get_contents("{$this->dir}/pfctl.log");
		$this->assertStringNotContainsString('-t pfB_Abuse_v4 -T kill', $calls, 'the Alias_Deny table serves the user\'s own rules and stays loaded');
	}

	public function testAPassWithNoRuleChangeAndNothingOwedLaunchesNoReload(): void
	{
		$this->assertSame(1, $this->pass('Deny_Inbound', TRUE), 'given: the first pass applies the rules with a reload');

		$this->assertSame(0, $this->pass('Deny_Inbound', TRUE), 'an unchanged ruleset with no reload owed needs no reload');
		$this->assertFalse(pfb_pending_changes());
	}
}
