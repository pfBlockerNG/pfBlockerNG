<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_firewall_rule() — pins the rule-array assembly and bucket dispatch for
 * all nine action values, the Advanced Inbound and Advanced Outbound feed
 * settings, vtype, float, log, and the Deny_Both / Permit_Both / Match_Both
 * fall-through behaviour.
 *
 * Each test calls pfb_firewall_rule() against a sandboxed $GLOBALS['pfb'] and
 * asserts the rule pushed onto the correct per-direction bucket; no live pfSense
 * state is involved.
 *
 * Intent anchors (from the UI help texts in pfblockerng_category_edit.php):
 *   - Baseline: auto-rule uses 'any' port, 'any' protocol, 'any' destination,
 *     'any' gateway.
 *   - Advanced Inbound (alias = source): Custom DST Port → destination port;
 *     Custom Destination → destination address; autonot_in inverts the custom
 *     destination address; aproto_in / agateway_in refine the rule.
 *   - Advanced Outbound (alias = destination): Custom DST Port → destination
 *     port; Custom Source → source address; autonot_out inverts the custom
 *     source address; aproto_out / agateway_out refine the rule.
 *   - Invert Source/Destination (autoaddrnot_in / autoaddrnot_out) REQUIRES
 *     Action = Alias_Native (UI validation lines 619-628). Alias_Native has NO
 *     switch case in pfb_firewall_rule() and therefore emits NO auto-rule — the
 *     intended semantics: use the native alias directly in a hand-crafted
 *     inverted rule. The aaddrnot branches inside pfb_firewall_rule() are
 *     therefore unreachable in valid config and are intentionally NOT asserted
 *     as a feature here — see testInvertActionAliasNativeProducesNoAutoRule.
 *
 * Covered branches:
 *   - All nine action values and their target buckets.
 *   - _Both fall-through: one rule lands in BOTH outbound and inbound buckets.
 *   - Advanced Inbound: four destination combinations (neither / adest-only /
 *     aports-only / both); anot_in when adest present and when absent;
 *     aproto_in set vs empty; agateway_in 'default'/''/custom.
 *   - Advanced Outbound: asrc_out empty vs set; anot_out with and without
 *     asrc_out; aports_out; aproto_out; agateway_out.
 *   - Alias_Native and an unknown action → no auto-rule (zero rules in every
 *     bucket), which is the intended Invert Source/Destination behaviour.
 *   - vtype: _v4 → ipprotocol stays 'inet'; _v6 → 'inet6'.
 *   - float off → no 'direction' key on Deny/Permit; float on → direction 'in' on
 *     EVERY Deny/Permit, inbound or outbound (issue #3382).
 *   - Match rules: direction 'in' always, even with float off; no 'quick' key
 *     even though base_rule_float has it.
 *   - log: global_log off + pfb_log default → absent; global_log on → present;
 *     pfb_log 'enabled' with global off → present.
 *   - created: username === 'Auto', 'time' key is an int.
 *   - deny action type: Deny_Inbound uses deny_action_inbound; Deny_Outbound
 *     uses deny_action_outbound (fixture sets distinct values).
 *   - firewall-traffic twins (issue #3382): with fw_self on, each outbound action
 *     pushes one floating 'out' rule sourced from (self) onto its *_self bucket.
 */
#[CoversFunction('pfb_firewall_rule')]
final class FirewallRuleTest extends TestCase
{
	private array $originalPfb = [];
	private bool $hadPfb       = FALSE;

	/** Buckets initialised to empty arrays. */
	private const BUCKETS = [
		'deny_outbound',
		'deny_inbound',
		'permit_outbound',
		'permit_inbound',
		'match_outbound',
		'match_inbound',
		'deny_self',
		'permit_self',
		'match_self',
	];

	protected function setUp(): void
	{
		$this->hadPfb      = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];

		$buckets = array_fill_keys(self::BUCKETS, []);

		// Build a clean fixture from known values only — do NOT inherit ambient
		// $GLOBALS['pfb'] from the bootstrap/other suites (sandbox isolation).
		$GLOBALS['pfb'] = array_merge($buckets, [
			'base_rule'            => ['ipprotocol' => 'inet'],
			'base_rule_float'      => ['quick' => 'yes', 'floating' => 'yes', 'ipprotocol' => 'inet'],
			'deny_action_inbound'  => 'block',
			'deny_action_outbound' => 'reject',
			'float'                => 'off',
			'fw_self'              => PfbToggle::Off,
			'suffix'               => ' Auto Rule',
			'global_log'           => 'off',
		]);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
	}

	// -------------------------------------------------------------------------
	// Helper: retrieve the last rule pushed onto a named bucket.
	// -------------------------------------------------------------------------

	/** @return array<string, mixed> */
	private function lastRule(string $bucket): array
	{
		$rules = $GLOBALS['pfb'][$bucket];
		$this->assertIsArray($rules, "bucket '{$bucket}' must be an array");
		$this->assertNotEmpty($rules, "bucket '{$bucket}' must not be empty after the call");
		return $rules[count($rules) - 1];
	}

	/** Assert the bucket grew by exactly one entry and return the new rule. */
	private function assertBucketGrew(string $bucket, int $sizeBefore = 0): array
	{
		$rules = $GLOBALS['pfb'][$bucket];
		$this->assertCount($sizeBefore + 1, $rules,
			"bucket '{$bucket}' must have grown by one rule");
		return $rules[$sizeBefore];
	}

	/** Assert every bucket OTHER than the listed ones is still empty. */
	private function assertOtherBucketsEmpty(string ...$nonEmpty): void
	{
		foreach (self::BUCKETS as $b) {
			if (!in_array($b, $nonEmpty, TRUE)) {
				$this->assertCount(0, $GLOBALS['pfb'][$b],
					"bucket '{$b}' must remain empty");
			}
		}
	}

	// -------------------------------------------------------------------------
	// Baseline rules — per action: correct bucket, type, descr, source/dest,
	// created.username='Auto', created.time is an int.
	// -------------------------------------------------------------------------

	public function testDenyInboundBaselineRule(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_TestAlias', '_v4', 'off');

		$rule = $this->lastRule('deny_inbound');

		$this->assertSame('block',          $rule['type'],                   'type must be deny_action_inbound value');
		$this->assertSame('inet',           $rule['ipprotocol'],             'ipprotocol must be inet for _v4');
		$this->assertSame('pfB_TestAlias Auto Rule', $rule['descr'],         'descr = alias + suffix');
		$this->assertSame(['address' => 'pfB_TestAlias'], $rule['source'],    'source.address = alias');
		$this->assertSame(['any' => ''],    $rule['destination'],             'destination defaults to any when adest+aports empty');
		$this->assertSame('Auto',           $rule['created']['username'],     'created.username must be Auto');
		$this->assertIsInt($rule['created']['time'],                          'created.time must be an int');
		$this->assertArrayNotHasKey('direction', $rule,                       'no direction when float=off');
		$this->assertArrayNotHasKey('log',       $rule,                       'no log key when global_log=off and pfb_log not enabled');
		$this->assertArrayNotHasKey('gateway',   $rule,                       'no gateway when agateway_in=default');
		$this->assertOtherBucketsEmpty('deny_inbound');
	}

	public function testDenyOutboundBaselineRule(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_TestAlias', '_v4', 'off');

		$rule = $this->lastRule('deny_outbound');

		$this->assertSame('reject',         $rule['type'],                   'type must be deny_action_outbound value');
		$this->assertSame('inet',           $rule['ipprotocol'],             'ipprotocol must be inet for _v4');
		$this->assertSame('pfB_TestAlias Auto Rule', $rule['descr'],         'descr = alias + suffix');
		$this->assertSame(['any' => ''],    $rule['source'],                  'source defaults to any when asrc_out empty');
		$this->assertSame(['address' => 'pfB_TestAlias'], $rule['destination'], 'destination.address = alias');
		$this->assertSame('Auto',           $rule['created']['username'],     'created.username must be Auto');
		$this->assertIsInt($rule['created']['time'],                          'created.time must be an int');
		$this->assertArrayNotHasKey('direction', $rule,                       'no direction when float=off');
		$this->assertArrayNotHasKey('log',       $rule,                       'no log key when global_log=off and pfb_log not enabled');
		$this->assertOtherBucketsEmpty('deny_outbound');
	}

	public function testPermitInboundBaselineRule(): void
	{
		pfb_firewall_rule('Permit_Inbound', 'pfB_PermitAlias', '_v4', 'off');

		$rule = $this->lastRule('permit_inbound');

		$this->assertSame('pass',           $rule['type'],                   'Permit type must be pass');
		$this->assertSame('pfB_PermitAlias Auto Rule', $rule['descr']);
		$this->assertSame(['address' => 'pfB_PermitAlias'], $rule['source']);
		$this->assertSame(['any' => ''],    $rule['destination']);
		$this->assertSame('Auto',           $rule['created']['username']);
		$this->assertOtherBucketsEmpty('permit_inbound');
	}

	public function testPermitOutboundBaselineRule(): void
	{
		pfb_firewall_rule('Permit_Outbound', 'pfB_PermitAlias', '_v4', 'off');

		$rule = $this->lastRule('permit_outbound');

		$this->assertSame('pass',           $rule['type'],                   'Permit type must be pass');
		$this->assertSame(['any' => ''],    $rule['source'],                  'source any when asrc_out empty');
		$this->assertSame(['address' => 'pfB_PermitAlias'], $rule['destination']);
		$this->assertOtherBucketsEmpty('permit_outbound');
	}

	public function testMatchInboundBaselineRule(): void
	{
		pfb_firewall_rule('Match_Inbound', 'pfB_MatchAlias', '_v4', 'off');

		$rule = $this->lastRule('match_inbound');

		$this->assertSame('match',          $rule['type'],                   'Match type must be match');
		$this->assertSame('in',             $rule['direction'],              'Match_Inbound always has direction=in');
		$this->assertArrayNotHasKey('quick', $rule,                          'Match rule must not have quick key (unset from base_rule_float)');
		$this->assertSame('yes',            $GLOBALS['pfb']['base_rule_float']['quick'],
			'base_rule_float fixture must still carry quick=yes (unset only on the rule copy)');
		$this->assertSame('pfB_MatchAlias Auto Rule', $rule['descr']);
		$this->assertSame(['address' => 'pfB_MatchAlias'], $rule['source']);
		$this->assertSame(['any' => ''],    $rule['destination']);
		$this->assertSame('Auto',           $rule['created']['username']);
		$this->assertOtherBucketsEmpty('match_inbound');
	}

	public function testMatchOutboundBaselineRule(): void
	{
		pfb_firewall_rule('Match_Outbound', 'pfB_MatchAlias', '_v4', 'off');

		$rule = $this->lastRule('match_outbound');

		$this->assertSame('match',          $rule['type']);
		$this->assertSame('in',             $rule['direction'],              'Match_Outbound has direction=in: client egress ENTERS the selected interface (issue #3382)');
		$this->assertArrayNotHasKey('quick', $rule,                          'Match rule must not have quick key');
		$this->assertSame(['any' => ''],    $rule['source']);
		$this->assertSame(['address' => 'pfB_MatchAlias'], $rule['destination']);
		$this->assertOtherBucketsEmpty('match_outbound');
	}

	// -------------------------------------------------------------------------
	// _Both fall-through — one call pushes TWO rules (outbound AND inbound).
	// -------------------------------------------------------------------------

	public function testDenyBothPushesRuleToOutboundAndInbound(): void
	{
		// Given: all buckets empty (setUp).

		// When: Deny_Both is called.
		pfb_firewall_rule('Deny_Both', 'pfB_BothAlias', '_v4', 'off');

		// Then: exactly one rule in deny_outbound and one in deny_inbound.
		$ruleOut = $this->assertBucketGrew('deny_outbound');
		$ruleIn  = $this->assertBucketGrew('deny_inbound');

		$this->assertSame('reject', $ruleOut['type'],  'Deny_Both outbound rule uses deny_action_outbound');
		$this->assertSame('block',  $ruleIn['type'],   'Deny_Both inbound rule uses deny_action_inbound');
		$this->assertSame(['address' => 'pfB_BothAlias'], $ruleOut['destination'], 'outbound dest = alias');
		$this->assertSame(['address' => 'pfB_BothAlias'], $ruleIn['source'],       'inbound src = alias');

		// All other buckets must stay empty.
		$this->assertOtherBucketsEmpty('deny_outbound', 'deny_inbound');
	}

	public function testPermitBothPushesRuleToOutboundAndInbound(): void
	{
		pfb_firewall_rule('Permit_Both', 'pfB_BothAlias', '_v4', 'off');

		$ruleOut = $this->assertBucketGrew('permit_outbound');
		$ruleIn  = $this->assertBucketGrew('permit_inbound');

		$this->assertSame('pass', $ruleOut['type']);
		$this->assertSame('pass', $ruleIn['type']);
		$this->assertOtherBucketsEmpty('permit_outbound', 'permit_inbound');
	}

	public function testMatchBothPushesRuleToOutboundAndInbound(): void
	{
		pfb_firewall_rule('Match_Both', 'pfB_BothAlias', '_v4', 'off');

		$ruleOut = $this->assertBucketGrew('match_outbound');
		$ruleIn  = $this->assertBucketGrew('match_inbound');

		$this->assertSame('match', $ruleOut['type']);
		$this->assertSame('in',    $ruleOut['direction']);
		$this->assertSame('match', $ruleIn['type']);
		$this->assertSame('in',    $ruleIn['direction']);
		$this->assertArrayNotHasKey('quick', $ruleOut, 'Match_Both outbound must not have quick');
		$this->assertArrayNotHasKey('quick', $ruleIn,  'Match_Both inbound must not have quick');
		$this->assertOtherBucketsEmpty('match_outbound', 'match_inbound');
	}

	// -------------------------------------------------------------------------
	// Deny action type — Deny_Inbound uses deny_action_inbound,
	// Deny_Outbound uses deny_action_outbound (distinct fixture values: block vs reject).
	// -------------------------------------------------------------------------

	public function testDenyInboundRuleTypeMatchesDenyActionInbound(): void
	{
		// Fixture: deny_action_inbound='block', deny_action_outbound='reject' (setUp).
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('block', $this->lastRule('deny_inbound')['type'],
			'Deny_Inbound must use deny_action_inbound (block)');
	}

	public function testDenyOutboundRuleTypeMatchesDenyActionOutbound(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('reject', $this->lastRule('deny_outbound')['type'],
			'Deny_Outbound must use deny_action_outbound (reject)');
	}

	// -------------------------------------------------------------------------
	// Advanced Inbound — destination combinations.
	// -------------------------------------------------------------------------

	public function testDenyInboundDestBothEmptyGivesAnyDestination(): void
	{
		// Neither adest_in nor aports_in — destination=['any'=>''].
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame(['any' => ''], $rule['destination']);
	}

	public function testDenyInboundDestAdestOnlyGivesAddressDestination(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '192.0.2.0/24', '', '', '');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame(['address' => '192.0.2.0/24'], $rule['destination']);
	}

	public function testDenyInboundDestAportsOnlyGivesAnyWithPort(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '443', '', '');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame(['any' => '', 'port' => '443'], $rule['destination']);
	}

	public function testDenyInboundDestBothAdestAndAportsGivesAddressAndPort(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '10.0.0.0/8', '80', '', '');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame(['address' => '10.0.0.0/8', 'port' => '80'], $rule['destination']);
	}

	// -------------------------------------------------------------------------
	// Advanced Inbound — anot_in: sets destination['not'] only when adest non-empty.
	// -------------------------------------------------------------------------

	public function testDenyInboundAnot_inWithAdestSetsDestinationNot(): void
	{
		// adest_in non-empty AND anot_in='on' → destination gets 'not'.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '192.0.2.0/24', '', '', 'on');
		$rule = $this->lastRule('deny_inbound');
		$this->assertArrayHasKey('not', $rule['destination'],
			'destination[not] must be set when adest_in is non-empty and anot_in=on');
	}

	public function testDenyInboundAnot_inWithoutAdestDoesNotSetDestinationNot(): void
	{
		// adest_in empty AND anot_in='on' → destination stays ['any'=>'']; no 'not'.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', 'on');
		$rule = $this->lastRule('deny_inbound');
		$this->assertArrayNotHasKey('not', $rule['destination'],
			'destination[not] must NOT be set when adest_in is empty, even with anot_in=on');
	}

	// -------------------------------------------------------------------------
	// Advanced Inbound — aproto_in: empty → no protocol key; set → protocol key.
	// -------------------------------------------------------------------------

	public function testDenyInboundAproto_inAbsentLeavesNoProtocol(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('protocol', $this->lastRule('deny_inbound'));
	}

	public function testDenyInboundAproto_inSetAddsProtocol(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', 'tcp', '');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame('tcp', $rule['protocol']);
	}

	// -------------------------------------------------------------------------
	// Advanced Inbound — agateway_in: 'default' and '' → no gateway; real name → set.
	// -------------------------------------------------------------------------

	public function testDenyInboundGatewayDefaultLeavesNoGatewayKey(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off', 'default');
		$this->assertArrayNotHasKey('gateway', $this->lastRule('deny_inbound'));
	}

	public function testDenyInboundGatewayEmptyStringLeavesNoGatewayKey(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off', '');
		$this->assertArrayNotHasKey('gateway', $this->lastRule('deny_inbound'));
	}

	public function testDenyInboundGatewayCustomNameSetsGateway(): void
	{
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off', 'GW_WAN');
		$rule = $this->lastRule('deny_inbound');
		$this->assertSame('GW_WAN', $rule['gateway']);
	}

	// -------------------------------------------------------------------------
	// Advanced Inbound — touch on Permit_Inbound too.
	// -------------------------------------------------------------------------

	public function testPermitInboundAnot_inWithAdestSetsDestinationNot(): void
	{
		pfb_firewall_rule('Permit_Inbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '10.0.0.0/8', '', '', 'on');
		$this->assertArrayHasKey('not', $this->lastRule('permit_inbound')['destination']);
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — asrc_out: empty → source=['any'=>'']; set → source['address'].
	// -------------------------------------------------------------------------

	public function testDenyOutboundAsrc_outEmptyGivesAnySource(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '', '', '', '');
		$this->assertSame(['any' => ''], $this->lastRule('deny_outbound')['source']);
	}

	public function testDenyOutboundAsrc_outSetGivesAddressSource(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '10.0.0.1');
		$rule = $this->lastRule('deny_outbound');
		$this->assertSame(['address' => '10.0.0.1'], $rule['source']);
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — anot_out: sets source['not'] only when asrc_out non-empty.
	// -------------------------------------------------------------------------

	public function testDenyOutboundAnot_outWithAsrc_outSetsSourceNot(): void
	{
		// Given: asrc_out non-empty AND anot_out='on'.
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '10.0.0.1', '', '', 'on');
		$rule = $this->lastRule('deny_outbound');
		$this->assertArrayHasKey('not', $rule['source'],
			'source[not] must be set when asrc_out is non-empty and anot_out=on');
	}

	public function testDenyOutboundAnot_outWithoutAsrc_outDoesNotSetSourceNot(): void
	{
		// asrc_out empty, anot_out='on' → source=['any'=>'']; no 'not'.
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '', '', '', 'on');
		$rule = $this->lastRule('deny_outbound');
		$this->assertArrayNotHasKey('not', $rule['source'],
			'source[not] must NOT be set when asrc_out is empty, even with anot_out=on');
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — aports_out adds destination port.
	// -------------------------------------------------------------------------

	public function testDenyOutboundAports_outAddsDestinationPort(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '', '8080');
		$rule = $this->lastRule('deny_outbound');
		$this->assertSame(['address' => 'pfB_A', 'port' => '8080'], $rule['destination']);
	}

	public function testDenyOutboundAports_outEmptyOmitsPort(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$rule = $this->lastRule('deny_outbound');
		$this->assertSame(['address' => 'pfB_A'], $rule['destination']);
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — aproto_out.
	// -------------------------------------------------------------------------

	public function testDenyOutboundAproto_outSetAddsProtocol(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '', '', 'udp');
		$this->assertSame('udp', $this->lastRule('deny_outbound')['protocol']);
	}

	public function testDenyOutboundAproto_outEmptyLeavesNoProtocol(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('protocol', $this->lastRule('deny_outbound'));
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — agateway_out: 'default' and '' → no gateway; real name → set.
	// -------------------------------------------------------------------------

	public function testDenyOutboundGatewayDefaultLeavesNoGatewayKey(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off', 'default', 'default');
		$this->assertArrayNotHasKey('gateway', $this->lastRule('deny_outbound'));
	}

	public function testDenyOutboundGatewayEmptyStringLeavesNoGatewayKey(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off', 'default', '');
		$this->assertArrayNotHasKey('gateway', $this->lastRule('deny_outbound'));
	}

	public function testDenyOutboundGatewayCustomNameSetsGateway(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off', 'default', 'GW_WAN_OUT');
		$this->assertSame('GW_WAN_OUT', $this->lastRule('deny_outbound')['gateway']);
	}

	// -------------------------------------------------------------------------
	// Advanced Outbound — touch on Permit_Outbound too.
	// -------------------------------------------------------------------------

	public function testPermitOutboundAsrc_outSetGivesAddressSource(): void
	{
		pfb_firewall_rule('Permit_Outbound', 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '172.16.0.0/12');
		$this->assertSame(['address' => '172.16.0.0/12'],
			$this->lastRule('permit_outbound')['source']);
	}

	// -------------------------------------------------------------------------
	// Alias_Native and unknown actions produce NO auto-rule (zero bucket entries).
	//
	// Intent: Action=Alias_Native is required for "Invert Source/Destination"
	// (UI validation lines 619-628). It has no switch case in pfb_firewall_rule()
	// so NO auto-rule is emitted — the alias is used raw in user-defined rules.
	// -------------------------------------------------------------------------

	public function testInvertActionAliasNativeProducesNoAutoRule(): void
	{
		/**
		 * Scenario: Alias_Native with both Invert toggles active emits no auto-rule.
		 *
		 * Given: all six buckets are empty (setUp).
		 * When:  pfb_firewall_rule() is called with action=Alias_Native and both
		 *        autoaddrnot flags set to 'on' (the only valid config per UI validation).
		 * Then:  every bucket remains empty — Alias_Native skips the switch and the
		 *        function returns without pushing anything.
		 */

		// Given: all buckets empty.

		// When: Alias_Native called with invert on for both directions.
		pfb_firewall_rule('Alias_Native', 'pfB_X', '_v4', 'off',
			'default', 'default', 'on', '', '', '', '', 'on', '', '', '', '');

		// Then: no bucket received any rule.
		foreach (self::BUCKETS as $bucket) {
			$this->assertCount(0, $GLOBALS['pfb'][$bucket],
				"bucket '{$bucket}' must stay empty when action=Alias_Native (no auto-rule emitted)");
		}
	}

	public function testUnknownActionProducesNoAutoRule(): void
	{
		/**
		 * Scenario: an unrecognised action pushes nothing onto any bucket.
		 *
		 * Given: all six buckets are empty.
		 * When:  pfb_firewall_rule() is called with action values that match no
		 *        switch case ('Disabled' and 'Frobnicate').
		 * Then:  all six buckets remain empty after each call.
		 */

		// Given: all buckets empty.

		// When/Then: 'Disabled' matches no case.
		pfb_firewall_rule('Disabled', 'pfB_X', '_v4', 'off');
		foreach (self::BUCKETS as $bucket) {
			$this->assertCount(0, $GLOBALS['pfb'][$bucket],
				"bucket '{$bucket}' must stay empty for action=Disabled");
		}

		// When/Then: an arbitrary unknown string matches no case.
		pfb_firewall_rule('Frobnicate', 'pfB_X', '_v4', 'off');
		foreach (self::BUCKETS as $bucket) {
			$this->assertCount(0, $GLOBALS['pfb'][$bucket],
				"bucket '{$bucket}' must stay empty for action=Frobnicate");
		}
	}

	// -------------------------------------------------------------------------
	// vtype — _v4 keeps ipprotocol='inet'; _v6 → 'inet6'.
	// Before/after transition proves causation.
	// -------------------------------------------------------------------------

	public function testVtypeV4KeepsInet(): void
	{
		// Given: call with _v4.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('inet', $this->lastRule('deny_inbound')['ipprotocol'],
			'_v4 must leave ipprotocol as inet');
	}

	public function testVtypeV6SetsInet6(): void
	{
		// Given: _v4 first (before-state).
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$before = $this->lastRule('deny_inbound');
		$this->assertSame('inet', $before['ipprotocol'], 'before: ipprotocol=inet for _v4');

		// When: _v6 call.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v6', 'off');
		$after = $this->lastRule('deny_inbound');

		// Then: ipprotocol changed to inet6.
		$this->assertSame('inet6', $after['ipprotocol'], 'after: ipprotocol=inet6 for _v6');
	}

	public function testVtypeV6OnOutboundSetsInet6(): void
	{
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v6', 'off');
		$this->assertSame('inet6', $this->lastRule('deny_outbound')['ipprotocol']);
	}

	public function testVtypeV6OnMatchSetsInet6(): void
	{
		pfb_firewall_rule('Match_Outbound', 'pfB_A', '_v6', 'off');
		$this->assertSame('inet6', $this->lastRule('match_outbound')['ipprotocol']);
	}

	// -------------------------------------------------------------------------
	// float — off → no 'direction' key on Deny/Permit; on → 'direction' set.
	// Match always has 'direction' regardless of float.
	// Before/after transition for Deny_Inbound.
	// -------------------------------------------------------------------------

	public function testDenyInboundFloatOffLeavesNoDirectionKey(): void
	{
		// Given: float=off (setUp default).
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('direction', $this->lastRule('deny_inbound'),
			'Deny_Inbound with float=off must not have direction key');
	}

	public function testDenyInboundFloatOnFlipAddsDirection(): void
	{
		// Given: float off.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$before = $this->lastRule('deny_inbound');
		$this->assertArrayNotHasKey('direction', $before,
			'before: no direction when float=off');

		// When: float flipped to on.
		$GLOBALS['pfb']['float'] = PfbToggle::On;
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$after = $this->lastRule('deny_inbound');

		// Then: direction='in' now present.
		$this->assertSame('in', $after['direction'],
			'after: Deny_Inbound direction=in when float=on');
	}

	public function testDenyOutboundFloatOnSetsDirectionIn(): void
	{
		$GLOBALS['pfb']['float'] = PfbToggle::On;
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('in', $this->lastRule('deny_outbound')['direction']);
	}

	public function testPermitInboundFloatOffLeavesNoDirectionKey(): void
	{
		pfb_firewall_rule('Permit_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('direction', $this->lastRule('permit_inbound'));
	}

	public function testPermitOutboundFloatOnSetsDirectionIn(): void
	{
		$GLOBALS['pfb']['float'] = PfbToggle::On;
		pfb_firewall_rule('Permit_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('in', $this->lastRule('permit_outbound')['direction']);
	}

	// -------------------------------------------------------------------------
	// Match rules always have 'direction' even with float=off; no 'quick' key.
	// -------------------------------------------------------------------------

	public function testMatchInboundAlwaysHasDirectionEvenWithFloatOff(): void
	{
		// Precondition: float=off (setUp default).
		$this->assertSame('off', $GLOBALS['pfb']['float']);
		pfb_firewall_rule('Match_Inbound', 'pfB_A', '_v4', 'off');
		$rule = $this->lastRule('match_inbound');
		$this->assertSame('in', $rule['direction'],
			'Match_Inbound must always have direction=in regardless of float');
		$this->assertArrayNotHasKey('quick', $rule,
			'Match rule must not carry the quick key from base_rule_float');
	}

	public function testMatchOutboundAlwaysHasDirectionEvenWithFloatOff(): void
	{
		$this->assertSame('off', $GLOBALS['pfb']['float']);
		pfb_firewall_rule('Match_Outbound', 'pfB_A', '_v4', 'off');
		$rule = $this->lastRule('match_outbound');
		$this->assertSame('in', $rule['direction'],
			'Match_Outbound must always have direction=in regardless of float');
		$this->assertArrayNotHasKey('quick', $rule);
	}

	// -------------------------------------------------------------------------
	// log — three cases: absent / global_log on / pfb_log 'enabled'.
	// -------------------------------------------------------------------------

	public function testLogAbsentWhenGlobalLogOffAndPfbLogNotEnabled(): void
	{
		// global_log='off' (setUp), pfb_log='off'.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('log', $this->lastRule('deny_inbound'),
			'log must be absent when global_log=off and pfb_log != enabled');
	}

	public function testLogPresentWhenGlobalLogOn(): void
	{
		// Given: global_log=off (before-state verified; log absent).
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('log', $this->lastRule('deny_inbound'),
			'before: log absent with global_log=off');

		// When: global_log flipped to on.
		$GLOBALS['pfb']['global_log'] = PfbToggle::On;
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$after = $this->lastRule('deny_inbound');

		// Then: log key now present (value is '').
		$this->assertArrayHasKey('log', $after,
			'after: log must be present when global_log=on');
		$this->assertSame('', $after['log']);
	}

	public function testLogPresentWhenPfbLogEnabledAndGlobalLogOff(): void
	{
		// global_log remains off; pfb_log='enabled' (per-list aliaslog).
		// Before: no log.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('log', $this->lastRule('deny_inbound'),
			'before: log absent when pfb_log is not enabled');

		// When: pfb_log='enabled'.
		pfb_firewall_rule('Deny_Inbound', 'pfB_A', '_v4', 'enabled');
		$after = $this->lastRule('deny_inbound');

		// Then: log present.
		$this->assertArrayHasKey('log', $after,
			'after: log must be present when pfb_log=enabled');
	}

	public function testLogPresentOnOutboundWhenGlobalLogOn(): void
	{
		$GLOBALS['pfb']['global_log'] = PfbToggle::On;
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayHasKey('log', $this->lastRule('deny_outbound'));
	}

	public function testLogPresentOnMatchWhenPfbLogEnabled(): void
	{
		pfb_firewall_rule('Match_Outbound', 'pfB_A', '_v4', 'enabled');
		$this->assertArrayHasKey('log', $this->lastRule('match_outbound'));
	}

	// -------------------------------------------------------------------------
	// issue #3382 — every floating auto-rule is a direction-'in' rule.
	//
	// A floating `out` rule scoped to LAN only sees traffic LEAVING LAN, while a client's
	// egress ENTERS LAN 'in': the selected interface is where client traffic enters, so the
	// direction is 'in' whatever the rule's inbound/outbound role. Non-floating Deny/Permit
	// carry no direction key (pfSense forces 'in' on interface rules).
	// -------------------------------------------------------------------------

	/** @return iterable<string, array{string, string, bool, string, ?string}> */
	public static function issue3382DirectionMatrix(): iterable
	{
		foreach (['Deny', 'Permit', 'Match'] as $family) {
			foreach (['Inbound', 'Outbound'] as $role) {
				foreach ([TRUE, FALSE] as $float) {
					foreach (['default', 'WAN_DHCP'] as $gateway) {
						// Match is always floating, so it is 'in' even with float off.
						$expected = ($float || $family === 'Match') ? 'in' : NULL;
						$label = sprintf('%s_%s float %s gw %s', $family, $role, $float ? 'on' : 'off', $gateway);
						yield $label => ["{$family}_{$role}", strtolower("{$family}_{$role}"), $float, $gateway, $expected];
					}
				}
			}
		}
	}

	#[DataProvider('issue3382DirectionMatrix')]
	public function testIssue3382FloatingAutoRuleDirectionIsIn(
		string $action,
		string $bucket,
		bool $float,
		string $gateway,
		?string $expected
	): void {
		$GLOBALS['pfb']['float'] = $float ? PfbToggle::On : PfbToggle::Off;

		pfb_firewall_rule($action, 'pfB_A', '_v4', 'off', $gateway, $gateway);
		$rule = $this->lastRule($bucket);

		if ($expected === NULL) {
			$this->assertArrayNotHasKey('direction', $rule,
				"{$action} with float off must carry no direction key (pfSense forces 'in')");
		} else {
			$this->assertSame($expected, $rule['direction'],
				"{$action} (float " . ($float ? 'on' : 'off') . ") must be a direction-'in' rule");
		}
		if ($gateway === 'default') {
			$this->assertArrayNotHasKey('gateway', $rule, 'default gateway leaves no gateway key');
		} else {
			$this->assertSame($gateway, $rule['gateway'], 'a custom gateway is still applied on the direction-in rule');
		}
	}

	// -------------------------------------------------------------------------
	// issue #3382 — firewall-traffic twins ('Apply outbound rules to firewall traffic').
	//
	// Locally originated packets never ENTER an interface, so the direction-'in' client rule
	// cannot see them. With fw_self on, every OUTBOUND action also emits a floating `out`
	// rule whose source is the firewall itself, onto a *_self bucket the assembler places
	// on the selected INBOUND interfaces.
	// -------------------------------------------------------------------------

	/**
	 * Outbound action => [twin bucket, twin type, client buckets the call fills].
	 *
	 * @var array<string, array{0: string, 1: string, 2: list<string>}>
	 */
	private const OUTBOUND_TWINS = [
		'Deny_Outbound'   => ['deny_self',   'reject', ['deny_outbound']],
		'Deny_Both'       => ['deny_self',   'reject', ['deny_outbound', 'deny_inbound']],
		'Permit_Outbound' => ['permit_self', 'pass',   ['permit_outbound']],
		'Permit_Both'     => ['permit_self', 'pass',   ['permit_outbound', 'permit_inbound']],
		'Match_Outbound'  => ['match_self',  'match',  ['match_outbound']],
		'Match_Both'      => ['match_self',  'match',  ['match_outbound', 'match_inbound']],
	];

	/** @return iterable<string, array{string, string, string, list<string>}> */
	public static function issue3382OutboundActions(): iterable
	{
		foreach (self::OUTBOUND_TWINS as $action => [$bucket, $type, $clients]) {
			yield $action => [$action, $bucket, $type, $clients];
		}
	}

	/** @return iterable<string, array{string, string, string, list<string>, bool}> */
	public static function issue3382OutboundActionsByFloat(): iterable
	{
		foreach (self::OUTBOUND_TWINS as $action => [$bucket, $type, $clients]) {
			foreach ([TRUE, FALSE] as $float) {
				yield $action . ' float ' . ($float ? 'on' : 'off') => [$action, $bucket, $type, $clients, $float];
			}
		}
	}

	/** @return iterable<string, array{string}> */
	public static function issue3382InboundActions(): iterable
	{
		foreach (['Deny_Inbound', 'Permit_Inbound', 'Match_Inbound'] as $action) {
			yield $action => [$action];
		}
	}

	#[DataProvider('issue3382OutboundActionsByFloat')]
	public function testIssue3382OutboundActionEmitsOneFirewallTrafficTwin(
		string $action,
		string $bucket,
		string $type,
		array $clients,
		bool $float
	): void {
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;
		$GLOBALS['pfb']['float']   = $float ? PfbToggle::On : PfbToggle::Off;

		// Every Advanced Outbound setting, plus a custom gateway: all of them except the
		// gateway (route-to has no meaning for a locally originated packet) reach the twin.
		pfb_firewall_rule($action, 'pfB_A', '_v4', 'off',
			'default', 'GW_WAN_OUT', '', '', '', '', '', 'on', '', '443', 'tcp', '');

		$twin = $this->assertBucketGrew($bucket);

		$this->assertSame('yes', $twin['floating'], 'the twin is floating even when float mode is off');
		$this->assertSame('out', $twin['direction'], 'the twin matches traffic LEAVING the firewall');
		$this->assertSame($type, $twin['type'], 'the twin has the client rule\'s disposition');
		if ($type === 'match') {
			$this->assertArrayNotHasKey('quick', $twin, 'a match twin must not be quick');
		} else {
			$this->assertSame('yes', $twin['quick'], 'a deny/permit twin is quick');
		}
		$this->assertSame(['network' => '(self)'], $twin['source'], 'the twin source is This Firewall (self)');
		$this->assertSame(['address' => 'pfB_A', 'port' => '443', 'not' => ''], $twin['destination'],
			'destination alias, port and invert flag mirror the client rule');
		$this->assertSame('tcp', $twin['protocol']);
		$this->assertSame('inet', $twin['ipprotocol']);
		$this->assertSame('pfB_A Auto Rule', $twin['descr'], 'the twin shares the client rule descr');
		$this->assertArrayNotHasKey('gateway', $twin, 'a locally originated packet must not be route-to a gateway');
		$this->assertSame('Auto', $twin['created']['username']);
		$this->assertIsInt($twin['created']['time']);

		// The client rule keeps its own gateway; the twin neither replaces nor mutates it.
		$client = $this->lastRule($clients[0]);
		$this->assertSame('GW_WAN_OUT', $client['gateway']);

		// Exactly one twin per call, and no other bucket (incl. the other *_self ones) gained a rule.
		$this->assertOtherBucketsEmpty(...array_merge($clients, [$bucket]));
	}

	public function testIssue3382TwinFollowsVtype(): void
	{
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;

		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertSame('inet', $this->lastRule('deny_self')['ipprotocol'], '_v4 twin is inet');

		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v6', 'off');
		$this->assertSame('inet6', $this->lastRule('deny_self')['ipprotocol'], '_v6 twin is inet6');
	}

	public function testIssue3382TwinLogsExactlyWhenTheClientRuleLogs(): void
	{
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;

		// Before: neither global nor per-list logging -> neither rule logs.
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayNotHasKey('log', $this->lastRule('deny_outbound'), 'before: client rule does not log');
		$this->assertArrayNotHasKey('log', $this->lastRule('deny_self'), 'before: twin does not log');

		// Per-list logging.
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'enabled');
		$this->assertArrayHasKey('log', $this->lastRule('deny_outbound'));
		$this->assertArrayHasKey('log', $this->lastRule('deny_self'), 'per-list logging must carry to the twin');

		// Global logging.
		$GLOBALS['pfb']['global_log'] = PfbToggle::On;
		pfb_firewall_rule('Deny_Outbound', 'pfB_A', '_v4', 'off');
		$this->assertArrayHasKey('log', $this->lastRule('deny_self'), 'global logging must carry to the twin');
	}

	#[DataProvider('issue3382InboundActions')]
	public function testIssue3382InboundActionEmitsNoTwin(string $action): void
	{
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;

		foreach ([PfbToggle::On, PfbToggle::Off] as $float) {
			$GLOBALS['pfb']['float'] = $float;
			pfb_firewall_rule($action, 'pfB_A', '_v4', 'off');
		}

		$this->assertOtherBucketsEmpty(strtolower($action));
	}

	#[DataProvider('issue3382OutboundActions')]
	public function testIssue3382ToggleOffEmitsNoTwin(string $action, string $bucket, string $type, array $clients): void
	{
		// fixture: fw_self Off.
		pfb_firewall_rule($action, 'pfB_A', '_v4', 'off');

		$this->assertOtherBucketsEmpty(...$clients);
		$this->assertNotEmpty($GLOBALS['pfb'][$clients[0]], 'the client rule is still emitted');
	}

	#[DataProvider('issue3382OutboundActions')]
	public function testIssue3382MissingToggleKeyEmitsNoTwinAndNoDiagnostic(string $action, string $bucket, string $type, array $clients): void
	{
		unset($GLOBALS['pfb']['fw_self']);

		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			pfb_firewall_rule($action, 'pfB_A', '_v4', 'off');
		} finally {
			restore_error_handler();
		}

		$this->assertSame([], $diagnostics, 'a config that never set fw_self must not raise a diagnostic');
		$this->assertOtherBucketsEmpty(...$clients);
	}

	#[DataProvider('issue3382OutboundActions')]
	public function testIssue3382CustomSourceEmitsNoTwin(string $action, string $bucket, string $type, array $clients): void
	{
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;

		// A Custom Source scopes the client rule to specific hosts; a (self)-sourced twin
		// would contradict it, so there is none.
		pfb_firewall_rule($action, 'pfB_A', '_v4', 'off',
			'default', 'default', '', '', '', '', '', '', '10.0.0.1');

		$this->assertSame(['address' => '10.0.0.1'], $this->lastRule($clients[0])['source'],
			'the client rule keeps its Custom Source');
		$this->assertOtherBucketsEmpty(...$clients);
	}

	/** @return array<string, array{string, string, string, list<string>}> action, protocol in, protocol out, the buckets that get a rule */
	public static function issue4099Protocols(): array
	{
		$cases = [];
		foreach (['Deny', 'Permit', 'Match'] as $type) {
			$in  = strtolower($type) . '_inbound';
			$out = strtolower($type) . '_outbound';
			$cases += [
				"{$type}_Inbound, unknown"               => ["{$type}_Inbound", 'no-such-proto', '', []],
				"{$type}_Inbound, not a protocol"        => ["{$type}_Inbound", 'not a protocol', '', []],
				"{$type}_Inbound, unknown outbound only" => ["{$type}_Inbound", 'tcp', 'no-such-proto', [$in]],
				"{$type}_Outbound, unknown"              => ["{$type}_Outbound", '', 'no-such-proto', []],
				"{$type}_Both, unknown inbound"          => ["{$type}_Both", 'no-such-proto', 'tcp/udp', [$out]],
				"{$type}_Both, unknown outbound"         => ["{$type}_Both", 'any', 'no-such-proto', [$in]],
				"{$type}_Both, both unknown"             => ["{$type}_Both", 'x', 'y', []],
				"{$type}_Both, both known"               => ["{$type}_Both", 'tcp', 'udp', [$in, $out]],
			];
		}
		return $cases;
	}

	/**
	 * Issue #4099: a Custom Protocol pfSense does not know (a sync, a restored backup, a config edit) makes no rule in its direction,
	 * and the log names the alias. "any" is not put in its place: that is another rule than the one chosen.
	 */
	#[DataProvider('issue4099Protocols')]
	public function testIssue4099UnknownProtocolMakesNoRuleAndIsLogged(string $action, string $in, string $out, array $buckets): void
	{
		$log = tempnam(sys_get_temp_dir(), 'pfb');
		$GLOBALS['pfb'] += ['log' => $log, 'errlog' => '/dev/null', 'runlog' => '/dev/null', 'extraslog' => '/dev/null'];
		$GLOBALS['pfb']['fw_self'] = PfbToggle::On;

		pfb_firewall_rule($action, 'pfB_A', '_v4', 'off', 'default', 'default', '', '', '', $in, '', '', '', '', $out);
		$text = (string) file_get_contents($log);
		unlink($log);

		$twins = array_map(static fn (string $bucket): string => str_replace('_outbound', '_self', $bucket),
			array_filter($buckets, static fn (string $bucket): bool => str_ends_with($bucket, '_outbound')));
		$this->assertOtherBucketsEmpty(...$buckets, ...$twins);
		foreach ($buckets as $bucket) {
			$this->assertBucketGrew($bucket);
			$this->assertSame(str_ends_with($bucket, '_inbound') ? $in : $out, $this->lastRule($bucket)['protocol']);
		}
		$expected = count(str_ends_with($action, '_Both') ? ['in', 'out'] : ['one']) - count($buckets);
		$this->assertSame($expected, substr_count($text, 'pfB_A'), $text);
	}
}
