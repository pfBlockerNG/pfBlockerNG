<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Placement of the per-interface DoT/DoQ block rule (pfB_DoT_Block_<iface>).
 *
 * Interface rules are first-match, so a DoT block saved below the interface's pass
 * rules never applies. The rule follows the IP "Firewall 'Auto' Rule Order"
 * (`ip/pass_order`) like the other pfB block rules:
 *   order_0 / order_3 / order_4 (and an empty or unknown order): above every
 *     non-pfB rule on its interface;
 *   order_1 / order_2 (pfSense Pass/Match before the pfB block): below the last
 *     pass rule on its interface, above the rest -- unless IP float mode is on:
 *     then pfB's own block rules are floating and beat every interface pass, so
 *     the DoT block goes above the user rules whatever the order.
 * The floating DoT rule is never moved. The same placement is applied by the DoT
 * sync on every pass and by the IP auto-rule builder, so neither undoes the other.
 * The sync tests run the real DoT sync region of pfblockerng_apply.inc (eval-extracted).
 */
#[CoversFunction('pfb_dot_rule_placed')]
#[CoversFunction('pfb_build_autorule_list')]
final class DotRulePlacementTest extends TestCase
{
	private bool $hadPfb = FALSE;
	private array $origPfb = [];
	private array $origConfig = [];

	protected function setUp(): void
	{
		$this->hadPfb  = array_key_exists('pfb', $GLOBALS);
		$this->origPfb = $GLOBALS['pfb'] ?? [];
		$this->origConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['pfb'] = ['trackerids' => [], 'foreign_trackerids' => [], 'last_trackerid' => 1700000010];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->origConfig;
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->origPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
	}

	private static function rule(string $descr, string $type, string $iface, string $floating = ''): array
	{
		return ['descr' => $descr, 'type' => $type, 'interface' => $iface, 'ipprotocol' => 'inet',
		        'floating' => $floating, 'source' => ['any' => ''], 'destination' => ['any' => '']];
	}

	private static function dot(string $iface = 'lan'): array
	{
		return ['type' => 'reject', 'interface' => $iface, 'ipprotocol' => 'inet46', 'protocol' => 'tcp/udp',
		        'source' => ['any' => ''], 'destination' => ['network' => '(self)', 'not' => '', 'port' => '853'],
		        'statetype' => 'keep state', 'descr' => PFB_DOT_BLOCK_DESCR_PFX . $iface, 'tracker' => '1700000099'];
	}

	/** A stock LAN (pfB permit + deny, the default allow rules, a user block), an OPT1 rule, the DoT rule saved last. */
	private static function stockRules(): array
	{
		return [
			self::rule('pfB_PermitList_v4 Auto Rule', 'pass', 'lan'),
			self::rule('pfB_DenyList_v4 Auto Rule', 'block', 'lan'),
			self::rule('Default allow LAN to any rule', 'pass', 'lan'),
			self::rule('Default allow LAN IPv6 to any rule', 'pass', 'lan'),
			self::rule('User block rule', 'block', 'lan'),
			self::rule('OPT1 allow', 'pass', 'opt1'),
			self::dot('lan'),
		];
	}

	private static function descrs(array $rules): array
	{
		return array_column($rules, 'descr');
	}

	/** @return array<string, array{?string, list<string>}> */
	public static function orderProvider(): array
	{
		$top = ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan',
		        'Default allow LAN to any rule', 'Default allow LAN IPv6 to any rule', 'User block rule', 'OPT1 allow'];
		$below_pass = ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'Default allow LAN to any rule',
		               'Default allow LAN IPv6 to any rule', 'pfB_DoT_Block_lan', 'User block rule', 'OPT1 allow'];
		return [
			'order_0' => ['order_0', $top],
			'order_3' => ['order_3', $top],
			'order_4' => ['order_4', $top],
			'empty order' => ['', $top],
			'absent order' => [NULL, $top],
			'unknown order' => ['order_9', $top],
			'order_1' => ['order_1', $below_pass],
			'order_2' => ['order_2', $below_pass],
		];
	}

	/**
	 * Scenario — the DoT rule follows pass_order on its interface.
	 *
	 * Given: a stock LAN whose DoT block was saved below every other rule.
	 * When:  pfb_dot_rule_placed() runs for the order.
	 * Then:  the DoT rule sits above the user rules on LAN (order_0/3/4) or just
	 *        below the last LAN pass rule (order_1/2); nothing else moves, and a
	 *        second run is a no-op.
	 */
	#[DataProvider('orderProvider')]
	public function test_dot_rule_follows_pass_order(?string $order, array $expected): void
	{
		$placed = pfb_dot_rule_placed(self::stockRules(), $order);

		$this->assertSame($expected, self::descrs($placed));
		$this->assertEqualsCanonicalizing(self::stockRules(), $placed, 'no rule is added, dropped or changed');
		$this->assertSame($placed, pfb_dot_rule_placed($placed, $order), 'placement is idempotent');
	}

	/**
	 * Scenario — order_1 on an interface without pass rules falls back to the top.
	 *
	 * Given: LAN holds only a user block rule, the DoT rule saved last.
	 * When:  pfb_dot_rule_placed() runs with order_1.
	 * Then:  the DoT rule sits above the user block rule.
	 */
	public function test_pass_first_order_without_pass_rules_places_on_top(): void
	{
		$rules = [self::rule('User block rule', 'block', 'lan'), self::dot('lan')];

		$this->assertSame(['pfB_DoT_Block_lan', 'User block rule'], self::descrs(pfb_dot_rule_placed($rules, 'order_1')));
	}

	/**
	 * Scenario — an interface with no other rules keeps the DoT rule last.
	 *
	 * Given: the DoT rule for OPT2 above LAN rules, and no other OPT2 rule.
	 * When:  pfb_dot_rule_placed() runs.
	 * Then:  the OPT2 DoT rule is appended after every other rule.
	 */
	public function test_dot_rule_on_an_interface_with_no_rules_is_appended(): void
	{
		$rules = [self::dot('opt2'), self::rule('Default allow LAN to any rule', 'pass', 'lan')];

		$this->assertSame(['Default allow LAN to any rule', 'pfB_DoT_Block_opt2'], self::descrs(pfb_dot_rule_placed($rules, 'order_0')));
	}

	/**
	 * Scenario — a floating rule and other interfaces' rules do not anchor the DoT rule.
	 *
	 * Given: a floating pass rule naming LAN and an OPT1 pass ahead of the LAN rules.
	 * When:  pfb_dot_rule_placed() runs with order_1.
	 * Then:  the DoT rule goes below the LAN pass rule only.
	 */
	public function test_only_nonfloating_rules_on_the_same_interface_anchor_the_dot_rule(): void
	{
		$rules = [
			self::rule('Floating pass', 'pass', 'lan', 'yes'),
			self::rule('OPT1 allow', 'pass', 'opt1'),
			self::rule('Default allow LAN to any rule', 'pass', 'lan'),
			self::rule('User block rule', 'block', 'lan'),
			self::rule('OPT1 allow 2', 'pass', 'opt1'),
			self::dot('lan'),
		];

		$this->assertSame(
			['Floating pass', 'OPT1 allow', 'Default allow LAN to any rule', 'pfB_DoT_Block_lan', 'User block rule', 'OPT1 allow 2'],
			self::descrs(pfb_dot_rule_placed($rules, 'order_1'))
		);
	}

	/**
	 * Scenario — a floating pass after the LAN pass does not pull the DoT rule down.
	 *
	 * Given: a LAN pass, then a floating pass naming LAN, then a LAN block, the DoT rule last.
	 * When:  pfb_dot_rule_placed() runs with order_1.
	 * Then:  the DoT rule sits right below the LAN pass (pf evaluates floating rules apart).
	 */
	public function test_a_later_floating_pass_does_not_anchor_the_dot_rule(): void
	{
		$rules = [
			self::rule('Default allow LAN to any rule', 'pass', 'lan'),
			self::rule('Floating pass', 'pass', 'lan', 'yes'),
			self::rule('User block rule', 'block', 'lan'),
			self::dot('lan'),
		];

		$this->assertSame(
			['Default allow LAN to any rule', 'pfB_DoT_Block_lan', 'Floating pass', 'User block rule'],
			self::descrs(pfb_dot_rule_placed($rules, 'order_1'))
		);
	}

	/**
	 * Scenario — the floating DoT rule is never moved.
	 *
	 * Given: the floating DoT rule saved FIRST, ahead of a floating pass and a LAN pass
	 *        (a helper that took it would re-insert it elsewhere).
	 * When:  pfb_dot_rule_placed() runs.
	 * Then:  the rule list is unchanged.
	 */
	public function test_floating_dot_rule_is_not_moved(): void
	{
		$floating = self::rule(PFB_DOT_BLOCK_FLOATING_DESCR, 'reject', 'lan,opt1', 'yes');
		$rules = [$floating, self::rule('Floating pass', 'pass', 'lan', 'yes'), self::rule('Default allow LAN to any rule', 'pass', 'lan')];

		$this->assertSame($rules, pfb_dot_rule_placed($rules, 'order_0'));
	}

	/**
	 * Scenario — two DoT rules are each placed on their own interface.
	 *
	 * Given: DoT rules for LAN and OPT1 saved last, with a pass rule on each.
	 * When:  pfb_dot_rule_placed() runs with order_0.
	 * Then:  each DoT rule sits above its own interface's pass rule.
	 */
	public function test_each_dot_rule_is_placed_on_its_own_interface(): void
	{
		$rules = [
			self::rule('Default allow LAN to any rule', 'pass', 'lan'),
			self::rule('OPT1 allow', 'pass', 'opt1'),
			self::dot('lan'),
			self::dot('opt1'),
		];

		$this->assertSame(
			['pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'pfB_DoT_Block_opt1', 'OPT1 allow'],
			self::descrs(pfb_dot_rule_placed($rules, 'order_0'))
		);
	}

	/** @return array<string, array{string, PfbToggle, bool}> [order, float mode, DoT rule on top] */
	public static function floatProvider(): array
	{
		return [
			'order_1, float on' => ['order_1', PfbToggle::On, TRUE],
			'order_2, float on' => ['order_2', PfbToggle::On, TRUE],
			'order_0, float on' => ['order_0', PfbToggle::On, TRUE],
			'order_1, float off' => ['order_1', PfbToggle::Off, FALSE],
			'order_2, float off' => ['order_2', PfbToggle::Off, FALSE],
		];
	}

	/**
	 * Scenario — IP float mode puts the DoT rule on top whatever the order.
	 *
	 * Given: a stock LAN whose DoT block was saved below every other rule.
	 * When:  pfb_dot_rule_placed() runs for the order and IP float mode.
	 * Then:  with float mode on the DoT rule sits above the user rules on LAN, as
	 *        pfB's floating block rules beat every interface pass; with it off,
	 *        order_1/2 still leave it below the last LAN pass rule.
	 */
	#[DataProvider('floatProvider')]
	public function test_float_mode_puts_the_dot_rule_on_top(string $order, PfbToggle $float, bool $on_top): void
	{
		$expected = $on_top
		    ? ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan',
		       'Default allow LAN to any rule', 'Default allow LAN IPv6 to any rule', 'User block rule', 'OPT1 allow']
		    : ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'Default allow LAN to any rule',
		       'Default allow LAN IPv6 to any rule', 'pfB_DoT_Block_lan', 'User block rule', 'OPT1 allow'];

		$this->assertSame($expected, self::descrs(pfb_dot_rule_placed(self::stockRules(), $order, $float)));
	}

	/** @return array<string, array{string, list<string>}> */
	public static function builderProvider(): array
	{
		return [
			'order_0' => ['order_0', ['pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
			'order_3' => ['order_3', ['pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
			'order_1' => ['order_1', ['Default allow LAN to any rule', 'pfB_DoT_Block_lan', 'pfB_DenyList_v4 Auto Rule', 'User block rule']],
			'order_2' => ['order_2', ['Default allow LAN to any rule', 'pfB_DoT_Block_lan', 'pfB_DenyList_v4 Auto Rule', 'User block rule']],
			'order_4' => ['order_4', ['pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'User block rule', 'Default allow LAN to any rule']],
		];
	}

	/**
	 * Scenario — the IP auto-rule builder places the DoT rule the same way.
	 *
	 * Given: LAN with the default allow rule, a user block and the DoT rule saved
	 *        last, and a pfB Deny list on LAN (float off).
	 * When:  pfb_build_autorule_list() rebuilds the rules for the order.
	 * Then:  the DoT rule lands per pass_order, and the builder's output is a
	 *        fixed point of the DoT sync's placement (no rewrite ping-pong).
	 */
	#[DataProvider('builderProvider')]
	public function test_autorule_builder_places_the_dot_rule_per_pass_order(string $order, array $expected): void
	{
		$existing = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::rule('User block rule', 'block', 'lan'), self::dot('lan')];
		$generated = self::generatedDeny('');

		$built = pfb_build_autorule_list($existing, $generated, $order, PfbToggle::Off, ['lan'], []);

		$this->assertSame($expected, self::descrs($built));
		$this->assertSame($built, pfb_dot_rule_placed($built, $order), 'the DoT sync would not move it again');
	}

	/** @return array<string, array{string, list<string>}> */
	public static function builderFloatOnProvider(): array
	{
		return [
			'order_0' => ['order_0', ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
			'order_1' => ['order_1', ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
			'order_2' => ['order_2', ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
			'order_4' => ['order_4', ['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule', 'User block rule']],
		];
	}

	/**
	 * Scenario — with IP float mode on, the DoT rule goes on top whatever the order.
	 *
	 * Given: a pfB Permit and Deny list (floating, float mode on), LAN's default allow,
	 *        a user block, and the DoT rule saved last.
	 * When:  pfb_build_autorule_list() rebuilds the rules.
	 * Then:  the floating pfB rules lead; on LAN the DoT rule sits above the pass for
	 *        every order (as pfB's floating block rules do), and the output is a fixed
	 *        point of the DoT sync's placement.
	 */
	#[DataProvider('builderFloatOnProvider')]
	public function test_autorule_builder_with_float_on_puts_the_dot_rule_on_top(string $order, array $expected): void
	{
		$existing = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::rule('User block rule', 'block', 'lan'), self::dot('lan')];

		$built = pfb_build_autorule_list($existing, self::generatedDeny('yes', TRUE), $order, PfbToggle::On, ['lan'], []);

		$this->assertSame($expected, self::descrs($built));
		$this->assertSame($built, pfb_dot_rule_placed($built, $order, PfbToggle::On), 'the DoT sync would not move it again');
	}

	/** pfB-generated templates: a Deny list on the inbound side, optionally a Permit list too. */
	private static function generatedDeny(string $floating, bool $with_permit = FALSE): array
	{
		$tpl = static fn (string $list, string $type): array => ['descr' => "pfB_{$list}_v4 Auto Rule", 'type' => $type, 'interface' => '',
		    'direction' => 'in', 'ipprotocol' => 'inet', 'floating' => $floating, 'source' => ['address' => "pfB_{$list}_v4"], 'destination' => ['any' => '']];
		return [
			'permit_inbound' => $with_permit ? [$tpl('PermitList', 'pass')] : [], 'permit_outbound' => [], 'deny_outbound' => [],
			'deny_inbound' => [$tpl('DenyList', 'block')],
			'match_inbound' => [], 'match_outbound' => [], 'inbound_floating' => '', 'outbound_floating' => '', 'dnsbl_float' => [],
		];
	}

	/** Run the real DoT sync region of sync_package_pfblockerng() on $GLOBALS['config']; returns $dot_changed. */
	private static function runDotSync(bool $floating, ?string $order, ?PfbToggle $float = PfbToggle::Off): bool
	{
		static $region = NULL;
		if ($region === NULL) {
			$src   = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
			$start = strpos($src, "\t\t\t\t// Bucket existing filter/rule rows: dot-owned vs other.\n");
			$end   = strpos($src, "\t\t\t}\n\t\t}\n\t\tpfb_sync_copied_check('dot_filter'", (int) $start);
			if ($start === FALSE || $end === FALSE) {
				throw new RuntimeException('DoT sync region not found in pfblockerng_apply.inc');
			}
			$region = substr($src, $start, $end - $start);
		}
		$run = static function (bool $dot_floating, ?string $order, ?PfbToggle $float) use ($region): bool {
			global $pfb;
			$pfb['order']      = $order;	// NULL: unset, as on a box that never saved the IP tab
			$pfb['float']      = $float;
			if ($order === NULL) {
				unset($pfb['order']);
			}
			if ($float === NULL) {
				unset($pfb['float']);
			}
			$dot_changed       = FALSE;
			$dot_ifaces        = $dot_floating ? ['lan', 'opt1'] : ['lan'];
			$dot_exclude_alias = '';
			$dot_action        = 'reject';
			eval($region);
			return $dot_changed;
		};
		return $run($floating, $order, $float);
	}

	/** The DoT rule exactly as the sync builds it, with the tracker it would keep. */
	private static function syncedDot(bool $floating): array
	{
		$rule = $floating ? pfb_dot_block_floating_rule(['lan', 'opt1'], '', 'reject') : pfb_dot_block_rule('lan', '', 'reject');
		$rule['tracker'] = '1700000099';
		return $rule;
	}

	/**
	 * Scenario — the DoT sync moves a misplaced per-interface rule and leaves a placed one alone.
	 *
	 * Given: LAN's default allow, then the unchanged DoT rule (order_0).
	 * When:  the real DoT sync region runs, then runs again.
	 * Then:  the first run moves the DoT rule above the pass and reports a change; the
	 *        second run reports none and leaves the list as it is.
	 */
	public function test_dot_sync_moves_a_misplaced_rule_once(): void
	{
		$GLOBALS['config']['filter']['rule'] = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::syncedDot(FALSE)];

		$this->assertTrue(self::runDotSync(FALSE, 'order_0'), 'a misplaced rule is a change');
		$placed = config_get_path('filter/rule');
		$this->assertSame(['pfB_DoT_Block_lan', 'Default allow LAN to any rule'], self::descrs($placed));

		$this->assertFalse(self::runDotSync(FALSE, 'order_0'), 'a placed rule is no change');
		$this->assertSame($placed, config_get_path('filter/rule'));
	}

	/**
	 * Scenario — the DoT sync leaves the floating rule where it is.
	 *
	 * Given: the unchanged floating DoT rule saved first, ahead of LAN's default allow.
	 * When:  the real DoT sync region runs in floating mode.
	 * Then:  nothing changes.
	 */
	public function test_dot_sync_leaves_the_floating_rule_in_place(): void
	{
		$rules = [self::syncedDot(TRUE), self::rule('Default allow LAN to any rule', 'pass', 'lan')];
		$GLOBALS['config']['filter']['rule'] = $rules;

		$this->assertFalse(self::runDotSync(TRUE, 'order_0'));
		$this->assertSame($rules, config_get_path('filter/rule'));
	}

	/**
	 * Scenario — the DoT sync alone honours pass_order (auto rules off: no builder pass).
	 *
	 * Given: the unchanged DoT rule above LAN's default allow (an order_0 placement),
	 *        IP float mode off.
	 * When:  the real DoT sync region runs with order_1.
	 * Then:  it moves the DoT rule below the pass and reports a change.
	 */
	public function test_dot_sync_alone_follows_a_pass_first_order(): void
	{
		$GLOBALS['config']['filter']['rule'] = [self::syncedDot(FALSE), self::rule('Default allow LAN to any rule', 'pass', 'lan')];

		$this->assertTrue(self::runDotSync(FALSE, 'order_1'), 'a rule above the pass under order_1 is a change');
		$this->assertSame(['Default allow LAN to any rule', 'pfB_DoT_Block_lan'], self::descrs(config_get_path('filter/rule')));
	}

	/**
	 * Scenario — the DoT sync keeps the rule on top under order_1 when IP float mode is on.
	 *
	 * Given: LAN's default allow, then the unchanged DoT rule, IP float mode on.
	 * When:  the real DoT sync region runs with order_1.
	 * Then:  it moves the DoT rule above the pass.
	 */
	public function test_dot_sync_with_float_on_puts_the_rule_on_top(): void
	{
		$GLOBALS['config']['filter']['rule'] = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::syncedDot(FALSE)];

		$this->assertTrue(self::runDotSync(FALSE, 'order_1', PfbToggle::On));
		$this->assertSame(['pfB_DoT_Block_lan', 'Default allow LAN to any rule'], self::descrs(config_get_path('filter/rule')));
	}

	/**
	 * Scenario — a rule tied to a NAT rule counts as a pass for a pass-first order.
	 *
	 * Given: a LAN rule carrying associated-rule-id (a NAT port forward's filter rule) with no
	 *        pass type, then a user block, then the DoT rule.
	 * When:  pfb_dot_rule_placed() runs with order_1.
	 * Then:  the DoT rule goes just below the NAT rule.
	 */
	public function test_a_nat_associated_rule_anchors_a_pass_first_order(): void
	{
		$nat = ['descr' => 'NAT forward 8080', 'interface' => 'lan', 'associated-rule-id' => 'nat_5f0a', 'source' => ['any' => ''],
		        'destination' => ['address' => '192.0.2.10', 'port' => '8080']];
		$rules = [$nat, self::rule('User block rule', 'block', 'lan'), self::dot('lan')];

		$this->assertSame(['NAT forward 8080', 'pfB_DoT_Block_lan', 'User block rule'], self::descrs(pfb_dot_rule_placed($rules, 'order_1')));
	}

	/**
	 * Scenario — an interface that holds only pfB rules keeps the DoT rule right after them.
	 *
	 * Given: LAN holds only pfB's permit and deny rules, an OPT1 rule follows, the DoT rule last.
	 * When:  pfb_dot_rule_placed() runs with order_0.
	 * Then:  the DoT rule goes after LAN's last rule and before the OPT1 rule.
	 */
	public function test_an_interface_with_only_pfb_rules_keeps_the_dot_rule_after_them(): void
	{
		$rules = [
			self::rule('pfB_PermitList_v4 Auto Rule', 'pass', 'lan'),
			self::rule('pfB_DenyList_v4 Auto Rule', 'block', 'lan'),
			self::rule('OPT1 allow', 'pass', 'opt1'),
			self::dot('lan'),
		];

		$this->assertSame(['pfB_PermitList_v4 Auto Rule', 'pfB_DenyList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'OPT1 allow'],
		    self::descrs(pfb_dot_rule_placed($rules, 'order_0')));
	}

	/**
	 * Scenario — the DoT sync rewrites a changed floating rule.
	 *
	 * Given: a floating DoT rule saved as block, ahead of LAN's default allow, and the
	 *        configured action reject.
	 * When:  the real DoT sync region runs in floating mode.
	 * Then:  it reports a change, and the reject rule follows the other rules.
	 */
	public function test_dot_sync_rewrites_a_changed_floating_rule(): void
	{
		$old = self::syncedDot(TRUE);
		$old['type'] = 'block';
		$GLOBALS['config']['filter']['rule'] = [$old, self::rule('Default allow LAN to any rule', 'pass', 'lan')];

		$this->assertTrue(self::runDotSync(TRUE, 'order_0'), 'a changed floating rule is a change');
		$this->assertSame([self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::syncedDot(TRUE)], config_get_path('filter/rule'));
	}

	/**
	 * Scenario — with no saved IP order and no float setting, the sync uses the default order.
	 *
	 * Given: LAN's default allow, then the DoT rule; ip/pass_order and float mode never saved.
	 * When:  the real DoT sync region runs.
	 * Then:  the DoT rule goes above the pass, as order_0 places it.
	 */
	public function test_dot_sync_without_a_saved_order_uses_the_default_order(): void
	{
		$GLOBALS['config']['filter']['rule'] = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::syncedDot(FALSE)];

		$this->assertTrue(self::runDotSync(FALSE, NULL, NULL));
		$this->assertSame(['pfB_DoT_Block_lan', 'Default allow LAN to any rule'], self::descrs(config_get_path('filter/rule')));
	}

	/**
	 * Scenario — with no saved float setting, a pass-first order keeps the pass above the DoT rule.
	 *
	 * Given: the DoT rule above LAN's default allow; float mode never saved.
	 * When:  the real DoT sync region runs with order_1.
	 * Then:  the DoT rule moves below the pass (float mode counts as off).
	 */
	public function test_dot_sync_without_a_float_setting_treats_float_as_off(): void
	{
		$GLOBALS['config']['filter']['rule'] = [self::syncedDot(FALSE), self::rule('Default allow LAN to any rule', 'pass', 'lan')];

		$this->assertTrue(self::runDotSync(FALSE, 'order_1', NULL));
		$this->assertSame(['Default allow LAN to any rule', 'pfB_DoT_Block_lan'], self::descrs(config_get_path('filter/rule')));
	}

	/**
	 * Scenario — each DoT rule finds the pass rules of its own interface only.
	 *
	 * Given: a LAN pass, an OPT1 user block, and DoT rules for LAN and OPT1.
	 * When:  pfb_dot_rule_placed() runs with order_1.
	 * Then:  the LAN rule goes below the LAN pass; OPT1 has no pass, so its rule goes above
	 *        its user block instead of following LAN's pass.
	 */
	public function test_each_interface_finds_its_own_pass_under_a_pass_first_order(): void
	{
		$rules = [self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::rule('User block rule', 'block', 'opt1'), self::dot('lan'), self::dot('opt1')];

		$this->assertSame(['Default allow LAN to any rule', 'pfB_DoT_Block_lan', 'pfB_DoT_Block_opt1', 'User block rule'],
		    self::descrs(pfb_dot_rule_placed($rules, 'order_1')));
	}

	/**
	 * Scenario — an interface with no rules is not anchored by another interface's rules.
	 *
	 * Given: LAN holds only pfB's permit rule, an OPT1 rule follows, and DoT rules for LAN and OPT2.
	 * When:  pfb_dot_rule_placed() runs with order_0.
	 * Then:  the LAN rule goes after LAN's pfB rule; the OPT2 rule, with no OPT2 rule to follow, goes last.
	 */
	public function test_an_interface_with_no_rules_is_not_anchored_by_another(): void
	{
		$rules = [self::rule('pfB_PermitList_v4 Auto Rule', 'pass', 'lan'), self::rule('OPT1 allow', 'pass', 'opt1'), self::dot('lan'), self::dot('opt2')];

		$this->assertSame(['pfB_PermitList_v4 Auto Rule', 'pfB_DoT_Block_lan', 'OPT1 allow', 'pfB_DoT_Block_opt2'],
		    self::descrs(pfb_dot_rule_placed($rules, 'order_0')));
	}

	/**
	 * Scenario — a rule with no interface does not anchor the DoT rule.
	 *
	 * Given: a rule with no interface key, then LAN's default allow, then the DoT rule.
	 * When:  pfb_dot_rule_placed() runs with order_0.
	 * Then:  the DoT rule goes above the LAN pass and below the rule with no interface.
	 */
	public function test_a_rule_with_no_interface_does_not_anchor_the_dot_rule(): void
	{
		$rules = [['descr' => 'No interface', 'type' => 'pass'], self::rule('Default allow LAN to any rule', 'pass', 'lan'), self::dot('lan')];

		$this->assertSame(['No interface', 'pfB_DoT_Block_lan', 'Default allow LAN to any rule'], self::descrs(pfb_dot_rule_placed($rules, 'order_0')));
	}
}
