<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** Issue #6739: the box of the traffic simulator that says how to turn its result around. */
#[CoversFunction('pfb_simulator_changes_html')]
#[CoversFunction('pfb_simulator_change_html')]
#[CoversFunction('pfb_simulator_rule_html')]
#[CoversFunction('pfb_simulator_decider')]
#[CoversFunction('pfb_simulator_trackers')]
final class PfbSimulatorChangesTest extends TestCase
{
	private const YES = 'c1000000-0000-4000-8000-000000000001';
	private const NO = 'c1000000-0000-4000-8000-000000000002';
	private const MINE = 'c1000000-0000-4000-8000-000000000003';
	private const DNS = ['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => 'p.kids', 'rule' => 'ads.example']];
	private const IP = ['layer' => 'ip', 'code' => 'blocked'];
	private const NONE = ['layer' => '', 'code' => 'none'];
	private const PERMIT = ['layer' => 'dns', 'code' => 'add_entry', 'action' => 'permit', 'list' => self::YES, 'group' => 'Kids_Ads', 'entry' => 'ads.example', 'policies' => ['p.kids']];
	private const EXEMPT = ['layer' => 'ip', 'code' => 'add_entry', 'action' => 'exempt', 'entry' => '198.51.100.7'];
	private const DENY = ['layer' => 'ip', 'code' => 'add_entry', 'action' => 'deny', 'list' => self::MINE, 'group' => 'Mine', 'entry' => '198.51.100.7'];
	private const YES_LINE = 'Clients of the policy Kids: add it to the Custom List [Kids <allowed>](/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&id=' . self::YES . ').';
	private const NEW_EXEMPT = 'Every client: add 198.51.100.7 to a Custom List in [a new group](/pfblockerng/pfblockerng_category_edit.php?type=ipv4&rowid=2) with the action Exempt.';
	private const DENY_LINE = 'Every client: add 198.51.100.7 to the Custom List [Mine](/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&id=' . self::MINE . ').';
	private const APPLIES = 'A change of a list or a setting applies on the next Update.';

	private mixed $savedConfig;

	/** What pf would do if tables had the target or did not, and what was supposed of them. */
	private ?int $then = NULL;
	private array $supposed = [];
	/** The sets of the address that an unlock opened. */
	private array $unlocked = [];
	/** What pf calls its rules. */
	private array $pf = [11 => 'pfB_Ads_v4 auto rule', 13 => 'Block guests', 14 => 'LAN to any', 15 => 'Floating', 20 => 'Default deny rule IPv4', 21 => 'Block bogon'];

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$rule = static fn (string $if, string $type, string $descr, string $tracker, array $more = []): array => ['interface' => $if, 'type' => $type, 'descr' => $descr, 'tracker' => $tracker] + $more;
		$GLOBALS['config'] = ['filter' => ['rule' => [
			$rule('wan', 'block', 'WAN', '10'),
			$rule('lan', 'block', 'pfB_Ads_v4 auto rule', '11'),
			$rule('opt1', 'pass', 'Other', '12'),
			$rule('lan', 'block', 'Block guests', '13'),
			$rule('lan', 'pass', 'LAN to any', '14'),
			$rule('lan', 'block', 'Floating', '15', ['floating' => 'yes'])]]];
		$section = static fn (string $name, array $rows): mixed => config_set_path("installedpackages/{$name}/config", $rows);
		$section('pfblockerngfeedsdnsbl', [['id' => self::YES, 'name' => 'Kids <allowed>', 'text' => ''], ['id' => self::NO, 'name' => 'Blocked', 'text' => '']]);
		$section('pfblockernggroupsdnsbl', [['aliasname' => 'All', 'action' => 'unbound'], ['aliasname' => 'Kids_Ads', 'action' => 'unbound']]);
		$section('pfblockerngfeedsv4', [['id' => self::MINE, 'name' => 'Mine', 'text' => '']]);
		$section('pfblockernggroupsv4', [['aliasname' => 'Abuse', 'action' => 'Deny_Both'], ['aliasname' => 'Mine', 'action' => 'Deny_Outbound']]);
		$policy = static fn (string $id, string $name): array => ['id' => $id, 'name' => $name, 'description' => '', 'enabled' => TRUE, 'userGroups' => [], 'schedule' => '', 'scheduleLabel' => '',
			'bypassAll' => FALSE, 'dnsblGroups' => [], 'tldExclusions' => [], 'tldAllowList' => [], 'top1mCount' => 1000, 'top1mInclusions' => [], 'idnBlockMalicious' => FALSE, 'idnEscalateSuspicious' => FALSE,
			'safeSearchDohList' => [], 'blockResponse' => 'nxdomain', 'logBlocks' => FALSE, 'ztaExempt' => '']
			+ array_fill_keys(['tldWildcard', 'tldAllow', 'top1m', 'idnMode', 'cnameValidation', 'noAaaa', 'safeSearch', 'safeSearchYoutube', 'safeSearchDoh', 'ztaMode'], 'fallthrough');
		$clients = pfb_core_policy_clients_settings();
		pfb_policy_clients_put($clients, ['policies' => [$policy('p.kids', 'Kids'), $policy('p.tv', 'TV & co')]] + $clients);
		$GLOBALS['pfb_test_real_interface'] = ['lan' => 'igb1'];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		unset($GLOBALS['pfb_test_real_interface']);
	}

	private function set(string $key, string $value): void
	{
		config_set_path("installedpackages/pfblockerngipsettings/config/0/{$key}", $value);
	}

	/** The Outpost's answer: rule number $rule decides at $point. */
	private static function firewall(bool $pass, string $rule, int $point = 0, string $sentTo = '198.51.100.7'): array
	{
		$packet = ['In' => 'igb1', 'Src' => ['Addr' => '192.0.2.8'], 'Dst' => ['Addr' => $sentTo, 'Port' => ['First' => 443, 'Last' => 443]]];
		$step = static fn (int $at, int $action, string $id): array => ['Point' => $at, 'Kind' => 0, 'Action' => $action, 'Rule' => $id, 'Why' => '', 'After' => $packet];
		$steps = $pass ? [$step(0, 1, "filter/{$rule}"), $step(5, 1, 'filter/90')] : ($point === 0 ? [] : [$step(0, 1, 'filter/14')]);
		return ['Verdict' => $pass ? 1 : 2, 'Steps' => $pass ? $steps : [...$steps, $step($point, 2, "filter/{$rule}")], 'After' => $packet];
	}

	/**
	 * The box in words: the title, then each line with its link as `[text](address)`; '' without one.
	 *
	 * @param list<array<string, mixed>> $firewall for each address
	 */
	private function box(array $diagnosis, array $changes, array $firewall, string $target = 'ads.example', array $form = []): string
	{
		$address = filter_var($target, FILTER_VALIDATE_IP) !== FALSE;
		$addresses = array_slice($address ? [$target] : ['198.51.100.7', '198.51.100.8'], 0, max(1, count($firewall)));
		[$params, $traffic, $errors] = pfb_simulator_input($form + ['sim_target' => $target, 'sim_client' => '192.0.2.8'], static fn (): string => 'igb1', ['lan' => 'LAN']);
		$this->assertSame([], $errors);
		$listed = array_column($diagnosis, 'layer') === ['ip'] || in_array(self::IP, $diagnosis, TRUE)
			? [['table' => 'pfB_Ads_v4', 'effect' => 'blocks'], ['table' => 'pfB_Free_v4', 'effect' => 'inactive']] : $this->unlocked;
		$core = ['input' => ['kind' => $address ? 'address' : 'domain', 'target' => $target, 'time' => 1797595200, 'qtype' => 'A'] + $params, 'diagnosis' => $diagnosis, 'changes' => $changes,
			'segments' => [['id' => 'ip_lists', 'status' => 'pass', 'code' => 'no_match', 'details' => array_map(static fn (string $a): array =>
				['address' => $a, 'sets' => $listed, 'country' => '', 'asn' => '', 'unknown' => [], 'status' => 'pass', 'code' => 'no_match'], $addresses)]]];
		$sim = pfb_simulate($params, $traffic, function (string $method, array $asked) use ($core, &$firewall): array {
			if (isset($asked['Tables'])) {
				$this->supposed[] = [$asked['Dst']['Addr'] => (array) $asked['Tables']];
				return ['status' => 200, 'body' => ['Verdict' => $this->then ?? (in_array(TRUE, (array) $asked['Tables'], TRUE) ? 3 : 1)], 'error' => NULL];
			}
			return ['status' => 200, 'body' => $method === 'SimulateTraffic' ? $core : array_shift($firewall), 'error' => NULL];
		}, fn (): array => $this->pf,
			static fn (): array => [11 => '11', 13 => '13', 14 => '14', 15 => '15', 20 => '1000000103', 21 => '11000']);
		$html = pfb_simulator_html($sim);
		if (preg_match('~<button type="button" class="pfb-sim-how" popovertarget="pfb-sim-change">Not what you expected\? Click here\.</button><div popover id="pfb-sim-change"[^>]*>(.*?)</div></div>~s', $html, $box) !== 1) {
			$this->assertStringNotContainsString('pfb-sim-change', $html);
			return '';
		}
		$words = preg_replace(['~<a href="([^"]*)">([^<]*)</a>~', '~<(?=li>|p[ >])~'], ['[$2]($1)', "\n<"], $box[1]);
		return html_entity_decode(strip_tags((string) $words));
	}

	public function testTheListsThatLetADomainThrough(): void
	{
		$group = ['list' => '', 'group' => 'All', 'policies' => []] + self::PERMIT;
		$this->assertSame(implode("\n", ['Allow ads.example', self::YES_LINE,
			'Every client: add it to a Custom List on Permit in the group [All](/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&rowid=0).', self::APPLIES]),
			$this->box([self::DNS], [self::PERMIT, $group], [self::firewall(TRUE, '14')]));
		$this->assertStringContainsString("\nClients of the policies Kids, TV & co: ", $this->box([self::DNS], [['policies' => ['p.kids', 'p.tv']] + self::PERMIT], [self::firewall(TRUE, '14')]));
	}

	public function testAFeatureIsTurnedOffWhereItIsOn(): void
	{
		$off = ['layer' => 'dns', 'code' => 'turn_off', 'feature' => 'safeSearchDoh'];
		$this->assertSame(implode("\n", ['Allow ads.example', 'Clients of the policy Kids: turn it off in [Kids](/pfblockerng/pfblockerng_group_policies.php?act=policy&id=p.kids).',
			'Every client: turn it off in [DNSBL](/pfblockerng/pfblockerng_dnsbl.php).', self::APPLIES]),
			$this->box([['layer' => 'dns', 'code' => 'safesearch']], [$off + ['policy' => 'p.kids', 'policies' => ['p.kids']], $off], [self::firewall(TRUE, '14')]));
		$this->assertStringContainsString('Every client: turn it off in [DNSBL SafeSearch](/pfblockerng/pfblockerng_safesearch.php).',
			$this->box([['layer' => 'dns', 'code' => 'safesearch']], [['feature' => 'safeSearch'] + $off], [self::firewall(TRUE, '14')]));
	}

	public function testAnAddressLeavesTheListsThatBlockIt(): void
	{
		$blocked = [self::firewall(FALSE, '11')];
		$this->assertSame(implode("\n", ['Allow 198.51.100.7', self::NEW_EXEMPT, self::APPLIES]), $this->box([self::IP], [self::EXEMPT], $blocked, '198.51.100.7'));
		$remove = ['layer' => 'ip', 'code' => 'remove_entry', 'list' => self::MINE, 'group' => 'Mine', 'entry' => '198.51.100.0/24'];
		$this->assertStringContainsString('Every client: remove 198.51.100.0/24 from the Custom List [Mine](/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&id=' . self::MINE . ').',
			$this->box([self::IP], [$remove], $blocked, '198.51.100.7'));
	}

	/** A rule goes above the one that decides, on its interface alone; without one it goes to the end. */
	public function testARuleOfTheUserIsAnsweredWithARule(): void
	{
		$this->assertSame("Allow 198.51.100.7\nThis client: add a Pass rule for 192.0.2.8 above [Block guests](/firewall_rules_edit.php?if=lan&after=1).",
			$this->box([self::NONE], [self::DENY], [self::firewall(FALSE, '13')], '198.51.100.7'));
		$this->assertSame("Allow 198.51.100.7\nThis client: add a Pass rule for 192.0.2.8 on [LAN](/firewall_rules_edit.php?if=lan).",
			$this->box([self::NONE], [self::DENY], [self::firewall(FALSE, '20')], '198.51.100.7'));
		$this->assertSame(implode("\n", ['Block 198.51.100.7', 'This client: add a Block rule for 192.0.2.8 above [LAN to any](/firewall_rules_edit.php?if=lan&after=3).', self::DENY_LINE, self::APPLIES]),
			$this->box([self::NONE], [self::DENY], [self::firewall(TRUE, '14')], '198.51.100.7'));
		config_set_path('filter/rule/1', ['interface' => 'wan', 'descr' => 'moved', 'tracker' => '9']);
		$this->assertStringContainsString('after=-1)', $this->box([self::NONE], [], [self::firewall(FALSE, '13')], '198.51.100.7'), 'the first rule of its interface');
		$this->assertStringContainsString('add a Pass rule', $this->box([self::NONE], [], [['Verdict' => 3] + self::firewall(FALSE, '13')], '198.51.100.7'), 'a Reject rule');
		config_set_path('filter/rule/3/descr', '');
		$this->pf[13] = '';
		$this->assertStringContainsString('above [the rule without a description](/firewall_rules_edit.php?if=lan&after=-1)', $this->box([self::NONE], [], [self::firewall(FALSE, '13')], '198.51.100.7'));
		config_set_path('filter/rule/3/descr', 'Default deny rule IPv4');
		$this->pf[13] = 'Default deny rule IPv4';
		$this->assertStringContainsString('above [Default deny rule IPv4](/firewall_rules_edit.php?if=lan&after=-1)', $this->box([self::NONE], [], [self::firewall(FALSE, '13')], '198.51.100.7'), 'a rule of the user with the name of that of pfSense');
	}

	/** The next Update puts the DoT/DoQ rule above the first rule of the user again, but for the orders that let the user's Pass rules go first. */
	#[TestWith(['order_0', '', FALSE])]
	#[TestWith(['order_1', '', TRUE])]
	#[TestWith(['order_2', '', TRUE])]
	#[TestWith(['order_3', '', FALSE])]
	#[TestWith(['order_1', 'on', FALSE])]
	public function testNoPassRuleAboveTheDotRuleThatGoesBackUp(string $order, string $float, bool $shown): void
	{
		$this->set('pass_order', $order);
		$this->set('enable_float', $float);
		config_set_path('filter/rule/3/descr', 'pfB_DoT_Block_lan');
		$this->assertSame($shown, str_contains($this->box([self::NONE], [], [self::firewall(FALSE, '13')], '198.51.100.7'), 'This client: '));
	}

	#[DataProvider('orders')]
	public function testNoLineForARuleThatTheNextUpdateMovesBehindTheOneThatDecides(string $order, string $float, bool $pass, bool $shown): void
	{
		$this->set('pass_order', $order);
		$this->set('enable_float', $float);
		$box = $this->box([self::NONE], [], [self::firewall($pass, $pass ? '14' : '13')], '198.51.100.7');
		$this->assertSame($shown, str_contains($box, 'This client: '));
	}

	public static function orders(): array
	{
		return [['order_0', '', TRUE, TRUE], ['order_1', '', TRUE, FALSE], ['order_2', '', TRUE, FALSE], ['order_3', '', TRUE, FALSE], ['order_4', '', TRUE, TRUE],
			['order_1', 'on', TRUE, TRUE], ['order_0', '', FALSE, TRUE], ['order_1', '', FALSE, TRUE], ['order_4', '', FALSE, FALSE], ['order_4', 'on', FALSE, TRUE]];
	}

	/** The rules of pf say whether a list turns the result around: another rule can block the target too, and not every rule of a list is for this connection. */
	public function testAListIsNamedOnlyWherePfThenDecidesTheOtherWay(): void
	{
		$address = '198.51.100.7';
		foreach ([[FALSE, '11', self::IP, self::EXEMPT, ['pfB_Ads_v4' => FALSE], [1 => TRUE, 0 => FALSE, 2 => FALSE, 3 => FALSE, 4 => FALSE]],
			[TRUE, '14', self::NONE, self::DENY, ['pfB_Mine_v4' => TRUE], [1 => FALSE, 0 => FALSE, 2 => TRUE, 3 => TRUE, 4 => FALSE]]] as [$pass, $rule, $found, $change, $tables, $verdicts]) {
			foreach ($verdicts as $verdict => $shown) {
				[$this->then, $this->supposed] = [$verdict, []];
				$this->assertSame($shown, str_contains($this->box([$found], [$change], [self::firewall($pass, $rule)], $address), 'Every client: '), "{$rule}: {$verdict}");
				$this->assertSame([[$address => $tables]], $this->supposed);
			}
		}
	}

	/** What blocks the target twice needs both changes, and has no box when one of them is not known. */
	public function testBothChangesAreNeeded(): void
	{
		$both = [self::DNS, self::IP];
		$this->assertSame(implode("\n", ['Allow ads.example', 'Both changes are needed.', self::YES_LINE, self::NEW_EXEMPT, self::APPLIES]),
			$this->box($both, [self::PERMIT, self::EXEMPT], [self::firewall(FALSE, '11')]));
		$this->assertSame(implode("\n", ['Allow ads.example', 'Both changes are needed.', self::YES_LINE, 'This client: add a Pass rule for 192.0.2.8 above [Block guests](/firewall_rules_edit.php?if=lan&after=1).', self::APPLIES]),
			$this->box([self::DNS], [self::PERMIT], [self::firewall(FALSE, '13')]));
		$this->assertSame('', $this->box($both, [self::PERMIT], [self::firewall(FALSE, '11')]), 'no answer for the list');
		$this->assertSame('', $this->box([self::DNS], [self::PERMIT], [self::firewall(FALSE, '21')]), 'nor for a rule of pfSense');
		$this->assertStringNotContainsString('Both', $this->box($both, [self::PERMIT, self::EXEMPT], [self::firewall(TRUE, '14')]), 'no rule uses the list');
		$this->assertStringContainsString('Both', $this->box($both, [self::PERMIT, self::EXEMPT], [self::firewall(FALSE, '11')], form: ['sim_client' => '']), 'whether a rule does is not known');
		$this->assertStringNotContainsString('198.51', $this->box([self::IP], [self::EXEMPT], [self::firewall(FALSE, '13')]), 'a rule of the user stops it first');
		$this->assertSame('', $this->box($both, [self::PERMIT, self::EXEMPT], [self::firewall(FALSE, '11'), self::firewall(TRUE, '14')]), 'one address of two');
	}

	#[DataProvider('silences')]
	public function testNoLinkWithoutACertainChange(array $diagnosis, array $changes, array $firewall, string $target = '198.51.100.7', array $form = [], ?int $then = NULL): void
	{
		$this->then = $then;
		$this->assertSame('', $this->box($diagnosis, $changes, $firewall, $target, $form));
	}

	public static function silences(): array
	{
		$gone = 'c1000000-0000-4000-8000-0000000000ff';
		return [
			'Core has none' => [[self::DNS], [], [self::firewall(TRUE, '14')], 'ads.example'],
			'a floating rule' => [[self::NONE], [], [self::firewall(FALSE, '15')]],
			'a rule of pfSense' => [[self::NONE], [], [self::firewall(FALSE, '21')]],
			'a rule on the way out' => [[self::NONE], [], [self::firewall(FALSE, '13', 5)]],
			'no route' => [[self::NONE], [], [['Verdict' => 4, 'Steps' => array_slice(self::firewall(TRUE, '14')['Steps'], 0, 1)] + self::firewall(TRUE, '14')]],
			'a floating rule on an address of a list' => [[self::IP], [self::EXEMPT], [self::firewall(FALSE, '15')], '198.51.100.7', [], 2],
			'a rule on the way out, too' => [[self::IP], [self::EXEMPT], [self::firewall(FALSE, '13', 5)], '198.51.100.7', [], 2],
			'a port forward' => [[self::NONE], [], [self::firewall(TRUE, '14', 0, '192.0.2.99')]],
			'the outcome is not known' => [[['layer' => 'dns', 'code' => 'unknown']], [self::PERMIT], [self::firewall(TRUE, '14')], 'ads.example'],
			'the addresses differ' => [[self::NONE], [], [self::firewall(TRUE, '14'), self::firewall(FALSE, '13')], 'ads.example'],
			'two rules' => [[self::NONE], [], [self::firewall(FALSE, '20'), self::firewall(FALSE, '13')], 'ads.example'],
			'a connection that comes in' => [[self::NONE], [self::DENY], [self::firewall(TRUE, '14')], '198.51.100.7', ['sim_direction' => 'in']],
			'the list is gone' => [[self::DNS], [['list' => $gone] + self::PERMIT], [self::firewall(TRUE, '14')], 'ads.example'],
			'the group is gone' => [[self::DNS], [['list' => '', 'group' => 'Gone'] + self::PERMIT], [self::firewall(TRUE, '14')], 'ads.example'],
		];
	}

	public function testAnAddressUnderATemporaryUnlockHasNoChange(): void
	{
		$this->unlocked = [['table' => 'pfB_Ads_v4', 'state' => 'unlocked', 'effect' => '']];
		$this->assertSame('', $this->box([self::NONE], [], [self::firewall(TRUE, '14')], '198.51.100.7'));
		$deny = ['action' => 'deny', 'list' => self::NO] + self::PERMIT;
		$this->assertStringStartsWith('Block ads.example', $this->box([self::NONE], [$deny], [self::firewall(TRUE, '14')]), 'DNS stops the name either way');
	}

	public function testWhatBlocksADomainThatPasses(): void
	{
		$deny = ['action' => 'deny', 'list' => self::NO] + self::PERMIT;
		$this->assertStringStartsWith("Block ads.example\nClients of the policy Kids: add it to the Custom List [Blocked](", $this->box([self::NONE], [$deny], [self::firewall(TRUE, '14')]));
		$this->assertStringContainsString("\nEvery client: add it to a Custom List on Deny in the group [All](", $this->box([self::NONE], [['list' => '', 'group' => 'All', 'policies' => []] + $deny], [self::firewall(TRUE, '14')]));
	}

	public function testNothingOfTheBoxIsMarkup(): void
	{
		$x = '<img src=x>';
		config_set_path('filter/rule/3/descr', $x);
		$box = pfb_simulator_rule_html(TRUE, $x, '13', $x, ['key' => 'lan', 'name' => $x]) . pfb_simulator_change_html(['group' => '', 'entry' => $x, 'policies' => [$x]] + self::EXEMPT);
		$this->assertStringNotContainsString('<img', $box);
		$this->assertSame(4, substr_count($box, '&lt;img'));
	}

	public function testTheTrackersOfTheRules(): void
	{
		$this->assertSame([2 => '1000000103', 9 => '1770000001'], pfb_simulator_trackers([
			'@3(0) scrub on em0 inet all fragment reassemble ridentifier 5',
			'@2(0) block drop in log inet all label "Default deny rule IPv4" label "id:1000000103" ridentifier 1000000103',
			'  [ Evaluations: 1 ]',
			'@9 pass in quick on em1 inet all flags S/SA keep state label "USER_RULE: x" ridentifier 1770000001']));
	}
}
