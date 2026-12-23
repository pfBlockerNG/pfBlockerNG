<?php

declare(strict_types=1);

require_once __DIR__ . '/FilterlogDaemonTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The listed address of a logged packet is on the side where its rule has the alias: the source of an inbound rule, the destination
 * of an outbound rule. The firewall's own addresses (here 10.0.0.1 and 2001:db8:ffff::1) decide only for a rule with an alias on both sides.
 */
final class FilterlogRuleSideTest extends TestCase
{
	use FilterlogDaemonTrait;

	private const TRACKER = '5418201';

	/** @return array<string, array{0: string, 1: string, 2: string, 3: string, 4: string, 5: list<string>}> */
	public static function packets(): array
	{
		return [
			'inbound rule, server on a network the firewall routes' => [
				'4', 'from <pfB_Threats_v4:1> to any', '203.0.113.10', '198.51.100.20', '203.0.113.10', ['in', '203.0.113.10', 'Abuse_v4'],
			],
			'inbound rule, IPv6 server on a network the firewall routes' => [
				'6', 'from <pfB_Threats_v6:1> to any', '2001:db8:ab::10', '2001:db8:5::20', '2001:db8:ab::10', ['in', '2001:db8:ab::10', 'Abuse_v6'],
			],
			'inbound rule, the firewall itself' => [
				'4', 'from <pfB_Threats_v4:1> to any', '203.0.113.10', '10.0.0.1', '203.0.113.10', ['in', '203.0.113.10', 'Abuse_v4'],
			],
			'outbound rule, listed address in a network of the firewall' => [
				'4', 'from any to <pfB_Threats_v4:1>', '192.168.5.7', '10.0.0.1', '10.0.0.1', ['out', '10.0.0.1', 'Abuse_v4'],
			],
			'outbound rule, listed address elsewhere' => [
				'4', 'from any to <pfB_Threats_v4:1>', '192.168.5.7', '203.0.113.10', '203.0.113.10', ['out', '203.0.113.10', 'Abuse_v4'],
			],
			'two aliases, destination is the firewall' => [
				'4', 'from <pfB_Threats_v4:1> to <pfB_Servers_v4:1>', '203.0.113.10', '10.0.0.1', '203.0.113.10', ['in', '203.0.113.10', 'Abuse_v4'],
			],
			'two aliases, destination is elsewhere' => [
				'4', 'from <pfB_Threats_v4:1> to <pfB_Servers_v4:1>', '192.168.5.7', '203.0.113.10', '203.0.113.10', ['out', '203.0.113.10', 'Abuse_v4'],
			],
		];
	}

	/** @param list<string> $expect direction, matched entry and feed */
	#[DataProvider('packets')]
	public function testTheRowNamesTheListedAddressOnTheRulesSide(
		string $ipver, string $match, string $src, string $dst, string $listed, array $expect
	): void {
		$run = $this->runFilterlogLines(
			[['tracker' => self::TRACKER, 'action' => 'block', 'alias' => "pfB_Threats_v{$ipver}", 'match' => $match]],
			[$this->filterlogLine([
				'tracker' => self::TRACKER,
				'ipver' => $ipver,
				'stamp' => $this->bsdPrefix(time() - 60),
				'src' => $src,
				'dst' => $dst,
				'dport' => '443',
			], 'block')],
			["deny/Abuse_v{$ipver}.txt" => "{$listed}\n"]
		);
		foreach (['block' => 0, 'unified' => 1] as $log => $offset) {
			$f = str_getcsv(rtrim($run['logs'][$log], "\n"), ',', '"', '');
			$this->assertSame(
				[$src, $dst, ...$expect],
				[$f[8 + $offset] ?? '', $f[9 + $offset] ?? '', $f[12 + $offset] ?? '', $f[15 + $offset] ?? '', $f[16 + $offset] ?? ''],
				"{$log} log: source, destination, direction, matched entry, feed\n{$run['logs'][$log]}" . $run['stderr']
			);
		}
	}

	/** @return array<string, array{0: string, 1: ?string, 2?: string}> the rule from its addresses on, the side, and what comes before (an inbound block) */
	public static function ruleLines(): array
	{
		return [
			'alias is the source' => ['from <pfB_Threats_v4:3> to any label "USER_RULE: auto rule"', 'in'],
			'alias is the destination' => ['from any to <pfB_Threats_v4:3> label "USER_RULE: auto rule"', 'out'],
			'every source but the alias' => ['from ! <pfB_Threats_v4:3> to any label "USER_RULE: auto rule"', 'in'],
			'every destination but the alias' => ['from any to ! <pfB_Threats_v4:3> label "USER_RULE: auto rule"', 'out'],
			'a port follows the alias' => ['from any to <pfB_Threats_v4:3> port = https flags S/SA label "USER_RULE: auto rule"', 'out'],
			'a table of the user on the other side' => ['from <Servers:3> to <pfB_Threats_v4:3> label "USER_RULE: auto rule"', 'out'],
			'the label names the other side' => ['from any to <pfB_Threats_v4:3> label "USER_RULE: from <pfB_Threats_v4> down"', 'out'],
			'an outbound floating rule' => ['from any to <pfB_Threats_v4:3> no state label "USER_RULE: auto rule"', 'out', 'block return out log quick on em0 inet'],
			'a floating rule for every interface' => ['from <pfB_Threats_v4:3> to any label "USER_RULE: auto rule"', 'in', 'pass log quick inet'],
			'a rule with a gateway' => ['from any to <pfB_Threats_v4:3> flags S/SA keep state label "USER_RULE: auto rule"', 'out', 'pass in log quick on em1 route-to (em0 192.0.2.1) inet'],
			'a rule of a port forward' => ['from <pfB_Threats_v4:3> to 10.0.0.5 port = https flags S/SA keep state label "NAT auto rule"', 'in', 'pass in log quick on em0 reply-to (em0 192.0.2.1) inet proto tcp'],
			'a list of sources, one of them the alias' => ["from <pfB_Threats_v4:3> to any label \"USER_RULE\" ridentifier 5418201\n@7(0) block drop in log quick on em0 inet from 192.0.2.0/24 to any label \"USER_RULE\"", 'in'],
			'lists with the alias on both sides' => ["from <pfB_Threats_v4:3> to 10.0.0.5 label \"USER_RULE\" ridentifier 5418201\n@7(0) block drop in log quick on em0 inet from 192.0.2.7 to <pfB_Threats_v4:3> label \"USER_RULE\"", NULL],
			// pfctl prints a source OS in quotes in front of the destination, and one more label with the tracker.
			'a source OS, alias is the destination' => ['from any os "Linux" to <pfB_Threats_v4:2> flags S/SA label "USER_RULE: own rule" label "id:5418201"', 'out', 'block drop in log quick on em0 inet proto tcp'],
			'a source OS, alias is the source' => ['from <pfB_Threats_v4:2> os "Linux" to any flags S/SA label "USER_RULE: own rule" label "id:5418201"', 'in', 'block drop in log quick on em0 inet proto tcp'],
			'a source OS, an alias on both sides' => ['from <pfB_Threats_v4:2> os "Linux" to <pfB_Servers_v4:2> flags S/SA label "USER_RULE: own rule" label "id:5418201"', NULL, 'block drop in log quick on em0 inet proto tcp'],
			'the label holds a label and the other side' => ['from any to <pfB_Threats_v4:3> label "USER_RULE: a label "b" from <pfB_Threats_v4>"', 'out'],
			'a rule on two interfaces' => ["from <pfB_Threats_v4:3> to any label \"USER_RULE\" ridentifier 5418201\n@7(0) block drop in log quick on em1 inet from <pfB_Threats_v4:3> to any label \"USER_RULE\"", 'in'],
			'an alias on both sides' => ['from <pfB_Threats_v4:3> to <pfB_Servers_v4:3> label "USER_RULE: auto rule"', NULL],
			// The rule list takes such a rule for one of pfBlockerNG's, by its label. This case only says that it has no side.
			'the alias only in the label' => ['from any to any label "USER_RULE: not <pfB_Threats_v4:3>"', NULL],
		];
	}

	#[DataProvider('ruleLines')]
	public function testTheRuleListHasTheSideOfTheAlias(string $match, ?string $side, string $before = 'block drop in log quick on em0 inet'): void
	{
		$rules = $this->filterlogRoots[] = sys_get_temp_dir() . '/pfb_filterlog_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($rules));
		file_put_contents("{$rules}/rules.txt", "@6(0) {$before} {$match} ridentifier " . self::TRACKER . "\n");
		putenv("PFB_FAKE_RULES={$rules}/rules.txt");
		$saved = $GLOBALS['pfb']['pfctl'];
		$GLOBALS['pfb']['pfctl'] = __DIR__ . '/fixtures/fake_pfctl.sh';
		// A tracker id that is not in the list yet warns once; the rule is still stored.
		set_error_handler(static fn (int $level, string $message): bool => str_contains($message, 'Undefined array key'));
		try {
			$rule = pfb_filterrules()[self::TRACKER] ?? [];
		} finally {
			restore_error_handler();
			$GLOBALS['pfb']['pfctl'] = $saved;
		}
		$this->assertSame('pfB_Threats_v4', $rule['name'] ?? '', 'fixture: the rule must be read');
		$this->assertSame($side, array_key_exists('dir', $rule) ? $rule['dir'] : 'not recorded', "side of the alias in: {$match}");
	}

	/** @param array<string, string> $rule */
	protected function ruleLine(array $rule): string
	{
		$family = str_ends_with($rule['alias'], '_v6') ? 'inet6' : 'inet';
		return "@1(0) {$rule['action']} drop in log quick on em0 {$family} {$rule['match']} label \"USER_RULE: auto rule\" ridentifier {$rule['tracker']}";
	}
}
