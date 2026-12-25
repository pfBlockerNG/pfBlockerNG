<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4301 -- the traffic simulator of the Diagnostics page (pfblockerng_simulator.inc): what it asks Core and the Outpost, and that
 * each answer becomes words. The answers have the form of docs/misc/core-api-protocol.md (SimulateTraffic, SimulateFirewall).
 */
#[CoversFunction('pfb_simulator_input')]
#[CoversFunction('pfb_simulate')]
#[CoversFunction('pfb_simulator_html')]
#[CoversFunction('pfb_simulator_report')]
#[CoversFunction('pfb_simulator_rules')]
final class PfbSimulatorTest extends TestCase
{
	private const DOCS = __DIR__ . '/../../docs/misc';
	private const FORM = ['sim_target' => 'ads.example', 'sim_client' => '192.0.2.8', 'sim_time' => '', 'sim_qtype' => 'A', 'sim_proto' => 'tcp',
		'sim_port' => '', 'sim_interface' => 'lan'];

	private mixed $savedConfig;

	/** @var list<array{string, array<string, mixed>}> what was asked */
	private array $asked = [];

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
	}

	/** Core's answer: the segments given, with those that always follow. */
	private static function answer(array $segments, array $diagnosis = [['layer' => '', 'code' => 'none']], array $solutions = []): array
	{
		return ['input' => ['kind' => 'domain', 'target' => 'ads.example', 'client' => '192.0.2.8', 'time' => 1797595200, 'qtype' => 'A',
			'transport' => 'UDP', 'resolveUpstream' => TRUE],
			'segments' => [...$segments, ['id' => 'firewall', 'status' => 'unknown', 'code' => 'platform']], 'diagnosis' => $diagnosis, 'solutions' => $solutions];
	}

	/** The step of the IP lists with these addresses, each `address => [status, code]`. */
	private static function lists(array $addresses, string $status = 'pass', string $code = 'no_match'): array
	{
		$details = [];
		foreach ($addresses as $address => [$is, $why]) {
			$details[] = ['address' => $address, 'sets' => [], 'country' => 'NL', 'asn' => '', 'unknown' => [], 'status' => $is, 'code' => $why];
		}
		return ['id' => 'ip_lists', 'status' => $status, 'code' => $code] + ($details === [] ? [] : ['details' => $details]);
	}

	/** The Outpost's answer with one step of the rules. */
	private static function firewall(int $verdict, array $step = []): array
	{
		$packet = ['FromFirewall' => FALSE, 'In' => 'igb1', 'Proto' => 6, 'Src' => ['Addr' => '192.0.2.8', 'Among' => NULL, 'Port' => ['First' => 0, 'Last' => 0]],
			'Dst' => ['Addr' => '198.51.100.7', 'Among' => NULL, 'Port' => ['First' => 443, 'Last' => 443]], 'ICMPType' => 0];
		return ['Verdict' => $verdict, 'Steps' => [$step + ['Point' => 0, 'Kind' => 0, 'Action' => $verdict === 1 ? 1 : 2, 'Rule' => 'filter/85', 'Why' => '',
			'Default' => FALSE, 'Reset' => FALSE, 'Also' => NULL, 'Sets' => NULL, 'Assumes' => NULL, 'Routes' => NULL, 'After' => $packet]], 'After' => $packet];
	}

	/** Simulates $form with Core answering $core, and the Outpost the next of $firewall for each address. */
	private function simulate(array $core, array $firewall = [], array $form = []): array
	{
		[$params, $traffic, $errors] = pfb_simulator_input($form + self::FORM, static fn (string $client): string => 'igb9', ['lan' => 'LAN']);
		$this->assertSame([], $errors, 'fixture: the form is right');
		$this->asked = [];
		return pfb_simulate($params, $traffic, function (string $method, array $params) use ($core, &$firewall): array {
			$this->asked[] = [$method, $params];
			$body = $method === 'SimulateTraffic' ? $core : array_shift($firewall);
			$this->assertNotNull($body, "fixture: no answer left for {$method}");
			return $body['reply'] ?? ['status' => 200, 'body' => $body, 'error' => NULL];
		}, static fn (): array => ['85' => 'Block <b>the</b> list']);
	}

	/** The step of $sim that is called $title. */
	private function step(array $sim, string $title): array
	{
		$steps = array_column($sim['steps'], NULL, 'title');
		$this->assertArrayHasKey($title, $steps, implode(', ', array_keys($steps)));
		return $steps[$title];
	}

	// ---- the form --------------------------------------------------------------------------------

	public function testOnlyTheTargetIsNeededAndTheRestHasADefault(): void
	{
		[$params, $traffic, $errors] = pfb_simulator_input(['sim_target' => ' ads.example '], static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertSame([[], ['target' => 'ads.example', 'qtype' => 'A']], [$errors, $params]);
		$this->assertSame(['proto' => 'tcp', 'port' => 443, 'interface' => ''], $traffic);
	}

	/** Each value of the form reaches Core and the firewall as they name it; the time is in the firewall's zone. */
	public function testTheFormBecomesParameters(): void
	{
		[$params, $traffic, $errors] = pfb_simulator_input(['sim_target' => 'a.example', 'sim_client' => '2001:db8::8', 'sim_time' => '2026-12-18T09:30',
			'sim_qtype' => 'AAAA', 'sim_proto' => 'udp', 'sim_port' => '853', 'sim_interface' => 'lan'], static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertSame([], $errors);
		$at = (new DateTimeImmutable('2026-12-18 09:30:00'))->getTimestamp();
		$this->assertSame(['target' => 'a.example', 'qtype' => 'AAAA', 'client' => '2001:db8::8', 'time' => $at], $params);
		$this->assertSame(['proto' => 'udp', 'port' => 853, 'interface' => get_real_interface('lan')], $traffic);
	}

	/** Without a port in the form, that of the URL counts, else that of its scheme. */
	#[DataProvider('ports')]
	public function testThePortIsThatOfTheUrl(string $target, string $port, int $want): void
	{
		$this->assertSame($want, pfb_simulator_input(['sim_target' => $target, 'sim_port' => $port], static fn (): bool => FALSE, [])[1]['port']);
	}

	public static function ports(): array
	{
		return [
			'a domain' => ['a.example', '', 443],
			'http' => ['http://a.example/x', '', 80],
			'HTTPS' => ['HTTPS://a.example/x', '', 443],
			'a port in the URL' => ['http://a.example:8080/x', '', 8080],
			'without a scheme' => ['a.example:8443/x', '', 8443],
			'an IPv6 URL' => ['https://[2001:db8::1]:8443/', '', 8443],
			'an IPv6 address has none' => ['2001:db8::1', '', 443],
			'the form comes first' => ['http://a.example:8080/x', '22', 22],
		];
	}

	#[DataProvider('mistakes')]
	public function testAWrongValueIsNamed(array $form, string $error): void
	{
		[, , $errors] = pfb_simulator_input($form + self::FORM, static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertCount(1, $errors, implode("\n", $errors));
		$this->assertStringContainsString($error, $errors[0]);
	}

	public static function mistakes(): array
	{
		return [
			'no target' => [['sim_target' => ' '], 'Target'],
			'an array' => [['sim_target' => ['a.example']], 'Target'],
			'a client that is no address' => [['sim_client' => 'laptop'], 'Client'],
			'a network' => [['sim_client' => '192.0.2.0/24'], 'Client'],
			'a time' => [['sim_time' => 'tomorrow'], 'Time'],
			'a time that is no date' => [['sim_time' => '2026-02-31T09:30'], 'Time'],
			'a type' => [['sim_qtype' => 'MX'], 'Query Type'],
			'a protocol' => [['sim_proto' => 'gre'], 'Protocol'],
			'a port' => [['sim_port' => '70000'], 'Port'],
			'an interface' => [['sim_interface' => 'opt9'], 'Interface'],
		];
	}

	// ---- what is asked ---------------------------------------------------------------------------

	/** GIVEN a name with two addresses WHEN it is simulated THEN Core is asked first, and then the firewall for each address, as from the client. */
	public function testTheFirewallIsAskedForEachAddress(): void
	{
		$core = self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match'], '198.51.100.8' => ['pass', 'no_match']])]);
		$sim = $this->simulate($core, [self::firewall(1), self::firewall(2)]);
		$this->assertSame(['SimulateTraffic', 'SimulateFirewall', 'SimulateFirewall'], array_column($this->asked, 0));
		$this->assertSame(['target' => 'ads.example', 'qtype' => 'A', 'client' => '192.0.2.8'], $this->asked[0][1]);
		$this->assertSame(['In' => get_real_interface('lan'), 'Proto' => 6, 'Src' => ['Addr' => '192.0.2.8'],
			'Dst' => ['Addr' => '198.51.100.7', 'Port' => ['First' => 443, 'Last' => 443]]], $this->asked[1][1]);
		$this->assertSame('198.51.100.8', $this->asked[2][1]['Dst']['Addr']);
		$this->assertSame(['pass', 'blocked'], [$this->step($sim, 'Firewall: 198.51.100.7')['status'], $this->step($sim, 'Firewall: 198.51.100.8')['status']]);
		$this->assertSame('alert', $sim['status'], 'only one address is blocked');
	}

	/** ICMP has a type and no port, of the family of the address. */
	#[DataProvider('pings')]
	public function testAPingHasATypeAndNoPort(string $client, string $address, int $proto, int $type): void
	{
		$this->simulate(self::answer([self::lists([$address => ['pass', 'no_match']])]), [self::firewall(1)], ['sim_proto' => 'icmp', 'sim_client' => $client]);
		$this->assertSame(['In' => get_real_interface('lan'), 'Proto' => $proto, 'Src' => ['Addr' => $client], 'Dst' => ['Addr' => $address], 'ICMPType' => $type],
		    $this->asked[1][1]);
	}

	public static function pings(): array
	{
		return ['IPv4' => ['192.0.2.8', '198.51.100.7', 1, 8], 'IPv6' => ['2001:db8::8', '2001:db8:1::7', 58, 128]];
	}

	/** Without an interface in the form it is the one the client is behind; the firewall itself has none. */
	public function testTheInterfaceIsTheClientsUnlessItIsTheFirewall(): void
	{
		$core = self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]);
		$this->simulate($core, [self::firewall(1)], ['sim_interface' => '']);
		$this->assertSame('igb9', $this->asked[1][1]['In']);
		$this->simulate($core, [self::firewall(1)], ['sim_interface' => 'self']);
		$this->assertTrue($this->asked[1][1]['FromFirewall']);
		$this->assertArrayNotHasKey('In', $this->asked[1][1]);
	}

	/** What cannot be asked says why, and is unknown, never passed. */
	#[DataProvider('unasked')]
	public function testAFirewallThatWasNotAskedIsUnknown(array $form, array $lists, string $title, string $status, string $text): void
	{
		$sim = $this->simulate(self::answer([$lists]), [], $form);
		$this->assertCount(1, $this->asked);
		$step = $this->step($sim, $title);
		$this->assertSame($status, $step['status']);
		$this->assertStringContainsString($text, $step['text']);
		$this->assertSame('unknown', $sim['status']);
	}

	public static function unasked(): array
	{
		$one = self::lists(['198.51.100.7' => ['pass', 'no_match']]);
		return [
			'no client' => [['sim_client' => ''], $one, 'Firewall', 'unknown', 'client'],
			'another family' => [['sim_client' => '2001:db8::8'], $one, 'Firewall: 198.51.100.7', 'unknown', 'IPv4'],
			'no address known' => [[], self::lists([], 'unknown', 'not_resolved'), 'Firewall', 'unknown', 'not known'],
			'a type without addresses' => [[], self::lists([], 'skipped', 'no_address'), 'Firewall', 'skipped', 'no address'],
		];
	}

	/** At most eight addresses are asked, and the page says so. */
	public function testManyAddressesAreCut(): void
	{
		$addresses = [];
		for ($i = 1; $i <= 10; $i++) {
			$addresses["198.51.100.{$i}"] = ['pass', 'no_match'];
		}
		$sim = $this->simulate(self::answer([self::lists($addresses)]), array_fill(0, 8, self::firewall(1)));
		$this->assertCount(9, $this->asked);
		$this->assertSame('unknown', $this->step($sim, 'Firewall: 2 more addresses')['status']);
		$this->assertSame('unknown', $sim['status']);
	}

	/** An Outpost that does not answer is asked once, not for each address. */
	public function testAFirewallThatDoesNotAnswerIsAskedOnce(): void
	{
		$down = ['reply' => ['status' => 0, 'body' => NULL, 'error' => 'the pfBlockerNG service did not answer: Timeout']];
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match'], '198.51.100.8' => ['pass', 'no_match']])]), [$down]);
		$this->assertCount(2, $this->asked);
		foreach (['198.51.100.7', '198.51.100.8'] as $address) {
			$this->assertStringContainsString('did not answer: Timeout', $this->step($sim, "Firewall: {$address}")['text']);
		}
		$this->assertSame('unknown', $sim['status']);
	}

	/** Core's refusal is its reason, and no result. */
	#[DataProvider('refusals')]
	public function testCoreThatDoesNotAnswerIsAnError(array $reply, string $error): void
	{
		$sim = $this->simulate(['reply' => $reply]);
		$this->assertSame(['error'], array_keys($sim));
		$this->assertStringContainsString($error, $sim['error']);
	}

	public static function refusals(): array
	{
		return [
			'down' => [['status' => 0, 'body' => NULL, 'error' => 'the pfBlockerNG service did not answer: Timeout'], 'did not answer: Timeout'],
			'the target' => [['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'no target',
				'fieldErrors' => [['field' => 'target', 'message' => 'must be a URL, a domain name, or an IPv4 or IPv6 address']]]], 'error' => NULL],
				'Target must be a URL, a domain name, or an IPv4 or IPv6 address'],
			'another error' => [['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'busy']], 'error' => NULL], 'unavailable: busy'],
		];
	}

	// ---- the verdict -----------------------------------------------------------------------------

	/** What the traffic comes to, by what DNS says and by the firewall's verdict (1 passed, 2 blocked, 3 rejected, 4 no route, 0 unknown). */
	#[DataProvider('verdicts')]
	public function testTheVerdict(array $diagnosis, array $lists, ?int $firewall, string $status, string $text): void
	{
		$sim = $this->simulate(self::answer([$lists], $diagnosis), $firewall === NULL ? [] : [self::firewall($firewall)], $firewall === NULL ? ['sim_client' => ''] : []);
		$this->assertSame($status, $sim['status'], $sim['verdict']);
		$this->assertStringContainsString($text, $sim['verdict']);
	}

	public static function verdicts(): array
	{
		$none = [['layer' => '', 'code' => 'none']];
		$dns = [['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => 'p.kids', 'rule' => 'ads.example']]];
		$ip = [['layer' => 'ip', 'code' => 'blocked']];
		$free = self::lists(['198.51.100.7' => ['pass', 'no_match']]);
		$held = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		return [
			'all pass' => [$none, $free, 1, 'pass', 'reaches'],
			'the firewall blocks' => [$none, $free, 2, 'blocked', 'firewall'],
			'the firewall rejects' => [$none, $free, 3, 'blocked', 'firewall'],
			'no route' => [$none, $free, 4, 'blocked', 'firewall'],
			'the firewall is not known' => [$none, $free, 0, 'unknown', 'not known'],
			'DNS blocks, and the firewall would not' => [$dns, $free, 1, 'blocked', 'DNS'],
			'a list holds it, and a rule blocks' => [$ip, $held, 2, 'blocked', 'firewall'],
			'a list holds it, and no rule blocks' => [$ip, $held, 1, 'pass', 'reaches'],
			'a list holds it, and the firewall was not asked' => [$ip, $held, NULL, 'unknown', 'not known'],
			'DNS is not known' => [[['layer' => 'dns', 'code' => 'unknown', 'params' => ['because' => 'clients']]], $free, 1, 'unknown', 'not known'],
		];
	}

	// ---- the words -------------------------------------------------------------------------------

	/** Every code that the contract lists has words of its own: a code shown bare is one that the page does not know. */
	#[DataProvider('documentedCodes')]
	public function testEachDocumentedCodeHasWords(string $kind, string $id, string $code): void
	{
		$params = ['policy' => 'p.kids', 'rule' => 'ads.example', 'name' => 'cdn.example', 'rcode' => 'SERVFAIL', 'because' => 'clients', 'by' => 'ddr', 'state' => 'off',
			'reason' => 'x', 'route' => 'unbound', 'domain' => 'ads.example', 'entry' => '.ads.example', 'feature' => 'noAaaa', 'client' => '192.0.2.8',
			'address' => '198.51.100.7', 'table' => 'pfB_A_v4', 'feed' => 'A_custom_v4'];
		$lists = self::lists(['198.51.100.7' => ['pass', 'no_match']]);
		$sim = match ($kind) {
			'segment' => $this->simulate(self::answer([['id' => $id, 'status' => 'alert', 'code' => $code, 'params' => $params], $lists]), [self::firewall(1)]),
			'address' => $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', $code]])]), [self::firewall(1)]),
			'finding' => $this->simulate(self::answer([$lists], [['layer' => $id, 'code' => $code, 'params' => $params]]), [self::firewall(1)]),
			'solution' => $this->simulate(self::answer([$lists], [['layer' => $id, 'code' => 'blocked', 'params' => $params]],
				[['layer' => $id, 'code' => $code, 'params' => $params, 'guardrails' => []]]), [self::firewall(1)]),
			'guardrail' => $this->simulate(self::answer([$lists], [['layer' => 'dns', 'code' => 'blocked', 'params' => $params]],
				[['layer' => 'dns', 'code' => 'allow_domain', 'params' => $params, 'guardrails' => [['code' => $code, 'policies' => ['p.kids']]]]]), [self::firewall(1)]),
		};
		$this->assertStringNotContainsString("({$code})", pfb_simulator_report($sim));
	}

	/** The codes of the contract's tables; a table that is not found fails the test. */
	public static function documentedCodes(): iterable
	{
		$codes = static function (string $file, string $row): array {
			$text = (string) file_get_contents(self::DOCS . "/{$file}");
			if (preg_match($row, $text, $m) !== 1) {
				throw new RuntimeException("{$file} has no {$row}");
			}
			// What stands in parentheses are parameters
			preg_match_all('/`([a-z_]+)`/', (string) preg_replace('/\([^()]*\)/', '', $m[1]), $found);
			return array_values(array_unique($found[1]));
		};
		$add = static function (string $kind, string $id, array $found, int $least): iterable {
			if (count($found) < $least) {
				throw new RuntimeException("{$kind} {$id}: only " . implode(', ', $found));
			}
			foreach ($found as $code) {
				yield "{$kind} {$id} {$code}" => [$kind, $id, $code];
			}
		};
		foreach (['access' => 5, 'own_answer' => 3, 'clients' => 7, 'layers' => 13, 'resolution' => 6, 'cname' => 7, 'answer' => 9] as $segment => $least) {
			// `cname` names the segment `layers` in prose
			yield from $add('segment', $segment, array_values(array_diff($codes('dns-trace.md', "/^\| `{$segment}` \| ([^|]*)\|/m"), ['layers'])), $least);
		}
		yield from $add('segment', 'ip_lists', ['blocked', 'some_blocked', 'firewall_decides', 'unknown', 'listed', 'no_match', 'no_address', 'not_resolved'], 8);
		yield from $add('address', 'ip_lists', ['blocked', 'firewall_decides', 'unknown', 'listed', 'no_match'], 5);
		$api = 'core-api-protocol.md';
		$section = '/### SimulateTraffic.*?\n\| Layer \| Codes \|\n\|---\|---\|\n';
		yield from $add('finding', 'dns', array_values(array_diff($codes($api, $section . '\| `dns` \| ([^\n]*)/s'), ['policy', 'rule', 'rcode'])), 9); // which it names in prose
		yield from $add('finding', 'ip', $codes($api, $section . '[^\n]*\n\| `ip` \| ([^\n]*)/s'), 5);
		$text = (string) file_get_contents(self::DOCS . "/{$api}");
		preg_match_all('/^\| `(dns|ip)` \| `([a-z_]+)` \(/m', $text, $solutions, PREG_SET_ORDER);
		foreach (['dns' => 5, 'ip' => 4] as $layer => $least) {
			yield from $add('solution', $layer, array_column(array_filter($solutions, static fn (array $s): bool => $s[1] === $layer), 2), $least);
		}
		preg_match('/^\| Guardrail \| Meaning \|\n\|---\|---\|\n((?:\|[^\n]*\n)+)/m', $text, $table);
		preg_match_all('/^\| `([a-z_]+)`/m', $table[1] ?? '', $guardrails);
		yield from $add('guardrail', '', $guardrails[1], 6);
	}

	/** Every reason why the firewall simulator cannot tell has words. */
	#[DataProvider('firewallReasons')]
	public function testEachReasonOfTheFirewallHasWords(string $why): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(0, ['Why' => $why])]);
		$this->assertStringNotContainsString("({$why})", pfb_simulator_report($sim));
		$this->assertStringContainsString('not known', $this->step($sim, 'Firewall: 198.51.100.7')['text']);
	}

	public static function firewallReasons(): iterable
	{
		$go = __DIR__ . '/../../go';
		preg_match_all('/^\tWhy\w+\s*= "(\w+)"/m', (string) file_get_contents("{$go}/fwsim/model.go"), $own);
		if (count($own[1]) < 11) {
			throw new RuntimeException('model.go has no reasons');
		}
		foreach ([...$own[1], 'tag', 'proxy', 'anchor', 'anchor_table', 'route_socket', 'route_interface', 'ipsec', 'ipsec_no_sa', 'ipsec_maybe', 'ipsec_unread'] as $why) {
			yield $why => [$why];
		}
	}

	/** A policy's own domains have one name for both the group and the feed: it is said once. */
	public function testAGroupThatIsItsOwnFeedIsNamedOnce(): void
	{
		$own = ['policy' => 'p.kids', 'action' => 'block', 'match' => ['entry' => 'ads.example', 'group' => 'DNSBL_Policy', 'feed' => 'DNSBL_Policy']];
		$this->assertStringEndsWith('list entry ads.example (DNSBL_Policy)', pfb_simulator_layer($own));
	}

	/** A code of a newer Core is shown as it is, so that nothing is hidden. */
	public function testAnUnknownCodeIsShownAsItIs(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'layers', 'status' => 'pass', 'code' => 'brand_new'], self::lists(['198.51.100.7' => ['pass', 'no_match']])]),
		    [self::firewall(1)]);
		$this->assertStringContainsString('(brand_new)', pfb_simulator_report($sim));
	}

	/**
	 * Scenario: two policies and Baseline
	 * GIVEN a client whose first policy has nothing to say of the name and whose second blocks it
	 * WHEN it is simulated
	 * THEN the page names the User, the groups, the policies that apply in order, why another does not, and what each layer did.
	 */
	public function testThePoliciesAndTheirLayersAreTold(): void
	{
		$sim = $this->simulate(self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['user' => 'Kim', 'groups' => ['g.kids'],
				'policies' => ['p.one', 'p.two', 'group-policy.dnsbl.baseline'], 'skipped' => [['policy' => 'p.night', 'why' => 'outside-schedule'],
				['policy' => 'p.gone', 'why' => 'missing', 'missing' => [['policy' => 'p.gone', 'kind' => 'missing-alias', 'name' => 'Laptops']]]]]],
			['id' => 'layers', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => 'p.two', 'rule' => 'ads.example'], 'details' => [
				['policy' => 'p.one'],
				['policy' => 'p.two', 'action' => 'block', 'rule' => 'ads.example', 'match' => ['entry' => '.ads.example', 'feed' => 'Ads_feed', 'group' => 'Ads'], 'blocked' => TRUE]]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)]);
		$this->assertSame(['User: Kim', 'User Groups: g.kids', 'Policies, in order: p.one, p.two, Baseline', 'Does not apply: p.night (outside its Schedule)',
			'Does not apply: p.gone (something it refers to is missing: Laptops)'], $this->step($sim, 'Client')['details']);
		$this->assertSame(['p.one: nothing matched; the next policy follows', 'p.two: blocked; list entry .ads.example (Ads, Ads_feed)'],
		    $this->step($sim, 'DNSBL and Group Policies')['details']);
		$this->assertStringContainsString('p.two', $this->step($sim, 'DNSBL and Group Policies')['text']);
	}

	/** The sets of an address: which holds it, by which feed and entry; and one that an unlock keeps it out of. */
	public function testTheSetsOfAnAddressAreTold(): void
	{
		$lists = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		$lists['details'][0]['sets'] = [
			['table' => 'pfB_Abuse_v4', 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress', 'ingress'], 'state' => 'held', 'entry' => '198.51.100.0/25',
				'feeds' => [['feed' => 'A1_v4', 'kind' => 'feed', 'entry' => '198.51.100.0/25']],
				'reputation' => ['network' => '198.51.100.0/24', 'feed' => 'A1_v4', 'entry' => '198.51.100.7']],
			['table' => 'pfB_Spam_v4', 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress'], 'state' => 'unlocked', 'entry' => '198.51.100.7', 'expires' => 1797595200, 'feeds' => []],
			['table' => 'crowdsec_v4', 'class' => 'crowdsec', 'state' => 'unknown', 'reason' => 'not_loaded', 'feeds' => []]];
		$details = $this->step($this->simulate(self::answer([$lists]), [self::firewall(2)]), 'IP lists')['details'];
		$this->assertSame('198.51.100.7 (NL): a list that pfBlockerNG blocks holds it', $details[0]);
		$this->assertSame('pfB_Abuse_v4 (deny): holds 198.51.100.0/25; from A1_v4 (198.51.100.0/25); blocked as a whole by Reputation: 198.51.100.0/24', $details[1]);
		$this->assertStringStartsWith('pfB_Spam_v4 (deny): temporarily unlocked until ', $details[2]);
		$this->assertSame('crowdsec_v4 (crowdsec): not known, as CrowdSec has not loaded its decisions', $details[3]);
	}

	/** The firewall's steps: the rule by its description, the set that it asked, the translation and the way out. */
	public function testTheFirewallsStepsAreTold(): void
	{
		$passed = self::firewall(1);
		$step = $passed['Steps'][0];
		$translated = $step['After'];
		$translated['Src'] = ['Addr' => '203.0.113.2', 'Among' => NULL, 'Port' => ['First' => 1024, 'Last' => 65535]];
		$passed['Steps'] = [
			['Kind' => 1, 'Action' => 0, 'Rule' => '', 'Default' => TRUE] + $step,
			['Sets' => [['Set' => 'pfB_Abuse_v4', 'Addr' => '198.51.100.7', 'Is' => 2, 'Entry' => '198.51.100.0/25', 'Why' => ''], ['Set' => 'bogons', 'Addr' => '198.51.100.7', 'Is' => 1, 'Entry' => '', 'Why' => '']]] + $step,
			['Point' => 1, 'Kind' => 2, 'Action' => 0, 'Rule' => 'route/0.0.0.0/0', 'Routes' => [['ID' => 'route/0.0.0.0/0', 'Kind' => 3, 'Out' => 'igb0', 'NextHop' => '203.0.113.1', 'Source' => '', 'Why' => '']]] + $step,
			['Point' => 5, 'Kind' => 1, 'Action' => 0, 'Rule' => 'nat/8', 'After' => $translated] + $step,
			['Point' => 5, 'Rule' => 'filter/90'] + $step];
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$this->assertSame(['In on igb1: passed by "Block <b>the</b> list"; pfB_Abuse_v4 holds 198.51.100.0/25',
			'Routing: out on igb0 by 203.0.113.1',
			'Out: translated by nat/8, to 203.0.113.2 → 198.51.100.7:443',
			'Out: passed by filter/90'], $this->step($sim, 'Firewall: 198.51.100.7')['details']);
	}

	/** The step says which rule blocks, by its description. */
	public function testTheRuleThatBlocksIsNamed(): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(2)]);
		$this->assertSame('Blocked by "Block <b>the</b> list".', $this->step($sim, 'Firewall: 198.51.100.7')['text']);
	}

	/** pf's rules are named by their description, in each form that pfSense labels them. */
	public function testTheRulesAreNamedByTheirDescription(): void
	{
		$this->assertSame([2 => 'Default deny rule IPv4', 7 => 'pfB_Test_v4', 8 => 'pfB_New_v4', 9 => 'x on y'], pfb_simulator_rules([
			'@2(0) scrub on em0 inet all label "a scrub rule" fragment reassemble',
			'@2(0) block drop in log inet all label "Default deny rule IPv4" label "id:1000000103" ridentifier 1000000103',
			'  [ Evaluations: 1         Packets: 1         Bytes: 1           States: 0     ]',
			'@7(0) block drop in log quick on vtnet0 inet from <pfB_Test_v4:1> to any label "USER_RULE: pfB_Test_v4" label "id:1770000001" ridentifier 1770000001',
			'@8(0) block drop out quick inet from any to <pfB_New_v4:1> label "id=1770000002" label "tags=a" label "descr=pfB_New_v4" ridentifier 1770000002',
			'@9 pass out quick on ovpns1 inet from any to any flags S/SA keep state label "x on y"',
			'@10(0) pass in quick inet from any to any label "id:1770000003" ridentifier 1770000003',
			'@11(0) pass in quick inet from any to any label "USER_RULE" ridentifier 1770000004']));
	}

	/** A solution links to the page that makes the change, and its guardrails stand beside it. */
	#[DataProvider('solutionLinks')]
	public function testASolutionLinksToItsPage(string $layer, string $code, array $params, string $link): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])], [['layer' => $layer, 'code' => 'blocked', 'params' => []]],
			[['layer' => $layer, 'code' => $code, 'params' => $params, 'guardrails' => [['code' => 'later_permit_no_effect', 'policies' => ['group-policy.dnsbl.baseline']]]]]), [self::firewall(1)]);
		$this->assertSame($link, $sim['solutions'][0]['url']);
		$html = pfb_simulator_html($sim);
		$this->assertStringContainsString('href="' . htmlspecialchars($link) . '"', $html);
		$this->assertStringContainsString('Baseline', $sim['solutions'][0]['guardrails'][0]);
		$this->assertStringContainsString(htmlspecialchars($sim['solutions'][0]['guardrails'][0]), $html);
	}

	public static function solutionLinks(): array
	{
		return [
			'a policy' => ['dns', 'allow_domain', ['policy' => 'p.a&b', 'domain' => 'ads.example'], '/pfblockerng/pfblockerng_group_policies.php?act=policy&id=p.a%26b'],
			'Baseline' => ['dns', 'allow_domain', ['policy' => 'group-policy.dnsbl.baseline', 'domain' => 'ads.example'], '/pfblockerng/pfblockerng_dnsbl.php'],
			'the SafeSearch of Baseline' => ['dns', 'turn_off', ['policy' => 'group-policy.dnsbl.baseline', 'feature' => 'safeSearch'], '/pfblockerng/pfblockerng_safesearch.php'],
			'the SafeSearch of a policy' => ['dns', 'turn_off', ['policy' => 'p.kids', 'feature' => 'safeSearch'], '/pfblockerng/pfblockerng_group_policies.php?act=policy&id=p.kids'],
			'a lock' => ['dns', 'end_lock', ['domain' => 'ads.example'], '/pfblockerng/pfblockerng_alerts.php'],
			'the Resolver ACL' => ['dns', 'allow_client', ['client' => '192.0.2.8'], '/services_unbound_acls.php'],
			'Suppression' => ['ip', 'suppress_address', ['address' => '198.51.100.7'], '/pfblockerng/pfblockerng_ip.php'],
			'a Custom List, IPv4' => ['ip', 'remove_custom_entry', ['table' => 'pfB_A_v4', 'feed' => 'A_custom_v4', 'entry' => '198.51.100.7', 'address' => '198.51.100.7'], '/pfblockerng/pfblockerng_category.php?type=ipv4'],
			'a Permit, IPv6' => ['ip', 'permit_address', ['address' => '2001:db8::1'], '/pfblockerng/pfblockerng_category.php?type=ipv6'],
			'CrowdSec' => ['ip', 'end_crowdsec_decision', ['table' => 'crowdsec_v4', 'entry' => '198.51.100.7', 'address' => '198.51.100.7'], '/pfblockerng/pfblockerng_crowdsec_status.php?lookup=198.51.100.7'],
		];
	}

	// ---- the page and the report -----------------------------------------------------------------

	/** Nothing of the answer is markup: names, feeds, entries and descriptions come from outside. */
	public function testThePageEscapesWhatItShows(): void
	{
		$x = '<img src=x onerror=1>';
		$lists = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		$lists['details'][0]['sets'] = [['table' => $x, 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress'], 'state' => 'held', 'entry' => $x, 'feeds' => [['feed' => $x, 'kind' => 'feed', 'entry' => $x]]]];
		$core = self::answer([['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['user' => $x, 'groups' => [$x], 'policies' => [$x]]],
			['id' => 'layers', 'status' => 'blocked', 'code' => $x, 'params' => ['policy' => $x, 'rule' => $x], 'details' => [['policy' => $x, 'action' => 'block', 'rule' => $x, 'match' => ['entry' => $x, 'feed' => $x, 'group' => $x]]]],
			$lists], [['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => $x, 'rule' => $x]]],
			[['layer' => 'dns', 'code' => 'allow_domain', 'params' => ['policy' => $x, 'domain' => $x], 'guardrails' => [['code' => 'later_permit_no_effect', 'policies' => [$x]]]]]);
		$core['input']['target'] = $x;
		$html = pfb_simulator_html($this->simulate($core, [self::firewall(2, ['Rule' => $x])]));
		$this->assertStringNotContainsString('<img', $html);
		$this->assertStringNotContainsString('<b>the', $html);
		$this->assertStringContainsString('&lt;img src=x onerror=1&gt;', $html);
	}

	/** Each step is an item of an ordered list with its status in words, and the report has the same steps, numbered. */
	public function testTheReportHasTheStepsOfThePage(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'access', 'status' => 'pass', 'code' => 'allowed'], self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(2)]);
		$html = pfb_simulator_html($sim);
		$report = pfb_simulator_report($sim);
		$this->assertSame(3, substr_count($html, '<li class="pfb-sim-step"'));
		foreach (['Resolver Access Lists', 'IP lists', 'Firewall: 198.51.100.7'] as $i => $title) {
			$step = $this->step($sim, $title);
			$this->assertStringContainsString(($i + 1) . ". {$title} [" . ['Passed', 'Passed', 'Blocked'][$i] . "]: {$step['text']}", $report);
			$this->assertStringContainsString(htmlspecialchars($step['text']), $html);
		}
		$this->assertStringContainsString($sim['verdict'], $report);
		$this->assertStringContainsString('Target: ads.example', $report);
		$this->assertStringContainsString('Client: 192.0.2.8', $report);
	}

	/** Without a client the page says whose answer it is. */
	public function testWithoutAClientItIsBaselinesAnswer(): void
	{
		$core = self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]);
		unset($core['input']['client']);
		$sim = $this->simulate($core, [], ['sim_client' => '']);
		$this->assertStringContainsString('Baseline alone', pfb_simulator_report($sim));
	}
}
