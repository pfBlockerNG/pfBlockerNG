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
#[CoversFunction('pfb_simulator_behind')]
#[CoversFunction('pfb_simulate')]
#[CoversFunction('pfb_simulator_html')]
#[CoversFunction('pfb_simulator_report')]
#[CoversFunction('pfb_simulator_rules')]
#[CoversFunction('pfb_simulator_link')]
#[CoversFunction('pfb_simulator_prefill')]
final class PfbSimulatorTest extends TestCase
{
	private const DOCS = __DIR__ . '/../../docs/misc';
	private const FORM = ['sim_target' => 'ads.example', 'sim_client' => '192.0.2.8', 'sim_time' => '', 'sim_qtype' => 'A', 'sim_proto' => 'tcp',
		'sim_port' => '', 'sim_interface' => 'lan'];

	/** The codes that need no line: the status and the rows say it, and the verdict says why. */
	private const SILENT = ['access' => ['allowed'], 'layers' => ['block'], 'resolution' => ['answered'], 'cname' => ['block'], 'answer' => ['answered', 'blocked'],
		'ip_lists' => ['blocked', 'some_blocked', 'firewall_decides', 'unknown']];

	private mixed $savedConfig;

	/** @var list<array{string, array<string, mixed>}> what was asked */
	private array $asked = [];

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		self::layers(['Ads']);
	}

	/** Stores that Baseline leaves out the DNSBL groups $names: with any, there are layers (pfb_policy_layers()). */
	private static function layers(array $names): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies', base64_encode((string) json_encode(
			['users' => [], 'userGroups' => [], 'policies' => [], 'policyOnlyGroups' => array_map(static fn(string $n): array => ['group' => $n], $names)])));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		unset($GLOBALS['pfb_test_real_interface'], $GLOBALS['pfb_test_real_interface_inet6'], $GLOBALS['pfb_test_route_interface'], $GLOBALS['pfb_test_ipsec_spd'],
		    $GLOBALS['pfb_test_configured_subnets']);
	}

	/** Core's answer: the segments given, with those that always follow. */
	private static function answer(array $segments, array $diagnosis = [['layer' => '', 'code' => 'none']]): array
	{
		return ['input' => ['kind' => 'domain', 'target' => 'ads.example', 'client' => '192.0.2.8', 'time' => 1797595200, 'qtype' => 'A',
			'transport' => 'UDP', 'resolveUpstream' => TRUE],
			'segments' => [...$segments, ['id' => 'firewall', 'status' => 'unknown', 'code' => 'platform']], 'diagnosis' => $diagnosis];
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
	private function simulate(array $core, array $firewall = [], array $form = [], string $behind = 'igb9'): array
	{
		[$params, $traffic, $errors] = pfb_simulator_input($form + self::FORM, static fn (string $client): string => $behind, ['lan' => 'LAN']);
		$this->assertSame([], $errors, 'fixture: the form is right');
		$this->asked = [];
		return pfb_simulate($params, $traffic, function (string $method, array $params) use ($core, &$firewall): array {
			$this->asked[] = [$method, $params];
			$body = $method === 'SimulateTraffic' ? $core : array_shift($firewall);
			$this->assertNotNull($body, "fixture: no answer left for {$method}");
			return $body['reply'] ?? ['status' => 200, 'body' => $body, 'error' => NULL];
		}, static fn (): array => ['85' => 'Block <b>the</b> list'], static fn (): array => []);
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
		$this->assertSame(['proto' => 'tcp', 'port' => 443, 'interface' => '', 'key' => '', 'name' => '', 'from' => ''], $traffic);
	}

	/** Each value of the form reaches Core and the firewall as they name it; the time is in the firewall's zone. */
	public function testTheFormBecomesParameters(): void
	{
		[$params, $traffic, $errors] = pfb_simulator_input(['sim_target' => 'a.example', 'sim_client' => '2001:db8::8', 'sim_time' => '2026-12-18T09:30',
			'sim_qtype' => 'AAAA', 'sim_proto' => 'udp', 'sim_port' => '853', 'sim_interface' => 'lan'], static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertSame([], $errors);
		$at = (new DateTimeImmutable('2026-12-18 09:30:00'))->getTimestamp();
		$this->assertSame(['target' => 'a.example', 'qtype' => 'AAAA', 'client' => '2001:db8::8', 'time' => $at], $params);
		$this->assertSame(['proto' => 'udp', 'port' => 853, 'interface' => get_real_interface('lan'), 'key' => 'lan', 'name' => 'LAN', 'from' => 'in on LAN'], $traffic);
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
			'HTTPS' => ['https://a.example/x', '', 443],
			'a scheme in capitals' => ['HTTP://a.example/x', '', 80],
			'a name and a password' => ['http://u:p@a.example:8080/x', '', 8080],
			'a port in the URL' => ['http://a.example:8080/x', '', 8080],
			'another scheme' => ['ftp://a.example:21/x', '', 21],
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
			'a zone, after which pfSense takes any text' => [['sim_client' => 'fe80::1%;id>x'], 'Client'],
			'a time' => [['sim_time' => 'tomorrow'], 'Time'],
			'a time that is no date' => [['sim_time' => '2026-02-31T09:30'], 'Time'],
			'a type' => [['sim_qtype' => 'MX'], 'Query Type'],
			'a protocol' => [['sim_proto' => 'gre'], 'Protocol'],
			'a port' => [['sim_port' => '70000'], 'Port'],
			'a service' => [['sim_port' => 'https'], 'Port'],
			'an interface' => [['sim_interface' => 'opt9'], 'Interface'],
			'the firewall, which Automatic finds' => [['sim_interface' => 'self'], 'Interface'],
		];
	}

	/** A ping has no port, so what the form holds there does not matter; and an IPv4 address in its IPv6 form is that address. */
	public function testWhatDoesNotMatterIsNoMistake(): void
	{
		[$params, , $errors] = pfb_simulator_input(['sim_proto' => 'icmp', 'sim_port' => '70000', 'sim_client' => '::FFFF:192.0.2.8'] + self::FORM,
		    static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertSame([[], '192.0.2.8'], [$errors, $params['client']]);
		$this->assertSame(inet_pton('::ffff:1234'), inet_pton(pfb_simulator_input(['sim_client' => '::ffff:1234'] + self::FORM, static fn (): bool => FALSE, ['lan' => 'LAN'])[0]['client']));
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

	/** Without an interface in the form it is the one the client is behind, and the result names it; the firewall's own address has none. */
	#[DataProvider('origins')]
	public function testAutomaticFindsWhereTheConnectionComesFrom(string $behind, array $want, string $said): void
	{
		$core = self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]);
		$sim = $this->simulate($core, [self::firewall(1)], ['sim_interface' => ''], $behind);
		$this->assertSame($want, array_intersect_key($this->asked[1][1], ['In' => 1, 'FromFirewall' => 1]));
		$this->assertContains("Connection: TCP 443, {$said}", $sim['input']);
	}

	public static function origins(): array
	{
		return [
			'an interface of the form' => [get_real_interface('lan'), ['In' => get_real_interface('lan')], 'in on LAN'],
			'another one' => ['igb9', ['In' => 'igb9'], 'in on igb9'],
			'the firewall' => ['self', ['FromFirewall' => TRUE], 'from this firewall'],
		];
	}

	/** The firewall's loopback addresses are its own; another client that is routed there is not. */
	public function testALoopbackClientIsTheFirewall(): void
	{
		$interface = static fn (string $client): string => pfb_simulator_input(['sim_client' => $client, 'sim_interface' => ''] + self::FORM,
		    static fn (): string => 'lo0', ['lan' => 'LAN'])[1]['interface'];
		$this->assertSame(['self', 'self', '', ''], array_map($interface, ['127.0.0.1', '::1', '192.0.2.8', '::127.0.0.1']));
		$this->assertSame('self', $interface('0:0:0:0:0:0:0:1'));
	}

	/** pfSense puts the address into a shell command as it is, so nothing but an address may get there. */
	public function testOnlyAnAddressReachesTheRouteLookup(): void
	{
		$asked = [];
		$behind = static function (string $client) use (&$asked): string {
			$asked[] = $client;
			return 'igb9';
		};
		foreach (['fe80::1%;id>x', 'fe80::1%em0', '192.0.2.8;id', '::1 $(id)', '2001:DB8:0::8', '::ffff:c000:208'] as $client) {
			pfb_simulator_input(['sim_client' => $client, 'sim_interface' => ''] + self::FORM, $behind, ['lan' => 'LAN']);
		}
		$this->assertSame(['2001:db8::8', '192.0.2.8'], $asked);
	}

	/** An interface can have another device for IPv6, as with 6rd. */
	public function testAnIpv6ClientComesInOnTheDeviceForIpv6(): void
	{
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'igb0'];
		$GLOBALS['pfb_test_real_interface_inet6'] = ['wan' => 'wan_stf'];
		foreach (['192.0.2.8' => 'igb0', '2001:db8::8' => 'wan_stf'] as $client => $device) {
			foreach (['wan', ''] as $chosen) {
				$traffic = pfb_simulator_input(['sim_client' => $client, 'sim_interface' => $chosen] + self::FORM, static fn (): string => $device, ['wan' => 'WAN'])[1];
				$this->assertSame([$device, 'in on WAN'], [$traffic['interface'], $traffic['from']]);
			}
		}
	}

	/** A client behind an IPsec policy has no route of its own: only the default one, or none. */
	#[DataProvider('clients')]
	public function testTheInterfaceThatAClientIsBehind(string $client, string|false $route, array $policy, string $want): void
	{
		$GLOBALS['pfb_test_configured_subnets'] = ['192.0.2.1/24', '10.9.0.129/25'];
		$GLOBALS['pfb_test_route_interface'] = $route;
		$GLOBALS['pfb_test_ipsec_spd'] = [$policy + ['srcid' => '10.9.0.0/24', 'dir' => 'in']];
		$this->assertSame($want, pfb_simulator_behind($client));
	}

	public static function clients(): array
	{
		return [
			'the firewall' => ['192.0.2.1', 'igb1', [], 'self'],
			'a local one' => ['192.0.2.8', 'igb1', [], 'igb1'],
			'a tunnel' => ['10.9.0.5', 'igb0', [], 'enc0'],
			'a tunnel without a default route' => ['10.9.0.5', FALSE, [], 'enc0'],
			'a mobile client' => ['10.9.0.5', 'igb0', ['srcid' => '10.9.0.5'], 'enc0'],
			'another mobile client' => ['10.9.0.6', 'igb0', ['srcid' => '10.9.0.5'], 'igb0'],
			'a mobile client, IPv6' => ['2001:db8::5', 'igb0', ['srcid' => '2001:db8::5'], 'enc0'],
			'another mobile client, IPv6' => ['2001:db8::6', 'igb0', ['srcid' => '2001:db8::5'], 'igb0'],
			'not in the tunnel' => ['10.8.0.5', 'igb0', [], 'igb0'],
			'the other direction' => ['10.9.0.5', 'igb0', ['dir' => 'out'], 'igb0'],
			'a routed tunnel, whose policy holds everything' => ['10.8.0.5', 'igb0', ['srcid' => '0.0.0.0/0'], 'igb0'],
			'a routed tunnel, IPv6' => ['2001:db8::5', 'igb0', ['srcid' => '::/0'], 'igb0'],
			'a local network inside the tunnel\'s' => ['10.9.0.200', 'igb1', [], 'igb1'],
			'a static route for the tunnel, by the LAN' => ['10.9.0.5', 'igb1', [], 'enc0'],
			'behind another router' => ['10.8.0.5', 'igb1', [], 'igb1'],
			'no route' => ['10.8.0.5', FALSE, [], ''],
		];
	}

	/** Each protocol has its number. */
	public function testUdpIsAskedAsUdp(): void
	{
		$this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)], ['sim_proto' => 'udp', 'sim_port' => '53']);
		$this->assertSame([17, ['First' => 53, 'Last' => 53]], [$this->asked[1][1]['Proto'], $this->asked[1][1]['Dst']['Port']]);
	}

	/** What cannot be asked says why, and is unknown, never passed. */
	#[DataProvider('unasked')]
	public function testAFirewallThatWasNotAskedIsUnknown(array $form, array $lists, string $title, string $status, string $text, string $behind = 'igb9'): void
	{
		$sim = $this->simulate(self::answer([$lists]), [], $form, $behind);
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
			'a client that is routed to the loopback' => [['sim_interface' => ''], $one, 'Firewall', 'unknown', 'client\'s interface was not found', 'lo0'],
			'no client' => [['sim_client' => ''], $one, 'Firewall', 'unknown', 'No client address was given'],
			'another family' => [['sim_client' => '2001:db8::8'], $one, 'Firewall: 198.51.100.7', 'unknown', 'The client\'s IPv4 address is needed and was not given.'],
			'no address known' => [[], self::lists([], 'unknown', 'not_resolved'), 'Firewall', 'unknown', 'unknown'],
			'a type without addresses' => [[], self::lists([], 'skipped', 'no_address'), 'Firewall', 'skipped', 'No address'],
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
		$this->assertSame('unknown', $this->step($sim, 'Firewall: more addresses (2)')['status']);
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
			'the client' => [['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'no client',
				'fieldErrors' => [['field' => 'client', 'message' => 'must be an address']]]], 'error' => NULL], 'Client must be an address'],
			'another error' => [['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'busy']], 'error' => NULL], 'unavailable: busy'],
		];
	}

	// ---- a connection that comes in, and the links of Reports ------------------------------------

	/** The lists look at the remote client, and the firewall is asked for the connection to the target. */
	public function testAConnectionThatComesIn(): void
	{
		$core = self::answer([self::lists(['203.0.113.50' => ['blocked', 'blocked']], 'blocked', 'blocked')], [['layer' => 'ip', 'code' => 'blocked']]);
		$core['input'] = ['kind' => 'address', 'target' => '192.0.2.8', 'client' => '203.0.113.50', 'direction' => 'ingress'] + $core['input'];
		$sim = $this->simulate($core, [self::firewall(2)], ['sim_direction' => 'in', 'sim_target' => '192.0.2.8', 'sim_client' => '203.0.113.50', 'sim_port' => '22']);
		$this->assertSame('ingress', $this->asked[0][1]['direction']);
		$this->assertCount(2, $this->asked);
		$this->assertSame([['Addr' => '203.0.113.50'], ['Addr' => '192.0.2.8', 'Port' => ['First' => 22, 'Last' => 22]]], [$this->asked[1][1]['Src'], $this->asked[1][1]['Dst']]);
		$this->assertSame('blocked', $this->step($sim, 'Firewall')['status']);
		$this->assertSame([[['Address' => '203.0.113.50', 'Country' => 'NL']]], $this->step($sim, 'IP Lists')['tables'], 'not the target, whose lists nobody looked at');
		$this->assertContains('Direction: Incoming', $sim['input']);
	}

	public function testADirectionOfItsOwnIsRefused(): void
	{
		$input = static fn (string $direction): array => pfb_simulator_input(['sim_direction' => $direction] + self::FORM, static fn (): bool => FALSE, ['lan' => 'LAN']);
		$this->assertSame(['Direction: choose one from the list.'], $input('up')[2]);
		$this->assertSame([], $input('out')[2]);
		$this->assertArrayNotHasKey('direction', $input('out')[0], 'outgoing is what Core takes without one');
	}

	/** What a link of Reports carries is in the form again; nothing else gets there. */
	#[DataProvider('links')]
	public function testALinkFillsInTheForm(array $row, ?array $want, string $targetBehind = 'igb1'): void
	{
		$link = pfb_simulator_link(...$row);
		if ($want === NULL) {
			$this->assertSame('', $link);
			return;
		}
		$this->assertSame(1, preg_match('~^<a class="[^"]*" title="[^"]+" target="_blank" rel="noopener noreferrer" href="/pfblockerng/pfblockerng_diagnostics\.php\?([^"]+)"></a>$~', $link, $m), $link);
		parse_str(html_entity_decode($m[1]), $query);
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'igb0', 'lan' => 'igb1'];
		$GLOBALS['pfb_test_real_interface_inet6'] = ['wan' => 'wan_stf'];
		$this->assertSame($want, pfb_simulator_prefill($query, static fn (string $address): string => $targetBehind, ['wan' => 'WAN', 'lan' => 'LAN']));
	}

	public static function links(): array
	{
		$ip = ['sim_target' => '192.0.2.8', 'sim_client' => '203.0.113.50'];
		return [
			'a name' => [['a.example', '192.0.2.8', ['qtype' => 'AAAA']], ['sim_target' => 'a.example', 'sim_client' => '192.0.2.8', 'sim_qtype' => 'AAAA']],
			'a name asked for a service, which has no address itself' => [['_ldap._tcp.example', '192.0.2.8', ['qtype' => 'SRV']], NULL],
			'an address looked up' => [['8.2.0.192.in-addr.arpa', '192.0.2.8', ['qtype' => 'PTR']], NULL],
			'the time it was asked, to the minute' => [['a.example', '192.0.2.8', ['qtype' => 'A', 'time' => '2026-12-27 14:37:40']],
				['sim_target' => 'a.example', 'sim_client' => '192.0.2.8', 'sim_qtype' => 'A', 'sim_time' => '2026-12-27T14:37']],
			'a time with more behind it' => [['a.example', '192.0.2.8', ['qtype' => 'A', 'time' => '2026-12-27 14:37:40x']],
				['sim_target' => 'a.example', 'sim_client' => '192.0.2.8', 'sim_qtype' => 'A']],
			'a time that is none' => [['a.example', '192.0.2.8', ['qtype' => 'A', 'time' => 'Dec 27 14:37:40']],
				['sim_target' => 'a.example', 'sim_client' => '192.0.2.8', 'sim_qtype' => 'A']],
			'an old row without a type' => [['a.example', '192.0.2.8', ['qtype' => '']], ['sim_target' => 'a.example', 'sim_client' => '192.0.2.8']],
			'a type that the form does not have' => [['a.example', '192.0.2.8', ['qtype' => 'HTTPS']], ['sim_target' => 'a.example', 'sim_client' => '192.0.2.8']],
			'a hostile name' => [['a"><b>&sim_client=x.example', '192.0.2.8', ['qtype' => 'A']], NULL],
			'a name that would be read as the URL of another' => [['allowed.example/x.a.example', '192.0.2.8', ['qtype' => 'A']], NULL],
			'a name that would be read as one with a port' => [['allowed.example:80', '192.0.2.8', ['qtype' => 'A']], NULL],
			'a name that would be read as an address' => [['198.51.100.7', '192.0.2.8', ['qtype' => 'A']], NULL],
			'a name that the log escaped' => [['a.example\\038b.example', '192.0.2.8', ['qtype' => 'A']], NULL],
			'a TCP connection that came in' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-S', 'port' => '22', 'interface' => 'igb0']],
				$ip + ['sim_direction' => 'in', 'sim_proto' => 'tcp', 'sim_port' => '22', 'sim_interface' => 'wan']],
			'on an interface that is gone' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'UDP', 'port' => '53', 'interface' => 'igb7']],
				$ip + ['sim_direction' => 'in', 'sim_proto' => 'udp', 'sim_port' => '53']],
			'one that went out' => [['203.0.113.50', '192.0.2.8', ['direction' => 'out', 'proto' => 'TCP-', 'port' => '443', 'interface' => 'igb1']],
				['sim_target' => '203.0.113.50', 'sim_client' => '192.0.2.8', 'sim_direction' => 'out', 'sim_proto' => 'tcp', 'sim_port' => '443', 'sim_interface' => 'lan'], 'igb0'],
			'one that a rule stopped where it leaves' => [['203.0.113.50', '192.0.2.8', ['direction' => 'out', 'proto' => 'TCP-', 'port' => '443', 'interface' => 'igb0']],
				['sim_target' => '203.0.113.50', 'sim_client' => '192.0.2.8', 'sim_direction' => 'out', 'sim_proto' => 'tcp', 'sim_port' => '443'], 'igb0'],
			'IPv6 on the device of a 6rd' => [['2001:db8::8', '2001:db8:1::5', ['direction' => 'in', 'proto' => 'TCP-', 'port' => '22', 'interface' => 'wan_stf']],
				['sim_target' => '2001:db8::8', 'sim_client' => '2001:db8:1::5', 'sim_direction' => 'in', 'sim_proto' => 'tcp', 'sim_port' => '22', 'sim_interface' => 'wan']],
			'a ping has no port' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'ICMP', 'port' => '77', 'interface' => '', 'detail' => 'request']],
				$ip + ['sim_direction' => 'in', 'sim_proto' => 'icmp']],
			'an IPv6 ping' => [['2001:db8::8', '2001:db8::5', ['direction' => 'out', 'proto' => 'ICMPV6', 'port' => '']],
				['sim_target' => '2001:db8::8', 'sim_client' => '2001:db8::5', 'sim_direction' => 'out', 'sim_proto' => 'icmp']],
			'the answer to a ping' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'ICMP', 'port' => '77', 'detail' => 'reply']], NULL],
			'the answer to a connection' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-SA', 'port' => '51234']], NULL],
			'a refused connection' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-RA', 'port' => '51234']], NULL],
			'a packet of a connection that is gone' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-PA', 'port' => '22']], NULL],
			'the end of a connection' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-F', 'port' => '22']], NULL],
			'port 0, which the form does not take' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'UDP', 'port' => '0']], NULL],
			'a connection with ECN' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'TCP-SEW', 'port' => '22']],
				$ip + ['sim_direction' => 'in', 'sim_proto' => 'tcp', 'sim_port' => '22']],
			'a later fragment, whose port is not known' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'UDP', 'port' => '']], NULL],
			'a protocol that is not simulated' => [['192.0.2.8', '203.0.113.50', ['direction' => 'in', 'proto' => 'GRE', 'port' => '']], NULL],
		];
	}

	/** Each row of Reports and Unified has the link, with who connects as the client, whichever end the list holds. */
	#[DataProvider('rows')]
	public function testEachRowOfReportsHasTheLink(string $function, array $row, ?string $query): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
		$saved = $GLOBALS;
		try {
			foreach (['Reports' => [], 'Unified' => ['+']] as $mode => $mark) {
				$GLOBALS['pfb'] = ['filterlogentries' => FALSE, 'asn_reporting' => 'disabled', 'supp' => ''] + array_fill_keys(['unidnsbl', 'unidnsbl2', 'uniupstream', 'uniupstream2', 'unireply', 'unireply2',
					'uniblock', 'uniblock2', 'unipermit', 'unipermit2', 'unimatch', 'unimatch2'], 'none');
				$GLOBALS['clists'] = ['dnsbl' => ['options' => []], 'dnsblwhitelist' => ['data' => []], 'ipwhitelist4' => [], 'ipwhitelist6' => []];
				foreach (['local_hosts', 'dnsbl_int', 'filterfieldsarray', 'dnsbl_unlock', 'ip_unlock', 'continents'] as $name) {
					$GLOBALS[$name] = [];
				}
				$GLOBALS['dup'] = $GLOBALS['counter'] = array_fill_keys(['DNSBL', 'DNS', 'Block', 'Permit', 'Match', 'Unified'], 0);
				$GLOBALS['pfbentries'] = 1000;
				$GLOBALS['skipcount'] = 0;
				$GLOBALS['ipfilterlimit'] = $GLOBALS['dnsblfilterlimit'] = $GLOBALS['dnsfilterlimit'] = FALSE;
				ob_start();
				if ($function === 'convert_ip_log') {
					convert_ip_log($mode, [...$row, ...$mark], '', ['block' => 'Block', 'pass' => 'Permit', 'match' => 'Match'][$row[4]]);
				} else {
					$function($mode, $row);
				}
				$html = (string) ob_get_clean();
				$this->assertStringContainsString('<tr', $html);
				preg_match_all('~href="/pfblockerng/pfblockerng_diagnostics\.php\?([^"]+)"~', $html, $found);
				$this->assertSame($query === NULL ? [] : [$query], array_map('html_entity_decode', $found[1]), $mode);
			}
		} finally {
			foreach (array_diff_key($GLOBALS, $saved) as $name => $_) {
				unset($GLOBALS[$name]);
			}
			foreach ($saved as $name => $value) {
				$GLOBALS[$name] = $value;
			}
		}
	}

	public static function rows(): array
	{
		// CrowdSec's table: a row that is shown as it was logged, so Core is not asked
		$ip = static fn (string $action, string $dir): array => ['2026-11-21 10:00:00', '177400401', 'igb0', 'WAN', $action, 4, '6', 'TCP-S', '203.0.113.50', '192.0.2.8',
			'51234', '22', $dir, 'Unk', 'crowdsec_v4', 'Unknown', 'CrowdSec', 'Unknown', 'Unknown', 'Unknown', '', ''];
		$in = 'sim_target=192.0.2.8&sim_client=203.0.113.50&sim_direction=in&sim_proto=tcp&sim_port=22&sim_interface=igb0&sim_time=2026-11-21T10%3A00';
		$dnsbl = ['DNSBL-python', '2026-01-01 00:00:00', 'www.a.example', '192.0.2.8', 'Python', 'DNSBL_TLD', 'Group', 'a.example', 'Feed', '0', 'AAAA'];
		$reply = static fn (string $type, string $name): array => ['DNS-reply', '2026-01-01 00:00:00', 'reply', $type, 'A', '60', $name, '192.0.2.8', '198.51.100.7', 'US'];
		return [
			'a block of what came in' => ['convert_ip_log', $ip('block', 'in'), $in],
			'a permit' => ['convert_ip_log', $ip('pass', 'in'), $in],
			'a match' => ['convert_ip_log', $ip('match', 'in'), $in],
			'a block of what went out' => ['convert_ip_log', $ip('block', 'out'), 'sim_target=192.0.2.8&sim_client=203.0.113.50&sim_direction=out&sim_proto=tcp&sim_port=22&sim_interface=igb0&sim_time=2026-11-21T10%3A00'],
			'the answer to a ping' => ['convert_ip_log', array_replace($ip('block', 'in'), [7 => 'ICMP', 10 => 'reply', 11 => '77']), NULL],
			'DNSBL: the name asked, not the one listed' => ['convert_dnsbl_log', $dnsbl, 'sim_target=www.a.example&sim_client=192.0.2.8&sim_qtype=AAAA&sim_time=2026-01-01T00%3A00'],
			'an upstream block' => ['convert_dnsbl_log', array_replace($dnsbl, [5 => 'Upstream_Block', 10 => 'A']), 'sim_target=www.a.example&sim_client=192.0.2.8&sim_qtype=A&sim_time=2026-01-01T00%3A00'],
			'a DNS reply' => ['convert_dns_reply_log', $reply('A', 'a.example'), 'sim_target=a.example&sim_client=192.0.2.8&sim_qtype=A&sim_time=2026-01-01T00%3A00'],
			'an address looked up' => ['convert_dns_reply_log', $reply('PTR', '7.100.51.198.in-addr.arpa'), NULL],
			'a control command' => ['convert_dns_reply_log', $reply('TXT', 'python_control.disable'), NULL],
		];
	}

	/** The address bar can hold anything: no list, no other field, and nothing but an address reaches the route lookup. */
	public function testOnlyTheFieldsOfTheFormAreFilledIn(): void
	{
		$asked = [];
		$behind = static function (string $address) use (&$asked): string {
			$asked[] = $address;
			return 'igb9';
		};
		$this->assertSame(['sim_target' => 'a.example'], pfb_simulator_prefill(['sim_target' => 'a.example', 'sim_client' => ['x'], 'sim_interface' => 'lan; id', 'export' => '1', 'simulate' => '1'], $behind, ['lan' => 'LAN']));
		$this->assertSame([], pfb_simulator_prefill([], $behind, ['lan' => 'LAN']));
		foreach (['fe80::1%;id>x', '192.0.2.8;id', '192.0.2.9'] as $target) {
			pfb_simulator_prefill(['sim_target' => $target, 'sim_interface' => 'lan'], $behind, ['lan' => 'LAN']);
		}
		$this->assertSame(['192.0.2.9'], $asked);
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

	/** A list can hold the address of a connection that no rule stops: the result says so. */
	public function testAListWithoutARuleStopsNothing(): void
	{
		$held = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		$core = self::answer([$held], [['layer' => 'ip', 'code' => 'blocked']]);
		$held = 'Blocked by a pfBlockerNG IP list.';
		$some = $this->simulate(self::answer($core['segments'], [['layer' => 'ip', 'code' => 'some_blocked']]), [self::firewall(1)]);
		$this->assertContains('No firewall rule stops this connection because of a list.', $some['findings']);
		foreach ([1 => "{$held}|No firewall rule stops this connection because of a list.", 2 => $held] as $verdict => $want) {
			$this->assertSame($want, implode('|', $this->simulate($core, [self::firewall($verdict)])['findings']));
		}
	}

	/** An address type that is missing says nothing of the other: the client can still connect over that. */
	#[DataProvider('missingTypes')]
	public function testAMissingTypeIsNotAMissingTarget(string $qtype, string $code, string $status, string $verdict, string $rcode = 'NOERROR'): void
	{
		$core = self::answer([['id' => 'answer', 'status' => 'pass', 'code' => 'nodata', 'details' => ['rcode' => $rcode]], self::lists([], 'skipped', 'no_address')],
		    [['layer' => 'dns', 'code' => $code, 'params' => ['policy' => '', 'rule' => 'x']]]);
		$sim = $this->simulate($core, [], ['sim_qtype' => $qtype]);
		$this->assertSame([$status, $verdict], [$sim['status'], $sim['verdict']]);
	}

	public static function missingTypes(): array
	{
		$v6 = 'DNS gives the client no IPv6 address for the target.';
		return [
			'no AAAA record' => ['AAAA', 'no_record', 'alert', $v6],
			'No AAAA' => ['AAAA', 'no_aaaa', 'alert', $v6],
			'SafeSearch hides the IPv6' => ['AAAA', 'safesearch', 'alert', $v6],
			'no A record' => ['A', 'no_record', 'alert', 'DNS gives the client no IPv4 address for the target.'],
			'SafeSearch hides the name' => ['A', 'safesearch', 'blocked', 'The client does not reach the target: DNS gives it no address.'],
			'a block' => ['AAAA', 'blocked', 'blocked', 'The client does not reach the target: DNS gives it no address.'],
			'a name that does not exist' => ['A', 'no_record', 'blocked', 'The client does not reach the target: DNS gives it no address.', 'NXDOMAIN'],
			'a blocked DoH server, which does not exist for the client' => ['AAAA', 'safesearch', 'blocked', 'The client does not reach the target: DNS gives it no address.', 'NXDOMAIN'],
		];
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
			'the firewall is not known' => [$none, $free, 0, 'unknown', 'unknown'],
			'DNS blocks, and the firewall would not' => [$dns, $free, 1, 'blocked', 'DNS'],
			'a list holds it, and a rule blocks' => [$ip, $held, 2, 'blocked', 'firewall'],
			'a list holds it, and no rule blocks' => [$ip, $held, 1, 'pass', 'reaches'],
			'a list holds it, and the firewall was not asked' => [$ip, $held, NULL, 'unknown', 'unknown'],
			'DNS is not known' => [[['layer' => 'dns', 'code' => 'unknown', 'params' => ['because' => 'clients']]], $free, 1, 'unknown', 'unknown'],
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
		};
		$this->assertStringNotContainsString("({$code})", pfb_simulator_report($sim));
		$this->assertNotContains('', $sim['findings']);
		$silent = array_keys(array_column(array_reverse($sim['steps']), 'text', 'id'), '', TRUE);
		$this->assertSame($kind === 'segment' && in_array($code, self::SILENT[$id] ?? [], TRUE), in_array($id, $silent, TRUE), 'a step without words is one whose title, status and rows say it all');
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
		foreach (['access' => 6, 'own_answer' => 3, 'clients' => 7, 'layers' => 13, 'resolution' => 6, 'cname' => 7, 'answer' => 9] as $segment => $least) {
			// `cname` names the segment `layers` in prose
			yield from $add('segment', $segment, array_values(array_diff($codes('dns-trace.md', "/^\| `{$segment}` \| ([^|]*)\|/m"), ['layers'])), $least);
		}
		yield from $add('segment', 'ip_lists', ['blocked', 'some_blocked', 'firewall_decides', 'unknown', 'listed', 'no_match', 'no_address', 'not_resolved'], 8);
		yield from $add('address', 'ip_lists', ['blocked', 'firewall_decides', 'unknown', 'listed', 'no_match'], 5);
		$api = 'core-api-protocol.md';
		$section = '/### SimulateTraffic.*?\n\| Layer \| Codes \|\n\|---\|---\|\n';
		yield from $add('finding', 'dns', array_values(array_diff($codes($api, $section . '\| `dns` \| ([^\n]*)/s'), ['policy', 'rule', 'rcode'])), 9); // which it names in prose
		yield from $add('finding', 'ip', $codes($api, $section . '[^\n]*\n\| `ip` \| ([^\n]*)/s'), 5);
	}

	/** Every reason why the firewall simulator cannot tell has words. */
	#[DataProvider('firewallReasons')]
	public function testEachReasonOfTheFirewallHasWords(string $why): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(0, ['Why' => $why])]);
		$this->assertStringNotContainsString("({$why})", pfb_simulator_report($sim));
		$this->assertStringStartsWith('Unknown: ', $this->step($sim, 'Firewall: 198.51.100.7')['tables'][0][0]['Result']);
	}

	public static function firewallReasons(): iterable
	{
		// A code that ends in `_` or `%d` goes on with a name or a number
		$find = static function (string $file, string $row): array {
			preg_match_all($row, (string) file_get_contents(__DIR__ . "/../../go/{$file}"), $found);
			return $found[1];
		};
		$own = $find('fwsim/model.go', '/^\tWhy\w+\s*= "(\w+)"/m');
		$pf = [];
		foreach (['convert', 'env', 'host_freebsd', 'simulate'] as $file) {
			array_push($pf, ...$find("internal/pfread/{$file}.go", '/(?:\bWhy|\bUnknown)\w*\b[^"\n]*"([a-z_]+)(?:%d)?"/'), ...$find("internal/pfread/{$file}.go", '/return nil, "([a-z_]+)"/'),
				...$find("internal/pfread/{$file}.go", '/^\twhy\w+\s*= "(\w+)"/m'));
		}
		$pf = array_unique($pf);
		if (count($own) < 11 || count($pf) < 20) {
			throw new RuntimeException('the Go sources have no reasons: ' . implode(', ', $pf));
		}
		foreach (array_unique([...$own, ...$pf, 'proxy']) as $why) {
			yield $why => [str_ends_with($why, '_') ? "{$why}7" : $why];
		}
	}

	/** What a pass takes for granted stands beside it. */
	#[DataProvider('assumptions')]
	public function testWhatAPassTakesForGrantedIsSaid(string $code, string $words): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1, ['Assumes' => [$code]])]);
		$step = $this->step($sim, 'Firewall: 198.51.100.7');
		$this->assertSame(['pass', "Provided that {$words}."], [$step['status'], $step['text']]);
		$this->assertArrayNotHasKey('Provided That', $step['tables'][0][0], 'the line says it');
		$blocked = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(2, ['Assumes' => [$code]])]);
		$this->assertSame($words, $this->step($blocked, 'Firewall: 198.51.100.7')['tables'][0][0]['Provided That']);
	}

	public static function assumptions(): array
	{
		return [
			['pf_limit', 'a limit of the rule, such as the number of connections, is not reached'],
			['once', 'the rule, which works one time only, has not been used yet'],
			['endpoint_independent', 'the client\'s port has no older UDP translation'],
			['source_address', 'the connection leaves from the usual address of the interface'],
		];
	}

	/** Baseline is last, so nothing follows it. An alert and a lock name what they are about. */
	public function testALayerSaysWhatItSaw(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'layers', 'status' => 'alert', 'code' => 'idn_alert', 'details' => [
			['policy' => 'p.one', 'temporary' => 'unlock', 'redirect' => 'safe.example', 'off' => [['feature' => 'a_feature', 'policy' => 'p.two']]],
			['policy' => 'p.two', 'temporary' => 'lock', 'lock' => 'example', 'match' => ['entry' => 'a.example', 'group' => 'G', 'feed' => 'F']],
			['policy' => '', 'alert' => ['entry' => 'ex\u{e4}mple.com (example.com)', 'group' => 'IDN', 'feed' => 'IDN_feed']]]], self::lists([], 'unknown', 'not_resolved')]));
		$none = ['Outcome' => '', 'Group' => '', 'Feed' => '', 'Entry' => '', 'Looks Like' => '', 'Redirected To' => '', 'Note' => ''];
		$this->assertEquals([[
			['Policy' => 'p.one', 'Outcome' => 'No match', 'Redirected To' => 'safe.example', 'Note' => 'Temporarily unlocked; a_feature is turned off by p.two'] + $none,
			['Policy' => 'p.two', 'Outcome' => 'Did not decide', 'Group' => 'G', 'Feed' => 'F', 'Entry' => 'a.example', 'Note' => 'Temporarily locked: example'] + $none,
			['Policy' => 'Baseline', 'Outcome' => 'Warning', 'Group' => 'IDN', 'Feed' => 'IDN_feed', 'Looks Like' => 'ex\u{e4}mple.com (example.com)'] + $none,
		]], $this->step($sim, 'DNSBL and Group Policies')['tables']);
		$last = $this->simulate(self::answer([['id' => 'layers', 'status' => 'pass', 'code' => 'no_match', 'details' => [['policy' => '']]], self::lists([], 'unknown', 'not_resolved')]));
		$this->assertSame(['No list matched.', []], array_values(array_intersect_key($this->step($last, 'DNSBL and Group Policies'), ['text' => 1, 'tables' => 1])));
	}

	/** An address whose sets are not known says why. */
	public function testAnAddressThatIsNotKnownSaysWhy(): void
	{
		$lists = self::lists(['198.51.100.7' => ['unknown', 'unknown']], 'unknown', 'unknown');
		$lists['details'][0]['unknown'] = ['sets', 'asn'];
		$this->assertSame([[['Address' => '198.51.100.7', 'Country' => 'NL', 'Outcome' => 'Unknown, as the lists cannot all be read, or no Update has made them yet']]],
		    $this->step($this->simulate(self::answer([$lists]), [self::firewall(1)]), 'IP Lists')['tables']);
	}

	/** Scenario (#6096): a feed's block of a policy, and what the user permits in Baseline, which decides. */
	public function testABlockThatAStrongerRuleBeatsIsToldApart(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'layers', 'status' => 'pass', 'code' => 'permit', 'params' => ['policy' => '', 'rule' => 'a.example'], 'details' => [
			['policy' => 'p.one', 'match' => ['entry' => 'a.example', 'group' => 'G', 'feed' => 'F'], 'blocked' => TRUE],
			['policy' => '', 'action' => 'permit', 'rule' => 'a.example', 'permit' => 'a.example', 'strengthName' => 'user']]], self::lists([], 'unknown', 'not_resolved')]));
		$step = $this->step($sim, 'DNSBL and Group Policies');
		$this->assertSame('Permitted.', $step['text']);
		$this->assertSame([[
			['Policy' => 'p.one', 'Outcome' => 'Overridden', 'Group' => 'G', 'Feed' => 'F', 'Entry' => 'a.example', 'Permitted By' => '', 'Kind' => ''],
			['Policy' => 'Baseline', 'Outcome' => 'Permitted', 'Group' => '', 'Feed' => '', 'Entry' => '', 'Permitted By' => 'a.example', 'Kind' => 'Your own entry'],
		]], $step['tables']);
	}

	/** What the header or the same row says already is not said again: the name asked, and the group that is its own feed. */
	public function testWhatIsSaidAlreadyIsNotRepeated(): void
	{
		$tables = fn (array $layer): array => $this->step($this->simulate(self::answer([['id' => 'layers', 'status' => 'blocked', 'code' => 'block',
			'details' => [['policy' => 'p.kids', 'action' => 'block'] + $layer]], self::lists([], 'unknown', 'not_resolved')])), 'DNSBL and Group Policies')['tables'];
		$this->assertSame([[['Policy' => 'p.kids', 'Group' => 'DNSBL_Regex']]], $tables(['match' => ['entry' => 'ads.example', 'group' => 'DNSBL_Regex', 'feed' => 'DNSBL_Regex']]));
		$this->assertSame([[['Policy' => 'p.kids', 'Group' => 'G', 'Feed' => 'F', 'Entry' => '.example']]], $tables(['match' => ['entry' => '.example', 'group' => 'G', 'feed' => 'F']]));
	}

	/** The entry of No AAAA that hides the IPv6 addresses is named, unless it is the name asked. */
	public function testTheEntryOfNoAaaaIsNamed(): void
	{
		foreach (['.example' => ['Policy' => 'p.kids', 'Entry' => '.example'], 'ads.example' => ['Policy' => 'p.kids']] as $entry => $row) {
			$sim = $this->simulate(self::answer([['id' => 'layers', 'status' => 'alert', 'code' => 'noaaaa', 'params' => ['policy' => 'p.kids', 'rule' => $entry],
				'details' => [['policy' => 'p.kids', 'action' => 'noaaaa', 'rule' => $entry]]], self::lists([], 'unknown', 'not_resolved')]));
			$this->assertSame([[$row]], $this->step($sim, 'DNSBL and Group Policies')['tables']);
		}
	}

	/** The header names an address that is the target, so the firewall's step does not: not in its title, and not as the entry that holds it. */
	public function testTheFirewallNamesNoAddressThatTheHeaderShows(): void
	{
		$firewall = fn (string $entry): array => self::firewall(2, ['Sets' => [['Set' => '<pfB_Abuse_v4>', 'Addr' => '198.51.100.7', 'Is' => 2, 'Entry' => $entry, 'Why' => '']]]);
		$core = self::answer([self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked')], [['layer' => 'ip', 'code' => 'blocked']]);
		$core['input'] = ['kind' => 'address', 'target' => '198.51.100.7'] + $core['input'];
		$row = ['Where' => 'In on igb1', 'Result' => 'Blocked', 'Rule' => 'Block <b>the</b> list', 'List' => 'pfB_Abuse_v4'];
		$rows = fn (string $entry): array => $this->step($this->simulate($core, [$firewall($entry)], ['sim_target' => '198.51.100.7']), 'Firewall')['tables'];
		$this->assertSame([[$row]], $rows('198.51.100.7'));
		$this->assertSame([[$row + ['Entry' => '198.51.100.0/25']]], $rows('198.51.100.0/25'));
	}

	/** What the lookup came to is said by the step's line, so a server's result is there only when it is another. */
	public function testTheResultOfALookupIsSaidOnce(): void
	{
		$tables = fn (string $status, string $code, array $server): array => $this->step($this->simulate(self::answer([['id' => 'resolution', 'status' => $status, 'code' => $code,
			'details' => ['rcode' => $server['rcode'] ?? '', 'exchanges' => [['name' => 'ads.example', 'route' => 'forward', 'servers' => [['server' => '192.0.2.53'] + $server]]]]],
			self::lists([], 'unknown', 'not_resolved')])), 'Name Resolution')['tables'];
		$said = [[['Route' => 'forward', 'Server' => '192.0.2.53']]];
		$this->assertSame($said, $tables('pass', 'answered', ['rcode' => 'NOERROR']));
		$this->assertSame($said, $tables('error', 'rcode', ['rcode' => 'SERVFAIL']));
		$this->assertSame($said, $tables('error', 'timeout', ['error' => 'timeout']));
		$this->assertSame([[['Route' => 'forward', 'Server' => '192.0.2.53', 'Result' => 'NXDOMAIN']]], $tables('pass', 'answered', ['rcode' => 'NXDOMAIN']));
	}

	/**
	 * After a block the lists and the firewall look at addresses that the client does not get: the page says so, and which they are, also where
	 * no step of the firewall names them. An address that the client gets stands in the DNS answer already.
	 */
	#[DataProvider('answersAndTheirAddresses')]
	public function testTheAddressesThatDnsHidesAreExplained(string $status, string $code, array $answer, string $text, array $row): void
	{
		$sim = $this->simulate(self::answer([['id' => 'answer', 'status' => $status, 'code' => $code, 'details' => $answer],
			self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [], ['sim_client' => '']);
		$this->assertSame([$text, [[$row]]], array_values(array_intersect_key($this->step($sim, 'IP Lists'), ['text' => 1, 'tables' => 1])));
	}

	public static function answersAndTheirAddresses(): array
	{
		$hidden = 'Not in any IP list. Checked with the real addresses of the name, which DNS hides from the client.';
		$records = static fn (string $data): array => ['addresses' => [$data], 'records' => [['name' => 'ads.example', 'type' => 'A', 'data' => $data]]];
		$named = ['Address' => '198.51.100.7', 'Country' => 'NL'];
		return [
			'a block that answers with the null address' => ['blocked', 'blocked', $records('0.0.0.0') + ['action' => 'block'], $hidden, $named],
			'such a block of a client whose MAC address is not known' => ['unknown', 'unknown', $records('0.0.0.0') + ['action' => 'block'], $hidden, $named],
			'a block that answers with nothing' => ['blocked', 'nxdomain', ['rcode' => 'NXDOMAIN'], $hidden, $named],
			'No AAAA' => ['alert', 'nodata', ['rcode' => 'NOERROR'], $hidden, $named],
			'an answer' => ['pass', 'answered', $records('198.51.100.7'), 'Not in any IP list.', ['Country' => 'NL']],
		];
	}

	/** A CNAME target is what the step is about, so it is named, and its entry only when that is another name. */
	public function testTheCnameTargetIsNamed(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'cname', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => 'p.kids', 'rule' => 'cdn.example'], 'details' => [
			['policy' => 'p.kids', 'name' => 'www.example'],
			['policy' => 'p.kids', 'name' => 'cdn.example', 'blocked' => TRUE, 'match' => ['entry' => 'cdn.example', 'group' => 'G', 'feed' => 'F']]]],
			self::lists([], 'unknown', 'not_resolved')], [['layer' => 'dns', 'code' => 'cname_blocked', 'params' => ['policy' => 'p.kids', 'name' => 'cdn.example', 'rule' => 'cdn.example']]]));
		$this->assertSame([[
			['CNAME Target' => 'www.example', 'Policy' => 'p.kids', 'Outcome' => 'Not blocked', 'Group' => '', 'Feed' => ''],
			['CNAME Target' => 'cdn.example', 'Policy' => 'p.kids', 'Outcome' => 'Blocked', 'Group' => 'G', 'Feed' => 'F'],
		]], $this->step($sim, 'CNAME Targets')['tables']);
		$this->assertSame(['p.kids blocks cdn.example, a CNAME target of the domain.'], $sim['findings']);
	}

	/** Each server that was asked is a row, with what it answered; the answer's records are rows too. */
	public function testTheResolutionAndTheAnswerAreRows(): void
	{
		$sim = $this->simulate(self::answer([
			['id' => 'resolution', 'status' => 'pass', 'code' => 'answered', 'details' => ['chain' => ['cdn.example', 'edge.example'], 'exchanges' => [
				['name' => 'ads.example', 'route' => 'forward', 'rcode' => 'NOERROR', 'servers' => [['server' => '192.0.2.53', 'error' => 'timeout'], ['server' => '192.0.2.54', 'rcode' => 'NOERROR']]],
				['name' => 'edge.example', 'route' => 'forward', 'cached' => TRUE, 'rcode' => 'NOERROR']]]],
			['id' => 'answer', 'status' => 'pass', 'code' => 'answered', 'details' => ['records' => [['name' => 'ads.example', 'type' => 'A', 'data' => '198.51.100.7']]]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)]);
		$this->assertSame([[
			['Name' => 'ads.example', 'Route' => 'forward', 'Server' => '192.0.2.53', 'Result' => 'timeout'],
			['Name' => 'ads.example', 'Route' => 'forward', 'Server' => '192.0.2.54', 'Result' => 'NOERROR'],
			['Name' => 'edge.example', 'Route' => 'From reply cache', 'Server' => '', 'Result' => 'NOERROR'],
		], [['CNAME Targets' => 'cdn.example → edge.example']]], $this->step($sim, 'Name Resolution')['tables']);
		$this->assertSame([[['Type' => 'A', 'Answer' => '198.51.100.7']]], $this->step($sim, 'DNS Answer')['tables']);
		$own = pfb_simulator_resolution(['exchanges' => [['name' => 'a.example', 'route' => 'unbound', 'rcode' => 'NOERROR', 'servers' => [['server' => 'unbound', 'rcode' => 'NOERROR']]]]], 'a.example');
		$this->assertSame([['Route' => 'unbound']], $own[0], 'a server that is the route is named once');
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
				['policy' => 'p.gone', 'why' => 'missing', 'missing' => [['policy' => 'p.gone', 'kind' => 'missing-alias', 'name' => 'Laptops']]],
				['policy' => 'p.off', 'why' => 'disabled'], ['policy' => 'p.staff', 'why' => 'not-in-group'], ['policy' => 'p.new', 'why' => 'brand-new']]]],
			['id' => 'layers', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => 'p.two', 'rule' => 'ads.example'], 'details' => [
				['policy' => 'p.one'],
				['policy' => 'p.two', 'action' => 'block', 'rule' => 'ads.example', 'match' => ['entry' => '.ads.example', 'feed' => 'Ads_feed', 'group' => 'Ads'], 'blocked' => TRUE]]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(1)]);
		$this->assertSame('p.one → p.two → Baseline', $this->step($sim, 'Client')['text']);
		$this->assertSame([[['User' => 'Kim', 'User Groups' => 'g.kids']], [
			['Skipped Policy' => 'p.night', 'Reason' => 'Outside its Schedule'],
			['Skipped Policy' => 'p.gone', 'Reason' => 'Missing: Laptops'],
			['Skipped Policy' => 'p.off', 'Reason' => 'Disabled'],
			['Skipped Policy' => 'p.staff', 'Reason' => 'Client not in its User Groups'],
			['Skipped Policy' => 'p.new', 'Reason' => 'brand-new']]], $this->step($sim, 'Client')['tables']);
		$this->assertSame([[['Policy' => 'p.one', 'Outcome' => 'No match', 'Group' => '', 'Feed' => '', 'Entry' => ''],
			['Policy' => 'p.two', 'Outcome' => 'Blocked', 'Group' => 'Ads', 'Feed' => 'Ads_feed', 'Entry' => '.ads.example']]],
		    $this->step($sim, 'DNSBL and Group Policies')['tables']);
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
			['table' => 'pfB_Scan_v4', 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress'], 'state' => 'exempt', 'feeds' => []],
			['table' => 'crowdsec_v4', 'class' => 'crowdsec', 'state' => 'unknown', 'reason' => 'not_loaded', 'feeds' => []],
			['table' => 'crowdsec_v6', 'class' => 'crowdsec', 'state' => 'held', 'entry' => '198.51.100.7/32', 'scenario' => 'ssh-bf', 'pending' => TRUE, 'feeds' => []]];
		$until = date('Y-m-d H:i T', 1797595200);
		$row = ['Address' => '198.51.100.7', 'Country' => 'NL'];
		$this->assertSame([[
			$row + ['List' => 'pfB_Abuse_v4', 'Action' => 'Deny Both', 'Entry' => '198.51.100.0/25', 'Feed' => 'A1_v4', 'Note' => 'Blocked as a whole by Reputation: 198.51.100.0/24'],
			$row + ['List' => 'pfB_Spam_v4', 'Action' => 'Deny Outbound', 'Entry' => '', 'Feed' => '', 'Note' => "Temporarily unlocked until {$until}"],
			$row + ['List' => 'pfB_Scan_v4', 'Action' => 'Deny Outbound', 'Entry' => '', 'Feed' => '', 'Note' => 'Kept out by an Exempt group'],
			$row + ['List' => 'crowdsec_v4', 'Action' => '', 'Entry' => '', 'Feed' => '', 'Note' => 'Unknown, because CrowdSec has not loaded its decisions'],
			$row + ['List' => 'crowdsec_v6', 'Action' => '', 'Entry' => '198.51.100.7/32', 'Feed' => '', 'Note' => 'ssh-bf; A newer list waits to be applied'],
		]], $this->step($this->simulate(self::answer([$lists]), [self::firewall(2)]), 'IP Lists')['tables']);
	}

	/** With several addresses each has its outcome, and a feed whose entry is not that of the list is named with it. */
	public function testEachOfSeveralAddressesHasItsOutcome(): void
	{
		$lists = self::lists(['198.51.100.7' => ['blocked', 'blocked'], '198.51.100.8' => ['pass', 'no_match']], 'alert', 'some_blocked');
		$lists['details'][0]['sets'] = [['table' => 'pfB_Abuse_v4', 'class' => 'deny', 'action' => 'deny', 'direction' => ['ingress'], 'state' => 'held', 'entry' => '198.51.100.0/24',
			'feeds' => [['feed' => 'A1_v4', 'kind' => 'feed', 'entry' => '198.51.100.0/25'], ['feed' => 'A2_v4', 'kind' => 'feed', 'entry' => '198.51.100.7']]]];
		$step = $this->step($this->simulate(self::answer([$lists]), [self::firewall(2), self::firewall(1)]), 'IP Lists');
		$one = ['Address' => '198.51.100.7', 'Country' => 'NL', 'Outcome' => 'Blocked', 'List' => 'pfB_Abuse_v4', 'Action' => 'Deny Inbound', 'Entry' => '198.51.100.0/24'];
		$this->assertEquals(['', [[
			$one + ['Feed' => 'A1_v4', 'Feed Entry' => '198.51.100.0/25'],
			$one + ['Feed' => 'A2_v4', 'Feed Entry' => '198.51.100.7'],
			['Address' => '198.51.100.8', 'Outcome' => 'Not in any list', 'List' => '', 'Action' => '', 'Entry' => '', 'Feed' => '', 'Feed Entry' => ''] + $one,
		]]], [$step['text'], $step['tables']]);
	}

	/** The firewall's steps: the rule by its description, the set that it asked, the translation and the way out, which a rule that keeps it does not repeat. */
	public function testTheFirewallsStepsAreTold(): void
	{
		$passed = self::firewall(1);
		$step = $passed['Steps'][0];
		$translated = $step['After'];
		$translated['Src'] = ['Addr' => '203.0.113.2', 'Among' => NULL, 'Port' => ['First' => 1024, 'Last' => 65535]];
		$passed['Steps'] = [
			['Kind' => 1, 'Action' => 0, 'Rule' => '', 'Default' => TRUE] + $step,
			['Sets' => [['Set' => '<pfB_Abuse_v4>', 'Addr' => '198.51.100.7', 'Is' => 2, 'Entry' => '198.51.100.0/25', 'Why' => ''], ['Set' => 'bogons', 'Addr' => '198.51.100.7', 'Is' => 1, 'Entry' => '', 'Why' => '']]] + $step,
			['Point' => 1, 'Kind' => 2, 'Action' => 0, 'Rule' => 'route/0.0.0.0/0', 'Routes' => [['ID' => 'route/0.0.0.0/0', 'Kind' => 3, 'Out' => 'igb0', 'NextHop' => '203.0.113.1', 'Source' => '', 'Why' => '']]] + $step,
			['Point' => 5, 'Kind' => 1, 'Action' => 0, 'Rule' => 'nat/8', 'After' => $translated] + $step,
			['Point' => 5, 'Rule' => 'filter/90', 'Routes' => [['ID' => '', 'Kind' => 3, 'Out' => 'igb0', 'NextHop' => '203.0.113.1', 'Source' => '', 'Why' => '']]] + $step];
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$rest = ['Rule' => '', 'List' => '', 'Entry' => '', 'Translated To' => ''];
		$this->assertEquals([[
			['Where' => 'In on igb1', 'Result' => 'Passed', 'Rule' => 'Block <b>the</b> list', 'List' => 'pfB_Abuse_v4', 'Entry' => '198.51.100.0/25'] + $rest,
			['Where' => 'Routing', 'Result' => 'Out on igb0 by 203.0.113.1'] + $rest,
			['Where' => 'Out', 'Result' => 'Translated', 'Rule' => 'nat/8', 'Translated To' => '203.0.113.2 → 198.51.100.7:443'] + $rest,
			['Where' => 'Out', 'Result' => 'Passed', 'Rule' => 'filter/90'] + $rest,
		]], $this->step($sim, 'Firewall: 198.51.100.7')['tables']);
		$this->assertSame('', $this->step($sim, 'Firewall: 198.51.100.7')['text']);
	}

	/** A rule that says "do not translate" matches, and changes nothing. */
	public function testARuleAgainstTranslationIsNoTranslation(): void
	{
		$passed = self::firewall(1, ['Kind' => 1, 'Action' => 0, 'Rule' => 'rdr/1']);
		$same = $passed['Steps'][0];
		$translated = $same['After'];
		$translated['Src']['Addr'] = '203.0.113.2';
		$port = $translated;
		$port['Src']['Port'] = ['First' => 1024, 'Last' => 65535];
		$passed['Steps'] = [$same, ['Point' => 5, 'Rule' => 'nat/2', 'After' => $translated] + $same, ['Point' => 5, 'Rule' => 'nat/3', 'After' => $translated] + $same,
			['Point' => 5, 'Rule' => 'nat/4', 'After' => $port] + $same]; // the last one changes the port alone
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$to = '203.0.113.2 → 198.51.100.7:443';
		$this->assertSame([[
			['Where' => 'In on igb1', 'Result' => 'Not translated', 'Rule' => 'rdr/1', 'Translated To' => ''],
			['Where' => 'Out', 'Result' => 'Translated', 'Rule' => 'nat/2', 'Translated To' => $to],
			['Where' => 'Out', 'Result' => 'Not translated', 'Rule' => 'nat/3', 'Translated To' => ''],
			['Where' => 'Out', 'Result' => 'Translated', 'Rule' => 'nat/4', 'Translated To' => $to],
		]], $this->step($sim, 'Firewall: 198.51.100.7')['tables']);
	}

	/** An outbound rule with a gateway sends the connection there, whatever the routing said. */
	public function testTheGatewayOfAnOutboundRuleIsNamed(): void
	{
		$passed = self::firewall(1, ['Point' => 5, 'Routes' => [['ID' => '203.0.113.9', 'Kind' => 3, 'Out' => 'igb2', 'NextHop' => '203.0.113.9', 'Source' => '', 'Why' => '']]]);
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$this->assertSame([[['Where' => 'Out', 'Result' => 'Passed', 'Rule' => 'Block <b>the</b> list', 'Route' => 'Out on igb2 by 203.0.113.9']]],
		    $this->step($sim, 'Firewall: 198.51.100.7')['tables']);
	}

	/** A port after an IPv6 address needs brackets around it. */
	public function testAnIpv6AddressWithAPortHasBrackets(): void
	{
		$passed = self::firewall(1, ['Kind' => 1, 'Action' => 0, 'Rule' => 'rdr/1']);
		$passed['Steps'][0]['After']['Dst']['Addr'] = '2001:db8::1';
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$this->assertSame('192.0.2.8 → [2001:db8::1]:443', $this->step($sim, 'Firewall: 198.51.100.7')['tables'][0][0]['Translated To']);
	}

	/** An address that the firewall picks from several is not one of its own. */
	public function testAnAddressPickedFromSeveralIsNamedByThem(): void
	{
		$passed = self::firewall(1, ['Kind' => 1, 'Action' => 0, 'Rule' => 'rdr/1']);
		$passed['Steps'][0]['After']['Dst'] = ['Addr' => '', 'Among' => ['203.0.113.0/30', '192.0.2.77/32'], 'Port' => ['First' => 443, 'Last' => 443]];
		$passed['Steps'][] = ['Rule' => 'nat/2', 'After' => ['Src' => ['Addr' => '', 'Among' => NULL, 'Port' => ['First' => 1024, 'Last' => 65535]]] + self::firewall(1)['After']] + $passed['Steps'][0];
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [$passed]);
		$this->assertSame(['192.0.2.8 → one of 203.0.113.0/30, 192.0.2.77/32:443', 'an address of the firewall → 198.51.100.7:443'],
		    array_column($this->step($sim, 'Firewall: 198.51.100.7')['tables'][0], 'Translated To'));
	}

	/** The step says which rule blocks, by its description. */
	public function testTheRuleThatBlocksIsNamed(): void
	{
		$sim = $this->simulate(self::answer([self::lists(['198.51.100.7' => ['pass', 'no_match']])]), [self::firewall(2)]);
		$this->assertSame(['', [[['Where' => 'In on igb1', 'Result' => 'Blocked', 'Rule' => 'Block <b>the</b> list']]]],
		    array_values(array_intersect_key($this->step($sim, 'Firewall: 198.51.100.7'), ['text' => 1, 'tables' => 1])));
	}

	/** pf's rules are named by their description, in each form that pfSense labels them. */
	public function testTheRulesAreNamedByTheirDescription(): void
	{
		$this->assertSame([2 => 'Default deny rule IPv4', 7 => 'pfB_Test_v4', 8 => 'pfB_New_v4', 9 => 'x on y'], pfb_simulator_rules([
			'@3(0) scrub on em0 inet all label "a scrub rule" fragment reassemble',
			'@2(0) block drop in log inet all label "Default deny rule IPv4" label "id:1000000103" ridentifier 1000000103',
			'  [ Evaluations: 1         Packets: 1         Bytes: 1           States: 0     ]',
			'@7(0) block drop in log quick on vtnet0 inet from <pfB_Test_v4:1> to any label "USER_RULE: pfB_Test_v4" label "id:1770000001" ridentifier 1770000001',
			'@8(0) block drop out quick inet from any to <pfB_New_v4:1> label "id=1770000002" label "tags=a" label "descr=pfB_New_v4" ridentifier 1770000002',
			'@9 pass out quick on ovpns1 inet from any to any flags S/SA keep state label "x on y"',
			'@10(0) pass in quick inet from any to any label "id:1770000003" ridentifier 1770000003',
			'@11(0) pass in quick inet from any to any label "USER_RULE" ridentifier 1770000004']));
	}

	// ---- the page and the report -----------------------------------------------------------------

	/** Nothing of the answer is markup: names, feeds, entries and descriptions come from outside. */
	public function testThePageEscapesWhatItShows(): void
	{
		$x = '<img src=x onerror=1>';
		$lists = self::lists(['198.51.100.7' => ['blocked', 'blocked']], 'blocked', 'blocked');
		$lists['details'][0]['sets'] = [['table' => $x, 'class' => 'deny', 'action' => 'deny', 'direction' => ['egress'], 'state' => 'held', 'entry' => $x, 'feeds' => [['feed' => $x, 'kind' => 'feed', 'entry' => $x]]]];
		$core = self::answer([['id' => $x, 'status' => 'pass', 'code' => 'x'], ['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['user' => $x, 'groups' => [$x], 'policies' => [$x]]],
			['id' => 'layers', 'status' => 'blocked', 'code' => $x, 'params' => ['policy' => $x, 'rule' => $x], 'details' => [['policy' => $x, 'action' => 'block', 'rule' => $x, 'match' => ['entry' => $x, 'feed' => $x, 'group' => $x]]]],
			$lists], [['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => $x, 'rule' => $x]]]);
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
		$this->assertSame(3, substr_count($html, '<li class="pfb-sim-step '));
		foreach (['Resolver Access Lists', 'IP Lists', 'Firewall: 198.51.100.7'] as $i => $title) {
			$step = $this->step($sim, $title);
			$this->assertStringContainsString(($i + 1) . ". {$title} [" . ['Passed', 'Passed', 'Blocked'][$i] . ']' . ($step['text'] === '' ? "\n" : ": {$step['text']}\n"), $report);
			$this->assertStringContainsString(htmlspecialchars($step['text']), $html);
		}
		$this->assertStringContainsString($sim['verdict'], $report);
		$this->assertStringContainsString('Target: ads.example', $report);
		$this->assertStringContainsString('Client: 192.0.2.8', $report);
	}

	/** The whole report of a block, and all of it is on the page too. */
	public function testTheWholeReport(): void
	{
		$sim = $this->simulate(self::answer([['id' => 'access', 'status' => 'pass', 'code' => 'allowed'],
			['id' => 'layers', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => '', 'rule' => 'ads.example'], 'details' => [
				['policy' => '', 'action' => 'block', 'match' => ['entry' => 'ads.example', 'group' => 'DNSBL_Ads', 'feed' => 'Ads_feed']]]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']])],
			[['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => '', 'rule' => 'ads.example']]]), [self::firewall(3)]);
		$at = date('Y-m-d H:i T', 1797595200);
		$report = <<<REPORT
			pfBlockerNG Traffic Simulation
			Target: ads.example
			Client: 192.0.2.8
			Time (Group Policy Schedules): {$at}
			Query Type: A
			Connection: TCP 443, in on LAN

			The client does not reach the target: DNS gives it no address.
			- Blocked by Baseline.

			1. Resolver Access Lists [Passed]
			2. DNSBL and Group Policies [Blocked]
			   - Policy: Baseline; Group: DNSBL_Ads; Feed: Ads_feed
			3. IP Lists [Passed]: Not in any IP list.
			   - Address: 198.51.100.7; Country: NL
			4. Firewall: 198.51.100.7 [Blocked]
			   - Where: In on igb1; Result: Blocked; Rule: Block <b>the</b> list

			REPORT;
		$this->assertSame($report, pfb_simulator_report($sim));
		$page = html_entity_decode(strip_tags(preg_replace('~<textarea.*</textarea>~s', '', pfb_simulator_html($sim))), ENT_QUOTES);
		foreach ([$sim['verdict'], ...array_column($sim['fields'], 'value'), ...$sim['findings']] as $line) {
			$this->assertStringContainsString($line, $page);
		}
		$html = pfb_simulator_html($sim);
		foreach (array_merge(...array_merge(...array_column($sim['steps'], 'tables'))) as $row) {
			foreach ($row as $label => $value) {
				$this->assertStringContainsString("<td data-label=\"{$label}\">" . htmlspecialchars($value) . '</td>', $html);
				$this->assertStringContainsString("<th>{$label}</th>", $html);
			}
		}
	}

	/** Without a client the page says that no Group Policy applies. */
	public function testWithoutAClientNoGroupPolicyApplies(): void
	{
		$core = self::answer([['id' => 'clients', 'status' => 'pass', 'code' => 'no_client'], self::lists(['198.51.100.7' => ['pass', 'no_match']])]);
		unset($core['input']['client']);
		$sim = $this->simulate($core, [], ['sim_client' => '']);
		$this->assertStringContainsString("Client: none\n", pfb_simulator_report($sim));
		$this->assertStringContainsString('No client given, so no Group Policy applies.', pfb_simulator_report($sim));
	}

	/** Issue #6300: without Group Policies there are no layers, so no text names Baseline. */
	public function testWithoutLayersNothingNamesBaseline(): void
	{
		self::layers([]);
		$block = ['policy' => 'group-policy.dnsbl.baseline', 'action' => 'block', 'match' => ['entry' => 'ads.example', 'group' => 'DNSBL_Ads', 'feed' => 'Ads_feed']];
		$core = self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['policies' => ['group-policy.dnsbl.baseline']]],
			['id' => 'layers', 'status' => 'blocked', 'code' => 'block', 'params' => ['policy' => 'group-policy.dnsbl.baseline', 'rule' => 'ads.example'], 'details' => [$block]],
		], [['layer' => 'dns', 'code' => 'blocked', 'params' => ['policy' => 'group-policy.dnsbl.baseline', 'rule' => 'ads.example']]]);
		$report = pfb_simulator_report($this->simulate($core));
		$this->assertStringNotContainsStringIgnoringCase('baseline', $report);
		$this->assertStringContainsString("- Blocked by DNSBL.\n", $report);
	}

	/** Blocked, alert, error, and unknown steps auto-open Details; pass and skipped steps stay collapsed. */
	public function testAutoOpenDetailsMatchesStepStatus(): void
	{
		$sim = $this->simulate(self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'policies', 'details' => ['user' => 'Kim', 'policies' => ['group-policy.dnsbl.baseline']]],
			['id' => 'layers', 'status' => 'alert', 'code' => 'idn_alert', 'details' => [['policy' => '', 'alert' => ['entry' => 'a', 'group' => 'G', 'feed' => 'F']]]],
			['id' => 'resolution', 'status' => 'error', 'code' => 'rcode', 'details' => ['rcode' => 'SERVFAIL', 'exchanges' => [['name' => 'ads.example', 'route' => 'unbound', 'rcode' => 'SERVFAIL']]]],
			['id' => 'cname', 'status' => 'skipped', 'code' => 'no_cname', 'details' => [['policy' => '', 'name' => 'cdn.example']]],
			['id' => 'answer', 'status' => 'unknown', 'code' => 'unknown', 'params' => ['because' => 'resolution'], 'details' => ['records' => [['name' => 'ads.example', 'type' => 'A', 'data' => '198.51.100.7']]]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']]),
		]), [self::firewall(2)]);
		$html = pfb_simulator_html($sim);
		foreach (['alert', 'error', 'unknown', 'blocked'] as $openStatus) {
			$this->assertMatchesRegularExpression('/pfb-sim-step--' . $openStatus . '".*?<details open>/', $html, $openStatus);
		}
		foreach (['pass', 'skipped'] as $closedStatus) {
			$this->assertMatchesRegularExpression('/pfb-sim-step--' . $closedStatus . '".*?<details><summary>/', $html, $closedStatus);
		}
	}

	/** Bypassed/mac_unknown client steps still list their policies in Details, and port-range-only NAT is no translation. */
	public function testBypassedClientListsPoliciesAndPortRangeNatIsNoTranslation(): void
	{
		$after = ['FromFirewall' => FALSE, 'In' => 'igb1', 'Proto' => 6,
			'Src' => ['Addr' => '192.0.2.8', 'Among' => NULL, 'Port' => ['First' => 1024, 'Last' => 65535]],
			'Dst' => ['Addr' => '198.51.100.7', 'Among' => NULL, 'Port' => ['First' => 443, 'Last' => 443]], 'ICMPType' => 0];
		$fw = self::firewall(1);
		$fw['After'] = $after;
		$sim = $this->simulate(self::answer([
			['id' => 'clients', 'status' => 'pass', 'code' => 'bypassed', 'details' => ['policies' => ['p.kids', 'group-policy.dnsbl.baseline']]],
			self::lists(['198.51.100.7' => ['pass', 'no_match']]),
		]), [$fw]);
		$this->assertSame([[['Policies' => 'p.kids → Baseline']]], $this->step($sim, 'Client')['tables']);
		$this->assertNotContains('Translated', array_column($sim['fields'], 'label'));
	}
}
