<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- with the Resolver on loopback, pfSense's unbound_acls_config() no longer grants the LAN IPv6
 * subnets (it derives them from unbound/active_interface; the IPv4 grants come from the NAT networks and survive),
 * so every IPv6 client the proxy relays would be REFUSED. pfb_dns_proxy_resolver(TRUE) therefore adds the same
 * `access-control: <subnet> allow` rows to its marked server clause, derived from the SAVED interfaces the way
 * pfSense derives them: the non-link-local IPv6 subnet of each interface that has no gateway (a LAN-type one),
 * plus the enabled static routes that leave through such an interface; nothing when the admin turned the
 * automatic access control off.
 *
 * Each row seeds what pfSense answers and asserts the rows in the Resolver's custom options afterwards.
 */
final class DnsProxyAclTest extends TestCase
{
	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_configured_ipv6', 'pfb_test_interface_subnetv6', 'pfb_test_interfaces_with_gateway',
		'pfb_test_interfaces', 'pfb_test_gateway_interfaces', 'pfb_test_write_config_calls', 'pfb_test_file_notices',
		'pfb_test_interface_ip', 'pfb_test_interface_subnet',
	];

	private string $tmp;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_proxy_acl_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->tmp,
			'log'    => "{$this->tmp}/pfb.log",
			'errlog' => "{$this->tmp}/pfb.err",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		rmdir_recursive($this->tmp);
	}

	/** A Resolver listening on $interfaces (NULL = key absent), before the proxy moves it. */
	private function seedResolver(?string $interfaces, string $custom = "do-ip6: no\nprefetch: yes"): void
	{
		$unbound = ['enable' => '', 'port' => '53', 'custom_options' => base64_encode($custom)];
		if ($interfaces !== NULL) {
			$unbound['active_interface'] = $interfaces;
		}
		$GLOBALS['config']['unbound'] = $unbound;
	}

	/**
	 * @param array<string,string> $v6   interface => its IPv6 address
	 * @param array<string,string> $bits interface => its prefix length
	 * @param list<string> $withGateway interfaces that reach the Internet through a gateway
	 */
	private function seedBox(array $v6, array $bits, array $withGateway = []): void
	{
		$GLOBALS['pfb_test_configured_ipv6'] = $v6;
		$GLOBALS['pfb_test_interface_subnetv6'] = $bits;
		$GLOBALS['pfb_test_interfaces_with_gateway'] = $withGateway;
		$GLOBALS['pfb_test_interfaces'] = array_fill_keys(array_keys($v6), '');
	}

	/**
	 * @param array<string,string> $v4   interface => its IPv4 address
	 * @param array<string,string> $bits interface => its prefix length
	 */
	private function seedBoxV4(array $v4, array $bits): void
	{
		$GLOBALS['pfb_test_interface_ip'] = $v4;
		$GLOBALS['pfb_test_interface_subnet'] = $bits;
	}

	/** DNS Redirect as stored on the DNSBL page ($on = '' is off), with DNSBL itself running as the redirect rows need. */
	private function seedRedirect(string $interfaces, string $on = 'on'): void
	{
		PfbConfig::write('dnsbl/dnsbl_redir', $on);
		PfbConfig::write('dnsbl/dnsbl_redir_int', $interfaces);
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::On;
	}

	private function customText(): string
	{
		return (string) base64_decode((string) config_get_path('unbound/custom_options'), TRUE);
	}

	/** @return list<string> the `access-control:` rows of the Resolver's custom options, in order */
	private function grants(): array
	{
		return array_values(array_filter(
			explode("\n", $this->customText()),
			static fn (string $line): bool => str_starts_with($line, 'access-control:')
		));
	}

	private function moveOn(): void
	{
		$this->assertTrue(pfb_dns_proxy_resolver(TRUE));
	}

	// -----------------------------------------------------------------------
	// The layout of the clause
	// -----------------------------------------------------------------------

	public function testTheGrantsSitInsideOurMarkedClauseAfterTheProxyLines(): void
	{
		// Given a LAN with a global IPv6 address
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$this->assertSame([], $this->grants(), 'before: no grants');

		// When the proxy moves the Resolver
		$this->moveOn();

		// Then the whole text is the user's lines plus one clause, the grant between the PROXYv2 line and the end marker
		$this->assertSame(
			"do-ip6: no\nprefetch: yes\nserver:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\n"
			. "proxy-protocol-port: 5353\nedns-buffer-size: 1432\naccess-control: 2001:db8:1::/64 allow\n# end pfBlockerNG DNS proxy",
			$this->customText()
		);
	}

	// -----------------------------------------------------------------------
	// Which interfaces are granted
	// -----------------------------------------------------------------------

	public function testALanTypeInterfaceIsGrantedItsSubnetAndAnInterfaceWithAGatewayIsNot(): void
	{
		$this->seedBox(
			['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1', 'wan' => '2001:db8:ff::2'],
			['lan' => '64', 'opt1' => '56', 'wan' => '64'],
			['wan']
		);
		$this->seedResolver('lan,opt1,wan');

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:2::/56 allow'],
			$this->grants(),
			'the subnet of an Internet-facing interface (wan) is never granted'
		);
	}

	/** @return array<string,array{?string}> */
	public static function wildcardRows(): array
	{
		return ["'all'" => ['all'], 'empty' => [''], 'absent' => [NULL], "'all' among others" => ['lan,all']];
	}

	#[DataProvider('wildcardRows')]
	public function testAWildcardResolverGrantsEveryLanTypeInterfaceOfTheBox(?string $interfaces): void
	{
		$this->seedBox(
			['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1', 'wan' => '2001:db8:ff::2'],
			['lan' => '64', 'opt1' => '64', 'wan' => '64'],
			['wan']
		);
		$this->seedResolver($interfaces);

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:2::/64 allow'],
			$this->grants()
		);
	}

	public function testAnInterfaceWithoutAnIpv6AddressGrantsNothing(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan,opt9');

		$this->moveOn();

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants(), 'opt9 has no address: no row');
	}

	public function testALinkLocalAddressIsNotGrantedItsSubnet(): void
	{
		$this->seedBox(['lan' => 'fe80::1', 'opt1' => '2001:db8:2::1'], ['lan' => '64', 'opt1' => '64']);
		$this->seedResolver('lan,opt1');

		$this->moveOn();

		$this->assertSame(['access-control: 2001:db8:2::/64 allow'], $this->grants());
	}

	public function testAnIpEntryOfTheSavedListGrantsNothing(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('2001:db8:1::1');

		$this->moveOn();

		$this->assertSame([], $this->grants(), 'only interfaces have a subnet; an address entry is not one');
	}

	public function testAnInterfaceOnlyAnEncryptedListenerUsesIsGrantedToo(): void
	{
		// Given plain DNS on lan, DoH on opt1 (a LAN-type interface with an IPv6 subnet and no gateway), and a Resolver that had lan alone
		$this->seedBox(['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1'], ['lan' => '64', 'opt1' => '64']);
		$this->seedResolver('lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_doh_interface', 'opt1');
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_doh', 'on');

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:2::/64 allow'],
			$this->grants(),
			'the IPv6 clients of every interface pfB-DNS listens on are granted, not only the plain DNS ones'
		);
	}

	public function testTheGrantsFollowPfbDnsInterfaceListNotTheResolversOwnInterfaces(): void
	{
		// Given a Resolver that had opt1 and pfB-DNS's lists all on lan
		$this->seedBox(['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1'], ['lan' => '64', 'opt1' => '64']);
		$this->seedResolver('opt1');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lan');

		$this->moveOn();

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants());
	}

	public function testEveryListenersInterfaceIsGrantedItsOwnSubnetPlainDnsDotDohAndDoq(): void
	{
		// Given four LAN-type interfaces, each with its own IPv6 /64 and no gateway, one per listener: plain DNS, DoT, DoH and DoQ
		$this->seedBox(
			['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1', 'opt2' => '2001:db8:3::1', 'opt3' => '2001:db8:4::1'],
			['lan' => '64', 'opt1' => '64', 'opt2' => '64', 'opt3' => '64']
		);
		$this->seedResolver('lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_dot_interface', 'opt1');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_doh_interface', 'opt2');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_doq_interface', 'opt3');
		foreach (['pfb_dns_dot', 'pfb_dns_doh', 'pfb_dns_doq'] as $toggle) {
			config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($toggle), 2)[0]] . '/' . $toggle, 'on');
		}

		$this->moveOn();

		$this->assertSame(
			[
				'access-control: 2001:db8:1::/64 allow',
				'access-control: 2001:db8:2::/64 allow',
				'access-control: 2001:db8:3::/64 allow',
				'access-control: 2001:db8:4::/64 allow',
			],
			$this->grants(),
			'the union of the four listeners\' interface lists: dropping any one of them loses its subnet'
		);
	}

	/** @return array<string,array{string,string}> each transport's toggle key with each list its interface key can hold */
	public static function transportLists(): array
	{
		$rows = [];
		foreach (['DoT' => 'pfb_dns_dot', 'DoH' => 'pfb_dns_doh', 'DoQ' => 'pfb_dns_doq'] as $name => $toggle) {
			foreach (['opt1', 'all'] as $list) {
				$rows["{$name} list {$list}"] = [$toggle, $list];
			}
		}
		return $rows;
	}

	/** Plain DNS on lan, one transport's list on $list (a LAN-type opt1 with an IPv6 subnet and no gateway), and the transport's toggle as stored. */
	private function seedPlainLanAndTransportList(string $toggle, string $list, string $stored): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1'], ['lan' => '64', 'opt1' => '64']);
		$this->seedResolver('lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lan');
		config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($toggle), 2)[0]] . '/' . $toggle, $stored);
		config_set_path("installedpackages/pfblockerngdns/config/0/{$toggle}_interface", $list);
	}

	#[DataProvider('transportLists')]
	public function testTheInterfacesOfATransportThatIsOffAreNotGranted(string $toggle, string $list): void
	{
		// Given plain DNS on lan and a list on a transport that is off (a seeded `all` is the case a stored list can hold)
		$this->seedPlainLanAndTransportList($toggle, $list, '');

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow'],
			$this->grants(),
			"a {$toggle} list of {$list} is no listener while {$toggle} is off: only plain DNS's lan is granted"
		);
	}

	#[DataProvider('transportLists')]
	public function testTheInterfacesOfATransportThatIsOnAreGranted(string $toggle, string $list): void
	{
		// Given the same lists, the transport on
		$this->seedPlainLanAndTransportList($toggle, $list, 'on');

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:2::/64 allow'],
			$this->grants(),
			"the {$toggle} list of {$list} is a listener while {$toggle} is on"
		);
	}

	// -----------------------------------------------------------------------
	// DNS Redirect never widens the access control (#3694)
	// -----------------------------------------------------------------------

	/**
	 * @return array<string,array{string,string,list<string>}> redirect selection, pfB-DNS plain DNS list, the grants that list alone gives
	 */
	public static function redirectSelections(): array
	{
		$lan = 'access-control: 2001:db8:1::/64 allow';
		return [
			'LAN selected, no listener list names it'     => ['lan', 'lo0', []],
			'two interfaces selected, none listened on'   => ['lan, opt1', 'lo0', []],
			'LAN selected and listened on'                => ['lan', 'lan', [$lan]],
			'another interface selected, LAN listened on' => ['opt1', 'lan', [$lan]],
			'an Internet-facing interface selected'       => ['wan', 'lo0', []],
			'names that are no interface'                 => ["all,opt9,\n\tx;rm -rf,2001:db8:1::1,192.0.2.1", 'lo0', []],
		];
	}

	/**
	 * The redirect rows carry the client's own source address, so a client its interface's listeners do not admit stays refused: DNS
	 * Redirect adds no network to the Resolver's access control, in either family, and its turning on or off leaves the block as it was.
	 *
	 * @param list<string> $expected
	 */
	#[DataProvider('redirectSelections')]
	public function testDnsRedirectAddsNoNetworkToTheAccessControlAndLeavesTheBlockUntouched(string $selection, string $plainList, array $expected): void
	{
		// Given a box with IPv4 and IPv6 networks on lan and opt1, a gateway on wan, and DNS Redirect off
		$this->seedBox(
			['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1', 'wan' => '2001:db8:ff::2'],
			['lan' => '64', 'opt1' => '56', 'wan' => '64'],
			['wan']
		);
		$this->seedBoxV4(['lan' => '192.0.2.1', 'opt1' => '198.51.100.1', 'wan' => '203.0.113.2'], ['lan' => '24', 'opt1' => '25', 'wan' => '24']);
		$this->seedResolver('lan');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', $plainList);
		$this->seedRedirect($selection, '');
		$this->moveOn();
		$block = $this->customText();
		$this->assertSame($expected, $this->grants(), 'before: only the interfaces a listener list names are granted');

		// When DNS Redirect is turned on for the selection and the proxy is applied again
		$this->seedRedirect($selection);
		$changed = pfb_dns_proxy_resolver(TRUE);

		// Then no network joined the grants and the block was not rewritten
		$this->assertSame($expected, $this->grants());
		$this->assertFalse($changed);
		$this->assertSame($block, $this->customText());

		// And turning it off again leaves the same block
		$this->seedRedirect($selection, '');
		$this->assertFalse(pfb_dns_proxy_resolver(TRUE));
		$this->assertSame($block, $this->customText());
	}

	/** A network the admin refuses stays refused, and the listener selections and custom access lists are exactly the admin's. */
	public function testDnsRedirectOnAnInterfaceWithARefusedNetworkLeavesTheAdminsAccessListsAndListenersAsTheyAre(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedBoxV4(['lan' => '192.0.2.1'], ['lan' => '24']);
		$this->seedResolver('lan');
		$refusals = [[
			'aclid' => '0', 'aclname' => 'Refuse LAN', 'aclaction' => 'refuse', 'description' => '',
			'row' => [['acl_network' => '192.0.2.0', 'mask' => '24', 'description' => ''], ['acl_network' => '2001:db8:1::', 'mask' => '64', 'description' => '']],
		]];
		config_set_path('unbound/acls', $refusals);
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lo0');
		$this->seedRedirect('lan');

		$this->moveOn();

		$this->assertSame([], $this->grants(), 'no allow row for the refused LAN networks');
		$this->assertSame($refusals, config_get_path('unbound/acls'), 'the admin\'s access lists are untouched');
		$this->assertSame('lo0', config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface'), 'the listener selection is untouched');
	}

	// -----------------------------------------------------------------------
	// Static routes
	// -----------------------------------------------------------------------

	public function testAnEnabledStaticRouteThatLeavesThroughALanTypeInterfaceIsGranted(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:2::1'], ['lan' => '64', 'opt1' => '64'], ['opt1']);
		$GLOBALS['pfb_test_gateway_interfaces'] = ['LAN_GW' => 'lan', 'OPT1_GW' => 'opt1', 'GONE' => 'opt9'];
		$GLOBALS['config']['staticroutes']['route'] = [
			['network' => '2001:db8:100::/48', 'gateway' => 'LAN_GW'],
			['network' => '2001:db8:200::/48', 'gateway' => 'OPT1_GW'],
			['network' => '2001:db8:300::/48', 'gateway' => 'LAN_GW', 'disabled' => ''],
			['network' => '2001:db8:400::/48', 'gateway' => 'UNKNOWN_GW'],
			['network' => '2001:db8:500::/48', 'gateway' => 'GONE'],
		];
		$this->seedResolver('lan,opt1');

		$this->moveOn();

		$this->assertSame(
			['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:100::/48 allow'],
			$this->grants(),
			'only the enabled route through the gateway-less lan: not opt1 (has a gateway), not a disabled or unknown one'
		);
	}

	// -----------------------------------------------------------------------
	// A network the admin already ruled on is not granted: Unbound takes the last row of a netblock, and ours comes last
	// -----------------------------------------------------------------------

	/** One Services > DNS Resolver > Access Lists entry. */
	private function seedAccessList(string $action, string $network, string $mask): void
	{
		config_set_path('unbound/acls', [[
			'aclid' => '0', 'aclname' => 'Mine', 'aclaction' => $action, 'description' => '',
			'row' => [['acl_network' => $network, 'mask' => $mask, 'description' => '']],
		]]);
	}

	/** @return array<string,array{string,string,string,list<string>}> action, network, mask, the grants that stay */
	public static function accessListRows(): array
	{
		$lan = 'access-control: 2001:db8:1::/64 allow';
		$route = 'access-control: 2001:db8:100::/48 allow';
		return [
			'allow on the LAN subnet'              => ['allow', '2001:db8:1::', '64', [$route]],
			'refuse on the LAN subnet'             => ['refuse', '2001:db8:1::', '64', [$route]],
			'deny on the LAN subnet'               => ['deny', '2001:db8:1::', '64', [$route]],
			'allow snoop on the LAN subnet'        => ['allow snoop', '2001:db8:1::', '64', [$route]],
			'the LAN subnet, written another way'  => ['refuse', '2001:0DB8:0001:0::0', '64', [$route]],
			'the LAN subnet, by a host in it'      => ['refuse', '2001:db8:1::77', '64', [$route]],
			'refuse on the static route'           => ['refuse', '2001:db8:100::', '48', [$lan]],
			'a wider network'                      => ['refuse', '2001:db8::', '32', [$lan, $route]],
			'a part of the LAN subnet'             => ['refuse', '2001:db8:1::', '80', [$lan, $route]],
			'an IPv4 network'                      => ['refuse', '192.0.2.0', '24', [$lan, $route]],
			'a row that is no network'             => ['refuse', '', '64', [$lan, $route]],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('accessListRows')]
	public function testANetworkAnAccessListNamesKeepsTheAccessListsAction(string $action, string $network, string $mask, array $expected): void
	{
		// Given a LAN and a static route behind it that are both granted without an Access List
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$GLOBALS['pfb_test_gateway_interfaces'] = ['LAN_GW' => 'lan'];
		$GLOBALS['config']['staticroutes']['route'] = [['network' => '2001:db8:100::/48', 'gateway' => 'LAN_GW']];
		$this->seedResolver('lan');
		$this->moveOn();
		$this->assertSame(['access-control: 2001:db8:1::/64 allow', 'access-control: 2001:db8:100::/48 allow'], $this->grants(), 'before: both granted');

		// When the admin saves an Access List and the proxy is applied again
		$this->seedAccessList($action, $network, $mask);
		pfb_dns_proxy_resolver(TRUE);

		// Then only a network the list names itself is left to it
		$this->assertSame($expected, $this->grants());
	}

	public function testRemovingTheAccessListGivesTheGrantBack(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$this->seedAccessList('refuse', '2001:db8:1::', '64');
		$this->moveOn();
		$this->assertSame([], $this->grants(), 'before: the Access List has the LAN subnet');

		config_del_path('unbound/acls');
		pfb_dns_proxy_resolver(TRUE);

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants());
	}

	public function testAnAccessListOnAnIpv4StaticRouteKeepsItsAction(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$GLOBALS['pfb_test_gateway_interfaces'] = ['LAN_GW' => 'lan'];
		$GLOBALS['config']['staticroutes']['route'] = [['network' => '198.51.100.0/24', 'gateway' => 'LAN_GW']];
		$this->seedResolver('lan');
		$this->moveOn();
		$this->assertSame(['access-control: 2001:db8:1::/64 allow', 'access-control: 198.51.100.0/24 allow'], $this->grants(), 'before: both granted');

		$this->seedAccessList('refuse', '198.51.100.0', '24');
		pfb_dns_proxy_resolver(TRUE);

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants());
	}

	public function testRemovingTheCustomOptionsLineGivesTheGrantBack(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$line = 'access-control: 2001:db8:1::/64 refuse';
		$this->seedResolver('lan', "server:\n{$line}");
		$this->moveOn();
		$this->assertSame([$line], $this->grants(), 'before: the admin\'s line alone');

		config_set_path('unbound/custom_options', base64_encode(str_replace("{$line}\n", '', $this->customText())));
		pfb_dns_proxy_resolver(TRUE);

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants());
	}

	/** @return array<string,array{string,bool}> a Custom Options line, whether it names the LAN subnet */
	public static function customOptionsRows(): array
	{
		return [
			'refuse'                        => ['access-control: 2001:db8:1::/64 refuse', TRUE],
			'another spelling of it'        => ["\taccess-control:  2001:0DB8:1:0::/64\tdeny # mine", TRUE],
			'quoted'                        => ['access-control: "2001:db8:1::/64" refuse', TRUE],
			'commented out'                 => ['# access-control: 2001:db8:1::/64 refuse', FALSE],
			'a wider network'               => ['access-control: 2001:db8::/32 refuse', FALSE],
			'on one line with server:'      => ['server: access-control: 2001:db8:1::/64 refuse', TRUE],
			'after a quoted word'           => ['local-zone: "example.com." static access-control: "2001:db8:1::/64" refuse', TRUE],
			'inside a quoted word'          => ['local-data: "example.com. TXT access-control: 2001:db8:1::/64"', FALSE],
			'inside a single-quoted word'   => ["local-data: 'example.com. TXT access-control: 2001:db8:1::/64'", FALSE],
			'commented out after a quote'   => ['local-zone: "example.com."# access-control: 2001:db8:1::/64 refuse', FALSE],
			'another directive'             => ['access-control-view: 2001:db8:1::/64 guests', FALSE],
		];
	}

	#[DataProvider('customOptionsRows')]
	public function testANetworkTheAdminsCustomOptionsNameKeepsTheirAction(string $line, bool $named): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan', "server:\n{$line}\nprefetch: yes");

		$this->moveOn();

		$granted = str_contains($this->customText(), 'access-control: 2001:db8:1::/64 allow');
		$this->assertSame(!$named, $granted, $this->customText());
		$this->assertStringContainsString($line, $this->customText(), 'the admin\'s line stays as it is');
	}

	// -----------------------------------------------------------------------
	// Never invent a grant
	// -----------------------------------------------------------------------

	public function testASubnetThatIsNotAValidSubnetNeverReachesTheConfig(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => "64\nproxy-protocol-port: 1"]);
		$this->seedResolver('lan');

		$this->moveOn();

		$this->assertSame([], $this->grants());
		$this->assertSame(1, substr_count($this->customText(), 'proxy-protocol-port'), 'nothing was injected into the clause');
	}

	public function testTheSameSubnetIsGrantedOnce(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1', 'opt1' => '2001:db8:1::7'], ['lan' => '64', 'opt1' => '64']);
		$this->seedResolver('lan,opt1');

		$this->moveOn();

		$this->assertSame(['access-control: 2001:db8:1::/64 allow'], $this->grants());
	}

	public function testNothingIsGrantedWhenTheAdminTurnedTheAutomaticAccessControlOff(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$GLOBALS['config']['unbound']['disable_auto_added_access_control'] = '';

		$this->moveOn();

		$this->assertSame([], $this->grants(), 'pfSense would have added none, so neither do we');
		$this->assertStringContainsString('proxy-protocol-port: 5353', $this->customText(), 'the rest of the clause is unaffected');
	}

	// -----------------------------------------------------------------------
	// Derived from the SAVED interfaces, kept current
	// -----------------------------------------------------------------------

	public function testASecondApplyDerivesTheGrantsFromTheSavedInterfacesNotFromTheMovedResolver(): void
	{
		// Given a moved Resolver (active_interface is now lo0) whose snapshot remembers the LAN
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$this->moveOn();
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'before: moved');
		$text = $this->customText();

		// When it is applied again
		$changed = pfb_dns_proxy_resolver(TRUE);

		// Then the grants are still the LAN's and nothing is written
		$this->assertFalse($changed);
		$this->assertSame($text, $this->customText());
		$this->assertSame(1, count($GLOBALS['pfb_test_write_config_calls']), 'only the first call wrote config.xml');
	}

	public function testAChangedPrefixReplacesTheGrantInPlaceAndKeepsTheUsersOwnLines(): void
	{
		// Given a moved Resolver, and an admin who added lines before AND after our clause
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$this->moveOn();
		$snapshot = config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved');
		$edited = "# mine\n" . $this->customText() . "\nprefetch-key: yes";
		config_set_path('unbound/custom_options', base64_encode($edited));

		// When the LAN's prefix changes (a delegated prefix renewal) and the proxy is applied again
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:9::1'];
		$changed = pfb_dns_proxy_resolver(TRUE);

		// Then the old grant is gone, the new one is in our clause, and the admin's lines survive untouched
		$this->assertTrue($changed);
		$this->assertSame(['access-control: 2001:db8:9::/64 allow'], $this->grants());
		$this->assertSame(
			"# mine\ndo-ip6: no\nprefetch: yes\nserver:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\n"
			. "proxy-protocol-port: 5353\nedns-buffer-size: 1432\naccess-control: 2001:db8:9::/64 allow\n# end pfBlockerNG DNS proxy\nprefetch-key: yes",
			$this->customText()
		);
		$this->assertSame($snapshot, config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved'),
			'the snapshot still holds the original custom options');
	}

	public function testTurningTheProxyOffRemovesTheGrantsWithTheRestOfTheMove(): void
	{
		$this->seedBox(['lan' => '2001:db8:1::1'], ['lan' => '64']);
		$this->seedResolver('lan');
		$original = config_get_path('unbound');
		$this->moveOn();
		$this->assertNotSame([], $this->grants(), 'before: the move granted the LAN');

		$this->assertTrue(pfb_dns_proxy_resolver(FALSE));

		$this->assertSame($original, config_get_path('unbound'));
		$this->assertSame([], $this->grants());
	}
}
