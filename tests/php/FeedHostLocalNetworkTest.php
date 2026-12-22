<?php

declare(strict_types=1);

require_once __DIR__ . '/FeedLocalNetworkTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Block Private-Address also treats networks behind this firewall as internal:
 * enabled interfaces with no gateway (v4 or v6), and enabled static routes out
 * those interfaces. A gateway in either family makes the interface an uplink.
 * One exceptions-list address pins the connection there, so an unlisted address
 * that is local only by those networks does not refuse the feed. A fixed private
 * range, or the firewall itself, still does.
 *
 * The interface list is read once per process into $GLOBALS['pfb']['feed_local_networks']
 * and is not read while the filter is off.
 */
#[CoversFunction('pfb_feed_host_allowed')]
#[CoversFunction('pfb_filter')]
final class FeedHostLocalNetworkTest extends TestCase
{
	use FeedLocalNetworkTrait;

	private const REFUSAL = 'feed host resolves to a non-permitted address (%s; add it to Block Private-Address Exceptions to allow it)';

	protected function setUp(): void
	{
		$this->clearLocalNetworks();
		$this->seedBox();
	}

	protected function tearDown(): void
	{
		$this->clearLocalNetworks();
		unset($GLOBALS['config'], $GLOBALS['pfb_test_resolve_map'], $GLOBALS['pfb_test_configured_ips']);
	}

	/**
	 * One box. LAN IPv6 is track6: only the runtime address, nothing static in config.
	 * wan and ovpnc1 have an IPv4 gateway; v6only has only an IPv6 gateway. wg0 has neither.
	 */
	private function seedBox(): void
	{
		$GLOBALS['config'] = [
			'staticroutes' => ['route' => [
				['network' => '198.51.103.0/24', 'gateway' => 'LAN_GW'],
				['network' => '2001:db8:200::/64', 'gateway' => 'LAN_GW6'],
				['network' => '198.51.104.0/24', 'gateway' => 'LAN_GW', 'disabled' => true],
				['network' => '198.51.105.0/24', 'gateway' => 'WAN_GW'],
				['network' => '11.0.0.0/7', 'gateway' => 'LAN_GW'],
				['network' => '2000::/8', 'gateway' => 'LAN_GW6'],
				['network' => '12.0.0.0/8', 'gateway' => 'LAN_GW'],
				['network' => '14.16.0.0/12', 'gateway' => 'LAN_GW'],
				['network' => '2a00::/16', 'gateway' => 'LAN_GW6'],
				['network' => '2a02:100::/32', 'gateway' => 'LAN_GW6'],
				['network' => '2c00::/15', 'gateway' => 'LAN_GW6'],
				['network' => 'LabNets', 'gateway' => 'LAN_GW'],
			]],
			'aliases' => ['alias' => [
				['name' => 'LabNets', 'type' => 'network', 'address' => '198.51.110.0/24 198.51.111.0/24 198.51.114.7'],
			]],
			'virtualip' => ['vip' => [
				['mode' => 'ipalias', 'interface' => 'lan', 'uniqid' => 'a1', 'subnet' => '198.51.106.1', 'subnet_bits' => '28'],
				['mode' => 'ipalias', 'interface' => 'lan', 'uniqid' => 'a2', 'subnet' => '2001:db8:300::1', 'subnet_bits' => '64'],
				['mode' => 'carp', 'interface' => 'dmz', 'uniqid' => 'c1', 'subnet' => '198.51.107.1', 'subnet_bits' => '28'],
				['mode' => 'ipalias', 'interface' => '_vipc1', 'uniqid' => 'a3', 'subnet' => '198.51.108.1', 'subnet_bits' => '28'],
				['mode' => 'ipalias', 'interface' => 'wan', 'uniqid' => 'a4', 'subnet' => '198.51.109.1', 'subnet_bits' => '28'],
				// A row without a prefix length must not make every address local.
				['mode' => 'ipalias', 'interface' => 'lan', 'uniqid' => 'a5', 'subnet' => '198.51.113.1', 'subnet_bits' => ''],
				['mode' => 'proxyarp', 'interface' => 'lan', 'uniqid' => 'p1', 'subnet' => '198.51.112.0', 'subnet_bits' => '28'],
			]],
		];
		$GLOBALS['pfb_test_resolve_map'] = [];
		$GLOBALS['pfb_test_configured_ips'] = [
			'203.0.113.9', '2001:db8:ffff::9',
			'192.168.1.1', '2001:db8:100:1::1',
			'198.51.100.33', '192.0.2.1', '203.0.114.1', '203.0.115.1', '198.51.102.1',
		];
		$GLOBALS['pfb_test_interfaces'] = [
			'wan' => 'WAN', 'lan' => 'LAN', 'dmz' => 'DMZ', 'vacant' => 'VACANT',
			'ovpnc1' => 'VPN', 'wg0' => 'WIREGUARD', 'v6only' => 'V6ONLY', 'noprefix' => 'NOPREFIX',
		];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = ['wan', 'ovpnc1'];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = ['wan', 'v6only'];
		$GLOBALS['pfb_test_interface_ip'] = [
			'wan' => '203.0.113.9',
			'lan' => '192.168.1.1',
			'dmz' => '198.51.100.33',
			'ovpnc1' => '192.0.2.1',
			'wg0' => '203.0.114.1',
			'v6only' => '203.0.115.1',
			'noprefix' => '198.51.102.1',
		];
		$GLOBALS['pfb_test_interface_subnet'] = [
			'wan' => '24',
			'lan' => '24',
			'dmz' => '27',
			'ovpnc1' => '24',
			'wg0' => '24',
			'v6only' => '24',
		];
		$GLOBALS['pfb_test_configured_ipv6'] = [
			'wan' => '2001:db8:ffff::9',
			'lan' => '2001:db8:100:1::1',
			'noprefix' => '2001:db8:500::1',
		];
		$GLOBALS['pfb_test_interface_subnetv6'] = [
			'wan' => '64',
			'lan' => '64',
		];
		$GLOBALS['pfb_test_gateway_interfaces'] = [
			'LAN_GW' => 'lan',
			'LAN_GW6' => 'lan',
			'WAN_GW' => 'wan',
		];
	}

	private function setAllowlist(string $value): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_allowlist', base64_encode($value));
	}

	/** @param list<array{type: string, data: string}>|null $records null: $host is an address literal */
	private function guard(string $host, ?array $records, string $allowlist): array
	{
		if ($records !== null) {
			$GLOBALS['pfb_test_resolve_map'][rtrim($host, '.') . '.'] = $records;
		}
		if ($allowlist !== '') {
			$this->setAllowlist($allowlist);
		}
		$reason = '';
		$pinned = '';
		$allowed = pfb_feed_host_allowed($host, $reason, $pinned);
		return [$allowed, $reason, $pinned];
	}

	/**
	 * @return array<string, array{0: string, 1: ?array, 2: string, 3: bool, 4: string, 5?: string}>
	 */
	public static function localNetworkProvider(): array
	{
		$lan = '2001:db8:100:1::2';
		$private = '10.4.5.6';
		$both = static fn (string $first, string $second, string $t1, string $t2): array => [
			['type' => $t1, 'data' => $first],
			['type' => $t2, 'data' => $second],
		];

		return [
			'LAN host by global IPv6' => [$lan, null, '', false, ''],
			'first address outside the LAN /64' => ['2001:db8:100:2::1', null, '', true, '2001:db8:100:2::1'],
			'DMZ host by public IPv4' => ['198.51.100.40', null, '', false, ''],
			'last address inside the DMZ /27' => ['198.51.100.63', null, '', false, ''],
			'first address outside the DMZ /27' => ['198.51.100.64', null, '', true, '198.51.100.64'],
			'IPv4-mapped IPv6 spelling of a DMZ host' => ['::ffff:198.51.100.40', null, '', false, ''],
			'WAN neighbour v4' => ['203.0.113.10', null, '', true, '203.0.113.10'],
			'WAN neighbour v6' => ['2001:db8:ffff::10', null, '', true, '2001:db8:ffff::10'],
			'uplink with only an IPv6 gateway' => ['203.0.115.10', null, '', true, '203.0.115.10'],
			'internet host v4' => ['8.8.8.8', null, '', true, '8.8.8.8'],
			'internet host v6' => ['2001:4860:4860::8888', null, '', true, '2001:4860:4860::8888'],
			'VPN interface with a gateway' => ['192.0.2.50', null, '', true, '192.0.2.50'],
			'WireGuard interface without a gateway' => ['203.0.114.50', null, '', false, ''],
			'interface with no address leaves an unrelated host allowed' => ['9.9.9.9', null, '', true, '9.9.9.9'],
			'address without a prefix length does not make every address local' => ['1.1.1.1', null, '', true, '1.1.1.1'],
			'address without a prefix length does not cover a neighbour' => ['198.51.102.50', null, '', true, '198.51.102.50'],
			'static route behind a LAN router v4' => ['198.51.103.10', null, '', false, ''],
			'static route behind a LAN router v6' => ['2001:db8:200::10', null, '', false, ''],
			'disabled static route' => ['198.51.104.10', null, '', true, '198.51.104.10'],
			'static route through the WAN gateway' => ['198.51.105.10', null, '', true, '198.51.105.10'],
			'IPv6 address without a prefix length does not cover a neighbour' => ['2001:db8:500::2', null, '', true, '2001:db8:500::2'],
			'IP alias network on the LAN' => ['198.51.106.5', null, '', false, ''],
			'first address outside the IP alias network' => ['198.51.106.16', null, '', true, '198.51.106.16'],
			'IPv6 IP alias network on the LAN' => ['2001:db8:300::50', null, '', false, ''],
			'CARP network on the DMZ' => ['198.51.107.5', null, '', false, ''],
			'IP alias on a CARP address of the DMZ' => ['198.51.108.5', null, '', false, ''],
			'IP alias network on the WAN' => ['198.51.109.5', null, '', true, '198.51.109.5'],
			'Proxy ARP range on the LAN is no network of the interface' => ['198.51.112.5', null, '', true, '198.51.112.5'],
			'static route of exactly /8' => ['12.5.5.5', null, '', false, ''],
			'static route of /12' => ['14.17.0.1', null, '', false, ''],
			'static route of exactly /16 v6' => ['2a00:1::1', null, '', false, ''],
			'static route of /32 v6' => ['2a02:100::1', null, '', false, ''],
			'static route of /15 v6' => ['2c01::1', null, '', true, '2c01::1'],
			'static route to an alias, its second network' => ['198.51.111.9', null, '', false, ''],
			'static route to an alias, a host in it' => ['198.51.114.7', null, '', false, ''],
			'address beside the host of that alias' => ['198.51.114.8', null, '', true, '198.51.114.8'],
			'static route wider than /8' => ['11.5.5.5', null, '', true, '11.5.5.5'],
			'static route wider than /16' => ['2000:db8::1', null, '', true, '2000:db8::1'],
			'exception IP v4' => ['198.51.100.40', null, '198.51.100.40', true, '198.51.100.40'],
			'exception CIDR v4' => ['198.51.100.50', null, '198.51.100.32/27', true, '198.51.100.50'],
			'exception IP v6' => [$lan, null, $lan, true, $lan],
			'exception CIDR v6' => ['2001:db8:100:1::abcd', null, '2001:db8:100:1::/64', true, '2001:db8:100:1::abcd'],
			'IPv4 exception, the DMZ host answered as mapped IPv6' => [
				'::ffff:198.51.100.40', null, '198.51.100.40', true, '::ffff:198.51.100.40',
			],
			'IPv4 CIDR exception, a private host answered as mapped IPv6' => [
				'::ffff:10.4.5.6', null, '10.4.0.0/16', true, '::ffff:10.4.5.6',
			],
			'mapped IPv6 exception still matches its own spelling' => [
				'::ffff:198.51.100.40', null, '::ffff:198.51.100.40', true, '::ffff:198.51.100.40',
			],
			'IPv4 exception for another host, answered as mapped IPv6' => [
				'::ffff:198.51.100.41', null, '198.51.100.40', false, '',
			],
			'excepted private v4 then unlisted LAN v6 pins the v4' => [
				'multi.example', $both($private, $lan, 'A', 'AAAA'), $private, true, $private,
			],
			'unlisted LAN v6 then excepted private v4 pins the v4' => [
				'multi.example', $both($lan, $private, 'AAAA', 'A'), $private, true, $private,
			],
			'unlisted DMZ v4 then excepted LAN v6 by CIDR pins the v6' => [
				'multi.example', $both('198.51.100.40', $lan, 'A', 'AAAA'), '2001:db8:100:1::/64', true, $lan,
			],
			'internet, unlisted LAN v6 and excepted private pins the private' => [
				'multi.example', [...$both('8.8.8.8', $lan, 'A', 'AAAA'), ['type' => 'A', 'data' => $private]], $private, true, $private,
			],
			'internet address and unlisted LAN v6' => [
				'multi.example', $both('8.8.8.8', $lan, 'A', 'AAAA'), '', false, '', $lan,
			],
			'excepted private and unlisted other private' => [
				'multi.example', $both($private, '172.16.9.9', 'A', 'A'), $private, false, '', '172.16.9.9',
			],
			'excepted private and the firewall own address' => [
				'multi.example', $both($private, '203.0.113.9', 'A', 'A'), $private, false, '', '203.0.113.9',
			],
			'internet first and excepted private second pins the first' => [
				'multi.example', $both('8.8.8.8', $private, 'A', 'A'), $private, true, '8.8.8.8',
			],
		];
	}

	/** @param list<array{type: string, data: string}>|null $records */
	#[DataProvider('localNetworkProvider')]
	public function testFeedHostOnThisBox(string $host, ?array $records, string $allowlist, bool $allowed, string $pinned, ?string $refusedAddress = NULL): void
	{
		[$gotAllowed, $reason, $gotPinned] = $this->guard($host, $records, $allowlist);

		$this->assertSame($allowed, $gotAllowed, $allowed ? 'the host must be allowed' : 'the host must be refused');
		$refused = $refusedAddress ?? $host;
		$this->assertSame($allowed ? '' : sprintf(self::REFUSAL, $refused), $reason);
		if ($allowed) {
			$this->assertSame($pinned, $gotPinned, 'pinned address');
		}
	}

	/** However many feeds are checked, the interface list is read once and kept on $pfb. */
	public function testLocalNetworksAreLookedUpOncePerProcess(): void
	{
		$GLOBALS['pfb_test_interface_list_calls'] = 0;
		foreach (['2001:db8:100:1::2', '198.51.100.40', '8.8.8.8'] as $host) {
			$reason = '';
			$pinned = '';
			pfb_feed_host_allowed($host, $reason, $pinned);
		}

		$this->assertSame(1, $GLOBALS['pfb_test_interface_list_calls'], 'the interface list is read once per process');
	}

	/** pfSense's own gateway rule decides, read from the interfaces' settings instead of a seeded list. */
	public function testGatewaySettingsDecideWhichInterfacesAreLocal(): void
	{
		unset($GLOBALS['pfb_test_interfaces_with_gateway'], $GLOBALS['pfb_test_interfaces_with_gatewayv6']);
		config_set_path('interfaces', [
			'wan' => ['if' => 'igb0', 'ipaddr' => '203.0.113.9', 'gateway' => 'WAN_GW'],
			'lan' => ['if' => 'igb1', 'ipaddr' => '192.168.1.1', 'ipaddrv6' => 'track6'],
			'dmz' => ['if' => 'igb2', 'ipaddr' => '198.51.100.33'],
			'ovpnc1' => ['if' => 'ovpnc1', 'ipaddr' => '192.0.2.1'],
			'wg0' => ['if' => 'tun_wg0', 'ipaddr' => '203.0.114.1'],
			'v6only' => ['if' => 'igb3', 'ipaddr' => '203.0.115.1', 'ipaddrv6' => 'slaac'],
		]);
		$verdicts = [];
		foreach (['203.0.113.10', '2001:db8:100:1::2', '198.51.100.40', '192.0.2.50', '203.0.114.50', '203.0.115.10'] as $address) {
			$verdicts[$address] = $this->guard($address, null, '')[0];
		}

		$this->assertSame([
			'203.0.113.10' => TRUE,
			'2001:db8:100:1::2' => FALSE,
			'198.51.100.40' => FALSE,
			'192.0.2.50' => TRUE,
			'203.0.114.50' => FALSE,
			'203.0.115.10' => TRUE,
		], $verdicts);
	}

	/** @return array<string, array{0: array<string, string>, 1: bool}> an interface's settings, whether its network counts as local */
	public static function interfaceSettings(): array
	{
		return [
			'DHCP, no gateway known at the moment' => [['ipaddr' => 'dhcp'], FALSE],
			'PPPoE' => [['ipaddr' => 'pppoe'], FALSE],
			'PPTP' => [['ipaddr' => 'pptp'], FALSE],
			'L2TP' => [['ipaddr' => 'l2tp'], FALSE],
			'PPP' => [['ipaddr' => 'ppp'], FALSE],
			'DHCPv6' => [['ipaddr' => '203.0.116.1', 'ipaddrv6' => 'dhcp6'], FALSE],
			'SLAAC' => [['ipaddr' => '203.0.116.1', 'ipaddrv6' => 'slaac'], FALSE],
			'6rd' => [['ipaddr' => '203.0.116.1', 'ipaddrv6' => '6rd'], FALSE],
			'6to4' => [['ipaddr' => '203.0.116.1', 'ipaddrv6' => '6to4'], FALSE],
			'static address, Track Interface' => [['ipaddr' => '203.0.116.1', 'ipaddrv6' => 'track6'], TRUE],
			'static address only' => [['ipaddr' => '203.0.116.1'], TRUE],
		];
	}

	/**
	 * An interface that gets its address from upstream is an uplink even while its gateway is unknown.
	 *
	 * @param array<string, string> $settings
	 */
	#[DataProvider('interfaceSettings')]
	public function testAnInterfaceWithAnAddressFromUpstreamIsNeverLocal(array $settings, bool $local): void
	{
		unset($GLOBALS['pfb_test_interfaces_with_gateway'], $GLOBALS['pfb_test_interfaces_with_gatewayv6']);
		config_set_path('interfaces', ['opt1' => ['if' => 'igb4'] + $settings]);
		config_set_path('virtualip/vip', []);
		$GLOBALS['pfb_test_interfaces'] = ['opt1' => 'OPT1'];
		$GLOBALS['pfb_test_interface_ip'] = ['opt1' => '203.0.116.1'];
		$GLOBALS['pfb_test_interface_subnet'] = ['opt1' => '24'];
		$GLOBALS['pfb_test_configured_ipv6'] = ['opt1' => '2001:db8:116::1'];
		$GLOBALS['pfb_test_interface_subnetv6'] = ['opt1' => '64'];

		$this->assertSame([!$local, !$local], [
			$this->guard('203.0.116.50', null, '')[0],
			$this->guard('2001:db8:116::50', null, '')[0],
		], 'a neighbour by IPv4 and by IPv6: allowed on an uplink, refused on a local network');
		$this->assertFalse($this->guard('192.168.77.5', null, '')[0], 'a private address is refused whatever the interface is');
	}

	/** With the filter off, a LAN host is accepted and the interface list is not read. */
	public function testLocalNetworksAreNotLookedUpWhileTheFilterIsOff(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_feed_internal_filter', 'off');
		unset($GLOBALS['pfb']['feed_local_networks']);
		$GLOBALS['pfb_test_interface_list_calls'] = 0;
		$GLOBALS['pfb_test_resolve_map']['lan.feed.example.'] = [
			['type' => 'AAAA', 'data' => '2001:db8:100:1::2'],
		];

		$accepted = pfb_filter('http://lan.feed.example/list.txt', PFB_FILTER_URL, 'local-network', '', false);

		$this->assertTrue($accepted);
		$this->assertSame(0, $GLOBALS['pfb_test_interface_list_calls'], 'the filter being off skips the interface list');
		$this->assertFalse(isset($GLOBALS['pfb']['feed_local_networks']));
	}
}
