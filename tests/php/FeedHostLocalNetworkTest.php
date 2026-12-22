<?php

declare(strict_types=1);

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
	private const REFUSAL = 'feed host resolves to a non-permitted address';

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

	private function clearLocalNetworks(): void
	{
		unset(
			$GLOBALS['pfb']['feed_local_networks'],
			$GLOBALS['pfb_test_interface_list_calls'],
			$GLOBALS['pfb_test_interfaces'],
			$GLOBALS['pfb_test_interfaces_with_gateway'],
			$GLOBALS['pfb_test_interfaces_with_gatewayv6'],
			$GLOBALS['pfb_test_interface_ip'],
			$GLOBALS['pfb_test_interface_subnet'],
			$GLOBALS['pfb_test_configured_ipv6'],
			$GLOBALS['pfb_test_interface_subnetv6'],
			$GLOBALS['pfb_test_gateway_interfaces'],
		);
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
	 * @return array<string, array{0: string, 1: ?array, 2: string, 3: bool, 4: string}>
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
			'static route wider than /8' => ['11.5.5.5', null, '', true, '11.5.5.5'],
			'static route wider than /16' => ['2000:db8::1', null, '', true, '2000:db8::1'],
			'exception IP v4' => ['198.51.100.40', null, '198.51.100.40', true, '198.51.100.40'],
			'exception CIDR v4' => ['198.51.100.50', null, '198.51.100.32/27', true, '198.51.100.50'],
			'exception IP v6' => [$lan, null, $lan, true, $lan],
			'exception CIDR v6' => ['2001:db8:100:1::abcd', null, '2001:db8:100:1::/64', true, '2001:db8:100:1::abcd'],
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
				'multi.example', $both('8.8.8.8', $lan, 'A', 'AAAA'), '', false, '',
			],
			'excepted private and unlisted other private' => [
				'multi.example', $both($private, '172.16.9.9', 'A', 'A'), $private, false, '',
			],
			'excepted private and the firewall own address' => [
				'multi.example', $both($private, '203.0.113.9', 'A', 'A'), $private, false, '',
			],
			'internet first and excepted private second pins the first' => [
				'multi.example', $both('8.8.8.8', $private, 'A', 'A'), $private, true, '8.8.8.8',
			],
		];
	}

	/** @param list<array{type: string, data: string}>|null $records */
	#[DataProvider('localNetworkProvider')]
	public function testFeedHostOnThisBox(string $host, ?array $records, string $allowlist, bool $allowed, string $pinned): void
	{
		[$gotAllowed, $reason, $gotPinned] = $this->guard($host, $records, $allowlist);

		$this->assertSame($allowed, $gotAllowed, $allowed ? 'the host must be allowed' : 'the host must be refused');
		$this->assertSame($allowed ? '' : self::REFUSAL, $reason);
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
		$this->assertCount(6, $GLOBALS['pfb']['feed_local_networks'] ?? [], 'LAN v4 and v6, DMZ, WireGuard and the two routes behind the LAN router');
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
