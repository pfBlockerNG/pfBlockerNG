<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: the DNS platform data hands Core the DHCP names pfSense's Resolver would register, and no others: the static mappings
 * only with "Register DHCP static mappings" (unbound/regdhcpstatic), Kea's leases only with "Register DHCP leases" (unbound/regdhcp).
 */
#[CoversFunction('pfb_core_dns_platform')]
final class PfbCoreDnsPlatformRegistrationTest extends TestCase
{
	private array $saved = [];

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interfaces'] ?? [], $GLOBALS['pfb_test_real_interface'] ?? [],
			$GLOBALS['pfb_test_interfaces_with_gateway'] ?? [], $GLOBALS['pfb_test_interfaces_with_gatewayv6'] ?? []];
		$GLOBALS['config'] = [
			'dhcpbackend' => 'kea',
			'dhcpd'       => ['lan' => ['staticmap' => [['hostname' => 'printer', 'domain' => '', 'ipaddr' => '192.168.1.20']]]],
			'unbound'     => ['enable' => ''],
		];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interfaces'], $GLOBALS['pfb_test_real_interface'],
			$GLOBALS['pfb_test_interfaces_with_gateway'], $GLOBALS['pfb_test_interfaces_with_gatewayv6']] = $this->saved;
	}

	public function testTheDhcpNamesFollowTheResolversRegistrationOptions(): void
	{
		// Given both registration options off: no static mapping and no lease source is handed to Core
		$platform = pfb_core_dns_platform();
		$this->assertSame([], $platform['staticMaps'], 'static mappings are not registered');
		$this->assertSame([], (array) $platform['kea'], 'leases are not registered');

		// When "Register DHCP static mappings" is on: the mappings are handed over, leases still not
		config_set_path('unbound/regdhcpstatic', TRUE);
		$platform = pfb_core_dns_platform();
		$this->assertSame([['hostname' => 'printer', 'domain' => '', 'address' => '192.168.1.20']], $platform['staticMaps']);
		$this->assertSame([], (array) $platform['kea'], 'leases are still not registered');

		// When "Register DHCP leases" is on too: Kea's lease sources are handed over
		config_set_path('unbound/regdhcp', TRUE);
		$this->assertSame(['socket4', 'socket6', 'file4', 'file6'], array_keys((array) pfb_core_dns_platform()['kea']));
	}

	public function testEachInterfaceNamesItsDevice(): void
	{
		// #5744: pf's rules name an interface by its device, and the settings by its token
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_real_interface'] = ['lan' => 'vtnet1'];
		$interfaces = pfb_core_dns_platform()['interfaces'];
		$this->assertSame('vtnet1', $interfaces['lan']['device'] ?? NULL);
		$this->assertArrayNotHasKey('device', $interfaces['lo0'], 'a token that is no configured interface has none');
	}

	public function testEachInterfaceTellsWhetherItIsInternalAndWhetherABridgeHasIt(): void
	{
		// #5744: the networks of an interface without a gateway are never denied, and a bridge's members share its clients
		$GLOBALS['pfb_test_interfaces'] = ['wan' => 'WAN', 'wan6' => 'WAN6', 'lan' => 'LAN', 'opt1' => 'MEMBER', 'opt2' => 'BRIDGE'];
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'vtnet0', 'wan6' => 'vtnet9', 'lan' => 'vtnet1', 'opt1' => 'vtnet2', 'opt2' => 'bridge0'];
		$GLOBALS['pfb_test_interfaces_with_gateway'] = ['wan'];
		$GLOBALS['pfb_test_interfaces_with_gatewayv6'] = ['wan6'];
		config_set_path('bridges/bridged', [['members' => 'opt1,opt3', 'bridgeif' => 'bridge0']]);
		$facts = array_map(static fn(array $i): array => [$i['internal'], $i['bridged']], array_filter(pfb_core_dns_platform()['interfaces'], static fn(array $i): bool => isset($i['device'])));
		$this->assertSame(['wan' => [FALSE, FALSE], 'wan6' => [FALSE, FALSE], 'lan' => [TRUE, FALSE], 'opt1' => [TRUE, TRUE], 'opt2' => [TRUE, TRUE]], $facts);
	}

	public function testTheSystemsDomainIsLocalByTheResolversZoneType(): void
	{
		// #4357: Unbound resolves an unknown name of the system's domain as any other with these types, and a stored type that is none of
		// pfSense's is Transparent there; with every other type the name goes nowhere
		$local = [];
		foreach ([NULL, 'transparent', 'typetransparent', 'inform', 'nodefault', 'bogus', 'static', 'deny', 'refuse', 'redirect', 'inform_deny'] as $type) {
			config_set_path('unbound/system_domain_local_zone_type', $type);
			$local[$type ?? 'not stored'] = pfb_core_dns_platform()['system']['domainLocal'];
		}
		$this->assertSame(['not stored' => FALSE, 'transparent' => FALSE, 'typetransparent' => FALSE, 'inform' => FALSE, 'nodefault' => FALSE, 'bogus' => FALSE,
			'static' => TRUE, 'deny' => TRUE, 'refuse' => TRUE, 'redirect' => TRUE, 'inform_deny' => TRUE], $local);

		// With "Disable Auto-added Host Entries" pfSense leaves the stored type unread and writes no zone for the domain
		config_set_path('unbound/system_domain_local_zone_type', 'static');
		config_set_path('unbound/disable_auto_added_host_entries', '');
		$this->assertFalse(pfb_core_dns_platform()['system']['domainLocal'], 'the zone type is not in effect');
	}
}
