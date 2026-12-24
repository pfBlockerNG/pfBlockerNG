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
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interfaces'] ?? [], $GLOBALS['pfb_test_real_interface'] ?? []];
		$GLOBALS['config'] = [
			'dhcpbackend' => 'kea',
			'dhcpd'       => ['lan' => ['staticmap' => [['hostname' => 'printer', 'domain' => '', 'ipaddr' => '192.168.1.20']]]],
			'unbound'     => ['enable' => ''],
		];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interfaces'], $GLOBALS['pfb_test_real_interface']] = $this->saved;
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
}
