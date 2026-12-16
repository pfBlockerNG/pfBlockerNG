<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

if (!function_exists('dhcp_is_backend')) {
	function dhcp_is_backend($backend) { return FALSE; }
}
if (!function_exists('system_get_kea4leases')) {
	function system_get_kea4leases() { return ['lease' => [['ip' => '192.168.89.30', 'hostname' => 'laptop']]]; }
}

/**
 * issue #4724: the dns op also answers what pfSense calls the things a firewall event names: each interface's device with its
 * description, and the names of the addresses and the port forwards' targets it knows.
 */
#[CoversFunction('pfb_core_firewall_platform')]
final class CoreSettingsDnsOpFirewallTest extends TestCase
{
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['config', 'pfb_test_interfaces', 'pfb_test_real_interface'] as $name) {
			$this->saved[$name] = $GLOBALS[$name] ?? NULL;
		}
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => $value) {
			$GLOBALS[$name] = $value;
		}
	}

	public function testTheDnsOpNamesTheDevicesAndTheClients(): void
	{
		$GLOBALS['config'] = [
			'dhcpd'      => ['lan' => ['staticmap' => [['hostname' => 'NAS', 'ipaddr' => '192.168.89.15']]]],
			'nat'        => ['rule' => [['target' => '192.168.89.15', 'local-port' => '8080', 'descr' => 'Web "new"']]],
		];
		$GLOBALS['pfb_test_interfaces'] = ['wan' => 'Fibre', 'lan' => 'Home', 'opt1' => 'Not there'];
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'em0', 'lan' => 'em1', 'opt1' => NULL];

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []);

		$this->assertSame(1, $reply['version'] ?? NULL, json_encode($reply));
		$this->assertSame(['em0' => 'Fibre', 'em1' => 'Home'], (array) $reply['firewall']['interfaces']);
		$clients = (array) $reply['firewall']['clients'];
		$this->assertSame('nas', $clients['192.168.89.15']);
		$this->assertSame('web "new"', $clients['192.168.89.15:8080']);
		$this->assertSame('laptop', $clients['192.168.89.30'], 'a DHCP lease');
	}

	public function testNoInterfaceIsStillAnObject(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_interfaces'] = [];

		$this->assertStringContainsString('"interfaces":{}', json_encode(pfb_core_firewall_platform()));
	}
}
