<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

if (!function_exists('dhcp_is_backend')) {
	function dhcp_is_backend($backend) { return FALSE; }
}
if (!function_exists('system_get_kea4leases')) {
	function system_get_kea4leases() { return ['lease' => is_callable($GLOBALS['pfb_test_kea4leases'] ?? NULL) ? $GLOBALS['pfb_test_kea4leases']() : $GLOBALS['pfb_test_kea4leases'] ?? []]; }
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
		foreach (['config', 'pfb', 'pfb_test_interfaces', 'pfb_test_real_interface', 'pfb_test_kea4leases'] as $name) {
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
			'nat'        => ['rule' => [['target' => '192.168.89.15', 'local-port' => '8080', 'descr' => 'Web "new"'],
				['target' => '2001:0::1:0:0:1:1', 'local-port' => '80', 'descr' => 'Web6']]],
		];
		$GLOBALS['pfb_test_kea4leases'] = [['ip' => '192.168.89.30', 'hostname' => 'laptop']];
		$GLOBALS['pfb_test_interfaces'] = ['wan' => 'Fibre', 'lan' => 'Home', 'opt1' => 'Not there'];
		$GLOBALS['pfb_test_real_interface'] = ['wan' => 'em0', 'lan' => 'em1', 'opt1' => NULL];

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []);

		$this->assertSame(1, $reply['version'] ?? NULL, json_encode($reply));
		$this->assertSame(['enc0' => 'IPsec', 'em0' => 'Fibre', 'em1' => 'Home'], (array) $reply['firewall']['interfaces']);
		$clients = (array) $reply['firewall']['clients'];
		$this->assertSame('nas', $clients['192.168.89.15']);
		$this->assertSame('web "new"', $clients['192.168.89.15:8080']);
		$this->assertSame('web6', $clients['2001::1:0:0:1:1:80'] ?? NULL, 'the port is no part of the address');
		$this->assertSame('laptop', $clients['192.168.89.30'], 'a DHCP lease');
	}

	/** Issue #6639: both loopback addresses are the firewall, unless the user names them. */
	public function testBothLoopbackAddressesHaveTheNameOfTheFirewall(): void
	{
		$GLOBALS['config'] = ['system' => ['hostname' => 'FW', 'domain' => 'example.test']];
		$this->assertSame(['127.0.0.1' => 'fw.example.test', '::1' => 'fw.example.test'], pfb_collect_localhosts());

		$GLOBALS['config']['unbound'] = ['hosts' => [['ip' => '::1', 'descr' => 'Mine']]];
		$this->assertSame(['::1' => 'mine', '127.0.0.1' => 'fw.example.test'], pfb_collect_localhosts());
	}

	/** The facts are read every few minutes: a row that names nothing is passed over, and fails neither them nor adds a log line. */
	public function testRowsThatNameNothingArePassedOver(): void
	{
		$log = (string) tempnam(sys_get_temp_dir(), 'pfb_errlog_');
		$GLOBALS['pfb']['errlog'] = $log;
		$GLOBALS['config'] = [
			'dhcpd'      => ['lan' => ['staticmap' => ['', ['ipaddr' => '192.168.89.15', 'hostname' => 'nas'], ['hostname' => 'no-address']]], 'opt1' => ''],
			'dhcpdv6'    => ['lan' => ['staticmap' => ['']]],
			'nat'        => ['rule' => ['', ['target' => ['network' => 'lan'], 'local-port' => '80']]],
			'unbound'    => ['hosts' => ['', ['ip' => '192.168.89.15', 'descr' => ''], ['ip' => '192.168.89.20, 2001:DB8:0::20', 'descr' => 'Printer']]],
			'virtualip'  => ['vip' => ['']],
		];
		$GLOBALS['pfb_test_kea4leases'] = [['ip' => '192.168.89.30', 'hostname' => "John's-iPhone"], ['ip' => '192.168.89.31', 'hostname' => 'laptop']];

		try {
			$clients = (array) pfb_core_firewall_platform()['clients'];

			unset($clients['127.0.0.1'], $clients['::1']);
			$this->assertSame(['192.168.89.31' => 'laptop', '192.168.89.15' => 'nas', '192.168.89.20' => 'printer', '2001:db8::20' => 'printer'], $clients);
			$this->assertSame('', file_get_contents($log));
		} finally {
			unlink($log);
		}
	}

	/** pfB-DNS serves by the same answer: clients that cannot be named never cost it its facts. */
	public function testClientsThatCannotBeReadLeaveTheDnsFacts(): void
	{
		$log = (string) tempnam(sys_get_temp_dir(), 'pfb_errlog_');
		$GLOBALS['pfb']['errlog'] = $log;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_kea4leases'] = static fn(): array => throw new RuntimeException('no control socket');

		try {
			$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'dns'], '/nonexistent', static fn(): array => []);

			$this->assertArrayHasKey('resolver', $reply['dns'] ?? [], json_encode($reply));
			$this->assertSame([], (array) $reply['firewall']['clients']);
			$this->assertStringContainsString('no control socket', (string) file_get_contents($log));
		} finally {
			unlink($log);
		}
	}
}
