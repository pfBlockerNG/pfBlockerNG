<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: config.xml never records pfB-DNS's takeover, so what PHP reads about pfB-DNS in Unbound mode follows the switches Core
 * serves it by (pfBlockerNG and pfB-DNS on, the Resolver enabled), never a Resolver moved in config.xml: Status counts a running Core
 * as pfB-DNS launched, and DNSBL as hosted in it.
 */
#[CoversFunction('pfb_dns_proxy_launched')]
#[CoversFunction('pfb_dns_proxy_hosts_module')]
#[CoversFunction('pfb_dns_proxy_unbound_serves')]
final class DnsProxyUnboundModeServesTest extends TestCase
{
	private array $saved = [];

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_valid_pids'] ?? NULL];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'active_interface' => 'lan']];
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On,
			'unbound_state' => PfbToggle::On, 'dnsbl' => PfbToggle::On]);
		$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => TRUE];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_valid_pids']] = $this->saved;
	}

	public function testUnboundModeWithEverySwitchOnIsServedWithNoMoveInConfigXml(): void
	{
		$this->assertSame('', (string) config_get_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved', ''), 'before: nothing moved in config.xml');

		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'Core serves pfB-DNS in Unbound mode');
		$this->assertTrue(pfb_dns_proxy_launched(), 'a running Core counts as pfB-DNS launched');
		$this->assertTrue(pfb_dns_proxy_hosts_module(), 'DNSBL runs in it');
	}

	/** @return iterable<string, array{0: string}> the runtime switch that turns Unbound-mode pfB-DNS off */
	public static function offSwitches(): iterable
	{
		yield 'pfBlockerNG off'      => ['enable'];
		yield 'pfB-DNS off'          => ['pfb_dns'];
		yield 'the Resolver disabled' => ['unbound_state'];
	}

	#[DataProvider('offSwitches')]
	public function testEachSwitchOffLeavesUnboundModeUnserved(string $switch): void
	{
		$GLOBALS['pfb'][$switch] = PfbToggle::Off;

		$this->assertFalse(pfb_dns_proxy_unbound_serves());
		$this->assertFalse(pfb_dns_proxy_launched(), 'a running Core does not count as pfB-DNS launched');
		$this->assertFalse(pfb_dns_proxy_hosts_module());
	}
}
