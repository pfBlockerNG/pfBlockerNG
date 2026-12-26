<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: an encrypted System transport leaves out the servers learned from DHCP, PPP or OpenVPN (Core forwards to none of
 * them), so with only learned servers Standalone mode has none to forward to: the save refuses it, and the package does not count on
 * Core serving it.
 */
#[CoversFunction('pfb_dns_system_server_usable')]
#[CoversFunction('pfb_validate_dns_forwarding_post')]
#[CoversFunction('pfb_dns_proxy_standalone_serves')]
final class PfbDnsEncryptedLearnedServersTest extends TestCase
{
	private const POST = ['pfb_dns' => 'on', 'pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'system', 'pfb_dns_transport' => 'normal',
		'pfb_dns_cache_max' => '3600', 'pfb_dns_cache_size' => '10000'];

	private array $saved = [];

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb_test_dynamic_nameservers'] ?? NULL, $GLOBALS['pfb'] ?? NULL];
		$GLOBALS['config'] = ['system' => ['dnsserver' => [], 'dnsallowoverride' => TRUE]];
		$GLOBALS['pfb_test_dynamic_nameservers'] = ['198.51.100.53'];
		$GLOBALS['pfb'] = ['enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'outpostdir' => '/nonexistent'];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb_test_dynamic_nameservers'], $GLOBALS['pfb']] = $this->saved;
	}

	public function testWithOnlyLearnedServersStandaloneNeedsTheNormalSystemTransport(): void
	{
		// Given only a learned server, which may override the System ones, and Standalone mode with the System servers
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		PfbConfig::write('dns/pfb_dns_servers', 'system');
		PfbConfig::write('dns/pfb_dns_transport', 'normal');
		$this->assertSame([], pfb_validate_dns_forwarding_post(self::POST), 'before: Normal forwards to the learned server');
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Core serves Standalone over Normal');

		foreach (['auto', 'doq', 'doh', 'dot'] as $transport) {
			// When the System transport is encrypted: the learned server is left out, so there is none to forward to
			$this->assertCount(1, pfb_validate_dns_forwarding_post(['pfb_dns_transport' => $transport] + self::POST), "a save with {$transport}");
			PfbConfig::write('dns/pfb_dns_transport', $transport);
			$this->assertFalse(pfb_dns_proxy_standalone_serves(), "Core does not serve Standalone with {$transport} stored");
		}

		// When a System server is set as well: encrypted, Standalone forwards to it
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->assertSame([], pfb_validate_dns_forwarding_post(['pfb_dns_transport' => 'dot'] + self::POST), 'a System server over DoT');
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'Core serves Standalone with a System server over DoT');
	}
}
