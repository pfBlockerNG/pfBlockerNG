<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: Standalone mode forwarding to the System DNS servers is refused when there is none to forward to (none in System >
 * General Setup, only loopback, and no learned one that may override them): Core would not take over from the Resolver.
 */
#[CoversFunction('pfb_validate_dns_forwarding_post')]
final class PfbDnsStandaloneServersValidationTest extends TestCase
{
	private const POST = ['pfb_dns' => 'on', 'pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'system', 'pfb_dns_custom_servers' => '', 'pfb_dns_transport' => 'normal',
		'pfb_dns_cache_max' => '3600', 'pfb_dns_cache_size' => '10000'];

	private array $saved = [];

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb_test_dynamic_nameservers'] ?? NULL, $GLOBALS['pfb_test_configured_ip_addresses'] ?? NULL];
		$GLOBALS['config'] = ['system' => ['dnsserver' => ['192.0.2.53']]];
		$GLOBALS['pfb_test_dynamic_nameservers'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb_test_dynamic_nameservers'], $GLOBALS['pfb_test_configured_ip_addresses']] = $this->saved;
	}

	public function testStandaloneWithTheSystemServersNeedsOneThatIsNotLoopback(): void
	{
		// Given a System server: Standalone is accepted
		$this->assertSame([], pfb_validate_dns_forwarding_post(self::POST), 'before: a System server to forward to');

		// When the System servers are only loopback, or none: Standalone is refused, Unbound mode is not
		foreach ([['127.0.0.1', '::1'], []] as $servers) {
			config_set_path('system/dnsserver', $servers);
			$this->assertCount(1, pfb_validate_dns_forwarding_post(self::POST), 'Standalone with System servers ' . json_encode($servers));
			$this->assertSame([], pfb_validate_dns_forwarding_post(['pfb_dns_mode' => 'unbound'] + self::POST), 'Unbound mode needs none');
		}

		// When the only System server is one of the box's own addresses: it is pfB-DNS itself, so Standalone is refused
		config_set_path('system/dnsserver', ['192.0.2.1']);
		$GLOBALS['pfb_test_configured_ip_addresses'] = ['lan' => '192.0.2.1'];
		$this->assertCount(1, pfb_validate_dns_forwarding_post(self::POST), 'a System server that is the box itself');
		config_set_path('system/dnsserver', []);

		// When a learned server may override the System ones: Standalone forwards to it
		$GLOBALS['pfb_test_dynamic_nameservers'] = ['198.51.100.53'];
		$this->assertCount(1, pfb_validate_dns_forwarding_post(self::POST), 'a learned server that may not override is not used');
		config_set_path('system/dnsallowoverride', TRUE);
		$this->assertSame([], pfb_validate_dns_forwarding_post(self::POST));
	}

	public function testSecondServerDelayMustBeAWholeNumberInRange(): void
	{
		foreach (['0', '50', '5000'] as $value) {
			$this->assertSame([], pfb_validate_dns_forwarding_post(['pfb_dns_second_server_delay' => $value] + self::POST), $value);
		}
		foreach (['', '-1', '5001', '0.5', ['50']] as $value) {
			$this->assertCount(1, pfb_validate_dns_forwarding_post(['pfb_dns_second_server_delay' => $value] + self::POST), json_encode($value));
		}
	}

	public function testTurningPfbDnsOffIsNeverRefusedForWantOfAStandaloneServer(): void
	{
		// Given Standalone mode with no server to forward to, System or Custom
		config_set_path('system/dnsserver', []);
		foreach (['system', 'custom'] as $servers) {
			$post = ['pfb_dns_servers' => $servers] + self::POST;
			$this->assertCount(1, pfb_validate_dns_forwarding_post($post), "before: Standalone with no {$servers} server is refused");

			// When the form turns pfB-DNS off: the operator gets the Resolver back, so nothing is refused
			$this->assertSame([], pfb_validate_dns_forwarding_post(['pfb_dns' => ''] + $post), "pfB-DNS off, {$servers} servers");
		}
	}
}
