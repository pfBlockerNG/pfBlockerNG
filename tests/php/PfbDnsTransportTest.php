<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: pfB-DNS's Transport is Normal or Encrypted. A single transport stored before keeps its behaviour on upgrade: plain DNS
 * stays Normal, and DoT, DoH or DoQ reads as Encrypted (DoQ, DoH3, DoH2, then DoT). The page offers and accepts only the two, and a
 * custom server given as a DoH URL needs Encrypted.
 */
#[CoversFunction('pfb_validate_dns_forwarding_post')]
final class PfbDnsTransportTest extends TestCase
{
	private const POST = ['pfb_dns' => 'on', 'pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_custom_servers' => '192.0.2.53',
		'pfb_dns_transport' => 'encrypted', 'pfb_dns_cache_max' => '3600', 'pfb_dns_cache_size' => '10000'];

	private mixed $saved = NULL;

	protected function setUp(): void
	{
		$this->saved = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->saved;
	}

	public function testAStoredTransportReadsAsNormalOrEncrypted(): void
	{
		$key = PFB_SECTIONS['dns'] . '/pfb_dns_transport';
		$this->assertSame('normal', PfbConfig::read('dns/pfb_dns_transport'), 'nothing stored: Normal, as before');
		foreach (['normal' => 'normal', 'dot' => 'encrypted', 'doh' => 'encrypted', 'doq' => 'encrypted', 'encrypted' => 'encrypted', 'tls' => 'normal'] as $stored => $want) {
			config_set_path($key, $stored);
			$this->assertSame($want, PfbConfig::read('dns/pfb_dns_transport'), "stored '{$stored}'");
		}
	}

	public function testThePageAcceptsOnlyNormalOrEncrypted(): void
	{
		foreach (['normal' => 0, 'encrypted' => 0, 'doq' => 1, 'dot' => 1, '' => 1] as $transport => $errors) {
			$this->assertCount($errors, pfb_validate_dns_forwarding_post(['pfb_dns_transport' => $transport] + self::POST), "Transport '{$transport}'");
		}
	}

	public function testADoHURLIsACustomServerOnlyWhenEncrypted(): void
	{
		$post = ['pfb_dns_custom_servers' => 'https://dns.example/dns-query'] + self::POST;
		$this->assertSame([], pfb_validate_dns_forwarding_post($post), 'Encrypted: a DoH URL is a server');
		$this->assertCount(1, pfb_validate_dns_forwarding_post(['pfb_dns_transport' => 'normal'] + $post), 'Normal: a DoH URL is no server');
	}
}
