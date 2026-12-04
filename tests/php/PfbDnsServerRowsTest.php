<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: every DNS server row carries its own transport, one of Normal, Encrypted (Auto), Encrypted (DoQ), Encrypted (DoH) and
 * Encrypted (DoT). The custom servers are rows (server, transport, description); the System servers share one System transport. Core
 * receives each row as its transport and its server, one per line.
 */
#[CoversFunction('pfb_validate_dns_forwarding_post')]
#[CoversFunction('pfb_dns_custom_rows_post')]
#[CoversFunction('pfb_dns_custom_rows')]
#[CoversFunction('pfb_dns_custom_rows_stored')]
#[CoversFunction('pfb_dns_transport_options')]
final class PfbDnsServerRowsTest extends TestCase
{
	private const POST = ['pfb_dns' => 'on', 'pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_transport' => 'normal',
		'pfb_dns_server-0' => '192.0.2.53', 'pfb_dns_server_transport-0' => 'dot', 'pfb_dns_server_descr-0' => 'resolver',
		'pfb_dns_cache_max' => '3600', 'pfb_dns_cache_size' => '10000'];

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

	public function testThereAreFiveTransportOptions(): void
	{
		$this->assertSame(['normal' => 'Normal', 'auto' => 'Encrypted (Auto)', 'doq' => 'Encrypted (DoQ)', 'doh' => 'Encrypted (DoH)',
			'dot' => 'Encrypted (DoT)'], pfb_dns_transport_options());
	}

	public function testTheStoredSystemTransportIsOneOfTheFive(): void
	{
		$key = PFB_SECTIONS['dns'] . '/pfb_dns_transport';
		$this->assertSame('normal', PfbConfig::read('dns/pfb_dns_transport'), 'nothing stored: Normal');
		foreach (['normal' => 'normal', 'auto' => 'auto', 'doq' => 'doq', 'doh' => 'doh', 'dot' => 'dot', 'encrypted' => 'normal', 'tls' => 'normal'] as $stored => $want) {
			config_set_path($key, $stored);
			$this->assertSame($want, PfbConfig::read('dns/pfb_dns_transport'), "stored '{$stored}'");
		}
	}

	public function testThePageAcceptsTheFiveSystemTransports(): void
	{
		foreach (['normal' => 0, 'auto' => 0, 'doq' => 0, 'doh' => 0, 'dot' => 0, 'encrypted' => 1, '' => 1] as $transport => $errors) {
			$this->assertCount($errors, pfb_validate_dns_forwarding_post(['pfb_dns_transport' => $transport] + self::POST), "System transport '{$transport}'");
		}
	}

	public function testTheRowsArePostedServerTransportAndDescriptionAndABlankServerIsNoRow(): void
	{
		$post = ['pfb_dns_server-3' => 'https://dns.example/q', 'pfb_dns_server_transport-3' => 'doh', 'pfb_dns_server_descr-3' => '',
			'pfb_dns_server-7' => '  ', 'pfb_dns_server_transport-7' => 'dot', 'pfb_dns_server_descr-7' => 'blank'] + self::POST;
		$this->assertSame([
			['server' => '192.0.2.53', 'transport' => 'dot', 'descr' => 'resolver'],
			['server' => 'https://dns.example/q', 'transport' => 'doh', 'descr' => ''],
		], pfb_dns_custom_rows_post($post));
	}

	public function testAPastedTabStillSeparatesTheAddressFromItsHostName(): void
	{
		$post = ['pfb_dns_server-0' => "9.9.9.9\tdns.quad9.net"] + self::POST;
		$this->assertSame('9.9.9.9 dns.quad9.net', pfb_dns_custom_rows_post($post)[0]['server']);
	}

	public function testEachRowIsValidatedWithItsOwnTransport(): void
	{
		foreach ([
			['9.9.9.9 dns.quad9.net', 'dot', 0], ['dns.example', 'doq', 0], ['[2001:db8::1]:8443', 'normal', 0],
			['https://dns.example/dns-query', 'auto', 0], ['https://dns.example/dns-query', 'doh', 0],
			['https://dns.example/dns-query', 'doq', 1], ['https://dns.example/dns-query', 'dot', 1], ['https://dns.example/dns-query', 'normal', 1],
			['not an entry at all', 'dot', 1], ['192.0.2.53', 'encrypted', 1],
		] as [$server, $transport, $errors]) {
			$post = ['pfb_dns_server-0' => $server, 'pfb_dns_server_transport-0' => $transport] + self::POST;
			$this->assertCount($errors, pfb_validate_dns_forwarding_post($post), "'{$server}' over '{$transport}'");
		}
	}

	public function testStandaloneCustomNeedsARow(): void
	{
		$post = self::POST;
		unset($post['pfb_dns_server-0'], $post['pfb_dns_server_transport-0'], $post['pfb_dns_server_descr-0']);
		$this->assertCount(1, pfb_validate_dns_forwarding_post($post));
	}

	public function testTheRowsAreStoredAndReadBackAndCoreGetsEachAsItsTransportAndServer(): void
	{
		$rows = [['server' => '9.9.9.9 dns.quad9.net', 'transport' => 'dot', 'descr' => 'Quad9 <TLS>'],
			['server' => 'https://dns.example/q', 'transport' => 'auto', 'descr' => '']];
		$stored = pfb_dns_custom_rows_stored($rows);
		$this->assertSame($rows, pfb_dns_custom_rows($stored), 'stored and read back');
		$this->assertSame([], pfb_dns_custom_rows(base64_encode("9.9.9.9 dns.quad9.net\n")), 'anything else stored: no row');
		PfbConfig::write('dns/pfb_dns_custom_servers', $stored);
		PfbConfig::write('dns/pfb_dns_transport', 'doh');
		$settings = pfb_core_pfbdns_settings();
		$this->assertSame("dot 9.9.9.9 dns.quad9.net\nauto https://dns.example/q", $settings['customServers']);
		$this->assertSame('doh', $settings['transport']);
	}
}
