<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4410: every DNS server row carries its own transport, one of Normal, Encrypted (Auto), Encrypted (DoQ), Encrypted (DoH) and
 * Encrypted (DoT). The custom servers are rows of a transport, a Hostname, an IP Address and a description; the System servers share
 * one System Transport. A Normal row is an IP Address alone; an encrypted row an IP Address, a Hostname, or both. Core receives each
 * row as its transport, IP Address and Hostname, one per line.
 */
#[CoversFunction('pfb_validate_dns_forwarding_post')]
#[CoversFunction('pfb_dns_custom_rows_post')]
#[CoversFunction('pfb_dns_custom_rows')]
#[CoversFunction('pfb_dns_custom_rows_stored')]
#[CoversFunction('pfb_dns_custom_row_errors')]
#[CoversFunction('pfb_dns_transport_options')]
final class PfbDnsServerRowsTest extends TestCase
{
	private const POST = ['pfb_dns' => 'on', 'pfb_dns_mode' => 'standalone', 'pfb_dns_servers' => 'custom', 'pfb_dns_transport' => 'normal',
		'pfb_dns_server_transport-0' => 'dot', 'pfb_dns_server_host-0' => '', 'pfb_dns_server_address-0' => '192.0.2.53',
		'pfb_dns_server_descr-0' => 'resolver', 'pfb_dns_cache_max' => '3600', 'pfb_dns_cache_size' => '10000'];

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
			$this->assertCount($errors, pfb_validate_dns_forwarding_post(['pfb_dns_transport' => $transport] + self::POST), "System Transport '{$transport}'");
		}
	}

	public function testEachRowIsPostedTrimmedANormalRowDropsItsHostnameAndARowWithNeitherIsNone(): void
	{
		// Given an encrypted row of each combination, a Normal row still posting a Hostname (hidden on the page), an encrypted row with
		// neither, and a Normal row with no IP Address
		$post = ['pfb_dns_server_transport-3' => 'doh', 'pfb_dns_server_host-3' => ' dns.example:8443 ', 'pfb_dns_server_address-3' => '',
			'pfb_dns_server_descr-3' => '',
			'pfb_dns_server_transport-5' => 'dot', 'pfb_dns_server_host-5' => ' dns.quad9.net ', 'pfb_dns_server_address-5' => ' 9.9.9.9 ',
			'pfb_dns_server_descr-5' => 'Quad9',
			'pfb_dns_server_transport-6' => 'normal', 'pfb_dns_server_host-6' => 'left.example', 'pfb_dns_server_address-6' => '192.0.2.54',
			'pfb_dns_server_descr-6' => '',
			'pfb_dns_server_transport-7' => 'dot', 'pfb_dns_server_host-7' => ' ', 'pfb_dns_server_address-7' => '  ', 'pfb_dns_server_descr-7' => 'blank',
			'pfb_dns_server_transport-8' => 'normal', 'pfb_dns_server_host-8' => 'dns.example', 'pfb_dns_server_address-8' => '',
			'pfb_dns_server_descr-8' => 'a Hostname alone'] + self::POST;

		// Then each row is kept in row order, trimmed; each Normal row without its Hostname; the encrypted row with neither is none, the
		// Normal one is kept for the save to refuse
		$this->assertSame([
			['transport' => 'dot', 'host' => '', 'address' => '192.0.2.53', 'descr' => 'resolver'],
			['transport' => 'doh', 'host' => 'dns.example:8443', 'address' => '', 'descr' => ''],
			['transport' => 'dot', 'host' => 'dns.quad9.net', 'address' => '9.9.9.9', 'descr' => 'Quad9'],
			['transport' => 'normal', 'host' => '', 'address' => '192.0.2.54', 'descr' => ''],
			['transport' => 'normal', 'host' => '', 'address' => '', 'descr' => 'a Hostname alone'],
		], pfb_dns_custom_rows_post($post));
	}

	public function testEachRowIsValidatedWithItsOwnTransport(): void
	{
		foreach ([
			// an encrypted row: an IP Address, a Hostname, or both
			['dot', '', '9.9.9.9', 0], ['dot', 'dns.quad9.net', '', 0], ['dot', 'dns.quad9.net', '9.9.9.9', 0], ['doq', 'dns.example', '2620:fe::fe', 0],
			// the IP Address is one IPv4 or IPv6 address, nothing else; no zone, which Core cannot forward to
			['dot', '', 'fe80::1%em0', 1], ['normal', '', 'fe80::1%em0', 1], ['dot', '', '192.0.2.53:853', 1], ['dot', '', '[2620:fe::fe]:853', 1], ['dot', '', 'dns.quad9.net', 1], ['dot', '', '9.9.9.9 1.1.1.1', 1],
			// the Hostname is a DNS hostname, never an IP address or a URL; with Encrypted (DoH) or (Auto) it may carry DoH's port
			['dot', '9.9.9.9', '', 1], ['doh', '2620:fe::fe', '', 1], ['dot', 'localhost', '', 1], ['dot', 'not a name', '', 1],
			['doh', 'https://dns.example/dns-query', '', 1], ['auto', 'https://dns.example/dns-query', '', 1],
			['doh', 'dns.example:8443', '', 0], ['auto', 'dns.example:8443', '192.0.2.1', 0], ['doh', 'dns.example:0', '', 1],
			['doh', 'dns.example:65536', '', 1], ['doh', 'dns.example:x', '', 1], ['dot', 'dns.example:853', '', 1], ['doq', 'dns.example:853', '', 1],
			['doh', '9.9.9.9:443', '', 1],
			// a hostname with its trailing dot, alone or with DoH's port
			['dot', 'dns.quad9.net.', '', 0], ['doh', 'dns.quad9.net.:8443', '', 0],
			// a Normal row is an IP Address alone, its Hostname dropped; without an IP Address it is refused
			['normal', 'dns.example', '', 1], ['normal', '', '192.0.2.53', 0], ['normal', 'not a name', '192.0.2.53', 0], ['normal', '', '[2001:db8::1]:8443', 1],
			// a transport not on the list
			['encrypted', '', '192.0.2.53', 1],
		] as [$transport, $host, $address, $errors]) {
			$post = ['pfb_dns_server_transport-0' => $transport, 'pfb_dns_server_host-0' => $host, 'pfb_dns_server_address-0' => $address] + self::POST;
			$this->assertCount($errors, pfb_validate_dns_forwarding_post($post), "'{$host}' '{$address}' over '{$transport}'");
		}
	}

	public function testARowsErrorNamesTheRow(): void
	{
		$post = ['pfb_dns_server_transport-1' => 'dot', 'pfb_dns_server_host-1' => '9.9.9.9', 'pfb_dns_server_address-1' => ''] + self::POST;
		$this->assertSame(['Forwarding: custom server 2: Hostname "9.9.9.9" is not valid. Enter a full DNS name without a port, for example dns.example.net. An IP address is not accepted.'], pfb_validate_dns_forwarding_post($post));
	}

	public function testANormalRowWithoutAnIPAddressIsRefusedNamingTheRow(): void
	{
		foreach (['a Description' => ['', 'office'], 'a Description and a hidden Hostname' => ['dns.example', 'office']] as $with => [$host, $descr]) {
			$post = ['pfb_dns_server_transport-1' => 'normal', 'pfb_dns_server_host-1' => $host, 'pfb_dns_server_address-1' => ' ',
				'pfb_dns_server_descr-1' => $descr] + self::POST;
			$this->assertSame(['Forwarding: custom server 2: IP Address is required for a Normal server.'], pfb_validate_dns_forwarding_post($post),
				"a Normal row with {$with} and no IP Address");
		}
	}

	public function testStandaloneCustomNeedsARow(): void
	{
		$post = self::POST;
		unset($post['pfb_dns_server_transport-0'], $post['pfb_dns_server_host-0'], $post['pfb_dns_server_address-0'], $post['pfb_dns_server_descr-0']);
		$this->assertCount(1, pfb_validate_dns_forwarding_post($post));
	}

	public function testAnObliviousRowKeepsItsTargetAndRelayThroughSaveAndProjection(): void
	{
		$post = ['pfb_dns_server_transport-0' => 'odoh', 'pfb_dns_server_host-0' => ' target.example ',
		    'pfb_dns_server_relay-0' => ' https://relay.example:8443/proxy ', 'pfb_dns_server_address-0' => ''] + self::POST;
		$this->assertSame([], pfb_validate_dns_forwarding_post($post));
		$rows = pfb_dns_custom_rows_post($post);
		$this->assertSame([['transport' => 'odoh', 'host' => 'target.example', 'address' => '', 'descr' => 'resolver',
		    'relay' => 'https://relay.example:8443/proxy']], $rows);
		$stored = pfb_dns_custom_rows_stored($rows);
		$this->assertSame($rows, pfb_dns_custom_rows($stored));
		PfbConfig::write('dns/pfb_dns_custom_servers', $stored);
		$this->assertSame('odoh target.example https://relay.example:8443/proxy', pfb_core_pfbdns_settings()['customServers']);
	}

	public function testABlankObliviousRowIsOmittedOnSave(): void
	{
		$post = ['pfb_dns_server_transport-1' => 'odoh', 'pfb_dns_server_host-1' => ' ',
		    'pfb_dns_server_relay-1' => ' ', 'pfb_dns_server_address-1' => '', 'pfb_dns_server_descr-1' => ''] + self::POST;
		$this->assertCount(1, pfb_dns_custom_rows_post($post));
		$this->assertSame([], pfb_validate_dns_forwarding_post($post));
	}

	public function testAnIncompleteOrInvalidObliviousPairIsRefusedOnSaveAndLiveCheck(): void
	{
		foreach ([
			['', 'https://relay.example/proxy'], ['target.example', ''], ['target.example:443', 'https://relay.example/proxy'],
			['target.example', 'http://relay.example/proxy'], ['target.example', 'https://user@relay.example/proxy'],
			['target.example', 'https://relay.example/proxy?targethost=other.example'],
			['target.example', 'https://relay.example/proxy#anchor'], ['target.example', 'https://relay.example:0/proxy'],
		] as [$host, $relay]) {
			$post = ['pfb_dns_server_transport-0' => 'odoh', 'pfb_dns_server_host-0' => $host, 'pfb_dns_server_relay-0' => $relay,
			    'pfb_dns_server_address-0' => ''] + self::POST;
			$check = pfb_dns_custom_row_check(['transport' => 'odoh', 'host' => $host, 'relay' => $relay]);
			$this->assertCount(1, $check['errors'], "'{$host}' through '{$relay}'");
			$this->assertSame(['Forwarding: custom server 1: ' . $check['errors'][0]], pfb_validate_dns_forwarding_post($post));
		}
	}

	public function testTheRowsAreStoredAndReadBackAndCoreGetsEachAsItsTransportIPAddressAndHostname(): void
	{
		$rows = [['transport' => 'dot', 'host' => 'dns.quad9.net', 'address' => '9.9.9.9', 'descr' => 'Quad9 <TLS>'],
			['transport' => 'doh', 'host' => 'dns.example:8443', 'address' => '', 'descr' => ''],
			['transport' => 'normal', 'host' => '', 'address' => '192.0.2.53', 'descr' => ''],
			['transport' => 'doq', 'host' => '', 'address' => '2620:fe::fe', 'descr' => '']];
		$stored = pfb_dns_custom_rows_stored($rows);
		$this->assertSame($rows, pfb_dns_custom_rows($stored), 'stored and read back');
		$this->assertSame([], pfb_dns_custom_rows(base64_encode("9.9.9.9 dns.quad9.net\n")), 'anything else stored: no row');
		$this->assertSame([], pfb_dns_custom_rows(base64_encode('[{"server":"9.9.9.9 dns.quad9.net","transport":"dot","descr":""}]')),
			'a row of one server field: no row');
		PfbConfig::write('dns/pfb_dns_custom_servers', $stored);
		PfbConfig::write('dns/pfb_dns_transport', 'doh');
		$settings = pfb_core_pfbdns_settings();
		$this->assertSame("dot 9.9.9.9 dns.quad9.net\ndoh dns.example:8443\nnormal 192.0.2.53\ndoq 2620:fe::fe", $settings['customServers']);
		$this->assertSame('doh', $settings['transport']);
	}
}
