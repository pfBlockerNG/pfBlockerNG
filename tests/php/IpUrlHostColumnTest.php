<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: the host of a URL at the start of a row.
 *
 * The host ends with its column, an IPv4-mapped IPv6 host is its IPv4 address in any spelling, and leading
 * zeros never hide a number. Every address below is 93.184.216.34 (0x5db8d822) or 8.8.8.8.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpUrlHostColumnTest extends TestCase
{
	/** @return array<string, array{string, list<string>, int}> line, entries, parse failures */
	public static function rows(): array
	{
		$zeros = str_repeat('0', 400);
		return [
			// A column separator ends the host; the other columns are read as in any other row.
			'name, then user@host and address' => ['http://name.example,user@mail.example,93.184.216.34', ['93.184.216.34'], 0],
			'name, comma, address'             => ['http://name.example,93.184.216.34', ['93.184.216.34'], 0],
			'name, semicolon, address'         => ['http://name.example;93.184.216.34', ['93.184.216.34'], 0],
			'name, pipe, address'              => ['http://name.example|93.184.216.34', ['93.184.216.34'], 0],
			'name, quote, address'             => ['http://name.example"93.184.216.34', ['93.184.216.34'], 0],
			'name, single quote, address'      => ["http://name.example'93.184.216.34", ['93.184.216.34'], 0],
			'name, tag, address'               => ['http://name.example<b>93.184.216.34', ['93.184.216.34'], 0],
			'address, then a score'            => ['http://93.184.216.34,0.87', ['93.184.216.34'], 0],
			'address, then a dotted date'      => ['http://93.184.216.34|2026.12.11', ['93.184.216.34'], 0],
			'hex host, then columns'           => ['http://0x5db8d822,online,8.8.8.8', ['93.184.216.34', '8.8.8.8'], 0],
			'hex host and port, then a date'   => ['http://0x5db8d822:80,2026-12-11', ['93.184.216.34'], 0],
			'hex host in a tag'                => ['http://0x5db8d822</a>', ['93.184.216.34'], 0],
			'hex host before a tag end'        => ['http://0x5db8d822>link</a>', ['93.184.216.34'], 0],
			'invalid host, then an address'    => ['http://08.08.08.08,8.8.8.8', ['8.8.8.8'], 1],
			'name, then a version'             => ['http://name.example,1.2.3', [], 0],
			// A user name may hold a separator: a host that reads as an address up to the path stays the host.
			'separator in the user name'       => ['http://user,name@0x5db8d822/x', ['93.184.216.34'], 0],
			'address as part of the user name' => ['http://8.8.8.8,x@0x5db8d822/', ['93.184.216.34'], 0],
			'user name, host, then a column'   => ['http://8.8.8.8,x@0x5db8d822,1.1.1.1', ['93.184.216.34', '1.1.1.1'], 0],
			'user name, port, then a column'   => ['http://user,name@0x5db8d822:80,0.87', ['93.184.216.34'], 0],
			'user name before an invalid host' => ['http://user:pass,word@08.08.08.08/8', [], 1],
			'user name before a mapped host'   => ['http://user,name@[::ffff:5db8:d822]/x', ['93.184.216.34'], 0],
			'hex host, then a mail column'     => ['http://0x5db8d822,user@mail.example,8.8.8.8', ['93.184.216.34', '8.8.8.8'], 0],
			'invalid host, then a mail column' => ['http://08.08.08.08,user@mail.example', [], 1],

			// An IPv4-mapped IPv6 host, in hex or dotted form.
			'mapped host, hex'                 => ['http://[::ffff:5db8:d822]/x', ['93.184.216.34'], 0],
			'mapped host, upper case and port' => ['http://[::FFFF:5DB8:D822]:80/x', ['93.184.216.34'], 0],
			'mapped host alone'                => ['http://[::ffff:5db8:d822]', ['93.184.216.34'], 0],
			'mapped host after a user name'    => ['http://user@[::ffff:5db8:d822]/', ['93.184.216.34'], 0],
			'mapped host, address in query'    => ['http://[::ffff:5db8:d822]/?to=8.8.8.8', ['93.184.216.34', '8.8.8.8'], 0],
			'mapped host, then a column'       => ['http://[::ffff:5db8:d822],8.8.8.8', ['93.184.216.34', '8.8.8.8'], 0],
			'mapped host, dotted'              => ['http://[::ffff:93.184.216.34]/x', ['93.184.216.34'], 0],
			'plain IPv6 host'                  => ['http://[2a00:1450::5]/x', [], 0],
			'brackets round a name'            => ['http://[name.example]/x', [], 0],

			// Leading zeros, past the 253 characters of a DNS name.
			'padded hex host'                  => ["http://0x{$zeros}5db8d822/x", ['93.184.216.34'], 0],
			'padded octal host'                => ["http://{$zeros}135.0270.0330.042/x", ['93.184.216.34'], 0],
			'padded hex host with a dot'       => ["http://0x{$zeros}5d.0xb8.0xd8.0x22./x", ['93.184.216.34'], 0],
			'long number that is no address'   => ['http://' . str_repeat('9', 400) . '/x', [], 1],
			'long name of five labels'         => ['http://' . str_repeat(str_repeat('a', 63) . '.', 4) . '1/x', [], 0],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('rows')]
	public function testUrlHost(string $line, array $entries, int $failures): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach (['off', 'on'] as $suppression) {
				$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
					'vtype'         => '_v4',
					'pftype'        => $pftype,
					'custom'        => FALSE,
					'cidr_floor_v4' => 'Disabled',
					'cidr_floor_v6' => 'Disabled',
					'suppression'   => $suppression,
				]);
				$this->assertSame([$entries, $failures], [$result['entries'], $result['parse_fail_delta']],
					"{$pftype}, Suppression {$suppression}: " . substr($line, 0, 80));
			}
		}
	}

	public function testAMappedHostIsReportedAsDecoded(): void
	{
		foreach (['[::ffff:5db8:d822]', '[::ffff:93.184.216.34]'] as $host) {
			$result = pfb_ip_parse_line("http://{$host}/x", pfb_ip_regex_config() + [
				'vtype'         => '_v4',
				'pftype'        => 'auto',
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'on',
			]);
			$this->assertSame(["\n  IP literal decoded: [ {$host} ] -> [ 93.184.216.34 ]"], $result['messages']);
		}
	}
}
