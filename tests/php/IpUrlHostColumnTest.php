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
			'user name, hex host, mail column' => ['http://8.8.8.8@0x5db8d822,user@mail.example', ['93.184.216.34'], 0],
			'user name, address, mail column'  => ['http://user@93.184.216.34,user@mail.example', ['93.184.216.34'], 0],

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

			// A number written with escapes or with Unicode digits or dots is not decoded: a parse error, and no address of it loads.
			'escaped last digit'               => ['http://93.184.216.3%34/x', [], 1],
			'escaped dot'                      => ['http://93%2e184.216.34/x', [], 1],
			'escaped hex host and port'        => ['http://0x5db8d82%32:80/x', [], 1],
			'full-width last digit'            => ["http://93.184.216.3\u{FF14}/x", [], 1],
			'ideographic dots'                 => ["http://93\u{3002}184\u{3002}216\u{3002}34/x", [], 1],
			'escaped full-width digit'         => ['http://93.184.216.3%EF%BC%94/x', [], 1],
			'escaped host, address in query'   => ['http://93.184.216.3%34/?to=8.8.8.8', ['8.8.8.8'], 1],
			'escaped host after a user name'   => ['http://user@93.184.216.3%34/x', [], 1],
			'escapes, longer than a label'     => ['http://1.2.3.4' . str_repeat('%30', 63) . '/x', [], 1],
			'escapes, longer than a DNS name'  => ['http://93.184.216.3%34.' . str_repeat(str_repeat('%30', 40) . '.', 3) . '1/x', [], 1],
			'escaped digit, then a NUL'        => ['http://93.184.216.3%34%00/x', [], 1],
			'escaped digit and a dot'          => ['http://93.184.216.3%34./x', [], 1],
			'escaped digit, zero-width space'  => ["http://93.184.216.3%34\u{200B}/x", [], 1],
			'full-width digit, soft hyphen'    => ["http://93.184.216.3\u{FF14}\u{AD}/x", [], 1],
			'escaped digit, variation selector' => ["http://93.184.216.3%34\u{FE0F}/x", [], 1],
			'escaped digit, Hangul filler'     => ["http://93.184.216.3%34\u{3164}/x", [], 1],
			'range that ends in an escape'     => ['http://93.184.216.34-93.184.216.3%35/x', [], 1],
			'name with a combining mark'       => ["http://na\u{308}me.example/93.184.216.34", ['93.184.216.34'], 0],
			'escaped name'                     => ['http://n%61me.example/93.184.216.34', ['93.184.216.34'], 0],
			'Unicode name'                     => ["http://n\u{E4}me.example/93.184.216.34", ['93.184.216.34'], 0],
			'name with bytes that are no text' => ["http://n\xE4me.example/93.184.216.34", ['93.184.216.34'], 0],
			// Such a host that is no number either is a name: its text is not searched, the rest of the row is.
			'escaped slash after digits'       => ['http://93.184.216.34%2fx', [], 0],
			'Arabic-Indic digit'               => ["http://93.184.216.3\u{0664}/x", [], 0],
			'Devanagari digit'                 => ["http://93.184.216.3\u{096A}/x", [], 0],
			'no-break space'                   => ["http://93.184.216.3\u{A0}4/x", [], 0],
			'escaped no-break space'           => ["http://93.184.216.3%C2%A04/x", [], 0],
			'thin space'                       => ["http://93.184.216.3\u{2009}4/x", [], 0],
			'next line'                        => ["http://93.184.216.3\u{85}4/x", [], 0],
			'line separator'                   => ["http://93.184.216.3\u{2028}4/x", [], 0],
			'escaped byte that is no text'     => ["http://93.184.216.3%FF4/x", [], 0],
			'raw byte that is no text'         => ["http://93.184.216.3\xE94/x", [], 0],
			'escaped letter'                   => ["http://93.184.216.3%414/x", [], 0],
			'user name before such a host'     => ["http://user,name@93.184.216.3\u{0664}/x", [], 0],
			'escaped digit in brackets'        => ['http://[93.184.216.3%34]/x', [], 0],
			'escaped digit, mapped host'       => ['http://[::ffff:93.184.216.3%34]/x', [], 0],
			'full-width digit in brackets'     => ["http://[93.184.216.3\u{FF14}]/x", [], 0],
			'such a host, then columns'        => ["http://93.184.216.3\u{0664},8.8.8.8", ['8.8.8.8'], 0],
			'address, then an escaped mail'    => ['http://93.184.216.34,user@m%61il.example,8.8.8.8', ['93.184.216.34', '8.8.8.8'], 0],

			// The user name is not read, whichever way the host is written (issue #5515).
			'address in the user name'         => ['http://8.8.8.8@93.184.216.34/', ['93.184.216.34'], 0],
			'user, address and port'           => ['http://user:8.8.8.8@93.184.216.34:80/x', ['93.184.216.34'], 0],
			'address in the user name, path'   => ['http://8.8.8.8@93.184.216.34/24', ['93.184.216.34'], 0],
			'address in the user name, a name' => ['http://8.8.8.8@name.example/', [], 0],
			'user names in two columns'        => ['http://8.8.8.8,x@93.184.216.34,1.1.1.1', ['93.184.216.34', '1.1.1.1'], 0],

			// A host that is a name loads nothing; the rest of the row is read (issue #5505).
			'name that starts with an address' => ['http://93.184.216.34-x.example/', [], 0],
			'such a name and a port'           => ['http://93.184.216.34-x.example:80/', [], 0],
			'address between hyphens'          => ['http://x-93.184.216.34-y.example/', [], 0],
			'such a name, address in the path' => ['http://93.184.216.34-x.example/8.8.8.8', ['8.8.8.8'], 0],
			'such a name, then a column'       => ['http://93.184.216.34-x.example,8.8.8.8', ['8.8.8.8'], 0],
			'name with a numeric last label'   => ['http://93.184.216.34-x.8/', [], 0],
			'name with a hex last label'       => ['http://93.184.216.34-x.0x10/', [], 0],
			'name, last label no number'       => ['http://93.184.216.34-x.08/', [], 0],
			'range that goes on in a name'     => ['http://1.0.0.0-1.255.255.254-x.1/', [], 0],
			'such a name in brackets'          => ['http://[93.184.216.34-x.example]/', [], 0],

			// A NUL in a host in brackets makes it invalid, as without them (issue #5514).
			'NUL in brackets'                  => ["http://[93.184.216.3\x004]/x", [], 1],
			'NUL in a mapped host'             => ["http://[::ffff:93.184.216.3\x004]/x", [], 1],
			'NUL in brackets, address in path' => ["http://[93.184.216.3\x004]/8.8.8.8", ['8.8.8.8'], 1],
			'NUL in a name in brackets'        => ["http://[93.184.216.3\x004.example]/x", [], 0],
			'NUL, then a name, in brackets'    => ["http://[93.184.216.34\x00example]/x", [], 0],
			'NUL and a port in brackets'       => ["http://[93.184.216.3\x004:80]/x", [], 0],
			'NUL in a mapped name'             => ["http://[::ffff:93.184.216.3\x004.example]/x", [], 0],

			// Rows that only look like a URL, and text after the host that is no port, read as on release/4.0.
			'scheme and a number, a column'    => ['http:1.1,8.8.8.8', ['8.8.8.8'], 0],
			'scheme and a port, then a range'  => ['https:443,1.2.3.4-1.2.3.10', ['1.2.3.4/30', '1.2.3.8/31', '1.2.3.10'], 0],
			'scheme, address, two columns'     => ['https:93.184.216.34:443:c2', ['93.184.216.34'], 0],
			'address, then a quoted mail'      => ['http://93.184.216.34,"user@8.8.8.8"', ['93.184.216.34', '8.8.8.8'], 0],
			'name, then a range for a port'    => ['http://name.example:1.2.3.4-1.2.3.10', ['1.2.3.4/30', '1.2.3.8/31', '1.2.3.10'], 0],
			'address, then a port range'       => ['http://93.184.216.34:80-90', ['93.184.216.34'], 0],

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

	public function testAHostWithVeryManyDotsIsNotSplit(): void
	{
		$line = 'http://1.2.3.4' . str_repeat('.', 1_000_000) . '/x';
		memory_reset_peak_usage();
		$before = memory_get_peak_usage();
		$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
			'vtype'         => '_v4',
			'pftype'        => 'regex',
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => 'on',
		]);
		$this->assertSame([], $result['entries']);
		$this->assertLessThan(12 * 1024 * 1024, memory_get_peak_usage() - $before);
	}

	public function testALongRunOfCombiningMarksIsReadAtOnce(): void
	{
		$line = "http://93.184.216.3%34" . str_repeat("\u{301}\u{323}", 200_000) . '/x';
		$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
			'vtype'         => '_v4',
			'pftype'        => 'regex',
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => 'on',
		]);
		$this->assertSame([[], 1], [$result['entries'], $result['parse_fail_delta']]);
	}
}
