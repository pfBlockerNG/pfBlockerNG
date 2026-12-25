<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 and IPv6 lists, Auto and Regex: a network followed by a column that holds a '/'.
 *
 * Auto ends its token at a column separator as well as at a blank, so the network the row writes loads, as in Regex.
 * A URL path after an address still is no prefix length (issue #1933).
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpAutoColumnSlashTest extends TestCase
{
	/** @return array<string, array{string, string, list<string>, 3?: list<string>}> list, line, entries, Custom List entries when they differ */
	public static function rows(): array
	{
		$rows = [];
		$separators = ['comma' => ',', 'semicolon' => ';', 'tab' => "\t", 'pipe' => '|', 'quote' => '"', 'single quote' => "'"];
		$columns = ['URL' => 'https://www.example.org/list', 'date' => '2026/12/24', 'path' => 'a/b', 'two slashes' => '//'];
		foreach ($separators as $sep_name => $sep) {
			foreach ($columns as $col_name => $col) {
				$rows["{$sep_name}, {$col_name}"] = ['_v4', "8.8.8.0/24{$sep}{$col}", ['8.8.8.0/24']];
			}
		}
		foreach ([8, 16, 23, 31] as $prefix) {
			$rows["/{$prefix}, path"] = ['_v4', "9.0.0.0/{$prefix},a/b", ["9.0.0.0/{$prefix}"]];
		}
		return $rows + [
			'/32, path'                    => ['_v4', '9.0.0.0/32,a/b', ['9.0.0.0']],
			'zero-padded, path'            => ['_v4', '008.008.008.000/24,a/b', ['8.8.8.0/24']],
			'/0, path'                     => ['_v4', '8.8.8.0/0,a/b', ['8.8.8.0'], ['8.8.8.0/0']],
			// Such a row is read as in Regex, every column of it.
			'two networks, comma'          => ['_v4', '8.8.8.0/24,8.8.4.0/24', ['8.8.8.0/24', '8.8.4.0/24']],
			'two networks, semicolon'      => ['_v4', '8.8.8.0/24;8.8.4.0/24', ['8.8.8.0/24', '8.8.4.0/24']],
			'two networks, tab'            => ['_v4', "8.8.8.0/24\t8.8.4.0/24", ['8.8.8.0/24', '8.8.4.0/24']],
			'three networks'               => ['_v4', '8.8.8.0/24,8.8.4.0/24,9.9.9.0/24', ['8.8.8.0/24', '8.8.4.0/24', '9.9.9.0/24']],
			'network, URL with an address' => ['_v4', '8.8.8.0/24,http://1.2.3.4/x', ['8.8.8.0/24', '1.2.3.4']],
			// Rows that read so today.
			'network'                      => ['_v4', '8.8.8.0/24', ['8.8.8.0/24']],
			'/0'                           => ['_v4', '8.8.8.0/0', ['8.8.8.0'], ['8.8.8.0/0']],
			'column without a slash'       => ['_v4', '8.8.8.0/24,x', ['8.8.8.0/24']],
			'column with a hyphen'         => ['_v4', '8.8.8.0/24,a/b-c', ['8.8.8.0/24']],
			'empty column'                 => ['_v4', '8.8.8.0/24;', ['8.8.8.0/24']],
			'blank, then a URL'            => ['_v4', '8.8.8.0/24 https://x.example/y', ['8.8.8.0/24']],
			'separator and blank, URL'     => ['_v4', '8.8.8.0/24, https://x.example/l', ['8.8.8.0/24']],
			'blank, separator, path'       => ['_v4', '8.8.8.0/24 , a/b', ['8.8.8.0/24']],
			'remark'                       => ['_v4', '8.8.8.0/24 # a/b', ['8.8.8.0/24']],
			'remark without a blank'       => ['_v4', '8.8.8.0/24#a/b', ['8.8.8.0/24']],
			'quoted CSV'                   => ['_v4', '"8.8.8.0/24","a/b"', ['8.8.8.0/24']],
			'quoted network, path'         => ['_v4', '"8.8.8.0/24",x/y', ['8.8.8.0/24']],
			'URL row'                      => ['_v4', 'http://host.example/path', []],
			'address and a path'           => ['_v4', '1.2.3.4/path/x', ['1.2.3.4']],
			'address, number and a path'   => ['_v4', '84.38.133.113/1/webpanel/login.php', ['84.38.133.113']],
			'address, /32 and a path'      => ['_v4', '8.8.8.8/32/x', ['8.8.8.8']],
			'address, path, column'        => ['_v4', '1.2.3.4/x,a/b', ['1.2.3.4']],
			'address, then a path column'  => ['_v4', '8.8.8.8,a/b', ['8.8.8.8']],
			'range, path'                  => ['_v4', '1.2.3.0-1.2.3.255,a/b', ['1.2.3.0/24']],
			'range'                        => ['_v4', '1.2.3.0-1.2.3.255', ['1.2.3.0/24']],
			'IPv6 network, path'           => ['_v6', '2a00:1450::/32,a/b', ['2a00:1450::/32']],
			'IPv6 network, tab, URL'       => ['_v6', "2a00:1450::/32\thttps://www.example.org/list", ['2a00:1450::/32']],
			'IPv6 address, path'           => ['_v6', '2a00:1450::5/128,a/b', ['2a00:1450::5/128']],
		];
	}

	public function testADShieldRowStaysARange(): void
	{
		$result = pfb_ip_parse_line("8.8.8.0\t8.8.8.255\t24", pfb_ip_regex_config() + [
			'vtype'         => '_v4',
			'pftype'        => 'auto',
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => 'off',
		]);
		$this->assertSame([['8.8.8.0/24'], 0], [$result['entries'], $result['parse_fail_delta']]);
	}

	/**
	 * @param list<string> $entries
	 * @param list<string>|null $custom_entries
	 */
	#[DataProvider('rows')]
	public function testNetworkBeforeAColumnWithASlash(string $vtype, string $line, array $entries, ?array $custom_entries = NULL): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach ([FALSE => $entries, TRUE => $custom_entries ?? $entries] as $custom => $want) {
				$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
					'vtype'         => $vtype,
					'pftype'        => $pftype,
					'custom'        => (bool) $custom,
					'cidr_floor_v4' => 'Disabled',
					'cidr_floor_v6' => 'Disabled',
					'suppression'   => 'off',
				]);
				$this->assertSame([$want, 0], [$result['entries'], $result['parse_fail_delta']],
					$pftype . ($custom ? ', Custom List' : '') . ": {$line}");
			}
		}
	}
}
