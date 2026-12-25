<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: the URL host step reads a long port as it reads a short one, and the ranges it removes from the rest of
 * the row leave nothing that joins two addresses into a new range (issue #5984). 0x08080808 is 8.8.8.8.
 */
#[CoversFunction('pfb_ip_parse_line')]
#[CoversFunction('pfb_ip_url_host')]
final class IpUrlHostPortRangeTest extends TestCase
{
	/** @return array<string, array{string, list<string>, int}> line, entries, parse failures */
	public static function rows(): array
	{
		$rows = [];
		foreach (['short' => 5, 'long' => 1000000] as $name => $digits) {
			$port = str_repeat('9', $digits);
			$rows["{$name} port, address host in brackets"] = ["http://[:{$port}]/", [], 0];
			$rows["{$name} port, after a column"]           = ["c2,http://[:{$port}]/", [], 0];
			$rows["{$name} port, then text"]                = ["http://x:{$port}x/", [], 0];
			$rows["{$name} port, address, then text"]       = ["http://1.2.3.4:{$port}x/", ['1.2.3.4'], 0];
			$rows["{$name} port, hex host"]                 = ["http://0x08080808:{$port}/", ['8.8.8.8'], 0];
		}
		return $rows + [
			'removed range, blank and hyphen'  => ['http://0x08080808/9.9.9.9 1.1.1.1-2.2.2.2- 3.3.3.3', ['8.8.8.8', '9.9.9.9', '3.3.3.3'], 0],
			'removed range, blanks round it'   => ['http://0x08080808/9.9.9.9 1.1.1.1-2.2.2.2 - 3.3.3.3', ['8.8.8.8', '9.9.9.9', '3.3.3.3'], 0],
			'removed range, nothing after it'  => ['http://0x08080808/ 1.1.1.1-2.2.2.2', ['8.8.8.8'], 0],
			'removed range, joined to another' => ['http://0x08080808/9.9.9.9-1.1.1.1-2.2.2.2', ['8.8.8.8', '2.2.2.2'], 0],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('rows')]
	public function testUrlHostStep(string $line, array $entries, int $failures): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v4',
				'pftype'        => $pftype,
				'custom'        => FALSE,
				'cidr_floor_v4' => 'Disabled',
				'cidr_floor_v6' => 'Disabled',
				'suppression'   => 'off',
			]);
			$this->assertSame([$entries, $failures], [$result['entries'], $result['parse_fail_delta']], "{$pftype}: " . substr($line, 0, 60));
		}
	}
}
