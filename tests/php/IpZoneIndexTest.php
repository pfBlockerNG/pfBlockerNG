<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv6 feeds: the zone of a scoped address ('fe80::1%em0') ends with its column.
 *
 * A zone names an interface of the host that wrote the row, so the scoped address itself is never an
 * entry. The addresses after it on the same line are.
 */
#[CoversFunction('pfb_ip_regex_config')]
#[CoversFunction('pfb_ip_parse_line')]
final class IpZoneIndexTest extends TestCase
{
	/** @return array<string, array{string, list<string>}> line, entries */
	public static function rows(): array
	{
		return [
			'blank after the zone'      => ['fe80::1%eth0 2a00:1450::5', ['2a00:1450::5']],
			'tab after the zone'        => ["fe80::1%eth0\t2a00:1450::5", ['2a00:1450::5']],
			'comma after the zone'      => ['fe80::1%eth0,2a00:1450::5', ['2a00:1450::5']],
			'semicolon after the zone'  => ['fe80::1%eth0;2a00:1450::5', ['2a00:1450::5']],
			'pipe after the zone'       => ['fe80::1%eth0|2a00:1450::5', ['2a00:1450::5']],
			'one-line JSON'             => ['{"p":["fe80::1%em0","2a00:1450::/32","2a00:1451::/32"]}', ['2a00:1450::/32', '2a00:1451::/32']],
			'single quotes'             => ["['fe80::1%em0','2a00:1450::5']", ['2a00:1450::5']],
			'HTML cells'                => ['<td>fe80::1%em0</td><td>2a00:1450::5</td>', ['2a00:1450::5']],
			'escape in a URL column'    => ['c2,http://b.example/g?k=::%41,2a00:1450::5', ['2a00:1450::5']],
			'one hyphen in the text'    => ['fe80::1%eth0 2a00:1450::5 some-host', ['2a00:1450::5']],
			'zone with a VLAN'          => ['fe80::1%igb0.100 2a00:1450::5', ['2a00:1450::5']],
			'zone in brackets'          => ['[fe80::1%em0][2a00:1450::5]', ['2a00:1450::5']],
			// The scoped address is dropped whole: neither it nor its network is an entry.
			'scoped address alone'      => ['fe80::1%em0', []],
			'scoped address and prefix' => ['x 2a00:1450::5%em0/64 y', []],
			'zone with a colon'         => ['x 2a00:1450::5%igb0:1 y', []],
			// A row with a zone is no range: its plain addresses load, never the networks between two ends.
			'range from a zone'         => ['fe80::1%em0-fe80::2', []],
			'range to a zone'           => ['2a00:1450::5-fe80::2%em0', ['2a00:1450::5']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('rows')]
	public function testZoneEndsWithItsColumn(string $line, array $entries): void
	{
		foreach (['auto', 'regex'] as $pftype) {
			foreach (['off', 'on'] as $suppression) {
				$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
					'vtype'         => '_v6',
					'pftype'        => $pftype,
					'custom'        => FALSE,
					'cidr_floor_v4' => 'Disabled',
					'cidr_floor_v6' => 'Disabled',
					'suppression'   => $suppression,
				]);
				$this->assertSame([$entries, 0], [$result['entries'], $result['parse_fail_delta']],
					"{$pftype}, Suppression {$suppression}: {$line}");
			}
		}
	}
}
