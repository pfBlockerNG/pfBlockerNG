<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * IPv4 lists: 'start-end' ranges.
 *
 * In the Auto format a row may be a PeerGuardian row, '<name>:<start>-<end>', whose name is dropped. A row that
 * starts with an address, a network or a range lists that, and what follows is a remark, which the Auto format
 * drops. Zero-padded octets are decimal in a range, as they are in a single address.
 */
#[CoversFunction('pfb_ip_parse_line')]
final class IpRangeRowTest extends TestCase
{
	/** @param list<string> $entries */
	private function assertEntries(array $entries, string $line, string $pftype): void
	{
		foreach (['off', 'on'] as $suppression) {
			$result = pfb_ip_parse_line($line, pfb_ip_regex_config() + [
				'vtype'         => '_v4',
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

	/** @return array<string, array{string, list<string>}> line, entries */
	public static function remarkRows(): array
	{
		return [
			'address, remark'                => ['93.184.216.34 # net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'address, remark without blank'  => ['93.184.216.34#net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'address, text without #'        => ['93.184.216.34 net:8.8.0.0-8.8.255.255', ['93.184.216.34']],
			'network, remark'                => ['93.184.216.0/24 # net:8.8.8.8-8.8.8.8', ['93.184.216.0/24']],
			'range, remark'                  => ['8.8.4.0-8.8.4.255 # net:8.8.8.8-8.8.8.8', ['8.8.4.0/24']],
			'start, end and prefix columns'  => ["8.8.4.0\t8.8.4.255\t24\t9\tName\tUS\tnet:8.8.8.8-8.8.8.8", ['8.8.4.0/24']],
			// PeerGuardian rows, whatever their name holds.
			'name'                           => ['Name, LLC:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'name with a colon'              => ['Name: Second:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'name with an address inside'    => ['Host 93.184.216.34 Ltd:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'name that starts with a number' => ['1.2.3 Name:4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
			'no name'                        => [':4.53.2.12-4.53.2.15', ['4.53.2.12/30']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('remarkRows')]
	public function testARemarkNeverReplacesTheAddressOfItsRow(string $line, array $entries): void
	{
		$this->assertEntries($entries, $line, 'auto');
	}

	/** @return array<string, array{string, list<string>}> line, entries */
	public static function paddedRows(): array
	{
		return [
			'range'                 => ['001.009.096.000-001.009.096.255', ['1.9.96.0/24']],
			'one padded end'        => ['4.53.2.12-004.053.002.015', ['4.53.2.12/30']],
			'PeerGuardian row'      => ['Name:001.009.096.000-001.009.096.255', ['1.9.96.0/24']],
			'range in text'         => ['net 005.188.010.000-005.188.011.255 seen', ['5.188.10.0/23']],
			'digits that look octal' => ['008.008.004.010-008.008.004.011', ['8.8.4.10/31']],
			'zero octets'           => ['008.000.000.000-008.000.000.255', ['8.0.0.0/24']],
			'plain range'           => ['8.8.4.0-8.8.4.255', ['8.8.4.0/24']],
		];
	}

	/** @param list<string> $entries */
	#[DataProvider('paddedRows')]
	public function testZeroPaddedRangeEndsAreDecimal(string $line, array $entries): void
	{
		// In 'range in text' the Auto format keeps only the first word; the range is found in the whole row.
		foreach (['auto', 'regex'] as $pftype) {
			$this->assertEntries($entries, $line, $pftype);
		}
	}
}
