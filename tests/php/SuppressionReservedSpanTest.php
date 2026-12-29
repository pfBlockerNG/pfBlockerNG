<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5323 -- with Suppression on, a CIDR that is wider than a private or reserved block it covers keeps its public
 * part and loses the reserved block.
 *
 * The filter judged a CIDR by the address in front of the slash, so 192.169.0.0/15 was published whole, with
 * 192.168.0.0/16 in it, and 192.168.0.0/15, the same network, was dropped whole, with the public 192.169.0.0/16.
 * The Suppression CIDR Limit is applied first: a row it reduces to one host is judged as that host.
 */
final class SuppressionReservedSpanTest extends TestCase
{
	/** The IPv4 blocks Suppression drops (issue #760), written out here so the expected result is independent. */
	private const RESERVED_V4 = [
		'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.2.0/24',
		'192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4',
		'240.0.0.0/4',
	];

	/** @param array<string,mixed> $override @return list<string> the rows one feed line publishes */
	private static function entries(string $line, array $override = [], string $pftype = 'auto'): array
	{
		return pfb_ip_parse_line($line, $override + pfb_ip_regex_config() + [
			'vtype'         => str_contains($line, ':') ? '_v6' : '_v4',
			'pftype'        => $pftype,
			'custom'        => FALSE,
			'cidr_floor_v4' => 'Disabled',
			'cidr_floor_v6' => 'Disabled',
			'suppression'   => PfbToggle::On,
		])['entries'];
	}

	/** @return array{int,int} first and last address of an IPv4 CIDR */
	private static function span(string $cidr): array
	{
		[$ip, $bits] = explode('/', $cidr);
		$size = 1 << (32 - (int) $bits);
		$first = intdiv((int) ip2long($ip), $size) * $size;
		return [$first, $first + $size - 1];
	}

	/** @return array<string, array{string, list<string>}> [feed line, published rows] */
	public static function carvedProvider(): array
	{
		return [
			'written with its public address'    => ['192.169.0.0/15', ['192.169.0.0/16']],
			'written with its private address'   => ['192.168.0.0/15', ['192.169.0.0/16']],
			'written with a host address'        => ['192.169.7.9/15', ['192.169.0.0/16']],
			'private block in the upper half'    => ['172.0.0.0/11', ['172.0.0.0/12']],
			'range of the same span'             => ['172.0.0.0-172.31.255.255', ['172.0.0.0/12']],
			'range that starts in 10/8'          => ['10.0.0.0-11.255.255.255', ['11.0.0.0/8']],
			'loopback'                           => ['127.0.0.0/7', ['126.0.0.0/8']],
			'carrier-grade NAT'                  => ['100.0.0.0/9', ['100.0.0.0/10']],
			'documentation /24'                  => ['203.0.112.0/23', ['203.0.112.0/24']],
			'block in the middle'                => ['192.168.0.0/14', ['192.169.0.0/16', '192.170.0.0/15']],
			'"this network"'                     => ['1.0.0.0/7', ['1.0.0.0/8']],
			'nothing public left'                => ['224.0.0.0/3', []],
			'ipv6 documentation'                 => ['2001:db9::/31', ['2001:db9::/32']],
			'ipv6 written with its reserved half' => ['2001:db8::/31', ['2001:db9::/32']],
			// fec0::/10 is deprecated site-local, so it is not part of the public remainder (issue #5343).
			'ipv6 link-local and multicast'      => ['fe00::/7', ['fe00::/9']],
			'ipv6 unique local'                  => ['fc00::/6', ['fe00::/9']],
			'ipv6 NAT64'                         => ['64:ff9b::1:0:0/95', ['64:ff9b::1:0:0/96']],
			'ipv6 IPv4-mapped'                   => ['::fffe:0:0/95', ['::fffe:0:0/96']],
			// ::2/126 is inside deprecated IPv4-compatible ::/96 (issue #5343).
			'ipv6 unspecified and loopback'      => ['::2/126', []],
			'ipv6 range'                         => ['2001:db8::-2001:db9:ffff:ffff:ffff:ffff:ffff:ffff', ['2001:db9::/32']],
			'ipv6 nothing public left'           => ['fc00::/7', []],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('carvedProvider')]
	public function testAWideRowKeepsItsPublicPartOnly(string $line, array $expected): void
	{
		$this->assertSame($expected, self::entries($line), 'auto format');
		$this->assertSame($expected, self::entries($line, [], 'regex'), 'regex format');
	}

	/** A DShield row (start, end and prefix length, separated by tabs) has its own path through the auto parser. */
	public function testATabSeparatedRangeKeepsItsPublicPart(): void
	{
		$this->assertSame(['11.0.0.0/8'], self::entries("10.0.0.0\t11.255.255.255\t7"), 'IPv4');
	}

	public function testATabSeparatedIpv6RangeKeepsItsPublicPart(): void
	{
		$this->assertSame(['2001:db9::/32'], self::entries("2001:db8::\t2001:db9:ffff:ffff:ffff:ffff:ffff:ffff\t31"), 'IPv6');
	}

	/**
	 * Every IPv4 row that covers a reserved block, at every width from /1 up to one bit wider than the block, publishes
	 * exactly the row minus the reserved blocks: no published row touches one, and no public address is lost.
	 */
	public function testEveryWiderRowPublishesExactlyTheRowMinusTheReservedBlocks(): void
	{
		foreach (self::RESERVED_V4 as $block) {
			[$ip, $block_bits] = explode('/', $block);
			// A row written 0.x.x.x is never a valid entry (issue #1922); write that network with its last address.
			$ip = $ip === '0.0.0.0' ? '1.0.0.0' : $ip;
			for ($bits = (int) $block_bits - 1; $bits >= 1; $bits--) {
				$row = "{$ip}/{$bits}";
				[$row_first, $row_last] = self::span($row);
				$public = $row_last - $row_first + 1;
				foreach (self::RESERVED_V4 as $reserved) {
					[$first, $last] = self::span($reserved);
					$public -= $first >= $row_first && $last <= $row_last ? $last - $first + 1 : 0;
				}

				$previous = $row_first - 1;
				$published = 0;
				foreach (self::entries($row) as $entry) {
					[$first, $last] = self::span($entry);
					$this->assertGreaterThan($previous, $first, "{$row}: {$entry} is in order and overlaps no other row");
					$this->assertLessThanOrEqual($row_last, $last, "{$row}: {$entry} lies in the row");
					foreach (self::RESERVED_V4 as $reserved) {
						[$reserved_first, $reserved_last] = self::span($reserved);
						$this->assertTrue($last < $reserved_first || $first > $reserved_last, "{$row}: {$entry} overlaps {$reserved}");
					}
					$published += $last - $first + 1;
					$previous = $last;
				}
				$this->assertSame($public, $published, "{$row}: number of public addresses published");
			}
		}
	}

	/** @return array<string, array{string, array<string,mixed>, list<string>}> */
	public static function limitProvider(): array
	{
		return [
			'reduced to its public address'   => ['11.0.0.0/7', ['cidr_floor_v4' => '8'], ['11.0.0.0/32']],
			'reduced to its private address'  => ['10.0.0.0/7', ['cidr_floor_v4' => '8'], []],
			'at the limit'                    => ['192.169.0.0/15', ['cidr_floor_v4' => '15'], ['192.169.0.0/16']],
			'ipv6 reduced to its address'     => ['fe00::/7', ['cidr_floor_v6' => '32'], ['fe00::']],
			'ipv6 at the limit'               => ['2001:db9::/31', ['cidr_floor_v6' => '31'], ['2001:db9::/32']],
		];
	}

	/** The Suppression CIDR Limit is judged on the row as written; only a row it lets through is subtracted from. */
	#[DataProvider('limitProvider')]
	public function testTheCidrLimitIsAppliedBeforeTheSubtraction(string $line, array $limit, array $expected): void
	{
		$this->assertSame($expected, self::entries($line, $limit));
	}

	/** @return array<string, array{string, list<string>}> */
	public static function untouchedProvider(): array
	{
		return [
			'public row, host bits as written' => ['192.169.1.1/20', ['192.169.1.1/20']],
			'wide public row'                  => ['8.0.0.0/7', ['8.0.0.0/7']],
			'public host'                      => ['192.169.0.1', ['192.169.0.1']],
			'exactly a reserved block'         => ['192.168.0.0/16', []],
			'inside a reserved block'          => ['10.1.0.0/16', []],
			'ipv6 public row'                  => ['2600:1f18::/33', ['2600:1f18::/33']],
			'ipv6 inside a reserved block'     => ['fd00:1::/32', []],
		];
	}

	/** @param list<string> $expected */
	#[DataProvider('untouchedProvider')]
	public function testARowThatCoversNoNarrowerReservedBlockIsJudgedAsBefore(string $line, array $expected): void
	{
		$this->assertSame($expected, self::entries($line));
	}

	public function testSuppressionOffAndATypedCustomListKeepTheWholeRow(): void
	{
		foreach (['192.169.0.0/15', '192.168.0.0/15', 'fe00::/7'] as $line) {
			$this->assertSame([$line], self::entries($line, ['suppression' => PfbToggle::Off]), "{$line}, Suppression off");
			$this->assertSame([$line], self::entries($line, ['custom' => TRUE]), "{$line}, typed Custom List");
		}
	}

	/** A Deny Domain/AS Custom List holds resolved ranges: they are subtracted from like a feed's, with no CIDR Limit. */
	public function testAResolvedAsRangeKeepsItsPublicPart(): void
	{
		$resolved = ['custom' => TRUE, 'resolved' => TRUE, 'cidr_floor_v4' => '16', 'cidr_floor_v6' => '48'];
		$this->assertSame(['11.0.0.0/8'], self::entries('10.0.0.0-11.255.255.255', $resolved, 'regex'));
		$this->assertSame(['2001:db9::/32'], self::entries('2001:db8::/31', $resolved, 'regex'));
	}

	/**
	 * Addresses found in a DNSBL feed are collected first and pass the IP list parser, with its CIDR Limit, afterwards.
	 * The collection hands a wide row on whole, so the limit still sees the row at the width the feed gave it.
	 */
	public function testADnsblFeedRowIsSubtractedAfterTheCidrLimit(): void
	{
		$saved = $GLOBALS['pfb'] ?? NULL;
		$GLOBALS['pfb'] = ['supp' => PfbToggle::On] + ($saved ?? []);
		try {
			$v4 = $v6 = [];
			foreach (['192.168.0.0/15', '10.0.0.0/7', '1.2.3.0/1', '10.0.0.0/8'] as $row) {
				pfb_dnsbl_collect_feed_ip(explode('/', $row)[0], $row, FALSE, $v4, $v6);
			}
			pfb_dnsbl_collect_feed_ip('2001:db8::', '2001:db8::/31', FALSE, $v4, $v6);
		} finally {
			if ($saved === NULL) {
				unset($GLOBALS['pfb']);
			} else {
				$GLOBALS['pfb'] = $saved;
			}
		}
		$collected = array_map('trim', [...array_values($v4), ...array_values($v6)]);
		$this->assertSame(['192.168.0.0/15', '10.0.0.0/7', '1.2.3.0/1', '2001:db8::/31'], $collected);

		$published = [];
		foreach ($collected as $row) {
			$published[$row] = self::entries($row, ['cidr_floor_v4' => '8', 'cidr_floor_v6' => '31']);
		}
		$this->assertSame([
			'192.168.0.0/15' => ['192.169.0.0/16'],
			'10.0.0.0/7'     => [],
			'1.2.3.0/1'      => ['1.2.3.0/32'],
			'2001:db8::/31'  => ['2001:db9::/32'],
		], $published);
	}
}
