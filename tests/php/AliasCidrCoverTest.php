<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The two set helpers of the De-Duplication family load.
 *
 * pfb_ip_cidr_covered_by() picks the table entries that a set of networks covers whole. De-Duplication drops a host
 * or a smaller network from a later list when an earlier list holds a network around it, so a plain set intersection
 * would miss every such move. pfb_ip_set_minus() takes away the entries a table holds, compared the way pf keys them
 * (pfctl shows 198.51.100.9 for 198.51.100.9/32 and masks the host bits of a network). Both read a line's addresses
 * with pfb_ip_cidr_range(), which takes a prefix length only as digits from 0 to the address length in bits.
 */
#[CoversFunction('pfb_ip_cidr_covered_by')]
#[CoversFunction('pfb_ip_set_minus')]
#[CoversFunction('pfb_ip_cidr_range')]
final class AliasCidrCoverTest extends TestCase
{
	/** @return array<string, array{list<string>, list<string>, list<string>}> */
	public static function coverProvider(): array
	{
		return [
			'IPv4 host in a network'               => [['198.51.100.9'], ['198.51.100.0/24'], ['198.51.100.9']],
			'IPv4 network in a wider one'          => [['198.51.100.128/25'], ['198.51.100.0/24'], ['198.51.100.128/25']],
			'IPv4 host outside'                    => [['198.51.101.9'], ['198.51.100.0/24'], []],
			'IPv4 network wider than the cover'    => [['198.51.100.0/23'], ['198.51.100.0/24'], []],
			'two adjacent networks cover the pair' => [['10.0.0.0/23'], ['10.0.0.0/24', '10.0.1.0/24'], ['10.0.0.0/23']],
			'a gap between two networks'           => [['10.0.0.0/22'], ['10.0.0.0/24', '10.0.2.0/23'], []],
			'overlapping networks merge'           => [['10.0.0.0/23'], ['10.0.0.0/24', '10.0.0.128/25', '10.0.1.0/24'], ['10.0.0.0/23']],
			'the same host'                        => [['203.0.113.94'], ['203.0.113.94'], ['203.0.113.94']],
			'a /32 and the bare host'              => [['203.0.113.94/32'], ['203.0.113.94'], ['203.0.113.94/32']],
			'host bits set in the cover'           => [['198.51.100.9'], ['198.51.100.77/24'], ['198.51.100.9']],
			'IPv4 /0'                              => [['192.0.2.1', '2001:db8::1'], ['0.0.0.0/0'], ['192.0.2.1']],
			'IPv6 host in a network'               => [['2001:db8:1::5'], ['2001:db8:1::/48'], ['2001:db8:1::5']],
			'IPv6 network in a wider one'          => [['2001:db8:1:2::/64'], ['2001:db8:1::/48'], ['2001:db8:1:2::/64']],
			'IPv6 host outside'                    => [['2001:db8:2::5'], ['2001:db8:1::/48'], []],
			'one family does not cover the other'  => [['10.0.0.1'], ['::/0'], []],
			'candidate order kept'                 => [['10.0.0.9', '10.9.0.1', '10.0.0.1'], ['10.0.0.0/24'], ['10.0.0.9', '10.0.0.1']],
			'a line that is no address'            => [['not-an-address', '10.0.0.1'], ['10.0.0.0/24', 'junk/8'], ['10.0.0.1']],
			'no cover'                             => [['10.0.0.1'], [], []],
		];
	}

	/**
	 * @param list<string> $candidates
	 * @param list<string> $cover
	 * @param list<string> $expected
	 */
	#[DataProvider('coverProvider')]
	public function testPicksTheEntriesTheNetworksCoverWhole(array $candidates, array $cover, array $expected): void
	{
		$this->assertSame($expected, pfb_ip_cidr_covered_by($candidates, $cover));
	}

	/** @return array<string, array{list<string>, list<string>, list<string>}> */
	public static function minusProvider(): array
	{
		return [
			'an entry the table holds'         => [['10.0.0.1', '10.0.0.2'], ['10.0.0.1'], ['10.0.0.2']],
			'a /32 the table shows bare'       => [['10.0.0.1/32', '10.0.0.2'], ['10.0.0.1'], ['10.0.0.2']],
			'host bits pf masked'              => [['198.51.100.77/24'], ['198.51.100.0/24'], []],
			'IPv6 written two ways'            => [['2001:0db8:0000::1'], ['2001:db8::1'], []],
			'a host inside a held network'     => [['198.51.100.9'], ['198.51.100.0/24'], ['198.51.100.9']],
			'nothing held'                     => [['10.0.0.1'], [], ['10.0.0.1']],
		];
	}

	/**
	 * @param list<string> $set
	 * @param list<string> $held
	 * @param list<string> $expected
	 */
	#[DataProvider('minusProvider')]
	public function testTakesAwayWhatTheTableHoldsByThePfKey(array $set, array $held, array $expected): void
	{
		$this->assertSame($expected, pfb_ip_set_minus($set, $held));
	}

	/** @return array<string, array{string}> */
	public static function badMaskProvider(): array
	{
		return [
			'a negative IPv4 mask'      => ['10.0.0.0/-1'],
			'a word for a mask'         => ['10.0.0.0/abc'],
			'an empty mask'             => ['10.0.0.0/'],
			'an IPv4 mask past 32'      => ['10.0.0.0/33'],
			'an IPv6 mask past 128'     => ['2001:db8::/129'],
			'a mask with a plus sign'   => ['10.0.0.0/+8'],
			'a mask with a space'       => ['10.0.0.0/ 8'],
			'a mask of twenty nines'    => ['10.0.0.0/99999999999999999999'],
			'a NUL before the mask'     => ["10.0.0.1\0/24"],
			'a NUL after the address'   => ["10.0.0.1\0"],
			'a NUL in an IPv6 network'  => ["2001:db8::\0/32"],
			'a NUL in the mask'         => ["10.0.0.0/2\0004"],
		];
	}

	/** A line whose prefix length is not one pf takes is not an address range, and covers or is covered by nothing. */
	#[DataProvider('badMaskProvider')]
	public function testALineWithAMaskThatIsNotAPrefixLengthIsNoRange(string $entry): void
	{
		$this->assertNull(pfb_ip_cidr_range($entry));
		$this->assertSame([], pfb_ip_cidr_covered_by(['10.0.0.1', '2001:db8::1'], [$entry]), 'it covers no address');
		$this->assertSame([], pfb_ip_cidr_covered_by([$entry], ['0.0.0.0/0', '::/0']), 'no network covers it');
	}

	/** @return array<string, array{string, string, string}> */
	public static function goodMaskProvider(): array
	{
		return [
			'a bare IPv4 address'    => ['10.0.0.1', '10.0.0.1', '10.0.0.1'],
			'an IPv4 /0'             => ['10.0.0.0/0', '0.0.0.0', '255.255.255.255'],
			'an IPv4 /32'            => ['10.0.0.1/32', '10.0.0.1', '10.0.0.1'],
			'a zero-padded IPv4 /24' => ['10.0.0.0/024', '10.0.0.0', '10.0.0.255'],
			'an IPv6 /128'           => ['2001:db8::1/128', '2001:db8::1', '2001:db8::1'],
			'an IPv6 /0'             => ['2001:db8::/0', '::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'],
		];
	}

	#[DataProvider('goodMaskProvider')]
	public function testAPrefixLengthWithinTheAddressLengthGivesItsRange(string $entry, string $first, string $last): void
	{
		$range = pfb_ip_cidr_range($entry);
		$this->assertNotNull($range);
		$this->assertSame([$first, $last], [inet_ntop($range[0]), inet_ntop($range[1])]);
	}
}
