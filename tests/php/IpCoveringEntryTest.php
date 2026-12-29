<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** pfb_ip_covering_entry(): the most specific line of a list that has an address, which the Alerts page shows and removes (issue #422). */
#[CoversFunction('pfb_ip_covering_entry')]
final class IpCoveringEntryTest extends TestCase
{
	// --- no coverage ---

	public function testNoEntriesReturnsNull(): void
	{
		$this->assertNull(pfb_ip_covering_entry('10.0.0.1', []));
	}

	public function testNonCoveringEntryReturnsNull(): void
	{
		$this->assertNull(pfb_ip_covering_entry('10.1.0.1', ['10.0.0.0/16']));
	}

	// --- single covering entry ---

	public function testSingleCoveringV4Slash16IsReturnedVerbatim(): void
	{
		$this->assertSame(
			'10.0.0.0/16',
			pfb_ip_covering_entry('10.0.5.9', ['10.0.0.0/16'])
		);
	}

	/**
	 * Scenario: two containing CIDRs of different specificity cover the same
	 * host -- the longest prefix must win regardless of which one was authored
	 * first in the customlist (pins longest-prefix selection, not first-match).
	 */
	public function testLongestPrefixWinsRegardlessOfArrayOrder(): void
	{
		// Given a /16 and a /24 both covering the host 10.0.5.9
		$broad_first = ['10.0.0.0/16', '10.0.5.0/24'];
		$narrow_first = ['10.0.5.0/24', '10.0.0.0/16'];

		// When matching against either ordering
		// Then the more specific /24 is returned both times
		$this->assertSame('10.0.5.0/24', pfb_ip_covering_entry('10.0.5.9', $broad_first));
		$this->assertSame('10.0.5.0/24', pfb_ip_covering_entry('10.0.5.9', $narrow_first));
	}

	public function testExactHostSlash32BeatsACoveringSlash24(): void
	{
		$this->assertSame(
			'10.0.5.9/32',
			pfb_ip_covering_entry('10.0.5.9', ['10.0.5.0/24', '10.0.5.9/32'])
		);
	}

	/**
	 * Scenario: two covering entries share the SAME prefix length -- the tie
	 * keeps the first-seen entry (stable), separating the tie contract from
	 * the longest-prefix contract pinned above. Same-CIDR lines that differ
	 * only in their inline comment are the realistic tie shape (a customlist
	 * duplicate); the RAW line identifies which one won.
	 */
	public function testEqualPrefixTieKeepsFirstSeenEntry(): void
	{
		// Given two lines with the same covering /24, distinguishable by comment
		$a = '10.0.5.0/24 # first';
		$b = '10.0.5.0/24 # second';

		// When matching against either ordering
		// Then the FIRST-SEEN line wins each time
		$this->assertSame($a, pfb_ip_covering_entry('10.0.5.9', [$a, $b]));
		$this->assertSame($b, pfb_ip_covering_entry('10.0.5.9', [$b, $a]));
	}

	// --- v6 ---

	public function testV6Slash128BeatsACoveringSlash64(): void
	{
		$this->assertSame(
			'2001:db8::1/128',
			pfb_ip_covering_entry('2001:db8::1', ['2001:db8::/64', '2001:db8::1/128'])
		);
	}

	public function testV6HostInsideOnlyTheSlash64ReturnsTheSlash64(): void
	{
		$this->assertSame(
			'2001:db8::/64',
			pfb_ip_covering_entry('2001:db8::9', ['2001:db8::/64', '2001:db8::1/128'])
		);
	}

	// --- bare-host tolerance ---

	/** A line without a mask is one address. */
	public function testBareHostEntryMatchesItsExactIpBothFamilies(): void
	{
		$this->assertSame(
			'198.51.100.7',
			pfb_ip_covering_entry('198.51.100.7', ['198.51.100.7'])
		);

		$this->assertSame(
			'2001:db8::7',
			pfb_ip_covering_entry('2001:db8::7', ['2001:db8::7'])
		);

		// A DIFFERENT host is still not covered by a bare-host entry.
		$this->assertNull(pfb_ip_covering_entry('198.51.100.8', ['198.51.100.7']));
	}

	// --- comment tolerance ---

	public function testCommentOnlyLineIsSkipped(): void
	{
		$this->assertNull(
			pfb_ip_covering_entry('10.0.0.1', ['# comment', ''])
		);
	}

	public function testInlineCommentedEntryStillMatchesAndReturnsTheRawLine(): void
	{
		$this->assertSame(
			'10.0.0.0/24 # office',
			pfb_ip_covering_entry('10.0.0.1', ['10.0.0.0/24 # office'])
		);
	}

	/** Real pfSense's is_subnet() refuses these masks: neither may match as one address or as every address. */
	public function testAMaskThatIsNoneNeverMatches(): void
	{
		$this->assertNull(pfb_ip_covering_entry('10.0.0.1', ['10.0.0.1/33']));
		$this->assertNull(pfb_ip_covering_entry('2001:db8::1', ['2001:db8::1/129']));
		$this->assertNull(pfb_ip_covering_entry('8.8.8.8', ['1.2.3.4/abc']));
	}

	/** A range has the addresses from its first to its last, and counts as the smallest network that has them all. */
	public function testARangeHasItsAddresses(): void
	{
		$range = '10.0.0.4-10.0.0.9 # office';
		foreach (['10.0.0.4', '10.0.0.7', '10.0.0.9'] as $ip) {
			$this->assertSame($range, pfb_ip_covering_entry($ip, [$range]), $ip);
		}
		foreach (['10.0.0.3', '10.0.0.10', '::a00:7'] as $ip) {
			$this->assertNull(pfb_ip_covering_entry($ip, [$range]), $ip);
		}
		$this->assertSame('2001:db8::1-2001:db8::ff', pfb_ip_covering_entry('2001:DB8::A', ['2001:db8::1-2001:db8::ff']));
		$this->assertSame($range, pfb_ip_covering_entry('10.0.0.7', ['10.0.0.0/24', $range]), 'a smaller one than the network');
		$this->assertSame('10.0.0.6/31', pfb_ip_covering_entry('10.0.0.7', [$range, '10.0.0.6/31']));
		foreach (['10.0.0.9-10.0.0.4', '10.0.0.4-', '-10.0.0.9', '10.0.0.0-2001:db8::1', '10.0.0.0/24-10.0.1.0/24', '10.0.0.1-10.0.0.8-10.0.0.9'] as $none) {
			$this->assertNull(pfb_ip_covering_entry('10.0.0.7', [$none]), $none);
		}
	}

	/** An entry of the other family, a name or a range with blanks in it, which no list takes, is skipped, and a later entry still counts. */
	public function testOtherEntriesAreSkipped(): void
	{
		$this->assertNull(pfb_ip_covering_entry('2001:db8::1', ['10.0.0.0/8', 'host.example']));
		$this->assertSame('10.0.0.0/24', pfb_ip_covering_entry('10.0.0.1', ['10.0.0.1 - 10.0.0.9', '10.0.0.0/24']));
	}
}
