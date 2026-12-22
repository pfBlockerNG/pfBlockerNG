<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * pfb_dnsbl_collect_feed_ip() -- ADR-62 P2 extraction of the 6 DNSBL IP-collection
 * call sites (3 v4 + 3 v6 pairs) into one helper. Pins the asymmetry the 6 original
 * blocks shared: v4 sanitizes the candidate THEN validates the sanitized result; v6
 * validates the candidate RAW and appends it unsanitized. $guard_value drives family
 * detection and can differ from $candidate_value (the pon-feed CSV site's shape, where
 * the family check runs on one CSV column but the collected value is another).
 */
#[CoversFunction('pfb_dnsbl_collect_feed_ip')]
final class Adr62DnsblCollectFeedIpTest extends TestCase
{
	protected function setUp(): void
	{
		// Default: suppression OFF (no reserved/private filtering) -- matches
		// SanitizeIpaddrTest's setUp so sanitize_ipaddr() has a defined $pfb['supp'].
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
	}

	public function testV4CandidateIsSanitizedBeforeAppend(): void
	{
		// Guard and candidate agree on family (10.0.5.9), but the candidate carries a
		// leading-zero octet (10.0.05.9) that sanitize_ipaddr() normalises away --
		// pinning that the SANITIZED value, not the raw candidate, is what lands.
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('10.0.5.9', '10.0.05.9', FALSE, $ip4, $ip6);
		$this->assertTrue($collected);
		$this->assertSame(['10.0.5.9'], $ip4);
		$this->assertSame([], $ip6);
	}

	public function testV6CandidateAppendedRawNeverSanitized(): void
	{
		// '0::1' starts with a '0' character sanitize_ipaddr()'s octet ltrim() would
		// strip to '::1' if the v6 branch ever routed through it -- asserting the
		// EXACT candidate string survives is the fail-on-mutation oracle for "v6 is
		// never sanitized" (breaking that asymmetry turns this red).
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('0::1', '0::1', FALSE, $ip4, $ip6);
		$this->assertTrue($collected);
		$this->assertSame(['0::1'], $ip6);
		$this->assertSame([], $ip4);
	}

	/** issue #5448: a zone names an interface of one machine, so no feed address carries one, with or without a prefix. */
	public function testAV6AddressWithAZoneAppendsNothing(): void
	{
		$ip4 = [];
		$ip6 = [];
		$this->assertFalse(pfb_dnsbl_collect_feed_ip('fe80::1%em0', 'fe80::1%em0', FALSE, $ip4, $ip6));
		$this->assertSame([[], []], [$ip4, $ip6]);
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('fe80::1', 'fe80::1', FALSE, $ip4, $ip6), 'control: the same address without the zone');
	}

	public function testV4GuardWithFailingCandidateAppendsNothing(): void
	{
		// Guard passes is_ipaddrv4() so the v4 branch runs, but the candidate is not
		// an IP at all -- sanitize_ipaddr() passes it through unchanged and
		// validate_ipv4() rejects it, so nothing is appended.
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('198.51.100.5', 'not-an-ip', FALSE, $ip4, $ip6);
		$this->assertFalse($collected);
		$this->assertSame([], $ip4);
		$this->assertSame([], $ip6);
	}

	public function testV6GuardWithFailingCandidateAppendsNothing(): void
	{
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('2001:db8::1', 'not-an-ip6', FALSE, $ip4, $ip6);
		$this->assertFalse($collected);
		$this->assertSame([], $ip4);
		$this->assertSame([], $ip6);
	}

	public function testGuardDiffersFromCandidateMirrorsPonFeedCsvSite(): void
	{
		// the pon-feed CSV site's shape: the family check runs on csvline[0] (here the guard,
		// 192.0.2.9) but the value collected is csvline[2] (here the candidate,
		// 192.0.2.200) -- the appended value must be the CANDIDATE's, not the guard's.
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('192.0.2.9', '192.0.2.200', FALSE, $ip4, $ip6);
		$this->assertTrue($collected);
		$this->assertSame(['192.0.2.200'], $ip4);
	}

	public function testNeitherFamilyGuardReturnsFalse(): void
	{
		$ip4 = [];
		$ip6 = [];
		$collected = pfb_dnsbl_collect_feed_ip('example.com', 'example.com', FALSE, $ip4, $ip6);
		$this->assertFalse($collected);
		$this->assertSame([], $ip4);
		$this->assertSame([], $ip6);
	}

	public function testCustomFlagPassedThroughToSanitize(): void
	{
		// $custom drives sanitize_ipaddr()'s /0-clamp exemption (issue #744): a
		// downloaded feed's /0 clamps to a bare host, a custom list's /0 is kept.
		// Proves $custom rides through the helper unchanged either way. (The
		// former 0.0.0.0/0 fixture is rejected unconditionally since issue
		// #1922, so a non-zero address carries the discrimination now.)
		$ip4 = [];
		$ip6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('1.1.1.7', '1.1.1.7/0', FALSE, $ip4, $ip6));
		$this->assertSame(['1.1.1.7'], $ip4);

		$ip4 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('1.1.1.7', '1.1.1.7/0', TRUE, $ip4, $ip6));
		$this->assertSame(['1.1.1.7/0'], $ip4);
	}

	public function testMultipleCallsAppendAcrossSharedArrays(): void
	{
		// The 6 original sites accumulate into the SAME per-feed arrays across many
		// lines -- pins that the helper appends (never resets) the by-ref arrays.
		$ip4 = [];
		$ip6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('192.0.2.9', '192.0.2.9', FALSE, $ip4, $ip6));
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('2001:db8::1', '2001:db8::1', FALSE, $ip4, $ip6));
		$this->assertSame(['192.0.2.9'], $ip4);
		$this->assertSame(['2001:db8::1'], $ip6);
	}

	/** @return array<string, array{string}> */
	public static function mappedV6Provider(): array
	{
		return [
			'dotted tail' => ['::ffff:192.168.1.100'],
			'hex tail'    => ['::ffff:c0a8:164'],
			'upper case'  => ['::FFFF:C0A8:164'],
			'long form'   => ['0:0:0:0:0:ffff:c0a8:164'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('mappedV6Provider')]
	public function testMappedV6IsCollectedAsItsIpv4(string $mapped): void
	{
		// A client connecting to ::ffff:a.b.c.d sends an IPv4 packet, which never matches a
		// v6 table entry -- the address belongs in the v4 list.
		$ip4 = [];
		$ip6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip($mapped, $mapped, TRUE, $ip4, $ip6));
		$this->assertSame([['192.168.1.100'], []], [$ip4, $ip6], "mapped {$mapped}");
	}

	public function testMappedV6UnwrapStillHonoursSuppression(): void
	{
		$GLOBALS['pfb']['supp'] = PfbToggle::On;
		$ip4 = [];
		$ip6 = [];
		pfb_dnsbl_collect_feed_ip('::ffff:192.168.1.100', '::ffff:192.168.1.100', FALSE, $ip4, $ip6);
		$this->assertSame([[], []], [$ip4, $ip6], 'a suppressed RFC1918 address must not land in either list');
	}

	public function testCompatibleV6StaysV6(): void
	{
		// ::a.b.c.d (IPv4-compatible, deprecated) is not unwrapped; pfb_ip_is_internal() treats it the same.
		$ip4 = [];
		$ip6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('::192.168.1.100', '::192.168.1.100', TRUE, $ip4, $ip6));
		$this->assertSame([[], ['::192.168.1.100']], [$ip4, $ip6]);
	}

	/** @return array<string, array{string, bool, list<string>, list<string>}> */
	public static function cidrCandidateProvider(): array
	{
		return [
			'mapped /120 is the v4 /24'              => ['::ffff:192.168.1.0/120', FALSE, ['192.168.1.0/24'], []],
			'mapped /128 is the bare host'           => ['::ffff:192.168.1.7/128', FALSE, ['192.168.1.7'], []],
			'mapped /96 feed clamps like /0'         => ['::ffff:192.168.1.0/96', FALSE, ['192.168.1.0'], []],
			'mapped /96 custom keeps the whole family' => ['::ffff:192.168.1.0/96', TRUE, ['192.168.1.0/0'], []],
			'mapped /95 stays v6'                    => ['::ffff:0:0/95', FALSE, [], ['::ffff:0.0.0.0/95']],
			'v6 CIDR is sanitized to canonical form' => ['2001:DB8:0::/32', FALSE, [], ['2001:db8::/32']],
			'v6 feed /0 clamps to the host'          => ['2001:db8::/0', FALSE, [], ['2001:db8::']],
			'v6 custom /0 is kept'                   => ['2001::/0', TRUE, [], ['2001::/0']],
			'v6 zone is dropped'                     => ['fe80::1%em0/64', FALSE, [], []],
			'v6 all-zeros is dropped'                => ['::/0', TRUE, [], []],
		];
	}

	/**
	 * @param list<string> $ip4
	 * @param list<string> $ip6
	 */
	#[DataProvider('cidrCandidateProvider')]
	public function testCidrCandidateIsCollectedThroughTheSanitizers(string $candidate, bool $custom, array $ip4, array $ip6): void
	{
		$got4 = [];
		$got6 = [];
		$guard = explode('/', $candidate, 2)[0];
		$this->assertSame($ip4 !== [] || $ip6 !== [], pfb_dnsbl_collect_feed_ip($guard, $candidate, $custom, $got4, $got6));
		$this->assertSame([$ip4, $ip6], [$got4, $got6]);
	}

	public function testBareNonCanonicalV6StaysRaw(): void
	{
		$ip4 = [];
		$ip6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('2001:DB8:0::1', '2001:DB8:0::1', FALSE, $ip4, $ip6));
		$this->assertSame([[], ['2001:DB8:0::1']], [$ip4, $ip6]);
	}
}
