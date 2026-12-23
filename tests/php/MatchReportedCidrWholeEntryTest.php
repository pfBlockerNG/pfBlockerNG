<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5633: pfb_match_reported_cidr() checked only the first two '/'-separated parts of a candidate line and
 * then returned the whole line, so a malformed line in a list file such as '203.0.113.0/24/extra text' was taken
 * as the network that covers 203.0.113.7, and its full text went into the IP logs. A candidate counts only when
 * its whole entry is one network.
 */
#[CoversFunction('pfb_match_reported_cidr')]
final class MatchReportedCidrWholeEntryTest extends TestCase
{
	// A warning becomes an exception, so a candidate that reaches the mask arithmetic malformed fails the test.
	private function assertNeverWarnsOrThrows(callable $call): mixed
	{
		set_error_handler(static function (int $errno, string $errstr): bool {
			throw new \ErrorException($errstr, 0, $errno);
		}, E_WARNING);

		try {
			return $call();
		} finally {
			restore_error_handler();
		}
	}

	/** @return array<string, array{string, string, bool}> candidate entry, logged address, IPv4 */
	public static function entriesWithTextAfterTheLength(): array
	{
		return [
			'v4, a third / part'        => ['203.0.113.0/24/extra text', '203.0.113.7', TRUE],
			'v4, a second length'       => ['203.0.113.0/24/24', '203.0.113.7', TRUE],
			'v4, a blank and a remark'  => ['203.0.113.0/24 extra text', '203.0.113.7', TRUE],
			'v4, a comma and columns'   => ['203.0.113.0/24,1,127', '203.0.113.7', TRUE],
			'v4, a zero-padded length'  => ['203.0.113.0/00024', '203.0.113.7', TRUE],
			'v6, a third / part'        => ['2001:db8::/32/extra text', '2001:db8::7', FALSE],
			'v6, a blank and a remark'  => ['2001:db8::/32 extra text', '2001:db8::7', FALSE],
			'v6, a zero-padded length'  => ['2001:db8::/000032', '2001:db8::7', FALSE],
		];
	}

	/**
	 * Given a list line whose entry has text after a prefix length that covers the logged address,
	 *   followed by a line with that network alone,
	 * When the line that covers the address is looked up,
	 * Then the malformed line is skipped and the next line is returned, as for a bad prefix length.
	 */
	#[DataProvider('entriesWithTextAfterTheLength')]
	public function test_an_entry_with_text_after_its_length_is_skipped(string $entry, string $ip, bool $v4): void
	{
		$network = strtok($entry, '/') . '/' . ($v4 ? '24' : '32');
		$result = [
			"/var/db/pfblockerng/deny/BadFeed.txt:{$entry}",
			"/var/db/pfblockerng/deny/GoodFeed.txt:{$network}",
		];

		$match = $this->assertNeverWarnsOrThrows(fn () => pfb_match_reported_cidr($result, $ip, $v4));

		$this->assertSame(['GoodFeed', $network], $match, "{$entry} must be skipped");
	}

	/** @return array<string, array{string, string, bool}> candidate entry, logged address, IPv4 */
	public static function networksAsPfSenseWritesThem(): array
	{
		return [
			'v4, three-digit length'    => ['203.0.113.0/024', '203.0.113.7', TRUE],
			'v6, upper-case hex'        => ['2001:DB8::/32', '2001:db8::7', FALSE],
			'v6, three-digit length'    => ['2001:db8::/032', '2001:db8::7', FALSE],
			'v6, dotted tail'           => ['2001:db8::198.51.100.0/120', '2001:db8::c633:6407', FALSE],
		];
	}

	/**
	 * Given a list line with one network in a spelling pfSense accepts,
	 * When the line that covers the address is looked up,
	 * Then that line is returned.
	 */
	#[DataProvider('networksAsPfSenseWritesThem')]
	public function test_a_network_pfsense_accepts_still_matches(string $entry, string $ip, bool $v4): void
	{
		$result = ["/var/db/pfblockerng/deny/GoodFeed.txt:{$entry}"];

		$match = $this->assertNeverWarnsOrThrows(fn () => pfb_match_reported_cidr($result, $ip, $v4));

		$this->assertSame(['GoodFeed', $entry], $match);
	}
}
