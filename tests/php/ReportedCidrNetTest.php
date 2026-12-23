<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5697 -- a CIDR row of the feed lookup is parsed once, then checked against each address.
 *
 * The prefix round of find_reported_header() and pfb_find_reported_headers() reads the grep
 * output a line at a time. pfb_reported_cidr_net() turns one CIDR row into a network once, and
 * pfb_reported_cidr_has() checks an address against it, so a row is not parsed again for every
 * address the batched lookup still looks for. The rules are the ones pfb_match_reported_cidr()
 * has applied: a malformed row is no network (issue #1157), and an IPv6 prefix that is not at
 * its start address is normalized (pfSense redmine 14256).
 */
#[CoversFunction('pfb_reported_cidr_net')]
#[CoversFunction('pfb_reported_cidr_has')]
final class ReportedCidrNetTest extends TestCase
{
	/** Run $call with every warning turned into an exception. */
	private function withoutWarnings(callable $call): mixed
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

	/**
	 * Scenario: an IPv4 /24 row.
	 * Then it holds an address inside it, and not one just outside it.
	 */
	public function testAnIpv4RowHoldsTheAddressesInsideIt(): void
	{
		$net = pfb_reported_cidr_net('203.0.113.0/24', TRUE);

		$this->assertNotNull($net);
		$this->assertTrue(pfb_reported_cidr_has($net, '203.0.113.5'));
		$this->assertTrue(pfb_reported_cidr_has($net, '203.0.113.255'));
		$this->assertFalse(pfb_reported_cidr_has($net, '203.0.114.5'));
	}

	/**
	 * Scenario: an IPv4 /32 row and an IPv4 row that is not at its start address.
	 * Then the /32 holds only its own address, and the other row holds its whole network.
	 */
	public function testAnIpv4HostRowAndAnUnalignedRow(): void
	{
		$host = pfb_reported_cidr_net('10.1.2.3/32', TRUE);
		$wide = pfb_reported_cidr_net('10.1.2.3/8', TRUE);

		$this->assertTrue(pfb_reported_cidr_has($host, '10.1.2.3'));
		$this->assertFalse(pfb_reported_cidr_has($host, '10.1.2.4'));
		$this->assertTrue(pfb_reported_cidr_has($wide, '10.200.0.1'));
		$this->assertFalse(pfb_reported_cidr_has($wide, '11.0.0.1'));
	}

	/**
	 * Scenario: an IPv6 /48 row that is not at its start address.
	 * Then it is taken as the /48 from its start address, which holds the addresses of that /48
	 * and not one in the next /48.
	 */
	public function testAnIpv6RowIsNormalizedToItsNetwork(): void
	{
		$net = pfb_reported_cidr_net('2001:db8:1::5/48', FALSE);

		$this->assertSame([FALSE, '2001:db8:1::/48'], $net);
		$this->assertTrue(pfb_reported_cidr_has($net, '2001:db8:1::9'));
		$this->assertTrue(pfb_reported_cidr_has($net, '2001:db8:1:ffff::1'));
		$this->assertFalse(pfb_reported_cidr_has($net, '2001:db8:2::1'));
	}

	/** @return array<string, array{string, bool}> */
	public static function malformedRows(): array
	{
		return [
			'v4 empty mask'       => ['1.2.3.0/', TRUE],
			'v4 mask over 32'     => ['1.2.3.0/33', TRUE],
			'v4 negative mask'    => ['1.2.3.0/-1', TRUE],
			'v4 text in the mask' => ['1.2.3.0/2x', TRUE],
			'v4 short address'    => ['1.2.3/24', TRUE],
			'v4 no mask'          => ['1.2.3.0', TRUE],
			'v6 length over 128'  => ['2001:db8::/129', FALSE],
			'v6 bad prefix'       => ['zz::/48', FALSE],
			'v6 empty length'     => ['2001:db8::/', FALSE],
		];
	}

	/**
	 * Scenario: a malformed row.
	 * Then it is no network, and no warning is raised.
	 */
	#[DataProvider('malformedRows')]
	public function testAMalformedRowIsNoNetwork(string $cidr, bool $v4_type): void
	{
		$this->assertNull($this->withoutWarnings(fn () => pfb_reported_cidr_net($cidr, $v4_type)));
	}
}
