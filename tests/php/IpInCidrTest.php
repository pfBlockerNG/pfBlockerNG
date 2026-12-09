<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_ip_in_cidr(): the binary-containment helper, matching an address by its packed bytes against a CIDR.
 */
#[CoversFunction('pfb_ip_in_cidr')]
final class IpInCidrTest extends TestCase
{
	public function testIpInCidrMatchesInsideRange(): void
	{
		$this->assertTrue(pfb_ip_in_cidr('10.1.2.3', '10.0.0.0/8'));
		$this->assertTrue(pfb_ip_in_cidr('2001:db8::5', '2001:db8::/32'));
	}

	public function testIpJustOutsideCidrDoesNotMatch(): void
	{
		// 100.128.0.1 is one block above the 100.64.0.0/10 (CGNAT) upper bound.
		$this->assertFalse(pfb_ip_in_cidr('100.128.0.1', '100.64.0.0/10'));
		$this->assertFalse(pfb_ip_in_cidr('172.32.0.1', '172.16.0.0/12'));
	}

	public function testIpInCidrFamilyMismatchDoesNotMatch(): void
	{
		// A v4 address can never be contained in a v6 CIDR, nor a bare (non-CIDR) arg.
		$this->assertFalse(pfb_ip_in_cidr('10.0.0.1', 'fc00::/7'));
		$this->assertFalse(pfb_ip_in_cidr('::1', '10.0.0.0/8'));
		$this->assertFalse(pfb_ip_in_cidr('10.0.0.1', '10.0.0.0'));
	}
}
