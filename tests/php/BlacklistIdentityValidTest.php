<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** The blacklist identity rule: a non-empty token of [A-Za-z0-9,_-] that is not '0' (callers exclude the comma for an item xml). */
#[CoversFunction('pfb_blacklist_identity_valid')]
final class BlacklistIdentityValidTest extends TestCase
{
	public function testTheCommaIsInTheCharsetAndOtherSeparatorsAreNot(): void
	{
		$this->assertTrue(pfb_blacklist_identity_valid('shallalist,ut1'));
		$this->assertFalse(pfb_blacklist_identity_valid('shallalist;ut1'));
	}

	public function testZeroEmptyAndNonStringsAreNotIdentities(): void
	{
		$this->assertTrue(pfb_blacklist_identity_valid('ut1'));
		$this->assertFalse(pfb_blacklist_identity_valid('0'));
		$this->assertFalse(pfb_blacklist_identity_valid(''));
		$this->assertFalse(pfb_blacklist_identity_valid(['ut1']));
		$this->assertFalse(pfb_blacklist_identity_valid(NULL));
	}
}
