<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #3475: the Blacklist page saves blacklist_selected comma-joined; the comma must stay a valid identity character. */
#[CoversFunction('pfb_blacklist_identity_valid')]
final class BlacklistIdentityValidTest extends TestCase
{
	public function testACommaJoinedSelectionIsValidAndAnotherSeparatorIsNot(): void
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
