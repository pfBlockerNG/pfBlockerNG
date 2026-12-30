<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6463: **Allow Only Selected Domain Suffixes** allows the default suffixes only when no suffix is selected in any of the four
 * lists, as its help says. A selection in another list than the generic one stores the selection, with ARPA and the local TLD that
 * every stored generic list starts with.
 */
final class DnsblTldAllowDefaultsTest extends TestCase
{
	private const DEFAULTS = ['arpa', 'lan', 'com', 'net', 'org', 'edu', 'ca', 'co', 'io'];

	/** @param array<string, list<string>> $post */
	private static function stored(array $post, string $localTld = 'lan'): array
	{
		return array_intersect_key(pfb_dnsbl_policy_from_post($post, $localTld, self::DEFAULTS),
			array_flip(['tld_allow_gtld', 'tld_allow_cctld', 'tld_allow_itld', 'tld_allow_bgtld']));
	}

	public function testNoSelectionInAnyListStoresTheDefaults(): void
	{
		$this->assertSame(['tld_allow_gtld' => 'arpa,lan,com,net,org,edu,ca,co,io', 'tld_allow_cctld' => '', 'tld_allow_itld' => '', 'tld_allow_bgtld' => ''],
			self::stored([]));
	}

	/** ARPA is an option of the generic list, and the page shows it selected after every save with a selection. To get the defaults again, clear it too. */
	public function testArpaAloneIsASelectionAsItWasBefore(): void
	{
		$this->assertSame('arpa,lan', self::stored(['tld_allow_gtld' => ['arpa']])['tld_allow_gtld'], 'no public suffix is added to a choice of ARPA');
		$this->assertSame('arpa,0,dev', self::stored(['tld_allow_gtld' => ['dev']], '0')['tld_allow_gtld'], 'pfSense takes a domain like site.0');
	}

	#[TestWith(['tld_allow_cctld', ['uk', 'de']])]
	#[TestWith(['tld_allow_itld', ['xn--11b4c3d']])]
	#[TestWith(['tld_allow_bgtld', ['ovh']])]
	public function testASelectionInAnotherListAloneAddsNoDefaultSuffix(string $list, array $selected): void
	{
		$expected = ['tld_allow_gtld' => 'arpa,lan', 'tld_allow_cctld' => '', 'tld_allow_itld' => '', 'tld_allow_bgtld' => ''];
		$expected[$list] = implode(',', $selected);

		$this->assertSame($expected, self::stored([$list => $selected]));
		$this->assertSame($expected, self::stored([$list => $selected, 'tld_allow_gtld' => ['arpa']]), 'the same page saved again, with the ARPA it shows selected');
	}

	public function testAGenericSelectionAloneIsStored(): void
	{
		$this->assertSame('arpa,lan,dev', self::stored(['tld_allow_gtld' => ['dev']])['tld_allow_gtld']);
	}

	public function testASavedGenericSelectionIsStoredTheSameWhenThePageIsSavedAgain(): void
	{
		$this->assertSame('arpa,lan,com', self::stored(['tld_allow_gtld' => ['arpa', 'com']])['tld_allow_gtld']);
		$this->assertSame('arpa,com', self::stored(['tld_allow_gtld' => ['arpa', 'com']], 'com')['tld_allow_gtld'], 'a local TLD that is a generic one stands once');
	}

	public function testAFirewallWithoutALocalTldStoresNoEmptySuffix(): void
	{
		$this->assertSame('arpa,com', self::stored(['tld_allow_gtld' => ['com']], '')['tld_allow_gtld']);
	}

	public function testAGenericSelectionIsStoredAfterArpaAndTheLocalTld(): void
	{
		$this->assertSame('arpa,lan,com,dev', self::stored(['tld_allow_gtld' => ['com', 'dev'], 'tld_allow_cctld' => ['uk']])['tld_allow_gtld']);
	}
}
