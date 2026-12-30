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
	private static function stored(array $post): array
	{
		return array_intersect_key(pfb_dnsbl_policy_from_post($post, 'lan', self::DEFAULTS),
			array_flip(['tld_allow_gtld', 'tld_allow_cctld', 'tld_allow_itld', 'tld_allow_bgtld']));
	}

	public function testNoSelectionInAnyListStoresTheDefaults(): void
	{
		$this->assertSame(['tld_allow_gtld' => 'arpa,lan,com,net,org,edu,ca,co,io', 'tld_allow_cctld' => '', 'tld_allow_itld' => '', 'tld_allow_bgtld' => ''],
			self::stored([]));
	}

	#[TestWith(['tld_allow_cctld'])]
	#[TestWith(['tld_allow_itld'])]
	#[TestWith(['tld_allow_bgtld'])]
	public function testASelectionInAnotherListAloneAddsNoDefaultSuffix(string $list): void
	{
		$expected = ['tld_allow_gtld' => 'arpa,lan', 'tld_allow_cctld' => '', 'tld_allow_itld' => '', 'tld_allow_bgtld' => ''];
		$expected[$list] = 'uk,de';

		$this->assertSame($expected, self::stored([$list => ['uk', 'de']]));
	}

	public function testAGenericSelectionIsStoredAfterArpaAndTheLocalTld(): void
	{
		$this->assertSame('arpa,lan,com,dev', self::stored(['tld_allow_gtld' => ['com', 'dev'], 'tld_allow_cctld' => ['uk']])['tld_allow_gtld']);
	}
}
