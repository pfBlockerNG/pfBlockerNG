<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5689: the "+" of a TLD row (a name below a wildcard-blocked zone) posts the zone, and its dialog offers the
 * zone's wildcard whitelist or its TLD Exclusion. Its tooltip says the same: it names the zone, not the queried name,
 * and offers the Exclusion, not an exact entry.
 */
#[CoversFunction('dnsbl_whitelist_type')]
final class AlertsTldRowTooltipTest extends TestCase
{
	private const ZONE = 'tracker.example';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/** @return array<string, array{string}> */
	public static function queriedNames(): array
	{
		return ['a name below the zone' => ['ads.' . self::ZONE], 'the zone itself' => [self::ZONE]];
	}

	/**
	 * Given  a TLD row with no whitelist entry
	 * When   the row renders
	 * Then   the "+" tooltip names the zone and offers its wildcard and its TLD Exclusion
	 */
	#[DataProvider('queriedNames')]
	public function testTheTooltipOfATldRowNamesTheZoneAndOffersTheExclusion(string $queried): void
	{
		$fields = ['DNSBL-python', '2026-01-01 00:00:00', $queried, '10.0.0.9', 'Python', 'TLD', 'DNSBL_Ads', self::ZONE,
			'AdsFeed', '+'];
		$GLOBALS['clists'] = ['dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$supp_dom] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
		$icon = html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5);

		$this->assertStringContainsString('id="DNSBLWT|add|' . self::ZONE . '|AdsFeed|TLD"', $icon);
		$this->assertStringContainsString('Whitelist [ ' . self::ZONE . ' ]', $icon);
		$this->assertStringContainsString('1) Wildcard whitelist [ .' . self::ZONE . ' ]', $icon);
		$this->assertStringContainsString('2) Add [ ' . self::ZONE . ' ] to the TLD Exclusion customlist', $icon);
		$this->assertStringContainsString('Either one lifts this zone\'s block of every name below [ ' . self::ZONE . ' ].'
			. ' The Exclusion does not lift a block by a wider zone.', $icon);
		$this->assertStringNotContainsString('Whitelist only', $icon);
		if ($queried !== self::ZONE) {
			$this->assertStringNotContainsString('Whitelist [ ' . $queried . ' ]', $icon, 'the tooltip names the queried name');
		}
	}

	/**
	 * Given  a TLD row whose queried name has an exact whitelist entry, which lifts the zone's block of that name
	 * When   the row renders
	 * Then   the entry is shown as whitelisting the row, with no "still being Wildcard blocked" text
	 */
	public function testAnExactEntryOfATldRowsQueriedNameHasThePlainText(): void
	{
		$queried = 'ads.' . self::ZONE;
		$fields = ['DNSBL-python', '2026-01-01 00:00:00', $queried, '10.0.0.9', 'Python', 'TLD', 'DNSBL_Ads', self::ZONE,
			'AdsFeed', '+'];
		$GLOBALS['clists'] = ['dnsblwhitelist' => ['data' => [$queried => "{$queried}\r\n"]], 'tld_wildcard_exclusion' => ['data' => []]];
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$supp_dom, , $found] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
		$icon = html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5);

		$this->assertTrue($found);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . $queried . '"', $icon);
		$this->assertStringContainsString('The following Domain exists in the DNSBL Whitelist', $icon);
		$this->assertStringNotContainsString('still being Wildcard blocked', $icon);
	}
}
