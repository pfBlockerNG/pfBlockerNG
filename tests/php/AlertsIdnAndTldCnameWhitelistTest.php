<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5689: the Whitelist icon of a DNSBL row acts on a domain name, and its text says what lifts the block.
 *
 * - A direct IDN block or alert row logs the dual form ("xn--... [decoded] script") as its evaluated domain. Its "+"
 *   and the lookup of a wildcard entry use the queried name.
 * - The wildcard lookup does not depend on the letter case the client queried the name with.
 * - A TLD_CNAME row (the queried name is a CNAME of a name below a wildcard-blocked zone): an exact entry of the
 *   queried name lifts its block, so it is shown as whitelisted with no "still being Wildcard blocked" text, and the
 *   "+" tooltip offers what its dialog offers -- the zone's wildcard or the TLD Exclusion, both for every name below it.
 */
#[CoversFunction('dnsbl_whitelist_type')]
final class AlertsIdnAndTldCnameWhitelistTest extends TestCase
{
	private const IDN = 'xn--bnk-1ce.com';
	private const DUAL = 'xn--bnk-1ce [bաnk] Armenian Latin';
	private const QUERIED = 'app.shop.example';
	private const ZONE = 'tracker.example';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/**
	 * The Whitelist icon of a row over the whitelist $entries, its type and evaluated domain as logged.
	 *
	 * @param list<string> $entries
	 * @return array{icon: string, found: bool}
	 */
	private function icon(string $queried, string $mode, string $evaluated, array $entries): array
	{
		$data = [];
		foreach ($entries as $entry) {
			$data[explode(' ', $entry)[0]] = "{$entry}\r\n";
		}
		$fields = ['DNSBL-python', '2026-01-01 00:00:00', $queried, '10.0.0.9', 'Python', $mode, 'DNSBL_Ads', $evaluated, 'AdsFeed', '+'];
		$GLOBALS['clists'] = ['dnsblwhitelist' => ['data' => $data], 'tld_wildcard_exclusion' => ['data' => []]];
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$supp_dom, , $found] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
		return ['icon' => str_replace("\u{2003}", '&emsp;', html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5)), 'found' => $found];
	}

	/** @return array<string, array{string}> */
	public static function idnModes(): array
	{
		return ['a direct IDN block' => ['Python'], 'an IDN alert' => ['Homoglyph_Alert']];
	}

	/**
	 * Given  a direct IDN block or alert row, its evaluated domain the dual form
	 * When   the row renders with no whitelist entry of the name
	 * Then   the "+" posts the queried name, not the dual-form text
	 */
	#[DataProvider('idnModes')]
	public function testTheAddIconOfAnIdnRowPostsTheQueriedName(string $mode): void
	{
		$row = $this->icon(self::IDN, $mode, self::DUAL, ['keep.example.org']);

		$this->assertFalse($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|add|' . self::IDN . '|AdsFeed"', $row['icon']);
		$this->assertStringNotContainsString('[bաnk]', $row['icon'], 'the icon must not carry the dual-form text');
	}

	/**
	 * Given  a direct IDN block or alert row, and a wildcard entry of the queried name
	 * When   the row renders
	 * Then   it is shown as whitelisted by that entry, with the trash can that deletes it
	 */
	#[DataProvider('idnModes')]
	public function testAWildcardEntryOfAnIdnRowsNameIsFound(string $mode): void
	{
		$row = $this->icon(self::IDN, $mode, self::DUAL, ['.' . self::IDN]);

		$this->assertTrue($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domainwildcard|' . self::IDN . '"', $row['icon']);
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a row that spells the name with capitals, and a wildcard entry of the name or of a parent
	 * When   the row renders
	 * Then   the entry is found; the name's own entry has the plain text, a parent's says it still blocks
	 */
	public function testTheWildcardLookupIgnoresLetterCase(): void
	{
		$own = $this->icon('ADS.Example.com', 'DNSBL', 'ADS.Example.com', ['.ads.example.com']);
		$this->assertTrue($own['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domainwildcard|ads.example.com"', $own['icon']);
		$this->assertStringNotContainsString('still being Wildcard blocked', $own['icon']);

		$parent = $this->icon('ADS.Example.com', 'DNSBL', 'ADS.Example.com', ['.example.com']);
		$this->assertTrue($parent['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domainwildcard|example.com"', $parent['icon']);
	}

	/**
	 * Given  a TLD_CNAME row whose queried name has an exact whitelist entry
	 * When   the row renders
	 * Then   the entry is shown as whitelisting the row, with no "still being Wildcard blocked" text
	 */
	public function testAnExactEntryOfATldCnameRowsQueriedNameHasThePlainText(): void
	{
		$row = $this->icon(self::QUERIED, 'TLD_CNAME', self::ZONE, [self::QUERIED]);

		$this->assertTrue($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::QUERIED . '"', $row['icon']);
		$this->assertStringContainsString('The following Domain exists in the DNSBL Whitelist', $row['icon']);
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a TLD_CNAME row with no whitelist entry
	 * When   the row renders
	 * Then   its "+" tooltip offers what its dialog offers: the zone's wildcard and the TLD Exclusion, both for every
	 *        name below the zone
	 */
	public function testTheTooltipOfATldCnameRowOffersTheWildcardAndTheExclusion(): void
	{
		$row = $this->icon(self::QUERIED, 'TLD_CNAME', self::ZONE, ['keep.example.org']);

		$this->assertFalse($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|add|' . self::ZONE . '|AdsFeed|TLD_CNAME"', $row['icon']);
		$this->assertStringContainsString('1) Wildcard whitelist [ .' . self::ZONE . ' ]', $row['icon']);
		$this->assertStringContainsString('2) Add [ ' . self::ZONE . ' ] to the TLD Exclusion customlist', $row['icon']);
		$this->assertStringContainsString('Either one lifts this zone\'s block of every name below [ ' . self::ZONE . ' ].'
			. ' The Exclusion does not lift a block by a wider zone.', $row['icon']);
		$this->assertStringNotContainsString('Whitelist only', $row['icon']);
	}
}
