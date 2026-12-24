<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5302: a DNSBL row whose mode ends in _CNAME was blocked (or drew an IDN alert) on a CNAME target of the queried
 * name. Its icons act on the target, the evaluated domain of the row: the Whitelist "+" adds it. The tooltip names the
 * same domain, and an exact DNSBL Whitelist entry of the target shows the trash can that deletes that entry, as an
 * entry of the queried name does. Rows of every other mode keep naming the queried name.
 */
#[CoversFunction('dnsbl_whitelist_type')]
final class AlertsCnameRowWhitelistTest extends TestCase
{
	private const QUERIED = 'alias.example.com';
	private const TARGET = 'edge.cdn.example.net';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	/**
	 * The Whitelist icon of a DNSBL row of $mode, its evaluated domain the target, over the whitelist $entries.
	 *
	 * @param list<string> $entries
	 * @return array{icon: string, found: bool}
	 */
	private function icon(string $mode, array $entries, string $queried = self::QUERIED, string $target = self::TARGET): array
	{
		$data = [];
		foreach ($entries as $entry) {
			$data[explode(' ', $entry)[0]] = "{$entry}\r\n";
		}
		$fields = ['DNSBL-python', '2026-01-01 00:00:00', $queried, '10.0.0.9', 'Python', $mode, 'DNSBL_Ads', $target, 'AdsFeed', '+'];
		[$supp_dom, , $found] = dnsbl_whitelist_type($fields, ['dnsblwhitelist' => ['data' => $data]], FALSE, FALSE, $target);
		return ['icon' => html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5), 'found' => $found];
	}

	/** @return array<string, array{string}> */
	public static function cnameModes(): array
	{
		return ['a block of a target' => ['Python_CNAME'], 'a DNSBL block of a target' => ['DNSBL_CNAME'],
			'an IDN alert on a target' => ['Homoglyph_Alert_CNAME']];
	}

	/**
	 * Given  a _CNAME row and no whitelist entry of either name
	 * When   the row renders
	 * Then   the "+" adds the target, and its tooltip names the target, not the queried name
	 */
	#[DataProvider('cnameModes')]
	public function testTheAddTooltipOfACnameRowNamesTheTarget(string $mode): void
	{
		$row = $this->icon($mode, ['keep.example.org']);

		$this->assertFalse($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|add|' . self::TARGET . '|AdsFeed"', $row['icon']);
		$this->assertStringContainsString('Whitelist [ ' . self::TARGET . ' ]', $row['icon']);
		$this->assertStringContainsString('2) Whitelist only [ ' . self::TARGET . ' ]', $row['icon']);
		$this->assertStringNotContainsString(self::QUERIED, $row['icon'], 'the tooltip must not name the queried name');
	}

	/**
	 * Given  a _CNAME row whose target has an exact whitelist entry
	 * When   the row renders
	 * Then   it shows the trash can that deletes that entry, not the "+" that would add it again
	 */
	#[DataProvider('cnameModes')]
	public function testAnExactEntryOfTheTargetIsShownAsWhitelisted(string $mode): void
	{
		$row = $this->icon($mode, [self::TARGET, 'keep.example.org']);

		$this->assertTrue($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::TARGET . '"', $row['icon']);
		$this->assertStringContainsString('Whitelisted:&emsp;[ ' . self::TARGET . ' ]', str_replace("\u{2003}", '&emsp;', $row['icon']));
		$this->assertStringNotContainsString('DNSBLWT|add|', $row['icon']);
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a _CNAME row whose queried name and target both have an exact whitelist entry, the target's in capitals
	 * When   the row renders
	 * Then   the queried name's entry is found first, as before; the target's is found in any letter case
	 */
	public function testTheQueriedNamesEntryComesFirstAndTheTargetsIsFoundInAnyCase(): void
	{
		$both = $this->icon('Python_CNAME', [self::QUERIED, self::TARGET]);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::QUERIED . '"', $both['icon']);

		$upper = $this->icon('Python_CNAME', [self::TARGET], self::QUERIED, strtoupper(self::TARGET));
		$this->assertTrue($upper['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::TARGET . '"', $upper['icon']);
	}

	/**
	 * Given  a TLD_CNAME row, whose evaluated domain is the zone that blocked the target, and an exact entry of that zone
	 * When   it renders
	 * Then   the zone's exact entry does not count as whitelisting the row: an exact entry does not lift a zone block
	 */
	public function testATldCnameRowDoesNotTakeAnExactEntryOfItsZone(): void
	{
		$fields = ['DNSBL-python', '2026-01-01 00:00:00', self::QUERIED, '10.0.0.9', 'Python', 'TLD_CNAME', 'DNSBL_Ads', 'example.net',
			'AdsFeed', '+'];
		[$supp_dom, , $found] = dnsbl_whitelist_type($fields, ['dnsblwhitelist' => ['data' => ['example.net' => "example.net\r\n"]]],
			FALSE, TRUE, 'example.net');

		$this->assertFalse($found);
		$this->assertStringContainsString('id="DNSBLWT|add|example.net|AdsFeed|', $supp_dom);
		$this->assertStringNotContainsString('delete_domain', $supp_dom);
	}

	/**
	 * Given  a _CNAME row whose queried name has an exact whitelist entry, which lets the reply through
	 * When   the row renders
	 * Then   the trash can deletes that entry and says it is in the Whitelist, not that the target still blocks the name
	 */
	#[DataProvider('cnameModes')]
	public function testAnExactEntryOfTheQueriedNameIsShownAsWhitelisted(string $mode): void
	{
		$row = $this->icon($mode, [self::QUERIED, 'keep.example.org']);

		$this->assertTrue($row['found']);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::QUERIED . '"', $row['icon']);
		$this->assertStringContainsString('Whitelisted:&emsp;[ ' . self::QUERIED . ' ]', str_replace("\u{2003}", '&emsp;', $row['icon']));
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a TLD_CNAME row, its "+" adding the zone that blocked the target, and a TLD row of the same names
	 * When   they render with no whitelist entry
	 * Then   both tooltips name the zone and offer its wildcard and TLD Exclusion, as their dialog does (issue #5689)
	 */
	public function testTheAddTooltipOfATldCnameRowNamesItsZone(): void
	{
		$tooltip = static function (string $mode): string {
			$fields = ['DNSBL-python', '2026-01-01 00:00:00', self::QUERIED, '10.0.0.9', 'Python', $mode, 'DNSBL_Ads', 'example.net',
				'AdsFeed', '+'];
			[$supp_dom] = dnsbl_whitelist_type($fields, ['dnsblwhitelist' => ['data' => []]], FALSE, TRUE, 'example.net');
			return html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5);
		};

		$cname = $tooltip('TLD_CNAME');
		$this->assertStringContainsString('id="DNSBLWT|add|example.net|AdsFeed|TLD_CNAME"', $cname);
		$this->assertStringContainsString('Whitelist [ example.net ]', $cname);
		$this->assertStringContainsString('1) Wildcard whitelist [ .example.net ]', $cname);
		$this->assertStringContainsString('2) Add [ example.net ] to the TLD Exclusion customlist', $cname);
		$this->assertStringNotContainsString('Whitelist [ ' . self::QUERIED . ' ]', $cname);

		$tld = $tooltip('TLD');
		$this->assertStringContainsString('Whitelist [ example.net ]', $tld);
		$this->assertStringContainsString('2) Add [ example.net ] to the TLD Exclusion customlist', $tld);
		$this->assertStringNotContainsString('Whitelist [ ' . self::QUERIED . ' ]', $tld);
	}

	/**
	 * Given  a row of a mode without _CNAME, whose evaluated domain is the queried name
	 * When   it renders, with the name whitelisted or not
	 * Then   the tooltip and the trash can name the queried name, as before
	 */
	public function testARowWithoutCnameStillNamesTheQueriedName(): void
	{
		$plain = $this->icon('Python', [], self::QUERIED, self::QUERIED);
		$this->assertStringContainsString('Whitelist [ ' . self::QUERIED . ' ]', $plain['icon']);

		$listed = $this->icon('Python', [self::QUERIED], self::QUERIED, self::QUERIED);
		$this->assertStringContainsString('id="DNSBLWT|delete_domain|' . self::QUERIED . '"', $listed['icon']);

		$other = $this->icon('Python', [self::TARGET], self::QUERIED, self::QUERIED);
		$this->assertFalse($other['found'], 'an entry of another name does not count for a row without _CNAME');
	}

	/**
	 * Issue #5689 uses the queried name for the "+" only on a direct IDN block or alert row.
	 * Given  a row of another mode whose evaluated domain is not the queried name
	 * When   it renders, its evaluated domain chosen as the page chooses it
	 * Then   its "+" keeps posting the evaluated domain
	 */
	public function testOnlyAnIdnRowsAddIconPostsTheQueriedName(): void
	{
		$add = static function (string $mode, string $evaluated): string {
			$fields = ['DNSBL-python', '2026-01-01 00:00:00', self::QUERIED, '10.0.0.9', 'Python', $mode, 'DNSBL_Ads', $evaluated,
				'AdsFeed', '+'];
			$GLOBALS['clists'] = ['dnsblwhitelist' => ['data' => []], 'tld_wildcard_exclusion' => ['data' => []]];
			[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
			[$supp_dom] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
			return html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5);
		};

		$this->assertStringContainsString('id="DNSBLWT|add|NXRA|AdsFeed"', $add('Upstream_Block', 'NXRA'));
		$this->assertStringContainsString('id="DNSBLWT|add|' . self::QUERIED . '|AdsFeed"',
			$add('Homoglyph_Alert', 'xn--bnk-1ce [bաnk] Armenian Latin'));
	}
}
