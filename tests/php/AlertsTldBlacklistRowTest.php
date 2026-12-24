<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5919: a row that the TLD Blacklist blocked (Group DNSBL_TLD) logs the blacklisted TLD as its evaluated
 * domain. A Whitelist entry or a temporary Unlock of the queried name lifts that block, so the row's icons act on the
 * queried name: the "+" offers its wildcard or the name only, an entry of the name shows as whitelisted, and Unlock
 * and the Threat Lookup open the name. A row of another zone keeps its zone's icons (issue #5689).
 */
#[CoversFunction('dnsbl_log_details')]
#[CoversFunction('dnsbl_whitelist_type')]
#[CoversFunction('convert_dnsbl_log')]
final class AlertsTldBlacklistRowTest extends TestCase
{
	private const QUERIED = 'www.shop.xyz';
	private const TLD = 'xyz';

	/** @var array<string, mixed> */
	private array $saved = [];

	private string $tmp = '';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach ([
			'pfb', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists',
			'dnsbl_unlock', 'dup', 'counter', 'pfbentries', 'skipcount',
			'dnsblfilterlimit', 'dnsblfilterlimitentries', 'config',
		] as $g) {
			$this->saved[$g] = $GLOBALS[$g] ?? null;
		}

		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_tld_bl_' . uniqid('', true);
		mkdir($this->tmp, 0777, true);

		$GLOBALS['local_hosts'] = [];
		$GLOBALS['dnsbl_int'] = [];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = $this->clists([]);
		$GLOBALS['dnsbl_unlock'] = [];
		$GLOBALS['dup'] = ['DNSBL' => 0];
		$GLOBALS['counter'] = ['DNSBL' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsblfilterlimit'] = false;
		$GLOBALS['dnsblfilterlimitentries'] = 100;
		$GLOBALS['config'] = ['system' => ['webgui' => ['webguicss' => '']]];
		$GLOBALS['pfb'] = [
			'filterlogentries' => false,
			'grep'            => '/usr/bin/grep',
			'extdns'          => '203.0.113.53',
			'unbound_py_data' => "{$this->tmp}/pfb_py_data.txt",
			'unbound_py_zone' => "{$this->tmp}/pfb_py_zone.txt",
			'errlog'          => "{$this->tmp}/error.log",
			'sqlite_timeout'  => 2000,
			'unidnsbl'        => '#f0f0f0',
			'unidnsbl2'       => '#202020',
			'uniupstream'     => '#f0f0f0',
			'uniupstream2'    => '#202020',
		];
		touch($GLOBALS['pfb']['unbound_py_zone']);
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $g => $v) {
			if ($v === null) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}
		rmdir_recursive($this->tmp);
	}

	/**
	 * @param list<string> $entries
	 * @return array<string, mixed>
	 */
	private function clists(array $entries): array
	{
		$data = [];
		foreach ($entries as $entry) {
			$data[explode(' ', $entry)[0]] = "{$entry}\r\n";
		}
		return [
			'dnsbl' => ['options' => []],
			'dnsblwhitelist' => ['data' => $data],
			'tld_wildcard_exclusion' => ['data' => []],
		];
	}

	/** @return list<mixed> A dnsbl.log row of $mode, blocked by $group with $evaluated as its evaluated domain. */
	private function row(string $mode, string $group = 'DNSBL_TLD', string $evaluated = self::TLD, string $feed = 'DNSBL_TLD'): array
	{
		return ['DNSBL-python', '2026-01-01 00:00:00', self::QUERIED, '10.0.0.9', 'Python', $mode, $group, $evaluated, $feed, '+', 'A'];
	}

	/**
	 * The Whitelist icon of $fields over the whitelist $entries.
	 *
	 * @param list<mixed> $fields
	 * @param list<string> $entries
	 * @return array{icon: string, found: bool}
	 */
	private function whitelistIcon(array $fields, array $entries): array
	{
		$GLOBALS['clists'] = $this->clists($entries);
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$supp_dom, , $found] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);
		return ['icon' => html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5), 'found' => $found];
	}

	/**
	 * The operands of the first icon id in $html that starts with $prefix, decoded as pfb_alerts_id_operands() does.
	 *
	 * @return list<string>
	 */
	private function operands(string $html, string $prefix): array
	{
		$this->assertSame(1, preg_match('/id="(' . preg_quote($prefix, '/') . '\|[^"]*)"/', $html, $m), "an icon {$prefix}| in: {$html}");
		return array_map('rawurldecode', explode('|', html_entity_decode($m[1], ENT_QUOTES | ENT_HTML5)));
	}

	/** @param list<mixed> $fields */
	private function render(array $fields): string
	{
		ob_start();
		convert_dnsbl_log('DNSBL', $fields);
		return html_entity_decode((string) ob_get_clean(), ENT_QUOTES | ENT_HTML5);
	}

	/** @return array<string, array{string}> */
	public static function tldBlacklistModes(): array
	{
		return ['a TLD Blacklist block' => ['TLD'], 'a CNAME into a blacklisted TLD' => ['TLD_CNAME']];
	}

	/**
	 * Given  a row that the TLD Blacklist blocked, with no whitelist entry of its name
	 * When   the row renders
	 * Then   the "+" opens the Whitelist dialog for the queried name, with its wildcard or the name only, not the TLD
	 */
	#[DataProvider('tldBlacklistModes')]
	public function testTheAddIconOfATldBlacklistRowOffersTheQueriedName(string $mode): void
	{
		$row = $this->whitelistIcon($this->row($mode), ['keep.example.org']);
		$ops = $this->operands($row['icon'], 'DNSBLWT');

		$this->assertFalse($row['found']);
		$this->assertSame('add', $ops[1], 'the plain Whitelist action of a name');
		$this->assertSame(self::QUERIED, $ops[2], 'the "+" posts the queried name');
		$this->assertNotSame('', pfb_alerts_post_domain($ops[2], 'test'), 'the Whitelist POST takes that name');
		$this->assertNotContains($ops[4] ?? '', ['TLD', 'TLD_CNAME'], 'the dialog offers the name only, not the zone choices');
		$this->assertStringNotContainsString('[ ' . self::TLD . ' ]', $row['icon'], 'the tooltip does not offer the TLD');
		$this->assertStringNotContainsString('TLD Exclusion', $row['icon'], 'the TLD Exclusion does not lift a TLD Blacklist block');
		$this->assertStringContainsString("blocked by a 'TLD Blacklist' entry", $row['icon']);
		$this->assertStringContainsString('1) Wildcard whitelist [ .' . self::QUERIED . ' ]', $row['icon']);
		$this->assertStringContainsString('2) Whitelist only [ ' . self::QUERIED . ' ]', $row['icon']);
		$this->assertStringContainsString('This will immediately remove the blocked Domain', $row['icon']);
	}

	/**
	 * Given  a row that the TLD Blacklist blocked, and a TLD Exclusion entry that equals its TLD
	 * When   the row renders
	 * Then   the row has no TLD Exclusion icon: that list does not lift a TLD Blacklist block
	 */
	#[DataProvider('tldBlacklistModes')]
	public function testATldExclusionEntryOfTheTldIsNotShown(string $mode): void
	{
		$fields = $this->row($mode);
		$GLOBALS['clists'] = $this->clists([]);
		$GLOBALS['clists']['tld_wildcard_exclusion']['data'][self::TLD] = self::TLD . "\r\n";
		[$isTLD, , , $isExclusion, , $qdomain] = dnsbl_log_details($fields);
		[$supp_dom, $ex_dom] = dnsbl_whitelist_type($fields, $GLOBALS['clists'], $isExclusion, $isTLD, $qdomain);

		$this->assertFalse($isExclusion);
		$this->assertSame('', $ex_dom);
		$this->assertStringNotContainsString('TLD Exclusion', html_entity_decode($supp_dom, ENT_QUOTES | ENT_HTML5));
	}

	/**
	 * Given  a row that the TLD Blacklist blocked, and an exact Whitelist entry of its queried name
	 * When   the row renders
	 * Then   it shows as whitelisted, with the trash can that deletes that entry
	 */
	#[DataProvider('tldBlacklistModes')]
	public function testAnExactEntryOfTheQueriedNameIsFound(string $mode): void
	{
		$row = $this->whitelistIcon($this->row($mode), [self::QUERIED]);
		$ops = $this->operands($row['icon'], 'DNSBLWT');

		$this->assertTrue($row['found']);
		$this->assertSame(['DNSBLWT', 'delete_domain', self::QUERIED], $ops);
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a row that the TLD Blacklist blocked, and a wildcard Whitelist entry of a name above the queried name
	 * When   the row renders
	 * Then   it shows as whitelisted by that entry
	 */
	#[DataProvider('tldBlacklistModes')]
	public function testAWildcardEntryAboveTheQueriedNameIsFound(string $mode): void
	{
		$row = $this->whitelistIcon($this->row($mode), ['.shop.xyz']);
		$ops = $this->operands($row['icon'], 'DNSBLWT');

		$this->assertTrue($row['found']);
		$this->assertSame(['DNSBLWT', 'delete_domainwildcard', 'shop.xyz'], $ops);
		$this->assertStringNotContainsString('still being Wildcard blocked', $row['icon']);
	}

	/**
	 * Given  a row that the TLD Blacklist blocked
	 * When   the row renders on the Alerts view
	 * Then   Unlock posts the queried name, which the Unlock POST takes, and the Threat Lookup opens that name;
	 *        the type it stores is not a zone's, so the Unlocked panel offers the name's own Whitelist dialog
	 */
	#[DataProvider('tldBlacklistModes')]
	public function testUnlockAndThreatLookupOfATldBlacklistRowUseTheQueriedName(string $mode): void
	{
		$html = $this->render($this->row($mode));
		$ops = $this->operands($html, 'DNSBL_ULCK');

		$this->assertSame(self::QUERIED, $ops[1], 'Unlock posts the queried name');
		$this->assertNotSame('', pfb_alerts_unlock_post_domain($ops[1], 'unlock', 'test'), 'the Unlock POST takes that name');
		$this->assertStringContainsString('pfblockerng_threats.php?domain=' . rawurlencode(self::QUERIED) . '"', $html);

		$this->assertStringNotContainsString('TLD', $ops[2], 'the stored Unlock type is not a zone type');
		$panel = pfb_alerts_unlocked_entry_actions('dnsbl', $ops[1], $ops[2], $GLOBALS['clists']);
		$this->assertSame(['DNSBLWT', 'add', self::QUERIED, $ops[2]], $this->operands($panel['supp'], 'DNSBLWT'));
	}

	/**
	 * Given  a row of another zone (a feed's wildcard block), evaluated domain the zone
	 * When   the row renders
	 * Then   its "+" and Unlock still act on the zone, with the zone's dialog
	 */
	public function testARowOfAnotherZoneKeepsTheZone(): void
	{
		$fields = $this->row('TLD', 'DNSBL_Ads', 'shop.xyz', 'AdsFeed');
		$row = $this->whitelistIcon($fields, []);

		$this->assertSame(['DNSBLWT', 'add', 'shop.xyz', 'AdsFeed', 'TLD'], $this->operands($row['icon'], 'DNSBLWT'));
		$this->assertSame(['DNSBL_ULCK', 'shop.xyz', 'TLD'], $this->operands($this->render($fields), 'DNSBL_ULCK'));
	}
}
