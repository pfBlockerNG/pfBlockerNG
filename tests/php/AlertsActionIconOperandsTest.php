<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Feature: an Alerts action icon acts on exactly the name its row shows
 *
 * The page script reads an icon's operands back from its id, `ACTION|operand|operand…`, split on '|'. A logged DNS
 * name may itself hold a '|' (any printable byte is a legal label byte), so every operand is written with '%' and '|'
 * percent-encoded (`%25`, `%7C`) and the script decodes each field after the split. A name therefore always comes back
 * whole, in its own field, and can never push the feed, type or another name into its place.
 *
 * Every writer of DNSBLWT, DNSBL_ULCK, DNSBL_LCK, DNSBL_RELCK, DNSBL_REULCK, IPLCK and PFBIPSUP ids that a log-derived
 * or stored name reaches is rendered here with a name holding '|', and its id decoded the way the page script does.
 */
#[CoversFunction('convert_dnsbl_log')]
#[CoversFunction('convert_dns_reply_log')]
#[CoversFunction('dnsbl_whitelist_type')]
#[CoversFunction('pfb_alerts_unlocked_entry_actions')]
final class AlertsActionIconOperandsTest extends TestCase
{
	private const NAME = 'a|b.example';

	/** @var array<string, mixed> */
	private array $savedGlobals = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach ([
			'pfb', 'local_hosts', 'dnsbl_int', 'filterfieldsarray', 'clists', 'dnsbl_unlock', 'dup', 'counter',
			'pfbentries', 'skipcount', 'dnsblfilterlimit', 'dnsblfilterlimitentries', 'dnsfilterlimit',
			'dnsfilterlimitentries', 'config',
		] as $g) {
			$this->savedGlobals[$g] = $GLOBALS[$g] ?? NULL;
		}
		$GLOBALS['pfb'] = ['filterlogentries' => FALSE, 'dnsbl_py_blacklist' => FALSE];
		$GLOBALS['config'] = [];
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['dnsbl_int'] = [];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = [
			'dnsbl'                  => ['options' => ['GroupA']],
			'dnsblwhitelist'         => ['data' => []],
			'tld_wildcard_exclusion' => ['data' => []],
		];
		$GLOBALS['dnsbl_unlock'] = [];
		$GLOBALS['dup'] = ['DNSBL' => 0];
		$GLOBALS['counter'] = ['DNSBL' => 0, 'DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dnsblfilterlimit'] = FALSE;
		$GLOBALS['dnsblfilterlimitentries'] = 100;
		$GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsfilterlimitentries'] = 100;
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $g => $v) {
			if ($v === NULL) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}
	}

	/**
	 * The operands of every `$action|…` icon id in $html, read back as the page script reads them: the attribute
	 * entity-decoded, split on '|', and each field percent-decoded.
	 *
	 * @return list<list<string>>
	 */
	private static function iconOperands(string $html, string $action): array
	{
		preg_match_all('/ id="' . preg_quote($action, '/') . '\|([^"]*)"/', $html, $m);
		return array_map(static fn(string $id): array => array_map(
			static fn(string $field): string => strtr($field, ['%7C' => '|', '%25' => '%']),
			explode('|', html_entity_decode($id, ENT_QUOTES | ENT_HTML5, 'UTF-8'))
		), $m[1]);
	}

	/** A python-mode dnsbl.log row for $domain (field layout per convert_dnsbl_log()). */
	private static function dnsblRow(string $domain): array
	{
		return [
			0 => 'DNSBL-python', 1 => '2026-01-01 00:00:00', 2 => $domain, 3 => '10.0.0.5', 4 => '', 5 => 'Python A',
			6 => 'GroupA', 7 => $domain, 8 => 'FeedA', 9 => 0, 10 => 'A',
		];
	}

	private static function renderDnsblRow(string $domain): string
	{
		return self::render(self::dnsblRow($domain));
	}

	private static function render(array $row): string
	{
		ob_start();
		convert_dnsbl_log('Reports', $row);
		return (string) ob_get_clean();
	}

	public function testLockedRowIconsCarryTheWholeName(): void
	{
		$html = self::renderDnsblRow(self::NAME);

		$this->assertSame([[self::NAME, 'python']], self::iconOperands($html, 'DNSBL_ULCK'), $html);
		$this->assertSame([['add', self::NAME, 'FeedA']], self::iconOperands($html, 'DNSBLWT'), $html);
	}

	public function testUnlockedRowRelockIconCarriesTheWholeName(): void
	{
		$GLOBALS['dnsbl_unlock'] = [self::NAME => 'python'];

		$this->assertSame([[self::NAME, 'python']], self::iconOperands(self::renderDnsblRow(self::NAME), 'DNSBL_LCK'));
	}

	public function testWhitelistedRowIconsCarryTheWholeName(): void
	{
		$GLOBALS['clists']['dnsblwhitelist']['data'] = [self::NAME => self::NAME . "\r\n"];
		$html = self::renderDnsblRow(self::NAME);

		$this->assertSame([[self::NAME, 'python']], self::iconOperands($html, 'DNSBL_RELCK'), $html);
		$this->assertSame([['delete_domain', self::NAME]], self::iconOperands($html, 'DNSBLWT'), $html);

		$GLOBALS['dnsbl_unlock'] = [self::NAME => ['type' => 'python', 'expires' => time() + 600, 'lock' => TRUE]];
		$this->assertSame([[self::NAME, 'python']], self::iconOperands(self::renderDnsblRow(self::NAME), 'DNSBL_REULCK'));

		// whitelisted while its unlock still runs: that is no lock
		$GLOBALS['dnsbl_unlock'] = [self::NAME => ['type' => 'python', 'expires' => time() + 600]];
		$html = self::renderDnsblRow(self::NAME);
		$this->assertSame([[self::NAME, 'python']], self::iconOperands($html, 'DNSBL_LCK'), $html);
		$this->assertStringNotContainsString('End its temporary lock', $html);
	}

	/**
	 * The rows whose block is on another name than the one the client asked for: a wildcard's, and those of CNAME Validation.
	 *
	 * @return array<string, array{0: string, 1: string}> mode => [mode, evaluated domain]
	 */
	public static function rowsBlockedByAnotherName(): array
	{
		return [
			'wildcard'                      => ['TLD', 'shop.example'],
			'CNAME target listed itself'    => ['DNSBL_CNAME', 'tracker.example'],
			'CNAME target below a wildcard' => ['TLD_CNAME', 'tracker.example'],
		];
	}

	/**
	 * Issue #6271: Unlock, Lock, Relock and its end act on the name the client asked for, and show the state of that name.
	 * The other icons of the row keep their names. The log has the client's spelling, and unlocks are in lower case.
	 */
	#[DataProvider('rowsBlockedByAnotherName')]
	public function testLockIconsActOnTheNameTheClientAskedFor(string $mode, string $evaluated): void
	{
		$asked = 'ads.shop.example';
		$row = array_replace(self::dnsblRow('AdS.Shop.Example'), [5 => $mode, 7 => $evaluated]);
		$locked = self::render($row);
		$this->assertSame([[$asked, $mode]], self::iconOperands($locked, 'DNSBL_ULCK'), $locked);
		$this->assertStringContainsString("title=\"Unlock Domain: [ {$asked} ] from DNSBL?", $locked);
		$this->assertSame($evaluated, self::iconOperands($locked, 'DNSBLWT')[0][1], 'the "+" keeps its domain');
		$this->assertStringContainsString("pfblockerng_threats.php?domain={$evaluated}\"", $locked, 'the threat lookup keeps its domain');

		$GLOBALS['dnsbl_unlock'] = [$evaluated => ['type' => $mode, 'expires' => time() + 600]];
		$html = self::render($row);
		$this->assertSame([[$asked, $mode]], self::iconOperands($html, 'DNSBL_ULCK'), 'an unlock of another name is not this name\'s');

		$GLOBALS['dnsbl_unlock'] = [$asked => ['type' => $mode, 'expires' => time() + 600]];
		$html = self::render($row);
		$this->assertSame([[$asked, $mode]], self::iconOperands($html, 'DNSBL_LCK'), $html);
		$this->assertStringContainsString("title=\"Block Again: Domain [ {$asked} ]", $html);
		$this->assertSame([], self::iconOperands($html, 'DNSBL_ULCK'), $html);

		$GLOBALS['clists']['dnsblwhitelist']['data'] = [$asked => "{$asked}\r\n"];
		$GLOBALS['dnsbl_unlock'] = [];
		$html = self::render($row);
		$this->assertSame([[$asked, $mode]], self::iconOperands($html, 'DNSBL_RELCK'), $html);
		$this->assertStringContainsString("A Custom Source on Permit allows the following Domain:\n\nDomain:&emsp;[ {$asked} ]", $html);

		$GLOBALS['dnsbl_unlock'] = [$asked => ['type' => $mode, 'expires' => time() + 600, 'lock' => TRUE]];
		$html = self::render($row);
		$this->assertSame([[$asked, $mode]], self::iconOperands($html, 'DNSBL_REULCK'), $html);
		$ends = "Domain:&emsp;[ {$asked} ]\n\nEnd its temporary lock";
		$this->assertStringContainsString("A Custom Source on Permit allows the following Domain:\n\n{$ends}", $html);

		// a Group Policy's row: no whitelist of Baseline is told, the lock alone is
		$html = self::render($row + [11 => 'UDP', 12 => '192.0.2.53', 13 => 'LAN', 14 => 'p.kid']);
		$this->assertSame([[$asked, $mode]], self::iconOperands($html, 'DNSBL_REULCK'), $html);
		$this->assertStringContainsString("title=\"{$ends}", $html);
	}

	/** The row of a name that is listed itself finds its unlock whatever spelling the client sent. */
	public function testAnExactRowFindsItsUnlockInAnySpelling(): void
	{
		$GLOBALS['dnsbl_unlock'] = ['ads.example' => ['type' => 'python', 'expires' => time() + 600]];
		$this->assertSame([['ads.example', 'python']], self::iconOperands(self::renderDnsblRow('ADS.Example'), 'DNSBL_LCK'));
	}

	public function testPercentInANameSurvivesTheRoundTrip(): void
	{
		$literal = 'a%7Cb.example'; // the padlock has it in lower case, where even an unescaped one is no separator; the "+" has it as logged

		$html = self::renderDnsblRow($literal);
		$this->assertSame([[strtolower($literal), 'python']], self::iconOperands($html, 'DNSBL_ULCK'), $html);
		$this->assertStringContainsString('id="DNSBL_ULCK|a%257cb.example|', $html);
		$this->assertSame([['add', $literal, 'FeedA']], self::iconOperands($html, 'DNSBLWT'),
			'a literal %7C in a logged name must come back as text, never as a separator');
	}

	public function testWhitelistIconVariantsCarryTheWholeName(): void
	{
		$tld_add = [2 => 'www.' . self::NAME, 5 => 'TLD', 6 => 'GroupA', 7 => self::NAME, 8 => 'FeedA'];
		[$icon] = dnsbl_whitelist_type($tld_add, $GLOBALS['clists'], FALSE, TRUE);
		$this->assertSame([['add', self::NAME, 'FeedA', 'TLD']], self::iconOperands($icon, 'DNSBLWT'), $icon);

		$own_tld = [2 => self::NAME, 5 => 'TLD', 6 => 'DNSBL_TLD', 7 => 'b|c.example', 8 => 'F|1'];
		[$icon] = dnsbl_whitelist_type($own_tld, $GLOBALS['clists'], FALSE, TRUE);
		$this->assertSame([['add', self::NAME, 'F|1']], self::iconOperands($icon, 'DNSBLWT'), $icon);

		$clists = $GLOBALS['clists'];
		$clists['dnsblwhitelist']['data'] = ['.' . self::NAME => '.' . self::NAME . "\r\n"];
		$wildcard = [2 => 'www.' . self::NAME, 5 => 'DNSBL', 6 => 'GroupA', 7 => 'www.' . self::NAME, 8 => 'FeedA'];
		[$icon] = dnsbl_whitelist_type($wildcard, $clists, FALSE, FALSE);
		$this->assertSame([['delete_domainwildcard', '.' . self::NAME]], self::iconOperands($icon, 'DNSBLWT'), $icon);

		$clists = $GLOBALS['clists'];
		$clists['tld_wildcard_exclusion']['data'] = [self::NAME => self::NAME . "\r\n"];
		[, $exclusion] = dnsbl_whitelist_type($tld_add, $clists, TRUE, TRUE);
		$this->assertSame([['delete_exclusion', self::NAME]], self::iconOperands($exclusion, 'DNSBLWT'), $exclusion);
	}

	public function testDnsReplyBlockIconCarriesTheWholeName(): void
	{
		$fields = [
			0 => 'DNS-Reply', 1 => '2026-01-01 00:00:00', 2 => 'Reply', 3 => 'A', 4 => 'A', 5 => '300', 6 => self::NAME,
			7 => '10.0.0.9', 8 => '198.51.100.9', 9 => 'US',
		];
		ob_start();
		convert_dns_reply_log('Reports', $fields);
		$html = (string) ob_get_clean();

		$this->assertSame([['dnsbl_add', self::NAME]], self::iconOperands($html, 'DNSBLWT'), $html);
	}

	/** Issue #6619: only Wildcard Blocking reads the TLD Exclusion List, and a reply says nothing of it: neither its name nor its client is looked for there. */
	public function testADnsReplyRowHasNoTrashOfATldExclusion(): void
	{
		$GLOBALS['clists']['tld_wildcard_exclusion']['data'] = [self::NAME => self::NAME . "\r\n", '10.0.0.9' => "10.0.0.9\r\n"];
		ob_start();
		convert_dns_reply_log('Reports', ['DNS-reply', '2026-01-01 00:00:00', 'reply', 'A', 'A', '300', self::NAME, '10.0.0.9', '198.51.100.9', 'US']);
		$html = (string) ob_get_clean();

		$this->assertSame([['dnsbl_add', self::NAME]], self::iconOperands($html, 'DNSBLWT'), $html);
	}

	public function testUnlockedPanelIconsCarryTheWholeStoredValues(): void
	{
		$domain = pfb_alerts_unlocked_entry_actions('dnsbl', self::NAME, 'DNSBL_TLD', []);
		$this->assertSame([[self::NAME, 'DNSBL_TLD']], self::iconOperands($domain['unlock'], 'DNSBL_LCK'));
		$this->assertSame([['add', self::NAME, 'DNSBL_TLD']], self::iconOperands($domain['supp'], 'DNSBLWT'));

		$clists = ['ipwhitelist4' => ['options' => ['pfB_Permit_v4']]];
		$ip = pfb_alerts_unlocked_entry_actions('ip', '192.0.2.1', 'pfB_A|B', $clists);
		$this->assertSame([['192.0.2.1', 'pfB_A|B']], self::iconOperands($ip['unlock'], 'IPLCK'));
		$this->assertSame([['add', '192.0.2.1', 'pfB_A|B', 'pfB_Permit_v4']], self::iconOperands($ip['supp'], 'PFBIPSUP'));
	}
}
