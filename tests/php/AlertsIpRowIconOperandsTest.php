<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Feature: IP-row and option operands of the Alerts action icons come back whole
 *
 * Same contract as AlertsActionIconOperandsTest, for the writers whose operands come from an IP log row (its alias
 * table) or from config option lists (Permit aliases, DNSBL Custom Lists): a '|' inside any operand is written as %7C,
 * so the page script's split on '|' and per-field decode return each operand intact.
 *
 * The IP rows are rendered by the real convert_ip_log() against a temp feed sandbox, as in AlertsIpUnlockIconTest.
 */
#[CoversFunction('convert_ip_log')]
#[CoversFunction('convert_dns_reply_log')]
#[CoversFunction('pfb_alerts_permit_option_suffix')]
final class AlertsIpRowIconOperandsTest extends TestCase
{
	private const HOST = '192.0.2.11';
	private const TABLE = 'pfB_A|B_v4';
	private const PERMIT = 'pfB_P|1';

	private string $tmpDir;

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
			'pfb', 'continents', 'filterfieldsarray', 'clists', 'ip_unlock', 'counter', 'pfbentries', 'skipcount', 'dup',
			'ipfilterlimit', 'ipfilterlimitentries', 'local_hosts', 'dnsfilterlimit', 'dnsfilterlimitentries',
		] as $g) {
			$this->savedGlobals[$g] = $GLOBALS[$g] ?? NULL;
		}

		$this->tmpDir = sys_get_temp_dir() . '/pfb_ip_row_operands_' . bin2hex(random_bytes(6));
		$dirs = [];
		foreach (['deny', 'native', 'geoip', 'et', 'alias', 'match', 'match/generated', 'permit'] as $d) {
			$dirs[$d] = "{$this->tmpDir}/{$d}";
			mkdir($dirs[$d], 0777, TRUE);
		}
		// A second file in each multi-glob dir keeps grep's "path:" prefix (see AlertsIpConvertPrefetchParityTest).
		file_put_contents("{$dirs['native']}/NativePlaceholder.txt", "placeholder\n");
		file_put_contents("{$dirs['match']}/MatchPlaceholder.txt", "placeholder\n");
		file_put_contents("{$dirs['match/generated']}/MatchGenPlaceholder.txt", "placeholder\n");
		file_put_contents("{$dirs['alias']}/AliasPlaceholder.txt", "10.0.0.3\n");
		file_put_contents("{$dirs['deny']}/FeedA.txt", self::HOST . "\n");

		$GLOBALS['pfb'] = [
			'grep' => '/usr/bin/grep', 'denydir' => $dirs['deny'], 'nativedir' => $dirs['native'],
			'permitdir' => $dirs['permit'], 'matchdir' => $dirs['match'], 'matchgendir' => $dirs['match/generated'],
			'etdir' => $dirs['et'], 'ccdir' => $dirs['geoip'], 'aliasdir' => $dirs['alias'],
			'filterlogentries' => FALSE, 'asn_reporting' => 'disabled', 'supp' => '',
		];
		$GLOBALS['continents'] = array_flip(['pfB_Africa', 'pfB_Antarctica', 'pfB_Asia', 'pfB_Europe', 'pfB_NAmerica',
			'pfB_Oceania', 'pfB_SAmerica', 'pfB_Top']);
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = [
			'ipwhitelist4' => ['options' => [self::PERMIT]],
			'ipwhitelist6' => ['options' => [self::PERMIT]],
			'ipsuppression' => ['data' => []],
			'dnsbl' => ['options' => ['Group|1']],
			'dnsblwhitelist' => ['data' => []],
			'tld_wildcard_exclusion' => ['data' => []],
		];
		$GLOBALS['ip_unlock'] = [];
		$GLOBALS['counter'] = ['Block' => 0, 'Match' => 0, 'DNS' => 0, 'Unified' => 0];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['dup'] = ['Block' => 0, 'Match' => 0];
		$GLOBALS['ipfilterlimit'] = FALSE;
		$GLOBALS['ipfilterlimitentries'] = 0;
		$GLOBALS['local_hosts'] = ['10.0.0.9' => ''];
		$GLOBALS['dnsfilterlimit'] = FALSE;
		$GLOBALS['dnsfilterlimitentries'] = 100;

		pfb_ip_render_memos_reset();
	}

	protected function tearDown(): void
	{
		pfb_ip_render_memos_reset();
		foreach ($this->savedGlobals as $g => $v) {
			if ($v === NULL) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}
		rmdir_recursive($this->tmpDir);
	}

	/**
	 * The operands of every `$action|…` icon id in $html, read back as the page script reads them.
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

	/** A raw, pre-reorder ip_block.log row (22 fields, layout per AlertsIpUnlockIconTest::rawFields()). */
	private static function ipRow(string $host, int $version, string $alias): array
	{
		return [
			0 => '2026-07-17 00:00:00', 1 => 'rule1', 2 => 'em0', 3 => 'WAN', 4 => 'block', 5 => $version, 6 => 'tcp',
			7 => 'TCP', 8 => $host, 9 => '198.51.100.1', 10 => '12345', 11 => '443', 12 => 'in', 13 => 'US',
			14 => $alias, 15 => $host, 16 => 'FeedA', 17 => '', 18 => '', 19 => 'Unknown', 20 => '', 21 => '',
		];
	}

	private static function render(array $row, string $rtype): string
	{
		$GLOBALS['dup'][$rtype] = 0;
		$GLOBALS['counter'][$rtype] = 0;
		ob_start();
		convert_ip_log('non_unified', $row, '', $rtype);
		return (string) ob_get_clean();
	}

	public function testBlockRowIconsCarryTheWholeTableAndPermitAlias(): void
	{
		$html = self::render(self::ipRow(self::HOST, 4, self::TABLE), 'Block');

		$this->assertSame([['add', self::HOST, self::TABLE, self::PERMIT]], self::iconOperands($html, 'PFBIPSUP'), $html);
		$this->assertSame([[self::HOST, self::TABLE]], self::iconOperands($html, 'IPULCK'), $html);
	}

	public function testUnlockedBlockRowRelockIconCarriesTheWholeTable(): void
	{
		$GLOBALS['ip_unlock'] = [self::HOST => self::TABLE];

		$html = self::render(self::ipRow(self::HOST, 4, self::TABLE), 'Block');
		$this->assertSame([[self::HOST, self::TABLE]], self::iconOperands($html, 'IPLCK'), $html);
	}

	public function testSuppressedBlockRowDeleteIconCarriesTheWholeTable(): void
	{
		$GLOBALS['pfb']['supp'] = 'on';
		$GLOBALS['clists']['ipsuppression']['data'] = [self::HOST . '/32' => self::HOST . "/32\r\n"];

		$html = self::render(self::ipRow(self::HOST, 4, self::TABLE), 'Block');
		$this->assertSame([['delete_ip', self::HOST, self::TABLE]], self::iconOperands($html, 'DNSBLWT'), $html);
	}

	public function testGeoipBlockRowWhitelistIconCarriesEachWholePermitAlias(): void
	{
		$host = '2001:db8::11';
		file_put_contents("{$GLOBALS['pfb']['ccdir']}/pfB_Top.txt", "{$host}\n");

		$html = self::render(self::ipRow($host, 6, 'pfB_Top_v6'), 'Block');
		$this->assertSame([[$host, self::PERMIT]], self::iconOperands($html, 'PFBIPWHITE'), $html);
	}

	public function testUnlockedPanelSuppressIconCarriesEachWholePermitAlias(): void
	{
		$ip = pfb_alerts_unlocked_entry_actions('ip', self::HOST, 'pfB_A_v4', $GLOBALS['clists']);

		$this->assertSame([['add', self::HOST, 'pfB_A_v4', self::PERMIT]], self::iconOperands($ip['supp'], 'PFBIPSUP'));
	}

	public function testDnsReplyBlockIconCarriesEachWholeCustomList(): void
	{
		$fields = [
			0 => 'DNS-Reply', 1 => '2026-01-01 00:00:00', 2 => 'Reply', 3 => 'A', 4 => 'A', 5 => '300',
			6 => 'reply.example', 7 => '10.0.0.9', 8 => '198.51.100.9', 9 => 'US',
		];
		ob_start();
		convert_dns_reply_log('Reports', $fields);
		$html = (string) ob_get_clean();

		$this->assertSame([['dnsbl_add', 'reply.example', 'Group|1']], self::iconOperands($html, 'DNSBLWT'), $html);
	}

}
