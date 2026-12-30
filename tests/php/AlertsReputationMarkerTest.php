<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5134 -- a row of the Alerts page says when Reputation blocked its address: the marker of the log row for what matched then, that
 * of Core's CheckListed for what matches now.
 *
 *   - "Blocked by feed and Reputation": the feed with its own entry, and the /24;
 *   - "Blocked by Reputation": the /24, and no feed;
 *   - any other row renders as it always did, in the tables and in the Unified view.
 */
#[CoversFunction('convert_ip_log')]
#[CoversFunction('pfb_ip_render_attribution')]
#[CoversFunction('pfb_ip_log_row_schema_ok')]
final class AlertsReputationMarkerTest extends TestCase
{
	private const NET = '192.0.2.0/24';
	private const LISTED = ['listed' => TRUE, 'feed' => '', 'entry' => '', 'alias' => '', 'reputation' => '', 'custom' => FALSE];

	/** @var array<string, mixed> */
	private array $savedGlobals = [];
	/** @var array<string, mixed>|NULL what CheckListed answers; NULL: Core is down */
	private ?array $answer = self::LISTED;

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/AlertsPageLoader.php';
		pfb_test_load_alerts_page_functions();
	}

	protected function setUp(): void
	{
		foreach (['pfb', 'continents', 'filterfieldsarray', 'clists', 'ip_unlock', 'counter', 'pfbentries', 'skipcount', 'dup',
		    'ipfilterlimit', 'ipfilterlimitentries'] as $g) {
			$this->savedGlobals[$g] = $GLOBALS[$g] ?? NULL;
		}
		$GLOBALS['pfb'] = ['aliasdir' => '/nonexistent', 'filterlogentries' => FALSE, 'asn_reporting' => 'disabled', 'supp' => '',
			'uniblock' => 'none', 'uniblock2' => 'none', 'unipermit' => 'none', 'unipermit2' => 'none'];
		$GLOBALS['continents'] = [];
		$GLOBALS['filterfieldsarray'] = [];
		$GLOBALS['clists'] = ['ipwhitelist4' => [], 'ipwhitelist6' => []];
		$GLOBALS['ip_unlock'] = [];
		$GLOBALS['pfbentries'] = 1000;
		$GLOBALS['skipcount'] = 0;
		$GLOBALS['ipfilterlimitentries'] = 0;
		$GLOBALS['pfb_test_core_call'] = fn (string $method, array $params): array => $this->answer === NULL
			? ['status' => 0, 'body' => NULL, 'error' => 'down']
			: ['status' => 200, 'body' => ['rows' => array_fill(0, count($params['rows']), $this->answer)], 'error' => NULL];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		$memo = &pfb_ip_render_memo();
		$memo = [];
		foreach ($this->savedGlobals as $g => $v) {
			if ($v === NULL) {
				unset($GLOBALS[$g]);
			} else {
				$GLOBALS[$g] = $v;
			}
		}
	}

	/** The Feed cell of a row, without its tags' attributes. */
	private function feedCell(string $feed, string $entry, string $then, string $mode = 'non_unified', string $rtype = 'Block'): string
	{
		preg_match_all('#<td[^>]*>(.*?)</td>#s', $this->row($feed, $entry, $then, $mode, $rtype), $cells);
		return (string) preg_replace('/ title="[^"]*"/', '', $cells[1][$mode === 'Unified' ? 7 : 9]);
	}

	/** The HTML of a row, given as in the log, without its duplicate mark. */
	private function row(string $feed, string $entry, string $then, string $mode = 'non_unified', string $rtype = 'Block'): string
	{
		$memo = &pfb_ip_render_memo();
		$memo = [];
		$GLOBALS['counter'] = ['Block' => 0, 'Permit' => 0, 'Unified' => 0];
		$GLOBALS['dup'] = ['Block' => 0, 'Permit' => 0];
		$GLOBALS['ipfilterlimit'] = FALSE;
		$row = ['2026-12-20 10:00:00', '1770000001', 'vtnet0', 'WAN', $rtype === 'Block' ? 'block' : 'pass', '4', '6', 'TCP-S', '192.0.2.9', '10.0.0.5', '51234', '22', 'in',
			'US', 'pfB_A_v4', $entry, $feed, 'Unknown', 'Unknown', 'Unknown', '', ''];
		if ($then !== '') {
			$row[] = $then;
		}
		if ($mode === 'Unified') {
			$row[] = '+';
		}
		ob_start();
		convert_ip_log($mode, $row, '', $rtype);
		$html = (string) ob_get_clean();
		$this->assertStringContainsString('pfB_A_v4<br /><small>(1770000001)</small>', $html, 'the group stays in the Rule cell');
		return $html;
	}

	/** @return array<string, array{string, string, string, ?array<string, mixed>, string}> feed, entry and /24 as logged; Core's answer; the cell */
	public static function rows(): array
	{
		$still = array_replace(self::LISTED, ['reputation' => self::NET]);
		$both = 'A1_v4<br /><small>192.0.2.9<br /><span>Blocked by feed and Reputation: 192.0.2.0/24</span></small>';
		$only = '<span>Blocked by Reputation</span><br /><small>192.0.2.0/24</small>';
		return [
			'the feed and Reputation, then and now' => ['A1_v4', '192.0.2.9', self::NET, $still, $both],
			'Reputation, then and now' => ['Reputation', self::NET, self::NET, $still, $only],
			'a row without a marker' => ['A1_v4', '192.0.2.9', '', self::LISTED, 'A1_v4<br /><small>192.0.2.9</small>'],
			'Core is down: as logged, the feed too' => ['A1_v4', '192.0.2.9', self::NET, NULL, $both],
			'Core is down: as logged' => ['Reputation', self::NET, self::NET, NULL, $only],
			'the feed, and Reputation since' => ['A1_v4', '192.0.2.9', '', $still, $both],
			'the feed, no longer Reputation' => ['A1_v4', '192.0.2.9', self::NET, self::LISTED,
				'A1_v4<br /><small>192.0.2.9<br /><s><span>Blocked by feed and Reputation: 192.0.2.0/24</span></s></small>'],
			'Reputation, and a feed too now' => ['Reputation', self::NET, self::NET,
				['listed' => FALSE, 'feed' => 'A1_v4', 'entry' => '192.0.2.9', 'alias' => 'pfB_A_v4', 'reputation' => self::NET],
				'<s><span>Blocked by Reputation</span></s><br /><small><s>192.0.2.0/24</s></small><br />' . $both],
			'a row from before the marker, which named the feed with the /24' => ['A1_v4', self::NET, '',
				['listed' => FALSE, 'feed' => 'Reputation', 'entry' => self::NET, 'alias' => 'pfB_A_v4', 'reputation' => self::NET],
				'<s>A1_v4</s><br /><small><s>192.0.2.0/24</s></small><br />' . $only],
			'Reputation, nothing now' => ['Reputation', self::NET, self::NET,
				['listed' => FALSE, 'feed' => '', 'entry' => '', 'alias' => '', 'reputation' => ''],
				'<s><span>Blocked by Reputation</span></s><br /><small><s>192.0.2.0/24</s></small><br />Not listed!<br /><small>Not listed!</small>'],
		];
	}

	#[DataProvider('rows')]
	public function testTheFeedCellSaysWhatReputationDid(string $feed, string $entry, string $then, ?array $answer, string $cell): void
	{
		$this->answer = $answer;
		$this->assertSame($cell, $this->feedCell($feed, $entry, $then));
		$this->assertSame($cell, $this->feedCell($feed, $entry, $then, 'Unified'), 'and in the Unified view');
	}

	/** An Alias Deny group's table can be in any rule of the administrator's: one that passes the packet blocked nothing. */
	public function testAPacketThatPassedIsNotCalledBlocked(): void
	{
		$this->answer = NULL;
		$this->assertSame('<span>Listed by Reputation</span><br /><small>192.0.2.0/24</small>', $this->feedCell('Reputation', self::NET, self::NET, 'non_unified', 'Permit'));
		$this->assertSame('A1_v4<br /><small>192.0.2.9<br /><span>Listed by feed and Reputation: 192.0.2.0/24</span></small>', $this->feedCell('A1_v4', '192.0.2.9', self::NET, 'non_unified', 'Permit'));
	}

	/** dMax and pMax count the entries of all Deny feeds, not of the group's alone. */
	public function testTheTooltipIsTrueOfEachReputation(): void
	{
		$this->answer = NULL;
		$this->assertStringContainsString('<span title="None of the group&#039;s feeds lists the address itself. The Deny feeds have so many entries in its /24 that Reputation blocks the whole /24.">',
			$this->row('Reputation', self::NET, self::NET));
		$this->assertStringContainsString('<span title="The feed lists the address itself. The Deny feeds have so many entries in its /24 that Reputation blocks the whole /24.">',
			$this->row('A1_v4', '192.0.2.9', self::NET));
	}

	public function testWhatCoreAnswersIsEscaped(): void
	{
		$this->answer = array_replace(self::LISTED, ['reputation' => '"><script>x</script>']);
		$html = $this->row('A1_v4', '192.0.2.9', '');
		$this->assertStringContainsString('Blocked by feed and Reputation: &quot;&gt;&lt;script&gt;x&lt;/script&gt;</span>', $html);
		$this->assertStringNotContainsString('<script>', $html);
	}

	/** Neither a Suppression nor an Unlock opens a Custom List (issue #4718), so also not a /24 that Reputation put in one. */
	public function testASlash24InACustomListOffersNoIconThatDoesNothing(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_reputation_marker_' . bin2hex(random_bytes(6));
		mkdir($dir);
		touch("{$dir}/pfB_A_v4.txt");
		$GLOBALS['pfb']['aliasdir'] = $dir;
		$config = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [['id' => 'a', 'name' => 'A_custom', 'text' => '']]);
		try {
			foreach ([TRUE, FALSE] as $custom) {
				foreach (['Reputation' => self::NET, 'A1_v4' => '192.0.2.9', 'A_custom_v4' => '192.0.2.9'] as $feed => $entry) {
					$this->answer = array_replace(self::LISTED, ['reputation' => self::NET, 'custom' => $custom]);
					$html = $this->row($feed, $entry, self::NET);
					$this->assertSame(!$custom, str_contains($html, 'id="PFBIPSUP|'), "Suppress, {$feed}, in the Custom List: " . var_export($custom, TRUE));
					$this->assertSame(!$custom, str_contains($html, 'id="IPULCK|'), "Unlock, {$feed}, in the Custom List: " . var_export($custom, TRUE));
				}
			}
			$this->answer = array_replace(self::LISTED, ['listed' => FALSE]);
			$this->assertStringNotContainsString('id="PFBIPSUP|', $this->row('A1_v4', '192.0.2.9', self::NET), 'no list has the address: nothing to Exempt it from');
			$this->answer = NULL;
			$this->assertStringNotContainsString('id="IPULCK|', $this->row('A_custom_v4', '192.0.2.9', self::NET), 'Core is down: the feed decides');
		} finally {
			$GLOBALS['config'] = $config;
			unlink("{$dir}/pfB_A_v4.txt");
			rmdir($dir);
		}
	}

	/** Only a /24 makes the one more column a marker: a row of any other shape stays refused. */
	public function testOnlyAMarkedRowHasOneMoreColumn(): void
	{
		$row = array_fill(0, 22, 'x');
		foreach ([self::NET => TRUE, '' => FALSE, 'x' => FALSE, '+' => FALSE, '192.0.2.9' => FALSE, "192.0.2.0/24\n" => FALSE] as $last => $ok) {
			$this->assertSame($ok, pfb_ip_log_row_schema_ok([...$row, (string) $last], 'non_unified'), "a table's row that ends in '{$last}'");
			$this->assertSame($ok, pfb_ip_log_row_schema_ok([...$row, (string) $last, '+'], 'Unified'), "a Unified row that ends in '{$last}'");
		}
		$this->assertFalse(pfb_ip_log_row_schema_ok([...$row, self::NET, 'x'], 'non_unified'));
	}
}
