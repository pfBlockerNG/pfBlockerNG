<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * Issues #6440, #6441 and #6452: small defects of the Reports pages, each in the code of the page that has it.
 */
final class ReportsSmallDefectsTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const GROUPS = ['', 'Found [ {count} ] Groups', FALSE, ''];

	public static function setUpBeforeClass(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		$_POST = [];
	}

	/** Issue #6440: the row of a disabled group has the name of the group as its filter, and the note beside the name. */
	public function testADisabledGroupKeepsItsNameForTheFilterAndShowsTheNoteBesideIt(): void
	{
		$html = pfb_stats_panel('dnsblgptotal', self::GROUPS, ['Malware' => 5, 'Ads' => 0], 'max', [], NULL, ['Ads' => TRUE])['html'];

		$this->assertStringContainsString('value="Ads"', $html);
		$this->assertStringContainsString('>Ads&emsp;(Disabled)</td>', $html);
		$this->assertStringContainsString('>Malware</td>', $html);
		$this->assertStringNotContainsString('&amp;emsp;', $html);
	}

	/** Issue #6440: the page counts a disabled group under its name alone, with the list of all groups and within a time range. */
	public function testThePageCountsADisabledGroupUnderItsName(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['groups' => [
			['groupname' => 'Ads', 'entries' => 'disabled', 'counter' => 3], ['groupname' => 'Malware', 'entries' => 10, 'counter' => 7]]]];
		$vars = ['alert_view' => 'dnsbl_stat', 'window_groups' => FALSE, 'alert_stats' => ['dnsbl_stat' => ['dnsblgptotal' => [], 'dnsblgpblock' => []]]];

		$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$disabled_groups = array();', '// #3773: a bounded window counted'), $vars);

		$this->assertSame(['Ads' => TRUE], $scope['disabled_groups']);
		$this->assertSame(['Malware', 'Ads'], array_keys($scope['alert_stats']['dnsbl_stat']['dnsblgptotal']));
		$this->assertSame(['Malware', 'Ads'], array_keys($scope['alert_stats']['dnsbl_stat']['dnsblgpblock']));

		$window = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$group_blocks = array();', 'arsort($group_blocks, SORT_NUMERIC);'),
			['alert_view' => 'dnsbl_stat', 'disabled_groups' => ['Ads' => TRUE], 'alert_stats' => ['dnsbl_stat' => ['dnsblgpblock' => ['Ads,DNSBL' => 2, 'Ads,TLD' => 1]]]]);
		$this->assertSame(['Ads' => 3], $window['group_blocks']);
	}

	/** Issue #6452: with a limit of two entries the table lists two rows, the number that its notice gives; a table at its limit has no notice. */
	public function testTheTableListsAsManyRowsAsItsLimit(): void
	{
		$rows = static fn(array $summary): array => [substr_count($html = pfb_stats_panel('dnsblgptotal', self::GROUPS, $summary, '2', [])['html'], 'name="filterlogentries_submit_'),
			str_contains($html, 'Displaying [ 2 ] entries.')];

		$this->assertSame([2, TRUE], $rows(['a' => 3, 'b' => 2, 'c' => 1]));
		$this->assertSame([2, FALSE], $rows(['a' => 3, 'b' => 2]));
	}

	/** Issue #6452: the row that the ASN table never lists, for events logged without an ASN, takes none of the rows of the limit. */
	public function testARowThatTheAsnTableSkipsTakesNoRowOfTheLimit(): void
	{
		$html = pfb_stats_panel('ipasn', self::GROUPS, ['null' => 9, '64500' => 3, '64501' => 2, '64502' => 1], '2', [])['html'];

		$this->assertSame(2, substr_count($html, 'name="filterlogentries_submit_'));
		$this->assertStringContainsString('Displaying [ 2 ] entries.', $html);
	}

	/** Issue #6452: 0 is a value to filter for, like every other number. */
	public function testAFilterForZeroIsAFilter(): void
	{
		$_POST = array_fill_keys(array_map(static fn(string $field): string => "filterlogentries_{$field}", ['replytype', 'replyorec', 'replyrec', 'replydomain', 'replysrcip',
			'replydstip', 'replygeoip', 'replydate', 'replytransport', 'replylistenerip', 'replylistenerinterface']), '')
			+ ['filterlogentries_replyttl' => '0', 'filterlogentries_submit' => 'Apply Filter'];

		$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$filter_type = array();', '// Clear Filter Alerts'),
			['pfb' => [], 'filterfieldsarray' => [[], [], []]]);

		$this->assertTrue($scope['pfb']['filterlogentries']);
		$this->assertSame([2 => [84 => '0']], $scope['filterfieldsarray']);
	}

	/** Issue #6452: the filter button of a statistics row whose value is 0 filters for it. */
	public function testTheFilterButtonOfARowWithTheValueZeroIsAFilter(): void
	{
		$_POST = array_fill_keys(array_map(static fn(string $field): string => "filterlogentries_{$field}", ['iprule', 'ipint', 'ipproto', 'ipsrcip', 'ipdstip', 'ipsrcport',
			'ipdstport', 'ipgeoip', 'ipalias', 'ipfeed', 'ipdsthostname', 'ipsrchostname', 'ipasn', 'ipdate']), '') + ['filterlogentries_submit_ipasn' => '0'];

		$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$filter_type = array();', '// Clear Filter Alerts'),
			['pfb' => [], 'filterfieldsarray' => [[], [], []]]);

		$this->assertTrue($scope['pfb']['filterlogentries'] ?? NULL);
		$this->assertSame([0 => [18 => '0']], $scope['filterfieldsarray']);
	}

	/** Issue #6452: the automatic refresh gives the filter back to the page, and a filter for 0 comes back as it was. */
	public function testAFilterForZeroComesBackFromTheRefresh(): void
	{
		$_REQUEST = ['refresh' => urlencode('{"2":{"84":"0","85":"a.example"}}')];
		try {
			$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, "// Re-enable any Alert 'filter settings' on page refresh", "\t\t\$pfb['filterlogentries']\t= TRUE;") . '}',
				['pfb' => [], 'filterfieldsarray' => [[], [], []]]);
		} finally {
			$_REQUEST = [];
		}

		$this->assertSame([84 => '0', 85 => 'a.example'], $scope['filterfieldsarray'][2]);
	}

	/** Issue #6440: the page gives its disabled groups to the panels, and the panels give them to each table. */
	public function testThePanelsOfThePageGetTheDisabledGroups(): void
	{
		$panels = pfb_stats_panels(['dnsblgptotal' => self::GROUPS], ['dnsblgptotal' => ['Ads' => 0]], [], 'max', [], [], ['Ads' => TRUE]);

		$this->assertStringContainsString('>Ads&emsp;(Disabled)</td>', $panels[0]['html']);
		$this->assertStringContainsString('$alert_stats[\'distinct\'][$alert_view] ?? [], $disabled_groups ?? [])', pfb_test_page_source(self::PAGE));
	}

	/** Issue #6452: every panel of the DNS Reply statistics can be hidden, Top Reply GeoIP too. */
	public function testEveryPanelOfTheDnsReplyStatisticsCanBeHidden(): void
	{
		$hide = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$options_pfbdnsblreplystat = [', 'if (isset($_POST) && !empty($_POST)) {'), [])['options_pfbdnsblreplystat'];

		$this->assertSame([], array_diff(array_keys(pfb_stats_definitions('dnsbl_reply_stat', '')), array_keys($hide)));
		$this->assertSame('Top Reply GeoIP', $hide['replygeoip']);
	}

	/** Issue #6441: the Save button of the Alert Settings reads "Save"; the view to come back to has its own field. */
	public function testTheSaveOfTheAlertSettingsComesBackToTheViewOfItsOwnField(): void
	{
		$view = static function (array $post): string {
			$_POST = $post;
			return pfb_test_page_eval(pfb_test_page_region(self::PAGE, '// The view to come back to', 'PfbConfig::writeSection('), [])['pageview'];
		};

		$this->assertSame('dnsbl_stat', $view(['save' => 'Save', 'pageview' => 'dnsbl_stat']));
		$this->assertSame('alert', $view(['save' => 'Save', 'pageview' => '<script>']));
		$this->assertSame('alert', $view(['save' => 'Save', 'pageview' => ['x']]));
		$this->assertSame('alert', $view(['save' => 'Save']));
		$this->assertStringContainsString("pfb_text('common.save'),\n", pfb_test_page_region(self::PAGE, '$btn_save = new Form_Button(', "'fa-solid fa-save'"));
		$this->assertStringContainsString("\$form->addGlobal(new Form_Input('pageview', 'pageview', 'hidden', \$alert_view));", pfb_test_page_source(self::PAGE));
	}
}
