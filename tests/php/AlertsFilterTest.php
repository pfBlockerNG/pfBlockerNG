<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * The filter of Reports > Alerts: what is typed or posted by a row button is what the events are compared with, and the automatic refresh brings
 * it back unchanged (issues #6515, #6517 and #6570). The code is the page's own, run region by region.
 */
final class AlertsFilterTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const IP = ['iprule', 'ipint', 'ipproto', 'ipsrcip', 'ipdstip', 'ipsrcport', 'ipdstport', 'ipgeoip', 'ipalias', 'ipfeed', 'ipdsthostname',
		'ipsrchostname', 'ipasn', 'ipdate'];
	private const REPLY = ['replytype', 'replyorec', 'replyrec', 'replyttl', 'replydomain', 'replysrcip', 'replydstip', 'replygeoip', 'replydate',
		'replytransport', 'replylistenerip', 'replylistenerinterface'];

	public static function setUpBeforeClass(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	protected function tearDown(): void
	{
		$_POST = $_REQUEST = [];
	}

	/** The filter the page has after the form $post, whose other fields are empty. */
	private static function posted(array $fields, array $post, ?bool &$filtered = NULL): array
	{
		$_POST = $post + array_fill_keys(array_map(static fn(string $field): string => "filterlogentries_{$field}", $fields), '');
		$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, '$filter_type = array();', '// Clear Filter Alerts'),
			['pfb' => [], 'filterfieldsarray' => self::placeholders()]);
		$filtered = $scope['pfb']['filterlogentries'];
		return $scope['filterfieldsarray'];
	}

	/** The page's own empty fields. */
	private static function placeholders(): array
	{
		return pfb_test_page_eval(pfb_test_page_region(self::PAGE, "\$filterfieldsarray\t= array();", "// Core's log of the view"), [])['filterfieldsarray'];
	}

	/** What the page makes of the request $query. */
	private static function requested(string $query): array
	{
		parse_str($query, $_REQUEST);
		return pfb_test_page_eval(pfb_test_page_region(self::PAGE, '// Define alerts log filter rollup window', "\n}\n\n\n// Select field options"),
			['pfb' => [], 'filterfieldsarray' => self::placeholders()]);
	}

	/** The query string with which the page $scope reloads itself. */
	private static function refreshOf(array $filters): string
	{
		$url = pfb_test_page_eval(pfb_test_page_statement(self::PAGE, '/\$refresh = \$pfb\[/'),
			['pfb' => ['filterlogentries' => TRUE], 'filterfieldsarray' => $filters])['refresh'];
		return ltrim($url, '?');
	}

	/** Issue #6515: a filter comes back from the automatic refresh, twice, as it was applied: the same lists and the same text. */
	public function testAFilterComesBackFromTheRefreshAsItWasApplied(): void
	{
		foreach (['^1+0$', 'a&b', '<"\'>', '50%25', '0'] as $value) {
			$applied = self::posted(self::REPLY, ['filterlogentries_replydomain' => $value, 'filterlogentries_submit' => 'Apply Filter']);
			$this->assertSame([2 => [85 => $value]], $applied);
			$once = self::requested(self::refreshOf($applied));
			$this->assertSame($applied, $once['filterfieldsarray'], $value);
			$this->assertTrue($once['pfb']['filterlogentries']);
			$this->assertSame($applied, self::requested(self::refreshOf($once['filterfieldsarray']))['filterfieldsarray'], $value);
		}
	}

	/** Issue #6515: the links of the widget filter one kind of event, and the other kinds are not listed unfiltered beside it. */
	public function testALinkOfTheWidgetFiltersOneKindOfEvent(): void
	{
		$this->assertSame([0 => [13 => 'pfB_Top_v4']], self::requested('filterip=pfB_Top_v4')['filterfieldsarray']);
		$this->assertSame([1 => [13 => 'Ads']], self::requested('filterdnsbl=Ads')['filterfieldsarray']);
	}

	/** A request without a usable filter is no filter, which would list no event at all. */
	public function testARefreshWithoutAFilterShowsAllEvents(): void
	{
		foreach (['', '[]', 'x', '{"1":{"8":""}}'] as $refresh) {
			$this->assertFalse(self::requested('refresh=' . urlencode($refresh))['pfb']['filterlogentries'], $refresh);
		}
	}

	/** A filter of white space alone is no filter either. */
	public function testAFilterOfWhiteSpaceIsNoFilter(): void
	{
		$this->assertSame([], self::posted(self::IP, ['filterlogentries_ipsrcip' => '   ', 'filterlogentries_submit' => 'Apply Filter'], $filtered));
		$this->assertFalse($filtered);
	}

	/** Issue #6517: a row button whose value has two parts filters for both, also when one is 0. */
	public function testARowButtonKeepsAPartThatIsZero(): void
	{
		$this->assertSame([2 => [85 => '0', 86 => '192.0.2.1']], self::posted(self::REPLY, ['filterlogentries_submit_replysrcipd' => '0,192.0.2.1']));
		$this->assertSame([0 => [7 => '192.0.2.1', 12 => '0']], self::posted(self::IP, ['filterlogentries_submit_ipsrcipin' => '192.0.2.1,0']));
	}

	/** Issue #6517: the button of the row AS0 finds the events of AS0, and not those of each ASN with a 0 in it. */
	public function testTheButtonOfAnAsnFindsThatAsnAlone(): void
	{
		$html = pfb_stats_panel('ipasn', ['', '', FALSE, ''], ['AS0' => 2], 'max', [])['html'];
		$this->assertSame(1, preg_match('/<button [^>]*value="([^"]*)"/', $html, $button));
		$filter = self::posted(self::IP, ['filterlogentries_submit_ipasn' => html_entity_decode($button[1])])[0];
		$this->assertTrue(pfb_match_filter_field([18 => 'AS0'], $filter));
		$this->assertFalse(pfb_match_filter_field([18 => 'AS64500'], $filter));
		foreach (['AS645', 'as64500', '^AS64500$', '64500'] as $typed) {
			$this->assertTrue(pfb_match_filter_field([18 => 'AS64500'], [18 => $typed]), $typed);
		}
	}

	/** Issue #6517: a value of 0 has its own slice of the pie, as it has its own row in the table. */
	public function testThePieHasASliceForTheValueZero(): void
	{
		$this->assertSame(['60', '0'], array_column(pfb_stats_pie([60 => 5, 0 => 3], 2, 'replyttl')['content'], 'label'));
	}

	/** Issue #6570: an expression that is not valid is named with its field, and hides no event; with ! in front it did not either. */
	public function testAnInvalidExpressionIsNamedAndNotApplied(): void
	{
		$filters = [0 => [7 => '*', 8 => '192.0.2'], 1 => [8 => '!*<b>'], 2 => [84 => '^60$']];
		$errors = pfb_alerts_filter_errors($filters);
		$this->assertCount(2, $errors);
		$this->assertStringContainsString(pfb_text('reports.filter.ip.source_address'), $errors[0]);
		$this->assertStringContainsString('*', $errors[0]);
		$this->assertStringContainsString(pfb_text('reports.filter.dnsbl.domain'), $errors[1]);
		$this->assertStringNotContainsString('<b>', $errors[1]);

		$this->assertTrue(pfb_match_filter_field([7 => '198.51.100.1', 8 => '192.0.2.1'], $filters[0]));
		$this->assertFalse(pfb_match_filter_field([7 => '198.51.100.1', 8 => '203.0.113.1'], $filters[0]), 'the valid filter beside it still applies');
		$this->assertTrue(pfb_match_filter_field([8 => 'a.example'], $filters[1]));
	}

	/** An expression that PCRE gives up on for one value does not match it: it is valid, so the page names no error. */
	public function testAnExpressionThatRunsIntoTheLimitDoesNotMatch(): void
	{
		$limit = ini_set('pcre.backtrack_limit', '100');
		$jit = ini_set('pcre.jit', '0');
		try {
			$filter = [85 => '^a*a*a*a*a*a*a*a*b$'];
			$value = [85 => str_repeat('a', 60) . 'ba.example'];
			$this->assertSame([], pfb_alerts_filter_errors([2 => $filter]));
			$this->assertFalse(pfb_match_filter_field($value, $filter));
			$this->assertTrue(pfb_match_filter_field($value, [85 => "!{$filter[85]}"]));
		} finally {
			ini_set('pcre.backtrack_limit', $limit);
			ini_set('pcre.jit', $jit);
		}
	}

	/** A ! in front lists the events that do not match. */
	public function testAnInvertedFilterHidesWhatMatches(): void
	{
		$this->assertFalse(pfb_match_filter_field([13 => 'Ads'], [13 => '!ads']));
		$this->assertTrue(pfb_match_filter_field([13 => 'Malware'], [13 => '!ads']));
	}

	/** The form has a text for each of its fields, also after the lists lost the empty ones. */
	public function testTheFormHasATextForEachField(): void
	{
		$scope = pfb_test_page_eval(pfb_test_page_region(self::PAGE, "\$filterfieldsarray\t= array();", "// Core's log of the view"), []);
		$empty = $scope['filterfieldsarray'];
		$scope['filterfieldsarray'] = [0 => [13 => 'pfB_Top_v4']];
		$shown = pfb_test_page_eval(pfb_test_page_statement(self::PAGE, '/\$filterform\s*=/'), $scope)['filterform'];
		$this->assertSame('pfB_Top_v4', $shown[0][13]);
		$shown[0][13] = '';
		$this->assertSame($empty, $shown);
		$this->assertSame(0, preg_match('/\$filterfieldsarray\[[0-2]\]\[\d+\](?!\s*=)/', (string) file_get_contents(dirname(__DIR__, 2) . '/' . self::PAGE)));
	}

	/** Every filter field of the page has a name for that message. */
	public function testEveryFilterFieldHasAName(): void
	{
		foreach (self::placeholders() as $list => $fields) {
			foreach (array_keys($fields) as $key) {
				$this->assertNotSame('', pfb_alerts_filter_label($list, $key));
			}
		}
	}
}
