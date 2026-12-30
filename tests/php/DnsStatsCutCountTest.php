<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/DnsStatsAggregationTest.php';
require_once __DIR__ . '/AlertsPageLoader.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * A DNS Reply / DNSBL Stats table cut to its 10002 kept values still reports how many distinct values the log held:
 * pfb_dns_stats() returns that number for each cut table under 'distinct', and the panel shows it in its [ count ]
 * label and its pie's Other slice, with a notice that the list is cut, whatever "Max table entries" is set to.
 */
final class DnsStatsCutCountTest extends TestCase
{
	private const CEILING = 10002;

	protected function setUp(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	// Scenario: one name more than the ceiling, plus a repeated name. Given the reply log, when the stats are counted,
	// the domain and second-level tables report every distinct value they held, and the tables within the ceiling are
	// not listed.
	public function testACutTableReportsHowManyDistinctValuesTheLogHeld(): void
	{
		$rows = [];
		for ($i = 0; $i <= self::CEILING; $i++) {
			$rows[] = sprintf('n%05d.test', $i);
		}
		$rows[] = 'n00007.test';

		$result = $this->aggregate($rows, ['replydomain' => 7, 'replytld' => 7, 'replytld2' => 7, 'replytype' => 3]);

		$this->assertCount(self::CEILING, $result['stats']['replydomain']);
		$this->assertSame(['replydomain' => self::CEILING + 1, 'replytld2' => self::CEILING + 1], $result['distinct'] ?? NULL);
	}

	// Scenario: a table at the ceiling is whole, so nothing is reported as cut.
	public function testNoTableIsReportedWhenNoneWasCut(): void
	{
		$rows = [];
		for ($i = 0; $i < self::CEILING; $i++) {
			$rows[] = sprintf('n%05d.test', $i);
		}

		$this->assertArrayNotHasKey('distinct', $this->aggregate($rows, ['replydomain' => 7]));
	}

	// Scenario: the Reply Stats collector on a log with one name more than the ceiling. The page keeps the domain
	// table's distinct count for its panels, next to the view's total.
	public function testTheStatsCollectorKeepsTheDistinctCountOfACutTable(): void
	{
		$rows = [];
		for ($i = 0; $i <= self::CEILING; $i++) {
			$rows[] = ['DNS-reply', '2030-01-15 09:00:00', 'NXDOMAIN', 'A', 'A', '0', sprintf('n%05d.test', $i), '192.0.2.10', '192.0.2.53', 'US'];
		}

		[$result] = DnsStatsAggregationTest::aggregate('dnsbl_reply_stat', DnsStatsAggregationTest::csv($rows));

		$this->assertCount(self::CEILING, $result['dnsbl_reply_stat']['replydomain']);
		$this->assertSame(self::CEILING + 1, $result['distinct']['dnsbl_reply_stat']['replydomain'] ?? NULL);
		$this->assertSame(self::CEILING + 1, $result['count']['dnsbl_reply_stat']);
	}

	// Scenario: a cut table under "No limit". Given five kept values of 17472, the panel's label shows 17472, the pie's
	// Other slice holds the 17467 values the pie does not name, and a notice says five of 17472 are listed.
	public function testACutPanelShowsTheDistinctCountAndSaysItIsCut(): void
	{
		$summary = ['a.test' => 9, 'b.test' => 7, 'c.test' => 5, 'd.test' => 3, 'e.test' => 2];

		$panel = pfb_stats_panel('replydomain', ['', 'Domain [ {count} ] Names', FALSE, ''], $summary, 'max', [], 17472);

		$this->assertStringContainsString('Domain [ 17472 ] Names', $panel['html']);
		$this->assertStringContainsString('Displaying the [ 5 ] most frequent of [ 17472 ] entries.', $panel['html']);
		$this->assertSame(['label' => 'Other', 'value' => 17467, 'color' => '#6ada6a'], end($panel['pie']['content']));
	}

	// Scenario: a cut table with a "Max table entries" limit below the kept values. The label still shows the distinct
	// count, and the limit's own notice says what is listed.
	public function testACutPanelUnderATableLimitKeepsTheLimitNotice(): void
	{
		$summary = ['a.test' => 9, 'b.test' => 7, 'c.test' => 5, 'd.test' => 3, 'e.test' => 2];

		$html = pfb_stats_panel('replydomain', ['', 'Domain [ {count} ] Names', FALSE, ''], $summary, '2', [], 17472)['html'];

		$this->assertStringContainsString('Domain [ 17472 ] Names', $html);
		$this->assertStringContainsString('Displaying [ 2 ] entries.', $html);
		$this->assertStringNotContainsString('most frequent of', $html);
	}

	// Scenario: the panel set hands each panel its own distinct count, and a table that was not cut keeps its own.
	public function testThePanelSetHandsEachPanelItsDistinctCount(): void
	{
		$definitions = ['replydomain' => ['', 'Domain [ {count} ] Names', FALSE, ''], 'replytype' => ['', 'Type [ {count} ] Types', FALSE, '']];
		$summaries = ['replydomain' => ['a.test' => 2], 'replytype' => ['NXDOMAIN' => 2]];

		$panels = pfb_stats_panels($definitions, $summaries, [], 'max', [], ['replydomain' => 10005]);

		$this->assertStringContainsString('Domain [ 10005 ] Names', $panels[0]['html']);
		$this->assertStringContainsString('Type [ 1 ] Types', $panels[1]['html']);
		$this->assertStringNotContainsString('most frequent of', $panels[1]['html']);
	}

	/**
	 * @param list<string> $domains
	 * @param array<string,int> $map
	 * @return array<string,mixed>
	 */
	private function aggregate(array $domains, array $map): array
	{
		$path = tempnam(sys_get_temp_dir(), 'cut-count-');
		try {
			$stream = fopen($path, 'w');
			foreach ($domains as $domain) {
				fwrite($stream, "DNS-reply,2031-02-15 09:00:00,NXDOMAIN,A,A,0,{$domain},192.0.2.10,198.51.100.1,US\n");
			}
			fclose($stream);
			return pfb_dns_stats($path, $map, 'Unknown');
		} finally {
			unlink($path);
		}
	}
}
