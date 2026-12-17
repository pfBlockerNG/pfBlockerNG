<?php

declare(strict_types=1);

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/support/CoreLogStandIn.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

use PHPUnit\Framework\TestCase;

/** Issue #4725: the Reports statistics of the firewall events, made from the log as Core serves it. */
final class AlertsIpReportsTest extends TestCase
{
	private string $log;

	protected function setUp(): void
	{
		$this->log = (string) tempnam(sys_get_temp_dir(), 'ip_block_');
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_body']);
		unlink($this->log);
	}

	/** @return array<string, mixed> the page's variables once it collected the statistics */
	private function reports(?string $since): array
	{
		$code = pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_alerts.php', '// Collect Alert Statistics', "if (\$stats_data) {\n\t\$stats_payload = [");
		return pfb_test_page_eval($code, [
			'stats_data' => FALSE, 'alert_summary' => TRUE, 'alert_view' => 'ip_block_stat', 'alert_log' => $this->log, 'stats_since' => $since,
			'pfbdnsblstat' => [], 'pfbdnsblreplystat' => [], 'pfbblockstat' => [], 'pfbpermitstat' => [], 'pfbmatchstat' => [], 'local_hosts' => [],
			'pfb' => $GLOBALS['pfb'] + ['cut' => 'cut', 'grep' => 'grep', 'sed' => 'sed', 'awk' => 'awk'],
		]);
	}

	/** An event that waited for its host's name is written after later ones: each day and each hour still counts once. */
	public function testADayAndAnHourCountTheirRowsThatCameLate(): void
	{
		foreach (['2030-01-15 23:59:58', '2030-01-16 00:00:01', '2030-01-15 23:59:59'] as $time) {
			$rows[] = "{$time},1770000001,em0,WAN,block,4,6,TCP,192.0.2.1,192.0.2.15,1,443,in,US,pfB_X_v4,192.0.2.1,X_v4,Unknown,Unknown,,,,+\n";
		}
		file_put_contents($this->log, $rows);
		$GLOBALS['pfb_test_core_body'] = pfb_test_core_logs($this->log);
		$page = $this->reports(NULL);
		$this->assertSame(['2030-01-16' => 1, '2030-01-15' => 2], $page['alert_stats']['ip_block_stat']['ipdate']);
		$this->assertSame([['edate' => '2030-01-15 (23)', 'ecount' => 2], ['edate' => '2030-01-16 (00)', 'ecount' => 1]], $page['stats_timeline']);
		$this->assertNull($page['log_error']);
	}

	/** Zero events would be a claim nobody checked. */
	public function testATimeRangeThatCannotBeCopiedIsSaid(): void
	{
		$GLOBALS['pfb_test_core_body'] = static function (string $method, array $params, callable $start, $to): ?string {
			unlink(stream_get_meta_data($to)['uri']);	// so it cannot be read again
			return NULL;
		};
		$page = $this->reports('2030-01-15 00:00:00');
		$this->assertSame('The selected time range of this log could not be copied, so no events are shown', $page['log_error']);
	}
}
