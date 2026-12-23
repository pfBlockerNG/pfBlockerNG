<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * #3773: DNSBL Block Stats "Top Blocked Group" must follow the shared time range. Its SQLite source (dnsbl.counter) is
 * cumulative, so a bounded window counts the group column of the windowed dnsbl.log instead; All time keeps the counter.
 * "Top Group Count" (list sizes) is not time based and stays SQLite. The page's own collector region is evaluated against
 * a real dnsbl.log and a real SQLite dnsbl table.
 */
final class DnsblGroupBlockedWindowTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const SINCE = '2030-01-15 12:00:00';
	private const LOG_STATS = [
		'dnsblwebtype', 'dnsbldate', 'dnsblchart', 'dnsbldatehr', 'dnsbldatehrmin', 'dnsbldomain', 'dnsbltld', 'dnsblip',
		'dnsblagent', 'dnsblmode', 'dnsblevald', 'dnsblfeed',
	];

	/** @var string[] */
	private array $tmpfiles = [];
	/** @var array<string, mixed> */
	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function setUp(): void
	{
		foreach (['dnsbl_info', 'sqlite_timeout', 'errlog'] as $key) {
			$this->saved[$key] = array_key_exists($key, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$key] : FALSE;
		}
		$GLOBALS['pfb']['dnsbl_info'] = $this->tempFile('pfb_gp_sqlite_');
		$GLOBALS['pfb']['sqlite_timeout'] = 2000;
		$GLOBALS['pfb']['errlog'] = $this->tempFile('pfb_gp_errlog_');
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE IF NOT EXISTS dnsbl ( groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER )');
		// GroupOld blocked a lot, but only before the window; GroupOff is disabled in the lists.
		foreach ([['GroupOld', 10, 500], ['GroupNew', 20, 40], ['GroupOff', 'disabled', 9]] as [$name, $entries, $counter]) {
			$statement = $db->prepare('INSERT INTO dnsbl (groupname, timestamp, entries, counter) VALUES (:g, :t, :e, :c)');
			$statement->bindValue(':g', $name);
			$statement->bindValue(':t', '2030-01-01 00:00:00');
			$statement->bindValue(':e', $entries);
			$statement->bindValue(':c', $counter, SQLITE3_INTEGER);
			$statement->execute();
		}
		$db->close();
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $key => $previous) {
			if ($previous === FALSE) {
				unset($GLOBALS['pfb'][$key]);
			} else {
				$GLOBALS['pfb'][$key] = $previous;
			}
		}
		foreach ($this->tmpfiles as $file) {
			foreach ([$file, "{$file}-wal", "{$file}-shm"] as $path) {
				if (is_file($path)) {
					unlink($path);
				}
			}
		}
		$this->tmpfiles = [];
	}

	public function testABoundedWindowCountsTheBlocksInsideIt(): void
	{
		$stats = $this->collect(self::SINCE, []);
		$this->assertSame(
			['GroupOff&emsp;(Disabled)' => 5, 'GroupTld' => 4, 'Comma,Group' => 3, 'GroupNew' => 2, 'GroupDeleted' => 1],
			$stats['dnsbl_stat']['dnsblgpblock'],
			'GroupOld (old blocks only) and GroupAlertOnly (alerts only, one of them on a CNAME target) must be absent; the 3 alerts of GroupNew are not blocks; a group with no entry in SQLite still counts; rows without a group do not'
		);
		$this->assertSame(
			['GroupNew' => 20, 'GroupOld' => 10, 'GroupOff&emsp;(Disabled)' => 0],
			$stats['dnsbl_stat']['dnsblgptotal'],
			'list sizes are not time based'
		);
		$this->assertSame(25, $stats['count']['dnsbl_stat'], 'the total counts every in-window row, the 9 alerts included, whether or not the group panel is on');
		$this->assertSame(
			['DNSBL' => 12, 'Homoglyph_Alert' => 8, 'TLD' => 4, 'Homoglyph_Alert_CNAME' => 1],
			$stats['dnsbl_stat']['dnsblmode'],
			'the alerts stay in every other table'
		);
	}

	public function testAllTimeKeepsTheCumulativeSqliteCounters(): void
	{
		$stats = $this->collect(NULL, []);
		$this->assertSame(
			['GroupOld' => 500, 'GroupNew' => 40, 'GroupOff&emsp;(Disabled)' => 9],
			$stats['dnsbl_stat']['dnsblgpblock']
		);
		$this->assertSame(['GroupNew' => 20, 'GroupOld' => 10, 'GroupOff&emsp;(Disabled)' => 0], $stats['dnsbl_stat']['dnsblgptotal']);
	}

	public function testAHiddenGroupPanelIsNotScannedForTheWindow(): void
	{
		$stats = $this->collect(self::SINCE, ['dnsblgpblock']);
		$this->assertSame(
			['GroupOld' => 500, 'GroupNew' => 40, 'GroupOff&emsp;(Disabled)' => 9],
			$stats['dnsbl_stat']['dnsblgpblock'],
			'a hidden panel is never rendered and must not make the collector scan the log for it'
		);
	}

	public function testTheGroupPanelAloneCountsTheWindowButNeverInventsATotal(): void
	{
		$stats = $this->collect(self::SINCE, self::LOG_STATS);
		$this->assertSame(
			['GroupOff&emsp;(Disabled)' => 5, 'GroupTld' => 4, 'Comma,Group' => 3, 'GroupNew' => 2, 'GroupDeleted' => 1],
			$stats['dnsbl_stat']['dnsblgpblock']
		);
		$this->assertArrayNotHasKey('count', $stats, 'every log category is hidden: the total stays uncomputed (null), as before');
	}

	/**
	 * Issue #5164: a table is cut to the 10002 values it lists first. The group panel must count every block of a group
	 * before that cut, so a group whose blocks are spread over several block types is neither dropped nor under-counted.
	 */
	public function testAGroupWhoseBlocksSpreadOverSeveralBlockTypesIsCountedWhole(): void
	{
		$log = '';
		for ($n = 0; $n < 10001; $n++) {
			$log .= str_repeat(self::row('2030-01-16 08:00:00', "Fill{$n}"), 2);
		}
		foreach (['DNSBL', 'TLD', 'DNSBL_TLD'] as $mode) {
			$log .= self::row('2030-01-16 09:00:00', 'GroupSpread', $mode);
		}
		$stats = $this->collectLog($log, self::SINCE, []);
		$groups = $stats['dnsbl_stat']['dnsblgpblock'];
		$this->assertSame(['GroupSpread' => 3], array_slice($groups, 0, 1, TRUE), 'the group with the most blocks leads the panel');
		$this->assertCount(10002, $groups, 'all 10002 groups are listed');
		$this->assertArrayNotHasKey('dnsblgpblock', $stats['distinct']['dnsbl_stat'] ?? [], '10002 groups are not a cut panel');
	}

	/** Issue #5164: a group panel cut to its first 10002 groups says how many groups the window held. */
	public function testACutGroupPanelKeepsTheNumberOfGroupsItHeld(): void
	{
		$log = str_repeat(self::row('2030-01-16 08:00:00', 'GroupTop'), 2);
		for ($n = 0; $n < 10004; $n++) {
			$log .= self::row('2030-01-16 09:00:00', "Fill{$n}", $n % 2 === 0 ? 'DNSBL' : 'TLD');
		}
		$stats = $this->collectLog($log, self::SINCE, []);
		$groups = $stats['dnsbl_stat']['dnsblgpblock'];
		$this->assertSame(['GroupTop' => 2], array_slice($groups, 0, 1, TRUE));
		$this->assertCount(10002, $groups, 'the panel keeps the 10002 groups it lists first');
		$this->assertSame(10005, $stats['distinct']['dnsbl_stat']['dnsblgpblock'] ?? NULL, 'the cut panel names how many groups it held');
	}

	public function testAGroupNamedLikeTheDuplicateMarkerIsStillCounted(): void
	{
		// The marker filter (a value of "-" or "+", or one ending in " -" or " +") is for column values; a group key held
		// the block type after it before, so it never matched a group.
		$log = '';
		foreach (['Trail -' => 2, '-' => 1, '+' => 1, 'Plain' => 1] as $group => $count) {
			$log .= str_repeat(self::row('2030-01-16 09:00:00', $group), $count);
		}
		$groups = $this->collectLog($log, self::SINCE, [])['dnsbl_stat']['dnsblgpblock'];
		ksort($groups, SORT_STRING);
		$this->assertSame(['+' => 1, '-' => 1, 'Plain' => 1, 'Trail -' => 2], $groups, 'ties have no set order: compared by name');
	}

	private static function row(string $date, string $group, string $mode = 'DNSBL'): string
	{
		return "DNSBL-python,{$date},blocked.example,192.0.2.1,Python,{$mode}," . pfb_csv_field($group) . ",blocked.example,Feed,+,A\n";
	}

	/**
	 * Run the page's own stats collector (through the widget statistics) over a seeded dnsbl.log.
	 *
	 * @param string[] $hidden stat ids hidden by the Reports preference
	 * @return array<string, mixed> `$alert_stats`
	 */
	private function collect(?string $since, array $hidden): array
	{
		$line = self::row(...);
		$log = str_repeat($line('2030-01-10 08:00:00', 'GroupOld'), 3) . $line('2030-01-10 09:00:00', 'GroupNew') // before the window
			. str_repeat($line('2030-01-16 08:00:00', 'GroupOff'), 5) . str_repeat($line('2030-01-16 09:00:00', 'GroupNew'), 2)
			. $line('2030-01-16 10:00:00', 'GroupDeleted') . $line('2030-01-16 11:00:00', '')
			// IDN homoglyph alerts (pfb_unbound.py::_log_idn_alert): real group, b_type "Homoglyph_Alert", never a block
			. str_repeat($line('2030-01-16 12:00:00', 'GroupNew', 'Homoglyph_Alert'), 3)
			. str_repeat($line('2030-01-16 13:00:00', 'GroupAlertOnly', 'Homoglyph_Alert'), 4)
			// an alert on a CNAME target has the _CNAME suffix of a CNAME block, and is no block either
			. $line('2030-01-16 13:30:00', 'GroupAlertOnly', 'Homoglyph_Alert_CNAME')
			// a group name with a comma is quoted in the CSV and stays one group; its homoglyph alert is no block
			. str_repeat($line('2030-01-16 14:00:00', 'Comma,Group'), 3) . $line('2030-01-16 14:30:00', 'Comma,Group', 'Homoglyph_Alert')
			// every other b_type is a block (TLD blocks, for one)
			. str_repeat($line('2030-01-16 15:00:00', 'GroupTld', 'TLD'), 4);
		return $this->collectLog($log, $since, $hidden);
	}

	/**
	 * Run the page's own stats collector over a dnsbl.log holding $content.
	 *
	 * @param string[] $hidden stat ids hidden by the Reports preference
	 * @return array<string, mixed> `$alert_stats`
	 */
	private function collectLog(string $content, ?string $since, array $hidden): array
	{
		$log = $this->tempFile('pfb_gp_dnsbl_');
		file_put_contents($log, $content);
		$code = pfb_test_page_region(self::PAGE, '// Collect Alert Statistics', "if (\$stats_data) {\n\t\$stats_payload = [");
		$scope = pfb_test_page_eval($code, [
			'stats_data' => TRUE,
			'alert_summary' => TRUE,
			'alert_view' => 'dnsbl_stat',
			'alert_log' => $log,
			'stats_since' => $since,
			'pfbdnsblstat' => $hidden,
			'pfbdnsblreplystat' => [],
			'pfbblockstat' => [],
			'pfbpermitstat' => [],
			'pfbmatchstat' => [],
			'local_hosts' => [],
			'pfb' => $GLOBALS['pfb'] + ['cut' => 'cut', 'grep' => 'grep', 'sed' => 'sed', 'awk' => 'awk'],
		]);
		$stats = $scope['alert_stats'];
		foreach (['dnsblgptotal', 'dnsblgpblock'] as $id) {
			// SQLite counts arrive as numeric strings (pfb_filter NUM); the panels treat them as numbers.
			$stats['dnsbl_stat'][$id] = array_map('intval', $stats['dnsbl_stat'][$id]);
		}
		return $stats;
	}

	private function tempFile(string $prefix): string
	{
		$file = tempnam(sys_get_temp_dir(), $prefix);
		$this->assertIsString($file);
		$this->tmpfiles[] = $file;
		return $file;
	}
}
