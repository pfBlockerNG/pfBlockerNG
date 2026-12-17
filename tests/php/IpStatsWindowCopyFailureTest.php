<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/support/CoreLogStandIn.php';
require_once __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_stats.inc';

/**
 * #3773: an IP Stats view reads a private time-window copy of its log. When that copy cannot be made for a log that
 * exists (full /tmp), the view must not silently read as "No events found": the failure is logged. A
 * valid empty window and an absent log stay quiet.
 * The page's own collector region is evaluated.
 */
final class IpStatsWindowCopyFailureTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const SINCE = '2030-01-15 12:00:00';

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
		foreach (['log', 'errlog'] as $key) {
			$this->saved[$key] = array_key_exists($key, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$key] : FALSE;
			$GLOBALS['pfb'][$key] = $this->tempFile("pfb_ipwin_{$key}_");
		}
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_body']);
		foreach ($this->saved as $key => $previous) {
			if ($previous === FALSE) {
				unset($GLOBALS['pfb'][$key]);
			} else {
				$GLOBALS['pfb'][$key] = $previous;
			}
		}
		foreach ($this->tmpfiles as $file) {
			if (file_exists($file)) {
				unlink($file);
			}
		}
		$this->tmpfiles = [];
	}

	public function testAWindowCopyThatFailsForAnExistingLogIsLoggedAndTheViewStaysEmpty(): void
	{
		$log = $this->tempFile('pfb_ipwin_log_');
		file_put_contents($log, "2030-01-15 13:00:00,in the window\n");
		$served = pfb_test_core_logs($log);
		$scope = $this->collect($log, static function (string $method, array $params, callable $start, $to) use ($served): ?string {
			$code = $served($method, $params, $start, $to);
			unlink(stream_get_meta_data($to)['uri']);	// the copy cannot be read again
			return $code;
		});

		$this->assertSame(0, $scope['alert_stats']['count']['ip_block_stat'], 'the failed copy reads as an empty window, as before');
		$this->assertSame([], $scope['alert_stats']['ip_block_stat']['ipfeed']);
		foreach (['log', 'errlog'] as $key) {
			$logged = (string) file_get_contents($GLOBALS['pfb'][$key]);
			$this->assertStringContainsString($log, $logged, "{$key}: the log path");
			$this->assertStringContainsString('time-window copy', $logged, "{$key}: what failed");
		}
	}

	/** issue #4725: the page says that Core did not serve the log, rather than "No events found" alone. */
	public function testALogCoreDoesNotServeIsToldToThePage(): void
	{
		$scope = $this->collect($this->tempFile('pfb_ipwin_log_'), static fn (): string => 'unreachable');
		$this->assertSame(0, $scope['alert_stats']['count']['ip_block_stat']);
		$this->assertSame('This log could not be read from pfBlockerNG Core (unreachable)', $scope['log_error']);
	}

	public function testAValidEmptyWindowAndAnAbsentLogStayQuiet(): void
	{
		$empty = $this->tempFile('pfb_ipwin_empty_');
		file_put_contents($empty, "2030-01-10 08:00:00,old\n"); // a log with nothing in the window
		foreach ([$empty, $empty . '.absent'] as $log) {
			$scope = $this->collect($log);
			$this->assertSame(0, $scope['alert_stats']['count']['ip_block_stat']);
			$this->assertNull($scope['log_error']);
		}

		foreach (['log', 'errlog'] as $key) {
			$this->assertSame('', (string) file_get_contents($GLOBALS['pfb'][$key]), "{$key}: nothing to report");
		}
	}

	/**
	 * Run the page's own stats collector for the IP Block view over $log in the window starting at SINCE.
	 *
	 * @return array<string, mixed> the page's variables
	 */
	private function collect(string $log, ?Closure $core = NULL): array
	{
		$GLOBALS['pfb_test_core_body'] = $core ?? pfb_test_core_logs($log);
		$code = pfb_test_page_region(self::PAGE, '// Collect Alert Statistics', "if (\$stats_data) {\n\t\$stats_payload = [");
		$scope = pfb_test_page_eval($code, [
			'stats_data' => FALSE,
			'alert_summary' => TRUE,
			'alert_view' => 'ip_block_stat',
			'alert_log' => $log,
			'stats_since' => self::SINCE,
			'pfbdnsblstat' => [],
			'pfbdnsblreplystat' => [],
			'pfbblockstat' => [],
			'pfbpermitstat' => [],
			'pfbmatchstat' => [],
			'local_hosts' => [],
			'pfb' => $GLOBALS['pfb'] + ['cut' => 'cut', 'grep' => 'grep', 'sed' => 'sed', 'awk' => 'awk', 'asn_reporting' => 'disabled'],
		]);
		return $scope;
	}

	private function tempFile(string $prefix): string
	{
		$file = tempnam(sys_get_temp_dir(), $prefix);
		$this->assertIsString($file);
		$this->tmpfiles[] = $file;
		return $file;
	}
}
