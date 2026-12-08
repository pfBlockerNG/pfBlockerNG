<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3927: Core kills the settings adapter at its write deadline (go/pfb_core/settings/adapter.go `writeTimeout`), so a
 * client-IP change it asks for must end inside it: a killed adapter answers nothing, and Core reports a failure for a save that
 * may have landed. The adapter's longest path waits for the DNS config lock, then the metrics lock, then calls Core's DNS
 * statistics methods (issue #4449): the purge, its undo after a refused write, and the two reads for the message, each bounded by
 * the timeout the adapter's waits give pfb_metrics_client_save().
 */
#[CoversFunction('pfb_metrics_client_save')]
final class CoreSettingsAdapterDeadlineTest extends TestCase
{
	/** PHP start, the revision reads and write_config() itself, none of which waits on a lock this budget bounds */
	private const RESERVE_S = 3.0;

	private array $priorPfb;
	private array $priorConfig;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_core_deadline_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
		unset($GLOBALS['pfb_test_core_call']);
		rmdir_recursive($this->dir);
	}

	private static function coreWriteDeadline(): float
	{
		$go = (string) file_get_contents(dirname(__DIR__, 2) . '/go/pfb_core/settings/adapter.go');
		if (preg_match('/^\s*writeTimeout\s*=\s*(\d+)\s*\*\s*time\.Second\b/m', $go, $m) !== 1) {
			throw new RuntimeException('writeTimeout not found in go/pfb_core/settings/adapter.go');
		}
		return (float) $m[1];
	}

	/**
	 * Scenario: the adapter turns client IPs off, pfSense refuses the write, Core refuses the undo and cannot report what collects.
	 * Every call to Core then waits out its whole timeout; together with both locks the path still ends before Core's deadline.
	 */
	public function testTheAdaptersLongestClientIpChangeEndsBeforeCoreKillsIt(): void
	{
		PfbConfig::write('gen/pfb_metrics_client_ip', PfbToggle::On);
		$calls = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params, int $timeout) use (&$calls): array {
			$calls[] = [$method, $timeout];
			return $method === 'MetricsClientReconcile' && $params['on'] === FALSE ? ['status' => 200, 'body' => [], 'error' => NULL]
			    : ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
		};

		pfb_metrics_client_save(PfbToggle::Off, static fn (): bool => FALSE, "{$this->dir}/node", PFB_CORE_SETTINGS_METRICS_LOCK_WAIT,
			PFB_CORE_SETTINGS_SQLITE_WAIT_MS);

		$this->assertSame(['MetricsClientReconcile', 'MetricsClientReconcile', 'GetDNSBLStats', 'GetResolverStats'], array_column($calls, 0),
			'the longest path: the purge, its undo and both reads');
		$core = array_sum(array_column($calls, 1));
		$longest = PFB_DNS_CONFIG_LOCK_WAIT + PFB_CORE_SETTINGS_METRICS_LOCK_WAIT + $core + self::RESERVE_S;
		$this->assertLessThan(self::coreWriteDeadline(), $longest, sprintf('DNS config lock %ds + metrics lock %.1fs + Core calls %ds (%s) + reserve %.1fs',
			PFB_DNS_CONFIG_LOCK_WAIT, PFB_CORE_SETTINGS_METRICS_LOCK_WAIT, $core, implode(' + ', array_column($calls, 1)), self::RESERVE_S));
	}
}
