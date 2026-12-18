<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4599 (the owner-requested review of integration#11/#13/#14): an open `ip/<table>/apply` ledger entry is not only a
 * report. The next apply reads it to replace the table from its mirror instead of applying a delta onto a table that a failed
 * pfctl operation left behind (pfb_apply_alias_delta(), pfb_outpost_apply_run()). The widget's "Clear Failed Downloads" must
 * leave that entry open: closing it would send the next apply a delta onto a table that may be wrong. Only an operation that
 * succeeds closes it. Every other entry is still cleared.
 *
 * The widget carries top-level page execution, so its pfBlockerNG_clearfailed() and the pfBlockerNG_dismissable() rule it calls
 * are eval-extracted, as PfbWidgetOracleTest does.
 */
final class WidgetClearFailedKeepsTableApplyTest extends TestCase
{
	private string $dir;

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php');
		foreach (['pfBlockerNG_dismissable', 'pfBlockerNG_clearfailed'] as $fn) {
			if (function_exists($fn)) {
				continue;
			}
			if (!preg_match("/function\\s+{$fn}\\s*\\([^)]*\\).*?\\n\\}/s", $src, $m)) {
				throw new RuntimeException("test bootstrap: {$fn}() not found in widget source");
			}
			eval($m[0]);
		}
	}

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_widget_clear_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	/**
	 * GIVEN a table's last pfctl operation failed (its ip/<table>/apply entry is open) and a feed's download failed
	 * WHEN the person clears the failed downloads
	 * THEN the download entry is closed, and the table's apply entry stays open, so the next apply still replaces the table.
	 */
	public function testClearFailedLeavesATablesApplyEntryForTheNextApply(): void
	{
		pfb_sync_status_open('ip', 'pfB_Abuse_v4', 'apply', '[pfctl] op=add failed', $this->dir);
		pfb_sync_status_open('ip', 'Abuse_v4', 'download', 'the download failed', $this->dir);
		$this->assertTrue(isset(pfb_sync_status_read_all($this->dir)['ip']['pfB_Abuse_v4']['apply']), 'before: the table is behind its mirror');

		pfBlockerNG_clearfailed($this->dir);

		$this->assertTrue(isset(pfb_sync_status_read_all($this->dir)['ip']['pfB_Abuse_v4']['apply']),
			'the next apply still finds the entry, so it replaces the table from its mirror');
		$this->assertSame([['facility' => 'ip', 'item' => 'pfB_Abuse_v4', 'stage' => 'apply']],
			array_map(static fn (array $e): array => array_intersect_key($e, ['facility' => 1, 'item' => 1, 'stage' => 1]),
				pfb_sync_status_list_open($this->dir)),
			'the download entry was cleared');
	}
}
