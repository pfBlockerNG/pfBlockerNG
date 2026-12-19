<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The pass tail settles the pending mark and closes a received policy's apply record. A scheduled pass
 * that leaves a saved change pending (it reused the staged rows the change sits in) must leave the
 * record open too: an "applied" record could never be corrected by the full pass that applies it.
 *
 * The settle block lives inside sync_package_pfblockerng() and is eval-extracted verbatim from the
 * real source (house precedent: DnsblFeedLineRoutingTest).
 */
final class ScheduledPassSettleRecordTest extends TestCase
{
	private static string $settleRegion;

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		if (!preg_match('/(\t\tif \(\$pending_cleared && !\$pfb_filter_reload_unknown\) \{\n.*?\n\t\t\}\n)/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: pass-tail settle block not found');
		}
		self::$settleRegion = $m[1];
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_record_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['filter_configure'] = FALSE;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** Given a received policy recorded "waiting" and marked pending, run the pass tail. */
	private function passTailAfterReceive(bool $limited): void
	{
		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
		pfb_mark_pending_changes();
		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL, 'precondition: the record is open');

		// A pass started without a change-check mark (GeoIP refresh, a .fail retry).
		$this->passTail($limited);
	}

	public function testLimitedPassLeavesAReceivedPolicyPendingAndItsRecordOpen(): void
	{
		$this->passTailAfterReceive(TRUE);
		$this->assertTrue(pfb_pending_changes(), 'a limited pass without its own mark settles nothing foreign');
		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL,
			'the record stays open for the full pass that applies the policy');
	}

	/** Run the pass tail of a pass that read the markers as they are now. */
	private function passTail(bool $limited, bool $reloadUnknown = FALSE): void
	{
		global $pfb;
		$GLOBALS['pfb']['scheduled_runtime_cron'] = $limited;
		$pfb_pending_seen = pfb_pending_changes_token();
		$pfb_scheduled_seen = pfb_scheduled_changes_token();
		$pfb_pass_started = time();
		$pending_cleared = TRUE;
		$pfb_filter_reload_unknown = $reloadUnknown;
		$pfb_accounting_pending = FALSE;
		eval(self::$settleRegion);
	}

	public function testALimitedPassNeverClosesAReceivedPolicyRecord(): void
	{
		// The pass read the markers just before a policy arrived and opened its record (same second).
		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
		pfb_mark_scheduled_pending_changes();

		$this->passTail(TRUE);

		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL,
			'a limited pass applies no received policy: only a full pass may close its record');
		$this->assertFalse(pfb_pending_changes(), 'the limited pass settles the change check mark it read');
	}

	public function testALimitedPassThatCannotRecordItsMarkSaysSo(): void
	{
		pfb_mark_scheduled_pending_changes();
		mkdir(pfb_scheduled_changes_marker() . '.applied');

		$this->passTail(TRUE);

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('Failed to write', $log);
		$this->assertStringNotContainsString('Saved changes stay pending', $log, 'no save is pending: only the failed record is reported');
		$this->assertTrue(pfb_pending_changes(), 'the mark the pass could not record stays pending');
	}

	public function testALimitedPassReportsASaveItLeavesPending(): void
	{
		pfb_mark_pending_changes();

		$this->passTail(TRUE);

		$this->assertStringContainsString('Saved changes stay pending', (string) @file_get_contents($GLOBALS['pfb']['log']));
	}

	public function testAFullPassThatCannotRecordTheSchedulerMarkKeepsTheRecordOpen(): void
	{
		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
		pfb_mark_pending_changes();
		pfb_mark_scheduled_pending_changes();
		mkdir(pfb_scheduled_changes_marker() . '.applied');

		$this->passTail(FALSE);

		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL,
			'a mark the pass could not record keeps the record open');
		$this->assertTrue(pfb_pending_changes());
	}

	public function testFullPassAppliesAReceivedPolicyAndClosesItsRecord(): void
	{
		$this->passTailAfterReceive(FALSE);
		$this->assertFalse(pfb_pending_changes());
		$this->assertSame('applied', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL);
	}

	public function testAFullPassThatCannotRecordTheSaveKeepsItPendingAndTheRecordOpen(): void
	{
		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
		pfb_mark_pending_changes();
		// The "applied" record cannot be written: its path is a directory.
		$applied = pfb_pending_changes_marker() . '.applied';
		$this->assertTrue(mkdir($applied), 'failed to block the applied record');

		$this->passTail(FALSE);

		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertTrue(pfb_pending_changes(), 'the save stays pending when its applied record could not be written');
		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL,
			"the apply record stays open when the settle wrote nothing; log:\n{$log}");
		$this->assertStringContainsString($applied, $log, 'the log names the record that could not be written');
	}

	public function testALimitedPassWhoseReloadIsNotConfirmedLeavesAReceivedPolicyRecordAsItIs(): void
	{
		pfb_sync_apply_record('waiting', 'outside the apply window', $this->dir, TRUE);

		$this->passTail(TRUE, TRUE);

		$this->assertSame('waiting', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL,
			'a limited pass did not try to apply the policy: it records no failure of it');
	}

	public function testAFullPassWhoseReloadIsNotConfirmedRecordsTheFailure(): void
	{
		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);

		$this->passTail(FALSE, TRUE);

		$this->assertSame('failed', pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL);
	}
}
