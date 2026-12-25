<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The due ledger's pending flag (ADR-43): an apply that waits for Core's next quarter hour.
 */
final class DueLedgerPendingTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_due_pending_test_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	/**
	 * is_pending returns FALSE when no entry exists (nothing deferred yet).
	 *
	 * Scenario:
	 *   Background: ledger absent.
	 *     Given no ledger file exists for 'cron'.
	 *     When pfb_due_ledger_is_pending('cron', $dir).
	 *     Then FALSE (no pending flag).
	 */
	public function testIsPendingFalseWhenAbsent(): void
	{
		$result = pfb_due_ledger_is_pending('cron', $this->dir);

		$this->assertFalse($result,
			'is_pending must return FALSE when no ledger entry exists'
		);
	}

	/**
	 * set_pending writes pending_apply=TRUE; is_pending returns TRUE.
	 *
	 * Scenario:
	 *   Background: a change that waits for an apply.
	 *     Given no prior ledger entry for 'cron'.
	 *     When pfb_due_ledger_set_pending('cron', $dir) is called (deferred).
	 *     Then pfb_due_ledger_is_pending('cron', $dir) returns TRUE.
	 */
	public function testSetPendingMakesIsPendingTrue(): void
	{
		// Before: not pending.
		$before = pfb_due_ledger_is_pending('cron', $this->dir);
		$this->assertFalse($before, 'before set_pending: is_pending must be FALSE');

		// When: defer the job.
		pfb_due_ledger_set_pending('cron', $this->dir);

		// Then: pending is set.
		$after = pfb_due_ledger_is_pending('cron', $this->dir);
		$this->assertTrue($after,
			'after set_pending: is_pending must be TRUE;\n'
			. '  ledger=' . (file_exists($this->dir . '/pfb_due_ledger.json')
				? file_get_contents($this->dir . '/pfb_due_ledger.json')
				: '<absent>')
		);
	}
}
