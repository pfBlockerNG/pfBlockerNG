<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * A scheduled pass rebuilds only the due feeds and reuses every other row as staged, so it must not
 * settle a saved change it never applied: the "changes pending" banner and the next tick's full pass
 * depend on that mark. A full pass still settles whatever it saw.
 *
 * The scheduled change check is the real closure from pfblockerng_sync_cron(), eval-extracted
 * verbatim (house precedent: DnsblFeedLineRoutingTest); the settle is the pass tail's own call.
 */
final class ScheduledPassPendingScopeTest extends TestCase
{
	private static string $checkRegion;

	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_cron.inc');
		}
		if (!preg_match('/(\t\$check = static function \(.*?\n\t\};\n)/s', $src, $m)) {
			throw new RuntimeException('test bootstrap: scheduled change-check closure not found');
		}
		self::$checkRegion = $m[1];
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_scope_' . getmypid() . '_' . uniqid();
		mkdir("{$this->dir}/folder", 0755, TRUE);
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
		// A change applied by an earlier pass: nothing is pending when each scenario starts.
		pfb_mark_pending_changes();
		pfb_settle_pending_changes(pfb_pending_changes_token());
		$this->assertFalse(pfb_pending_changes(), 'precondition: nothing pending');
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** Runs the scheduled change check on one due feed whose source reports an update. */
	private function changeCheckFindsAnUpdate(): void
	{
		$scheduled_runtime = TRUE;
		$state_dir = $this->dir;
		$check = NULL;
		eval(self::$checkRegion);
		$check('dnsbl:due', 'due', 'example.com', "{$this->dir}/folder", $this->dir, FALSE, 'whois', '_v4', FALSE);
		$this->assertTrue(pfb_pending_changes(), 'the change check marks the update pending');
	}

	/** The pass tail: settle the GUI and scheduler marks the pass saw at its start. */
	private function passSettles(bool $limited): void
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = $limited;
		pfb_settle_pending_changes(pfb_pending_changes_token(), pfb_scheduled_changes_token());
	}

	public function testLimitedPassSettlesTheUpdateItsOwnChangeCheckFound(): void
	{
		$this->changeCheckFindsAnUpdate();
		$this->passSettles(TRUE);
		$this->assertFalse(pfb_pending_changes(), 'the due feed was rebuilt, so its update is applied');
	}

	public function testLimitedPassKeepsASaveMadeDuringTheChangeCheck(): void
	{
		// Given the change check has marked an update, when an admin saves a Custom_List before the
		// pass reads the mark, then the limited pass (which reuses the staged Custom_List) leaves it pending.
		$this->changeCheckFindsAnUpdate();
		pfb_mark_pending_changes();
		$this->passSettles(TRUE);
		$this->assertTrue(pfb_pending_changes(), 'a save the limited pass never rebuilt must stay pending');
	}

	public function testChangeCheckDoesNotHideASaveAlreadyPending(): void
	{
		// Given an admin save is pending when the change check finds an update, the limited pass
		// must not settle it under the change check's own mark.
		pfb_mark_pending_changes();
		$this->assertTrue(pfb_pending_changes(), 'precondition: the save is pending');
		$this->changeCheckFindsAnUpdate();
		$this->passSettles(TRUE);
		$this->assertTrue(pfb_pending_changes(), 'a save pending before the change check must survive the limited pass');
	}

	public function testLimitedPassWithNothingPendingLeavesNothingPending(): void
	{
		$this->passSettles(TRUE);
		$this->assertFalse(pfb_pending_changes());
	}

	public function testFullPassSettlesAnAdminSave(): void
	{
		pfb_mark_pending_changes();
		$this->assertTrue(pfb_pending_changes(), 'precondition: the save is pending');
		$this->passSettles(FALSE);
		$this->assertFalse(pfb_pending_changes(), 'a full pass rebuilds every row, so it applies the save');
	}
}
