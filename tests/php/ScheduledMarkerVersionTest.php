<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The change check's own pending marker ('<marker>.scheduled') follows the same rules as the GUI marker:
 * - an empty marker (touched, or left by a write that failed after truncating it) is pending, and the pass
 *   versions it before applying it, so the pass can settle it;
 * - a marker the pass cannot version is never reported settled (that would close the HA record while the
 *   change stays pending and every tick runs the pass again);
 * - Clear removes it and its record;
 * - the pass reads it at its start.
 */
final class ScheduledMarkerVersionTest extends TestCase
{
	private string $dir = '';
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_sched_marker_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
	}

	protected function tearDown(): void
	{
		@chmod(pfb_scheduled_changes_marker(), 0644);
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	public function testAnEmptyMarkerIsVersionedAndSettled(): void
	{
		touch(pfb_scheduled_changes_marker());
		$this->assertTrue(pfb_pending_changes(), 'precondition: an empty marker is pending');

		$seen = pfb_scheduled_changes_token();

		$this->assertNotSame('', $seen, 'the pass versions an empty marker before applying it');
		$this->assertSame($seen, (string) file_get_contents(pfb_scheduled_changes_marker()));
		$this->assertTrue(pfb_settle_pending_changes(NULL, $seen));
		$this->assertFalse(pfb_pending_changes(), 'the versioned mark is settled');
	}

	public function testAMarkerThatCannotBeWrittenIsNotVersioned(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes through mode 0444');
		}
		touch(pfb_scheduled_changes_marker());
		chmod(pfb_scheduled_changes_marker(), 0444);

		$this->assertSame('', pfb_scheduled_changes_token(), 'a marker the pass cannot write is not versioned');
	}

	public function testAMarkerThatCannotBeVersionedIsNotSettled(): void
	{
		touch(pfb_scheduled_changes_marker());

		$this->assertFalse(pfb_settle_pending_changes(NULL, ''), 'an unversioned mark cannot be recorded as applied');
		$this->assertTrue(pfb_pending_changes());
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('Failed to version ' . pfb_scheduled_changes_marker(), $log, 'the log names the marker that stays pending');
	}

	public function testAPassThatSawNoMarkWritesNoRecord(): void
	{
		$this->assertTrue(pfb_settle_pending_changes(NULL, NULL), 'nothing was pending: nothing to settle');
		foreach ([pfb_pending_changes_marker(), pfb_scheduled_changes_marker()] as $marker) {
			$this->assertFileDoesNotExist("{$marker}.applied", 'a routine pass with nothing pending leaves storage alone');
		}
	}

	public function testALimitedPassThatCannotRecordItsMarkReportsIt(): void
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		pfb_mark_scheduled_pending_changes();
		mkdir(pfb_scheduled_changes_marker() . '.applied');

		$this->assertFalse(pfb_settle_pending_changes(pfb_pending_changes_token(), pfb_scheduled_changes_token()),
			'a mark the limited pass could not record is not reported settled');
	}

	public function testClearRemovesBothMarkersAndTheirRecords(): void
	{
		pfb_mark_pending_changes();
		pfb_mark_scheduled_pending_changes();
		$this->assertTrue(pfb_settle_pending_changes(pfb_pending_changes_token(), pfb_scheduled_changes_token()));
		pfb_mark_scheduled_pending_changes();

		pfb_clear_pending_changes();

		foreach ([pfb_pending_changes_marker(), pfb_scheduled_changes_marker()] as $marker) {
			$this->assertFileDoesNotExist($marker);
			$this->assertFileDoesNotExist("{$marker}.applied");
		}
		$this->assertFalse(pfb_pending_changes());
	}

	public function testThePassReadsTheChangeCheckMarkAtItsStart(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(1, preg_match('/\n\t\$pfb_scheduled_seen = (.+?);/', $src, $m), 'the pass start reads the change check mark');
		pfb_mark_scheduled_pending_changes();

		$this->assertSame((string) file_get_contents(pfb_scheduled_changes_marker()), eval("return {$m[1]};"));
	}
}
