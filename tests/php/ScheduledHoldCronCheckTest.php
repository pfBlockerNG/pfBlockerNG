<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The scheduled change check and a Hold row ("download once, never again").
 *
 * On a scheduled tick, a Hold row with neither a staged list nor a previous download (a RAM-disk boot wipes both) is not
 * checked for an update: the limited pass would not fetch it (it waits for a full pass), so the check must not start a
 * feed pass for it, and its occurrence completes as a Hold row's always does. Without that, the occurrence stays pending
 * and every tick runs the same feed pass again. A Hold row with its previous download is still checked, so the pass
 * rebuilds it from that download; a full (non-scheduled) pass still checks it, so it is downloaded.
 *
 * The row region of pfblockerng_sync_cron() (Hold bypass through the update checks) is eval-extracted verbatim; the
 * change check is a stub that finds an update, as a missing list makes pfb_update_check() do.
 */
final class ScheduledHoldCronCheckTest extends TestCase
{
	private static string $region = '';
	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_cron.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_cron.inc');
		}
		if (!preg_match("/(\\t+\\/\\/ Bypass update if state is defined as 'Hold'.*?\\n\\t+if \\(\\\$force_all\\) \\{.*?\\n\\t+\\}\\n)/s", $src, $m)) {
			throw new RuntimeException('test bootstrap: cron Hold/update-check region not found');
		}
		self::$region = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n}\n";
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_hold_cron_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig', 'state'] as $sub) {
			mkdir("{$this->dir}/{$sub}", 0755, TRUE);
		}
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['update_cron'] = FALSE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/**
	 * @param array{state?: string, txt?: bool, orig?: bool, fail?: bool, scheduled?: bool, due?: bool} $o
	 * @return array{checked: int, pending: bool, log: string}
	 */
	private function tick(array $o): array
	{
		global $pfb;
		$o += ['state' => 'Hold', 'txt' => FALSE, 'orig' => FALSE, 'fail' => FALSE, 'scheduled' => TRUE, 'due' => TRUE];
		$header = 'held_v4';
		$feed_id = 'ipv4:held_v4';
		$pfbfolder = "{$this->dir}/folder";
		$pfborig = "{$this->dir}/orig";
		$state_dir = "{$this->dir}/state";
		if ($o['txt']) {
			file_put_contents("{$pfbfolder}/{$header}.txt", "198.51.100.1\n");
		}
		if ($o['orig']) {
			file_put_contents("{$pfborig}/{$header}.orig", "198.51.100.1\n");
		}
		if ($o['fail']) {
			touch("{$pfbfolder}/{$header}.fail");
		}
		$this->assertTrue(pfb_schedule_state_set_pending([$feed_id => 1000], $state_dir));
		$scheduled_runtime = $o['scheduled'];
		$force_all = !$o['scheduled'];
		$pending_ids = $o['due'] ? [$feed_id => TRUE] : [];
		$row = ['header' => 'held', 'state' => $o['state'], 'url' => 'https://203.0.113.10/list.txt', 'format' => 'auto'];
		$vtype = '_v4';
		$srcint = FALSE;
		$checked = 0;
		$check = static function () use (&$checked): void {
			global $pfb;
			$checked++;
			$pfb['update_cron'] = TRUE;
		};
		@unlink($pfb['log']);
		eval(self::$region);
		$state = pfb_schedule_state_read($state_dir);
		return [
			'checked' => $checked,
			'pending' => array_key_exists('pending_occurrence', $state['items'][$feed_id] ?? []),
			'log'     => (string) @file_get_contents($pfb['log']),
		];
	}

	/** @return array<string, array{array<string, bool>}> */
	public static function nothingOnDiskProvider(): array
	{
		return ['no marker' => [[]], 'a failed download' => [['fail' => TRUE]]];
	}

	/** @param array<string, bool> $o */
	#[DataProvider('nothingOnDiskProvider')]
	public function testAScheduledHoldRowWithNothingOnDiskIsNotCheckedAndCompletesItsOccurrence(array $o): void
	{
		$result = $this->tick($o);

		$this->assertSame(0, $result['checked'], 'no change check for a row the limited pass will not fetch');
		$this->assertFalse($GLOBALS['pfb']['update_cron'], 'the row starts no feed pass');
		$this->assertFalse($result['pending'], 'the occurrence completes, so the next tick does not run it again');
		$this->assertFileDoesNotExist("{$this->dir}/folder/held_v4.fail");
		$this->assertStringContainsString('[ held_v4 ] Hold, no previous download: waits for a full pass.', $result['log']);
	}

	public function testAScheduledHoldRowWithItsPreviousDownloadIsStillChecked(): void
	{
		$this->assertSame(1, $this->tick(['orig' => TRUE])['checked'], 'the pass rebuilds it from its previous download');
	}

	public function testAStagedHoldRowCompletesItsOccurrenceUnchecked(): void
	{
		$result = $this->tick(['txt' => TRUE, 'orig' => TRUE]);

		$this->assertSame(0, $result['checked']);
		$this->assertFalse($result['pending']);
		$this->assertStringNotContainsString('waits for a full pass', $result['log'], 'a staged Hold row is not waiting');
	}

	public function testAFullPassStillChecksAHoldRowWithNothingOnDisk(): void
	{
		$this->assertSame(1, $this->tick(['scheduled' => FALSE])['checked'], 'a full pass downloads it');
	}

	public function testAnEnabledRowWithNothingOnDiskIsStillChecked(): void
	{
		$this->assertSame(1, $this->tick(['state' => 'Enabled'])['checked']);
	}

	public function testAHoldRowThatIsNotDueLogsNoWaitLineOnEveryTick(): void
	{
		$result = $this->tick(['due' => FALSE]);

		$this->assertSame(0, $result['checked']);
		$this->assertStringNotContainsString('waits for a full pass', $result['log'], 'only a row this tick would have checked says why it is not');
		$this->assertStringContainsString('waits for a full pass', $this->tick(['due' => FALSE, 'fail' => TRUE])['log'],
			'a failed download this tick would retry says it waits');
	}
}
