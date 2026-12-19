<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A due Hold row on a limited scheduled pass that had nothing staged but still has its previous download (a staging-folder
 * clear) is rebuilt from that download. Its change check found the missing list and recorded no outcome, so the rebuild
 * completes the occurrence: otherwise the next tick runs the same feed pass again. Its failed-download marker is removed
 * too (a Hold row is never downloaded again), as cron's Hold shortcut does. Any other reloaded row (an enabled row on a
 * pass that reuses every download) was neither checked nor downloaded: its retry stays open, with its marker.
 *
 * The routing and download regions of the DNSBL and IP loops are eval-extracted verbatim from sync_package_pfblockerng(),
 * through the reuse-or-download decision, with the real schedule state file.
 */
final class ScheduledUnstagedReloadOutcomeTest extends TestCase
{
	/** @var array<string, string> loop => region */
	private static array $regions = [];
	private string $dir = '';
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		if ($src === FALSE) {
			throw new RuntimeException('test bootstrap: failed to read pfblockerng_apply.inc');
		}
		$patterns = [
			'dnsbl' => '/(\t+\$txt_exists\t= file_exists\("\{\$pfbfolder\}\/\{\$header\}\.txt"\);\n.*?\/\/ Collect custom list data\.\n.*?unset\(\$custom_list\);\n\t+\}\n)/s',
			'ip'    => '/(\t+\$scheduled_family = .*?\n\t+pfb_logger\(\' completed \.\', 1\);\n\t+\}\n)/s',
		];
		foreach ($patterns as $loop => $pattern) {
			if (!preg_match($pattern, $src, $m)) {
				throw new RuntimeException("test bootstrap: {$loop} reuse region not found");
			}
			self::$regions[$loop] = "foreach ([0] as \$pfb_test_iter) {\n{$m[1]}\n\$reached = TRUE;\n}\n}\n";
		}
	}

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_reload_outcome_' . getmypid() . '_' . uniqid();
		foreach (['folder', 'orig', 'state'] as $sub) {
			mkdir("{$this->dir}/{$sub}", 0755, TRUE);
		}
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['skipfeed'] = 0;
		$GLOBALS['pfb']['schedule_state_dir'] = "{$this->dir}/state";
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		$GLOBALS['pfb']['scheduled_selected_ids'] = ['dnsbl:due' => TRUE, 'ipv4:due_v4' => TRUE];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array{reached: bool, log: string, items: array<string, array<string, mixed>>, fail: bool, id: string} */
	private function pass(string $loop, string $header, string $state, bool $fail, string $url = 'https://203.0.113.10/list.txt', string $reuse = ''): array
	{
		global $pfb, $pfbarr;
		$id = ($loop === 'dnsbl' ? 'dnsbl:' : 'ipv4:') . $header;
		$this->assertTrue(pfb_schedule_state_set_pending(['dnsbl:due' => 1000, 'ipv4:due_v4' => 1000], "{$this->dir}/state"));
		$pfbfolder = "{$this->dir}/folder";
		$pfborig = "{$this->dir}/orig";
		file_put_contents("{$pfborig}/{$header}.orig", $loop === 'dnsbl' ? "example.com\n" : "198.51.100.1\n");
		if ($fail) {
			touch("{$pfbfolder}/{$header}.fail");
		}
		$custom = FALSE;
		$row = ['header' => $header, 'state' => $state, 'format' => 'auto', 'url' => $url];
		$list = ['vtype' => '_v4', 'action' => 'Deny'];
		$pfbarr = ['aaddrnot_in' => '', 'aaddrnot_out' => ''];
		$pfbreuse = $reuse;
		$logtab = '';
		$mode = 'deny';
		$logging_type = '1';
		$filter_top1m = NULL;
		$alias = $loop === 'dnsbl' ? 'DNSBL_Test' : 'pfB_Test_v4';
		$header_esc = escapeshellarg($header);
		$elog = '';
		$srcint = FALSE;
		$pfb_row_script_pre = $pfb_script_pre = FALSE;
		$pfb_row_script_post = $pfb_script_post = FALSE;
		$lists_dnsbl_all = $pfb_py_feeds = $pfb_alias_lists_all = [];
		$alias_cnt = 0;
		$pfb_dl_failed = FALSE;
		$reached = FALSE;
		@unlink($pfb['log']);
		eval(self::$regions[$loop]);
		$state = pfb_schedule_state_read("{$this->dir}/state");
		return [
			'reached' => $reached,
			'log'     => (string) @file_get_contents($pfb['log']),
			'items'   => $state['items'] ?? [],
			'fail'    => file_exists("{$pfbfolder}/{$header}.fail"),
			'id'      => $id,
		];
	}

	/** @return array<string, array{string, string, bool}> */
	public static function dueHoldProvider(): array
	{
		return [
			'DNSBL'                    => ['dnsbl', 'due', FALSE],
			'DNSBL, a failed download' => ['dnsbl', 'due', TRUE],
			'IPv4'                     => ['ip', 'due_v4', FALSE],
			'IPv4, a failed download'  => ['ip', 'due_v4', TRUE],
		];
	}

	#[DataProvider('dueHoldProvider')]
	public function testADueUnstagedHoldRowRebuiltFromItsDownloadCompletesItsOccurrence(string $loop, string $header, bool $fail): void
	{
		$result = $this->pass($loop, $header, 'Hold', $fail);

		$this->assertTrue($result['reached']);
		$this->assertStringContainsString("[ {$header} ] Reload", $result['log']);
		$this->assertArrayNotHasKey('pending_occurrence', $result['items'][$result['id']], 'the occurrence completes');
		$this->assertSame('success', $result['items'][$result['id']]['completion_outcome'] ?? NULL);
		$this->assertFalse($result['fail'], 'a Hold row is never downloaded again: its failed-download marker goes');
	}

	/** @return array<string, array{string, string}> */
	public static function notDueProvider(): array
	{
		return ['DNSBL' => ['dnsbl', 'later'], 'IPv4' => ['ip', 'later_v4']];
	}

	#[DataProvider('notDueProvider')]
	public function testANotDueUnstagedRowRebuiltFromItsDownloadRecordsNothing(string $loop, string $header): void
	{
		$result = $this->pass($loop, $header, 'Enabled', TRUE);

		$this->assertStringContainsString("[ {$header} ] Reload", $result['log']);
		$this->assertArrayNotHasKey($result['id'], $result['items'], 'no occurrence of its own: nothing to record');
		$this->assertTrue($result['fail'], 'an enabled row keeps its failed-download marker for its next download');
	}

	#[DataProvider('dueHoldProvider')]
	public function testAFullPassRecordsNoOutcomeForTheRebuild(string $loop, string $header, bool $fail): void
	{
		$GLOBALS['pfb']['scheduled_runtime_cron'] = FALSE;
		$result = $this->pass($loop, $header, 'Hold', $fail);

		$this->assertStringContainsString("[ {$header} ] Reload", $result['log']);
		$this->assertArrayHasKey('pending_occurrence', $result['items'][$result['id']], 'a full pass leaves the occurrence to the scheduler');
		$this->assertFalse($result['fail']);
	}

	/** An Emerging Threats rebuild whose leftover download cannot be unpacked failed: its occurrence stays open. */
	public function testAFailedRebuildLeavesTheOccurrenceOpen(): void
	{
		file_put_contents("{$this->dir}/orig/due_v4.raw", 'not a gzip stream');

		$result = $this->pass('ip', 'due_v4', 'Hold', FALSE, 'https://203.0.113.10/iprepdata.txt');

		$this->assertStringContainsString('ET reuse staging failed', $result['log']);
		$this->assertArrayHasKey('pending_occurrence', $result['items'][$result['id']], 'a failed rebuild completes nothing');
	}

	/** @return array<string, array{string, string}> */
	public static function dueEnabledProvider(): array
	{
		return ['DNSBL' => ['dnsbl', 'due'], 'IPv4' => ['ip', 'due_v4']];
	}

	/**
	 * A due enabled row reloaded because the pass reuses every download (a DNSBL list removal, a one-shot reuse) was
	 * neither checked nor downloaded: its retry stays open, with its failed-download marker.
	 */
	#[DataProvider('dueEnabledProvider')]
	public function testADueEnabledRowReloadedByAReusePassKeepsItsRetry(string $loop, string $header): void
	{
		$result = $this->pass($loop, $header, 'Enabled', TRUE, 'https://203.0.113.10/list.txt', 'on');

		$this->assertStringContainsString("[ {$header} ] Reload", $result['log']);
		$this->assertArrayHasKey('pending_occurrence', $result['items'][$result['id']], 'the retry stays open');
		$this->assertTrue($result['fail'], 'and so does its failed-download marker');
	}

	#[DataProvider('notDueProvider')]
	public function testANotDueHoldRowRebuiltFromItsDownloadRecordsNothing(string $loop, string $header): void
	{
		$result = $this->pass($loop, $header, 'Hold', FALSE);

		$this->assertStringContainsString("[ {$header} ] Reload", $result['log']);
		$this->assertArrayNotHasKey($result['id'], $result['items'], 'no occurrence of its own: nothing to record');
	}
}
