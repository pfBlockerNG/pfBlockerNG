<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The ADR-61 tick retry re-publishes the reload sentinel only when the zero-downtime
 * swap's RAM gate (pfb_unbound_py_swap_fits_ram(), the hw.usermem gate) says the build fits. A
 * decline leaves the sentinel alone, so the watcher never builds a set PHP declined, and is
 * logged once per published generation, not on every 900-second tick.
 */
#[CoversFunction('pfb_dnsbl_apply_retry')]
#[CoversFunction('pfb_dnsbl_apply_ledger_update')]
final class DnsblApplyRetryRamGateTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const HEADROOM = 64 * 1024 * 1024;
	private const KEYS = ['dbdir', 'dnsbldir', 'log', 'errlog', 'dnsbl_python_unmount', 'unbound_py_count',
		'unbound_py_regex_count', 'unbound_py_resident_count', 'unbound_py_sources', 'unbound_py_conf'];

	private string $dir;
	/** @var array<string, array{0: bool, 1: mixed}> */
	private array $savedPfb = [];
	/** @var array{0: bool, 1: mixed} */
	private array $savedUsermem = [FALSE, NULL];
	private mixed $savedConfig = NULL;
	private mixed $savedRunning = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_apply_retry_ram_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		foreach (self::KEYS as $key) {
			$this->savedPfb[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$this->savedUsermem = [
			array_key_exists('hw.usermem', $GLOBALS['pfb_test_sysctl'] ?? []),
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] ?? NULL,
		];
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedRunning = $GLOBALS['pfb_test_process_running'] ?? NULL;

		foreach (['dbdir', 'dnsbldir'] as $key) {
			$GLOBALS['pfb'][$key] = $this->dir;
		}
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);
		$GLOBALS['pfb']['unbound_py_count'] = "{$this->dir}/pfb_py_count";
		$GLOBALS['pfb']['unbound_py_regex_count'] = "{$this->dir}/pfb_py_regex_count";
		$GLOBALS['pfb']['unbound_py_resident_count'] = "{$this->dir}/pfb_py_resident_count";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['unbound_py_conf'] = "{$this->dir}/pfb_unbound.ini";

		// A live python-mode watcher whose applied generation (3) lags the sentinel (5).
		$GLOBALS['config'] = ['unbound' => ['python' => 'on', 'python_script' => 'pfb_unbound']];
		$GLOBALS['pfb_test_process_running'] = ['unbound' => TRUE];
		file_put_contents("{$this->dir}/unbound.conf", "python-script: \"/var/unbound/pfb_unbound.py\"\n");
		file_put_contents("{$this->dir}/pfb_py_reload", "5\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "3\n");

		// The published lists: 1000 live entries and a 1000-row new list, 2000 entries in all.
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1000\n");
		$rows = '';
		for ($i = 0; $i < 1000; $i++) {
			$rows .= "n{$i}.example.com\n";
		}
		file_put_contents("{$this->dir}/a.txt", $rows);
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode(['version' => 1, 'config' => (object) [],
			'feeds' => [['raw' => 'a.txt', 'feed' => 'F', 'group' => 'G', 'log_flag' => '1']]]));
	}

	protected function tearDown(): void
	{
		foreach ($this->savedPfb as $key => [$existed, $value]) {
			if ($existed) {
				$GLOBALS['pfb'][$key] = $value;
			} else {
				unset($GLOBALS['pfb'][$key]);
			}
		}
		[$existed, $value] = $this->savedUsermem;
		if ($existed) {
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] = $value;
		} else {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb_test_process_running'] = $this->savedRunning;
		rmdir_recursive($this->dir);
	}

	private function ramFor(int $entries): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
	}

	private function sentinel(): int
	{
		return (int) trim((string) file_get_contents("{$this->dir}/pfb_py_reload"));
	}

	private function declineLines(): int
	{
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		return substr_count($log, 'RAM gate');
	}

	public function testTheRetryRepublishesWhenTheBuildFits(): void
	{
		$this->ramFor(2000);
		pfb_dnsbl_apply_retry();
		$this->assertSame(6, $this->sentinel(), 'the gate fits, so the retry re-publishes the sentinel');
		$this->assertSame(0, $this->declineLines(), 'and logs no decline');
	}

	/** @return array<string,array{string,string}> the package's number, the module's */
	public static function tooHighNumbers(): array
	{
		return ["the package's" => ['5000000000000', '1'], "the module's" => ['1', '5000000000000'], 'both' => ['5000000000000', '5000000000000']];
	}

	/** Only a restart starts the count again. The retry restarts nothing, so the lists still wait after it. */
	#[\PHPUnit\Framework\Attributes\DataProvider('tooHighNumbers')]
	public function testTheRetryChangesNothingWhenANumberIsTooHigh(string $package, string $module): void
	{
		file_put_contents("{$this->dir}/pfb_py_reload", "{$package}\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "{$module}\n");
		pfb_dnsbl_apply_ledger_update();
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'), 'before: the apply is open');
		$this->ramFor(2000);

		pfb_dnsbl_apply_retry();
		pfb_dnsbl_apply_retry();

		$this->assertSame("{$package}\n", file_get_contents("{$this->dir}/pfb_py_reload"));
		$this->assertSame("{$module}\n", file_get_contents("{$this->dir}/pfb_py_reload.applied"));
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));
	}

	public function testTheRetryLeavesTheSentinelAloneWhenTheBuildDoesNotFit(): void
	{
		$this->ramFor(1999);
		pfb_dnsbl_apply_retry();
		$this->assertSame(5, $this->sentinel(), 'the hw.usermem gate declines, so the watcher is not asked to build');
		$this->assertSame(1, $this->declineLines(), 'the decline is logged');
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'), 'the apply stays open for a later retry');
	}

	public function testARepeatedDeclineOfTheSameListsIsLoggedOnce(): void
	{
		$this->ramFor(1999);
		pfb_dnsbl_apply_retry();
		pfb_dnsbl_apply_retry();
		pfb_dnsbl_apply_retry();
		$this->assertSame(5, $this->sentinel(), 'no tick re-publishes');
		$this->assertSame(1, $this->declineLines(), 'one log line for the same published generation, not one per tick');

		// A new publish (generation 7) that still does not fit is a new decline, logged once more.
		file_put_contents("{$this->dir}/pfb_py_reload", "7\n");
		pfb_dnsbl_apply_retry();
		pfb_dnsbl_apply_retry();
		$this->assertSame(7, $this->sentinel());
		$this->assertSame(2, $this->declineLines(), 'the next published generation gets its own line');
	}

	/** @return list<string> every decline record the retry left, in the module's directory or beside the ledger */
	private function declineRecords(string $db): array
	{
		return array_merge(glob("{$this->dir}/*ramdecline*") ?: [], glob("{$db}/*ramdecline*") ?: []);
	}

	public function testADeclineWritesNothingIntoTheModuleDirectory(): void
	{
		// The module directory is archived by its pfb_py_* names and watched by the module: a
		// decline record kept there would be saved for the next boot and wake the watcher.
		$db = "{$this->dir}/db";
		mkdir($db);
		$GLOBALS['pfb']['dbdir'] = $db;
		$GLOBALS['pfb']['log'] = "{$db}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$db}/error.log";
		$before = glob("{$this->dir}/*") ?: [];
		$this->ramFor(1999);
		pfb_dnsbl_apply_retry();
		pfb_dnsbl_apply_retry();
		$this->assertSame(1, $this->declineLines(), 'the decline is logged once');
		$this->assertSame($before, glob("{$this->dir}/*") ?: [], 'the module directory is as it was');
	}

	public function testNoDeclineRecordOutlivesTheDecline(): void
	{
		$db = "{$this->dir}/db";
		mkdir($db);
		$GLOBALS['pfb']['dbdir'] = $db;
		$this->ramFor(1999);
		pfb_dnsbl_apply_retry();
		$this->assertNotSame([], $this->declineRecords($db), 'before-state: the decline is recorded');

		// The lists fit again: the retry re-publishes, and the record goes.
		$this->ramFor(2000);
		pfb_dnsbl_apply_retry();
		$this->assertSame([], $this->declineRecords($db), 'a re-publish ends the decline');

		// Declined again, then the watcher converges on its own: the record goes with the apply entry.
		$this->ramFor(1999);
		file_put_contents("{$this->dir}/pfb_py_reload", "8\n");
		pfb_dnsbl_apply_retry();
		$this->assertNotSame([], $this->declineRecords($db), 'before-state: declined again');
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "8\n");
		pfb_dnsbl_apply_ledger_update();
		$this->assertSame([], $this->declineRecords($db), 'convergence ends the decline');
	}

	public function testADeclineOnListsThatCannotBeMeasuredSaysSo(): void
	{
		// No emitted live count: the gate cannot measure the live set and declines.
		unlink($GLOBALS['pfb']['unbound_py_count']);
		$this->ramFor(1000000);
		pfb_dnsbl_apply_retry();
		$this->assertSame(5, $this->sentinel(), 'the gate declines');
		$this->assertStringContainsString('do not fit beside the live set or could not be measured',
			(string) file_get_contents($GLOBALS['pfb']['log']), 'the log names both causes of a decline');
	}

	public function testTheRetryRepublishesOnceTheBuildFitsAgain(): void
	{
		$this->ramFor(1999);
		pfb_dnsbl_apply_retry();
		$this->assertSame(5, $this->sentinel(), 'declined first');
		$this->ramFor(2000);
		pfb_dnsbl_apply_retry();
		$this->assertSame(6, $this->sentinel(), 'then re-published when it fits');
	}
}
