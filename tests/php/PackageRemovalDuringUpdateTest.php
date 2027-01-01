<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #6747 -- a package removal while an Update runs: the removal ends that Update, and it never tears pfBlockerNG down after the pass
 * that turns it off was skipped. That pass is what takes the script names out of the DNS Resolver's stored settings and the pfB_ aliases
 * and rules out of config.xml, so a teardown without it leaves a Resolver that cannot start.
 */
final class PackageRemovalDuringUpdateTest extends TestCase
{
	/** The status pkg(8) treats as "stop, leave the package installed"; that of pfSense 26.10 deletes the files all the same. */
	private const PKG_ABORT = 3;

	private const CLI = '/usr/local/www/pfblockerng/pfblockerng.php';

	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_removal_update_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/state", 0700, TRUE);
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb']['fstat'], $GLOBALS['pfb_test_lock_events'], $GLOBALS['pfb_test_lock_holders']['config']);
		rmdir_recursive($this->dir);
	}

	/** @return list<string> the worker's command line; its report goes to <dir>/<name>.json */
	private function worker(string $name, array $scenario): array
	{
		return [PHP_BINARY, __DIR__ . '/support/PackageRemovalWorker.php', (string) json_encode($scenario + ['failure' => 'none', 'keep' => 'on',
			'state' => "{$this->dir}/state", 'certificate' => DnsProxyCertificateFixtures::shared()]), "{$this->dir}/{$name}.json"];
	}

	private function report(string $name): array
	{
		return json_decode((string) file_get_contents("{$this->dir}/{$name}.json"), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	private function removal(array $scenario): array
	{
		// 700 s: a removal that waits 300 s for each lock is seen to go on without it
		$process = pfb_test_run_process($this->worker('one', $scenario), 700.0);
		$this->assertFileExists("{$this->dir}/one.json", "the worker reported nothing (exit {$process['exit']}): {$process['stderr']}");
		return ['exit' => $process['exit']] + $this->report('one');
	}

	private function assertStoppedWithNothingTornDown(array $removal, string $reason): void
	{
		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the hook exits with the status for a stopped removal');
		$this->assertContains('pfB_Worker_v4', $removal['aliases'], 'the alias is still in config.xml');
		$this->assertTrue($removal['manifest'], 'the DNSBL manifest is still there');
		$this->assertContains('pfblockerngipsettings', $removal['sections'], 'and the settings');
		$this->assertContains('pfb_dnsbl', $removal['services'], 'what pfSense took before the hook is registered again');
		$notices = implode("\n", $removal['notices']);
		$this->assertStringContainsString($reason, $notices, 'the notice says why');
		$this->assertStringContainsString('if it is no longer listed, install it again first', $notices, 'pfSense 26.10 deletes the files all the same');
		$this->assertStringContainsString('wait until it has ended. Then remove the package again', $notices, 'and what to do');
	}

	public static function locks(): array
	{
		return ['the feed-pass lock' => ['feed'], 'the scheduler dispatcher lock' => ['dispatch']];
	}

	#[DataProvider('locks')]
	public function testARemovalThatCannotTakeALockOfAnUpdateStopsBeforeItTearsAnythingDown(string $lock): void
	{
		$this->assertStoppedWithNothingTornDown($this->removal(['heldLock' => $lock, 'keep' => 'off']), 'another process holds a lock of the pfBlockerNG Update');
	}

	public function testARemovalWhoseDisablePassIsSkippedStopsBeforeItTearsAnythingDown(): void
	{
		$this->assertStoppedWithNothingTornDown($this->removal(['badBackup' => TRUE, 'keep' => 'off']), 'pfBlockerNG could not be turned off');
	}

	/** An Update that was ended in the middle of a GeoIP swap leaves its marker: the disable pass reads no GeoIP list, so it runs. */
	public function testAnUnfinishedGeoipSwapDoesNotSkipTheDisablePassOfARemoval(): void
	{
		$removal = $this->removal(['geoipSwap' => TRUE]);

		$this->assertSame(0, $removal['exit'], 'the removal completes: ' . implode("\n", $removal['notices']));
		$this->assertSame(['mine'], $removal['aliases'], 'the pfB_ alias is gone from config.xml, the user\'s own is kept');
		$this->assertDirectoryDoesNotExist("{$this->dir}/state/cc", 'the marker would stop every pass of a later install');
	}

	/** pfSense 26.10 runs the removal step twice in one `pkg delete`, whatever the first one answers. */
	public function testAStepAfterAStoppedOneCompletesTheRemovalOnceNothingBlocksIt(): void
	{
		$this->assertSame(self::PKG_ABORT, $this->removal(['badBackup' => TRUE])['exit'], 'given: the first step stopped');

		$second = $this->removal([]);

		$this->assertSame(0, $second['exit'], implode("\n", $second['notices']));
		$this->assertSame(['mine'], $second['aliases'], 'the pfB_ alias is gone from config.xml, the user\'s own is kept');
	}

	/** The first of those two steps removed pfBlockerNG's folders with Keep Settings off; the second needs one of them for its lock. */
	public function testAStepAfterACompletedRemovalWithKeepSettingsOffCompletesAndLeavesNoFolder(): void
	{
		$this->assertSame(0, $this->removal(['keep' => 'off'])['exit'], 'given: the first step completed');

		$second = $this->removal(['keep' => 'off', 'foldersGone' => TRUE]);

		$this->assertSame(0, $second['exit'], implode("\n", $second['notices']));
		$this->assertFalse($second['lockFolder'], 'the folder the lock needed is removed again');
	}

	/** An Update that was ended between the stop and the start of Unbound leaves it stopped, and the pass restarts it only for a change. */
	public function testARemovalStartsAnEnabledResolverThatIsNotRunning(): void
	{
		$this->assertSame([TRUE, 0], $this->resolverStarts(['resolver' => 'stopped']), 'started');
	}

	public function testARemovalThatStopsStartsAnEnabledResolverThatIsNotRunning(): void
	{
		$this->assertSame([TRUE, self::PKG_ABORT], $this->resolverStarts(['resolver' => 'stopped', 'heldLock' => 'feed']), 'started');
	}

	public function testARemovalSaysThatTheResolverCouldNotBeStarted(): void
	{
		$this->assertStringContainsString('the DNS Resolver could not be started', implode("\n", $this->removal(['resolver' => 'broken', 'heldLock' => 'feed'])['notices']));
		$this->assertStringContainsString('The DNS Resolver could not be started', $this->removal(['resolver' => 'broken'])['output']);
	}

	public function testARemovalStartsNoResolverThatIsOff(): void
	{
		$this->assertSame([FALSE, 0], $this->resolverStarts(['resolver' => 'off']), 'the user turned it off');
	}

	/** @return array{bool, int} whether the Resolver runs in the end, and the exit status */
	private function resolverStarts(array $scenario): array
	{
		$removal = $this->removal($scenario + ['stored' => 'disabled', 'marker' => '', 'interface' => 'lan']);
		return [in_array('unbound', $removal['running'], TRUE), $removal['exit']];
	}

	/** The hook itself: it ends an Update that would keep the lock. */
	public function testARemovalEndsTheUpdateThatHoldsALock(): void
	{
		$lock = "{$this->dir}/state/pfb_schedule_dispatch.lock";
		$update = pfb_test_start_process([PHP_BINARY, '-r', '$f = fopen($argv[3], "c"); flock($f, LOCK_EX); touch("{$argv[3]}.held"); sleep(600);', '--',
			self::CLI, 'pfb_trigger', $lock]);
		$pid = proc_get_status($update[0])['pid'];
		try {
			for ($i = 0; $i < 200 && !file_exists("{$lock}.held"); $i++) {
				usleep(50000);
			}
			$this->assertFileExists("{$lock}.held", 'given: the Update holds the lock');
			file_put_contents("{$this->dir}/state/fstat", "#!/bin/sh\necho \"root php {$pid} 7 / 5 -rw------- 0 w \$1\"\n");
			chmod("{$this->dir}/state/fstat", 0700);

			$removal = $this->removal(['fstat' => "{$this->dir}/state/fstat"]);

			$this->assertSame(0, $removal['exit'], implode("\n", $removal['notices']));
			$this->assertSame(['mine'], $removal['aliases']);
			$this->assertFalse(proc_get_status($update[0])['running'], 'the Update ended');
		} finally {
			posix_kill($pid, SIGKILL);
			pfb_test_finish_process($update, 10.0);
		}
	}

	/** A pass that is skipped once, here because another save holds pfB-DNS's lock for longer than the pass waits, is tried again. */
	public function testARemovalTriesASkippedDisablePassOnceMore(): void
	{
		$removal = $this->removal(['skipOnce' => TRUE, 'marker' => '', 'interface' => 'lan']);

		$this->assertSame(0, $removal['exit'], implode("\n", $removal['notices']));
		$this->assertSame(['mine'], $removal['aliases']);
	}

	/** The pass must not end early in a removal because GeoIP files that are missing could not be downloaded. */
	public function testARemovalDownloadsNoGeoipFiles(): void
	{
		$removal = $this->removal(['maxmind' => TRUE]);

		$this->assertSame(0, $removal['exit'], implode("\n", $removal['notices']));
		$this->assertSame(['mine'], $removal['aliases'], 'the pass ran to its end');
	}

	public function testOnlyPfBlockerNgsOwnHoldersAndWhatTheyStartedAreThoseOfTheUpdate(): void
	{
		$holders = [100, 200, 300, 400, 999];	// 999 has ended since
		$php = '/usr/local/bin/php ' . self::CLI;
		$table = [
			1   => [0, '/sbin/init'],
			90  => [1, 'sh -c ' . $php . ' pfb_trigger'],
			100 => [90, "{$php} pfb_trigger scope=both"],
			101 => [100, '/bin/sh /usr/local/pkg/pfblockerng/pfblockerng.sh'],
			102 => [101, 'sleep 600'],
			103 => [100, '/usr/local/sbin/unbound -c /var/unbound/unbound.conf'],
			104 => [103, 'unbound helper'],
			200 => [1, 'php-fpm: pool nginx (php-fpm)'],
			201 => [200, 'sleep 5'],
			290 => [1, 'pkg delete'],
			300 => [290, "{$php} a_removal"],
			301 => [300, 'this process'],
			302 => [300, 'sleep 7'],
			400 => [1, 'vi ' . self::CLI],
			500 => [1, "{$php} pfb_trigger"],
		];

		$this->assertSame([100, 101, 102], array_keys(pfb_update_processes($holders, $table, 301)),
			'the Update and its children; not its caller, Unbound, a web server process, an editor, this process and what it runs under, nor one with no lock');
	}

	/** The real thing: an Update's PHP process, and a child that starts more on TERM and goes on. */
	public function testTheRemovalEndsTheUpdateAndAChildThatGoesOnAfterTermWhileNoOtherWritesConfigXml(): void
	{
		$late = '61.' . getmypid();	// of this run only
		$child = "trap 'touch {$this->dir}/term; sleep {$late} & sleep {$late}' TERM; touch {$this->dir}/armed; while true; do sleep 0.2; done";
		$update = pfb_test_start_process([PHP_BINARY, '-r', 'passthru("exec /bin/sh -c " . escapeshellarg($argv[3]));', '--', self::CLI, 'pfb_trigger', $child]);
		$other = pfb_test_start_process(['/bin/sleep', '60']);
		$pid = proc_get_status($update[0])['pid'];
		$otherPid = proc_get_status($other[0])['pid'];
		$before = [];
		try {
			for ($i = 0; $i < 100 && !file_exists("{$this->dir}/armed"); $i++) {
				usleep(50000);
			}
			$before = pfb_update_processes([$pid], pfb_process_table(), getmypid());
			$this->assertGreaterThanOrEqual(2, count($before), 'given: the Update and its child run');
			file_put_contents("{$this->dir}/fstat", "#!/bin/sh\necho \"root php {$pid} 7 / 5 -rw------- 0 w \$1\"\necho \"root sleep {$otherPid} 7 / 5 -rw------- 0 w \$1\"\n");
			chmod("{$this->dir}/fstat", 0700);
			$GLOBALS['pfb']['fstat'] = "{$this->dir}/fstat";
			$GLOBALS['pfb_test_lock_events'] = [];

			$GLOBALS['pfb_test_lock_holders']['config'] = fopen('php://memory', 'r');	// another save
			$this->assertFalse(pfb_removal_update_end(), 'config.xml stays locked: the removal is told');
			$this->assertTrue(proc_get_status($update[0])['running'], 'and the Update, which can be that save, is not ended');
			unset($GLOBALS['pfb_test_lock_holders']['config']);

			$this->assertTrue(pfb_removal_update_end());

			// An ended child of this process stays in the table as a zombie until it is reaped
			$this->assertFalse(proc_get_status($update[0])['running'], 'the Update ended');
			$table = pfb_process_table();
			foreach ($before as $member => $process) {
				$this->assertNotSame($process[1], $table[$member][1] ?? NULL, "pid {$member} ended");
			}
			$this->assertFileExists("{$this->dir}/term", 'TERM came first');
			$this->assertSame([], preg_grep('/^sleep ' . preg_quote($late) . '$/', array_column($table, 1)), 'nor does what it started after TERM run on');
			$this->assertTrue(proc_get_status($other[0])['running'], 'a holder that is not pfBlockerNG\'s is left alone');
			$this->assertSame('config', $GLOBALS['pfb_test_lock_events'][0][1] ?? NULL, 'pfSense\'s own lock for config.xml was asked for');
			$this->assertArrayNotHasKey('config', $GLOBALS['pfb_test_lock_holders'] ?? [], 'and given back');
		} finally {
			// What is left of the Update when an assertion failed: its child never ends by itself
			$table = pfb_process_table();
			foreach ($before + pfb_update_processes([$pid], $table, getmypid()) as $member => $process) {
				if (($table[$member][1] ?? NULL) === $process[1]) {
					posix_kill($member, SIGKILL);
				}
			}
			posix_kill($otherPid, SIGKILL);
			posix_kill($pid, SIGKILL);
			pfb_test_finish_process($other, 10.0);
			pfb_test_finish_process($update, 10.0);
		}
	}
}
