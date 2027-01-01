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
	/** The status pkg(8) treats as "stop, leave the package installed". */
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
		return [PHP_BINARY, __DIR__ . '/support/PackageRemovalWorker.php', (string) json_encode(['failure' => 'none', 'keep' => 'on',
			'state' => "{$this->dir}/state", 'certificate' => DnsProxyCertificateFixtures::shared()] + $scenario), "{$this->dir}/{$name}.json"];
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
		$this->assertSame(self::PKG_ABORT, $removal['exit'], 'the hook exits with the one status that makes pkg abandon the removal');
		$this->assertContains('pfB_Worker_v4', $removal['aliases'], 'the alias is still in config.xml');
		$this->assertTrue($removal['manifest'], 'the DNSBL manifest is still there');
		$this->assertContains('pfblockerngipsettings', $removal['sections'], 'and the settings');
		$this->assertContains('pfb_dnsbl', $removal['services'], 'what pfSense took before the hook is registered again');
		$notices = implode("\n", $removal['notices']);
		$this->assertStringContainsString($reason, $notices, 'the notice says why');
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
	}

	/** pfSense 26.10 runs the removal step twice in one `pkg delete`; the lock can be free by the second. */
	public function testTheSecondStepOfAStoppedRemovalStaysStoppedAndALaterRemovalCompletes(): void
	{
		symlink('/bin/sh', "{$this->dir}/pkg");
		$step = static fn(array $command): string => implode(' ', array_map('escapeshellarg', $command));
		$first = $step($this->worker('first', ['badBackup' => TRUE]));
		$second = $step($this->worker('second', []));
		$later = $step($this->worker('later', []));

		pfb_test_run_process(["{$this->dir}/pkg", '-c', "{$first}; echo \$? > {$this->dir}/first.rc; {$second}; echo \$? > {$this->dir}/second.rc"], 700.0);
		$rc = fn(string $name): string => trim((string) file_get_contents("{$this->dir}/{$name}.rc"));
		$this->assertSame('3', $rc('first'), 'given: the first step stopped');
		$this->assertSame('3', $rc('second'), 'the second step of the same pkg stays stopped, though nothing blocks it any more');
		$this->assertContains('pfB_Worker_v4', $this->report('second')['aliases']);
		$this->assertContains('pfb_dnsbl', $this->report('second')['services'], 'what pfSense took again before the second step is registered again');

		pfb_test_run_process(["{$this->dir}/pkg", '-c', "{$later}; echo \$? > {$this->dir}/later.rc"], 700.0);
		$this->assertSame('0', $rc('later'), 'the user removes the package again, and it completes');
		$this->assertSame(['mine'], $this->report('later')['aliases']);
	}

	public function testOnlyPfBlockerNgsOwnHoldersAndWhatTheyStartedAreThoseOfTheUpdate(): void
	{
		$lock = '/var/db/pfblockerng/pfb_feed_pass.lock';
		$open = [
			'USER     CMD          PID   FD MOUNT      INUM MODE         SZ|DV R/W NAME',
			"root     php          100    7 /          5 -rw-------       0  w  {$lock}",
			"root     php          100    8 /          6 -rw-------       0  w  /usr/local/etc/pfb_schedule_dispatch.lock",
			"root     php-fpm      200    9 /          5 -rw-------       0  w  {$lock}",
			"root     php          300    7 /          5 -rw-------       0  w  {$lock}",
			"root     vi           400    7 /          5 -rw-------       0  w  {$lock}",
			"root     php          999    7 /          5 -rw-------       0  w  {$lock}",
		];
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

		$this->assertSame([100, 101, 102], array_keys(pfb_update_processes($open, $table, 301)),
			'the Update and its children; not its caller, Unbound, a web server process, an editor, this process and what it runs under, nor one with no lock');
	}

	/** The real thing: an Update's PHP process, and a child that ignores TERM. */
	public function testTheRemovalEndsTheUpdateAndAChildThatIgnoresTermWhileNoOtherWritesConfigXml(): void
	{
		$child = "trap '' TERM; echo \$\$; while :; do sleep 0.2; done";
		$update = pfb_test_start_process([PHP_BINARY, '-r', 'passthru("exec /bin/sh -c " . escapeshellarg($argv[3]));', '--', self::CLI, 'pfb_trigger', $child]);
		$other = pfb_test_start_process(['/bin/sleep', '60']);
		$pid = proc_get_status($update[0])['pid'];
		$otherPid = proc_get_status($other[0])['pid'];
		try {
			for ($i = 0; $i < 100 && count(pfb_update_processes(["root php {$pid} 7 /"], pfb_process_table(), getmypid())) < 2; $i++) {
				usleep(50000);
			}
			$before = pfb_update_processes(["root php {$pid} 7 /"], pfb_process_table(), getmypid());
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
			$this->assertTrue(proc_get_status($other[0])['running'], 'a holder that is not pfBlockerNG\'s is left alone');
			$this->assertSame('config', $GLOBALS['pfb_test_lock_events'][0][1] ?? NULL, 'pfSense\'s own lock for config.xml was asked for');
			$this->assertArrayNotHasKey('config', $GLOBALS['pfb_test_lock_holders'] ?? [], 'and given back');
		} finally {
			posix_kill($otherPid, SIGKILL);
			posix_kill($pid, SIGKILL);
			pfb_test_finish_process($other, 10.0);
			pfb_test_finish_process($update, 10.0);
		}
	}
}
