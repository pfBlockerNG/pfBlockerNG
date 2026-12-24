<?php

declare(strict_types=1);

require_once __DIR__ . '/support/AwaitsKilledProcess.php';

use PHPUnit\Framework\TestCase;

/**
 * A killed process stays visible until its parent reaps it. A running process
 * stays visible, and a process that is already reaped is gone at once.
 */
final class AwaitsKilledProcessTest extends TestCase
{
	use AwaitsKilledProcess;

	private const QUIET_STDIO = [
		0 => ['file', '/dev/null', 'r'],
		1 => ['file', '/dev/null', 'w'],
		2 => ['file', '/dev/null', 'w'],
	];

	/** Scenario: a killed child stays until its parent reaps it. */
	public function testAKilledProcessNotYetReapedIsAwaitedUntilItsParentReapsIt(): void
	{
		$pipes = [];
		$script = <<<'PHP'
			$childPipes = [];
			$child = proc_open(
				['sleep', '300'],
				[0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
				$childPipes,
			);
			if (!is_resource($child)) {
				exit(1);
			}
			// The pid is read before the signal. A later status call would reap the child.
			$pid = (int) proc_get_status($child)['pid'];
			if ($pid > 0) {
				posix_kill($pid, 9);
			}
			stream_get_contents($childPipes[1]);
			fwrite(STDOUT, $pid . "\n");
			fflush(STDOUT);
			fgets(STDIN);
			proc_close($child);
			PHP;
		$parent = proc_open(
			[PHP_BINARY, '-r', $script],
			[0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
			$pipes,
		);
		$this->assertIsResource($parent);
		try {
			$line = fgets($pipes[1]);
			$pid = is_string($line) ? (int) $line : 0;
			$this->assertGreaterThan(0, $pid);
			$this->assertTrue(posix_kill($pid, 0));
			$calls = 0;
			$gone = $this->processIsGoneWithin($pid, onWait: static function () use (&$calls, $pipes): void {
				$calls++;
				if ($calls === 1) {
					fwrite($pipes[0], "\n");
					fflush($pipes[0]);
				}
			});
			$this->assertTrue($gone);
			$this->assertGreaterThanOrEqual(1, $calls);
		} finally {
			fclose($pipes[0]);
			fclose($pipes[1]);
			proc_close($parent);
		}
	}

	/** Scenario: a process left running is still there when the short wait ends. */
	public function testAProcessThatWasNotKilledIsReportedAsStillThere(): void
	{
		$pipes = [];
		$proc = proc_open(['sleep', '300'], self::QUIET_STDIO, $pipes);
		$this->assertIsResource($proc);
		try {
			$pid = (int) proc_get_status($proc)['pid'];
			$this->assertFalse($this->processIsGoneWithin($pid, 0.05));
			$this->assertTrue(proc_get_status($proc)['running']);
		} finally {
			proc_terminate($proc, 9);
			proc_close($proc);
		}
	}

	/** Scenario: a process that is already reaped is gone, and the wait does not run. */
	public function testAProcessAlreadyGoneIsReportedAtOnce(): void
	{
		$pipes = [];
		$proc = proc_open(['sleep', '300'], self::QUIET_STDIO, $pipes);
		$this->assertIsResource($proc);
		$pid = (int) proc_get_status($proc)['pid'];
		proc_terminate($proc, 9);
		proc_close($proc);
		$calls = 0;
		$gone = $this->processIsGoneWithin($pid, onWait: static function () use (&$calls): void {
			$calls++;
		});
		$this->assertTrue($gone);
		$this->assertSame(0, $calls);
	}
}
