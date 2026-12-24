<?php

declare(strict_types=1);

/**
 * Whether a process has left the process table.
 */
trait AwaitsKilledProcess
{
	private const KILLED_PROCESS_WATCHDOG_S = 20.0;

	/**
	 * TRUE when process $pid has left the process table within $seconds.
	 * A killed process still answers kill(pid, 0) until it has exited and been
	 * reaped, so the callers wait. A process that was not killed must be given
	 * a longer life than the watchdog, so that it still fails.
	 */
	private function processIsGoneWithin(
		int $pid,
		float $seconds = self::KILLED_PROCESS_WATCHDOG_S,
		?Closure $onWait = NULL,
	): bool
	{
		// A pid below 1 names this process group, so the check does not signal it.
		if ($pid <= 0) {
			return TRUE;
		}
		$deadline = hrtime(TRUE) + (int) round($seconds * 1_000_000_000);
		while (@posix_kill($pid, 0)) {
			if (hrtime(TRUE) >= $deadline) {
				return FALSE;
			}
			if ($onWait !== NULL) {
				$onWait();
			}
			usleep(10_000);
		}
		return TRUE;
	}
}
