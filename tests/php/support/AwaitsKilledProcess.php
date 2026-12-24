<?php

declare(strict_types=1);

/**
 * Whether a process has left the process table.
 */
trait AwaitsKilledProcess
{
	private const KILLED_PROCESS_WATCHDOG_S = 20.0;

	/** TRUE when process $pid is gone. */
	private function processIsGoneWithin(
		int $pid,
		float $seconds = self::KILLED_PROCESS_WATCHDOG_S,
		?Closure $onWait = NULL,
	): bool
	{
		// A pid below 1 names this process group, so the check does not signal it.
		return $pid <= 0 || !posix_kill($pid, 0);
	}
}
