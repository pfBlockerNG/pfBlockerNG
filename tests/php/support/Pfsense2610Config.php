<?php

declare(strict_types=1);

/**
 * pfSense 26.10's configuration store (issue #5148), as probed on 26.10 on 2026-12-21: `live` is what every process reads and `disk` is
 * config.xml. This process's own copy is $GLOBALS['config'], once it asked for one.
 *
 *   - With an own copy, a set stays in this process until write_config() makes the copy live and stored; the tests write only to be refused.
 *   - A cached config_read_file() replaces the copy with what is live: a set of this process is dropped, what another process set stays.
 *   - A fresh one replaces the copy AND what is live with config.xml: what another process set and has not written yet is lost.
 *
 * Load it in a process of its own: the function it defines is what tells the package it runs on 26.10.
 */
function config_provider_force_local(?bool $force_local = NULL): bool
{
	$GLOBALS['pfb_test_config_own_copy'] = $force_local;
	return TRUE;
}

function pfb_test_config_2610(mixed $writeAnswer = NULL): void
{
	$GLOBALS['pfb_test_config_live'] = $GLOBALS['pfb_test_config_disk'] = $GLOBALS['config'];
	$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
		if (($GLOBALS['pfb_test_config_own_copy'] ?? NULL) !== TRUE) {
			throw new LogicException('a read before the process asked for its own copy: its next set would be live');
		}
		if (end($GLOBALS['pfb_test_config_read_calls']) === [FALSE, FALSE]) {
			$GLOBALS['pfb_test_config_live'] = $GLOBALS['pfb_test_config_disk'];
		}
		$GLOBALS['config'] = $GLOBALS['pfb_test_config_live'];
	};
	$GLOBALS['pfb_test_write_config_hook'] = static function () use ($writeAnswer): void {
		$GLOBALS['pfb_test_write_config_result'] = $writeAnswer;
	};
}
