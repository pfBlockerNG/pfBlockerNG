<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfb_log_mgmt() trims core.log, a fixed /var/log path that does not follow logdir, so the bootstrap points it at the
 * sandbox: a test that runs log maintenance, or the tick that ends with it, never cuts a host's own log.
 */
final class LogMgmtSandboxPathsTest extends TestCase
{
	public function testCoreLogIsInTheSandbox(): void
	{
		$sandbox = dirname($GLOBALS['g']['varlog_path']) . '/';
		$this->assertStringStartsWith($sandbox, $GLOBALS['pfb']['core_log'], "\$pfb['core_log'] is in the test sandbox");
		$this->assertStringStartsNotWith('/var/log/', $GLOBALS['pfb']['core_log'], "\$pfb['core_log'] is not a host log");
	}
}
