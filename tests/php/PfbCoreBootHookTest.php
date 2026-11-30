<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Owner decision (#4303, 2026-11-30): pfB-DNS leaves no DNS gap at boot. pfSense's Unbound start (rc.bootup, before the package stage)
 * runs /var/unbound/pfb_core_include.inc, which starts Core, the host of pfB-DNS, unless its supervisor already runs: the package
 * stage's start of the same rc script then keeps that Core.
 */
final class PfbCoreBootHookTest extends TestCase
{
	private const HOOK = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_core_include.inc';

	protected function setUp(): void
	{
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n");
		chmod(PFB_DNS_PROXY_RCFILE, 0755);
		$GLOBALS['pfb_test_mwexec_bg'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_mwexec_bg'], $GLOBALS['pfb_test_valid_pids']);
		@unlink(PFB_DNS_PROXY_RCFILE);
	}

	private static function runHook(): void
	{
		// pfSense require_once's it inside services_unbound_configure(): a function scope, read afresh each time here
		(static function (): void {
			require self::HOOK;
		})();
	}

	public function testUnboundsStartStartsCoreInTheBackground(): void
	{
		self::runHook();

		$this->assertSame([PFB_DNS_PROXY_RCFILE . ' start'], $GLOBALS['pfb_test_mwexec_bg']);
	}

	public function testACoreAlreadySupervisedIsLeftAlone(): void
	{
		// A Resolver restart from the GUI runs the hook too: Core must not bounce
		$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;

		self::runHook();

		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg']);
	}

	public function testNoRcScriptStartsNothing(): void
	{
		unlink(PFB_DNS_PROXY_RCFILE);

		self::runHook();

		$this->assertSame([], $GLOBALS['pfb_test_mwexec_bg']);
	}
}
