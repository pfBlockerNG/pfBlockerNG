<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * #4303 slice D -- Core's one SPOA listener follows the settings on every trigger.
 *
 * pfb_spoa_listener_sync() restarts Core, through the restart it is given, exactly when the service's rc script and the settings
 * disagree on whether the listener runs: a CrowdSec save, an XMLRPC receive and the wizard all reach it through
 * pfb_crowdsec_resync(), so a change of crowdsec/enable by any of them starts or stops the listener.
 */
#[CoversFunction('pfb_spoa_listener_sync')]
final class SpoaListenerTest extends TestCase
{
	private mixed $savedConfig;
	private string $rc = '';

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$this->rc = sys_get_temp_dir() . '/pfb_spoa_listener_' . bin2hex(random_bytes(6)) . '.sh';
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->savedConfig;
		@unlink($this->rc);
	}

	/** @return iterable<string, array{0: string, 1: string, 2: ?string, 3: bool}> */
	public static function states(): iterable
	{
		yield 'CrowdSec SPOA turned on, Core without the listener: restart' => ['on', 'on', 'binary --socket s', TRUE];
		yield 'CrowdSec SPOA on, Core with the listener: nothing'          => ['on', 'on', "binary --spoa-listen '127.0.0.1:10090'", FALSE];
		yield 'CrowdSec turned off, Core with the listener: restart'       => ['', 'on', "binary --spoa-listen '127.0.0.1:10090' --dns-x", TRUE];
		yield 'CrowdSec off, Core without the listener: nothing'           => ['', 'on', 'binary --socket s', FALSE];
		yield 'no rc script yet, nothing wanted: nothing'                  => ['', '', NULL, FALSE];
	}

	#[DataProvider('states')]
	public function testCoreRestartsOnlyWhenItsListenerAndTheSettingsDisagree(string $enable, string $spoa, ?string $rc, bool $restarts): void
	{
		config_set_path('installedpackages/pfblockerngcrowdsec/config/0/enable', $enable);
		config_set_path('installedpackages/pfblockerngcrowdsec/config/0/spoa_enable', $spoa);
		if ($rc !== NULL) {
			file_put_contents($this->rc, "#!/bin/sh\n\t/usr/sbin/daemon {$rc}\n");
		}
		$restarted = 0;

		pfb_spoa_listener_sync(static function () use (&$restarted): void { $restarted++; }, $this->rc);

		$this->assertSame($restarts ? 1 : 0, $restarted);
	}

	/** Read from source: every CrowdSec trigger (the save, the receive, the wizard, the installer) runs pfb_crowdsec_resync(). */
	public function testEveryCrowdsecTriggerSyncsTheListener(): void
	{
		$source = file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_crowdsec.inc');
		$this->assertIsString($source);
		$this->assertMatchesRegularExpression('~function pfb_crowdsec_resync\([^)]*\): void \{[^}]*pfb_spoa_listener_sync\(~s', $source);
	}
}
