<?php

declare(strict_types=1);

require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\AssertionFailedError;
use PHPUnit\Framework\TestCase;

final class CoreMaintenanceEntrypointTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb maintenance \' ' . bin2hex(random_bytes(6));
		foreach (['db/pfblockerng', 'db/pfb_outpost', 'log/pfblockerng', 'tmp'] as $sub) {
			$this->assertTrue(mkdir("{$this->dir}/{$sub}", 0755, TRUE));
		}
		file_put_contents("{$this->dir}/pending", 'pending apply');
		file_put_contents("{$this->dir}/tls.pem", 'a certificate no transport wants');
		file_put_contents("{$this->dir}/log/pfblockerng/pfblockerng.log", "maintenance log must remain unchanged\n");
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
	}

	private function runVerb(string $verb, bool $enabled = TRUE): array
	{
		$result = "{$this->dir}/fd3";
		$stdin = "{$this->dir}/stdin";
		file_put_contents($stdin, '{"trigger":"manual","force":true}');
		$command = [PHP_BINARY, __DIR__ . '/bin/core_maintenance_entry.php', $verb, $this->dir, $enabled ? 'on' : ''];
		$process = proc_open($command, [0 => ['file', $stdin, 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w'], 3 => ['file', $result, 'w']], $pipes);
		$this->assertIsResource($process);
		stream_set_blocking($pipes[1], FALSE);
		stream_set_blocking($pipes[2], FALSE);
		$run = pfb_test_finish_process([$process, $pipes, implode(' ', $command)], 30.0);
		$this->assertSame('', file_get_contents($result), 'maintenance never writes Update outcomes on fd 3');
		$this->assertFileExists("{$this->dir}/warnings.json", 'child must publish its warning diagnostics even on guarded exits');
		$run['warnings'] = json_decode((string) file_get_contents("{$this->dir}/warnings.json"), TRUE, 512, JSON_THROW_ON_ERROR);
		$this->assertIsArray($run['warnings']);
		return $run;
	}

	public static function warningCanaryVerbs(): array
	{
		return ['maintenance CLI' => ['core_maintenance']];
	}

	#[DataProvider('warningCanaryVerbs')]
	public function testUnsuppressedBuiltinWarningIsRejectedByTheRealMaintenanceAssertions(string $verb): void
	{
		file_put_contents("{$this->dir}/warning-canary", 'unsuppressed');
		$run = $this->runVerb($verb);
		$this->assertSame("before fopen\n", file_get_contents("{$this->dir}/warning-canary-reached"));
		$this->assertFileDoesNotExist("{$this->dir}/warning-canary-missing");
		$rejected = FALSE;
		try {
			$this->assertMaintenanceDuties($run);
		} catch (AssertionFailedError $error) {
			$rejected = TRUE;
		}
		$this->assertTrue($rejected, 'the real child/parent maintenance path must reject an unsuppressed builtin E_WARNING, including warning plus exit 0');
		$this->assertStringContainsString('warning-canary-missing', $run['stdout'] . $run['stderr'], 'rejection must expose the actual builtin warning, not an unrelated child failure');
	}

	#[DataProvider('warningCanaryVerbs')]
	public function testSuppressedBuiltinWarningRemainsSilentAndRunsTheRealMaintenance(string $verb): void
	{
		file_put_contents("{$this->dir}/warning-canary", 'suppressed');
		$run = $this->runVerb($verb);
		$this->assertSame("before fopen\n", file_get_contents("{$this->dir}/warning-canary-reached"));
		$this->assertFileDoesNotExist("{$this->dir}/warning-canary-missing");
		$this->assertMaintenanceDuties($run);
		$this->assertStringNotContainsString('warning-canary-missing', $run['stdout'] . $run['stderr'], '@-suppressed builtin warning stays silent');
	}

	public static function sentinelContents(): array
	{
		return ['empty' => [''], 'off is still present' => ['off'], 'binary' => ["\x00\xff"], 'oversized' => [str_repeat('x', 65536)]];
	}

	/** Core decides from `maintenance.scheduledWorkDisabled`; a verb Core did run does its work, whatever the sentinel holds. */
	#[DataProvider('sentinelContents')]
	public function testTheVerbRunsTheMaintenanceWithTheSentinelPresent(string $content): void
	{
		file_put_contents("{$this->dir}/db/pfb_outpost/.pfb_cron_disable", $content);
		$this->assertMaintenanceDuties($this->runVerb('core_maintenance'));
	}

	public static function disabledStates(): array
	{
		return [
			'package disabled' => [FALSE, FALSE],
			'package disabled, sentinel present' => [FALSE, TRUE],
			'package enabled, sentinel present' => [TRUE, TRUE],
		];
	}

	/** Core does not call the verb while the package is off or the sentinel is present; if something does, it runs the maintenance and exits 0. */
	#[DataProvider('disabledStates')]
	public function testTheVerbRunsTheMaintenanceAndExitsZeroWhateverTheGatesSay(bool $enabled, bool $sentinel): void
	{
		if ($sentinel) {
			touch("{$this->dir}/db/pfb_outpost/.pfb_cron_disable");
		}
		$this->assertMaintenanceDuties($this->runVerb('core_maintenance', $enabled));
	}

	/** Issue #4599: Core's scheduler retries a failed feed; the maintenance asks for no retry Update. */
	public function testMaintenanceLeavesAFailedFeedToCore(): void
	{
		unlink("{$this->dir}/pending");
		mkdir("{$this->dir}/db/pfblockerng/core/original", 0755, TRUE);
		touch("{$this->dir}/db/pfblockerng/core/original/maintenance_v4.fail");
		$run = $this->runVerb('core_maintenance');
		$this->assertSame(0, $run['exit'], $run['stdout'] . $run['stderr']);
		$this->assertStringNotContainsString('retry Update', (string) file_get_contents("{$this->dir}/notices.json"), 'no retry was asked for');
		$this->assertFileExists("{$this->dir}/db/pfblockerng/core/original/maintenance_v4.fail");
		$this->assertFileExists("{$this->dir}/settings-failed");
	}

	private function assertMaintenanceDuties(array $run): void
	{
		$this->assertSame([], $run['warnings'], 'the real maintenance must emit no unsuppressed warnings, regardless of child exit status: ' . json_encode($run['warnings']));
		$this->assertSame(0, $run['exit'], $run['stdout'] . $run['stderr']);
		$this->assertFileExists("{$this->dir}/initialized");
		$this->assertFileExists("{$this->dir}/settings-failed", 'the real maintenance attempted its Core settings notice');
		$this->assertFileDoesNotExist("{$this->dir}/db/pfb_outpost/pfb_due_ledger.json", 'the maintenance keeps no ledger entry');
		// issue #4599: Core's scheduler starts the apply of the pending change; the maintenance asks for no Update
		$this->assertStringNotContainsString('apply Update', (string) file_get_contents("{$this->dir}/notices.json"), 'no apply was asked for');
		$this->assertSame('pending apply', file_get_contents("{$this->dir}/pending"), 'the pending change waits for Core\'s apply');
		$this->assertFileDoesNotExist("{$this->dir}/tls.pem", 'the certificate refresh works on the test\'s file, never the host\'s');
		$coreLog = json_decode((string) file_get_contents("{$this->dir}/boundaries.json"), TRUE, 512, JSON_THROW_ON_ERROR)['core_log'];
		$this->assertSame("{$this->dir}/log/pfblockerng/core.log", $coreLog, 'the log maintenance trims the test\'s core.log, never the host\'s');
	}

	public function testAbsentSentinelRunsTheMaintenanceWithNoStdinRequest(): void
	{
		$this->assertMaintenanceDuties($this->runVerb('core_maintenance'));
	}

	public function testDirectoryIsNotASentinel(): void
	{
		mkdir("{$this->dir}/db/pfb_outpost/.pfb_cron_disable");
		$this->assertMaintenanceDuties($this->runVerb('core_maintenance'));
	}

	public function testWrongVerbDoesNotRunMaintenance(): void
	{
		$run = $this->runVerb('core_maintenance_wrong');
		$this->assertSame(0, $run['exit'], $run['stdout'] . $run['stderr']);
		$this->assertFileDoesNotExist("{$this->dir}/settings-failed");
		$this->assertFileDoesNotExist("{$this->dir}/db/pfb_outpost/pfb_due_ledger.json");
	}

	public function testWrapperExecsOnlyTheProductionMaintenanceVerb(): void
	{
		$path = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_core_maintenance.sh';
		$this->assertFileExists($path);
		$this->assertTrue(is_executable($path), 'Core must be able to exec the installed wrapper');
		$lines = file($path, FILE_IGNORE_NEW_LINES);
		$this->assertSame('#!/bin/sh', $lines[0]);
		$this->assertSame('exec /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_maintenance', $lines[2]);
		$this->assertCount(3, $lines, 'no stdin parser, fd3 protocol or second duty implementation');
	}
}
