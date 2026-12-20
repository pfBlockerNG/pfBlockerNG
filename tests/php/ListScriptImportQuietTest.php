<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: a 4.0 list script Core does not take stays where it is. The package resync says so; the quarter-hour
 * maintenance (no wait for Core) retries it quietly, so one such file does not write the error log every quarter hour.
 */
#[CoversFunction('pfb_list_scripts_import')]
final class ListScriptImportQuietTest extends TestCase
{
	private string $dir = '';
	private array $saved = [];

	protected function setUp(): void
	{
		global $pfb;
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->saved = is_array($pfb) ? $pfb : [];
		$this->dir = sys_get_temp_dir() . '/pfb_list_quiet_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($this->dir, 0755, TRUE));
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		file_put_contents("{$this->dir}/ip_pre_latin1.sh", "#!/bin/sh\n# caf\xe9\n");
	}

	protected function tearDown(): void
	{
		global $pfb;
		$pfb = $this->saved;
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testTheMaintenanceRetriesAFileCoreDoesNotTakeQuietly(): void
	{
		pfb_list_scripts_import(new FakeListScriptCore(), NULL, [$this->dir]);
		$this->assertFileExists("{$this->dir}/ip_pre_latin1.sh");
		$this->assertFileDoesNotExist("{$this->dir}/error.log", 'the quarter-hour retry writes no error line');
		$this->assertFileDoesNotExist("{$this->dir}/pfblockerng.log");
	}

	/** It names the file, also when Core refuses the name (issue #5137): the admin has to find it to rename it. */
	public function testTheResyncSaysAFileStays(): void
	{
		file_put_contents("{$this->dir}/ip_pre_pfb_mine.sh", "mine\n");
		pfb_list_scripts_import(new FakeListScriptCore(), static function (): void {
		}, [$this->dir]);
		$log = (string) @file_get_contents("{$this->dir}/error.log");
		$this->assertStringContainsString("'ip_pre_latin1.sh' stays at {$this->dir}/ip_pre_latin1.sh:", $log);
		$this->assertStringContainsString("'ip_pre_pfb_mine.sh' stays at {$this->dir}/ip_pre_pfb_mine.sh:", $log);
	}
}
