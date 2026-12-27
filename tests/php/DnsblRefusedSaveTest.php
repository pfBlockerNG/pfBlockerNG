<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

require_once __DIR__ . '/support/ProcessRunner.php';

final class DnsblRefusedSaveTest extends TestCase
{
	/** @return array<string,array{string}> pfSense returns FALSE for refusal, -1 for a file-write failure */
	public static function failedWrites(): array
	{
		return ['write refused' => ['write_refused'], 'file write failed' => ['write_failed']];
	}

	#[DataProvider('failedWrites')]
	public function testARefusedConfigWriteRedisplaysTheSubmittedFormWithoutMarkingPendingOrRedirecting(string $scenario): void
	{
		$dir = sys_get_temp_dir() . '/pfb_dnsbl_refused_' . bin2hex(random_bytes(6));
		mkdir($dir, 0700, TRUE);
		$resultFile = "{$dir}/result.json";
		try {
			$process = pfb_test_run_process([PHP_BINARY, __DIR__ . '/support/DnsblSaveWorker.php', $scenario, $resultFile], 60.0);
			$this->assertFileExists($resultFile, "worker did not report (exit {$process['exit']}): {$process['stderr']}");
			$result = json_decode((string) file_get_contents($resultFile), TRUE, 512, JSON_THROW_ON_ERROR);
			$this->assertNotSame([], $result['inputErrors'], 'a refused write is a save error');
			$this->assertTrue($result['returned'], 'the page renders the errors, rather than exiting through its redirect');
			$this->assertSame('7777', $result['postedCacheMax'], 'the form re-displays the submitted decision cache cap');
			$this->assertSame('10000', $result['disk']['installedpackages']['pfblockerngdnsblsettings']['config'][0]['pfb_py_cache_max'],
				'config.xml retains the original cap');
			$this->assertSame($result['disk'], $result['copy'], 'the rest of the page reads what is stored');
			$this->assertFalse($result['pendingMarked'], 'a refused save marks no pending changes');
		} finally {
			@unlink($resultFile);
			@rmdir($dir);
		}
	}
}
