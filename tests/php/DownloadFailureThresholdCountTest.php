<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfb_failures() counts only real "[ alias - header ] Download FAIL" lines. The Download Failure
 * Threshold check of a limited scheduled pass (pfb_unstaged_fetch_skipped()) reads that count, so
 * the failure lines a real download writes must still reach the threshold. The lines are written
 * through pfb_logger() in the exact shape pfb_download_failure() writes them.
 */
final class DownloadFailureThresholdCountTest extends TestCase
{
	private string $dir = '';
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_fail_threshold_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['skipfeed'] = 2;
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active'], $GLOBALS['pfb']['failed']);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	private function downloadFailed(string $alias, string $header): void
	{
		// pfb_download_failure()'s own line, through the same writer.
		pfb_logger("\n\n [ {$alias} - {$header} ] Download FAIL\n", 2);
	}

	public function testRealDownloadFailuresStillReachTheThreshold(): void
	{
		// Given: two real download failures today for one feed, at a threshold of 2
		$this->downloadFailed('pfB_ThrList', 'thr_feed');
		$this->downloadFailed('pfB_ThrList', 'thr_feed');

		// When: a limited scheduled pass checks the feed before fetching it
		$skipped = pfb_unstaged_fetch_skipped('thr_feed', '', FALSE);

		// Then: the feed is not fetched, and the log says why
		$this->assertSame(2, $GLOBALS['pfb']['failed']['thr_feed'] ?? 0, 'both failure lines are counted');
		$this->assertTrue($skipped, 'two failures at a threshold of 2 skip the fetch');
		$this->assertStringContainsString('[ thr_feed ] not due, download failure threshold reached: not fetched.',
		    (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	public function testOneRealDownloadFailureStaysUnderTheThreshold(): void
	{
		$this->downloadFailed('pfB_ThrList', 'thr_feed');

		$this->assertFalse(pfb_unstaged_fetch_skipped('thr_feed', '', FALSE), 'one failure at a threshold of 2 still fetches');
		$this->assertSame(1, $GLOBALS['pfb']['failed']['thr_feed'] ?? 0);
	}
}
