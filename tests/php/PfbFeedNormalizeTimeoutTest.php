<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Every external step of the feed normalizer runs under timeout(1): a feed that makes one of
 * them run for hours must end the step (the caller then parses the raw download) rather than
 * hold the dispatcher lock until the process is killed.
 */
#[CoversFunction('pfb_feed_normalize_generate')]
#[CoversFunction('pfb_feed_convert_encoding')]
final class PfbFeedNormalizeTimeoutTest extends TestCase
{
	private string $dir;
	private mixed $savedPfb = NULL;

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_normtmo_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb']['normalize_tmo'] = '/usr/bin/timeout -s TERM -k 1 1';
		$this->log = "{$this->dir}/log.txt";
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = $this->log;
	}

	private string $log;

	private function logged(): string
	{
		return (string) @file_get_contents($this->log);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		foreach (glob("{$this->dir}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
	}

	private function stallingConverter(): string
	{
		$path = "{$this->dir}/stall.sh";
		file_put_contents($path, "#!/bin/sh\necho partial > \"\$3\"\nexec sleep 30\n");
		chmod($path, 0755);
		return $path;
	}

	public function testTheDefaultLimitIsTwoMinutes(): void
	{
		unset($GLOBALS['pfb']['normalize_tmo']);
		$this->assertSame('/usr/bin/timeout -s TERM -k 5 120', PFB_FEED_NORMALIZE_TIMEOUT_CMD);
		$this->assertSame(PFB_FEED_NORMALIZE_TIMEOUT_CMD, pfb_feed_normalize_timeout_cmd());
		$GLOBALS['pfb']['normalize_tmo'] = '/usr/bin/timeout 3';
		$this->assertSame('/usr/bin/timeout 3', pfb_feed_normalize_timeout_cmd());
	}

	public function testAStalledConverterEndsTheStepAndTheRawDownloadIsParsed(): void
	{
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, "caf\xe9.example.com\nb.example.com\n");

		// Were the stall not ended by the timeout, the converter would finish its sleep and leave its
		// partial output behind as a successful conversion.
		$result = pfb_feed_normalize($orig, $this->stallingConverter());

		$this->assertSame(array('path' => $orig, 'changed' => TRUE, 'normalized' => FALSE), $result);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm");
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128", 'a timed-out run must not record the raw bytes as fresh');
		$this->assertSame(array('feed.orig', 'log.txt', 'stall.sh'), array_values(array_diff(scandir($this->dir) ?: array(), array('.', '..'))), 'no temp file is left behind');
		$this->assertStringContainsString('TIMED OUT converting the encoding', $this->logged());
		$this->assertStringNotContainsString('encoding conversion unavailable', $this->logged());
		$this->assertStringNotContainsString('encoding detection failed', $this->logged());
	}

	public function testAStalledStepIsNamedAndNeverReportedAsAMissingConverter(): void
	{
		$dst = "{$this->dir}/out";
		$src = "{$this->dir}/in";
		file_put_contents($src, "caf\xe9\n");
		$timed_out = FALSE;
		$this->assertFalse(pfb_feed_convert_encoding($src, $dst, $this->stallingConverter(), $timed_out));
		$this->assertTrue($timed_out);
		$this->assertFileDoesNotExist($dst, 'the partial output of the killed converter is removed');
		$this->assertTrue(pfb_feed_normalize_timed_out(124));
		$this->assertTrue(pfb_feed_normalize_timed_out(137));
		$this->assertFalse(pfb_feed_normalize_timed_out(1));
	}

	/** @return array<string, array{int}> */
	public static function timeoutStatuses(): array
	{
		return ['terminated' => [124], 'killed' => [137]];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('timeoutStatuses')]
	public function testATimedOutIconvGateStopsBeforeTheConverterAndTheStrip(int $status): void
	{
		$GLOBALS['pfb']['normalize_tmo'] = $this->fakeTimeout($status, 'iconv');
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, "caf\xe9.example.com\n");
		$ran = "{$this->dir}/ran";
		$result = pfb_feed_normalize($orig, $this->recordingConverter($ran));
		$this->assertFalse($result['normalized']);
		$this->assertFileDoesNotExist($ran, 'the converter must not run after the gate timed out');
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm");
		$this->assertStringContainsString('TIMED OUT checking the encoding', $this->logged());
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('timeoutStatuses')]
	public function testATimedOutStripPassFallsBackToTheRawDownload(int $status): void
	{
		$GLOBALS['pfb']['normalize_tmo'] = $this->fakeTimeout($status, 'sed');
		$orig = "{$this->dir}/feed.orig";
		file_put_contents($orig, "plain.example.com\n");
		$result = pfb_feed_normalize($orig, '/nonexistent/pfb-test-python');
		$this->assertFalse($result['normalized']);
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm");
		$this->assertFileDoesNotExist("{$this->dir}/feed.norm.src.xxhash128");
		$this->assertStringContainsString('TIMED OUT stripping', $this->logged());
	}

	/** A timeout prefix that reports $status instead of running the named step; every other step runs plainly. */
	private function fakeTimeout(int $status, string $step): string
	{
		$path = "{$this->dir}/fake-timeout.sh";
		file_put_contents($path, "#!/bin/sh\ncase \"\$*\" in *{$step}*) exit {$status};; esac\nexec \"\$@\"\n");
		chmod($path, 0755);
		return $path;
	}

	private function recordingConverter(string $marker): string
	{
		$path = "{$this->dir}/record.sh";
		file_put_contents($path, "#!/bin/sh\ntouch " . escapeshellarg($marker) . "\nexit 1\n");
		chmod($path, 0755);
		return $path;
	}

	public function testEveryExternalStepUsesTheTimeoutPrefix(): void
	{
		$code = php_strip_whitespace(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(3, preg_match_all('/exec\([^;]*pfb_feed_normalize_timeout_cmd\(\)/', $code));
	}
}
