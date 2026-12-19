<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The line-cap trim needs scratch space for the kept lines only, and a trim that cannot
 * finish leaves the log byte-identical.
 *
 * Scenario: the temp folder cannot hold the whole log (simulated with a file-size limit lower
 *           than the log): the log is still cut to its last lines, because the candidate is
 *           tail(1)'s output, never a copy of the whole log.
 * Scenario: the candidate step itself fails (its output does not fit): the live log is left
 *           exactly as it was, never replaced by an incomplete candidate.
 */
final class LogTrimScratchSpaceTest extends TestCase
{
	private string $dir;
	private string $tmp;
	private ?string $savedTmp;

	protected function setUp(): void
	{
		global $g;
		$this->dir = sys_get_temp_dir() . '/pfb_trimspace_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->tmp = "{$this->dir}/tmp";
		mkdir($this->tmp, 0700, TRUE);
		$this->savedTmp = $g['tmp_path'] ?? NULL;
		$g['tmp_path'] = $this->tmp;
	}

	protected function tearDown(): void
	{
		global $g;
		$g['tmp_path'] = $this->savedTmp;
		foreach ([$this->tmp, $this->dir] as $d) {
			foreach (glob("{$d}/{,.}*", GLOB_BRACE) ?: [] as $path) {
				if (!is_dir($path) || is_link($path)) {
					@unlink($path);
				}
			}
		}
		@rmdir($this->tmp);
		@rmdir($this->dir);
	}

	/** Run $fn with every file write capped at $bytes; a write past it fails instead of killing the process. */
	private function withFileSizeLimit(int $bytes, callable $fn): void
	{
		pcntl_signal(SIGXFSZ, SIG_IGN);
		$this->assertTrue(posix_setrlimit(POSIX_RLIMIT_FSIZE, $bytes, -1), 'the file-size limit could not be set');
		try {
			$fn();
		} finally {
			posix_setrlimit(POSIX_RLIMIT_FSIZE, -1, -1);
			pcntl_signal(SIGXFSZ, SIG_DFL);
		}
	}

	/** A log of $rows numbered rows of about 100 bytes each. */
	private function seedLog(int $rows): string
	{
		$log = "{$this->dir}/pfblockerng.log";
		$fh = fopen($log, 'wb');
		for ($i = 1; $i <= $rows; $i++) {
			fwrite($fh, sprintf("row %06d %s\n", $i, str_repeat('x', 89)));
		}
		fclose($fh);
		return $log;
	}

	public function testALogLargerThanTheScratchSpaceIsStillTrimmedToItsLastLines(): void
	{
		$log = $this->seedLog(20000);	// about 2 MB
		$this->assertGreaterThan(1048576, filesize($log), 'before-state: the log is larger than the scratch space');

		$this->withFileSizeLimit(524288, static function () use ($log): void {
			pfb_log_trim_one($log, 100, 0, 'log', 0);
		});

		clearstatcache();
		$rows = file($log);
		$this->assertCount(100, $rows, 'the log must be cut to its line cap: ' . filesize($log) . ' bytes left');
		$this->assertStringStartsWith('row 019901 ', $rows[0], 'the last 100 rows are kept');
		$this->assertSame([], glob("{$this->tmp}/*") ?: [], 'no scratch file is left behind');
	}

	public function testATrimWhoseCandidateCannotBeWrittenLeavesTheLogByteIdentical(): void
	{
		$log = $this->seedLog(20000);
		$before = hash_file('sha256', $log);

		// The kept lines (5,000 rows, about 500 KB) do not fit the 64 KiB limit: the candidate step fails.
		$this->withFileSizeLimit(65536, static function () use ($log): void {
			pfb_log_trim_one($log, 5000, 0, 'log', 0);
		});

		clearstatcache();
		$this->assertSame($before, hash_file('sha256', $log), 'an incomplete candidate must never replace the log');
		$this->assertSame([], glob("{$this->tmp}/*") ?: [], 'no scratch file is left behind');
	}
}
