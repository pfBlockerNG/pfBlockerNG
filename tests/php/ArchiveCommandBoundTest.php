<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Archive commands run under one time limit.
 *
 * The structural probe, the member listing and every extraction read whatever the
 * feed publisher sent. A bzip2 file of many streams, or any input the tool cannot finish,
 * held the feed pass for as long as the tool ran. Each of these commands now runs under
 * timeout(1) in its default (reaper) mode, PFB_ARCHIVE_TIMEOUT seconds, and an expiry
 * is named as 124 rather than read as an ordinary failure.
 *
 * Every row drives the REAL production function in an isolated PHP process that owns
 * the budget constants. The input that never ends is a FIFO with no writer: the probe,
 * the lister and the extractor all block on it. A self-limiting writer feeds the FIFO
 * after FEED_AFTER seconds and records that it did, so a command without a bound
 * COMPLETES with the fed bytes -- a behavioural red, never a hung runner. With the
 * bound, the command is gone long before the feed and the writer finds no reader.
 */
#[CoversFunction('pfb_validate_archive')]
#[CoversFunction('pfb_archive_member_scan')]
#[CoversFunction('pfb_extract_cmd')]
#[CoversFunction('pfb_extract_cap_note')]
final class ArchiveCommandBoundTest extends TestCase
{
	/** Archive budget every isolated row runs under (shipped default: PFB_ARCHIVE_TIMEOUT). */
	private const BUDGET = 2;

	/** Kill grace every isolated row runs under (shipped default: PFB_HOOK_KILL_GRACE). */
	private const GRACE = 1;

	/** When the writer feeds the FIFO: far past BUDGET + GRACE, far inside the salvage cap. */
	private const FEED_AFTER = 8;

	/** Generous salvage cap: its expiry means "stuck/environment", never behaviour. */
	private const SALVAGE_SECONDS = 60;

	private string $dir = '';

	protected function setUp(): void
	{
		$timeout = (string) ($GLOBALS['pfb']['timeout'] ?? '');
		if ($timeout === '' || !is_executable($timeout)) {
			$this->markTestSkipped('no timeout(1) binary available on this host');
		}

		$dir = tempnam(sys_get_temp_dir(), 'pfbarc');
		$this->assertNotFalse($dir);
		$this->assertTrue(unlink($dir) && mkdir($dir, 0700));
		$this->dir = $dir;
		$this->assertTrue(posix_mkfifo("{$dir}/stalled.archive", 0600), 'the stalled input must be creatable');
	}

	protected function tearDown(): void
	{
		if ($this->dir !== '' && is_dir($this->dir)) {
			// A writer still blocked on its open() holds no reader; opening the FIFO
			// non-blocking for reading lets it finish, so nothing outlives the row.
			$fifo = "{$this->dir}/stalled.archive";
			if (file_exists($fifo)) {
				$fd = @fopen($fifo, 'rb+');
				if ($fd !== FALSE) {
					fclose($fd);
				}
			}
			rmdir_recursive($this->dir);
		}
		$this->dir = '';
	}

	/**
	 * Run $body in a fresh PHP process that owns PFB_ARCHIVE_TIMEOUT, after starting the
	 * self-limiting FIFO writer. $body echoes one line of JSON: the row's observation.
	 *
	 * @return array{result: mixed, log: string, fed: bool}
	 */
	private function runIsolated(string $body): array
	{
		$runner = "{$this->dir}/runner.php";
		$log = "{$this->dir}/pfblockerng.log";
		$fifo = "{$this->dir}/stalled.archive";
		$fed = "{$this->dir}/fed";
		$timeout = (string) $GLOBALS['pfb']['timeout'];
		$writer = escapeshellarg($timeout) . ' -s KILL ' . (self::FEED_AFTER + 4) . ' /bin/sh -c '
			. escapeshellarg('sleep ' . self::FEED_AFTER . '; printf "not an archive\n" > '
				. escapeshellarg($fifo) . ' && true > ' . escapeshellarg($fed))
			. ' > /dev/null 2>&1 < /dev/null &';

		$pfb = [
			'log'     => $log,
			'errlog'  => "{$this->dir}/error.log",
			'timeout' => $timeout,
		];
		$source = "<?php\n"
			. "define('PFB_ARCHIVE_TIMEOUT', " . self::BUDGET . ");\n"
			. "define('PFB_HOOK_KILL_GRACE', " . self::GRACE . ");\n"
			. 'require ' . var_export(__DIR__ . '/bootstrap.php', TRUE) . ";\n"
			. '$GLOBALS[\'pfb\'] = array_replace($GLOBALS[\'pfb\'], ' . var_export($pfb, TRUE) . ");\n"
			. '$fifo = ' . var_export($fifo, TRUE) . ";\n"
			. '$out = ' . var_export("{$this->dir}/extracted", TRUE) . ";\n"
			. 'exec(' . var_export($writer, TRUE) . ");\n"
			. "{$body}\n";
		$this->assertNotFalse(file_put_contents($runner, $source));

		$output = [];
		$status = 0;
		exec('TMPDIR=' . escapeshellarg($this->dir) . ' ' . escapeshellarg($timeout)
			. ' -s TERM -k 5 ' . self::SALVAGE_SECONDS . ' ' . escapeshellarg(PHP_BINARY) . ' '
			. escapeshellarg($runner) . ' 2>&1', $output, $status);
		$this->assertNotSame(124, $status,
			'the isolated runner hit the ' . self::SALVAGE_SECONDS . 's salvage cap — stuck run, not a verdict: '
			. implode("\n", $output));
		$this->assertSame(0, $status, "the isolated runner must finish cleanly:\n" . implode("\n", $output));

		$decoded = json_decode((string) end($output), TRUE);
		$this->assertIsArray($decoded, "the runner must report one JSON observation:\n" . implode("\n", $output));

		return [
			'result' => $decoded['result'] ?? NULL,
			'log'    => (string) @file_get_contents($log),
			'fed'    => file_exists($fed),
		];
	}

	/**
	 * Scenario: a probe whose input never ends is refused by its time limit
	 *
	 * Given  a tar-typed download that the probe can never finish reading
	 * When   pfb_validate_archive() probes it with its default runner
	 * Then   the probe is killed at the archive time limit, the archive is refused,
	 *        and the log names the expiry -- the probe did not wait for the input.
	 */
	public function test_a_probe_that_never_finishes_is_refused_at_the_time_limit(): void
	{
		$run = $this->runIsolated(
			'echo json_encode(["result" => pfb_validate_archive($fifo, "application/x-tar")]), "\n";'
		);

		$this->assertFalse($run['fed'], 'the probe must be gone before its stalled input was ever fed');
		$this->assertFalse($run['result'], 'an archive whose probe timed out must be refused');
		$this->assertStringContainsString('timed out after ' . self::BUDGET . 's', $run['log'],
			"the expiry must be named in the log; log was:\n{$run['log']}");
	}

	/**
	 * Scenario: a member listing whose input never ends fails closed at the time limit
	 *
	 * Given  a tar-typed download the lister can never finish reading
	 * When   pfb_archive_member_scan() lists it
	 * Then   the lister is killed at the archive time limit and the count is NULL
	 *        (unlistable, so every disk-writing caller refuses it), with the expiry
	 *        named in the log.
	 */
	public function test_a_member_listing_that_never_finishes_fails_closed_at_the_time_limit(): void
	{
		$run = $this->runIsolated(
			'echo json_encode(["result" => pfb_archive_member_scan($fifo, "application/x-tar", "pfb_archive_unsafe_member")]), "\n";'
		);

		$this->assertFalse($run['fed'], 'the lister must be gone before its stalled input was ever fed');
		$this->assertIsArray($run['result']);
		$this->assertNull($run['result']['count'], 'a listing that timed out must read as unlistable');
		$this->assertSame('unlistable-archive', $run['result']['unsafe'], 'a listing that timed out must read as unsafe');
		$this->assertStringContainsString('timed out after ' . self::BUDGET . 's', $run['log'],
			"the expiry must be named in the log; log was:\n{$run['log']}");
	}

	/**
	 * Scenario: an extraction whose input never ends stops at the time limit
	 *
	 * Given  an extraction command reading input that never ends
	 * When   it runs through pfb_extract_cmd(), as every extraction site does
	 * Then   it is killed at the archive time limit with the timeout status 124,
	 *        which the extraction gates read as a failure.
	 */
	public function test_an_extraction_that_never_finishes_stops_at_the_time_limit(): void
	{
		$run = $this->runIsolated(
			'$rc = -1; $lines = [];'
			. ' exec(pfb_extract_cmd("/bin/cat " . escapeshellarg($fifo) . " > " . escapeshellarg($out)), $lines, $rc);'
			. ' echo json_encode(["result" => $rc]), "\n";'
		);

		$this->assertFalse($run['fed'], 'the extractor must be gone before its stalled input was ever fed');
		$this->assertSame(124, $run['result'], 'the extraction must end with the timeout status');
	}

	/**
	 * Scenario: an extraction that times out is logged as a time-limit refusal
	 *
	 * Given  the timeout status an expired extraction produces
	 * When   the extraction failure is logged
	 * Then   the line names the time limit, as the size ceiling's 153 is named, so an
	 *        operator reads "took too long" instead of a bare exit code.
	 */
	public function test_extract_cap_note_names_the_time_limit_for_the_timed_out_exit(): void
	{
		$this->assertStringContainsString('time limit', pfb_extract_cap_note(124));
		$this->assertStringNotContainsString('time limit', pfb_extract_cap_note(1),
			'an ordinary failure keeps the existing wording');
	}
}
