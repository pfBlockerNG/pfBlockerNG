<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Pin pfb_log_tail_payload() -- the response builder behind the ?ajax=tail branch on the Update
 * page (issue #671). It maps the requested source to its per-run log + pidfile,
 * reads the next slice via pfb_log_tail_chunk(), and reports whether the client should keep
 * polling. The 'done' flag is driven by the dispatched process's liveness (isvalidpid on the
 * pidfile), doubled here via $GLOBALS['pfb_test_valid_pids'].
 *
 * Branch coverage: live run (running, not done) vs finished run (gone, done + flush) vs the
 * no-run-file View fallback (last 15KB of the cumulative log, one-shot done) vs nothing-to-show.
 */
#[CoversFunction('pfb_log_tail_payload')]
final class LiveLogTailPayloadTest extends TestCase
{
	private const UPDATE_PID = '/var/run/pfb_runnow.pid';

	protected function setUp(): void
	{
		global $pfb;
		// Start each test from empty run/cumulative logs and a not-running process.
		@mkdir($pfb['logdir'], 0777, TRUE);
		@file_put_contents($pfb['runlog'], '');
		@file_put_contents($pfb['log'], '');
		$GLOBALS['pfb_test_valid_pids'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb_test_valid_pids'] = [];
	}

	public function testInvalidSourceReturnsError(): void
	{
		$this->assertSame(['error' => 'invalid source'], pfb_log_tail_payload('bogus', -1, FALSE));
	}

	public function testFirstPollOfALiveRunTailsTheRunLogAndKeepsPolling(): void
	{
		global $pfb;
		file_put_contents($pfb['runlog'], "starting run\nfetching feed\n");
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = TRUE;

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$this->assertSame('run', $p['source']);
		$this->assertSame("starting run\nfetching feed\n", $p['data']);
		$this->assertTrue($p['running']);
		$this->assertFalse($p['done'], 'a live run must keep the client polling');
		$this->assertSame(27, $p['offset']);
	}

	public function testContinuingPollReturnsOnlyNewBytes(): void
	{
		global $pfb;
		file_put_contents($pfb['runlog'], "line A\n");
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = TRUE;

		$first = pfb_log_tail_payload('update', -1, FALSE);
		file_put_contents($pfb['runlog'], "line B\n", FILE_APPEND);

		$next = pfb_log_tail_payload('update', $first['offset'], TRUE);
		$this->assertSame("line B\n", $next['data']);
		$this->assertFalse($next['done']);
	}

	public function testAFinishedRunWhoseLogCannotBeOpenedEndsThePoll(): void
	{
		global $pfb;
		// The run log name is a link: the open is refused, so no byte is ever read; the client must stop, not poll for ever
		$target = $pfb['runlog'] . '.target';
		file_put_contents($target, "content behind the link\n");
		@unlink($pfb['runlog']);
		symlink($target, $pfb['runlog']);
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = FALSE;

		try {
			$p = pfb_log_tail_payload('update', 0, TRUE);
		} finally {
			@unlink($pfb['runlog']);
			@unlink($target);
		}

		$this->assertSame('', $p['data'], 'nothing is read through the link');
		$this->assertTrue($p['done'], 'a finished run that cannot be read ends the poll');
	}

	public function testFinishedRunFlushesAndSignalsDone(): void
	{
		global $pfb;
		// Output ends WITHOUT a trailing newline; a finished run must still flush it.
		file_put_contents($pfb['runlog'], "done line\ntrailing-partial");
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = FALSE; // process gone

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$this->assertTrue($p['done'], 'a gone process ends the poll');
		$this->assertFalse($p['running']);
		$this->assertStringContainsString('trailing-partial', $p['data'], 'final partial line is flushed');
	}

	public function testLiveRunWithEmptyRunLogKeepsPollingNotFallback(): void
	{
		global $pfb;
		// The run log is freshly truncated (empty) but the dispatched process is ALIVE — the
		// client's first poll commonly beats the daemon's first write. This must NOT one-shot the
		// cumulative fallback (which would stop the tail before any live output); it must follow the
		// run log and keep polling. Regression guard for the first-poll false-'done' bug.
		file_put_contents($pfb['runlog'], '');
		file_put_contents($pfb['log'], "old cumulative history line\n"); // fallback HAS content
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = TRUE;

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$this->assertSame('run', $p['source'], 'a live run must follow the run log, never the cumulative fallback');
		$this->assertFalse($p['done'], 'must keep polling while the process is alive and the run log is still empty');
		$this->assertTrue($p['running']);
		$this->assertSame('', $p['data'], 'no data yet — the daemon has not written its first line');
	}

	public function testNoRunFileFallsBackToCumulativeTailOneShot(): void
	{
		global $pfb;
		// No run-file content; cumulative log has history -> View fallback.
		file_put_contents($pfb['runlog'], '');
		file_put_contents($pfb['log'], "old run line 1\nold run line 2\n");
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = FALSE;

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$this->assertSame('fallback', $p['source']);
		$this->assertTrue($p['done'], 'the fallback View is a one-shot');
		$this->assertStringContainsString('old run line 2', $p['data']);
	}

	public function testNothingToShowWhenBothLogsEmpty(): void
	{
		$p = pfb_log_tail_payload('update', -1, FALSE);
		$this->assertSame('none', $p['source']);
		$this->assertSame('', $p['data']);
		$this->assertTrue($p['done']);
	}

	public function testFirstPollOfAHugeRunLogShowsItsLastMebibyteAndSaysEarlierOutputIsLeftOut(): void
	{
		global $pfb;
		$lines = [];
		for ($i = 0; $i < 40000; $i++) {
			$lines[] = sprintf("row %06d %s\n", $i, str_repeat('z', 80)); // 91 bytes, about 3.6 MB
		}
		file_put_contents($pfb['runlog'], implode('', $lines));
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = TRUE;

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$notice = "[ earlier output not shown ]\n";
		$this->assertSame($notice, substr($p['data'], 0, strlen($notice)), 'the view must say that the head of the log is left out');
		$this->assertLessThanOrEqual(1048576 + strlen($notice), strlen($p['data']), 'the first poll must return only the tail window');
		$this->assertStringContainsString('row 039999', $p['data'], 'the window must reach the end of the file');
		$this->assertStringNotContainsString('row 000000', $p['data'], 'the head of a huge log is not replayed');
		$this->assertSame(filesize($pfb['runlog']), $p['offset'], 'the client resumes at the end of the file');
	}

	public function testAFinishedRunIsNotDoneWhileUnreadBytesRemainPastThePollCap(): void
	{
		global $pfb;
		$line = str_repeat('y', 99) . "\n";
		$whole = str_repeat($line, 25000);	// 2,500,000 bytes, more than two polls
		file_put_contents($pfb['runlog'], $whole);

		$got = '';
		$offset = 0;
		for ($i = 0; $i < 6; $i++) {
			$p = pfb_log_tail_payload('update', $offset, TRUE);
			$got .= $p['data'];
			$offset = $p['offset'];
			if ($p['done']) {
				break;
			}
		}

		$this->assertTrue($p['done']);
		$this->assertSame($whole, $got, 'a finished run must be delivered whole before the client stops polling');
	}

	public function testALongLineWithNoNewlineIsCutOnACharacterBoundaryAtTheFirstPoll(): void
	{
		global $pfb;
		$text = str_repeat("\u{20AC}", 500000);	// 1,500,000 bytes, one line
		file_put_contents($pfb['runlog'], $text);

		$p = pfb_log_tail_payload('update', -1, FALSE);	// the run is over: the rest is flushed

		$this->assertTrue(mb_check_encoding($p['data'], 'UTF-8'), 'the first window must not start inside a character');
		$expected = "[ earlier output not shown ]\n\u{20AC}";
		$this->assertSame($expected, substr($p['data'], 0, strlen($expected)), 'the notice, then whole characters');
	}

	public function testFirstPollOfAHugeRunLogThatCannotBeOpenedShowsNothing(): void
	{
		global $pfb;
		// The run log name is a link to a log larger than the window: the open is refused, so there is
		// no output to say anything about, and the notice must not stand alone
		$target = $pfb['runlog'] . '.target';
		file_put_contents($target, str_repeat(str_repeat('w', 99) . "\n", 20000));	// 2,000,000 bytes
		@unlink($pfb['runlog']);
		symlink($target, $pfb['runlog']);
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = FALSE;

		try {
			$p = pfb_log_tail_payload('update', -1, FALSE);
		} finally {
			@unlink($pfb['runlog']);
			@unlink($target);
		}

		$this->assertSame('', $p['data'], 'an unreadable run log shows nothing, not the notice alone');
		$this->assertTrue($p['done']);
	}

	public function testFirstPollOfARunLogWithinTheWindowShowsItAllWithoutTheNotice(): void
	{
		global $pfb;
		file_put_contents($pfb['runlog'], "first row\nsecond row\n");
		$GLOBALS['pfb_test_valid_pids'][self::UPDATE_PID] = TRUE;

		$p = pfb_log_tail_payload('update', -1, FALSE);

		$this->assertSame("first row\nsecond row\n", $p['data'], 'a log within the window is shown whole, with no notice');
	}
}
