<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #5550: rows pfb_log_append() skips while a log stays locked leave a note in syslog.
 *
 * Scenario: another process keeps a log locked while rows are appended, then lets it go.
 * Given two rows appended while the log is locked and two after,
 * Then syslog has one line when the log starts being skipped, naming the log,
 * and one line with the count of skipped rows when a write to it works again; nothing else.
 */
#[CoversFunction('pfb_log_append')]
final class LogAppendSkipNoteTest extends TestCase
{
	private const WAIT_S = 0.05;

	private string $dir;

	/** @var resource|null */
	private $holder = NULL;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_log_append_note_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir), 'fixture: create the work folder');
		$GLOBALS['pfb_test_logger_calls'] = [];
	}

	protected function tearDown(): void
	{
		$this->unlock();
		rmdir_recursive($this->dir);
		$GLOBALS['pfb_test_logger_calls'] = [];
	}

	public function testALockedLogLeavesOneNoteWhenSkippingStartsAndOneWithTheCountWhenItEnds(): void
	{
		$log = $this->dir . '/ip_block.log';
		$this->assertTrue(pfb_log_append($log, "row 1\n", self::WAIT_S), 'fixture: an unlocked log is written');
		$this->assertSame([], $this->notes(), 'an unlocked log leaves no note');

		$this->lock($log);
		$this->assertFalse(pfb_log_append($log, "row 2\n", self::WAIT_S), 'fixture: a row is skipped while the log is locked');
		$this->assertFalse(pfb_log_append($log, "row 3\n", self::WAIT_S), 'fixture: a row is skipped while the log is locked');
		$started = $this->notes();
		$this->assertCount(1, $started, "one note when the log starts being skipped\nnotes:\n" . implode("\n", $started));
		$this->assertStringContainsString($log, $started[0], 'the note names the log');

		$this->unlock();
		$this->assertTrue(pfb_log_append($log, "row 4\n", self::WAIT_S), 'fixture: the log is written once it is free');
		$this->assertTrue(pfb_log_append($log, "row 5\n", self::WAIT_S), 'fixture: the log is written once it is free');
		$notes = $this->notes();
		$this->assertCount(2, $notes, "one more note when writes work again, and none after\nnotes:\n" . implode("\n", $notes));
		$this->assertStringContainsString($log, $notes[1], 'the second note names the log');
		$this->assertMatchesRegularExpression('/\b2 rows\b/', $notes[1], 'the second note has the count of skipped rows');
		$this->assertSame("row 1\nrow 4\nrow 5\n", (string) file_get_contents($log), 'the log has the rows written, without the skipped ones');
	}

	/**
	 * Scenario: one log stays locked, another one is written meanwhile.
	 * Then the note is only for the locked log, and writing the other log does not end it.
	 */
	public function testEachLogHasItsOwnNote(): void
	{
		$locked = $this->dir . '/ip_block.log';
		$free = $this->dir . '/unified.log';
		$this->lock($locked);
		$this->assertFalse(pfb_log_append($locked, "row 1\n", self::WAIT_S), 'fixture: a row is skipped while the log is locked');
		$this->assertTrue(pfb_log_append($free, "row 1\n", self::WAIT_S), 'fixture: the other log is written');
		$notes = $this->notes();
		$this->assertCount(1, $notes, "only the locked log has a note\nnotes:\n" . implode("\n", $notes));
		$this->assertStringContainsString($locked, $notes[0], 'the note names the locked log');

		$this->unlock();
		$this->assertTrue(pfb_log_append($locked, "row 2\n", self::WAIT_S), 'fixture: the log is written once it is free');
		$notes = $this->notes();
		$this->assertCount(2, $notes, "the locked log's second note comes when it is written again\nnotes:\n" . implode("\n", $notes));
		$this->assertStringContainsString($locked, $notes[1], 'the second note names the locked log');
		$this->assertMatchesRegularExpression('/\b1 row\b/', $notes[1], 'the second note has the count of skipped rows');
	}

	/**
	 * Scenario: a log trim holds the lock of the log while the daemon wants to write rows to it.
	 * Then the rows skipped meanwhile leave the same two notes, and the trim itself is as it was.
	 */
	public function testRowsSkippedDuringALogTrimLeaveTheNotes(): void
	{
		$log = $this->dir . '/unified.log';
		file_put_contents($log, "row 1\nrow 2\nrow 3\n");
		$skipped = [];
		// The line cap keeps the lock from its first read to its copy back; the age step runs in between.
		pfb_log_trim_one($log, 2, 1, 'field0', 0, function () use ($log, &$skipped): bool {
			$skipped[] = pfb_log_append($log, "row 4\n", self::WAIT_S);
			$skipped[] = pfb_log_append($log, "row 5\n", self::WAIT_S);
			return TRUE;
		});
		$this->assertSame([FALSE, FALSE], $skipped, 'fixture: the trim holds the lock while its age step runs');
		$this->assertCount(1, $this->notes(), "one note while the trim runs\nnotes:\n" . implode("\n", $this->notes()));

		$this->assertTrue(pfb_log_append($log, "row 6\n", self::WAIT_S), 'the log is written after the trim');
		$notes = $this->notes();
		$this->assertCount(2, $notes, "one more note after the trim\nnotes:\n" . implode("\n", $notes));
		$this->assertMatchesRegularExpression('/\b2 rows\b/', $notes[1], 'the second note has the count of skipped rows');
		$this->assertSame("row 2\nrow 3\nrow 6\n", (string) file_get_contents($log), 'the trim kept the last two rows');
	}

	/** @return list<string> */
	private function notes(): array
	{
		return array_values(array_map(
			static fn (array $call): string => $call['message'],
			$GLOBALS['pfb_test_logger_calls'] ?? []
		));
	}

	private function lock(string $path): void
	{
		$this->holder = fopen($path, 'c');
		$this->assertIsResource($this->holder, 'fixture: open the log to lock it');
		$this->assertTrue(flock($this->holder, LOCK_EX | LOCK_NB), 'fixture: lock the log');
	}

	private function unlock(): void
	{
		if (is_resource($this->holder)) {
			flock($this->holder, LOCK_UN);
			fclose($this->holder);
		}
		$this->holder = NULL;
	}
}
