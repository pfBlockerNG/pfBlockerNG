<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The Log Browser opens only regular files and reads them within fixed bounds.
 *
 * pfb_log_open_regular() refuses a link, a FIFO, a directory or a device at the name, and
 * confirms the opened handle is the same file the name showed (no swap between the check
 * and the open). pfb_log_view_line() returns one line at a time with the line length capped,
 * so a feed that inflates a file to one huge line cannot exhaust PHP memory.
 * pfb_log_keep_tail() trims a collected window to its last bytes on a line start.
 */
#[CoversFunction('pfb_log_open_regular')]
#[CoversFunction('pfb_log_view_line')]
#[CoversFunction('pfb_log_keep_tail')]
final class LogReaderBoundsTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_logread_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0700, TRUE);
	}

	protected function tearDown(): void
	{
		foreach (glob($this->dir . '/*') ?: [] as $path) {
			@unlink($path);
		}
		@rmdir($this->dir);
	}

	public function testRegularFileIsOpenedForReading(): void
	{
		file_put_contents("{$this->dir}/a.log", "hello\n");

		$fh = pfb_log_open_regular("{$this->dir}/a.log");

		$this->assertIsResource($fh);
		$this->assertSame("hello\n", fgets($fh));
		fclose($fh);
	}

	public function testLinkAtTheNameIsRefused(): void
	{
		file_put_contents("{$this->dir}/target", "secret\n");
		symlink("{$this->dir}/target", "{$this->dir}/a.log");

		$this->assertFalse(pfb_log_open_regular("{$this->dir}/a.log"), 'a link must never be followed');
	}

	public function testFifoAtTheNameIsRefusedWithoutBlocking(): void
	{
		$this->assertTrue(posix_mkfifo("{$this->dir}/a.log", 0600), 'could not create the FIFO');

		$this->assertFalse(pfb_log_open_regular("{$this->dir}/a.log"), 'a FIFO must be refused, not opened');
		$this->assertFalse(pfb_log_open_regular("{$this->dir}/a.log", 'r+n'), 'also for the clear mode');
	}

	public function testDirectoryAndAbsentNamesAreRefused(): void
	{
		mkdir("{$this->dir}/d");

		$this->assertFalse(pfb_log_open_regular("{$this->dir}/d"));
		$this->assertFalse(pfb_log_open_regular("{$this->dir}/missing"));
		@rmdir("{$this->dir}/d");
	}

	public function testReadLineReturnsShortLinesWhole(): void
	{
		file_put_contents("{$this->dir}/a.log", "one\ntwo\nlast");
		$fh = pfb_log_open_regular("{$this->dir}/a.log");

		$this->assertSame("one\n", pfb_log_view_line($fh));
		$this->assertSame("two\n", pfb_log_view_line($fh));
		$this->assertSame('last', pfb_log_view_line($fh), 'an unterminated final line is a line');
		$this->assertFalse(pfb_log_view_line($fh), 'EOF');
		fclose($fh);
	}

	public function testReadLineKeepsALineOfExactlyTheCapWhole(): void
	{
		$exact = str_repeat('A', 64);
		file_put_contents("{$this->dir}/a.log", $exact . "\n" . $exact);	// one with its newline, one at EOF
		$fh = pfb_log_open_regular("{$this->dir}/a.log");

		$this->assertSame($exact . "\n", pfb_log_view_line($fh, 64), 'a line of exactly the cap is not truncated');
		$this->assertSame($exact, pfb_log_view_line($fh, 64), 'nor at the end of the file');
		fclose($fh);

		file_put_contents("{$this->dir}/b.log", str_repeat('B', 65) . "\n");
		$fh = pfb_log_open_regular("{$this->dir}/b.log");
		$this->assertStringContainsString('[line truncated]', (string) pfb_log_view_line($fh, 64), 'one byte over the cap is truncated');
		fclose($fh);
	}

	public function testReadLineCapsAnOverlongLineAndResumesAtTheNextOne(): void
	{
		file_put_contents("{$this->dir}/a.log", str_repeat('A', 100000) . "\nshort\n");
		$fh = pfb_log_open_regular("{$this->dir}/a.log");

		$long = pfb_log_view_line($fh);
		$next = pfb_log_view_line($fh);

		$this->assertLessThanOrEqual(8192, strlen($long), 'the stored excerpt is bounded');
		$this->assertStringStartsWith('AAAA', $long);
		$this->assertStringContainsString('[line truncated]', $long, 'the cut is visible to the reader');
		$this->assertStringEndsWith("\n", $long);
		$this->assertSame("short\n", $next, 'the rest of the long line is skipped, not replayed as lines');
		fclose($fh);
	}

	public function testKeepTailTrimsToTheLastWholeLines(): void
	{
		$data = "aaaa\nbbbb\ncccc\ndddd\n";

		$this->assertSame($data, pfb_log_keep_tail($data, 100), 'under the cap nothing changes');
		$this->assertSame("cccc\ndddd\n", pfb_log_keep_tail($data, 12), 'a line cut by the window is dropped whole');
		$this->assertSame('', pfb_log_keep_tail("aaaa\n", 2), 'a single line larger than the window leaves nothing');
	}
}
