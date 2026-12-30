<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6433: for a log of more than 10,000 lines, Logs says that it shows the last 10,000 lines, and it shows exactly those.
 *
 * The page runs its 'load' answer as top-level code, so the cap and the read loop are taken from the page as they are written
 * and run on a real file.
 */
final class LogTailWindowTest extends TestCase
{
	private const PAGE = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_log.php';

	private string $file;

	protected function setUp(): void
	{
		$this->file = sys_get_temp_dir() . '/pfb_log_tail_' . bin2hex(random_bytes(6)) . '.log';
	}

	protected function tearDown(): void
	{
		@unlink($this->file);
	}

	/** @return array<string, array{0: int, 1: int, 2: string, 3?: bool}> lines in the file, lines shown, the first line shown, a line feed at the end */
	public static function logs(): array
	{
		return [
			'one line below the cap' => [9999, 9999, 'line 1'],
			'exactly the cap' => [10000, 10000, 'line 1'],
			'one line over the cap' => [10001, 10000, 'line 2'],
			'well over the cap' => [10250, 10000, 'line 251'],
			'one line over the cap, no line feed at the end' => [10001, 10000, 'line 2', FALSE],
		];
	}

	#[DataProvider('logs')]
	public function testALogShowsAtMostItsLastTenThousandLines(int $lines, int $shown, string $first, bool $lineFeedAtTheEnd = TRUE): void
	{
		$text = '';
		for ($i = 1; $i <= $lines; $i++) {
			$text .= "line {$i}\n";
		}
		file_put_contents($this->file, $lineFeedAtTheEnd ? $text : rtrim($text, "\n"));

		$data = explode("\n", rtrim($this->loaded(pfb_count_lines($this->file)), "\n"));

		$this->assertCount($shown, $data);
		$this->assertSame($first, $data[0]);
		$this->assertSame("line {$lines}", end($data));
	}

	/** The text the page gives its script for a file of $linecnt lines. */
	private function loaded(int $linecnt): string
	{
		$src = php_strip_whitespace(self::PAGE);
		$start = strpos($src, '$maxcnt = 10000; $validate');
		$end = strpos($src, 'if ($linecnt > 0)', (int) $start);
		$this->assertTrue($start !== FALSE && $end !== FALSE, 'the cap and the read loop of the load answer were found');
		$fhandle = fopen($this->file, 'r');
		$this->assertIsResource($fhandle);
		try {
			eval(substr($src, $start, $end - $start));
		} finally {
			fclose($fhandle);
		}
		/** @var string $data set by the page's loop */
		return $data;
	}
}
