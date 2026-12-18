<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The ZIP feed arm turns a comma-separated member into one entry per line:
 * ", " becomes "; " and every other comma a newline. That rewrite must run
 * over bounded chunks (a one-line member must not be buffered whole) and give
 * the same bytes as the sed | tr pipeline it replaces.
 */
#[CoversFunction('pfb_zip_comma_rewrite')]
final class ZipCommaRewriteTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_zcr_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/{,.}*", GLOB_BRACE) ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
	}

	private function reference(string $in): string
	{
		$p = "{$this->dir}/ref.in";
		file_put_contents($p, $in);
		return (string) shell_exec("LC_ALL=C sed 's/,[[:space:]]/; /g' " . escapeshellarg($p) . " | tr ',' '\\n'");
	}

	/** @return array<string, array{string}> */
	public static function samples(): array
	{
		return [
			'plain list'           => ["a.example,b.example,c.example\n"],
			'comma space'          => ["a.example, b.example,c.example\n"],
			'comma tab'            => ["a,\tb,c\n"],
			'comma CR (CRLF list)' => ["a,\r\nb,\r\n"],
			'comma form feed'      => ["a,\fb,c\n"],
			'comma vertical tab'   => ["a,\x0Bb,c\n"],
			'comma at line end'    => ["a,\nb,\n"],
			'comma then newline'   => ["a, \nb\n"],
			'no trailing newline'  => ['a,b, c'],
			'empty'                => [''],
			'only commas'          => [',,, ,'],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('samples')]
	public function testMatchesTheSedTrPipelineAtEveryChunkSize(string $in): void
	{
		$expected = $this->reference($in);
		foreach ([1, 2, 3, 5, 1048576] as $chunk) {
			$p = "{$this->dir}/m.txt";
			file_put_contents($p, $in);
			$this->assertTrue(pfb_zip_comma_rewrite($p, $chunk));
			$this->assertSame($expected, file_get_contents($p), "chunk {$chunk}");
		}
	}

	public function testALongSingleLineKeepsMemoryBounded(): void
	{
		$p  = "{$this->dir}/big.txt";
		$fh = fopen($p, 'w');
		for ($i = 0; $i < 64; $i++) {
			fwrite($fh, str_repeat('a.example, b.example,', 49152));
		}
		fclose($fh);
		memory_reset_peak_usage();
		$before = memory_get_peak_usage(TRUE);
		$this->assertTrue(pfb_zip_comma_rewrite($p));
		$growth = memory_get_peak_usage(TRUE) - $before;
		$this->assertLessThan(16 * 1048576, $growth, 'a 64 MiB one-line member must not be held in memory');
		$this->assertSame(64 * 49152 * 21, filesize($p));
	}

	public function testTheRewriteLeavesNoSecondCopyBehind(): void
	{
		$p = "{$this->dir}/m.txt";
		file_put_contents($p, str_repeat("a, b,c\n", 1000));
		$this->assertTrue(pfb_zip_comma_rewrite($p, 7));
		$this->assertSame(['m.txt'], array_values(array_diff(scandir($this->dir) ?: [], ['.', '..'])));
	}

	public function testAMissingFileFails(): void
	{
		$this->assertFalse(pfb_zip_comma_rewrite("{$this->dir}/none.txt"));
	}

	public function testTheZipArmNoLongerPipesThroughSed(): void
	{
		$code = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertFalse(str_contains($code, "/usr/bin/sed 's/,[[:space:]]/; /g'"), 'the sed stage buffers a whole line');
		$this->assertSame(1, preg_match('/if\s*\(!pfb_zip_comma_rewrite\(\$staged\)\)\s*\{\s*return\s/', $code), 'a failed rewrite must fail the publication');
		$this->assertSame(0, preg_match('/not masked by the trailing\s*\/\/ tr \(issue #819\)/', $code));
	}
}
