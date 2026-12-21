<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * An IP list delivered as a ZIP is turned into one entry per line: ", "
 * becomes "; " and every other comma a newline, except a comma after a '#' on
 * its line, which is part of a remark. Outside remarks the bytes stay those of
 * the sed | tr pipeline the rewrite replaced, at any chunk size, so the one-line
 * lists it exists for (StopForumSpam, myip.ms rows) come out unchanged. A DNSBL
 * ZIP is not rewritten at all (DownloadExtractedPayloadSanityTest).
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
			'one-line IP list, as bannedips'  => ['1.0.210.182,1.0.215.178,1.0.219.177,2001:db8::1'],
			'one IP per line, as listed_ip_N' => ["1.0.219.177\n1.52.237.170\n1.53.93.21\n"],
			'remark row, as myip.ms'          => ["1.0.136.29\t\t\t # 2018-11-12, node-1lp.example.net, THA, 2\n"],
			'CRLF remark header, as myip.ms'  => ["# URL: https://myip.ms/browse/blacklist\r\n#\r\n\n"],
		];
	}

	/**
	 * A comma after a '#' belongs to the remark and stays; the next line splits again.
	 *
	 * @return array<string, array{string, string}>
	 */
	public static function remarks(): array
	{
		return [
			'URL in a remark'            => ["1.2.3.4 # http://a.example/x,9.9.9.9,y\n", "1.2.3.4 # http://a.example/x,9.9.9.9,y\n"],
			'count in a header remark'   => ["# Total: 214,289 ip\n1.2.3.4,5.6.7.8\n", "# Total: 214,289 ip\n1.2.3.4\n5.6.7.8\n"],
			'entries split before #'     => ["1.2.3.4,5.6.7.8 # a,b\n", "1.2.3.4\n5.6.7.8 # a,b\n"],
			'comma blank still "; "'     => ["1.2.3.4 # a, b,c\n", "1.2.3.4 # a; b,c\n"],
			'remark comma at end of file' => ['1.2.3.4 # a,', '1.2.3.4 # a,'],
			'remark ends at LF'          => ["1.2.3.4 #\r\n5.6.7.8,9.9.9.9\r\n", "1.2.3.4 #\r\n5.6.7.8\n9.9.9.9\r\n"],
			'a lone CR is not a line end' => ["1.2.3.4 # a\rb,c\n", "1.2.3.4 # a\rb,c\n"],
		];
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('remarks')]
	public function testACommaInARemarkStaysOnItsLineAtEveryChunkSize(string $in, string $expected): void
	{
		foreach ([1, 2, 3, 5, 1048576] as $chunk) {
			$p = "{$this->dir}/m.txt";
			file_put_contents($p, $in);
			$this->assertTrue(pfb_zip_comma_rewrite($p, $chunk));
			$this->assertSame($expected, file_get_contents($p), "chunk {$chunk}");
		}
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
		$this->assertSame(1, preg_match('/if\s*\(\$zip_split_commas\s*&&\s*!pfb_zip_comma_rewrite\(\$staged\)\)\s*\{\s*return\s/', $code), 'a failed rewrite must fail the publication');
		$this->assertSame(0, preg_match('/not masked by the trailing\s*\/\/ tr \(issue #819\)/', $code));
	}
}
