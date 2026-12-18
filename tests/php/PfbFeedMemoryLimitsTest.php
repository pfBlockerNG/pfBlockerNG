<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Feed readers hold one line, one IP list and one converted file in memory, so
 * the content of a feed must not decide how much: a line over the cap is
 * skipped (and counted), a feed that collects more IP rows than the cap keeps
 * its previous IP files, and a UTF-16/32 feed converts in slices.
 */
#[CoversFunction('pfb_feed_fgets')]
#[CoversFunction('pfb_dnsbl_collect_feed_ip')]
#[CoversFunction('pfb_dnsbl_ip_rows_over_cap')]
#[CoversFunction('pfb_utf16_transcode_file')]
final class PfbFeedMemoryLimitsTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_mem_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb']['supp'] = PfbToggle::Off;
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
	}

	/** @return list<string> */
	private function readAll(string $content, int $max, ?int &$oversize): array
	{
		$p = "{$this->dir}/lines.txt";
		file_put_contents($p, $content);
		$h = fopen($p, 'rb');
		$out = [];
		$oversize = 0;
		while (($line = pfb_feed_fgets($h, $oversize, $max)) !== FALSE) {
			$out[] = $line;
		}
		fclose($h);
		return $out;
	}

	public function testTheDefaultLineCapIsOneMiB(): void
	{
		$this->assertSame(1048576, PFB_FEED_MAX_LINE_BYTES);
	}

	public function testOrdinaryLinesPassThroughUnchanged(): void
	{
		$lines = $this->readAll("a.example\nb.example\r\nlast", 64, $over);
		$this->assertSame(["a.example\n", "b.example\r\n", 'last'], $lines);
		$this->assertSame(0, $over);
	}

	public function testALineExactlyAtTheCapIsKept(): void
	{
		$line = str_repeat('a', 20);
		$lines = $this->readAll("{$line}\nnext\n", 20, $over);
		$this->assertSame(["{$line}\n", "next\n"], $lines);
		$this->assertSame(0, $over);
		$lines = $this->readAll($line, 20, $over);
		$this->assertSame([$line], $lines);
		$this->assertSame(0, $over);
	}

	public function testAnOverlongLineIsSkippedCountedAndTheNextLineSurvives(): void
	{
		$lines = $this->readAll(str_repeat('x', 100000) . "\nkeep.example\n", 64, $over);
		$this->assertSame(["\n", "keep.example\n"], $lines);
		$this->assertSame(1, $over);
	}

	public function testAnOverlongLastLineWithoutANewlineIsSkipped(): void
	{
		$lines = $this->readAll("keep.example\n" . str_repeat('y', 5000), 64, $over);
		$this->assertSame(["keep.example\n", "\n"], $lines);
		$this->assertSame(1, $over);
	}

	public function testALineJustOverTheCapIsSkippedWhateverTheReadSizeAlignment(): void
	{
		// 8191 is what one 8192-byte read returns; a cap that is not a multiple of it must still hold.
		foreach ([10000, 16382, 16383, 1048576] as $max) {
			foreach ([1, 2, 1000, 8190, 8191, 8192, 16382 - $max % 16382] as $extra) {
				$long = str_repeat('a', $max + $extra);
				$lines = $this->readAll("{$long}
keep
", $max, $over);
				$this->assertSame(["\n", "keep\n"], $lines, "max {$max} +{$extra} with newline");
				$this->assertSame(1, $over);
				$lines = $this->readAll($long, $max, $over);
				$this->assertSame(["\n"], $lines, "max {$max} +{$extra} at EOF");
				$this->assertSame(1, $over);
			}
		}
		// A line of exactly the cap, with and without its newline, is still kept.
		foreach ([10000, 16382] as $max) {
			$line = str_repeat('b', $max);
			$this->assertSame(["{$line}\n"], $this->readAll("{$line}\n", $max, $over));
			$this->assertSame([$line], $this->readAll($line, $max, $over));
			$this->assertSame(0, $over);
		}
	}

	public function testOneHugeLineDoesNotGrowMemory(): void
	{
		$p = "{$this->dir}/huge.txt";
		$fh = fopen($p, 'wb');
		for ($i = 0; $i < 64; $i++) {
			fwrite($fh, str_repeat('z', 1048576));
		}
		fwrite($fh, "\nok.example\n");
		fclose($fh);
		$h = fopen($p, 'rb');
		memory_reset_peak_usage();
		$before = memory_get_peak_usage(TRUE);
		$over = 0;
		$first = pfb_feed_fgets($h, $over);
		$second = pfb_feed_fgets($h, $over);
		fclose($h);
		$this->assertSame("\n", $first);
		$this->assertSame("ok.example\n", $second);
		$this->assertSame(1, $over);
		$this->assertLessThan(8 * 1048576, memory_get_peak_usage(TRUE) - $before);
	}

	public function testTheIpRowCapStopsCollectionAndIsReported(): void
	{
		$v4 = [];
		$v6 = [];
		$added = 0;
		for ($i = 1; $i <= 6; $i++) {
			if (pfb_dnsbl_collect_feed_ip("203.0.113.{$i}", "203.0.113.{$i}", FALSE, $v4, $v6, 4)) {
				$added++;
			}
		}
		$this->assertSame(4, $added);
		$this->assertCount(4, $v4);
		$this->assertTrue(pfb_dnsbl_ip_rows_over_cap($v4, $v6, 4));
		$this->assertFalse(pfb_dnsbl_ip_rows_over_cap($v4, $v6, 5));
	}

	public function testBothFamiliesShareTheIpRowCap(): void
	{
		$v4 = [];
		$v6 = [];
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('203.0.113.1', '203.0.113.1', FALSE, $v4, $v6, 2));
		$this->assertTrue(pfb_dnsbl_collect_feed_ip('2001:db8::1', '2001:db8::1', FALSE, $v4, $v6, 2));
		$this->assertFalse(pfb_dnsbl_collect_feed_ip('2001:db8::2', '2001:db8::2', FALSE, $v4, $v6, 2));
		$this->assertSame(1000000, PFB_DNSBL_IP_MAX_ROWS);
	}

	public function testAnOverCapFeedKeepsThePreviousIpFilesAndABelowCapFeedReplacesThem(): void
	{
		$base = "{$this->dir}/feed";
		$v4   = ['1.1.1.1', '2.2.2.2', '1.1.1.1'];
		$v6   = ['2001:db8::1'];
		$old  = static function (string $base): void {
			file_put_contents("{$base}_v4.ip", "9.9.9.9\n");
			file_put_contents("{$base}_v6.ip", "2001:db8::9\n");
		};

		// At the cap (four rows with the duplicate counted): both previous files stay as they were.
		$old($base);
		$atCap = pfb_dnsbl_ip_rows_over_cap($v4, $v6, 4);
		$this->assertTrue($atCap);
		$this->assertTrue(pfb_dnsbl_save_feed_ip_files(TRUE, $atCap, $base, $v4, $v6));
		$this->assertSame("9.9.9.9\n", file_get_contents("{$base}_v4.ip"));
		$this->assertSame("2001:db8::9\n", file_get_contents("{$base}_v6.ip"));

		// Below the cap: both files are replaced by the deduplicated rows.
		$old($base);
		$below = pfb_dnsbl_ip_rows_over_cap($v4, $v6, 5);
		$this->assertFalse($below);
		$this->assertTrue(pfb_dnsbl_save_feed_ip_files(TRUE, $below, $base, $v4, $v6));
		$this->assertSame("1.1.1.1\n2.2.2.2\n", file_get_contents("{$base}_v4.ip"));
		$this->assertSame("2001:db8::1\n", file_get_contents("{$base}_v6.ip"));

		// Below the cap and without IPv6 rows: that file goes, the other is rewritten.
		$old($base);
		$this->assertTrue(pfb_dnsbl_save_feed_ip_files(TRUE, FALSE, $base, ['3.3.3.3'], []));
		$this->assertSame("3.3.3.3\n", file_get_contents("{$base}_v4.ip"));
		$this->assertFileDoesNotExist("{$base}_v6.ip");
	}

	public function testEveryFeedParseLoopReadsThroughTheBoundedReader(): void
	{
		$apply = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(0, preg_match('/@?fgets\(\$fhandle\)/', $apply), 'a feed loop still reads an unbounded line');
		$this->assertSame(2, preg_match_all('/pfb_feed_fgets\(\$fhandle,\s*\$feed_oversize\)/', $apply));
		$this->assertSame(2, preg_match_all('/if\s*\(\$feed_oversize\s*>\s*0\)\s*\{[^}]*pfb_logger\(/s', $apply), 'skipped lines must be logged by both loops');
		// Each loop starts its own skipped-line count, set after the previous loop's last read.
		$last = -1;
		$this->assertSame(2, preg_match_all('/pfb_feed_fgets\(\$fhandle,\s*\$feed_oversize\)/', $apply, $reads, PREG_OFFSET_CAPTURE));
		foreach ($reads[0] as [, $at]) {
			$start = strrpos(substr($apply, 0, $at), '$feed_oversize = 0;');
			$this->assertNotFalse($start);
			$this->assertGreaterThan($last, $start, 'each loop starts its own skipped-line count');
			$last = $at;
		}
		$inc = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(0, preg_match('/\$line\s*=\s*@?fgets\(\$(?:handle|fh)\)/', $inc), 'a reader in pfblockerng.inc is unbounded');
		$this->assertStringNotContainsString('src_oversize', $inc, 'the staged NDJSON file is already capped; its reader keeps no counter');
		$this->assertSame(1, preg_match('/pfb_feed_fgets\(\$handle,\s*\$top1m_oversize\).*?if\s*\(\$top1m_oversize\s*>\s*0\)\s*\{\s*pfb_logger\(/s', $inc), 'TOP1M logs the lines it skips');
	}

	public function testTheParseLoopHandsTheOverCapVerdictStraightToTheSave(): void
	{
		$apply = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(1, preg_match_all('/pfb_dnsbl_save_feed_ip_files\(/', $apply), 'one save call site');
		$this->assertSame(1, preg_match('/\$ip_over_cap\s*=\s*pfb_dnsbl_ip_rows_over_cap\(\$domain_data_ip,\s*\$domain_data_ip6\);/', $apply, $m, PREG_OFFSET_CAPTURE), 'the verdict covers both families');
		$from = $m[0][1];
		$this->assertSame(1, preg_match('/pfb_dnsbl_save_feed_ip_files\(\$pfb_parse_ok,\s*\$ip_over_cap,\s*"\{\$pfbfolder\}\/\{\$header\}",\s*\$domain_data_ip,\s*\$domain_data_ip6\);/', $apply, $c, PREG_OFFSET_CAPTURE), 'the call passes the verdict, not a constant');
		$this->assertGreaterThan($from, $c[0][1]);
		$between = substr($apply, $from, $c[0][1] - $from);
		$this->assertDoesNotMatchRegularExpression('/unlink|rename|file_put_contents|fopen|fwrite/', $between, 'nothing touches the previous IP files between the verdict and the save');
		// The kept-files branch must be the helper's alone: no caller-side deletion after the call either.
		$after = substr($apply, $c[0][1], 1200);
		$this->assertDoesNotMatchRegularExpression('/@?unlink(_if_exists)?\([^;]*_v[46]\.ip/', $after, 'the caller never removes the IP files itself');
	}

	/** @return array<string, array{string, string}> */
	public static function encodings(): array
	{
		return [
			'UTF-16LE' => ['UTF-16LE', "\xFF\xFE"],
			'UTF-16BE' => ['UTF-16BE', "\xFE\xFF"],
			'UTF-32LE' => ['UTF-32LE', "\xFF\xFE\x00\x00"],
			'UTF-32BE' => ['UTF-32BE', "\x00\x00\xFE\xFF"],
		];
	}

	#[DataProvider('encodings')]
	public function testSliceConversionMatchesTheWholeFileResultAtEveryAlignment(string $enc, string $bom): void
	{
		$text = "ads.example.com\nb\u{00FC}cher.example\n\u{1F600}.example\n\u{10FFFF}x\n" . str_repeat("pad\u{1F4A9}\n", 9);
		$body = mb_convert_encoding($text, $enc, 'UTF-8');
		foreach ([4, 8, 12, 16, 20, 4096] as $slice) {
			$p = "{$this->dir}/feed.txt";
			file_put_contents($p, $bom . $body);
			$this->assertTrue(pfb_utf16_transcode_file($p, $slice), "slice {$slice}");
			$this->assertSame($text, file_get_contents($p), "slice {$slice}");
		}
	}

	public function testATruncatedFinalUnitConvertsLikeTheWholeFileCall(): void
	{
		$body = mb_convert_encoding("a.example\n\u{1F600}", 'UTF-16LE', 'UTF-8');
		$cut  = "\xFF\xFE" . substr($body, 0, -2);
		$expected = mb_convert_encoding(substr($cut, 2), 'UTF-8', 'UTF-16LE');
		$p = "{$this->dir}/cut.txt";
		file_put_contents($p, $cut);
		$this->assertTrue(pfb_utf16_transcode_file($p, 4));
		$this->assertSame($expected, file_get_contents($p));
	}

	public function testALargeUtf16FeedConvertsWithBoundedMemory(): void
	{
		$p  = "{$this->dir}/big.txt";
		$fh = fopen($p, 'wb');
		fwrite($fh, "\xFF\xFE");
		$row = mb_convert_encoding("0.0.0.0 ads.example.com\n", 'UTF-16LE', 'UTF-8');
		for ($i = 0; $i < 4; $i++) {
			fwrite($fh, str_repeat($row, 87381));
		}
		fclose($fh);
		memory_reset_peak_usage();
		$before = memory_get_peak_usage(TRUE);
		$this->assertTrue(pfb_utf16_transcode_file($p));
		$this->assertLessThan(16 * 1048576, memory_get_peak_usage(TRUE) - $before, 'conversion must run in slices');
		$this->assertSame(4 * 87381 * strlen("0.0.0.0 ads.example.com\n"), filesize($p));
	}
}
