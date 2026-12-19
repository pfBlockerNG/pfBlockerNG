<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * pfblockerng_log.php AJAX 'load' handler line-count guard (issue #1156;
 * issue #1261: exec("grep -c ^ ... 2>&1") is replaced by pfb_count_lines()).
 *
 * Before #1261, a removed-file race or unreadable path put grep's error
 * string into $linecnt, and PHP 8 comparing/subtracting that string against
 * an int was a TypeError hazard -- an `is_numeric($linecnt)` guard caught it.
 * pfb_count_lines() now returns ?int directly: no shell, no error string, so
 * the guard is a plain `$linecnt === NULL` check. Silently skipping the cap
 * would still be worse than failing: the fgets() loop would stream the WHOLE
 * file unbounded, defeating the 10k-line cap exactly when the count is
 * unknown -- so a NULL count must still answer with the handler's own '|2|'
 * error convention and stop.
 *
 * The file executes top-level code on include (needs a live pfSense
 * session -- $pfb, $_REQUEST routing, real file I/O) and cannot be
 * require()d off-appliance. The guard + cap block is extracted verbatim from
 * comment-free source into a callable oracle (the count injected as the argument, print
 * captured, exit becomes an early return), so the branch logic is exercised
 * behaviourally, not just shape-matched.
 *
 * Feature: a NULL line count fails loudly instead of fatal or unbounded
 *          streaming; numeric counts keep the 10k tail window
 *
 *   Scenario: numeric under/at the cap  -> no window, no error
 *   Scenario: numeric over the cap      -> window armed, skip count exact
 *   Scenario: NULL (read failure)       -> '|2|' error response, no window,
 *             no TypeError
 */
final class LogLinecountGuardTest extends TestCase
{
	private static string $src;

	public static function setUpBeforeClass(): void
	{
		$path = dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_log.php';
		$src = php_strip_whitespace($path);
		if ($src === '') {
			throw new RuntimeException('test bootstrap: failed to read comment-free pfblockerng_log.php');
		}
		self::$src = $src;

		// Oracle: the NULL guard block, exactly as committed. print -> capture, exit -> early
		// return, gettext stripped (plain PHP string stays). If extraction fails the guard
		// block changed shape -- fail loudly rather than skip.
		$start = strpos($src, 'if ($linecnt === NULL)');
		$end = strpos($src, '$maxcnt =', $start === FALSE ? 0 : $start);
		if (!function_exists('pfb_log_linecount_oracle') && $start !== FALSE && $end !== FALSE && $end > $start) {
			$block = substr($src, $start, $end - $start);
			$block = strtr($block, ['gettext(' => '(']);
			eval(
				'function pfb_log_linecount_oracle($linecnt) {'
				. ' $fhandle = fopen(\'php://memory\', \'r\');'
				. $block
				. ' return \'continued\'; }'
			);
		}
	}

	/** @return resource a stream of $lines numbered lines */
	private function lines(int $lines)
	{
		$fh = fopen('php://memory', 'w+');
		for ($i = 1; $i <= $lines; $i++) {
			fwrite($fh, "line {$i}\n");
		}
		rewind($fh);
		return $fh;
	}

	private function oracle(?int $linecnt): array
	{
		if (!function_exists('pfb_log_linecount_oracle')) {
			$this->fail('oracle extraction failed: the $linecnt === NULL guard block was not found in pfblockerng_log.php — see testNullGuardAnswersWithErrorConvention\'s source assertion');
		}
		$result = pfb_log_linecount_oracle($linecnt);
		return ($result === 'continued') ? array('', 'continued') : array($result, NULL);
	}

	// --------------------------------------------------------------------------
	// Source-shape vacuity guards (the oracle depends on these constructs)
	// --------------------------------------------------------------------------

	public function testLinecntAssignedFromPfbCountLinesExactlyOnce(): void
	{
		$count = preg_match_all('/\$linecnt\s*=\s*pfb_count_lines\(.*\);/', self::$src);
		$this->assertSame(
			1,
			$count,
			'expected exactly one pfb_count_lines() assignment in the AJAX load handler (issue #1261)'
		);
	}

	public function testNoExecGrepForkSurvivesForLinecnt(): void
	{
		$this->assertDoesNotMatchRegularExpression(
			'/\$linecnt\s*=\s*exec\(/',
			self::$src,
			'a $linecnt = exec(...) fork survives -- issue #1261 must replace it with pfb_count_lines()'
		);
	}

	public function testTheCountFeedsTheTailWindow(): void
	{
		$this->assertMatchesRegularExpression(
			'/pfb_log_read_window\([^;]*\$maxcnt[^;]*\$linecnt\)/',
			self::$src,
			'the verified count must reach the tail window that caps the view'
		);
	}

	public function testTheCountReadsTheOpenHandleWhateverTheNameNowHolds(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_count_handle_' . getmypid() . '_' . bin2hex(random_bytes(3));
		mkdir($dir, 0700, TRUE);
		$name = "{$dir}/log";
		file_put_contents($name, "a\nb\nc\n");
		$fh = fopen($name, 'rb');
		fread($fh, 4);	// the position is not at the start
		unlink($name);
		file_put_contents($name, "1\n2\n3\n4\n5\n6\n7\n");	// a different file under the same name

		try {
			$count = pfb_count_lines($name, $fh);
			$open = is_resource($fh);
		} finally {
			is_resource($fh) && fclose($fh);
			@unlink($name);
			@rmdir($dir);
		}

		$this->assertSame(3, $count, 'the handle that was checked is the one counted, from its start');
		$this->assertTrue($open, 'the caller keeps the handle');
	}

	public function testTheCountIsTakenOnTheOpenHandleNotByName(): void
	{
		$this->assertStringContainsString(
			'pfb_count_lines($path, $fhandle)',
			self::$src,
			'a second open by name would follow a link or park on a FIFO swapped in after the check'
		);
	}

	/**
	 * The red row for the loud-failure behaviour: on code that silently
	 * skips the cap for a NULL count, this shape is absent.
	 */
	public function testNullGuardAnswersWithErrorConvention(): void
	{
		$this->assertStringContainsString(
			'if ($linecnt === NULL) { @fclose($fhandle); return "|2|',
			self::$src,
			'a NULL $linecnt must answer with the handler\'s |2| error convention before any cap math'
		);
	}

	// --------------------------------------------------------------------------
	// Behavioural rows through the extracted oracle
	// --------------------------------------------------------------------------

	public function testNumericUnderCapKeepsFullView(): void
	{
		$w = pfb_log_read_window($this->lines(500), 10000, PFB_LOG_VIEW_MAX_BYTES, PFB_LOG_VIEW_LINE_MAX, 500);

		$this->assertFalse($w['lines_dropped'], 'the tail window must stay disarmed under the cap');
		$this->assertSame(500, $w['lines']);
		$this->assertStringStartsWith("line 1\n", $w['data']);
	}

	public function testNumericAtCapBoundaryKeepsFullView(): void
	{
		// Pins the comparison operator: exactly-at-cap is NOT over the cap.
		$w = pfb_log_read_window($this->lines(10000), 10000, PFB_LOG_VIEW_MAX_BYTES, PFB_LOG_VIEW_LINE_MAX, 10000);

		$this->assertFalse($w['lines_dropped'], 'exactly-at-cap must not arm the tail window (> not >=)');
		$this->assertStringStartsWith("line 1\n", $w['data']);
	}

	public function testNumericOverCapArmsTailWindowWithExactSkipCount(): void
	{
		$w = pfb_log_read_window($this->lines(10500), 10000, PFB_LOG_VIEW_MAX_BYTES, PFB_LOG_VIEW_LINE_MAX, 10500);

		$this->assertTrue($w['lines_dropped'], 'an over-cap count must arm the tail window');
		$this->assertStringStartsWith("line 501\n", $w['data'], 'skip count must be linecnt - maxcnt');
		$this->assertSame(10500, $w['lines']);
	}

	public function testTheByteCapNoticeSurvivesAnInLoopTrim(): void
	{
		// 4097 rows of 4096 bytes is 16.8 MB: the in-loop trim fires once and leaves the window
		// under the byte cap, and the notice flag must still be set.
		$fh = fopen('php://memory', 'w+');
		$row = str_repeat('A', 4095) . "\n";
		for ($i = 0; $i < 4097; $i++) {
			fwrite($fh, $row);
		}
		rewind($fh);

		$w = pfb_log_read_window($fh, 10000, PFB_LOG_VIEW_MAX_BYTES, PFB_LOG_VIEW_LINE_MAX, 4097);

		$this->assertLessThanOrEqual(PFB_LOG_VIEW_MAX_BYTES, strlen($w['data']));
		$this->assertTrue($w['bytes_dropped'], 'the reader must be told the byte cap dropped lines');
	}

	public function testNullReadFailureFailsLoudlyWithoutTypeErrorOrStreaming(): void
	{
		try {
			[$out, $continued] = $this->oracle(NULL);
		} catch (\TypeError $e) {
			$this->fail('a NULL line count must not reach the subtraction: ' . $e->getMessage());
		}

		$this->assertStringStartsWith(
			'|2|',
			$out,
			'a NULL line count must produce the |2| error response, got ' . var_export($out, TRUE)
		);
		$this->assertNotSame(
			'continued',
			$continued,
			'the handler must stop at the error response — reaching the cap logic means the unbounded-stream path is open'
		);
	}
}
