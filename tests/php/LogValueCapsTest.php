<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A value from a feed, a server or a DNS reply is logged as a short, single-line excerpt.
 *
 * pfb_filter() wrote rejected values into the error log in full, and a newline inside a
 * value started a new log line. pfb_failures() then counted any line that merely held "FAIL" and
 * loaded every such line into memory. The IP parser logged one notice per entry, and a
 * failed DNSBL download left a copy of the feed in /tmp.
 *
 * Intent pinned here: one excerpt helper (control characters shown escaped, a length cap
 * with the full size named) used by the filter's rejections; the failure counter reads only
 * genuine "Download FAIL" lines and holds one capped line at a time; parse notices stop at
 * a per-feed budget with one summary; legacy debug copies are swept.
 */
final class LogValueCapsTest extends TestCase
{
	/** @var list<string> */
	private array $cleanup = [];

	protected function tearDown(): void
	{
		foreach ($this->cleanup as $path) {
			@unlink($path);
		}
		$this->cleanup = [];
	}

	private function errLogFile(): string
	{
		$path = sys_get_temp_dir() . '/pfb_valuecaps_errlog_' . uniqid('', true);
		$this->cleanup[] = $path;
		return $path;
	}

	/** Run $exercise with the error log pointed at a fresh file; return what it wrote. */
	private function errLogAfter(callable $exercise): string
	{
		$prev = $GLOBALS['pfb']['errlog'] ?? null;
		$path = $this->errLogFile();
		$GLOBALS['pfb']['errlog'] = $path;
		try {
			$exercise();
			return file_exists($path) ? (string) file_get_contents($path) : '';
		} finally {
			$GLOBALS['pfb']['errlog'] = $prev;
		}
	}

	public function testControlCharactersInARejectedValueNeverStartALogLine(): void
	{
		$multiline = "x\n\n [ otherfeed - otherhdr ] Download FAIL\n";

		$log = $this->errLogAfter(function () use ($multiline): void {
			pfb_filter($multiline, PFB_FILTER_ON_OFF, 'widget');
		});

		$this->assertStringNotContainsString("Download FAIL\n", $log, 'the value must not produce a failure line of its own');
		$this->assertSame(1, substr_count(trim($log), 'widget'), 'one rejection is one log entry');
		$this->assertSame(0, substr_count(trim($log), "\n"), 'the logged value stays on a single line');
		$this->assertStringContainsString('\x0A', $log, 'a newline is shown as an escape, not written');
	}

	public function testALongRejectedValueIsLoggedAsAShortExcerptNamingItsSize(): void
	{
		$log = $this->errLogAfter(function (): void {
			pfb_filter(str_repeat('A', 1500000), PFB_FILTER_ON_OFF, 'widget');
		});

		$this->assertLessThan(1000, strlen($log), 'a megabyte value must not reach the log in full');
		$this->assertStringContainsString(str_repeat('A', PFB_FILTER_LOG_VALUE_MAX) . ' ... (1500000 bytes)', $log, 'the excerpt keeps the pfb_filter() limit and names the real size');
		$this->assertStringNotContainsString(str_repeat('A', PFB_FILTER_LOG_VALUE_MAX + 1), $log, 'and no more');
		$this->assertSame(256, PFB_FILTER_LOG_VALUE_MAX, 'every shipped feed URL fits');
	}

	public function testALongValueWithAControlCharacterIsCappedToo(): void
	{
		$log = $this->errLogAfter(function (): void {
			pfb_filter(str_repeat('B', 600000) . "\x07", PFB_FILTER_WORD, 'widget');
		});

		$this->assertLessThan(1000, strlen($log));
		$this->assertStringContainsString('Control characters found', $log);
	}

	/** @return array<string, array{string, int, string}> value, filter type, message */
	public static function rejectedFeedUrls(): array
	{
		return [
			'a feed URL with a tab' => ["https://feed.example/x/SECRET/hostfile.txt?token=SECRET\t", PFB_FILTER_URL, 'Control characters found'],
			'a feed URL with the format Whois' => ['https://feed.example/x/SECRET/hostfile.txt?token=SECRET', PFB_FILTER_DOMAIN, 'Failed validation'],
			'a feed URL with the format GeoIP' => ['https://feed.example/x/SECRET/hostfile.txt?token=SECRET', PFB_FILTER_WORD, 'Failed validation'],
			'the same without a scheme' => ['feed.example?token=SECRET', PFB_FILTER_DOMAIN, 'Failed validation'],
			'an rsync login with the format ASN' => ['user:SECRET@feed.example::module', PFB_FILTER_ALNUM, 'Failed validation'],
		];
	}

	/** A feed URL can hold a key, and these two rejections come before or instead of the URL checks (#6288). */
	#[DataProvider('rejectedFeedUrls')]
	public function testARejectedFeedUrlIsLoggedWithoutItsSecrets(string $value, int $type, string $message): void
	{
		$log = $this->errLogAfter(function () use ($value, $type): void {
			pfb_filter($value, $type, 'Category_edit');
		});

		$this->assertStringContainsString($message, $log);
		$this->assertStringContainsString('feed.example', $log, 'the line still says which feed was rejected');
		$this->assertStringNotContainsString('SECRET', $log);
	}

	/** @return array<string, array{string}> */
	public static function credentialReferences(): array
	{
		return ['maxmind_key' => ['maxmind_key'], 'asn_token' => ['asn_token'], 'top1m_token' => ['top1m_token']];
	}

	/** A stored key, from an imported configuration, is refused for a control character without being logged (#6298). */
	#[DataProvider('credentialReferences')]
	public function testARefusedCredentialWithAControlCharacterIsNotLogged(string $reference): void
	{
		$log = $this->errLogAfter(static function () use ($reference): void {
			pfb_filter("SEC\tRET", PFB_FILTER_TOKEN, $reference);
		});

		$this->assertStringContainsString("{$reference} Control characters found [ [redacted] ]", $log);
		$this->assertStringNotContainsString('SEC', $log);
		$this->assertStringNotContainsString('RET', $log);
	}

	public function testExcerptHelperEscapesControlsAndKeepsMultibyteWhole(): void
	{
		$this->assertSame('a\x09b\x0Ac\x1B', pfb_log_value("a\tb\nc\x1B"));
		$this->assertSame('plain text', pfb_log_value('plain text'));
		$cut = pfb_log_value(str_repeat("\u{00E9}", 400), 201);
		$this->assertSame(str_repeat("\u{00E9}", 100) . ' ... (800 bytes)', $cut, 'the cut keeps whole characters and names the real size');
		$this->assertSame('&lt;b&gt;', pfb_log_value('<b>'), 'HTML is escaped like the surrounding log lines');
		$this->assertSame('?x?', pfb_log_value("\u{202E}x\u{2028}"), 'direction controls and line separators are masked');
	}

	public function testInvalidBytesElsewhereDoNotSwitchTheCleanUpOff(): void
	{
		$value = "\xFF\xFE\x1B\u{202E}x\u{2028}\u{FEFF}\u{0085}\n";

		$logged = pfb_log_value($value);

		$this->assertSame("\u{FFFD}\u{FFFD}\\x1B?x??\\x85\\x0A", $logged, 'controls, direction marks, separators and the BOM are masked even next to invalid UTF-8');
	}

	public function testCsvSinkExcerptIsNotHtmlEscaped(): void
	{
		$this->assertSame('<a href="x">&', pfb_log_value('<a href="x">&', 200, FALSE), 'a CSV sink is escaped where it is shown, once');
		$this->assertSame('x\x0Ay', pfb_log_value("x\ny", 200, FALSE), 'controls are still masked');
	}

	// ---- the pfb_filter() rejections that quoted the value in full --------------------------

	public function testTheMimeCompareRejectionLogsAnExcerptOfAnOversizedPath(): void
	{
		$longpath = "/nonexistent/" . str_repeat('P', 5000) . " [ unrelated - hdr ] Download FAIL";

		$log = $this->errLogAfter(function () use ($longpath): void {
			pfb_filter(array($longpath, 'text/plain'), PFB_FILTER_FILE_MIME_COMPARE, 'widget');
		});

		$this->assertLessThan(1000, strlen($log));
		$this->assertStringContainsString('(file missing)', $log);
		$this->assertStringNotContainsString("Download FAIL\n", $log);
		$this->assertSame(0, substr_count(trim($log), "\n"));
	}

	public function testTheFileNotFoundRejectionLogsAnExcerptOfAnOversizedPath(): void
	{
		$longpath = "/nonexistent/" . str_repeat('Q', 5000);

		$log = $this->errLogAfter(function () use ($longpath): void {
			pfb_filter(array('legacy', $longpath, 'http://example.invalid/'), PFB_FILTER_FILE_MIME, 'widget');
		});

		$this->assertLessThan(1000, strlen($log));
		$this->assertStringContainsString('Downloaded file not found', $log);
		$this->assertStringContainsString(substr($longpath, 0, PFB_FILTER_LOG_VALUE_MAX) . ' ... (5013 bytes)', $log, 'the excerpt keeps the pfb_filter() limit and names the real size');
	}

	public function testTheSourceHoldsNoRawHtmlspecialcharsOnAFilterRejectionPath(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($src, 'function pfb_filter(');
		$this->assertNotFalse($start);
		$end = strpos($src, "\nfunction ", $start + 10);
		$body = substr($src, $start, $end - $start);

		preg_match_all('/pfb_logger\([^;]*htmlspecialchars\(/', $body, $hits);

		$this->assertSame(array(), $hits[0], 'a value quoted in a rejection goes through pfb_log_value(), which also caps and masks it');
	}

	// ---- pfb_failures(): only real failure lines, one capped line at a time ----------

	private function failuresFrom(string $errlog_contents): array
	{
		global $pfb;
		$path = $this->errLogFile();
		file_put_contents($path, $errlog_contents);
		$prev = $pfb['errlog'] ?? null;
		$pfb['errlog'] = $path;
		try {
			pfb_failures();
			return $pfb['failed'];
		} finally {
			$pfb['errlog'] = $prev;
		}
	}

	public function testOnlyGenuineDownloadFailLinesFromTodayAreCounted(): void
	{
		$today = date('Y-m-d');
		$log  = "{$today} 01:02:03  [ ListA - feed1 ] Download FAIL\n";
		$log .= "{$today} 01:02:04  [ ListA - feed1 ] Download FAIL\n";
		$log .= "{$today} 01:02:05  [ ListB - feed2 ] Download FAIL\n";
		$log .= "2020-01-01 01:02:05  [ ListB - feed2 ] Download FAIL\n";
		$log .= "{$today} 01:02:06 widget Invalid on/off [ feed3 FAIL x ]\n";
		$log .= "{$today} 01:02:07 DNSBL Update FAIL  *** feed4 ***\n";

		$failed = $this->failuresFrom($log);

		$this->assertSame(['feed1' => 2, 'feed2' => 1], $failed);
	}

	public function testAHugeLineDoesNotEnterMemoryWhole(): void
	{
		$today = date('Y-m-d');
		$log = "{$today} 01:02:03  [ ListA - feed1 ] Download FAIL\n"
			. "{$today} 01:02:04 widget Invalid on/off [ " . str_repeat('FAIL ', 4000000) . "]\n"
			. "{$today} 01:02:05  [ ListA - feed1 ] Download FAIL\n";
		gc_collect_cycles();
		memory_reset_peak_usage();
		$before = memory_get_peak_usage(true);

		$failed = $this->failuresFrom($log);
		$delta = memory_get_peak_usage(true) - $before;
		unset($log);

		$this->assertSame(['feed1' => 2], $failed, 'the real failures around the huge line are still counted');
		$this->assertLessThan(8 * 1048576, $delta, 'the 20 MB line must not be loaded into memory');
	}

	// ---- parse notices: a per-feed budget with one summary ---------------------------

	public function testParseNoticesStopAtTheFeedBudgetWithOneSummary(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		$prev = $pfb['log'] ?? null;
		$pfb['log'] = $path;
		try {
			$budget = ['shown' => 0, 'dropped' => 0];
			for ($i = 0; $i < 400; $i++) {
				pfb_log_feed_notices(["\n  IP literal decoded: [ 010.0.0.{$i} ] -> [ 8.0.0.{$i} ]"], $budget);
			}
			pfb_log_feed_notices_summary($budget);
			$log = (string) file_get_contents($path);
		} finally {
			$pfb['log'] = $prev;
		}

		$this->assertSame(PFB_PARSE_NOTICE_MAX, substr_count($log, 'IP literal decoded'));
		$this->assertSame(400 - PFB_PARSE_NOTICE_MAX, $budget['dropped']);
		$this->assertSame(1, substr_count($log, 'further parse notices'), 'one summary line names the rest');
		$this->assertStringContainsString((string) (400 - PFB_PARSE_NOTICE_MAX), $log);
	}

	public function testAnOversizedNoticeIsClippedToo(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		$prev = $pfb['log'] ?? null;
		$pfb['log'] = $path;
		try {
			$budget = ['shown' => 0, 'dropped' => 0];
			pfb_log_feed_notices(["\n  IP literal decoded: [ " . str_repeat('0', 900000) . " ] -> [ 0.0.0.0 ]"], $budget);
			$log = (string) file_get_contents($path);
		} finally {
			$pfb['log'] = $prev;
		}

		$this->assertLessThan(2000, strlen($log));
	}

	public function testANoticeFromTheFeedParserUsesTheFeedBudgetWhenOneIsOpen(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		$prev = [$pfb['log'] ?? null, $pfb['feed_notice_budget'] ?? null];
		$pfb['log'] = $path;
		$pfb['feed_notice_budget'] = array();
		try {
			for ($i = 0; $i < 300; $i++) {
				pfb_log_feed_notice("\n  IP literal decoded: [ 010.0.0.{$i} ] -> [ 8.0.0.{$i} ]");
			}
			$kept = $pfb['feed_notice_budget'];
			unset($pfb['feed_notice_budget']);
			pfb_log_feed_notice("\n  after the feed");
			$log = (string) file_get_contents($path);
		} finally {
			[$pfb['log'], $pfb['feed_notice_budget']] = $prev;
			if ($pfb['feed_notice_budget'] === null) {
				unset($pfb['feed_notice_budget']);
			}
		}

		$this->assertSame(PFB_PARSE_NOTICE_MAX, substr_count($log, 'IP literal decoded'));
		$this->assertSame(300 - PFB_PARSE_NOTICE_MAX, $kept['dropped']);
		$this->assertStringContainsString('after the feed', $log, 'with no budget open a notice is written straight away');
	}

	public function testANoticeCarryingAControlCharacterCannotStartALine(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		$prev = $pfb['log'] ?? null;
		$pfb['log'] = $path;
		try {
			$budget = array();
			pfb_log_feed_notices(array("\n  IDN converted: [ a\n[ unrelated - hdr ] Download FAIL ]  "), $budget);
			$log = (string) file_get_contents($path);
		} finally {
			$pfb['log'] = $prev;
		}

		$this->assertStringNotContainsString("\n[ unrelated", $log);
		$this->assertStringContainsString('\x0A[ unrelated', $log);
	}

	public function testApplyOpensAndClosesTheDnsblNoticeBudgetAroundEachFeed(): void
	{
		$apply = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');

		$this->assertSame(1, substr_count($apply, "\$pfb['feed_notice_budget'] = array();"), 'one budget opened per DNSBL feed');
		$this->assertSame(1, substr_count($apply, 'pfb_log_feed_notices_summary($pfb[\'feed_notice_budget\']);'));
		$this->assertSame(3, substr_count($apply, 'pfb_log_feed_notice("'), 'the three DNSBL notices go through the budget');
		$this->assertStringNotContainsString('pfb_logger("\n  IP literal decoded', $apply);
		$this->assertStringNotContainsString('pfb_logger("{$log} [ {$line} ]"', $apply);
		$this->assertSame(2, substr_count($apply, "unset(\$pfb['parse_fail_rows']"), 'the row budget restarts per feed, DNSBL and IP');
		$this->assertSame(1, substr_count($apply, 'pfb_log_feed_notices_summary($ip_notice_budget);'), 'the IP feed reports the notices it dropped');
		$this->assertSame(1, substr_count($apply, 'pfb_sweep_legacy_debug_copies();'), 'each update removes the debug copies an older release left in /tmp');
	}

	// ---- the parse-error CSV sink ----------------------------------------------------------

	public function testParseFailRowsAreExcerptsAndStopAtTheBudgetWithOneClosingRow(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		unset($pfb['parse_fail_rows']);

		for ($i = 0; $i < PFB_PARSE_FAIL_ROWS_MAX + 50; $i++) {
			pfb_parse_fail_log('feedA', str_repeat('L', 5000), "orig\x1B" . str_repeat('O', 5000) . "\n", $path, $i);
		}
		pfb_parse_fail_log('feedB', 'other', 'other', $path, 1);
		unset($pfb['parse_fail_rows']);

		$rows = file($path, FILE_IGNORE_NEW_LINES);
		$this->assertCount(PFB_PARSE_FAIL_ROWS_MAX + 1 + 1, $rows, 'the budget, one closing row, and the other feed');
		$this->assertStringContainsString('parse error limit reached', $rows[PFB_PARSE_FAIL_ROWS_MAX]);
		$this->assertStringContainsString('feedB', $rows[PFB_PARSE_FAIL_ROWS_MAX + 1], 'the budget is per feed');
		$this->assertLessThan(1000, strlen($rows[0]), 'each row is an excerpt, not the whole line twice');
		$this->assertStringContainsString('5000 bytes', $rows[0]);
		$this->assertStringContainsString('\x1B', $rows[0]);
	}

	public function testParseFailRowKeepsAnHtmlSpecialCharacterOnceEscapedOnlyWhereItIsShown(): void
	{
		global $pfb;
		$path = $this->errLogFile();
		unset($pfb['parse_fail_rows']);

		pfb_parse_fail_log('feed', '<b>', '<b>', $path, 7);
		unset($pfb['parse_fail_rows']);

		$this->assertStringContainsString(',<b>,<b>,7', (string) file_get_contents($path), 'the CSV is raw; the viewer escapes it');
	}

	// ---- legacy debug copies ------------------------------------------------------------

	public function testLegacyDebugCopiesAreSweptAndOtherFilesKept(): void
	{
		$dir = sys_get_temp_dir() . '/pfb_sweep_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($dir, 0700, TRUE);
		file_put_contents("{$dir}/Error_Feed_2026-01-02.orig", 'old');
		file_put_contents("{$dir}/Error_Other_Name_2026-12-11.orig", 'old');
		file_put_contents("{$dir}/Error_Old_Feed_Dec_11.orig", 'old');	// the 3.x stamp (M_j)
		file_put_contents("{$dir}/Error_Old_Feed_Jan_2.orig", 'old');
		file_put_contents("{$dir}/Error_notes.orig", 'keep');
		file_put_contents("{$dir}/keep.txt", 'keep');
		file_put_contents("{$dir}/Error_notes.txt", 'keep');
		symlink("{$dir}/keep.txt", "{$dir}/Error_Linked_2026-01-02.orig");

		pfb_sweep_legacy_debug_copies($dir);

		$this->assertFileDoesNotExist("{$dir}/Error_Feed_2026-01-02.orig");
		$this->assertFileDoesNotExist("{$dir}/Error_Other_Name_2026-12-11.orig");
		$this->assertFileExists("{$dir}/keep.txt");
		$this->assertFileDoesNotExist("{$dir}/Error_Old_Feed_Dec_11.orig", 'the 3.x stamp is swept too');
		$this->assertFileDoesNotExist("{$dir}/Error_Old_Feed_Jan_2.orig");
		$this->assertFileExists("{$dir}/Error_notes.orig", 'an .orig without a date stamp is not ours');
		$this->assertFileExists("{$dir}/Error_notes.txt", 'only the dated .orig copies are swept');
		$this->assertSame('keep', file_get_contents("{$dir}/keep.txt"), 'a link is removed, never followed');
		foreach (glob("{$dir}/{,.}*", GLOB_BRACE) ?: [] as $p) {
			is_dir($p) ?: @unlink($p);
		}
		@rmdir($dir);
	}
}
