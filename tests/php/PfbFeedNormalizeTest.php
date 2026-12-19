<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #1797: the on-demand feed normalize stage ({base}.orig -> {base}.norm).
 *
 * Executes the REAL pipeline (iconv validity gate, C.UTF-8 sed strip+rtrim,
 * optional Python converter) against temp files. Character-class membership
 * for multi-byte codepoints (BOM/ZWJ as non-printable, NBSP in [:space:]) is
 * locale-DATA-defined and can lag on non-BSD userlands; those legs first
 * probe the platform's raw sed tables and skip with a reason where the data
 * diverges — the appliance behaviour itself is probe-pinned on CE 2.8
 * (FreeBSD 15) and Plus (FreeBSD 16). Everything ASCII is asserted
 * unconditionally on every platform.
 */
#[CoversFunction('pfb_feed_normalize')]
#[CoversFunction('pfb_feed_normalize_generate')]
#[CoversFunction('pfb_feed_convert_encoding')]
final class PfbFeedNormalizeTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_norm_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir($this->dir, 0777, TRUE);
	}

	protected function tearDown(): void
	{
		@chmod($this->dir, 0755);
		foreach (glob("{$this->dir}/*") ?: [] as $f) {
			@chmod($f, 0644);
			@unlink($f);
		}
		foreach (glob("{$this->dir}/.pfbnorm_*") ?: [] as $f) {
			@unlink($f);
		}
		@rmdir($this->dir);
	}

	private function writeOrig(string $content, string $name = 'feed'): string
	{
		$orig = "{$this->dir}/{$name}.orig";
		file_put_contents($orig, $content);
		return $orig;
	}

	/** Interpreter that would fail loudly if the converter were ever consulted. */
	private const NO_CONVERTER = '/nonexistent/pfb-test-python';

	private static function platformSedStrips(string $probe_in, string $expected): bool
	{
		$out = shell_exec('printf %s ' . escapeshellarg($probe_in) .
			" | LC_ALL=C.UTF-8 /usr/bin/sed -E -e 's/[^[:print:]\t]+//g' -e 's/[[:space:]]*\$//'");
		return $out === $expected;
	}

	// --- the pipeline core, ASCII-stable on every platform ---

	public function testValidUtf8FileNormalizesWithoutConsultingTheConverter(): void
	{
		// The iconv validity gate must decide BEFORE any detection: a valid
		// UTF-8 file reaches sed directly, so 'café' can never be
		// double-encoded to 'cafÃ©' by a wrong external charset declaration.
		$orig = $this->writeOrig("café\r\nx\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['normalized']);
		$this->assertSame("{$this->dir}/feed.norm", $res['path']);
		$this->assertSame("café\nx\n", file_get_contents($res['path']));
		$this->assertTrue($res['changed'], 'first normalization has no baseline and must report changed');
		$this->assertFileExists("{$this->dir}/feed.norm.src.xxhash128");
	}

	public function testMidLineCrIsRemovedAtTheFileLevel(): void
	{
		$orig = $this->writeOrig("ads.example.com\revil\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("ads.example.comevil\n", file_get_contents($res['path']));
	}

	public function testTabSeparatedHostsRowKeepsInteriorTabs(): void
	{
		$orig = $this->writeOrig("127.0.0.1\tads.example.com\t\t\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("127.0.0.1\tads.example.com\n", file_get_contents($res['path']));
	}

	public function testControlCharactersAreStrippedEverywhereAndTrailingWhitespaceTrimmed(): void
	{
		$orig = $this->writeOrig("a\x00b\x07c   \nkeep\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("abc\nkeep\n", file_get_contents($res['path']));
	}

	public function testBlanksAheadOfATrailingControlCharacterAreTrimmed(): void
	{
		// The strip runs first, so whitespace that is trailing only once the
		// control characters are gone is trimmed too.
		$orig = $this->writeOrig("abc  \x1b\nabc \x1b \nkeep\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("abc\nabc\nkeep\n", file_get_contents($res['path']));
	}

	public function testTheStripRunsAsTwoLinearSedCommandsNeverOneAlternation(): void
	{
		// The feed chooses the run length. One 'strip+|space+$' alternation retries the trim from every
		// blank of a run that ends in a non-printable: quadratic, and a 2 MB line (2 KB as gzip) holds the
		// pass locks for hours. Linearity is proven by structure: the timeout seam records the sed
		// command it wraps, and the strip must be two separate expressions with no alternation in either.
		$log  = "{$this->dir}/argv.log";
		$wrap = "{$this->dir}/record-argv.sh";
		file_put_contents($wrap, "#!/bin/sh\nfor a in \"\$@\"; do printf 'ARG:%s\\n' \"\$a\" >> " . escapeshellarg($log) . "; done\nexec \"\$@\"\n");
		chmod($wrap, 0755);
		$run  = str_repeat(' ', 40000);
		$orig = $this->writeOrig("8.8.4.1\n{$run}\x1b\n{$run}x\n{$run}x \n{$run}\n8.8.4.2\n");
		$GLOBALS['pfb']['normalize_tmo'] = $wrap;
		try {
			$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		} finally {
			unset($GLOBALS['pfb']['normalize_tmo']);
		}
		$this->assertTrue($res['normalized']);
		$this->assertSame("8.8.4.1\n\n{$run}x\n{$run}x\n\n8.8.4.2\n", file_get_contents($res['path']));
		$args = array_map(static fn (string $l): string => substr($l, 4), preg_split('/\n(?=ARG:)/', rtrim((string) file_get_contents($log), "\n")));
		$at   = array_search('/usr/bin/sed', $args, TRUE);
		$this->assertNotFalse($at, 'the strip must run through the recorded sed');
		$exprs = array();
		for ($k = $at + 1; $k < count($args) - 1; $k++) {
			if ($args[$k] === '-e') {
				$exprs[] = $args[$k + 1];
			}
		}
		$this->assertCount(2, $exprs, 'the strip and the trim are two separate sed commands');
		foreach ($exprs as $e) {
			$this->assertStringNotContainsString('|', $e, 'an alternation retries the trim from every blank of a run');
		}
	}

	public function testALineOverTheCapNeverReachesTheStrip(): void
	{
		// A valid UTF-8 feed that is one huge line used to be held whole by sed. Lines over 1 MiB go before
		// the strip, for valid feeds too; a line of exactly the cap stays.
		$cap  = str_repeat('c', 1 << 20);
		$long = str_repeat('x', (1 << 20) + 1);
		$orig = $this->writeOrig("first.example.com\n{$long}\n{$cap}\nlast.example.com  \n{$long}");
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/pfblockerng.log";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		$this->assertTrue($res['normalized']);
		$this->assertSame("first.example.com\n{$cap}\nlast.example.com\n", file_get_contents($res['path']));
		$this->assertSame([], array_values(array_filter(scandir($this->dir) ?: [], static fn (string $f): bool => str_ends_with($f, '.cap'))), 'the capped copy (a dotfile) is removed');
		$this->assertStringContainsString('dropped 2 line(s) over 1048576 bytes', (string) file_get_contents("{$this->dir}/error.log"), 'the drop is logged once');
	}

	public function testTheLineCapCountsWhatItDrops(): void
	{
		$src = $this->writeOrig("a\n" . str_repeat('y', (1 << 20) + 1) . "\nb\n" . str_repeat('z', (1 << 20) + 9) . "\nc\n");
		$this->assertSame(2, pfb_feed_drop_long_lines($src));
		$dst = "{$this->dir}/capped";
		$this->assertSame(2, pfb_feed_drop_long_lines($src, $dst));
		$this->assertSame("a\nb\nc\n", file_get_contents($dst));
		$this->assertSame(0, pfb_feed_drop_long_lines($this->writeOrig("a\nb\n", 'ok')));
	}

	public function testTrailingNewlineGuaranteeIsReapplied(): void
	{
		// BSD sed adds no trailing newline; .norm must re-apply the #1263
		// guarantee itself or downstream concatenation welds rows.
		$orig = $this->writeOrig('nolf.example.com');
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("nolf.example.com\n", file_get_contents($res['path']));
	}

	// --- multi-byte class membership: locale-data-gated legs ---

	public function testBomAndZwjAreStrippedAsNonPrintable(): void
	{
		if (!self::platformSedStrips("\xEF\xBB\xBFa\xE2\x80\x8Db", 'ab')) {
			$this->markTestSkipped('platform locale data does not class BOM/ZWJ as non-printable; appliance behaviour probe-pinned on CE 2.8 + Plus');
		}
		$orig = $this->writeOrig("\xEF\xBB\xBFbom\xE2\x80\x8Dzwj\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("bomzwj\n", file_get_contents($res['path']));
	}

	public function testInteriorNbspIsDataWhileTrailingNbspIsTrimmed(): void
	{
		if (!self::platformSedStrips("end\xC2\xA0", 'end')) {
			$this->markTestSkipped('platform locale data does not class NBSP as [:space:]; appliance behaviour probe-pinned on CE 2.8 + Plus');
		}
		$orig = $this->writeOrig("mid\xC2\xA0dle\ntrail\xC2\xA0\n");
		$res  = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertSame("mid\xC2\xA0dle\ntrail\n", file_get_contents($res['path']));
	}

	// --- regeneration keyed by the recorded source digest ---

	public function testFreshNormIsReusedWithoutRegeneration(): void
	{
		$orig = $this->writeOrig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		// Plant a sentinel: a reused .norm is NOT rewritten, so the sentinel
		// must survive a second call against the unchanged .orig.
		file_put_contents("{$this->dir}/feed.norm", "sentinel\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertFalse($res['changed']);
		$this->assertSame("sentinel\n", file_get_contents($res['path']),
			'a source-digest-fresh .norm must be reused, not regenerated');
	}

	public function testOrigChurnThatNormalizesAwayReportsUnchanged(): void
	{
		// The processing-level gate's whole point: upstream CRLF churn changes
		// .orig but yields a byte-identical .norm -> downstream may skip.
		$orig = $this->writeOrig("a.example.com\nb.example.com\n");
		$first = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($first['changed']);
		$this->writeOrig("a.example.com\r\nb.example.com\r\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['normalized']);
		$this->assertFalse($res['changed'],
			'a changed .orig with identical normalized content must report unchanged');
		$this->assertSame("a.example.com\nb.example.com\n", file_get_contents($res['path']));
	}

	public function testOrigChangeWithNewContentReportsChanged(): void
	{
		$orig = $this->writeOrig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->writeOrig("c.example.com\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['changed']);
		$this->assertSame("c.example.com\n", file_get_contents($res['path']));
	}

	public function testMissingNormRegeneratesAndFailSafesToChanged(): void
	{
		$orig = $this->writeOrig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		unlink("{$this->dir}/feed.norm");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['normalized']);
		$this->assertSame("a.example.com\n", file_get_contents($res['path']));
		$this->assertTrue($res['changed'], 'no previous .norm to compare against -> fail-safe changed');
	}

	public function testTruncatedNormWithStaleSidecarRegenerates(): void
	{
		$orig = $this->writeOrig("a.example.com\nb.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		file_put_contents("{$this->dir}/feed.norm", 'a.exam');	// simulated partial write
		$this->writeOrig("a.example.com\nb.example.com\nc.example.com\n");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['changed']);
		$this->assertSame("a.example.com\nb.example.com\nc.example.com\n", file_get_contents($res['path']));
	}

	public function testMissingBaselineSidecarFailSafesToChangedEvenWhenBytesMatch(): void
	{
		// The ADR-43 Force clear-hashes sweep removes the .norm.src sidecar so
		// the downstream-skip gate cannot fire on a forced pass.
		$orig = $this->writeOrig("a.example.com\n");
		pfb_feed_normalize($orig, self::NO_CONVERTER);
		unlink("{$this->dir}/feed.norm.src.xxhash128");
		$res = pfb_feed_normalize($orig, self::NO_CONVERTER);
		$this->assertTrue($res['changed'],
			'a missing source-digest baseline must never report unchanged');
	}

	// --- fallback: parse .orig rather than yield an empty feed ---

	public function testMissingOrigFallsBackToTheOrigPath(): void
	{
		$res = pfb_feed_normalize("{$this->dir}/absent.orig", self::NO_CONVERTER);
		$this->assertSame("{$this->dir}/absent.orig", $res['path']);
		$this->assertFalse($res['normalized']);
		$this->assertTrue($res['changed']);
	}

	public function testUnwritableDirectoryFallsBackToParsingOrig(): void
	{
		$orig = $this->writeOrig("a.example.com\n");
		chmod($this->dir, 0555);
		$res = pfb_test_as_unprivileged(fn () => pfb_feed_normalize($orig, self::NO_CONVERTER), [$this->dir]);
		$this->assertSame($orig, $res['path'], 'normalize failure must fall back to the raw .orig');
		$this->assertFalse($res['normalized']);
		$this->assertTrue($res['changed']);
	}

	// --- wiring guard: only the parse-loop consumers normalize ---

	/** #993: both live parse loops are unsafe off-appliance; only comment-free outer pins remain. */
	public function testLiveFeedDispatchNormalizesOnlyAtParseConsumers(): void
	{
		$apply = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertSame(2, substr_count($apply, '$pfb_norm = pfb_feed_normalize('),
			'live download consumers must normalize exactly once per DNSBL/IP parse loop');
		$inc = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertSame(0, substr_count($inc, '$pfb_norm = pfb_feed_normalize('),
			'the download/firewall orchestration include must not normalize before its live parse consumers');
	}

	// --- the Python converter leg (real charset_normalizer where available) ---

	private static function converterInterpreter(): ?string
	{
		$py = trim((string) shell_exec('command -v python3 2>/dev/null'));
		if ($py === '') {
			return null;
		}
		exec(escapeshellarg($py) . ' -c "import charset_normalizer" 2>/dev/null', $o, $ret);
		return $ret === 0 ? $py : null;
	}

	public function testNonUtf8FeedIsDetectedAndConvertedToUtf8(): void
	{
		$py = self::converterInterpreter();
		if ($py === null) {
			$this->markTestSkipped('no python3 with charset_normalizer available for the converter leg');
		}
		// A realistic Latin-1 body: enough text for deterministic detection.
		$body = str_repeat("b\xFCcher-stra\xDFe.example.com\ncaf\xE9.example.com\n", 200);
		$orig = $this->writeOrig($body);
		$res  = pfb_feed_normalize($orig, $py);
		$this->assertTrue($res['normalized']);
		$norm = file_get_contents($res['path']);
		$this->assertTrue(mb_check_encoding($norm, 'UTF-8'), 'converted output must be valid UTF-8');
		$this->assertStringContainsString('bücher', $norm);
		$this->assertStringContainsString('café', $norm);
	}

	private function converterOrSkip(): string
	{
		$py = self::converterInterpreter();
		if ($py === null) {
			$this->markTestSkipped('no python3 with charset_normalizer available for the converter leg');
		}
		return $py;
	}

	/**
	 * Normalize $orig with the logs pointed into the test directory.
	 *
	 * @return array{0: array<string, mixed>, 1: string} the result and the error log
	 */
	private function normalizeLogged(string $orig, string $py): array
	{
		global $pfb;
		$saved = array($pfb['log'] ?? NULL, $pfb['errlog'] ?? NULL);
		$pfb['log'] = "{$this->dir}/log.txt";
		$pfb['errlog'] = "{$this->dir}/error.log";
		try {
			$res = pfb_feed_normalize($orig, $py);
		} finally {
			[$pfb['log'], $pfb['errlog']] = $saved;
		}
		return array($res, (string) @file_get_contents("{$this->dir}/error.log"));
	}

	private const IDN_ROWS = array('bücher.example', 'münchen.example', '例え.example', 'ads.example.com');

	/** @return array<string, array{string, string}> */
	public static function wideFeedsWithALongLine(): array
	{
		return array(
			'UTF-16LE, line 1'            => array('UTF-16LE', 'first'),
			'UTF-16LE, U+0A05 mid-file'   => array('UTF-16LE', "\u{0A05}"),
			'UTF-16LE, U+010A mid-file'   => array('UTF-16LE', "\u{010A}"),
			'UTF-16LE, unterminated last' => array('UTF-16LE', 'last'),
			'UTF-16BE, line 1'            => array('UTF-16BE', 'first'),
			'UTF-16BE, U+0A05 mid-file'   => array('UTF-16BE', "\u{0A05}"),
			'UTF-32LE, line 1'            => array('UTF-32LE', 'first'),
			'UTF-32LE, unterminated last' => array('UTF-32LE', 'last'),
			'UTF-32BE, line 1'            => array('UTF-32BE', 'first'),
			'UTF-32BE, U+0A05 mid-file'   => array('UTF-32BE', "\u{0A05}"),
		);
	}

	#[\PHPUnit\Framework\Attributes\DataProvider('wideFeedsWithALongLine')]
	public function testAWideFeedWithoutAByteOrderMarkKeepsItsEntriesAroundALongLine(string $encoding, string $where): void
	{
		// The cap splits lines at 0x0A bytes, so it runs on the converter's UTF-8 output: in a UTF-16/32
		// file a 0x0A byte can sit inside a character or be one byte of a wider line end.
		$py   = $this->converterOrSkip();
		$rows = self::IDN_ROWS;
		$mid  = in_array($where, array('first', 'last'), TRUE) ? '' : $where;
		$long = str_repeat('a', 1 << 20) . $mid . 'zz';
		$text = match ($where) {
			'first' => "{$long}\n" . implode("\n", $rows) . "\n",
			'last'  => implode("\n", $rows) . "\n{$long}",
			default => "{$rows[0]}\n{$rows[1]}\n{$long}\n{$rows[2]}\n{$rows[3]}\n",
		};
		$orig = $this->writeOrig(mb_convert_encoding($text, $encoding, 'UTF-8'));
		[$res, $log] = $this->normalizeLogged($orig, $py);
		$this->assertTrue($res['normalized'], $log);
		$this->assertSame(implode("\n", $rows) . "\n", file_get_contents($res['path']), 'every entry decodes and nothing of the long line is left');
		$this->assertStringContainsString('dropped 1 line(s) over 1048576 bytes', $log);
	}

	public function testAByteOrderMarkedUtf16FeedKeepsItsEntriesAfterALongFirstLine(): void
	{
		$py   = $this->converterOrSkip();
		$rows = self::IDN_ROWS;
		$orig = $this->writeOrig("\xFF\xFE" . mb_convert_encoding(str_repeat('a', (1 << 20) + 2) . "\n" . implode("\n", $rows) . "\n", 'UTF-16LE', 'UTF-8'));
		[$res, $log] = $this->normalizeLogged($orig, $py);
		$this->assertTrue($res['normalized'], $log);
		$norm = (string) file_get_contents($res['path']);
		$this->assertSame(implode("\n", $rows) . "\n", str_starts_with($norm, "\xEF\xBB\xBF") ? substr($norm, 3) : $norm);
	}

	private static function latin1Rows(): string
	{
		return str_repeat("b\xFCcher-stra\xDFe.example.com\ncaf\xE9.example.com\n", 100);
	}

	private static function latin1RowsAsUtf8(): string
	{
		return str_repeat("bücher-straße.example.com\ncafé.example.com\n", 100);
	}

	/** Just under 1 MiB of Latin-1 text, and more than 1 MiB once converted to UTF-8. */
	private static function lineThatGrowsPastTheCap(): string
	{
		$n = (1 << 20) - 8192;
		return substr(str_repeat("Le caf\xE9 de la r\xE9publique fran\xE7aise est tr\xE8s c\xE9l\xE8bre. ", intdiv($n, 50) + 1), 0, $n);
	}

	public function testALineThatGrowsPastTheCapWhenConvertedIsDroppedBeforeTheStrip(): void
	{
		// The cap counts the bytes sed would hold: the converted line, not the downloaded one.
		$py   = $this->converterOrSkip();
		$orig = $this->writeOrig(self::latin1Rows() . self::lineThatGrowsPastTheCap() . "\n" . self::latin1Rows());
		[$res, $log] = $this->normalizeLogged($orig, $py);
		$this->assertTrue($res['normalized'], $log);
		$this->assertSame(self::latin1RowsAsUtf8() . self::latin1RowsAsUtf8(), file_get_contents($res['path']));
		$this->assertStringContainsString('dropped 1 line(s) over 1048576 bytes', $log);
	}

	public function testLinesDroppedByTheConverterAndAfterItAreLoggedAsOneTotal(): void
	{
		$py   = $this->converterOrSkip();
		$orig = $this->writeOrig(self::latin1Rows() . str_repeat('x', 2 << 20) . "\n" . self::lineThatGrowsPastTheCap() . "\n" . self::latin1Rows());
		[$res, $log] = $this->normalizeLogged($orig, $py);
		$this->assertTrue($res['normalized'], $log);
		$this->assertSame(self::latin1RowsAsUtf8() . self::latin1RowsAsUtf8(), file_get_contents($res['path']));
		$this->assertSame(1, substr_count($log, 'dropped '), $log);
		$this->assertStringContainsString('dropped 2 line(s) over 1048576 bytes', $log);
	}

	public function testANarrowFeedWithAStrayNulKeepsItsLinesAroundALongLine(): void
	{
		$py   = $this->converterOrSkip();
		$orig = $this->writeOrig(self::latin1Rows() . "nul\x00byte.example.com\n" . str_repeat('x', 2 << 20) . "\n" . self::latin1Rows());
		[$res, $log] = $this->normalizeLogged($orig, $py);
		$this->assertTrue($res['normalized'], $log);
		$this->assertSame(self::latin1RowsAsUtf8() . "nulbyte.example.com\n" . self::latin1RowsAsUtf8(), file_get_contents($res['path']));
	}

	public function testALongLineIsDroppedWhenTheConverterFails(): void
	{
		// With no converter the raw bytes go to the strip; the cap still runs ahead of it.
		$orig = $this->writeOrig("caf\xE9.example.com\n" . str_repeat('x', 2 << 20) . "\nb.example.com\n");
		[$res, $log] = $this->normalizeLogged($orig, self::NO_CONVERTER);
		$this->assertTrue($res['normalized'], $log);
		$this->assertSame("caf\xE9.example.com\nb.example.com\n", file_get_contents($res['path']));
		$this->assertStringContainsString('dropped 1 line(s) over 1048576 bytes', $log);
	}

	public function testConversionUnavailableDegradesGracefullyNeverToAnEmptyFeed(): void
	{
		// With no interpreter resolvable ('' is the resolver's on-failure
		// value) an invalid-UTF-8 file reaches sed raw. FreeBSD sed passes the
		// invalid bytes through while still stripping controls; other libcs
		// (macOS) abort the regex on an illegal byte sequence, in which case
		// the helper must fall back to the raw .orig -- either way the feed is
		// parseable, never empty.
		$raw  = "caf\xE9\x07.example.com\n";
		$orig = $this->writeOrig($raw);
		$res  = pfb_feed_normalize($orig, '');
		if ($res['normalized']) {
			$norm = (string) file_get_contents($res['path']);
			$this->assertStringStartsWith('caf', $norm);
			$this->assertStringNotContainsString("\x07", $norm, 'the BEL control must be stripped in degraded mode');
		} else {
			$this->assertSame($orig, $res['path'], 'a failed normalization must fall back to the raw .orig');
			$this->assertSame($raw, file_get_contents($orig), 'the .orig baseline must stay untouched');
		}
		$this->assertTrue($res['changed'], 'degraded handling must never report a skippable unchanged verdict');
	}
}
