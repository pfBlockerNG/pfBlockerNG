<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-60 Phase 1 pinned TODAY's inconsistent, sometimes-absent, sometimes
 * year-less log timestamp behaviour (ADR.md §1.3) as the "before" oracle for
 * Phases 2-4's red→green proofs. Phases 2-4 have since flipped every row
 * (below) to pin the FIXED, always-on ISO-8601 behaviour instead: all 10 log
 * types now share the same 'Y-m-d H:i:s' shape.
 */
#[CoversFunction('pfb_logger')]
#[CoversFunction('pfb_log_iso_timestamp')]
final class LogTimestampBaselineTest extends TestCase
{
	/** @var string[] temp files to remove in tearDown */
	private array $tmpfiles = [];

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	private string $savedTz;

	protected function setUp(): void
	{
		foreach (['log', 'errlog', 'extraslog', 'pnow', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : false;
		}
		// The syslog-branch reproduction below reformats a fixed instant -- pin the
		// timezone so the expected wall-clock string is environment-independent.
		$this->savedTz = date_default_timezone_get();
		date_default_timezone_set('UTC');
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === false) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		date_default_timezone_set($this->savedTz);
		foreach ($this->tmpfiles as $f) {
			if (is_file($f)) {
				$this->assertTrue(unlink($f), "failed to remove temp file {$f}");
			}
			elseif (is_dir($f)) {
				rmdir_recursive($f);
			}
		}
		$this->tmpfiles = [];
	}

	private function tempFile(string $prefix): string {
		$f = tempnam(sys_get_temp_dir(), $prefix);
		$this->assertNotFalse($f, "could not create temp file ({$prefix})");
		$this->tmpfiles[] = $f;
		return $f;
	}

	// -----------------------------------------------------------------------
	// §1.3 row: log/extraslog -- ADR-60 P2: always stamped now, no opt-in
	// token, no same-second dedup. Fixture messages carry no '[ NOW ]' token
	// at all (that opt-in mechanic no longer exists), proving the timestamp
	// is unconditional, not substitution-triggered.
	// -----------------------------------------------------------------------

	public function testLogAlwaysStampedWithIsoTimestamp(): void
	{
		$log = $this->tempFile('pfb_log_notoken_');
		$GLOBALS['pfb']['log'] = $log;

		pfb_logger("pfb-baseline no-token line\n", 1);

		$written = (string) file_get_contents($log);
		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-baseline no-token line\n$/',
			$written,
			"pfb_logger() must ALWAYS prefix an ISO-8601 timestamp, even with no legacy 'NOW' token; got: {$written}"
		);
	}

	public function testExtrasLogAlwaysStampedWithIsoTimestamp(): void
	{
		$extraslog = $this->tempFile('pfb_extraslog_notoken_');
		$GLOBALS['pfb']['extraslog'] = $extraslog;

		pfb_logger("pfb-baseline extraslog no-token line\n", 3);

		$written = (string) file_get_contents($extraslog);
		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-baseline extraslog no-token line\n$/',
			$written,
			"extraslog must ALWAYS be stamped now too; got: {$written}"
		);
	}

	/**
	 * issue #1008: the legacy '[ NOW ]' scrub is retired (every caller's literal token
	 * was deleted in the same change) -- pfb_logger() no longer special-cases message
	 * content at all, so a message that happens to contain the substring 'NOW'
	 * (bracketed or bare) is preserved byte-for-byte, not silently mangled.
	 */
	public function testLogMessageContainingNowSubstringIsPreservedVerbatim(): void
	{
		$log = $this->tempFile('pfb_log_now_');
		$GLOBALS['pfb']['log'] = $log;
		unset($GLOBALS['pfb']['pnow']);

		pfb_logger("SNOWSHOE feed KNOWN issue [ NOW ]\n", 1);

		$written = (string) file_get_contents($log);
		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} SNOWSHOE feed KNOWN issue \[ NOW \]\n$/',
			$written,
			"a message containing 'NOW' must be preserved verbatim (no scrub) after the prefix; got: {$written}"
		);
		$this->assertArrayNotHasKey('pnow', $GLOBALS['pfb'], 'pfb_logger() must not recreate retired same-second global state');
	}

	/**
	 * The dedup bug (ADR.md §1.4) is retired: repeated calls must each carry
	 * a real, non-blank ISO timestamp -- neither strips the other's.
	 */
	public function testLogRepeatedCallsAreIndependentlyStamped(): void
	{
		$log = $this->tempFile('pfb_log_dedup_');
		$GLOBALS['pfb']['log'] = $log;

		pfb_logger("pfb-baseline dedup line\n", 1);
		pfb_logger("pfb-baseline dedup line\n", 1);

		$lines = explode("\n", rtrim((string) file_get_contents($log), "\n"));
		$this->assertCount(2, $lines, 'expected two independently-stamped lines');
		foreach ($lines as $i => $line) {
			$this->assertMatchesRegularExpression(
				'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-baseline dedup line$/',
				$line,
				"line {$i} must carry its own real ISO timestamp; got: {$line}"
			);
		}
	}

	/**
	 * ADR.md §1.4's 'pnow' was a single process-global shared across every
	 * logtype; it is deleted, so a log (logtype 1) call can no longer poison
	 * a later extraslog (logtype 3) call -- each is now stamped independently.
	 */
	public function testLogAndExtrasLogCallsAreIndependent(): void
	{
		$log = $this->tempFile('pfb_log_cross_');
		$extraslog = $this->tempFile('pfb_extraslog_cross_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['extraslog'] = $extraslog;

		pfb_logger("pfb-cross-a\n", 1);
		pfb_logger("pfb-cross-b\n", 3);

		$logWritten    = (string) file_get_contents($log);
		$extrasWritten = (string) file_get_contents($extraslog);

		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-cross-a\n$/',
			$logWritten,
			"log's own stamp must be unaffected by the LATER extraslog call; got: {$logWritten}"
		);
		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-cross-b\n$/',
			$extrasWritten,
			"extraslog must carry its OWN real timestamp -- no shared global state left to contaminate it with; got: {$extrasWritten}"
		);
	}

	// -----------------------------------------------------------------------
	// §1.3 row: errlog -- ADR-60 P2: pfb_logger()'s $elog is always stamped now.
	// -----------------------------------------------------------------------

	public function testErrlogAndMainLogBothStampedSameFormat(): void
	{
		$log = $this->tempFile('pfb_log_errdedup_');
		$errlog = $this->tempFile('pfb_errlog_errdedup_');
		$GLOBALS['pfb']['log'] = $log;
		$GLOBALS['pfb']['errlog'] = $errlog;

		pfb_logger("pfb-errlog-dedup line\n", 2);

		$mainWritten = (string) file_get_contents($log);
		$errWritten  = (string) file_get_contents($errlog);

		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} pfb-errlog-dedup line\n$/',
			$mainWritten,
			"main log must always carry the ISO timestamp now; got: {$mainWritten}"
		);
		$this->assertSame(
			$mainWritten,
			$errWritten,
			'a logtype-2 write must land the IDENTICAL stamped line in both log and errlog'
		);
	}

	// -----------------------------------------------------------------------
	// The shared ISO-8601 helper -- wired in by Phases 2-4 (every log-timestamp
	// call site, PHP and python, now shares this same 'Y-m-d H:i:s' shape).
	// -----------------------------------------------------------------------

	public function testPfbLogIsoTimestampMatchesIso8601Format(): void
	{
		$result = pfb_log_iso_timestamp();

		$this->assertMatchesRegularExpression(
			'/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/',
			$result,
			"pfb_log_iso_timestamp() must return 'YYYY-MM-DD HH:MM:SS'; got: {$result}"
		);
	}

}
