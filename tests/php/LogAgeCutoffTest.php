<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-60 S2.2 age-cutoff pure helpers:
 *
 *   pfb_log_line_timestamp(string $line): ?int
 *   pfb_log_age_cutoff(array $lines, int $cutoff_ts): array
 *
 * Both are pure (no I/O) -- pfb_log_mgmt()'s integration with real files
 * (LogMgmtAgeCutoffTest.php) exercises the wiring; this suite pins the parsing
 * and scan logic in isolation, including every S2.6 hostile-input row.
 */
#[CoversFunction('pfb_log_line_timestamp')]
#[CoversFunction('pfb_log_age_cutoff')]
final class LogAgeCutoffTest extends TestCase
{
	// -----------------------------------------------------------------------
	// pfb_log_line_timestamp() -- extraction + strict validation.
	// -----------------------------------------------------------------------

	/**
	 * The timestamp is the line's first 19 characters.
	 */
	public function testParsesLeadingTimestamp(): void
	{
		$ts = pfb_log_line_timestamp('2026-07-08 14:30:00 some log message');
		$this->assertSame(mktime(14, 30, 0, 7, 8, 2026), $ts, 'prefix timestamp must parse to the exact second');
	}

	/**
	 * S2.6 hostile row -- a corrupted/truncated timestamp prefix (a partial
	 * write mid-line from a crash) is shorter than 19 chars -- unparseable.
	 */
	public function testCorruptedTruncatedPrefixIsUnparseable(): void
	{
		$this->assertNull(pfb_log_line_timestamp('2026-07-08 14:3'),
			'a truncated 15-char prefix must not parse as a valid timestamp'
		);
	}

	/**
	 * S2.6 hostile row -- a completely garbage line (legacy pre-rework
	 * free-text with no timestamp at all) is unparseable.
	 */
	public function testGarbageLineIsUnparseable(): void
	{
		$this->assertNull(pfb_log_line_timestamp('garbage line here'),
			'a line with no timestamp shape at all must return NULL'
		);
	}

	/**
	 * S2.6 hostile row -- empty input is unparseable.
	 */
	public function testEmptyLineIsUnparseable(): void
	{
		$this->assertNull(pfb_log_line_timestamp(''), 'an empty line must return NULL');
	}

	/**
	 * An invalid-but-19-char-shaped timestamp ('2026-13-45 99:99:99' -- month
	 * 13, day 45, hour/min/sec 99) is rejected: DateTime::createFromFormat()
	 * alone silently OVERFLOWS this into a different, valid-looking date (verified
	 * this session: it rolls forward to 2027-02-18 04:40:39) -- the round-trip
	 * string-equality check catches what createFromFormat()'s leniency misses.
	 */
	public function testInvalidButShapedTimestampIsRejectedByRoundTripCheck(): void
	{
		$this->assertNull(pfb_log_line_timestamp('2026-13-45 99:99:99'),
			'an out-of-range but 19-char-shaped timestamp must be rejected, not silently overflowed'
		);
	}

	// -----------------------------------------------------------------------
	// pfb_log_age_cutoff() -- the leading-run scan.
	// -----------------------------------------------------------------------

	/**
	 * S2.6 hostile row -- an empty candidate (empty file) yields an empty result.
	 */
	public function testEmptyLinesArrayReturnsEmptyArray(): void
	{
		$this->assertSame([], pfb_log_age_cutoff([], time()), 'empty input must yield empty output');
	}

	/**
	 * S2.6 hostile row -- a file with ONLY unparseable (legacy-format) lines:
	 * every line counts as expired -- the whole file is dropped.
	 */
	public function testAllLegacyFormatLinesAreAllDropped(): void
	{
		$lines = ['legacy line one', 'legacy line two', 'legacy line three'];
		$this->assertSame([], pfb_log_age_cutoff($lines, time()),
			'a file with only unparseable lines must be entirely dropped (unparseable = expired)'
		);
	}

	/**
	 * All lines fresh (well within the window): nothing is dropped.
	 */
	public function testAllFreshLinesAreAllKept(): void
	{
		$now   = time();
		$lines = [
			date('Y-m-d H:i:s', $now - 60) . ' one',
			date('Y-m-d H:i:s', $now - 30) . ' two',
			date('Y-m-d H:i:s', $now)      . ' three',
		];
		$this->assertSame($lines, pfb_log_age_cutoff($lines, $now - 3600),
			'all lines within the window must be kept, in order'
		);
	}

	/**
	 * S2.6 hostile row -- a realistic upgrade scenario: a mix of legacy
	 * (unparseable) lines followed by new-format fresh lines. Only the legacy
	 * lines are dropped.
	 *
	 * Scenario:
	 *   Given 2 legacy lines (no timestamp) followed by 2 fresh ISO lines.
	 *   When  pfb_log_age_cutoff() scans with a cutoff well in the past.
	 *   Then  only the 2 fresh lines survive.
	 */
	public function testMixedLegacyAndNewFormatDropsOnlyTheLegacyLines(): void
	{
		$now   = time();
		$fresh1 = date('Y-m-d H:i:s', $now - 60) . ' fresh one';
		$fresh2 = date('Y-m-d H:i:s', $now)      . ' fresh two';
		$lines  = ['legacy one', 'legacy two', $fresh1, $fresh2];

		$this->assertSame([$fresh1, $fresh2], pfb_log_age_cutoff($lines, $now - 3600),
			'the leading legacy run must be dropped; both fresh lines must survive'
		);
	}

	/**
	 * Leading expired run followed by fresh lines: only the fresh tail survives,
	 * dropped in the same chronological order (no reordering).
	 */
	public function testLeadingExpiredRunIsDroppedFreshTailSurvives(): void
	{
		$now      = time();
		$expired1 = date('Y-m-d H:i:s', $now - (40 * 86400)) . ' old one';
		$expired2 = date('Y-m-d H:i:s', $now - (35 * 86400)) . ' old two';
		$fresh1   = date('Y-m-d H:i:s', $now - 60) . ' new one';
		$fresh2   = date('Y-m-d H:i:s', $now)      . ' new two';

		$lines = [$expired1, $expired2, $fresh1, $fresh2];
		$cutoff = $now - (10 * 86400); // 10-day window

		$this->assertSame([$fresh1, $fresh2], pfb_log_age_cutoff($lines, $cutoff),
			'the leading 40/35-day-old lines must be dropped; the fresh tail must survive in order'
		);
	}

	/**
	 * S2.6 hostile row -- boundary, "kept" side: a line whose timestamp is
	 * EXACTLY at the cutoff (== now - N days) is NOT older than the cutoff --
	 * it must be kept (S2.2: "drop lines older than now - N days").
	 */
	public function testLineExactlyAtCutoffBoundaryIsKept(): void
	{
		$cutoff = time() - (10 * 86400);
		$line   = date('Y-m-d H:i:s', $cutoff) . ' boundary';

		$this->assertSame([$line], pfb_log_age_cutoff([$line], $cutoff),
			'a line timestamped exactly at the cutoff must be kept (not "older than")'
		);
	}

	/**
	 * S2.6 hostile row -- boundary, "dropped" side: a line one second OLDER
	 * than the cutoff must be dropped.
	 */
	public function testLineOneSecondOlderThanCutoffBoundaryIsDropped(): void
	{
		$cutoff = time() - (10 * 86400);
		$line   = date('Y-m-d H:i:s', $cutoff - 1) . ' just too old';

		$this->assertSame([], pfb_log_age_cutoff([$line], $cutoff),
			'a line one second older than the cutoff must be dropped'
		);
	}

	/**
	 * S2.6 hostile row -- a corrupted/truncated timestamp among the LEADING
	 * (still-scanning) run is treated as expired and dropped, same as any
	 * other unparseable line.
	 */
	public function testCorruptedPrefixInLeadingRunIsDroppedAsExpired(): void
	{
		$now    = time();
		$fresh  = date('Y-m-d H:i:s', $now) . ' fresh';
		$lines  = ['2026-07-08 14:3', $fresh]; // truncated, then a fresh line

		$this->assertSame([$fresh], pfb_log_age_cutoff($lines, $now - 3600),
			'a corrupted/truncated leading timestamp must be treated as expired and dropped'
		);
	}

	/**
	 * Once the first non-expired line is found, the scan stops -- everything
	 * after it is kept verbatim WITHOUT re-validation (S2.2: "single linear
	 * scan with an early stop... no need to touch the rest"). A corrupted line
	 * AFTER a confirmed keeper is kept as-is, not re-checked/dropped.
	 */
	public function testLinesAfterFirstKeeperAreKeptWithoutReValidation(): void
	{
		$now      = time();
		$keeper   = date('Y-m-d H:i:s', $now) . ' keeper';
		$garbled  = 'this line is garbled and would be unparseable on its own';

		$lines = [$keeper, $garbled];

		$this->assertSame([$keeper, $garbled], pfb_log_age_cutoff($lines, $now - 3600),
			'a garbled line AFTER the first keeper must be kept unconditionally, not re-validated'
		);
	}
}
