<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/AlertsPageLoader.php';

/**
 * The Alerts filter compiles a regular expression that arrives in the request URL and runs it
 * against every log row. A pattern whose matching explodes would be retried on each row, so one
 * GET could hold a web worker for the length of the log. pfb_match_filter_field() therefore
 * bounds one match (by the configured limit or 50,000, whichever is smaller), and once a pattern
 * has failed to complete it is not run again and filters nothing.
 */
#[CoversFunction('pfb_match_filter_field')]
final class AlertsFilterRegexBoundTest extends TestCase
{
	private static function row(string $value, int $key = 3): array
	{
		return [$key => $value];
	}

	protected function setUp(): void
	{
		pfb_test_load_alerts_page_functions();
	}

	public function testOneMatchIsBoundedByTheBacktrackLimit(): void
	{
		// Unbounded (the PHP default of 1,000,000) this pattern completes and matches nothing; bounded it gives up.
		$subject = str_repeat('a', 45) . 'bx';

		$this->assertTrue(
			pfb_match_filter_field(self::row($subject), [3 => 'a*a*a*a*a*a*b$|bc$']),
			'a pattern the matcher gave up on hides no row'
		);
	}

	public function testGivenUpPatternIsNotRunAgainAndHidesNoLaterRow(): void
	{
		$pattern = 'd*d*d*d*d*d*e$';

		$this->assertTrue(pfb_match_filter_field(self::row(str_repeat('d', 400) . 'ef'), [3 => $pattern]));
		$this->assertTrue(
			pfb_match_filter_field(self::row('zz'), [3 => $pattern]),
			'the pattern does not match this row, so only the memory of its failure keeps the row shown'
		);
	}

	public function testTheBacktrackLimitIsRestoredAfterEveryMatch(): void
	{
		$original = ini_get('pcre.backtrack_limit');
		ini_set('pcre.backtrack_limit', '123456');
		try {
			pfb_match_filter_field(self::row('example.com'), [3 => 'example']);
			$this->assertSame('123456', ini_get('pcre.backtrack_limit'), 'after a match that completes');

			pfb_match_filter_field(self::row(str_repeat('m', 400) . 'nx'), [3 => 'm*m*m*m*m*m*n$']);
			$this->assertSame('123456', ini_get('pcre.backtrack_limit'), 'after a match that gives up');
		} finally {
			ini_set('pcre.backtrack_limit', (string) $original);
		}
	}

	public function testALowerConfiguredLimitIsKept(): void
	{
		// Completes within 50,000 backtracks, not within 100.
		$subject = str_repeat('c', 15) . 'dx';
		$original = ini_get('pcre.backtrack_limit');
		ini_set('pcre.backtrack_limit', '100');
		try {
			$this->assertTrue(
				pfb_match_filter_field(self::row($subject), [3 => 'c*c*c*c*d$']),
				'the configured 100 bounds the match, not 50,000'
			);
			$this->assertSame('100', ini_get('pcre.backtrack_limit'));
		} finally {
			ini_set('pcre.backtrack_limit', (string) $original);
		}
	}

	/**
	 * Given  pcre.backtrack_limit set to -1 in php.ini (PCRE's own maximum, effectively no bound)
	 * When   a URL-supplied pattern explodes on a row
	 * Then   the match is still bounded by 50,000: the matcher gives up and the row is kept, and the configured value
	 *        is restored afterwards
	 */
	public function testANegativeConfiguredLimitStillBoundsTheMatch(): void
	{
		// Completes and matches nothing without a bound; gives up within 50,000 backtracks.
		$subject = str_repeat('s', 45) . 'tx';
		$original = ini_get('pcre.backtrack_limit');
		ini_set('pcre.backtrack_limit', '-1');
		try {
			$this->assertTrue(
				pfb_match_filter_field(self::row($subject), [3 => 's*s*s*s*s*s*t$|tc$']),
				'a limit of -1 must not lift the 50,000 bound'
			);
			$this->assertSame('-1', ini_get('pcre.backtrack_limit'), 'the configured value is restored');
		} finally {
			ini_set('pcre.backtrack_limit', (string) $original);
		}
	}

	/**
	 * Given  pcre.backtrack_limit set to 0 in php.ini, with the PCRE JIT off (the JIT path does not apply a 0 limit)
	 * When   ordinary patterns are matched
	 * Then   they match and reject as usual (bounded by 50,000), and none is reported as ignored
	 */
	public function testAZeroConfiguredLimitDoesNotMakeEveryPatternGiveUp(): void
	{
		$original = ini_get('pcre.backtrack_limit');
		$originalJit = ini_get('pcre.jit');
		$GLOBALS['pfb_filter_ignored'] = 0;
		ini_set('pcre.jit', '0');
		ini_set('pcre.backtrack_limit', '0');
		try {
			$this->assertTrue(pfb_match_filter_field(self::row('zero.example.com'), [3 => 'zero\.example']));
			$this->assertFalse(
				pfb_match_filter_field(self::row('other.org'), [3 => 'zero\.limit']),
				'a pattern that does not match still hides the row'
			);
			$this->assertSame(0, $GLOBALS['pfb_filter_ignored'], 'no ordinary pattern is given up on');
			$this->assertSame('0', ini_get('pcre.backtrack_limit'), 'the configured value is restored');
		} finally {
			ini_set('pcre.backtrack_limit', (string) $original);
			ini_set('pcre.jit', (string) $originalJit);
		}
	}

	public function testNegatedFailedPatternKeepsTheRow(): void
	{
		$subject = str_repeat('g', 400) . 'hi';
		$this->assertTrue(
			pfb_match_filter_field(self::row($subject), [3 => '!g*g*g*g*g*g*h$']),
			'a negated pattern that could not finish does not exclude the row'
		);
	}

	public function testOrdinaryFiltersStillMatchAndReject(): void
	{
		$this->assertTrue(pfb_match_filter_field(self::row('Example.COM'), [3 => 'example\.com']));
		$this->assertFalse(pfb_match_filter_field(self::row('other.org'), [3 => 'example\.com']));
		$this->assertFalse(pfb_match_filter_field(self::row('example.com'), [3 => '!example\.com']));
		$this->assertTrue(pfb_match_filter_field(self::row('other.org'), [3 => '!example\.com']));
	}

	public function testFailedPatternDoesNotPoisonAnotherPattern(): void
	{
		$subject = str_repeat('j', 400) . 'kl';
		pfb_match_filter_field(self::row($subject), [3 => 'j*j*j*j*j*j*k$']);
		$this->assertTrue(pfb_match_filter_field(self::row($subject), [3 => 'l$']));
	}

	public function testAPatternThatDoesNotCompileStillMatchesNoRow(): void
	{
		$this->assertFalse(pfb_match_filter_field(self::row('aa'), [3 => 'a{2,1}']), 'as before the bound');
		$this->assertFalse(pfb_match_filter_field(self::row('aa'), [3 => 'a{2,1}']), 'and on every later row');
	}

	/**
	 * Scenario: the page tells the user when a filter pattern is ignored.
	 * Given a pattern the matcher gives up on (a runtime limit), each row check that ignores it is
	 * counted in $pfb_filter_ignored, which the page turns into a warning box before the table.
	 * A pattern that matches normally, or one that does not compile (it matches no row, as before),
	 * counts nothing, so no notice appears.
	 */
	public function testAnIgnoredPatternIsCountedForTheNoticeAndAMatchingOneIsNot(): void
	{
		$GLOBALS['pfb_filter_ignored'] = 0;

		pfb_match_filter_field(self::row('example.com'), [3 => 'example']);
		pfb_match_filter_field(self::row('other.org'), [3 => 'example']);
		pfb_match_filter_field(self::row('aa'), [3 => 'a{2,1}']);
		$this->assertSame(0, $GLOBALS['pfb_filter_ignored'], 'patterns that run to completion are never reported as ignored');

		$pattern = 'p*p*p*p*p*p*q$';
		pfb_match_filter_field(self::row(str_repeat('p', 400) . 'qr'), [3 => $pattern]);
		$this->assertSame(1, $GLOBALS['pfb_filter_ignored'], 'the row on which the pattern gave up is counted');
		pfb_match_filter_field(self::row('zz'), [3 => $pattern]);
		$this->assertSame(2, $GLOBALS['pfb_filter_ignored'], 'a later row that skips the given-up pattern is counted');
	}

	public function testMissingRowKeyRaisesNoWarning(): void
	{
		$warnings = [];
		set_error_handler(static function (int $no, string $str) use (&$warnings): bool {
			$warnings[] = $str;
			return TRUE;
		});
		try {
			$result = pfb_match_filter_field([], [7 => 'anything']);
		} finally {
			restore_error_handler();
		}
		$this->assertSame([], $warnings, 'a filter on a field the row lacks must not warn');
		$this->assertFalse($result, 'a row without the field cannot match a positive filter');
	}
}
