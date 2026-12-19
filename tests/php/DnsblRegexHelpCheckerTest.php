<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #3059: the Regex List help must say which checker the editor runs, that it
 * is advisory, and what validates on save. Issue #4322: that is RE2, as the decider
 * serves it, so the help links RE2's syntax and makes none of the Python gate's
 * claims (a 256-character limit, printable ASCII only, matching-work checks, a
 * required leading ^).
 *
 * The editor's inline checker is a second implementation of Python's regex parser
 * and marks valid patterns (issue #3063). Nothing in the UI told a user the marker
 * could be wrong, so the natural response was to edit a working rule until it
 * cleared -- silently weakening their blocking.
 *
 * The rendered string is taken from the function, not scraped out of the file: a
 * scrape pins the shape of the source (how the value is returned) rather than the
 * prose, and fails on a refactor that changes nothing a user sees.
 */
final class DnsblRegexHelpCheckerTest extends TestCase
{
	private static function helpText(): string
	{
		return pfb_dnsbl_regex_help_text();
	}

	public function testHelpLinksTheRe2SyntaxReference(): void
	{
		self::assertStringContainsString(
			'github.com/google/re2/wiki/Syntax',
			self::helpText(),
			'the help must link the RE2 syntax reference'
		);
	}

	public function testHelpMakesNoneOfThePythonGatesClaims(): void
	{
		$help = self::helpText();
		foreach (['docs.python.org', '256', 'printable ASCII', 'matching-work', 'leading <code>^</code>'] as $claim) {
			self::assertStringNotContainsString($claim, $help, "the help still says: {$claim}");
		}
	}

	/**
	 * The admin is told the limits as decided: caps on each rule (5,000 instructions, 32,768 character-range entries), each
	 * rule judged on its own; a feed download of more than 10,000 regex rules refused whole, the feed keeping its previous
	 * version; a warning for a feed past 1,000 regex rules. No budget that rules share is stated: there is none.
	 */
	public function testHelpStatesTheCapsPerRuleAndPerFeed(): void
	{
		$help = self::helpText();
		foreach (['5,000 instructions', '32,768 character-range entries', 'judged on its own', '10,000 regex rules',
			'previous version', '1,000 regex rules'] as $statement) {
			self::assertStringContainsString($statement, $help, "the Regex List help must say: {$statement}");
		}
		foreach (['add up to', '64 MiB', 'lost rules'] as $budget) {
			self::assertStringNotContainsString($budget, $help, "the Regex List help still states a budget: {$budget}");
		}

		$page = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		self::assertNotFalse($page);
		self::assertStringNotContainsString('a pattern of any length is used', $page);
		self::assertStringContainsString('5,000 instructions', $page);
		self::assertStringNotContainsString('add up to', $page, 'the length-cap help still states a budget');
	}

	/**
	 * The help states the bounds decided on 2026-12-18: the width of a rule's character ranges, the ceiling of 50,000
	 * instructions per feed download (refused whole, like the rule count), and the warning above 10,000 instructions. The
	 * length-cap help no longer says that a pattern of any length is used.
	 */
	public function testHelpStatesTheRangeWidthAndTheFeedInstructionCeiling(): void
	{
		$help = self::helpText();
		foreach (['65,536 characters', '50,000 instructions', '10,000 instructions'] as $statement) {
			self::assertStringContainsString($statement, $help, "the Regex List help must say: {$statement}");
		}

		$page = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		self::assertNotFalse($page);
		self::assertStringNotContainsString('of any length', $page, 'the length-cap help still says any length is used');
	}

	/**
	 * Every rule is bounded by its length, 1,024 bytes, whatever the length-cap option, and by 4 Unicode class escapes: the
	 * Regex List help states both, and no longer that a letter outside a class counts three times. The length-cap help no
	 * longer says that a valid pattern is used whatever its length.
	 */
	public function testHelpStatesTheMandatoryLengthCap(): void
	{
		$help = self::helpText();
		self::assertStringContainsString('1,024 bytes', $help, 'the Regex List help must state the length cap');
		self::assertStringContainsString('more than 4 <code>\\p</code>', $help, 'the Regex List help must state the escape cap');
		self::assertStringNotContainsString('three times', $help, 'the Regex List help still weighs letters');

		$page = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		self::assertNotFalse($page);
		self::assertStringContainsString('1,024 bytes', $page, 'the length-cap help must state the length cap that always applies');
		self::assertStringNotContainsString('whatever its length', $page, 'the length-cap help still says any length is used');
	}

	/**
	 * scripts/check_noopener.py scans `src/usr/local/www` only, and this help lives
	 * under `src/usr/local/pkg`, so the repo-wide gate never sees these links. This
	 * assertion is what pins them.
	 */
	public function testExternalLinksCarryTargetAndRel(): void
	{
		$help = self::helpText();
		$links = preg_match_all('/<a\s[^>]*href="https:/', $help);
		self::assertGreaterThan(0, $links, 'expected at least one external link to pin');
		self::assertSame(
			$links,
			preg_match_all('/<a\s[^>]*rel="noopener noreferrer"[^>]*>/', $help),
			'every https link in this help must carry rel="noopener noreferrer"'
		);
		self::assertSame(
			$links,
			preg_match_all('/<a\s[^>]*target="_blank"[^>]*>/', $help),
			'every https link in this help must open in a new tab'
		);
	}
}
