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
