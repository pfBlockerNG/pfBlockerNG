<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1867 -- a backslash-escaped '#' belongs to the regex, not the description.
 *
 * The description starts at the first '#' preceded by an EVEN number of backslashes; no unescaping step is needed, since
 * RE2 reads "\#" as a literal '#'. PHP's pfb_split_regex_line() is the twin of regexrules.SplitRegexLine
 * (go/pfb_core/dns/decider), which the decider and `pfb-core --check-regex` split with; these rows are TestSplitRegexLine's,
 * so the two cannot drift apart unnoticed.
 */
#[CoversFunction('pfb_split_regex_line')]
final class DnsblRegexHashEscapeTest extends TestCase
{
	/** @return array<string, array{string, string, ?string}> */
	public static function lineProvider(): array
	{
		return [
			'no marker' => ['^ads\\.example\\.com$', '^ads\\.example\\.com$', NULL],
			'description follows the marker' => ['^ads\\.example\\.com$#plain', '^ads\\.example\\.com$', 'plain'],
			'escaped hash stays in the pattern, the bare one is the marker' =>
				['^track\\.example\\.com/\\#/ads$#adshash', '^track\\.example\\.com/\\#/ads$', 'adshash'],
			'escaped hash and no description' => ['^ads\\#tag\\.example\\.com$', '^ads\\#tag\\.example\\.com$', NULL],
			'an escaped backslash does not escape the hash after it' => ['^ads\\\\#evenrun', '^ads\\\\', 'evenrun'],
			'three backslashes escape it' => ['a\\\\\\#b#d', 'a\\\\\\#b', 'd'],
			'four backslashes do not' => ['a\\\\\\\\#d', 'a\\\\\\\\', 'd'],
			'a leading escaped hash is a pattern' => ['\\#foo', '\\#foo', NULL],
			'a leading bare hash is an empty pattern with a description' => ['# note', '', ' note'],
			'an empty description is not no description' => ['pattern#', 'pattern', ''],
			'only the first marker splits' => ['a#b#c', 'a', 'b#c'],
			'another character resets the backslash run' => ['a\\b#c', 'a\\b', 'c'],
			'a backslash run reset by a non-ASCII character' => ["\\\u{e9}#c", "\\\u{e9}", 'c'],
			'empty line' => ['', '', NULL],
		];
	}

	#[DataProvider('lineProvider')]
	public function testTheLineSplitsAtTheFirstUnescapedHash(string $line, string $pattern, ?string $description): void
	{
		$this->assertSame([$pattern, $description], pfb_split_regex_line($line));
	}
}
