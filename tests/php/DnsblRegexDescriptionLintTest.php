<?php

declare(strict_types=1);

require_once __DIR__ . '/support/RegexCheckStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1868 -- the documented 15-character description limit is advisory, and
 * the editor is where it gets said.
 *
 * The Regex List help text tells the admin to keep each description under 15
 * characters because the Alerts tab shows it, but nothing checked it: a longer
 * description saved without a word, and the admin only found out later when
 * reading Alerts.
 *
 * The chosen shape is ADVISORY, not a save blocker: an existing config carrying
 * a long description must keep saving, including on saves that have nothing to
 * do with the regex list. So the check lives on the lint endpoint's path
 * (severity 'warning') and NOT in pfb_dnsbl_regex_validation_errors(), which is
 * what the save handler consults. Both halves of that split are pinned here --
 * a warning that also blocked the save would be the wrong fix passing a
 * one-sided test. The save half runs against a stand-in pfb-core that serves the
 * list (#4322), so any line it returns could only come from PHP.
 */
#[CoversFunction('pfb_lint_diagnostics')]
#[CoversFunction('pfb_dnsbl_regex_description_warnings')]
final class DnsblRegexDescriptionLintTest extends TestCase
{
	private const OVER_LIMIT = 'this description is far too long';
	private const AT_LIMIT = '123456789012345';

	use RegexCheckStandIn;

	/** @return array<int, array{line: int, message: string, severity: string}> */
	private static function warnings(string $contents): array
	{
		return pfb_dnsbl_regex_description_warnings($contents);
	}

	public function testAnOverLongDescriptionIsFlaggedByTheLint(): void
	{
		// The lint endpoint's regex lang merges the description warning with the check's own lines; this stand-in Core
		// folder has no pfb-core, so the check adds its line-1 infrastructure warning beside it.
		$diagnostics = pfb_lint_diagnostics('regex', "^ads\\.example\\.com$ # " . self::OVER_LIMIT . "\n", FALSE, NULL, NULL, NULL,
			"{$this->checkDir}/core");
		$warnings = array_values(array_filter(
			$diagnostics,
			static fn (array $d): bool => str_starts_with($d['message'], 'description is ')
		));
		$this->assertCount(1, $warnings, 'expected exactly one advisory warning, got: ' . var_export($diagnostics, TRUE));
		$this->assertSame('warning', $warnings[0]['severity']);
		$this->assertSame(1, $warnings[0]['line'], 'the warning must carry the source line it belongs to');
		$this->assertSame('description is 32 characters; keep it to 15 or fewer — the Alerts tab shows it', $warnings[0]['message']);
	}

	public function testAnOverLongDescriptionStillSaves(): void
	{
		// The advisory half of the contract: a warning must never become a save
		// blocker, or every existing config with a long description breaks.
		$this->standIn(0);
		$this->assertSame(
			[],
			$this->check("^ads\\.example\\.com$ # " . self::OVER_LIMIT . "\n"),
			'the description-length check must not reach the save-time validator'
		);
	}

	public function testADescriptionExactlyAtTheLimitIsNotFlagged(): void
	{
		// The boundary, asserted from the allowed side so the rule is "> 15", not ">= 15".
		$this->assertSame(
			[],
			self::warnings("^ads\\.example\\.com$ # " . self::AT_LIMIT . "\n"),
			'a 15-character description is within the documented limit'
		);
	}

	/** Issue #6423: the limit counts characters, not bytes: eight "é" are eight characters and sixteen bytes. */
	public function testADescriptionIsMeasuredInCharacters(): void
	{
		$this->assertSame([], self::warnings("^ads\\.example\\.com$ # éééééééé\n"));
		$this->assertSame(['description is 16 characters; keep it to 15 or fewer — the Alerts tab shows it'],
			array_column(self::warnings("^ads\\.example\\.com$ # " . str_repeat('é', 16) . "\n"), 'message'));
	}

	public function testALineWithNoDescriptionIsNotFlagged(): void
	{
		$this->assertSame(
			[],
			self::warnings("^ads\\.example\\.com$\n"),
			'a row with no description has nothing to measure'
		);
	}

	public function testTheWarningNamesTheRightLineInAMultiLineList(): void
	{
		// Line mapping is the whole point of a gutter diagnostic; a warning
		// pinned to the wrong row is worse than none.
		$contents = "^one\\.example\\.com$ # short\n"
			. "# a whole-line comment\n"
			. "^two\\.example\\.com$ # " . self::OVER_LIMIT . "\n";
		$warnings = array_values(array_filter(
			self::warnings($contents),
			static fn (array $d): bool => $d['severity'] === 'warning'
		));
		$this->assertCount(1, $warnings);
		$this->assertSame(3, $warnings[0]['line'], 'the warning must point at the third source line');
	}

	public function testAnEscapedHashInThePatternIsNotCountedAsADescription(): void
	{
		// Composes with #1867: the length rule measures the REAL description, so
		// an escaped hash inside the pattern must not fabricate one.
		$this->assertSame(
			[],
			self::warnings("^ads\\#" . self::OVER_LIMIT . "$\n"),
			'an escaped hash keeps the rest of the line in the pattern, so there is no description to measure'
		);
	}
}
