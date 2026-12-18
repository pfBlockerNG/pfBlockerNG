<?php

declare(strict_types=1);

require_once __DIR__ . '/support/RegexCheckStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * How pfb_dnsbl_regex_validation_errors() (issue #1656, #4322) carries the list to `pfb-core --check-regex` and its answer
 * back when something goes wrong: every failure blocks the save with a line saying so, never a silent pass.
 * DnsblRegexCheckTest covers the ordinary exchange; go/pfb_core tests what RE2 refuses.
 */
#[CoversFunction('pfb_dnsbl_regex_validation_errors')]
final class DnsblRegexEntryErrorTest extends TestCase
{
	use RegexCheckStandIn;

	public function testAMissingTimeoutLauncherFailsClosed(): void
	{
		$this->standIn(0);

		$this->assertSame(['The regular expressions could not be checked: the timeout program is missing.'], $this->check("a\n", FALSE, '/path/that/does/not/exist/timeout'));
	}

	public function testARefusalWithNoDiagnosticIsAFailureNotAPass(): void
	{
		$this->standIn(1);

		$this->assertSame(['The regular expressions could not be checked (exit 1): no diagnostic'], $this->check("a\n"));
	}

	public function testAListLargerThanThePipeBufferReachesPfbCoreWhole(): void
	{
		$this->standIn(0);
		$list = str_repeat("^ads\\.example\\.com$\n", 20000);
		$this->assertGreaterThan(65536, strlen($list), 'the list must outgrow one pipe buffer to need more than one write');

		$this->assertSame([], $this->check($list));
		$this->assertSame($list, file_get_contents($this->stdinPath()));
	}

	public function testAPfbCoreThatStopsReadingIsAStdinWriteFailure(): void
	{
		$this->standIn(0, '', FALSE);

		$this->assertSame(['The regular expressions could not be checked: stdin write failed'], $this->check(str_repeat("a\n", 200000)));
	}

	public function testANulInADiagnosticIsShownEscaped(): void
	{
		$this->standIn(1, "line 1: 'a\0b': refused\n");

		$this->assertSame(["line 1: 'a\\0b': refused"], $this->check("a\n"));
	}
}
