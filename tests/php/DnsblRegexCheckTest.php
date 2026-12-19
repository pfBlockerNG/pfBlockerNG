<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4322: the DNSBL page checks its regex list with this machine's `pfb-core --check-regex` (with `--regex-cap` while the
 * cap is on), the list on stdin, instead of a Python probe. pfb-core answers as the decider serves (RE2), one `line <n>: ...`
 * per refused pattern on stderr and exit 1; go/pfb_core tests what it refuses. Here a stand-in pfb-core records what it is
 * given and answers as told.
 */
#[CoversFunction('pfb_dnsbl_regex_validation_errors')]
final class DnsblRegexCheckTest extends TestCase
{
	private string $dir;

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_regex_check_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir("{$this->dir}/core/bin", 0o755, TRUE);
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	/** A stand-in pfb-core: records its arguments and stdin, writes $stderr to stderr, exits with $status. */
	private function standIn(int $status, string $stderr = ''): void
	{
		$bin = "{$this->dir}/core/bin/pfb-core";
		file_put_contents($bin, "#!/bin/sh\nprintf '%s\\n' \"\$@\" > {$this->dir}/args\ncat > {$this->dir}/stdin\n" .
			'printf %s ' . escapeshellarg($stderr) . " >&2\nexit {$status}\n");
		chmod($bin, 0o755);
	}

	private function check(string $list, bool $cap): array
	{
		return pfb_dnsbl_regex_validation_errors($list, $cap, "{$this->dir}/core");
	}

	public function testTheListGoesToPfbCoreCheckRegexAndAServedListHasNoError(): void
	{
		$this->standIn(0);

		$this->assertSame([], $this->check("^ads\\.example$ # Ads\n", FALSE));
		$this->assertSame(['--check-regex'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
		$this->assertSame("^ads\\.example$ # Ads\n", file_get_contents("{$this->dir}/stdin"));
	}

	public function testTheCapIsPassedWhileOn(): void
	{
		$this->standIn(0);

		$this->check("a\n", TRUE);

		$this->assertSame(['--check-regex', '--regex-cap'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
	}

	public function testTheSyntaxOnlyCheckIsAskedForOnRequest(): void
	{
		$this->standIn(0);

		$this->assertSame([], pfb_dnsbl_regex_validation_errors("a\n", FALSE, "{$this->dir}/core", '/usr/bin/timeout', TRUE));
		$this->assertSame(['--check-regex', '--syntax-only'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));

		pfb_dnsbl_regex_validation_errors("a\n", TRUE, "{$this->dir}/core", '/usr/bin/timeout', TRUE);
		$this->assertSame(['--check-regex', '--regex-cap', '--syntax-only'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
	}

	/** The package upgrade's probe asks for the syntax-only check, so it never comments out a rule for its size. */
	public function testTheUpgradeProbeAsksForTheSyntaxOnlyCheck(): void
	{
		$this->standIn(1, "line 1: '(unclosed': RE2 refuses it: error parsing regexp: missing closing ): `(unclosed`\n");

		$errors = pfb_dnsbl_regex_upgrade_probe("(unclosed\n", TRUE, "{$this->dir}/core");

		$this->assertSame(['--check-regex', '--regex-cap', '--syntax-only'], file("{$this->dir}/args", FILE_IGNORE_NEW_LINES));
		$this->assertCount(1, $errors);
	}

	public function testEachRefusedLineIsAnError(): void
	{
		$this->standIn(1, "line 2: '^(?=x)y$': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`\n"
			. "line 3: 'z[': RE2 refuses it: error parsing regexp: missing closing ]: `[`\n");

		$this->assertSame([
			"line 2: '^(?=x)y$': RE2 refuses it: error parsing regexp: invalid or unsupported Perl syntax: `(?=`",
			"line 3: 'z[': RE2 refuses it: error parsing regexp: missing closing ]: `[`",
		], $this->check("a\n^(?=x)y$\nz[\n", FALSE));
	}

	public function testACheckThatCannotRunSaysSo(): void
	{
		$this->assertSame(['The regular expressions could not be checked: a pfBlockerNG program is missing. Reinstall the package.'], $this->check("a\n", FALSE), 'no binary');

		$this->standIn(2, "pfb-core: usage: pfb-core --check-regex [--regex-cap]\n");
		$this->assertSame(['The regular expressions could not be checked (exit 2): pfb-core: usage: pfb-core --check-regex [--regex-cap]'],
			$this->check("a\n", FALSE));
	}

	public function testAnEmptyListIsNotChecked(): void
	{
		$this->assertSame([], $this->check('', TRUE), 'no binary is needed for an empty list');
	}
}
