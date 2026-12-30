<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #6385: pfSense's print_input_errors() escapes each error itself. A page that escapes an error first shows the user `&gt;` and
 * `&#039;` in place of `>` and an apostrophe, so every page gives it plain text: pfb_text(), never pfb_text_html() or htmlspecialchars().
 * This scan sees an escape only in the statement that sets `$input_errors` or prints it, in a file that prints. An escape in a
 * function that makes the error elsewhere, or in the wizard, is for the tests of that function to catch.
 */
final class InputErrorsPlainTextTest extends TestCase
{
	private const SRC = __DIR__ . '/../../src/usr/local/';

	public function testNoPageEscapesAnErrorBeforePfSensePrintsIt(): void
	{
		$files = array_filter([...glob(self::SRC . 'www/pfblockerng/*.php'), ...glob(self::SRC . 'pkg/pfblockerng/*.inc')],
			static fn(string $file): bool => str_contains((string) file_get_contents($file), 'print_input_errors('));
		$this->assertContains(self::SRC . 'www/pfblockerng/pfblockerng_credentials.php', $files);
		$this->assertContains(self::SRC . 'pkg/pfblockerng/pfblockerng_geoip_page.inc', $files);

		$escaped = [];
		foreach ($files as $file) {
			preg_match_all('/(?:print_input_errors\(|\$input_errors(?:\[\])?\s*=)[^;]*(?:htmlspecialchars|pfb_text_html)[^;]*;/', php_strip_whitespace($file), $found);
			foreach ($found[0] as $statement) {
				$escaped[] = basename($file) . ': ' . trim($statement);
			}
		}
		$this->assertSame([], $escaped);
	}
}
