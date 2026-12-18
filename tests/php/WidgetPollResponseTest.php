<?php

declare(strict_types=1);

require_once __DIR__ . '/PidShimHarnessTrait.php';

use PHPUnit\Framework\TestCase;

/**
 * The widget's poll answer (`?getNewWidget=`) is lines of '||'-separated plain text that the page
 * script reads as text. Opened as a page it must not be read as HTML: it is sent as text/plain, and
 * the browser is told not to guess.
 */
final class WidgetPollResponseTest extends TestCase
{
	use PidShimHarnessTrait;

	private const ROOT = __DIR__ . '/../..';
	private const WIDGET = self::ROOT . '/src/usr/local/www/widgets/widgets/pfblockerng.widget.php';

	protected function pidShimPrefix(): string
	{
		return 'pfb_widget_poll_shim_';
	}

	/** Run the widget through php-cgi; the response headers are read back from headers_list() after the page ends. */
	private function runWidgetCgi(array $get): string
	{
		$root = var_export(self::ROOT, TRUE);
		$widget = var_export(self::WIDGET, TRUE);
		$getCode = var_export($get, TRUE);
		$preamble = $this->pidShimPreamble('widget include shim creation failed');
		$script = <<<PHP
<?php
\$GLOBALS['argv'] = ['widget'];
error_reporting(E_ERROR | E_PARSE);
\$_GET = {$getCode};
\$_POST = [];
register_shutdown_function(static function () { echo "\n--HEADERS--\n" . implode("\n", headers_list()); });
\$_SERVER = [];\$widgetname = 'pfblockerng';
{$preamble}
require {$root} . '/tests/php/bootstrap.php';
require {$widget};
PHP;
		$file = tempnam(sys_get_temp_dir(), 'pfb_poll_');
		$this->assertNotFalse($file);
		try {
			file_put_contents($file, $script);
			$cgi = trim((string) shell_exec('command -v php-cgi'));
			$this->assertNotSame('', $cgi, 'php-cgi is part of the test toolchain');
			$out = shell_exec(escapeshellarg($cgi) . ' -f ' . escapeshellarg($file) . ' 2>/dev/null');
		} finally {
			@unlink($file);
		}
		return (string) $out;
	}

	/** @return array{0: string, 1: string} body, header lines */
	private function split(string $response): array
	{
		$parts = explode("\n--HEADERS--\n", $response, 2);
		$this->assertCount(2, $parts, 'the header marker must follow the page output');
		return [$parts[0], $parts[1]];
	}

	public function testPollAnswerIsPlainTextTheBrowserMustNotSniff(): void
	{
		[$body, $headers] = $this->split($this->runWidgetCgi(['getNewWidget' => '1']));

		$this->assertStringContainsString('DNSBLSTATUS||', $body, 'the poll answer is the status lines');
		$this->assertMatchesRegularExpression('/^Content-Type: text\/plain/mi', $headers);
		$this->assertMatchesRegularExpression('/^X-Content-Type-Options: nosniff/mi', $headers);
	}

	public function testTheFailedDownloadsAnswerStaysHtml(): void
	{
		[$body, $headers] = $this->split($this->runWidgetCgi(['getNewFailed' => '1']));

		$this->assertDoesNotMatchRegularExpression('/^Content-Type: text\/plain/mi', $headers, 'the failed-downloads list is markup the script inserts');
		$this->assertNotSame('', trim($body), 'the failed-downloads answer is produced');
	}
}
