<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * A page that saves redirects to itself with its message in the "savemsg" query field, and shows it on the next load.
 * The message arrives whole, whatever characters it holds, and a savemsg in another shape shows nothing.
 *
 * The pages cannot be required off-appliance, so every redirect and every read of the field is extracted from the
 * shipped source and evaluated (PageStatementLoader.php).
 */
#[CoversNothing]
final class SavemsgRedirectTest extends TestCase
{
	private const PAGES = ['alerts', 'blacklist', 'category', 'category_edit', 'dnsbl', 'ip', 'safesearch'];

	/** @var list<string> */
	private static array $shown = [];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function tearDown(): void
	{
		$_REQUEST = $_GET = $_POST = [];
	}

	private static function path(string $page): string
	{
		return "src/usr/local/www/pfblockerng/pfblockerng_{$page}.php";
	}

	public static function box(string $message): void
	{
		self::$shown[] = $message;
	}

	/** @return iterable<string, array{0: string}> the page's own header() call */
	public static function redirects(): iterable
	{
		require_once __DIR__ . '/PageStatementLoader.php';
		foreach (self::PAGES as $page) {
			preg_match_all('/^\s*(header\((?=[^\n]*Location:)[^\n]*savemsg[^\n]*\));$/m', pfb_test_page_source(self::path($page)), $calls, PREG_OFFSET_CAPTURE);
			foreach ($calls[1] as $index => [$call]) {
				yield "{$page} #{$index}" => [$call];
			}
		}
	}

	#[DataProvider('redirects')]
	public function testARedirectCarriesTheWholeMessage(string $call): void
	{
		$message = 'IP: [ fe80::1%bce0 ] of [ R&D + QA #2 ] = "50%"';
		$scope = pfb_test_page_eval(
			'$sent = NULL; $capture = static function (string $header) use (&$sent): void { $sent = $header; }; '
			. '$capture(' . substr($call, strlen('header(')) . ';',
			['savemsg' => $message, 'result' => ['savemsg' => $message], 'pageview' => 'alert', 'return_page' => 'alert',
				'gtype' => 'ipv4', 'rowid' => 3, 'failure' => '&schcache=failed']
		);

		parse_str((string) parse_url(substr((string) $scope['sent'], strlen('Location: ')), PHP_URL_QUERY), $query);
		$this->assertSame($message, $query['savemsg'] ?? NULL, $call);
		$known = ['view' => 'alert', 'type' => 'ipv4', 'rowid' => '3', 'schcache' => 'failed', 'savemsg' => $message];
		$this->assertSame([], array_diff_assoc($query, $known), 'the other fields of the URL are kept, and none is added');
	}

	/** Every page of the list is covered: a redirect written in another form must not drop out of the test above. */
	public function testEveryPageThatSendsAMessageIsCovered(): void
	{
		$found = array_count_values(array_map(
			static fn (string $name): string => strtok($name, ' '),
			array_keys(iterator_to_array(self::redirects()))
		));
		foreach (self::PAGES as $page) {
			$sent = preg_match_all('/Location:[^\n]*savemsg/', pfb_test_page_source(self::path($page)));
			$this->assertSame($sent, $found[$page] ?? 0, $page);
		}
		$this->assertGreaterThan(10, array_sum($found));
	}

	/** @return iterable<string, array{0: string, 1: mixed, 2: list<string>}> page, posted savemsg, boxes shown */
	public static function reads(): iterable
	{
		foreach (self::PAGES as $page) {
			yield "{$page}: a message"      => [$page, 'Saved [ R&D <b> ]', ['Saved [ R&amp;D &lt;b&gt; ]']];
			yield "{$page}: a list"         => [$page, ['x'], []];
			yield "{$page}: a nested list"  => [$page, ['x' => ['y']], []];
			yield "{$page}: an empty value" => [$page, '', []];
			yield "{$page}: no message"     => [$page, NULL, []];
		}
	}

	/** @param list<string> $expected */
	#[DataProvider('reads')]
	public function testAPageShowsTheMessageOnlyWhenItIsText(string $page, mixed $posted, array $expected): void
	{
		$request = $posted === NULL ? [] : ['savemsg' => $posted];
		$_REQUEST = $_GET = $_POST = $request;
		$source = pfb_test_page_source(self::path($page));
		// Every top-level statement of the page that reads the field, then the group list's own box.
		preg_match_all('/^(\t?)(?:if \([^\n]*savemsg[^\n]*\) \{\n.*?\n\1\}|\$savemsg\s*=[^\n]*pfb_savemsg[^\n]*;)$/ms', $source, $found);
		$code = implode("\n", array_filter($found[0], static fn (string $part): bool => !str_contains($part, 'unset(')));
		$this->assertStringContainsString('savemsg', $code, 'the page reads the field');
		$this->assertStringContainsString('print_info_box(', $code, 'the page shows the message');

		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		self::$shown = [];
		try {
			pfb_test_page_eval(str_replace('print_info_box(', self::class . '::box(', $code), ['input_errors' => []]);
		} finally {
			restore_error_handler();
		}

		$this->assertSame([], $diagnostics);
		$this->assertSame($expected, self::$shown);
	}
}
