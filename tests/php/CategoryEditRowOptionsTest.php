<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Group editor save: a source row's Format, State and Action must each be a choice its select offers.
 * Any other value is an input error, so the save stores nothing.
 *
 * The page cannot be required off-appliance, so its own option arrays and select checks are extracted
 * from the shipped source and evaluated (PageStatementLoader.php).
 */
#[CoversNothing]
final class CategoryEditRowOptionsTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';

	private const IP_FORMATS = ['auto', 'geoip', 'regex', 'whois', 'asn', 'rsync'];
	private const STATES     = ['Enabled', 'Disabled', 'Hold', 'Flex'];

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function tearDown(): void
	{
		$_POST = [];
	}

	/**
	 * The input errors of the page's select checks over $post, which must raise no PHP diagnostic.
	 *
	 * @param array<string, string> $post
	 * @return list<string>
	 */
	private static function errors(string $gtype, array $post): array
	{
		$_POST = $post + ['aliasname' => 'feeds', 'action' => 'Disabled'];
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '$options_format			=', '$options_cron')
				. pfb_test_page_statement(self::PAGE, '/\$options_row_action\s*=/')
				. pfb_test_page_region(self::PAGE, '$select_options = array(', 'if (empty($_POST[\'aliasname\'])) {'),
				['gtype' => $gtype, 'input_errors' => [], 'pfb_logging_default' => 'default']
			);
		} finally {
			restore_error_handler();
		}
		self::assertSame([], $diagnostics);
		return $scope['input_errors'];
	}

	/** @return array<string, string> */
	private static function row(string $gtype, int $row = 0): array
	{
		return ["format-{$row}" => 'auto', "state-{$row}" => 'Enabled', "url-{$row}" => 'https://192.0.2.1/feed', "header-{$row}" => "feed{$row}"]
			+ ($gtype === 'dnsbl' ? ["action-{$row}" => 'Deny'] : []);
	}

	/** @return iterable<string, array{0: string, 1: string, 2: string}> type, column, value */
	public static function offered(): iterable
	{
		$columns = [
			'ipv4'	=> ['format' => self::IP_FORMATS, 'state' => self::STATES],
			'ipv6'	=> ['format' => self::IP_FORMATS, 'state' => self::STATES],
			'dnsbl'	=> ['format' => ['auto', 'rsync'], 'state' => self::STATES, 'action' => ['Deny', 'Permit']],
		];
		foreach ($columns as $gtype => $options) {
			foreach ($options as $column => $values) {
				foreach ($values as $value) {
					yield "{$gtype} {$column} {$value}" => [$gtype, $column, $value];
				}
			}
		}
	}

	#[DataProvider('offered')]
	public function testEveryOfferedChoiceIsAccepted(string $gtype, string $column, string $value): void
	{
		$this->assertSame([], self::errors($gtype, ["{$column}-0" => $value] + self::row($gtype)));
	}

	/** @return iterable<string, array{0: string, 1: string, 2: string}> type, column, value */
	public static function notOffered(): iterable
	{
		foreach (['ipv4', 'ipv6', 'dnsbl'] as $gtype) {
			yield "{$gtype} state, unknown"      => [$gtype, 'state', 'Whatever'];
			yield "{$gtype} state, label"        => [$gtype, 'state', 'ON'];
			yield "{$gtype} state, empty"        => [$gtype, 'state', ''];
			yield "{$gtype} format, unknown"     => [$gtype, 'format', 'zip'];
			yield "{$gtype} format, other case"  => [$gtype, 'format', 'Auto'];
			yield "{$gtype} format, empty"       => [$gtype, 'format', ''];
		}
		yield 'dnsbl format, an IP format' => ['dnsbl', 'format', 'geoip'];
		yield 'dnsbl action, unknown'      => ['dnsbl', 'action', 'Allow'];
		yield 'dnsbl action, group action' => ['dnsbl', 'action', 'unbound'];
		yield 'dnsbl action, empty'        => ['dnsbl', 'action', ''];
	}

	#[DataProvider('notOffered')]
	public function testAValueTheSelectDoesNotOfferIsRefusedByName(string $gtype, string $column, string $value): void
	{
		$post = self::row($gtype) + ["{$column}-3" => $value] + self::row($gtype, 3);

		$this->assertSame(["Invalid value submitted for field: {$column}-3"], self::errors($gtype, $post));
	}

	public function testEachValueThatIsNotOfferedIsNamed(): void
	{
		$post = ['state-0' => 'Whatever', 'action-1' => 'Allow'] + self::row('dnsbl') + self::row('dnsbl', 1);

		$this->assertSame(
			['Invalid value submitted for field: state-0', 'Invalid value submitted for field: action-1'],
			self::errors('dnsbl', $post)
		);
	}

	/** The group's own Action select is another list; it still falls back to its default without an error. */
	public function testTheGroupActionIsNotCheckedAgainstTheRowChoices(): void
	{
		$this->assertSame([], self::errors('dnsbl', ['action' => 'unbound'] + self::row('dnsbl')));
		$this->assertSame('unbound', $_POST['action']);
	}
}
