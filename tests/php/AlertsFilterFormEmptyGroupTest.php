<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

if (!class_exists('Form_Group', FALSE)) {
	// pfSense's Form_Group, as far as the Alert Filter form uses it: keeps the inputs added to it.
	class Form_Group
	{
		/** @var list<object> */
		public array $inputs = [];

		public function __construct(public ?string $title)
		{
		}

		public function add(object $input): object
		{
			$this->inputs[] = $input;
			return $input;
		}
	}
}

if (!class_exists('Form_Section', FALSE)) {
	// pfSense's Form_Section, as far as the Alert Filter form uses it: keeps the groups added to it.
	class Form_Section
	{
		/** @var list<Form_Group> */
		public array $groups = [];

		public function add(Form_Group $group): Form_Group
		{
			$this->groups[] = $group;
			return $group;
		}
	}
}

/**
 * Issue #5398: a Reports filter keeps only the filter fields that hold a value, and drops a group with none
 * (`array_filter()` over $filterfieldsarray). The Alert Filter form below must then read an empty value for every
 * field it no longer holds, and log nothing, whatever groups the filter left.
 *
 * The page cannot be required off-appliance: its own init block, its own "remove blank entries" block and its own
 * filter-form region are extracted from the shipped source and evaluated (PageStatementLoader.php).
 */
#[CoversNothing]
final class AlertsFilterFormEmptyGroupTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_alerts.php';

	public static function setUpBeforeClass(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	/** The page's $filterfieldsarray after a filter POST that typed $typed ([group][key] => value). */
	private static function filteredFields(array $typed): array
	{
		$init  = pfb_test_page_region(self::PAGE, '$filterfieldsarray	= array();', '// $alert_log is set by the view handler');
		$scope = pfb_test_page_eval($init, []);
		$fields = $scope['filterfieldsarray'];
		// The POST handler stores every field of the view's groups, a blank one as NULL.
		foreach ($fields as $group => $keys) {
			foreach (array_keys($keys) as $key) {
				$fields[$group][$key] = $typed[$group][$key] ?? NULL;
			}
		}
		$blanks = pfb_test_page_region(self::PAGE, '$filterfieldsarray[0]	= array_filter(', "\t}\n\n\t// Clear Filter Alerts");
		return pfb_test_page_eval($blanks, ['filterfieldsarray' => $fields])['filterfieldsarray'];
	}

	/**
	 * Build the page's Alert Filter form for $fields; returns [diagnostics logged, input name => value].
	 *
	 * @return array{0: list<string>, 1: array<string, mixed>}
	 */
	private static function buildForm(array $fields, string $title): array
	{
		$region = pfb_test_page_region(
			self::PAGE,
			"if (!\$alert_summary && (\$alert_title != 'DNS Reply')) {",
			"if (!\$alert_summary) {\n\t\$group = new Form_Group(NULL);\n\t\$btnsubmit"
		);
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval($region, [
				'alert_summary'     => FALSE,
				'alert_title'       => $title,
				'pfb'               => ['dnsbl' => PfbToggle::On],
				'filterfieldsarray' => $fields,
				'section'           => new Form_Section(),
			]);
		} finally {
			restore_error_handler();
		}
		$values = [];
		foreach ($scope['section']->groups as $group) {
			foreach ($group->inputs as $input) {
				$values[$input->name] = $input->value;
			}
		}
		return [$diagnostics, $values];
	}

	/** @return array<string, array{0: array<int, array<int, string>>, 1: string, 2: array<string, string>}> */
	public static function filters(): array
	{
		return [
			'DNSBL domain only, Alerts view (IP group dropped)' => [
				[1 => [8 => 'example.com']], 'DNSBL Block', ['filterlogentries_dnsbldomain' => 'example.com'],
			],
			'DNSBL domain only, Unified view (IP and Reply groups dropped)' => [
				[1 => [8 => 'example.com']], 'Unified Logs', ['filterlogentries_dnsbldomain' => 'example.com'],
			],
			'Reply domain only, DNS Reply view (DNSBL group dropped)' => [
				[2 => [85 => 'example.net']], 'DNS Reply', ['filterlogentries_replydomain' => 'example.net'],
			],
			'IP interface only (other IP fields and both DNS groups dropped)' => [
				[0 => [2 => 'wan']], 'Unified Logs', ['filterlogentries_ipint' => 'wan'],
			],
			'one field of every group' => [
				[0 => [7 => '192.0.2.1'], 1 => [8 => 'example.com'], 2 => [85 => 'example.net']], 'Unified Logs',
				[
					'filterlogentries_ipsrcip'     => '192.0.2.1',
					'filterlogentries_dnsbldomain' => 'example.com',
					'filterlogentries_replydomain' => 'example.net',
				],
			],
		];
	}

	/**
	 * Given a filter that typed $typed into the $title view,
	 * When  the page builds its Alert Filter form,
	 * Then  it logs nothing, shows each typed value in its own field and every other field empty.
	 */
	#[DataProvider('filters')]
	public function testFilterFormReadsAnEmptyValueForEveryFieldTheFilterDropped(array $typed, string $title, array $shown): void
	{
		$fields = self::filteredFields($typed);
		$this->assertSame($typed, $fields, 'fixture: the page kept only the typed fields');

		[$diagnostics, $values] = self::buildForm($fields, $title);

		$this->assertSame([], $diagnostics, 'the filter form logged diagnostics');
		$this->assertNotEmpty($values, 'fixture: the form region built its inputs');
		foreach ($values as $name => $value) {
			$this->assertSame($shown[$name] ?? '', $value, "input {$name}");
		}
		foreach ($shown as $name => $value) {
			$this->assertArrayHasKey($name, $values, "the {$title} form has no {$name} input");
		}
	}

	/**
	 * Given the filter was cleared (the page empties $filterfieldsarray),
	 * When  the page builds its Alert Filter form,
	 * Then  it logs nothing and every field is empty.
	 */
	public function testClearedFilterBuildsAnEmptyFormWithoutDiagnostics(): void
	{
		[$diagnostics, $values] = self::buildForm([], 'Unified Logs');

		$this->assertSame([], $diagnostics, 'the cleared filter form logged diagnostics');
		$this->assertNotEmpty($values, 'fixture: the form region built its inputs');
		$this->assertSame(array_fill_keys(array_keys($values), ''), $values);
	}
}
