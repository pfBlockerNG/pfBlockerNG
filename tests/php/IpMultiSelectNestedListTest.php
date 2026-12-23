<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\TestCase;

/**
 * IP page save: a list inside the interface or aggregate-type multi-selects is no option. It is left out, the options
 * beside it are kept, and no PHP warning is logged.
 *
 * The page cannot be required off-appliance, so its own statements are extracted from the shipped source and evaluated
 * (PageStatementLoader.php).
 */
#[CoversNothing]
final class IpMultiSelectNestedListTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_ip.php';

	protected function setUp(): void
	{
		require_once __DIR__ . '/PageStatementLoader.php';
	}

	protected function tearDown(): void
	{
		$_POST = [];
	}

	/**
	 * @param array<string, mixed> $post
	 * @return array{errors: list<string>, agg: list<string>, diagnostics: list<string>}
	 */
	private static function save(array $post): array
	{
		$_POST = $post;
		$diagnostics = [];
		set_error_handler(static function (int $errno, string $errstr) use (&$diagnostics): bool {
			$diagnostics[] = $errstr;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval(
				pfb_test_page_region(self::PAGE, '$pfb_multiselect_fields = array(', '// issue #1723: sanitize at ingestion')
				. pfb_test_page_region(self::PAGE, '$pfb_fw_self_post = ', '// Apply MaxMind locale changes if required')
				. pfb_test_page_statement(self::PAGE, '/\$agg_types_post\s*=/'),
				['input_errors' => [], 'options_inbound_interface' => ['wan' => 'WAN', 'lan' => 'LAN'],
					'options_pfb_agg_types' => ['Deny' => 'Deny', 'Permit' => 'Permit']]
			);
		} finally {
			restore_error_handler();
		}
		return ['errors' => $scope['input_errors'], 'agg' => $scope['agg_types_post'], 'diagnostics' => $diagnostics];
	}

	public function testOptionsAreKept(): void
	{
		$this->assertSame(
			['errors' => [], 'agg' => ['Deny', 'Permit'], 'diagnostics' => []],
			self::save(['fw_self_outbound' => 'on', 'inbound_interface' => ['wan'], 'pfb_agg_types' => ['Permit', 'Deny']])
		);
	}

	public function testAListInsideAMultiSelectIsLeftOut(): void
	{
		$this->assertSame(
			['errors' => [], 'agg' => ['Deny'], 'diagnostics' => []],
			self::save(['fw_self_outbound' => 'on', 'inbound_interface' => [['lan'], 'wan'], 'pfb_agg_types' => [['Permit'], 'Deny']])
		);
	}

	public function testOnlyAListLeavesNoInterfaceAndNoType(): void
	{
		$result = self::save(['fw_self_outbound' => 'on', 'inbound_interface' => [['wan']], 'pfb_agg_types' => [['Deny']]]);

		$this->assertSame(['Apply outbound rules to firewall traffic requires at least one Inbound interface.'], $result['errors']);
		$this->assertSame([], $result['agg']);
		$this->assertSame([], $result['diagnostics']);
	}

	public function testSelectsLeftOutOfThePostAreEmpty(): void
	{
		$this->assertSame(['errors' => [], 'agg' => [], 'diagnostics' => []], self::save([]));
	}
}
