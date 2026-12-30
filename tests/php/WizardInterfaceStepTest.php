<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6449: the interfaces step of the setup wizard checks the fields that a browser sends, and says once what is missing. */
final class WizardInterfaceStepTest extends TestCase
{
	private const MISSING = 'pfBlockerNG IP settings | At least one Inbound interface and one Outbound interface must be selected.';
	private const INVALID = 'pfBlockerNG IP settings | Invalid Interface selection';

	/** @return array<string, array{array<string, mixed>, list<string>}> what the step posts, and the errors it shows */
	public static function posts(): array
	{
		return [
			'no interface chosen: the browser sends no field' => [[], [self::MISSING]],
			'only the inbound interface' => [['inbound_interface' => ['wan']], [self::MISSING]],
			'an interface that is not in the list' => [['inbound_interface' => ['wan'], 'outbound_interface' => ['gone']], [self::INVALID]],
			'both chosen' => [['inbound_interface' => ['wan'], 'outbound_interface' => ['lan']], []],
		];
	}

	/**
	 * @param array<string, mixed> $post
	 * @param list<string> $errors
	 */
	#[DataProvider('posts')]
	public function testTheStepSaysOnceWhatIsWrongAndWritesNoWarning(array $post, array $errors): void
	{
		$check = pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', "\t\tforeach (array(\$_POST['inbound_interface']", "\t\tif (\$input_errors) {");
		$_POST = $post + ['next' => 'Next'];
		$warnings = [];
		set_error_handler(static function (int $level, string $message) use (&$warnings): bool {
			$warnings[] = $message;
			return TRUE;
		});
		try {
			$scope = pfb_test_page_eval($check, ['input_errors' => NULL, 'pfb_wizard' => ['interface_list' => ['wan' => 'WAN', 'lan' => 'LAN']]]);
		} finally {
			restore_error_handler();
			$_POST = [];
		}

		$this->assertSame($errors, array_values($scope['input_errors'] ?? []));
		$this->assertSame([], $warnings);
	}

	/** The Back button is one of the fields that a browser does not send with Next. */
	public function testTheStepLooksForTheBackButtonWithoutAWarning(): void
	{
		$this->assertStringContainsString("if ((\$_POST['back'] ?? '') == 'Back') {\n\t\t\t\$stepid = 0;", pfb_test_page_source('src/usr/local/www/wizards/pfblockerng_wizard.inc'));
	}
}
