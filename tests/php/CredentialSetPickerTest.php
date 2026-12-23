<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5748 -- the credential set pickers of the Hooks page and of the group editor select the sets that a row stores and no other.
 * pfSense's Form_Select compares loosely, so `1` and `01`, or `10` and `1e1`, are one value to it: the next save then stored a set
 * that nobody chose, and sent its secrets to that hook or feed.
 *
 * The pages cannot be require()d off-appliance: their own statements that build the options and the picker are evaluated.
 */
#[CoversFunction('pfb_credential_select')]
final class CredentialSetPickerTest extends TestCase
{
	private const HOOKS = 'src/usr/local/www/pfblockerng/pfblockerng_hooks.php';
	private const GROUP = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngcredentials/config', array_map(
			static fn(string $id): array => ['id' => $id, 'item' => [['name' => 'token', 'value' => 'x']]], ['1', '01', '10', '1e1', 'telegram']));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
	}

	/** @return array<string, array{0: string, 1: list<string>}> the stored sets of a hook row, the sets selected */
	public static function hookRows(): array
	{
		return [
			'none'                        => ['', []],
			'a name'                      => ['telegram', ['telegram']],
			'a number'                    => ['1', ['1']],
			'an equal number'             => ['01', ['01']],
			'an equal number, exponent'   => ['1e1', ['1e1']],
			'both of two equal numbers'   => ['01,1', ['1', '01']],
			'a set this firewall lacks'   => ['001', ['001']],
		];
	}

	#[DataProvider('hookRows')]
	public function testAHookRowSelectsTheSetsItStoresAlone(string $stored, array $want): void
	{
		$row = ['script' => 'hook_pre_a.star', 'credential_sets' => $stored];
		$scope = pfb_test_page_eval(pfb_test_page_region(self::HOOKS, '$pfb_credential_options = array();', "\nforeach (\$rowdata as \$r_id"),
			['rowdata' => [$row]]);
		$scope = pfb_test_page_eval(pfb_test_page_statement(self::HOOKS, '/\$credentials = /'),
			['row' => $row, 'r_id' => 0] + $scope);
		$this->assertPicker('hook_credentials-0[]', $want, ['1', '01', '10', '1e1', 'telegram'], (string) $scope['credentials']);
	}

	/** @return array<string, array{0: string}> the stored set of a feed */
	public static function feedRows(): array
	{
		return ['none' => [''], 'a name' => ['telegram'], 'a number' => ['1'], 'an equal number' => ['01'],
			'an equal number, exponent' => ['1e1'], 'a set this firewall lacks' => ['001']];
	}

	/** config.xml edited by hand: an element with children reads as an array. */
	public function testAFeedWhoseStoredSetIsNotATextSelectsNone(): void
	{
		$this->assertFeedPicker(['item' => ['1']], '');
	}

	#[DataProvider('feedRows')]
	public function testAFeedRowSelectsTheSetItStoresAlone(string $stored): void
	{
		$this->assertFeedPicker($stored, $stored);
	}

	private function assertFeedPicker(mixed $stored, string $want): void
	{
		$row = ['credential' => $stored];
		$group = new class {
			public ?object $input = NULL;
			public function add(object $input): object
			{
				return $this->input = $input;
			}
		};
		$scope = pfb_test_page_eval(pfb_test_page_region(self::GROUP, "\$pfb_credential_options = array('' =>", '$pfb_show_credentials = '),
			['rowdata' => [['row' => [$row]]], 'rowid' => 0]);
		pfb_test_page_eval(pfb_test_page_statement(self::GROUP, '/\$group->add\([^;]*?\'credential-\' \. \$r_id/'),
			['row' => $row, 'r_id' => 0, 'numrows' => 0, 'group' => $group] + $scope);
		$this->assertPicker('credential-0', [$want], ['', '1', '01', '10', '1e1', 'telegram'], (string) $group->input);
	}

	/** The picker posts the names of the sets as they are, and only $want are selected. */
	private function assertPicker(string $name, array $want, array $offered, string $html): void
	{
		$this->assertStringContainsString('<select name="' . $name . '"', $html);
		$this->assertGreaterThan(0, preg_match_all('/<option value="([^"]*)"( selected)?>/', $html, $options));
		$this->assertSame(array_values(array_unique(array_merge($offered, $want))), $options[1], 'the sets offered');
		$this->assertSame($want, array_values(array_intersect_key($options[1], array_filter($options[2]))), 'the sets selected');
	}
}
