<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #5908 -- the Custom Gateway pickers select the gateway that the settings store and no other. */
#[CoversNothing]
final class GatewayPickersTest extends TestCase
{
	/** 1e1 and 10e0 are one number to PHP's loose comparison. pfSense refuses a name of digits only. */
	private const NAMES = ['default', 'WAN_DHCP', '1e1', '10e0'];

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = ['gateways' => ['gateway_item' => [['name' => 'WAN_DHCP'], ['name' => '1e1']], 'gateway_group' => [['name' => '10e0']]]];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
	}

	/** @return array<string, array{0: string, 1: ?string, 2: list<string>}> the page, the stored gateway, the gateways selected */
	public static function choices(): array
	{
		$cases = [];
		foreach (['www/pfblockerng/pfblockerng_category_edit.php', 'www/pfblockerng/pfblockerng_dnsbl.php', 'pkg/pfblockerng/pfblockerng_geoip.inc'] as $page) {
			foreach (self::NAMES as $name) {
				$cases[basename($page) . ", {$name}"] = ["src/usr/local/{$page}", $name, [$name]];
			}
			$cases[basename($page) . ', a gateway that is gone'] = ["src/usr/local/{$page}", '010e0', []];
		}
		return $cases + [
			'a GeoIP page that was never saved'    => ['src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc', NULL, []],
			'a refused group form without a value' => ['src/usr/local/www/pfblockerng/pfblockerng_category_edit.php', NULL, []],
		];
	}

	#[DataProvider('choices')]
	public function testAPageSelectsTheGatewayItStoresAlone(string $page, ?string $stored, array $want): void
	{
		$group = new class {
			public ?Form_Input $input = NULL;
			public function add(Form_Input $input): Form_Input
			{
				return $this->input = $input;
			}
		};
		pfb_test_page_eval(pfb_test_page_statement($page, '/\$options_agateway_in\s*=/')
			. pfb_test_page_statement($page, '/\$group->add\([^;]*?\'agateway_\' \. \$advmode/'),
			['group' => $group, 'advmode' => 'in', 'adv_mode' => 'In', 'pconfig' => ['agateway_in' => $stored]]);
		$html = (string) $group->input;
		$this->assertStringContainsString('<select name="agateway_in">', $html);
		preg_match_all('/<option value="([^"]*)"( selected)?>/', $html, $options);
		$this->assertSame(self::NAMES, $options[1], 'the gateways offered');
		$this->assertSame($want, array_values(array_intersect_key($options[1], array_filter($options[2]))), 'the gateways selected');
	}
}
