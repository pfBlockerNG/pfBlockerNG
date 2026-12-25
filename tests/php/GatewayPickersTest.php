<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issues #5908 and #5939 -- the Custom Gateway pickers select the gateway that the settings store and no other, and keep one that is gone. */
#[CoversNothing]
final class GatewayPickersTest extends TestCase
{
	/** 1e1 and 10e0 are one number to PHP's loose comparison. pfSense refuses a name of digits only. */
	private const NAMES = ['default', 'WAN_DHCP', '1e1', '10e0'];
	/** Not configured, and the same number as 1e1 and 10e0. */
	private const GONE = '010e0';
	private const GROUP = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	private const GEOIP = 'src/usr/local/pkg/pfblockerng/pfblockerng_geoip.inc';
	/** The pages, and what follows the loop that checks the posted select fields. */
	private const PAGES = [
		self::GROUP                                          => "if (empty(\$_POST['aliasname']))",
		'src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php' => '// Validate Select field (array) options',
		self::GEOIP                                          => '// Validate Select field (array) options',
	];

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

	/** @return array<string, array{0: string, 1: ?string}> the page, the stored gateway */
	public static function choices(): array
	{
		$cases = [];
		foreach (array_keys(self::PAGES) as $page) {
			foreach ([...self::NAMES, self::GONE] as $name) {
				$cases[basename($page) . ", {$name}"] = [$page, $name];
			}
		}
		return $cases + [
			'a GeoIP page that was never saved'    => [self::GEOIP, NULL],
			'a refused group form without a value' => [self::GROUP, NULL],
		];
	}

	/**
	 * Stores the gateways as $page keeps them, and returns the statements with which it reads them and collects the options, in the page's own order.
	 *
	 * @param array<string, ?string> $settings
	 */
	private static function options(string $page, array $settings): string
	{
		$GLOBALS['config']['installedpackages'] = [
			'pfblockernglistsv4'        => ['config' => [3 => $settings]],
			'pfblockerngdnsblsettings'  => ['config' => [$settings]],
			'pfblockerngafrica'         => ['config' => [$settings]],
		];
		$patterns = match ($page) {
			self::GROUP => ['/\$pfb_script_row\s*=/'],
			self::GEOIP => ['/\$pfb\[\'geoipconfig\'\]\s*=/'],
			default     => ['/\$pconfig\[\'agateway_in\'\]\s*=/', '/\$pconfig\[\'agateway_out\'\]\s*=/'],
		};
		$source     = pfb_test_page_source($page);
		$statements = [];
		foreach ([...$patterns, '/\$options_agateway_in\s*=/'] as $pattern) {
			$statement                                = pfb_test_page_statement($page, $pattern);
			$statements[strpos($source, $statement)] = $statement;
		}
		ksort($statements);
		return implode("\n", $statements);
	}

	/** What the pages set before these statements. */
	private static function scope(string $page): array
	{
		return ['rowdata' => [], 'rowid' => 3, 'conf_type' => $page === self::GROUP ? 'pfblockernglistsv4' : 'pfblockerngafrica'];
	}

	#[DataProvider('choices')]
	public function testAPageSelectsTheGatewayItStoresAlone(string $page, ?string $stored): void
	{
		$group = new class {
			public ?Form_Input $input = NULL;
			public function add(Form_Input $input): Form_Input
			{
				return $this->input = $input;
			}
		};
		pfb_test_page_eval(self::options($page, ['agateway_in' => $stored])
			. pfb_test_page_statement($page, '/\$group->add\([^;]*?\'agateway_\' \. \$advmode/'),
			['group' => $group, 'advmode' => 'in', 'pconfig' => ['agateway_in' => $stored]] + self::scope($page));
		$html = (string) $group->input;
		$this->assertStringContainsString('<select name="agateway_in">', $html);
		preg_match_all('~<option value="([^"]*)"( selected)?>([^<]*)</option>~', $html, $options);
		$offered = array_combine(self::NAMES, self::NAMES) + ($stored === self::GONE ? [self::GONE => self::GONE . ' (not configured)'] : []);
		$this->assertSame($offered, array_combine($options[1], $options[3]), 'the gateways offered');
		$this->assertSame((array) $stored, array_values(array_intersect_key($options[1], array_filter($options[2]))), 'the gateways selected');
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: string}> the page, the direction, the gateway posted, the gateway saved */
	public static function posts(): array
	{
		$cases = [];
		foreach (array_keys(self::PAGES) as $page) {
			foreach (['in', 'out'] as $direction) {
				$name = basename($page) . ", {$direction}";
				$cases["{$name}: the stored gateway, which is gone"] = [$page, $direction, self::GONE, self::GONE];
				$cases["{$name}: another gateway"]                   = [$page, $direction, 'WAN_DHCP', 'WAN_DHCP'];
				$cases["{$name}: a name that is neither"]            = [$page, $direction, 'NOWHERE', 'default'];
			}
		}
		return $cases;
	}

	#[DataProvider('posts')]
	public function testASaveKeepsTheStoredGatewayThatIsGone(string $page, string $direction, string $posted, string $saved): void
	{
		$post  = $_POST;
		$_POST = ["agateway_{$direction}" => $posted];
		try {
			pfb_test_page_eval(self::options($page, ["agateway_{$direction}" => self::GONE])
				. pfb_test_page_region($page, 'foreach ($select_options as $s_option => $s_default) {', self::PAGES[$page]),
				['select_options' => ["agateway_{$direction}" => 'default']] + self::scope($page));
			$this->assertSame($saved, $_POST["agateway_{$direction}"]);
		} finally {
			$_POST = $post;
		}
	}
}
