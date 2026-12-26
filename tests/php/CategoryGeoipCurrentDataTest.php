<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issue #5907: MaxMind requires current country data, so no page takes a GeoIP feed of an IP group on HOLD, or Never for an IP group
 * of GeoIP feeds alone. A DNSBL group has no GeoIP feeds: Core takes `auto` and `rsync` there. */
final class CategoryGeoipCurrentDataTest extends TestCase
{
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng/';
	private const GEOIP = ['format' => 'geoip', 'state' => 'Enabled', 'url' => 'NL Netherlands', 'header' => 'NL'];
	private const FEED = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://lists.example/a', 'header' => 'A'];
	private const PLACEHOLDER = ['format' => 'Auto', 'state' => 'Disabled', 'url' => '', 'header' => ''];

	private array $post = [];

	protected function setUp(): void
	{
		$this->post = $_POST;
	}

	protected function tearDown(): void
	{
		$_POST = $this->post;	// which the editor's validation reads
	}

	/** @return array<string, array{0: array<string, mixed>, 1: bool}> */
	public static function feedGroups(): array
	{
		return [
			'GeoIP feeds alone'                   => [['row' => [self::GEOIP, self::GEOIP]], TRUE],
			'a GeoIP feed beside the empty row'   => [['row' => [self::PLACEHOLDER, self::GEOIP]], TRUE],
			'a GeoIP feed that is off'            => [['row' => [['state' => 'Disabled'] + self::GEOIP]], TRUE],
			'the format in capitals'              => [['row' => [['format' => 'GeoIP'] + self::GEOIP]], TRUE],
			'another feed too'                    => [['row' => [self::GEOIP, self::FEED]], FALSE],
			'a Custom List of domains'            => [['row' => [self::GEOIP], 'whois_convert' => 'on'], FALSE],
			'another feed alone'                  => [['row' => [self::FEED]], FALSE],
			'the empty row alone'                 => [['row' => [self::PLACEHOLDER]], FALSE],
			'no feed'                             => [['row' => ''], FALSE],
			'a hand-edited row'                   => [['row' => ['x', ['format' => ['geoip'], 'url' => 'NL']]], FALSE],
			'nothing stored'                      => [[], FALSE],
		];
	}

	/** @param array<string, mixed> $group */
	#[DataProvider('feedGroups')]
	public function testAGroupOfGeoipFeedsAlone(array $group, bool $expected): void
	{
		$this->assertSame([$expected, $expected, FALSE],
			[pfb_group_geoip_only('ipv4', $group), pfb_group_geoip_only('ipv6', $group), pfb_group_geoip_only('dnsbl', $group)]);
	}

	/** @param array<string, string> $post @return list<string> the errors of the editor's validation about the choices this issue removed */
	private function editorErrors(array $post, string $gtype = 'ipv4'): array
	{
		if (!function_exists('pfb_category_geoip_gate_oracle')) {
			$source = php_strip_whitespace(self::WWW . 'pfblockerng_category_edit.php');
			$this->assertSame(1, preg_match('/(foreach \(\$select_options as .*?)(?=if \(!empty\(\$_POST\[\x27autoports_in\x27\]\))/s', $source, $match), 'the validation was not found');
			eval('function pfb_category_geoip_gate_oracle(array $post, string $gtype): array { $pfb = ["maxmind_key" => "", "maxmind_account" => ""]; $_POST = $post; $type = "IPv4"; $line = 1; $input_errors = [];'
				. ' $options_cron = ["Never" => "", "EveryDay" => ""]; $select_options = ["cron" => "Never"];' . $match[1] . ' return $input_errors; }');
		}
		$errors = pfb_category_geoip_gate_oracle($post + ['aliasname' => 'Geo', 'action' => 'Deny_Both', 'suppression_cidr' => 'Disabled', 'custom' => ''], $gtype);
		return array_values(array_filter($errors, static fn(string $e): bool => str_contains($e, 'MaxMind requires current data')));
	}

	/** @return array<string, string> the posted fields of $rows */
	private static function posted(array ...$rows): array
	{
		$post = [];
		foreach ($rows as $i => $row) {
			foreach ($row as $key => $value) {
				$post["{$key}-{$i}"] = $value;
			}
		}
		return $post;
	}

	public function testTheEditorRefusesAGeoipFeedOnHoldAndOnlyThat(): void
	{
		$this->assertSame(["IPv4 Source Definitions, Line 1: State cannot be 'HOLD' for a GeoIP feed. MaxMind requires current data."],
			$this->editorErrors(['cron' => 'EveryDay'] + self::posted(['state' => 'Hold'] + self::GEOIP, ['state' => 'Hold'] + self::FEED)));
		$this->assertSame([], $this->editorErrors(['cron' => 'EveryDay'] + self::posted(['state' => 'Hold'] + self::GEOIP), 'dnsbl'));
	}

	public function testTheEditorRefusesNeverForGeoipFeedsAloneAndOnlyThat(): void
	{
		$refused = ["Settings: Update Frequency cannot be 'Never' for a group that has only GeoIP feeds. MaxMind requires current data."];
		$this->assertSame($refused, $this->editorErrors(['cron' => 'Never'] + self::posted(self::GEOIP)));
		$this->assertSame([], $this->editorErrors(['cron' => 'EveryDay'] + self::posted(self::GEOIP)));
		$this->assertSame([], $this->editorErrors(['cron' => 'Never'] + self::posted(self::GEOIP, self::FEED)));
		$this->assertSame([], $this->editorErrors(['cron' => 'Never', 'whois_convert' => 'on'] + self::posted(self::GEOIP)));
		$this->assertSame([], $this->editorErrors(['cron' => 'Never'] + self::posted(self::GEOIP), 'dnsbl'));
	}

	public function testTheGroupTableRefusesNeverForGeoipFeedsAlone(): void
	{
		$source = php_strip_whitespace(self::WWW . 'pfblockerng_category.php');
		$this->assertSame(1, preg_match('/case \x27cron\x27: (.*?) break;/s', $source, $match), 'the validation was not found');
		$errors = static function (array $group, string $value, string $gtype = 'ipv4') use ($match): array {
			$cron_values = ['Never', 'EveryDay'];
			$rowdata = [$group + ['aliasname' => 'Geo']];
			$rowid = 0;
			$input_errors = [];
			eval($match[1]);
			return $input_errors;
		};
		$this->assertSame(["Update Frequency of [ Geo ] cannot be 'Never': the group has only GeoIP feeds. MaxMind requires current data."],
			$errors(['row' => [self::GEOIP]], 'Never'));
		$this->assertSame([], $errors(['row' => [self::GEOIP]], 'EveryDay'));
		$this->assertSame([], $errors(['row' => [self::GEOIP, self::FEED]], 'Never'));
		$this->assertSame([], $errors(['row' => [self::GEOIP]], 'Never', 'dnsbl'));
	}

	/** @return array<string, array{0: string, 1: array<string, mixed>, 2: ?string, 3: list<string>}> */
	public static function frequencies(): array
	{
		return [
			'GeoIP feeds alone, stored as Never' => ['ipv4', ['row' => [self::GEOIP], 'cron' => 'Never'], 'EveryDay', ['01hour', 'EveryDay']],
			'GeoIP feeds alone, stored hourly'   => ['ipv4', ['row' => [self::GEOIP], 'cron' => '01hour'], '01hour', ['01hour', 'EveryDay']],
			'GeoIP feeds alone, no frequency'    => ['ipv4', ['row' => [self::GEOIP]], 'EveryDay', ['01hour', 'EveryDay']],
			'another feed too'                   => ['ipv4', ['row' => [self::GEOIP, self::FEED], 'cron' => 'Never'], 'Never', ['Never', '01hour', 'EveryDay']],
			'a group stored without a frequency'  => ['ipv4', ['row' => [self::FEED]], NULL, ['Never', '01hour', 'EveryDay']],
			'a DNSBL group'                      => ['dnsbl', ['row' => [self::GEOIP], 'cron' => 'Never'], 'Never', ['Never', '01hour', 'EveryDay']],
		];
	}

	/** @param array<string, mixed> $group @param list<string> $offered */
	#[DataProvider('frequencies')]
	public function testTheFrequencyAGroupShowsAndIsOffered(string $gtype, array $group, ?string $shown, array $offered): void
	{
		$options = ['Never' => 'Never', '01hour' => 'Every hour', 'EveryDay' => 'Once a day'];
		$this->assertSame([$shown, $offered], [pfb_group_frequency_shown($gtype, $group, $group['cron'] ?? NULL), array_keys(pfb_group_frequency_options($gtype, $group, $options))]);
	}
}
