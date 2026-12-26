<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issue #6124: on the group pages a country is on or off, one new to its group is one that the GeoIP data names, and a group of
 * countries alone shows no Update Frequency, as they follow the GeoIP data. A DNSBL group has no countries. */
#[CoversFunction('pfb_group_countries_only')]
#[CoversFunction('pfb_geoip_sources')]
#[CoversFunction('pfb_geoip_source_refusal')]
final class CategoryCountryEntriesTest extends TestCase
{
	private const EDITOR = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	private const ISOS = 'DE [ Germany ],DE_rep [ Germany ],NL [ Netherlands ],Africa [Continent]';
	private const COUNTRY = ['format' => 'geoip', 'state' => 'Enabled', 'url' => 'NL [ Netherlands ]', 'header' => 'NL'];
	private const FEED = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://lists.example/a', 'header' => 'A'];
	private const PLACEHOLDER = ['format' => 'Auto', 'state' => 'Disabled', 'url' => '', 'header' => ''];

	private array $post = [];
	private array $config = [];

	protected function setUp(): void
	{
		$this->post = $_POST;
		$this->config = $GLOBALS['config'] ?? [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->post;	// which the editor's validation reads
		$GLOBALS['config'] = $this->config;
		unset($GLOBALS['pfb_test_core_call']);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: bool}> */
	public static function storedGroups(): array
	{
		return [
			'countries alone'               => [['row' => [self::COUNTRY, self::COUNTRY]], TRUE],
			'a country beside the empty row' => [['row' => [self::PLACEHOLDER, self::COUNTRY]], TRUE],
			'a country that is off'         => [['row' => [['state' => 'Disabled'] + self::COUNTRY]], TRUE],
			'the format in capitals'        => [['row' => [['format' => 'GeoIP'] + self::COUNTRY]], TRUE],
			'a feed too'                    => [['row' => [self::COUNTRY, self::FEED]], FALSE],
			'a Custom List of domains'      => [['row' => [self::COUNTRY], 'whois_convert' => 'on'], FALSE],
			'a feed alone'                  => [['row' => [self::FEED]], FALSE],
			'the empty row alone'           => [['row' => [self::PLACEHOLDER]], FALSE],
			'no entry'                      => [['row' => ''], FALSE],
			'a hand-edited row'             => [['row' => ['x', ['format' => ['geoip'], 'url' => 'NL']]], FALSE],
			'nothing stored'                => [[], FALSE],
		];
	}

	/** @param array<string, mixed> $group */
	#[DataProvider('storedGroups')]
	public function testAGroupOfCountriesAlone(array $group, bool $expected): void
	{
		$this->assertSame([$expected, $expected, FALSE],
			[pfb_group_countries_only('ipv4', $group), pfb_group_countries_only('ipv6', $group), pfb_group_countries_only('dnsbl', $group)]);
	}

	/** @return array<string, array{0: string, 1: array<mixed>, 2: string, 3: ?string}> */
	public static function sources(): array
	{
		return [
			'a country of the data'                     => ['DE [ Germany ]', [], self::ISOS, NULL],
			'its code alone'                            => ['DE_rep', [], self::ISOS, NULL],
			'a continent'                               => ['Africa [Continent]', [], self::ISOS, NULL],
			'one the data has not'                      => ['XX [ Nowhere ]', [], self::ISOS, 'has no country [ XX ]'],
			'the start of a code'                       => ['D', [], self::ISOS, 'has no country [ D ]'],
			'no source'                                 => ['', [['format' => 'geoip', 'url' => '']], self::ISOS, 'has no country'],
			'one the group has, which left the data'    => ['XX [ Nowhere ]', ['x', ['format' => 'geoip', 'url' => 'XX Nowhere']], self::ISOS, NULL],
			'the text of a feed of the group'           => ['XX', [['format' => 'auto', 'url' => 'XX']], self::ISOS, 'has no country [ XX ]'],
			'no data'                                   => ['DE [ Germany ]', [], '', 'There is no GeoIP data'],
			'no data, but the group has it'             => ['DE [ Germany ]', [['format' => 'geoip', 'url' => 'DE [ Germany ]']], '', NULL],
		];
	}

	/** @param array<mixed> $stored */
	#[DataProvider('sources')]
	public function testACountryNewToTheGroupIsOneOfTheData(string $source, array $stored, string $isos, ?string $why): void
	{
		$refusal = pfb_geoip_source_refusal($source, $stored, $isos);

		$why === NULL ? $this->assertNull($refusal) : $this->assertStringContainsString($why, (string) $refusal);
	}

	/** The editor's checks of the posted $rows, over a stored group with $stored rows. @param list<array<string, string>> $rows @return list<string> its errors about a country */
	private function editorErrors(array $rows, string $gtype = 'ipv4', array $stored = []): array
	{
		if (!function_exists('pfb_category_country_oracle')) {
			$source = php_strip_whitespace(self::EDITOR);
			$this->assertSame(1, preg_match('/(foreach \(\$select_options as .*?)(?=if \(!empty\(\$_POST\[\x27autoports_in\x27\]\))/s', $source, $match), 'the validation was not found');
			eval('function pfb_category_country_oracle(array $post, string $gtype): array { $pfb = ["maxmind_key" => "", "maxmind_account" => ""]; $_POST = $post; $type = "IPv4"; $line = 1; $input_errors = [];'
				. ' $conf_type = "pfblockernglistsv4"; $rowid = 0; $options_cron = ["Never" => "", "EveryDay" => ""]; $select_options = ["cron" => "Never"];' . $match[1] . ' return $input_errors; }');
		}
		$post = ['aliasname' => 'Geo', 'action' => 'Deny_Both', 'suppression_cidr' => 'Disabled', 'custom' => '', 'cron' => 'Never'];
		foreach ($rows as $i => $row) {
			foreach ($row as $key => $value) {
				$post["{$key}-{$i}"] = $value;
			}
		}
		config_set_path('installedpackages/pfblockernglistsv4/config/0/row', $stored);
		$GLOBALS['pfb_test_core_call'] = static fn(string $method): array => ['status' => 200, 'body' => $method === 'GetGeoISOs' ? ['isos' => self::ISOS] : [], 'error' => NULL];
		return array_values(array_filter(pfb_category_country_oracle($post, $gtype), static fn(string $e): bool => str_contains($e, 'GeoIP data') || str_contains($e, 'Update Frequency') || str_contains($e, 'State')));
	}

	public function testTheEditorTakesACountryAndStoresItAsOn(): void
	{
		$this->assertSame([], $this->editorErrors([['state' => 'Hold'] + self::COUNTRY, ['state' => 'Flex'] + self::COUNTRY,
			['state' => 'Disabled'] + self::COUNTRY, ['state' => 'Hold'] + self::FEED]));
		$this->assertSame(['Enabled', 'Enabled', 'Disabled', 'Hold'], [$_POST['state-0'], $_POST['state-1'], $_POST['state-2'], $_POST['state-3']]);
	}

	public function testTheEditorRefusesACountryTheDataHasNotUnlessTheGroupHasIt(): void
	{
		$gone = ['url' => 'XX [ <b>Nowhere ]'] + self::COUNTRY;
		$this->assertSame(['IPv4 Source Definitions, Line 2: The GeoIP data has no country [ XX ]. Choose one from the list.'], $this->editorErrors([self::COUNTRY, $gone]));
		$this->assertSame([], $this->editorErrors([self::COUNTRY, $gone], stored: [$gone]));
		$this->assertSame([], $this->editorErrors([['state' => 'Disabled'] + $gone]));
		$this->assertSame([], $this->editorErrors([$gone], 'dnsbl'));
	}
}
