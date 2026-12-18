<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Row-shape rules for the GeoLite2 CSV files, one case per rule. */
#[CoversFunction('pfb_geoip_location_row')]
#[CoversFunction('pfb_geoip_block_row_ok')]
#[CoversFunction('pfb_geoip_php_dq')]
#[CoversFunction('pfb_geoip_option_entry')]
final class GeoipCsvRowHelpersTest extends TestCase
{
	/** @return array<string,array{0:list<string>,1:?array<string,string>}> */
	public static function locationRows(): array
	{
		$ok = ['id' => '49518', 'continent' => 'Africa', 'continent_en' => 'Africa', 'iso' => 'RW', 'name' => 'Rwanda'];
		return [
			'plain row' => [['49518', 'en', 'AF', 'Africa', 'RW', 'Rwanda'], $ok],
			'seventh column ignored' => [['49518', 'en', 'AF', 'Africa', 'RW', 'Rwanda', '1'], $ok],
			'localized names, English file name from the code' => [
				['49518', 'de', 'AF', 'Afrika', 'RW', 'Ruanda'],
				['id' => '49518', 'continent' => 'Afrika', 'continent_en' => 'Africa', 'iso' => 'RW', 'name' => 'Ruanda'],
			],
			'two-word continent' => [
				['3996063', 'en', 'NA', 'North America', 'MX', 'Mexico'],
				['id' => '3996063', 'continent' => 'North America', 'continent_en' => 'North_America', 'iso' => 'MX', 'name' => 'Mexico'],
			],
			// One case per continent code of the fixed map: dropping an entry must fail a test.
			'continent code AN' => [
				['6255152', 'en', 'AN', 'Antarctica', 'AQ', 'Antarctica'],
				['id' => '6255152', 'continent' => 'Antarctica', 'continent_en' => 'Antarctica', 'iso' => 'AQ', 'name' => 'Antarctica'],
			],
			'continent code AS' => [
				['1814991', 'en', 'AS', 'Asia', 'CN', 'China'],
				['id' => '1814991', 'continent' => 'Asia', 'continent_en' => 'Asia', 'iso' => 'CN', 'name' => 'China'],
			],
			'continent code OC' => [
				['2077456', 'en', 'OC', 'Oceania', 'AU', 'Australia'],
				['id' => '2077456', 'continent' => 'Oceania', 'continent_en' => 'Oceania', 'iso' => 'AU', 'name' => 'Australia'],
			],
			'continent code SA' => [
				['3469034', 'en', 'SA', 'South America', 'BR', 'Brazil'],
				['id' => '3469034', 'continent' => 'South America', 'continent_en' => 'South_America', 'iso' => 'BR', 'name' => 'Brazil'],
			],
			'control bytes become spaces' => [
				['1', 'en', 'AF', "Africa\x1b", 'RW', "Rwa\nnda\x7f"],
				['id' => '1', 'continent' => 'Africa', 'continent_en' => 'Africa', 'iso' => 'RW', 'name' => 'Rwa nda'],
			],
			'UTF-8 name untouched' => [
				['661882', 'en', 'EU', 'Europe', 'AX', 'Åland'],
				['id' => '661882', 'continent' => 'Europe', 'continent_en' => 'Europe', 'iso' => 'AX', 'name' => 'Åland'],
			],
			'empty field' => [['6255147', 'en', 'AS', 'Asia', '', ''], null],
			'short row' => [['49518', 'en', 'AF'], null],
			'non-digit id' => [['4x', 'en', 'AF', 'Africa', 'RW', 'Rwanda'], null],
			'id with trailing line feed' => [["49518\n", 'en', 'AF', 'Africa', 'RW', 'Rwanda'], null],
			'unknown continent code' => [['1', 'en', 'XX', 'Nowhere', 'RW', 'Rwanda'], null],
			'lower-case ISO' => [['1', 'en', 'AF', 'Africa', 'rw', 'Rwanda'], null],
			'three-letter ISO' => [['1', 'en', 'AF', 'Africa', 'RWA', 'Rwanda'], null],
			'ISO with trailing line feed' => [['1', 'en', 'AF', 'Africa', "RW\n", 'Rwanda'], null],
			'id with a space' => [['1 2', 'en', 'AF', 'Africa', 'RW', 'Rwanda'], null],
			'ISO with a digit' => [['1', 'en', 'AF', 'Africa', 'R1', 'Rwanda'], null],
			'lower-case continent code' => [['1', 'en', 'af', 'Africa', 'RW', 'Rwanda'], null],
			'empty locale' => [['1', '', 'AF', 'Africa', 'RW', 'Rwanda'], null],
			'empty continent name' => [['1', 'en', 'AF', '', 'RW', 'Rwanda'], null],
			'empty country name' => [['1', 'en', 'AF', 'Africa', 'RW', ''], null],
			'name only control bytes' => [['1', 'en', 'AF', 'Africa', 'RW', "\n\x1b"], null],
		];
	}

	/**
	 * @param list<string> $row
	 * @param ?array<string,string> $expected
	 */
	#[DataProvider('locationRows')]
	public function testLocationRowShape(array $row, ?array $expected): void
	{
		$this->assertSame($expected, pfb_geoip_location_row($row));
	}

	/** @return array<string,array{0:list<string>,1:string,2:bool}> */
	public static function blockRows(): array
	{
		return [
			'v4 network' => [['1.0.0.0/24', '2077456', '2077456', '', '0', '0'], '4', TRUE],
			'v4 network, seventh column' => [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0'], '4', TRUE],
			'empty geoname id with registered id' => [['1.0.0.0/24', '', '2077456', '', '0', '0'], '4', TRUE],
			'proxy row' => [['1.0.0.0/24', '', '', '', '1', '0'], '4', TRUE],
			'v6 network' => [['2a00:1450::/32', '1', '1', '', '0', '0'], '6', TRUE],
			'v6 network in a v4 file' => [['2a00:1450::/32', '1', '1', '', '0', '0'], '4', FALSE],
			'v4 network in a v6 file' => [['1.0.0.0/24', '1', '1', '', '0', '0'], '6', FALSE],
			'short row' => [['1.0.0.0/24', '1'], '4', FALSE],
			'v4 network with trailing line feed' => [["1.2.3.0/24\n", '1', '1', '', '0', '0'], '4', FALSE],
			'bare v4 address' => [['1.2.3.4', '1', '1', '', '0', '0'], '4', FALSE],
			'bare v6 address' => [['2001:db8::1', '1', '1', '', '0', '0'], '6', FALSE],
			'v6 network with trailing line feed' => [["2001:db8::/32\n", '1', '1', '', '0', '0'], '6', FALSE],
			'text in the network column' => [['# ISO Code: x', '1', '1', '', '0', '0'], '4', FALSE],
			'address out of range' => [['999.0.0.0/24', '1', '1', '', '0', '0'], '4', FALSE],
			'prefix out of range' => [['1.0.0.0/33', '1', '1', '', '0', '0'], '4', FALSE],
			'NUL in the network' => [["1.0.0.0/24\0", '1', '1', '', '0', '0'], '4', FALSE],
			'word as geoname id' => [['1.0.0.0/24', 'proxy', '1', '', '0', '0'], '4', FALSE],
			'word as registered id' => [['1.0.0.0/24', '1', 'satellite', '', '0', '0'], '4', FALSE],
			'word as represented id' => [['1.0.0.0/24', '1', '1', 'x', '0', '0'], '4', FALSE],
			'id with trailing line feed' => [['1.0.0.0/24', "1\n", '1', '', '0', '0'], '4', FALSE],
		];
	}

	/** @param list<string> $row */
	#[DataProvider('blockRows')]
	public function testBlockRowShape(array $row, string $type, bool $expected): void
	{
		$this->assertSame($expected, pfb_geoip_block_row_ok($row, $type));
	}

	public function testLiteralEscapeCoversBackslashQuoteAndDollar(): void
	{
		$this->assertSame('a\\\\b\\"c\\$d{e}', pfb_geoip_php_dq('a\\b"c$d{e}'));
		$this->assertSame('plain name', pfb_geoip_php_dq('plain name'));
	}

	public function testOptionEntryDropsPipesAndEscapesBothFields(): void
	{
		$this->assertSame('ab|"Q\\"" => "ab Q\\" (3)"', pfb_geoip_option_entry('a|b', 'Q"', 3));
		$this->assertSame('Rwanda|"RW" => "Rwanda RW (0)"', pfb_geoip_option_entry('Rwanda', 'RW', 0));
	}
}
