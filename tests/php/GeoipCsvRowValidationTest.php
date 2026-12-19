<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The GeoLite2 CSV rows are checked where they are read, so every value that
 * reaches a continent file, a file name or a log line has the shape of a
 * continent, ISO code, geoname id or network, and stays on one line.
 *
 * Runs the real pfblockerng_uc_countries() on synthetic CSV files, as
 * GeoipContinentCatStderrGuardTest does.
 */
final class GeoipCsvRowValidationTest extends TestCase
{
	private const LOC_HEADER = ['geoname_id', 'locale_code', 'continent_code', 'continent_name', 'country_iso_code', 'country_name', 'is_in_european_union'];
	private const BLK_HEADER = ['network', 'geoname_id', 'registered_country_geoname_id', 'represented_country_geoname_id', 'is_anonymous_proxy', 'is_satellite_provider', 'is_anycast'];

	private string $dir;
	private string $share;
	private string $ccdir;
	private array $originalPfb;

	public static function setUpBeforeClass(): void
	{
		if (!function_exists('pfblockerng_uc_countries')) {
			$source = file_get_contents(__DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng.php');
			$start = strpos($source, 'function pfblockerng_uc_countries');
			self::assertNotFalse($start);
			eval(substr($source, $start));
		}
	}

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_rows_' . bin2hex(random_bytes(8));
		$this->share = "{$this->dir}/share";
		$this->ccdir = "{$this->dir}/cc";
		foreach ([$this->share, "{$this->dir}/log"] as $path) {
			$this->assertTrue(mkdir($path, 0700, TRUE));
		}
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'dbdir' => "{$this->dir}/db",
			'logdir' => "{$this->dir}/log",
			'ccdir' => $this->ccdir,
			'ccdir_tmp' => "{$this->dir}/working",
			'geoipshare' => $this->share,
			'geoip_isos' => "{$this->dir}/geoip_isos",
			'maxmind_locale' => 'en',
			'grep' => '/usr/bin/grep',
			'cut' => '/usr/bin/cut',
			'cat' => '/bin/cat',
			'log' => "{$this->dir}/pfblockerng.log",
			'errlog' => "{$this->dir}/error.log",
			'extraslog' => "{$this->dir}/extras.log",
			'extras_update' => TRUE,
		]);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		rmdir_recursive($this->dir);
	}

	/** Failure text names the needle and shows only the start of the haystack, which can be thousands of lines. */
	private function has(string $needle, string $haystack): void
	{
		$this->assertTrue(str_contains($haystack, $needle),
			'expected ' . json_encode($needle) . ' in output starting ' . json_encode(substr($haystack, 0, 200)));
	}

	private function lacks(string $needle, string $haystack): void
	{
		$this->assertFalse(str_contains($haystack, $needle),
			'unexpected ' . json_encode($needle) . ' in output starting ' . json_encode(substr($haystack, 0, 200)));
	}

	/** @param list<list<string>> $rows */
	private function writeCsv(string $path, array $header, array $rows): void
	{
		$handle = fopen($path, 'w');
		$this->assertNotFalse($handle);
		foreach (array_merge([$header], $rows) as $row) {
			fputcsv($handle, $row, ',', '"', '');
		}
		fclose($handle);
	}

	/**
	 * @param list<list<string>> $locations
	 * @param list<list<string>> $blocks4
	 * @param list<list<string>> $blocks6
	 */
	private function convert(array $locations, array $blocks4, array $blocks6, string $locale = 'en'): bool
	{
		$GLOBALS['pfb']['maxmind_locale'] = $locale;
		$this->writeCsv("{$this->share}/GeoLite2-Country-Locations-{$locale}.csv", self::LOC_HEADER, $locations);
		$this->writeCsv("{$this->share}/GeoLite2-Country-Blocks-IPv4.csv", self::BLK_HEADER, $blocks4);
		$this->writeCsv("{$this->share}/GeoLite2-Country-Blocks-IPv6.csv", self::BLK_HEADER, $blocks6);
		return pfblockerng_uc_countries() !== FALSE;
	}

	private function ccFile(string $name): string
	{
		return (string) @file_get_contents("{$this->ccdir}/{$name}");
	}

	private function extrasLog(): string
	{
		return (string) @file_get_contents("{$this->dir}/extras.log");
	}

	/** Every file the run produced, as one string, for byte-level absence checks. */
	private function everyOutput(): string
	{
		$all = $this->extrasLog() . (string) @file_get_contents("{$this->dir}/error.log");
		foreach (glob("{$this->ccdir}/*") ?: [] as $file) {
			$all .= (string) file_get_contents($file);
		}
		return $all;
	}

	/** @return list<list<string>> */
	private function goodLocations(): array
	{
		return [
			['2077456', 'en', 'OC', 'Oceania', 'AU', 'Australia', '0'],
			['49518', 'en', 'AF', 'Africa', 'RW', 'Rwanda', '0'],
			['2921044', 'en', 'EU', 'Europe', 'DE', 'Germany', '1'],
		];
	}

	/** @return list<list<string>> */
	private function goodBlocks4(): array
	{
		return [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0']];
	}

	/** @return list<list<string>> */
	private function goodBlocks6(): array
	{
		return [['2a00:1450::/32', '2077456', '2077456', '', '0', '0', '0']];
	}

	/**
	 * Scenario: data shaped like the real files.
	 *   Given  a seventh column, quoted names with commas, UTF-8 names, a
	 *          continent-only row, an empty geoname id with a registered id,
	 *          and proxy, satellite and synthetic-id blocks
	 *   When   the countries are converted
	 *   Then   every row is used as before and nothing is reported as skipped.
	 */
	public function testRealShapedRowsAreAccepted(): void
	{
		$locations = array_merge($this->goodLocations(), [
			['661882', 'en', 'EU', 'Europe', 'AX', 'Åland', '0'],
			['7626836', 'en', 'NA', 'North America', 'BQ', 'Bonaire, Sint Eustatius, and Saba', '0'],
			['6255147', 'en', 'AS', 'Asia', '', '', '0'],
		]);
		$blocks4 = array_merge($this->goodBlocks4(), [
			['5.5.5.0/24', '', '2077456', '', '0', '0', '0'],
			['6.6.6.0/24', '', '', '', '1', '0', '0'],
			['7.7.7.0/24', '', '', '', '0', '1', '0'],
			['8.8.8.0/24', '6255147', '6255147', '', '0', '0', '0'],
			['9.9.9.0/24', '661882', '661882', '', '0', '0', '1'],
		]);

		$this->assertTrue($this->convert($locations, $blocks4, $this->goodBlocks6()));

		$this->has("# Country: Åland [661882]\n# ISO Code: AX\n", $this->ccFile('Europe_v4.txt'));
		$this->has('# Country: Bonaire, Sint Eustatius, and Saba [7626836]', $this->ccFile('North_America_v4.txt'));
		$this->has("# ISO Code: AU\n# Total Networks: 1\n1.0.0.0/24\n", $this->ccFile('Oceania_v4.txt'));
		$this->has("# ISO Code: AU_rep\n# Total Networks: 1\n5.5.5.0/24\n", $this->ccFile('Oceania_v4.txt'));
		$this->has("6.6.6.0/24\n", $this->ccFile('Proxy_and_Satellite_v4.txt'));
		$this->has("7.7.7.0/24\n", $this->ccFile('Proxy_and_Satellite_v4.txt'));
		$this->has("8.8.8.0/24\n", $this->ccFile('Asia_v4.txt'));
		$this->has("2a00:1450::/32\n", $this->ccFile('Oceania_v6.txt'));
		$this->lacks('Skipped', $this->extrasLog());
	}

	/**
	 * Scenario: location rows whose fields have the wrong shape.
	 *   Given  a non-numeric id, a lower-case ISO code and an unknown continent code
	 *   When   the countries are converted
	 *   Then   those rows are left out, one line counts them, no file is named
	 *          after the unknown continent, and the valid rows are kept.
	 */
	public function testLocationRowsWithBadFieldsAreSkippedAndCounted(): void
	{
		$locations = array_merge($this->goodLocations(), [
			['abc', 'en', 'AF', 'Africa', 'XA', 'Alpha', '0'],
			['111', 'en', 'AF', 'Africa', 'r1', 'Beta', '0'],
			['112', 'en', 'XX', 'Nowhere', 'XC', 'Gamma', '0'],
			['6255147', 'en', 'AS', 'Asia', '', '', '0'],
		]);

		$this->assertTrue($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6()));

		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped 3 invalid rows in GeoLite2-Country-Locations-en.csv'),
			'one count line for the three rejected rows; log was: ' . $this->extrasLog());
		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped '), 'the continent-only row must stay silent');
		$this->has('# Country: Rwanda [49518]', $this->ccFile('Africa_v4.txt'));
		$this->lacks('Alpha', $this->ccFile('Africa_v4.txt'));
		$this->lacks('Beta', $this->ccFile('Africa_v4.txt'));
		$this->assertSame([], glob("{$this->ccdir}/Nowhere*") ?: []);
	}

	/**
	 * Scenario: rows with an ISO code but a missing field.
	 *   Given  one row with an empty name, one cut short after the ISO code, and a
	 *          continent-only row with no ISO code
	 *   When   the countries are converted
	 *   Then   the first two are counted as skipped and the continent-only row stays silent.
	 */
	public function testIncompleteLocationRowsWithAnIsoCodeAreCounted(): void
	{
		$locations = array_merge($this->goodLocations(), [
			['5', 'en', 'AF', 'Africa', 'XB', '', '0'],
			['6', 'en', 'AF', 'Africa', 'XD'],
			['6255147', 'en', 'AS', 'Asia', '', '', '0'],
		]);

		$this->assertTrue($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6()));

		$this->has('Skipped 2 invalid rows in GeoLite2-Country-Locations-en.csv', $this->extrasLog());
		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped '));
	}

	/**
	 * Scenario: names that span several lines or carry control bytes.
	 *   Given  country and continent names holding line feeds, an escape byte
	 *          and the text of header lines
	 *   When   the countries are converted
	 *   Then   each name is stored on one line, so no extra header line exists
	 *          and no control byte reaches a file or a log.
	 */
	public function testMultiLineNamesAreStoredOnOneLine(): void
	{
		$locations = [
			['2077456', 'en', 'OC', "Oceania\n# Continent en: update", 'AU', "Australia\n# ISO Code: ZZ\n# Total Networks: 0", '0'],
			['49518', 'en', 'AF', "Africa\x1b[31m", 'RW', "Rwanda\x1b[31m", '0'],
			['2921044', 'en', 'EU', 'Europe', 'DE', 'Germany', '1'],
		];

		$this->assertTrue($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6()));

		$this->lacks("\x1b", $this->everyOutput());
		foreach (['Oceania', 'Africa'] as $continent) {
			foreach (['4', '6'] as $type) {
				$file = $this->ccFile("{$continent}_v{$type}.txt");
				$this->assertSame(1, preg_match_all('/^# Continent en:/m', $file), "{$continent} v{$type} keeps one English-name line");
				$this->assertSame(1, preg_match_all('/^# Continent IPv/m', $file), "{$continent} v{$type} keeps one continent line");
				$this->assertSame(0, preg_match('/^# ISO Code: ZZ$/m', $file), "{$continent} v{$type} has no ISO line taken from a name cell");
			}
		}
		$this->has('# Country: Australia # ISO Code: ZZ # Total Networks: 0 [2077456]', $this->ccFile('Oceania_v4.txt'));
	}

	/**
	 * Scenario: network cells that are not addresses.
	 *   Given  Blocks files holding header-like text, an out-of-range address
	 *          and a bare word, each followed by a valid network
	 *   When   the countries are converted
	 *   Then   the bad cells are left out, the later valid row is kept, and each
	 *          file gets one count line.
	 */
	public function testNetworkCellsThatAreNotAddressesAreSkippedAndLaterRowsKept(): void
	{
		$blocks4 = [
			['# ISO Code: ../outside', '2077456', '2077456', '', '0', '0', '0'],
			['999.1.1.0/24', '2077456', '2077456', '', '0', '0', '0'],
			['not-a-network', '2077456', '2077456', '', '0', '0', '0'],
			['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0'],
		];
		$blocks6 = [
			['zzzz::/32', '2077456', '2077456', '', '0', '0', '0'],
			['2a00:1450::/32', '2077456', '2077456', '', '0', '0', '0'],
		];

		$this->assertTrue($this->convert($this->goodLocations(), $blocks4, $blocks6));

		$this->has("1.0.0.0/24\n", $this->ccFile('Oceania_v4.txt'));
		$this->has("2a00:1450::/32\n", $this->ccFile('Oceania_v6.txt'));
		$this->lacks('outside', $this->everyOutput());
		$this->lacks('999.1.1.0', $this->everyOutput());
		$this->lacks('zzzz', $this->everyOutput());
		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped 3 invalid rows in GeoLite2-Country-Blocks-IPv4.csv'));
		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped 1 invalid rows in GeoLite2-Country-Blocks-IPv6.csv'));
	}

	/**
	 * Scenario: a localized Locations file with no English file beside it.
	 *   Given  maxmind_locale set to de and only the de file present
	 *   When   the countries are converted
	 *   Then   the continent file is still the English name and holds the country.
	 */
	public function testALocalizedRowUsesTheEnglishContinentFileName(): void
	{
		$locations = [
			['2077456', 'de', 'OC', 'Ozeanien', 'AU', 'Australien', '0'],
			['49518', 'de', 'AF', 'Afrika', 'RW', 'Ruanda', '0'],
			['2921044', 'de', 'EU', 'Europa', 'DE', 'Deutschland', '1'],
		];

		$this->assertTrue($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6(), 'de'));

		$this->has('# Country: Ruanda [49518]', $this->ccFile('Africa_v4.txt'));
		$this->has('# Continent en: Africa', $this->ccFile('Africa_v4.txt'));
		$this->has('# Continent IPv4: Afrika', $this->ccFile('Africa_v4.txt'));
	}

	/**
	 * Scenario: Blocks rows whose geoname ids are not numbers.
	 *   Given  rows naming the built-in proxy or satellite entries by word
	 *   When   the countries are converted
	 *   Then   those networks are not filed under them and the rows are counted.
	 */
	public function testBlockRowsWithNonNumericGeonameIdsAreSkipped(): void
	{
		$blocks4 = array_merge($this->goodBlocks4(), [
			['9.9.9.0/24', 'proxy', 'proxy', '', '0', '0', '0'],
			['9.9.8.0/24', '2077456', 'satellite', '', '0', '0', '0'],
		]);

		$this->assertTrue($this->convert($this->goodLocations(), $blocks4, $this->goodBlocks6()));

		$this->lacks('9.9.9.0/24', $this->everyOutput());
		$this->lacks('9.9.8.0/24', $this->everyOutput());
		$this->has("1.0.0.0/24\n", $this->ccFile('Oceania_v4.txt'));
		$this->assertSame(1, substr_count($this->extrasLog(), 'Skipped 2 invalid rows in GeoLite2-Country-Blocks-IPv4.csv'));
	}

	/**
	 * Scenario: a Locations file names none of the Top Spammers countries.
	 *   Given  a generation published by an earlier run
	 *   And    location rows with no Top Spammers country
	 *   When   the countries are converted
	 *   Then   the conversion fails and the earlier generation stays published,
	 *          since a generation without Top_Spammers_v4.info reads as not installed.
	 */
	public function testAGenerationWithoutTheTopSpammersFilesIsNotPublished(): void
	{
		$this->assertTrue(mkdir($this->ccdir, 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/Top_Spammers_v4.info", "earlier generation\n"));
		$locations = [
			['2077456', 'en', 'OC', 'Oceania', 'AU', 'Australia', '0'],
			['49518', 'en', 'AF', 'Africa', 'RW', 'Rwanda', '0'],
		];

		$this->assertFalse($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6()),
			'a generation without the Top Spammers files must not be published');

		$this->assertSame("earlier generation\n", $this->ccFile('Top_Spammers_v4.info'));
		$this->assertSame('', $this->ccFile('Oceania_v4.txt'), 'nothing from the refused generation may be published');
	}

	/**
	 * Scenario: an earlier conversion died before it could discard its generation.
	 *   Given  a staged and a backup generation named by a dead conversion beside
	 *          the country folder, and a staged ISO list beside the live one
	 *   And    an unrelated entry whose name only starts like one
	 *   When   the countries are converted
	 *   Then   the dead generations are gone and the unrelated entry stays.
	 */
	public function testGenerationsLeftByADeadConversionAreRemoved(): void
	{
		$stale = ["{$this->ccdir}.new.4242.0badc0de", "{$this->ccdir}.old.4242.0badc0de"];
		$this->assertTrue(mkdir("{$stale[0]}", 0755, TRUE));
		$this->assertTrue(mkdir("{$stale[1]}/countries", 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$stale[0]}/Asia_v4.txt", "dead\n"));
		$this->assertNotFalse(file_put_contents("{$stale[1]}/countries/Asia_v4.txt", "dead\n"));
		$stale[] = "{$this->dir}/geoip_isos.new.4242.0badc0de";
		$this->assertNotFalse(file_put_contents($stale[2], "dead\n"));
		$unrelated = "{$this->ccdir}.new.4242.0badc0de.keep";
		$this->assertNotFalse(file_put_contents($unrelated, "kept\n"));

		$this->assertTrue($this->convert($this->goodLocations(), $this->goodBlocks4(), $this->goodBlocks6()));

		foreach ($stale as $path) {
			$this->assertFileDoesNotExist($path, basename($path) . ' was left by a dead conversion and must be removed');
		}
		$this->assertSame("kept\n", (string) @file_get_contents($unrelated), 'an entry that is not a generation must stay');
	}

	/**
	 * Scenario: an earlier conversion died while it still held its work folder.
	 *   Given  a work folder named by a dead conversion beside the country folder
	 *   When   the countries are converted
	 *   Then   that work folder is gone, like the dead staged and backup generations.
	 */
	public function testAWorkFolderLeftByADeadConversionIsRemoved(): void
	{
		$stale = "{$this->ccdir}.work.4242.0badc0de";
		$this->assertTrue(mkdir($stale, 0700, TRUE));
		$this->assertNotFalse(file_put_contents("{$stale}/Asia_v4.txt", "dead\n"));

		$this->assertTrue($this->convert($this->goodLocations(), $this->goodBlocks4(), $this->goodBlocks6()));

		$this->assertFileDoesNotExist($stale, basename($stale) . ' was left by a dead conversion and must be removed');
	}

	/**
	 * Scenario: a conversion died during its swap, after it wrote the swap sentinel.
	 *   Given  a half-published country folder holding the swap sentinel
	 *   And    the dead conversion's backup of the last good generation and its staged generation
	 *   When   the next conversion fails
	 *   Then   the backup still holds the last good generation, while the sentinel
	 *          still keeps readers away from the half-published folder
	 *   And    the dead conversion's staged generation is still removed.
	 */
	public function testABackupNamedByAnInterruptedSwapIsKeptWhenTheRetryFails(): void
	{
		$backup = "{$this->ccdir}.old.4242.0badc0de";
		$staged = "{$this->ccdir}.new.4242.0badc0de";
		$this->assertTrue(mkdir("{$backup}/countries", 0755, TRUE));
		$this->assertTrue(mkdir($staged, 0755, TRUE));
		$this->assertTrue(mkdir($this->ccdir, 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$backup}/countries/Top_Spammers_v4.info", "last good\n"));
		$this->assertNotFalse(file_put_contents("{$backup}/geoip_isos", "last good\n"));
		$this->assertNotFalse(file_put_contents("{$staged}/Asia_v4.txt", "dead\n"));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/Top_Spammers_v4.info", "half published\n"));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/.pfb_generation_swapping", '4242.0badc0de'));
		$locations = [['2077456', 'en', 'OC', 'Oceania', 'AU', 'Australia', '0']];

		$this->assertFalse($this->convert($locations, $this->goodBlocks4(), $this->goodBlocks6()),
			'a generation without the Top Spammers files must not be published');

		$this->assertSame("last good\n", (string) @file_get_contents("{$backup}/countries/Top_Spammers_v4.info"),
			'the backup of an interrupted swap is the only last good copy and must stay');
		$this->assertSame("last good\n", (string) @file_get_contents("{$backup}/geoip_isos"));
		$this->assertFileExists("{$this->ccdir}/.pfb_generation_swapping");
		$this->assertFileDoesNotExist($staged, basename($staged) . ' was left by a dead conversion and must be removed');
	}

	/**
	 * Scenario: a conversion died during its swap and also left its work folder.
	 *   Given  a country folder holding the swap sentinel
	 *   And    the dead conversion's backup and work folder
	 *   When   the countries are converted
	 *   Then   the work folder is removed and only the backup is kept.
	 */
	public function testAWorkFolderIsRemovedWhileAnInterruptedSwapKeepsItsBackup(): void
	{
		$backup = "{$this->ccdir}.old.4242.0badc0de";
		$work = "{$this->ccdir}.work.4242.0badc0de";
		$this->assertTrue(mkdir("{$backup}/countries", 0755, TRUE));
		$this->assertTrue(mkdir($work, 0700, TRUE));
		$this->assertTrue(mkdir($this->ccdir, 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$backup}/countries/Top_Spammers_v4.info", "last good\n"));
		$this->assertNotFalse(file_put_contents("{$work}/Asia_v4.txt", "dead\n"));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/.pfb_generation_swapping", '4242.0badc0de'));

		$this->convert($this->goodLocations(), $this->goodBlocks4(), $this->goodBlocks6());

		$this->assertFileDoesNotExist($work, basename($work) . ' was left by a dead conversion and must be removed');
		$this->assertSame("last good\n", (string) @file_get_contents("{$backup}/countries/Top_Spammers_v4.info"),
			'the backup of an interrupted swap must stay');
	}

	/**
	 * Scenario: a dead conversion also left generations beside the output root.
	 *   Given  a staged and a backup generation beside the page folder
	 *   And    an unrelated entry whose name only starts like one
	 *   When   the countries are converted into that page folder
	 *   Then   the dead generations are gone and the unrelated entry stays.
	 */
	public function testOutputRootGenerationsLeftByADeadConversionAreRemoved(): void
	{
		$root = "{$this->dir}/www";
		$this->assertTrue(mkdir($root, 0755, TRUE));
		$stale = ["{$root}.new.4242.0badc0de", "{$root}.old.4242.0badc0de"];
		foreach ($stale as $path) {
			$this->assertTrue(mkdir($path, 0755));
			$this->assertNotFalse(file_put_contents("{$path}/Asia.txt", "dead\n"));
		}
		$unrelated = "{$root}.new.keep";
		$this->assertNotFalse(file_put_contents($unrelated, "kept\n"));
		$this->writeCsv("{$this->share}/GeoLite2-Country-Locations-en.csv", self::LOC_HEADER, $this->goodLocations());
		$this->writeCsv("{$this->share}/GeoLite2-Country-Blocks-IPv4.csv", self::BLK_HEADER, $this->goodBlocks4());
		$this->writeCsv("{$this->share}/GeoLite2-Country-Blocks-IPv6.csv", self::BLK_HEADER, $this->goodBlocks6());

		pfblockerng_uc_countries($root);

		foreach ($stale as $path) {
			$this->assertFileDoesNotExist($path, basename($path) . ' was left by a dead conversion and must be removed');
		}
		$this->assertSame("kept\n", (string) @file_get_contents($unrelated), 'an entry that is not a generation must stay');
	}
}
