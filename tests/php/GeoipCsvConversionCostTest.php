<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * The CSV conversion of one GeoLite2 download writes each country once, counts
 * unusable rows, and needs no second copy: a country the file repeats is written once, a row
 * that names a country the Locations file does not carry is dropped and counted
 * instead of logging a warning of its own, and publishing a generation needs no room
 * for a second copy of the one in service.
 *
 * Runs the real pfblockerng_uc_countries() on synthetic CSV files, as
 * GeoipCsvRowValidationTest does.
 */
final class GeoipCsvConversionCostTest extends TestCase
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
			self::assertNotFalse($source);
			$start = strpos($source, 'function pfblockerng_uc_countries');
			self::assertNotFalse($start);
			eval(substr($source, $start));
		}
	}

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_geoip_cost_' . bin2hex(random_bytes(8));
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
		exec('/bin/chmod -R u+rwx ' . escapeshellarg($this->dir) . ' 2>/dev/null');
		rmdir_recursive($this->dir);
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
	private function convert(array $locations, array $blocks4, array $blocks6): bool
	{
		$this->writeCsv("{$this->share}/GeoLite2-Country-Locations-en.csv", self::LOC_HEADER, $locations);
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

	/** @return list<list<string>> */
	private function goodLocations(): array
	{
		return [
			['2077456', 'en', 'OC', 'Oceania', 'AU', 'Australia', '0'],
			['49518', 'en', 'AF', 'Africa', 'RW', 'Rwanda', '0'],
			['2921044', 'en', 'EU', 'Europe', 'DE', 'Germany', '1'],
		];
	}

	/**
	 * Run the conversion and return the PHP warnings it raised about a missing array
	 * entry or an offset read on null: what a row naming a country the file lacks causes.
	 *
	 * @param list<list<string>> $locations
	 * @param list<list<string>> $blocks4
	 * @param list<list<string>> $blocks6
	 * @return array{0:bool,1:list<string>}
	 */
	private function convertCollectingWarnings(array $locations, array $blocks4, array $blocks6): array
	{
		$warnings = [];
		set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
			if (preg_match('/^(Undefined|Trying to access array offset)/', $message) === 1) {
				$warnings[] = $message;
			}
			return TRUE;
		});
		try {
			$ok = $this->convert($locations, $blocks4, $blocks6);
		} finally {
			restore_error_handler();
		}
		return [$ok, $warnings];
	}

	/**
	 * Scenario: the Locations file repeats one country under many geoname ids.
	 *   Given  fifty Locations rows that all carry the ISO code DE
	 *   And    one network registered to Germany in each IP version
	 *   When   the countries are converted
	 *   Then   the continent file holds the country's header and its networks once,
	 *          so the generation is no larger than one with a single row.
	 */
	public function testACountryRepeatedUnderManyGeonameIdsIsWrittenOnce(): void
	{
		$locations = $this->goodLocations();
		for ($i = 0; $i < 50; $i++) {
			$locations[] = [(string) (1000 + $i), 'en', 'EU', 'Europe', 'DE', "Germany copy {$i}", '0'];
		}
		$blocks4 = [['2.0.0.0/24', '2921044', '2921044', '', '0', '0', '0'], ['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0']];
		$blocks6 = [['2a02::/32', '2921044', '2921044', '', '0', '0', '0']];

		$this->assertTrue($this->convert($locations, $blocks4, $blocks6));

		foreach (['4' => '2.0.0.0/24', '6' => '2a02::/32'] as $type => $network) {
			$europe = $this->ccFile("Europe_v{$type}.txt");
			$this->assertSame(1, substr_count($europe, "# ISO Code: DE\n"), "IPv{$type}: the DE header must appear once");
			$this->assertSame(1, substr_count($europe, "{$network}\n"), "IPv{$type}: the DE network must be written once");
		}
		$this->assertSame(1, substr_count($this->ccFile('Oceania_v4.txt'), "1.0.0.0/24\n"), 'a country that is not repeated is written once, as before');
	}

	/**
	 * Scenario: Blocks rows name countries the Locations file does not carry.
	 *   Given  rows whose own geoname id has no Locations row
	 *   And    rows whose own country is known but whose registered country has none
	 *   And    one ordinary row
	 *   When   the countries are converted
	 *   Then   only the rows with an unknown own country are dropped and counted in one
	 *          line, no PHP warning is raised for any of them, no country without a name
	 *          or continent is built, and every row with a known own country is kept:
	 *          a block on that country must still cover the network.
	 */
	public function testBlockRowsNamingAnUnknownOwnCountryAreSkippedWithoutWarnings(): void
	{
		$blocks4 = [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0'], ['5.5.6.0/24', '2921044', '987654', '', '0', '0', '0']];
		for ($i = 0; $i < 20; $i++) {
			$blocks4[] = ["10.0.{$i}.0/24", '987654', '987654', '', '0', '0', '0'];
			$blocks4[] = ["11.0.{$i}.0/24", '2077456', (string) (900000 + $i), '', '0', '0', '0'];
		}
		$blocks6 = [['2a00:1450::/32', '987654', '987654', '', '0', '0', '0']];

		[$ok, $warnings] = $this->convertCollectingWarnings($this->goodLocations(), $blocks4, $blocks6);

		$this->assertTrue($ok);
		$this->assertSame([], array_slice($warnings, 0, 5), 'a row naming an unknown country must not raise warnings');
		$log = $this->extrasLog();
		$this->assertSame(1, substr_count($log, 'Skipped 20 invalid rows in GeoLite2-Country-Blocks-IPv4.csv'), $log);
		$this->assertSame(1, substr_count($log, 'Skipped 1 invalid rows in GeoLite2-Country-Blocks-IPv6.csv'), $log);
		$this->assertStringNotContainsString('Failed to create Continent file', $log, 'no nameless country may reach the continent writer');
		$oceania = $this->ccFile('Oceania_v4.txt');
		$this->assertStringContainsString("1.0.0.0/24\n", $oceania);
		$this->assertStringContainsString("11.0.0.0/24\n", $oceania, 'a row whose own country is known is kept, whatever its registered country');
		$this->assertStringContainsString("11.0.19.0/24\n", $oceania);
		$this->assertStringNotContainsString('10.0.0.0/24', $oceania);
		$this->assertStringContainsString("5.5.6.0/24\n", $this->ccFile('Europe_v4.txt'), 'the row of a block on Germany keeps its network');
	}

	/**
	 * Scenario: a Blocks row names no own country, and a registered country the Locations file lacks.
	 *   Given  one ordinary row in each IP version
	 *   And    an IPv4 row with no own country and an unknown registered country
	 *   And    an IPv6 row with no own country (the IPv6 branch reads no other)
	 *   When   the countries are converted
	 *   Then   neither row reaches a country file, and each is counted with the other
	 *          invalid rows of its file: a row the conversion drops is never dropped silently.
	 */
	public function testABlockRowLeftWithNoCountryIsCountedAsSkipped(): void
	{
		$blocks4 = [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0'], ['5.5.7.0/24', '', '987654', '', '0', '0', '0']];
		$blocks6 = [['2001:db8::/32', '2077456', '2077456', '', '0', '0', '0'], ['2001:db9::/32', '', '2077456', '', '0', '0', '0']];

		[$ok, $warnings] = $this->convertCollectingWarnings($this->goodLocations(), $blocks4, $blocks6);

		$this->assertTrue($ok);
		$this->assertSame([], array_slice($warnings, 0, 5));
		$log = $this->extrasLog();
		$this->assertSame(1, substr_count($log, 'Skipped 1 invalid rows in GeoLite2-Country-Blocks-IPv4.csv'), $log);
		$this->assertSame(1, substr_count($log, 'Skipped 1 invalid rows in GeoLite2-Country-Blocks-IPv6.csv'), $log);
		$this->assertStringContainsString("1.0.0.0/24\n", $this->ccFile('Oceania_v4.txt'));
		$this->assertStringContainsString("2001:db8::/32\n", $this->ccFile('Oceania_v6.txt'));
	}

	/**
	 * Scenario: the Locations file carries thousands of rows with oversized, invalid ISO codes.
	 *   Given  two thousand such rows and Blocks rows that name them
	 *   When   the countries are converted
	 *   Then   the logs hold one count line and nothing of the values, however many rows there are.
	 */
	public function testManyRowsWithOversizedIsoCodesLeaveOneCountLineInTheLogs(): void
	{
		$locations = $this->goodLocations();
		$blocks4 = [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0']];
		for ($i = 0; $i < 2000; $i++) {
			$locations[] = [(string) (5000 + $i), 'en', 'EU', 'Europe', str_repeat('X', 4000), 'Name', '0'];
			$blocks4[] = ["12.0.0.0/24", (string) (5000 + $i), (string) (5000 + $i), '', '0', '0', '0'];
		}

		[$ok, $warnings] = $this->convertCollectingWarnings($locations, $blocks4, []);

		$this->assertTrue($ok);
		$this->assertSame([], array_slice($warnings, 0, 5));
		$logs = $this->extrasLog() . (string) @file_get_contents("{$this->dir}/error.log") . (string) @file_get_contents("{$this->dir}/pfblockerng.log");
		$this->assertLessThan(1500, strlen($logs), 'the logs must not grow with the rows or their size');
		$this->assertStringNotContainsString('XXXX', $logs);
		$this->assertSame(1, substr_count($logs, 'Skipped 2000 invalid rows in GeoLite2-Country-Locations-en.csv'), $logs);
	}

	/**
	 * Scenario: the proxy and satellite country lists are looked up for every Blocks row.
	 *   Given  three countries, some with represented networks
	 *   When   the countries are converted
	 *   Then   each placeholder entry appears once in the Proxy and Satellite file: the
	 *          lookup that keeps it so must find every entry it added.
	 */
	public function testEachProxyAndSatellitePlaceholderIsListedOnce(): void
	{
		$blocks4 = [
			['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0'],
			['1.0.1.0/24', '2077456', '2077456', '', '0', '0', '0'],
			['2.0.0.0/24', '2921044', '49518', '', '0', '0', '0'],
			['2.0.1.0/24', '2921044', '49518', '', '0', '0', '0'],
			['3.0.0.0/24', '2077456', '2077456', '', '1', '0', '0'],
			['3.0.1.0/24', '2077456', '2077456', '', '0', '1', '0'],
		];

		$this->assertTrue($this->convert($this->goodLocations(), $blocks4, []));

		$proxy = $this->ccFile('Proxy_and_Satellite_v4.txt');
		foreach (['A1', 'A2', 'A1_AU_rep', 'A2_AU_rep', 'A1_DE_rep', 'A2_DE_rep'] as $iso) {
			$this->assertSame(1, substr_count($proxy, "# ISO Code: {$iso}\n"), "{$iso} must be listed once in the Proxy and Satellite file");
		}
		$africa = $this->ccFile('Africa_v4.txt');
		$this->assertSame(1, substr_count($africa, "# ISO Code: RW_rep\n"), 'a represented country is listed once under its continent');
		$this->assertStringContainsString("# ISO Code: RW_rep\n# Total Networks: 2\n2.0.0.0/24\n2.0.1.0/24\n", $africa,
			'Rwanda is only ever a registered country, so its represented networks come from that branch alone');
	}

	/**
	 * Scenario: an IPv6 Blocks row names a registered country the Locations file lacks.
	 *   The IPv6 branch reads the row's own country only, so the unknown registered
	 *   country must not drop a row the conversion has always accepted.
	 */
	public function testAnIpv6RowWithAnUnknownRegisteredCountryIsKept(): void
	{
		$blocks6 = [['2001:db8::/32', '2077456', '99999999', '', '0', '0', '0']];

		$this->assertTrue($this->convert($this->goodLocations(), [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0']], $blocks6));

		$this->assertStringContainsString("2001:db8::/32\n", $this->ccFile('Oceania_v6.txt'));
		$this->assertStringNotContainsString('Skipped 1 invalid rows in GeoLite2-Country-Blocks-IPv6.csv', $this->extrasLog());
	}

	/**
	 * Scenario: the copy fallback of the generation backup.
	 *   Given  a file in service and a backup path the filesystem will not link to (taken)
	 *   Then   the backup is a copy with the same bytes, and the call says it worked.
	 */
	public function testTheBackupFallsBackToACopyWhereALinkIsRefused(): void
	{
		$live = "{$this->dir}/live";
		$backup = "{$this->dir}/backup";
		$this->assertNotFalse(file_put_contents($live, "in service\n"));
		$this->assertNotFalse(file_put_contents($backup, "stale\n"));

		$this->assertTrue(pfb_geoip_backup_file($live, $backup));

		$this->assertSame("in service\n", file_get_contents($backup));
		$this->assertNotSame(fileinode($live), fileinode($backup), 'a refused link falls back to a copy');
	}

	/**
	 * Scenario: a publication fails part-way.
	 *   Given  a generation in service, and a path in the live folder that a staged
	 *          file cannot replace
	 *   When   the new generation is published
	 *   Then   the conversion fails and the generation in service is back, as the
	 *          same files it was: the previous generation was never copied, so
	 *          publishing needs no disk room for a second one.
	 */
	public function testAFailedPublicationRestoresThePreviousGenerationFromItsOwnFiles(): void
	{
		$this->assertTrue(mkdir($this->ccdir, 0755, TRUE));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/Africa_v4.txt", "# in service\n1.1.1.0/24\n"));
		$inode = fileinode("{$this->ccdir}/Africa_v4.txt");
		$this->assertNotFalse(file_put_contents("{$this->dir}/geoip_isos", "in service\n"));
		$isosInode = fileinode("{$this->dir}/geoip_isos");
		// The last staged file in name order cannot replace a non-empty folder.
		$this->assertTrue(mkdir("{$this->ccdir}/Top_Spammers_v6.info", 0755));
		$this->assertNotFalse(file_put_contents("{$this->ccdir}/Top_Spammers_v6.info/keep", "keep\n"));

		$ok = $this->convert($this->goodLocations(), [['1.0.0.0/24', '2077456', '2077456', '', '0', '0', '0']], []);

		$this->assertFalse($ok, 'the publication must fail for this case to mean anything');
		$this->assertSame("# in service\n1.1.1.0/24\n", $this->ccFile('Africa_v4.txt'), 'the generation in service must be back');
		$this->assertSame($inode, fileinode("{$this->ccdir}/Africa_v4.txt"), 'it must be the very file that was in service, not a copy of it');
		$this->assertSame($isosInode, fileinode("{$this->dir}/geoip_isos"), 'the ISO list in service must be back as the same file too');
		$this->assertSame("in service\n", file_get_contents("{$this->dir}/geoip_isos"));
		$this->assertSame("keep\n", $this->ccFile('Top_Spammers_v6.info/keep'));
		$leftover = array_values(array_filter(scandir($this->dir) ?: [], static fn (string $n): bool => str_contains($n, '.old.') || str_contains($n, '.new.')));
		$this->assertSame([], $leftover, 'a failed publication must leave no generation folder behind');
	}
}
