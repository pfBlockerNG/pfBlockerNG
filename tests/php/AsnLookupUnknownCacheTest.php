<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5634 -- the filter log daemon's ASN lookup caches a lookup that ends in 'Unknown' for 1 hour, so a missing
 * ASN database no longer costs one iptoasn run per logged packet. The row holds the time of the lookup and is dropped
 * an hour later whatever the ASN cache time, also when that time changed since the row was written. A lookup that
 * names an ASN keeps the whole ASN cache time.
 *
 * The lookup region of pfb_daemon_filterlog() runs extracted from the real source, against a real SQLite cache file
 * in a temp dir. pfblockerng.sh is a stand-in that records each iptoasn call and prints $PFB_TEST_ASN_OUT.
 */
final class AsnLookupUnknownCacheTest extends TestCase
{
	private const IP = '203.0.113.0';

	private static string $region = '';

	private string $dir = '';

	/** @var array<string,mixed> */
	private array $savedPfb = [];

	public static function setUpBeforeClass(): void
	{
		$src = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($src, "\t\t\t\t\t// Determine ASN number of host\n");
		$end = strpos($src, "\t\t\t\t\t// Log prefix a repeat keeps", (int) $start);
		self::assertNotFalse($start, 'ASN lookup region start not found');
		self::assertNotFalse($end, 'ASN lookup region end not found');
		self::$region = substr($src, $start, $end - $start);
	}

	protected function setUp(): void
	{
		if (!class_exists('SQLite3')) {
			$this->markTestSkipped('sqlite3 extension not available');
		}
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_asn_unknown_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		file_put_contents("{$this->dir}/pfblockerng.sh", "#!/bin/sh\necho \"\$1 \$2\" >> '{$this->dir}/calls'\n"
		    . "printf '%s' \"\${PFB_TEST_ASN_OUT:-}\"\n");
		$this->assertTrue(chmod("{$this->dir}/pfblockerng.sh", 0755));
		$GLOBALS['pfb']['script']         = "{$this->dir}/pfblockerng.sh";
		$GLOBALS['pfb']['asn_cache']      = "{$this->dir}/asn_cache.sqlite";
		$GLOBALS['pfb']['errlog']         = "{$this->dir}/error.log";
		$GLOBALS['pfb']['log']            = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['sqlite_timeout'] = 1000;
		$GLOBALS['pfb']['asn_token']      = '';
		$GLOBALS['pfb']['geoipshare']     = $this->dir;
		putenv('PFB_TEST_ASN_OUT');
	}

	protected function tearDown(): void
	{
		putenv('PFB_TEST_ASN_OUT');
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** One ASN lookup of IP, as the daemon runs it for a logged packet; returns the ASN value the row gets. */
	private function lookup(string $asn_reporting): string
	{
		$GLOBALS['pfb']['asn_reporting'] = $asn_reporting;
		$run = static function (string $region): string {
			global $pfb;
			$ip = self::IP;
			$asn_cache = pfb_asn_cache_window($pfb['asn_reporting']);
			$asn = '';
			eval($region);
			return (string) $asn;
		};
		return $run(self::$region);
	}

	private function calls(): int
	{
		return count(@file("{$this->dir}/calls", FILE_IGNORE_NEW_LINES) ?: []);
	}

	/** Make every cached row $minutes older. */
	private function age(int $minutes): void
	{
		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$this->assertTrue($db->exec("UPDATE asncache SET timestamp = datetime(timestamp, '-{$minutes} minutes')"));
		$db->close();
	}

	/**
	 * Scenario: the ASN database is missing, so every lookup ends in 'Unknown'.
	 * When three packets of the same /24 are logged, Then iptoasn runs once and each row gets 'Unknown'.
	 */
	public function testAnUnknownLookupIsNotRepeatedForTheNextPackets(): void
	{
		$results = [$this->lookup('24hour'), $this->lookup('24hour'), $this->lookup('24hour')];

		$this->assertSame(['Unknown', 'Unknown', 'Unknown'], $results);
		$this->assertSame(1, $this->calls(), 'iptoasn runs');
	}

	/**
	 * Scenario: ASN entries are cached for 24 hours.
	 * Then an 'Unknown' result is still used after 59 minutes, and looked up again after 61 minutes.
	 */
	public function testAnUnknownLookupIsCachedForOneHourWithinALongerCacheTime(): void
	{
		$this->lookup('24hour');
		$this->age(59);
		$this->lookup('24hour');
		$this->assertSame(1, $this->calls(), 'after 59 minutes the cached Unknown is used');

		$this->age(2);
		$this->lookup('24hour');
		$this->assertSame(2, $this->calls(), 'after 61 minutes the lookup runs again');
	}

	/**
	 * Scenario (issue #5800): a lookup ended in 'Unknown' while the ASN database was missing, and the download brings it.
	 * Then the next packet is looked up again, also when the file keeps the server's older modification time;
	 * an 'Unknown' written after the file came stays cached, and so does a found ASN from before.
	 */
	public function testAnUnknownFromBeforeTheDatabaseCameIsLookedUpAgain(): void
	{
		$this->lookup('24hour');
		$this->age(2);
		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$this->assertTrue($db->exec("INSERT INTO asncache ( asn, host, timestamp ) VALUES ( '| ASN: 64501|', '198.51.100.0', datetime('now', 'localtime', '-2 minutes'))"));
		$this->lookup('24hour');
		$this->assertSame(1, $this->calls(), 'before-state: without the database the cached Unknown is used');

		$this->assertTrue(touch("{$this->dir}/asn.mmdb", time() - 86400));
		$this->lookup('24hour');
		$this->assertSame(2, $this->calls(), 'with the database the address is looked up again');

		$this->assertTrue($db->exec("UPDATE asncache SET timestamp = datetime('now', 'localtime', '+1 minute') WHERE asn = 'Unknown'"));
		$this->lookup('24hour');
		$this->assertSame(2, $this->calls(), 'an Unknown from after the database came is used');
		$this->assertSame(1, $db->querySingle("SELECT count(*) FROM asncache WHERE host = '198.51.100.0'"), 'a found ASN stays');
		$db->close();
	}

	/**
	 * Scenario: ASN entries are cached for 1 hour, the shortest setting.
	 * Then an 'Unknown' result follows the same hour.
	 */
	public function testAnUnknownLookupFollowsAOneHourCacheTime(): void
	{
		$this->lookup('1hour');
		$this->age(59);
		$this->lookup('1hour');
		$this->assertSame(1, $this->calls(), 'after 59 minutes the cached Unknown is used');

		$this->age(2);
		$this->lookup('1hour');
		$this->assertSame(2, $this->calls(), 'after 61 minutes the lookup runs again');
	}

	/**
	 * Scenario: the lookup names an ASN and entries are cached for 24 hours.
	 * Then the entry is still used after 23 hours, as before.
	 */
	public function testAFoundAsnKeepsTheWholeCacheTime(): void
	{
		putenv('PFB_TEST_ASN_OUT= ASN: 64500 | as_name: Example Net|');

		$first = $this->lookup('24hour');
		$this->age(23 * 60);
		$second = $this->lookup('24hour');

		$this->assertStringContainsString('ASN: 64500', $first);
		$this->assertSame($first, $second, 'the cached entry gives the same value');
		$this->assertSame(1, $this->calls(), 'iptoasn runs');
	}

	/**
	 * Scenario: ASN entries are cached for 1 week.
	 * Then an 'Unknown' result is looked up again after 61 minutes, and a found ASN is
	 * still used after 6 days and looked up again after 8.
	 */
	public function testTheWeekSettingExpiresBothKindsOfEntry(): void
	{
		$this->lookup('week');
		$this->age(61);
		$this->lookup('week');
		$this->assertSame(2, $this->calls(), 'after 61 minutes the Unknown is looked up again');

		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$this->assertTrue($db->exec('DELETE FROM asncache'));
		$db->close();
		putenv('PFB_TEST_ASN_OUT= ASN: 64500 | as_name: Example Net|');
		$this->lookup('week');
		$this->age(6 * 24 * 60);
		$this->lookup('week');
		$this->assertSame(3, $this->calls(), 'after 6 days the found ASN is used');
		$this->age(2 * 24 * 60);
		$this->lookup('week');
		$this->assertSame(4, $this->calls(), 'after 8 days the ASN is looked up again');
	}

	/** @return array<string,string> the timestamp of each cached host, read from the cache file */
	private function stamps(): array
	{
		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$out = [];
		$res = $db->query('SELECT host, timestamp FROM asncache');
		while (($row = $res->fetchArray(SQLITE3_NUM)) !== FALSE) {
			$out[$row[0]] = $row[1];
		}
		$db->close();
		return $out;
	}

	/**
	 * Scenario: ASN entries are cached for 24 hours and the lookup ends in 'Unknown'.
	 * Then the row holds the time of the lookup, not a time set back by the cache time.
	 */
	public function testAnUnknownRowHoldsTheTimeOfTheLookup(): void
	{
		$this->lookup('24hour');

		$stamp = $this->stamps()[self::IP] ?? NULL;
		$this->assertNotNull($stamp, 'the Unknown lookup is cached');
		$db = new SQLite3(':memory:');
		$age = (int) $db->querySingle("SELECT CAST(strftime('%s', datetime('now', 'localtime')) AS INTEGER) - CAST(strftime('%s', '"
		    . SQLite3::escapeString((string) $stamp) . "') AS INTEGER)");
		$db->close();
		$this->assertLessThan(60, abs($age), "the row is stamped {$age} s before the lookup");
	}

	/**
	 * Scenario: the daemon still runs on a 1 hour ASN cache time when an 'Unknown' row is written, then the cache
	 * time is raised to 1 week and the daemon restarts on it.
	 * Then the row is looked up again after 61 minutes, as under any cache time.
	 */
	public function testAnUnknownRowLivesOneHourAfterTheCacheTimeIsRaised(): void
	{
		$this->lookup('1hour');
		$this->age(59);
		$this->lookup('week');
		$this->assertSame(1, $this->calls(), 'after 59 minutes the cached Unknown is used');

		$this->age(2);
		$this->lookup('week');
		$this->assertSame(2, $this->calls(), 'after 61 minutes the lookup runs again');
	}

	/** @return array<string,array{string}> */
	public static function settings(): array
	{
		return ['1hour' => ['1hour'], '4hour' => ['4hour'], '12hour' => ['12hour'], '24hour' => ['24hour'],
		    'week' => ['week']];
	}

	/**
	 * Scenario: an 'Unknown' row under each ASN cache time.
	 * Then it is used after 59 minutes and looked up again after 61.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('settings')]
	public function testAnUnknownRowLivesOneHourUnderEveryCacheTime(string $setting): void
	{
		$this->lookup($setting);
		$this->age(59);
		$this->lookup($setting);
		$this->assertSame(1, $this->calls(), "{$setting}: after 59 minutes the cached Unknown is used");

		$this->age(2);
		$this->lookup($setting);
		$this->assertSame(2, $this->calls(), "{$setting}: after 61 minutes the lookup runs again");
	}

	/** @return array<string,array{string,int}> setting, cache time in minutes */
	public static function foundWindows(): array
	{
		return ['4hour' => ['4hour', 240], '12hour' => ['12hour', 720]];
	}

	/**
	 * Scenario: the lookup names an ASN under a 4 or 12 hour cache time.
	 * Then the entry is used a minute before the cache time ends and looked up again a minute after.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('foundWindows')]
	public function testAFoundAsnKeepsItsCacheTime(string $setting, int $minutes): void
	{
		putenv('PFB_TEST_ASN_OUT= ASN: 64500 | as_name: Example Net|');

		$this->lookup($setting);
		$this->age($minutes - 1);
		$this->lookup($setting);
		$this->assertSame(1, $this->calls(), "{$setting}: a minute before the cache time ends the entry is used");

		$this->age(2);
		$this->lookup($setting);
		$this->assertSame(2, $this->calls(), "{$setting}: a minute after, the ASN is looked up again");
	}
}
