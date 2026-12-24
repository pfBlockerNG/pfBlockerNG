<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #5634 -- saving an IPinfo token on the IP page removes the ASN download marker, so the next ASN lookup tries
 * the download at once instead of waiting out the hour, and drops the cached 'Unknown' lookups, so the networks
 * already seen are looked up again. A save with the token field left blank keeps both. A save that only changes the
 * ASN cache time keeps the cache: an 'Unknown' row is dropped an hour after its lookup whatever the cache time.
 *
 * pfblockerng_ip.php cannot be require()d off-appliance (#993): this class runs the page's own code between its
 * config write and its pending-changes mark. The live save flow is tests/smoke/ui/test_ip_asn_token_retry.py.
 */
final class IpPageAsnTokenRetryTest extends TestCase
{
	private const IP_PHP = __DIR__ . '/../../src/usr/local/www/pfblockerng/pfblockerng_ip.php';

	private string $dir = '';

	/** @var array<string,mixed> */
	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_ip_asn_retry_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb']['asn_retry'] = "{$this->dir}/asn.retry";
		touch($GLOBALS['pfb']['asn_retry']);
		$GLOBALS['pfb']['asn_cache']      = "{$this->dir}/asn_cache.sqlite";
		$GLOBALS['pfb']['errlog']         = "{$this->dir}/error.log";
		$GLOBALS['pfb']['sqlite_timeout'] = 1000;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** Run the page's code after its config write for a save that posted $token and moved the ASN cache time. */
	private function afterSave(string $token, string $was = '24hour', string $now = '24hour'): void
	{
		$src = (string) file_get_contents(self::IP_PHP);
		$start = strpos($src, "// issue #5634: a new token lets the next ASN lookup");
		$end = strpos($src, 'pfb_mark_pending_changes();', (int) $start);
		$this->assertNotFalse($start, 'the code after the IP save write not found');
		$this->assertNotFalse($end, 'the IP save pending-changes mark not found');
		$this->assertStringContainsString("write_config('[pfBlockerNG] save IP settings')", substr($src, 0, $start), 'it runs after the write');
		$region = substr($src, $start, $end - $start);
		$GLOBALS['pfb']['iconfig']['asn_reporting'] = $now;
		$run = static function (string $region, string $pfb_asn_token_post, array $pconfig): void {
			global $pfb;
			eval($region);
		};
		$run($region, $token, ['asn_reporting' => $was]);
	}

	public function testSavingATokenRemovesTheAsnDownloadMarker(): void
	{
		$this->assertFileExists($GLOBALS['pfb']['asn_retry'], 'before: the marker of an earlier download try');

		$this->afterSave('abcdef0123456789');

		$this->assertFileDoesNotExist($GLOBALS['pfb']['asn_retry'], 'a saved token lets the next lookup try at once');
	}

	public function testASaveWithTheTokenFieldBlankKeepsTheMarker(): void
	{
		$this->afterSave('');

		$this->assertFileExists($GLOBALS['pfb']['asn_retry'], 'no new token: the hourly limit stays');
	}

	/** Cache rows as asn => host, after seeding one Unknown and one found entry. */
	private function seedCache(): void
	{
		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$this->assertTrue($db->exec('CREATE TABLE IF NOT EXISTS asncache ( asn TEXT, host TEXT, timestamp TEXT );'));
		$this->assertTrue($db->exec("INSERT INTO asncache VALUES ('Unknown', '203.0.113.0', datetime('now', 'localtime'))"));
		$this->assertTrue($db->exec("INSERT INTO asncache VALUES ('| ASN: 64500 |', '198.51.100.0', datetime('now', 'localtime'))"));
		$db->close();
	}

	/** @return list<string> the hosts left in the ASN cache */
	private function cachedHosts(): array
	{
		$db = new SQLite3($GLOBALS['pfb']['asn_cache']);
		$rows = [];
		$res = $db->query('SELECT host FROM asncache ORDER BY host');
		while (($row = $res->fetchArray(SQLITE3_NUM)) !== FALSE) {
			$rows[] = $row[0];
		}
		$db->close();
		return $rows;
	}

	public function testSavingATokenDropsTheCachedUnknownLookups(): void
	{
		if (!class_exists('SQLite3')) {
			$this->markTestSkipped('sqlite3 extension not available');
		}
		$this->seedCache();
		$this->assertSame(['198.51.100.0', '203.0.113.0'], $this->cachedHosts(), 'before: one found and one Unknown entry');

		$this->afterSave('abcdef0123456789');

		$this->assertSame(['198.51.100.0'], $this->cachedHosts(), 'the Unknown entry is dropped; the found ASN stays');
	}

	public function testASaveWithTheTokenFieldBlankKeepsTheCachedLookups(): void
	{
		if (!class_exists('SQLite3')) {
			$this->markTestSkipped('sqlite3 extension not available');
		}
		$this->seedCache();

		$this->afterSave('');

		$this->assertSame(['198.51.100.0', '203.0.113.0'], $this->cachedHosts());
	}

	public function testChangingOnlyTheAsnCacheTimeKeepsTheCachedLookups(): void
	{
		if (!class_exists('SQLite3')) {
			$this->markTestSkipped('sqlite3 extension not available');
		}
		$this->seedCache();

		$this->afterSave('', '1hour', 'week');

		$this->assertSame(['198.51.100.0', '203.0.113.0'], $this->cachedHosts(), 'the Unknown row expires an hour after its lookup');
		$this->assertFileExists($GLOBALS['pfb']['asn_retry'], 'no new token: the hourly limit stays');
	}

	/**
	 * The page removes the marker iptoasn() in pfblockerng.sh writes: the path in $pfb, with the package's own
	 * database folder, is the one the shell script ships.
	 */
	public function testThePageRemovesTheMarkerThatTheShellScriptWrites(): void
	{
		$sh = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.sh');
		$this->assertSame(1, preg_match('/^\s*pathasnretry="([^"]+)"$/m', $sh, $m), 'pathasnretry not found in pfblockerng.sh');
		$pfb = $this->savedPfb;
		$this->assertSame(dirname((string) $pfb['asn_retry']), $pfb['dbdir'], 'the marker sits in the package database folder');
		$this->assertSame($m[1], '/var/db/pfblockerng/' . basename((string) $pfb['asn_retry']));
		$inc = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$this->assertStringContainsString("\$pfb['dbdir']\t\t= \"{\$g['vardb_path']}/pfblockerng\";", $inc);
	}
}
