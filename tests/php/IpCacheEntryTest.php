<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3977 (owner, 2026-11-29, ledger W14): the filterlog daemon's attribution cache refreshes row by row. A row records
 * the alias it was attributed for, the lists' digest (ip_lists.xxhash128) then, the GeoIP database generation of its GeoIP
 * and when its rDNS was looked up. An event uses the row as it is while the alias and the digest match; otherwise only its
 * feed attribution is redone. GeoIP is redone when the generation moved, rDNS once it is a day old. One host is one row.
 */
#[CoversFunction('pfb_ip_cache_entry')]
final class IpCacheEntryTest extends TestCase
{
	private const HOST = '192.0.2.9';

	private string $dir;
	private array $savedPfb;
	/** @var array<string, int> how often each lookup ran */
	private array $calls = [];
	/** @var array<string, string> what each lookup answers now */
	private array $answers = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_ip_cache_entry_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700, TRUE);
		$GLOBALS['pfb']['ip_cache'] = "{$this->dir}/ip_cache.sqlite";
		$GLOBALS['pfb']['sqlite_timeout'] = 1000;
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/err.log";
		$this->answers = ['q0' => 'FeedA_v4', 'q1' => '192.0.2.0/24', 'geoip' => 'US', 'rdns' => 'a.example'];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array{0:string,1:string,2:string,3:string} */
	private function entry(string $alias, string $lists, string $geoipGen, int $now): array
	{
		$count = function (string $what): void {
			$this->calls[$what] = ($this->calls[$what] ?? 0) + 1;
		};
		return pfb_ip_cache_entry(self::HOST, $alias, $lists, $geoipGen, $now, [
			'attribute' => function () use ($count): array { $count('attribute'); return [$this->answers['q0'], $this->answers['q1']]; },
			'geoip'     => function () use ($count): string { $count('geoip'); return $this->answers['geoip']; },
			'rdns'      => function () use ($count): string { $count('rdns'); return $this->answers['rdns']; },
		], TRUE);
	}

	/** @return list<array<string, mixed>> */
	private function rows(): array
	{
		$db = new SQLite3($GLOBALS['pfb']['ip_cache']);
		$result = $db->query('SELECT * FROM ipcache');
		$rows = [];
		while ($row = $result->fetchArray(SQLITE3_ASSOC)) {
			$rows[] = $row;
		}
		$db->close();
		return $rows;
	}

	public function testAMatchingAliasAndDigestUseTheRowAsItIsWithNoListScan(): void
	{
		$this->assertSame(['FeedA_v4', '192.0.2.0/24', 'US', 'a.example'], $this->entry('pfB_G_v4', 'h1', 'g1', 1000));
		$this->calls = [];
		$this->answers = ['q0' => 'X', 'q1' => 'X', 'geoip' => 'X', 'rdns' => 'X'];

		$this->assertSame(['FeedA_v4', '192.0.2.0/24', 'US', 'a.example'], $this->entry('pfB_G_v4', 'h1', 'g1', 2000));
		$this->assertSame([], $this->calls, 'the cached row answers: no list scan, no GeoIP, no rDNS');
		$this->assertCount(1, $this->rows(), 'one host is one row');
	}

	public function testAChangedDigestRedoesOnlyTheAttributionAndKeepsGeoipAndRdns(): void
	{
		$this->entry('pfB_G_v4', 'h1', 'g1', 1000);
		$this->calls = [];
		$this->answers = ['q0' => 'FeedB_v4', 'q1' => '192.0.2.9', 'geoip' => 'X', 'rdns' => 'X'];

		$this->assertSame(['FeedB_v4', '192.0.2.9', 'US', 'a.example'], $this->entry('pfB_G_v4', 'h2', 'g1', 2000));
		$this->assertSame(['attribute' => 1], $this->calls, 'only the attribution is redone');
		$rows = $this->rows();
		$this->assertCount(1, $rows, 'the row is updated in place');
		$this->assertSame(['FeedB_v4', '192.0.2.9', 'h2'], [$rows[0]['q0'], $rows[0]['q1'], $rows[0]['lists']]);

		$this->calls = [];
		$this->entry('pfB_G_v4', 'h2', 'g1', 3000);
		$this->assertSame([], $this->calls, 'the updated row answers the next event');
	}

	public function testAnotherAliasReAttributesTheHostsRow(): void
	{
		$this->entry('pfB_G_v4', 'h1', 'g1', 1000);
		$this->calls = [];
		$this->answers['q0'] = 'FeedC_v4';

		$this->assertSame('FeedC_v4', $this->entry('pfB_Other_v4', 'h1', 'g1', 2000)[0]);
		$this->assertSame(['attribute' => 1], $this->calls);
		$rows = $this->rows();
		$this->assertCount(1, $rows);
		$this->assertSame('pfB_Other_v4', $rows[0]['alias']);
	}

	public function testAMovedGeoipGenerationRedoesTheGeoip(): void
	{
		$this->entry('pfB_G_v4', 'h1', 'g1', 1000);
		$this->calls = [];
		$this->answers['geoip'] = 'CA';

		$this->assertSame('CA', $this->entry('pfB_G_v4', 'h1', 'g2', 2000)[2]);
		$this->assertSame(['geoip' => 1], $this->calls, 'only the GeoIP is redone');
	}

	public function testAnRdnsADayOldIsLookedUpAgain(): void
	{
		$this->entry('pfB_G_v4', 'h1', 'g1', 1000);
		$this->calls = [];
		$this->answers['rdns'] = 'b.example';

		$this->assertSame('a.example', $this->entry('pfB_G_v4', 'h1', 'g1', 1000 + PFB_IP_CACHE_RDNS_TTL - 1)[3], 'younger than a day: kept');
		$this->assertSame([], $this->calls);
		$this->assertSame('b.example', $this->entry('pfB_G_v4', 'h1', 'g1', 1000 + PFB_IP_CACHE_RDNS_TTL)[3], 'a day old: looked up again');
		$this->assertSame(['rdns' => 1], $this->calls);
	}

	public function testACacheOfTheOldSchemaIsRecreated(): void
	{
		$db = new SQLite3($GLOBALS['pfb']['ip_cache']);
		$db->exec('CREATE TABLE ipcache ( host TEXT, q0 TEXT, q1 TEXT, geoip TEXT, resolved_host TEXT );');
		$db->exec("INSERT INTO ipcache VALUES ('" . self::HOST . "', 'Stale_v4', 'stale', 'XX', 'stale.example');");
		$db->close();

		$this->assertSame(['FeedA_v4', '192.0.2.0/24', 'US', 'a.example'], $this->entry('pfB_G_v4', 'h1', 'g1', 1000));
		$rows = $this->rows();
		$this->assertCount(1, $rows, 'the old row is gone with the old table');
		$this->assertSame(['pfB_G_v4', 'h1', 'g1', 1000], [$rows[0]['alias'], $rows[0]['lists'], $rows[0]['geoip_gen'], $rows[0]['rdns_at']]);
	}
}
