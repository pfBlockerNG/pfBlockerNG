<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4450: Core's GeoIP moved from the shared /usr/local/share/GeoIP to /usr/local/share/pfb_core/geoip, and Core moves its
 * files there on start. 4.0's feed page told admins to add a country list as a local feed by its path in the old share
 * (/usr/local/share/GeoIP/cc/US_v4.txt), so the upgrade points each such feed at the same file in Core's share. A feed of a file
 * that is not Core's, which stays in the old share, keeps its path.
 */
final class GeoIPShareFeedMigrateTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	public function testAFeedOfCoresGeoIPFollowsItIntoCoresShare(): void
	{
		$sections = [
			self::V4 => [['aliasname' => 'Countries', 'row' => [
				['format' => 'auto', 'url' => '/usr/local/share/GeoIP/cc/US_v4.txt', 'header' => 'US'],
				['format' => 'auto', 'url' => 'file:///usr/local/share/GeoIP/cc/Europe_v4.txt', 'header' => 'EU'],
				['format' => 'auto', 'url' => '/usr/local/share/GeoIP/custom.txt', 'header' => 'Mine'],
				['format' => 'auto', 'url' => 'https://h.example/usr/local/share/GeoIP/cc/US_v4.txt', 'header' => 'Remote'],
				['format' => 'auto', 'url' => 'file://localhost/usr/local/share/GeoIP/cc/Asia_v4.txt', 'header' => 'Asia'],
			]]],
			self::V6 => [['aliasname' => 'Countries6', 'row' => [
				['format' => 'auto', 'url' => '/usr/local/share/GeoIP/cc/US_v6.txt', 'header' => 'US6'],
			]]],
			self::DNSBL => [['aliasname' => 'Lists', 'row' => [
				['format' => 'auto', 'url' => 'https://h.example/list.txt', 'header' => 'Remote'],
			]]],
		];
		$lines = [];

		$result = pfb_geoip_share_feed_migrate($sections, static function (string $line) use (&$lines): void {
			$lines[] = $line;
		});

		$this->assertIsArray($result);
		$v4 = $result[self::V4][0]['row'];
		$this->assertSame('/usr/local/share/pfb_core/geoip/cc/US_v4.txt', $v4[0]['url']);
		$this->assertSame('file:///usr/local/share/pfb_core/geoip/cc/Europe_v4.txt', $v4[1]['url']);
		$this->assertSame('/usr/local/share/GeoIP/custom.txt', $v4[2]['url'], "a file that is not Core's stays in the old share");
		$this->assertSame('https://h.example/usr/local/share/GeoIP/cc/US_v4.txt', $v4[3]['url'], 'a remote URL is no local path');
		$this->assertSame('file://localhost/usr/local/share/pfb_core/geoip/cc/Asia_v4.txt', $v4[4]['url'], 'Core reads a localhost file URL too');
		$this->assertSame('/usr/local/share/pfb_core/geoip/cc/US_v6.txt', $result[self::V6][0]['row'][0]['url']);
		$this->assertArrayNotHasKey(self::DNSBL, $result, 'an unchanged list is not written');
		$this->assertCount(4, $lines, 'each moved feed is reported');
		$this->assertStringContainsString('Countries', $lines[0]);
	}

	public function testNothingToMoveWritesNothing(): void
	{
		$log = static function (string $line): void {
		};
		$this->assertNull(pfb_geoip_share_feed_migrate([], $log), 'a fresh install');
		$this->assertNull(pfb_geoip_share_feed_migrate([self::V4 => [['row' => [['url' => '/usr/local/share/pfb_core/geoip/cc/US_v4.txt']]]]], $log),
			'a second run');
	}

	public function testTheUpgradeRunsIt(): void
	{
		$ids = array_column(pfb_migration_registry(), 'apply', 'id');
		$this->assertSame('pfb_geoip_share_feed_migrate', $ids['issue4450-geoip-share-feeds'] ?? NULL);
	}
}
