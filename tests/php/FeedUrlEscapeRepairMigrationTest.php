<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4472 -- the package upgrade repairs feed URLs that upstream 3.1.0_14 escaped on every save (`&amp;amp;...;`): 3.1.0_15
 * stopped the growth, but the layers already stored stayed, and the feed server never got the query the URL was meant to send.
 * The upgrade's migration pass (pfb_run_migrations(), the one pfblockerng_install.inc runs) decodes the `&amp;` layers of every
 * non-ASN feed URL in the IPv4, IPv6 and DNSBL groups, writes only the URLs it changed, says which feed it repaired (never the
 * URL itself: a feed URL can hold an API key), and changes nothing the second time it runs.
 *
 * Scenario: an upgraded box holding escaped, clean, ASN and entity-holding feed URLs
 *   Given the IPv4, IPv6 and DNSBL groups as 3.1.0_14 left them
 *   When the upgrade's migrations run
 *   Then each escaped non-ASN URL is the URL a feed server must get, every other URL is byte-identical,
 *    each repair is logged once by list, group and header, and config.xml is written for it once
 *   And when the migrations run again, nothing more is repaired, logged or written
 */
final class FeedUrlEscapeRepairMigrationTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';
	private const MESSAGE = 'pfBlockerNG: repaired feed URLs an earlier release had HTML-escaped (issue #4472)';

	private const YOYO_STORED = 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&amp;amp;amp;amp;amp;amp;amp;mimetype=plaintext';
	private const YOYO = 'https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&mimetype=plaintext';
	private const SECRET = 'https://h.example/feed?key=s3cr3tKEY&amp;amp;format=txt';

	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_update_status'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];

		config_set_path(self::V4, [
			['aliasname' => 'Ads_v4', 'action' => 'Deny_Inbound', 'row' => [
				['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://h.example/l?a=1&amp;amp;amp;amp;amp;amp;b=2', 'header' => 'MPatrol'],
				['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://h.example/clean.txt?a=1&b=2', 'header' => 'Clean_v4'],
				['format' => 'asn', 'state' => 'Enabled', 'url' => 'AS7018 AT&amp;T', 'header' => 'Asn_v4'],
				['format' => 'auto', 'state' => 'Disabled', 'url' => self::SECRET, 'header' => 'Keyed'],
			]],
		]);
		config_set_path(self::V6, [
			['aliasname' => 'Ads_v6', 'action' => 'Deny_Inbound', 'row' => [
				['format' => 'regex', 'state' => 'Enabled', 'url' => 'https://h.example/v6?a=1&amp;amp;b=2', 'header' => 'Pulsedive'],
				['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://h.example/v6?q=&lt;x&#38;y&ampz', 'header' => 'Entities'],
			]],
		]);
		config_set_path(self::DNSBL, [
			['aliasname' => 'Ads', 'action' => 'unbound', 'row' => [
				['format' => 'auto', 'state' => 'Enabled', 'url' => self::YOYO_STORED, 'header' => 'Yoyo', 'action' => 'Deny'],
			]],
		]);
	}

	protected function tearDown(): void
	{
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		} else {
			$GLOBALS['config'] = $this->savedConfig;
		}
		unset($GLOBALS['pfb_test_update_status']);
	}

	private function url(string $section, int $row): string
	{
		return (string) config_get_path("{$section}/0/row/{$row}/url");
	}

	/** @return list<string> the installer lines that name the issue's repair */
	private function repairLines(): array
	{
		return array_values(array_filter($GLOBALS['pfb_test_update_status'] ?? [], static fn(mixed $line): bool => is_string($line) && str_contains($line, '#4472')));
	}

	public function testTheUpgradeRepairsEscapedFeedUrlsAndKeepsEveryOtherUrl(): void
	{
		// Given (before): the escaped URLs as stored
		$this->assertSame(self::YOYO_STORED, $this->url(self::DNSBL, 0));

		pfb_run_migrations();

		// Then the escaped non-ASN URLs are clean, in each of the three lists
		$this->assertSame('https://h.example/l?a=1&b=2', $this->url(self::V4, 0), 'IPv4');
		$this->assertSame('https://h.example/feed?key=s3cr3tKEY&format=txt', $this->url(self::V4, 3), 'IPv4, a Disabled row too');
		$this->assertSame('https://h.example/v6?a=1&b=2', $this->url(self::V6, 0), 'IPv6');
		$this->assertSame(self::YOYO, $this->url(self::DNSBL, 0), 'DNSBL');
		// And every other URL is byte-identical: a clean URL, an ASN source (stored escaped on purpose), entities that are text
		$this->assertSame('https://h.example/clean.txt?a=1&b=2', $this->url(self::V4, 1));
		$this->assertSame('AS7018 AT&amp;T', $this->url(self::V4, 2));
		$this->assertSame('https://h.example/v6?q=&lt;x&#38;y&ampz', $this->url(self::V6, 1));
		// And config.xml is written for the repair once
		$this->assertSame(1, count(array_keys($GLOBALS['pfb_test_write_config_calls'], self::MESSAGE, TRUE)), 'write_config() calls: ' . json_encode($GLOBALS['pfb_test_write_config_calls']));
	}

	public function testEachRepairIsLoggedByListGroupAndHeaderWithoutTheUrl(): void
	{
		pfb_run_migrations();

		$lines = $this->repairLines();
		$this->assertCount(4, $lines, 'one line per repaired feed: ' . json_encode($lines));
		foreach ([['IPv4', 'Ads_v4', 'MPatrol', 6], ['IPv4', 'Ads_v4', 'Keyed', 2], ['IPv6', 'Ads_v6', 'Pulsedive', 2], ['DNSBL', 'Ads', 'Yoyo', 7]] as [$list, $group, $header, $layers]) {
			$hits = array_filter($lines, static fn(string $line): bool => str_contains($line, "[ {$list} | {$group} | {$header} ]") && str_contains($line, "removed {$layers} layers of HTML escaping"));
			$this->assertCount(1, $hits, "{$list} {$group} {$header}: {$layers} layers, in " . json_encode($lines));
		}
		$this->assertStringNotContainsString('s3cr3tKEY', implode("\n", $lines), 'a feed URL can hold an API key: the log names the feed, never its URL');
		$this->assertStringNotContainsString('h.example', implode("\n", $lines));
	}

	public function testASecondUpgradeRepairsLogsAndWritesNothing(): void
	{
		pfb_run_migrations();
		$after = [config_get_path(self::V4), config_get_path(self::V6), config_get_path(self::DNSBL)];
		$this->assertNotSame([], $this->repairLines(), 'the first run repaired');
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_update_status'] = [];

		pfb_run_migrations();

		$this->assertSame($after, [config_get_path(self::V4), config_get_path(self::V6), config_get_path(self::DNSBL)]);
		$this->assertSame([], $this->repairLines());
		$this->assertNotContains(self::MESSAGE, $GLOBALS['pfb_test_write_config_calls']);
	}
}
