<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4472 -- the bounded `&amp;` decode every read and write of a non-ASN feed URL goes through
 * (pfb_feed_url_unescape_layers()), and the upgrade repair built on it (pfb_feed_url_escape_repair_migrate()) on its own: what it
 * returns for the driver to write. The upgrade run end to end is FeedUrlEscapeRepairMigrationTest; the page and Core reads are
 * CategoryEditFeedUrlEntityTest.
 */
final class FeedUrlUnescapeTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	public function testEachPassDecodesOneLayerAndTheCountSaysHowMany(): void
	{
		$this->assertSame(['a&b', 3], pfb_feed_url_unescape_layers('a&amp;amp;amp;b', 'auto'));
		$this->assertSame(['a&b', 0], pfb_feed_url_unescape_layers('a&b', 'regex'));
	}

	public function testNoLayerIsLeftOverHoweverDeepTheEscaping(): void
	{
		// Given far more layers than any box has been seen with (7)
		$url = 'a&' . str_repeat('amp;', 200) . 'b';

		// Then every one is decoded in one call, and the count says so
		$this->assertSame(['a&b', 200], pfb_feed_url_unescape_layers($url, 'auto'));
	}

	public function testAnAsnSourceIsNeverDecodedWhateverTheCaseOfItsFormat(): void
	{
		$this->assertSame(['AS7018 AT&amp;amp;T', 0], pfb_feed_url_unescape_layers('AS7018 AT&amp;amp;T', 'asn'));
		$this->assertSame(['AS7018 AT&amp;amp;T', 0], pfb_feed_url_unescape_layers('AS7018 AT&amp;amp;T', 'ASN'));
		$this->assertSame('AS7018 AT&amp;T', pfb_feed_url_unescape('AS7018 AT&amp;T', 'asn'));
	}

	public function testTheRepairReturnsOnlyTheListsItChangedWithOnlyTheirUrlsChanged(): void
	{
		$escaped = ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://h.example/?a=1&amp;amp;b=2', 'header' => 'One', 'action' => 'Deny'];
		$sections = [
			self::V4    => [['aliasname' => 'Clean', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://h.example/?a=1&b=2', 'header' => 'C']]]],
			self::V6    => [],
			self::DNSBL => [['aliasname' => 'Ads', 'cron' => 'EveryDay', 'row' => [$escaped, ['format' => 'asn', 'url' => 'AS1 a&amp;b', 'header' => 'Two']]]],
		];
		$lines = [];

		$result = pfb_feed_url_escape_repair_migrate($sections, static function (string $line) use (&$lines): void {
			$lines[] = $line;
		});

		$expected = $sections[self::DNSBL];
		$expected[0]['row'][0]['url'] = 'https://h.example/?a=1&b=2';
		$this->assertSame([self::DNSBL => $expected], $result, 'only the DNSBL list changed, and in it only the escaped URL');
		$this->assertSame(["\npfBlockerNG: repaired the feed URL of [ DNSBL | Ads | One ]: removed 2 layers of HTML escaping (issue #4472)"], $lines);
	}

	public function testOneLayerIsLoggedInTheSingular(): void
	{
		$lines = [];
		pfb_feed_url_escape_repair_migrate([self::V4 => [['aliasname' => 'G', 'row' => [['format' => 'auto', 'url' => 'a&amp;b', 'header' => 'H']]]]],
			static function (string $line) use (&$lines): void {
				$lines[] = $line;
			});

		$this->assertSame(["\npfBlockerNG: repaired the feed URL of [ IPv4 | G | H ]: removed 1 layer of HTML escaping (issue #4472)"], $lines);
	}

	public function testNothingToRepairReturnsNullAndLogsNothing(): void
	{
		$lines = [];
		$log = static function (string $line) use (&$lines): void {
			$lines[] = $line;
		};

		$this->assertNull(pfb_feed_url_escape_repair_migrate([], $log), 'a fresh install');
		$this->assertNull(pfb_feed_url_escape_repair_migrate([self::V4 => 'junk', self::V6 => [['row' => 'junk'], 'junk'], self::DNSBL => [['row' => [['url' => ['x']], 'junk']]]], $log), 'malformed lists are left alone');
		$this->assertNull(pfb_feed_url_escape_repair_migrate([self::V4 => [['row' => [['format' => 'auto', 'url' => 'https://h.example/?q=&lt;x&#38;y']]]]], $log), 'only &amp; is a layer');
		$this->assertSame([], $lines);
	}

	public function testCoreStillTakesCredentialsWithAPlainAmpersand(): void
	{
		$feed = ['header' => 'Cred', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://h.example/l', 'credentials' => 'u:p&w&amp', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];

		$this->assertSame([], pfb_core_feed_faults($feed, 'ipv4', 'f'), 'only the whole entity &amp; is refused');
	}

	public function testAnEscapedStoredSourceProjectsItsCredentialsDecoded(): void
	{
		$this->assertSame(['https://h.example/l?a=1&b=2', 'u:p&w'], pfb_core_feed_url_read('https://u:p&amp;amp;w@h.example/l?a=1&amp;amp;b=2', 'auto'));
	}
}
