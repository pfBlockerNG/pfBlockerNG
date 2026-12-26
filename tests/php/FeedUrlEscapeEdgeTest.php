<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * issue #4472, review round 1 -- the edges of the `&amp;` decode:
 *
 * Scenario M: a URL escaped more times than any fixed bound (40 layers) -> Core still gets the feed (its row is not dropped
 *             from the projection) and one upgrade repairs it fully, so a second finds nothing.
 * Scenario A: Core's settings API is sent a URL holding a literal `&amp;` -> it is refused (it would never read back as written),
 *             with a reason that names the entity and how to write it instead.
 * Scenario F: one Save posts an ASN row and an escaped non-ASN row -> each row is decoded by its OWN format.
 */
final class FeedUrlEscapeEdgeTest extends TestCase
{
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	private array $savedPost = [];
	private mixed $savedConfig;

	protected function setUp(): void
	{
		$this->savedPost = $_POST;
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_update_status'] = [];
	}

	protected function tearDown(): void
	{
		$_POST = $this->savedPost;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		} else {
			$GLOBALS['config'] = $this->savedConfig;
		}
		unset($GLOBALS['pfb_test_update_status']);
	}

	private static function layers(int $n): string
	{
		return 'https://h.example/l?a=1&' . str_repeat('amp;', $n) . 'b=2';
	}

	public function testAFortyLayerRowStillReachesCoreClean(): void
	{
		$feeds = pfb_core_feed_rows_native(['row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => self::layers(40), 'header' => 'Deep']]], 'dnsbl');

		$this->assertSame('https://h.example/l?a=1&b=2', $feeds[0]['url'] ?? NULL, 'the row projects, with every layer decoded: ' . json_encode($feeds));
	}

	public function testOneUpgradeRepairsAFortyLayerUrlFullyAndASecondFindsNothing(): void
	{
		config_set_path(self::DNSBL, [['aliasname' => 'Ads', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => self::layers(40), 'header' => 'Deep']]]]);

		pfb_run_migrations();
		$this->assertSame('https://h.example/l?a=1&b=2', config_get_path(self::DNSBL . '/0/row/0/url'));

		$GLOBALS['pfb_test_update_status'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		pfb_run_migrations();
		$this->assertSame([], array_values(array_filter($GLOBALS['pfb_test_update_status'], static fn(mixed $l): bool => is_string($l) && str_contains($l, '#4472'))));
		$this->assertNotContains('pfBlockerNG: repaired feed URLs an earlier release had HTML-escaped (issue #4472)', $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testCoreRefusesALiteralAmpEntityNamingIt(): void
	{
		$feed = ['header' => 'Lit', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://h.example/l?a=1&amp;b=2', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE];

		$faults = pfb_core_feed_faults($feed, 'ipv4', 'feeds[0]');

		$this->assertSame([['field' => 'feeds[0].url', 'message' => 'holds the HTML entity &amp;, which is read back as &: write & (or %26amp; if the server needs that text)']], $faults);
	}

	public function testCoreStillTakesAPlainUrlAndAnAsnWithAmpText(): void
	{
		$this->assertSame([], pfb_core_feed_faults(['header' => 'Ok', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'auto', 'url' => 'https://h.example/l?a=1&b=2', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE], 'ipv4', 'f'));
		$this->assertSame([], pfb_core_feed_faults(['header' => 'Asn', 'kind' => 'feed', 'code' => '', 'state' => 'enabled', 'format' => 'asn', 'url' => 'AS64500 a&amp;b', 'credentials' => '', 'credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => [], 'preScript' => '', 'postScript' => '', 'catalogFeed' => '', 'catalogSource' => FALSE, 'catalogScript' => FALSE], 'ipv4', 'f'));
	}

	public function testEachPostedRowIsDecodedByItsOwnFormat(): void
	{
		$ingest = pfb_test_page_region(self::PAGE,
			'// issue #1737: rowhelper header-N/url-N single-line columns sanitize at',
			'$pfb_schedule_context = get_defined_vars();');
		$persist = pfb_test_page_region(self::PAGE, '$rowhelper_exist = array();', '// Remove all undefined rowhelpers');

		$_POST = [
			'format-0' => 'asn', 'state-0' => 'Enabled', 'url-0' => 'AS64500 a&amp;b', 'header-0' => 'Asn',
			'format-1' => 'auto', 'state-1' => 'Enabled', 'url-1' => 'https://h.example/l?a=1&amp;amp;b=2', 'header-1' => 'Auto',
		];
		pfb_test_page_eval($ingest . "\n" . $persist, ['conf_type' => 'pfblockerngdnsbl', 'rowid' => 0]);

		$this->assertSame(htmlentities('AS64500 a&amp;b'), config_get_path(self::DNSBL . '/0/row/0/url'), 'row 0 (ASN) is not decoded, only escaped as ever');
		$this->assertSame('https://h.example/l?a=1&b=2', config_get_path(self::DNSBL . '/0/row/1/url'), 'row 1 (auto) is decoded');
	}
}
