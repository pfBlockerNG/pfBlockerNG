<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5692 -- a feed of a list names its feed in the feeds catalog by ID (catalog_feed) and takes its source (catalog_source) and its
 * pre-process script (catalog_script) from there: the catalog's feeds by ID, one of them as a row, and what a row has now. An upgrade reads
 * the rows of earlier versions so (issue #6119).
 */
#[CoversFunction('pfb_catalog_feeds')]
#[CoversFunction('pfb_catalog_feed_row')]
#[CoversFunction('pfb_catalog_row_now')]
#[CoversFunction('pfb_credential_set_uses')]
final class FeedCatalogLinksTest extends TestCase
{
	private const FEEDS = 'installedpackages/pfblockerngfeedsv4/config';
	private const SCRIPT = 'ip_pre_pfB_Page.star';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_links_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		$plain = static fn(string $id, string $header, string $url, array $more = []): array => ['id' => $id, 'header' => $header, 'url' => $url] + $more;
		$group = static fn(array ...$feeds): array => ['description' => ['i18n' => 'd'], 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group(
				$plain('open', 'Open', 'https://open.example/new', ['past_urls' => ['https://open.example/old']]),
				$plain('moved', 'Moved', 'https://moved.example/new', ['script' => self::SCRIPT, 'past_urls' => ['https://moved.example/old']]),
				$plain('page', 'Page', 'https://page.example/', ['script' => self::SCRIPT]),
				$plain('keyed', 'Keyed', 'https://keyed.example/{token}', ['credential' => 'paid', 'headers' => ['X-B' => 'b'],
					'alternate' => [$plain('alt', 'Alt', 'https://alt.example/', ['past_urls' => ['https://alt.example/old']])]]),
				$plain('day', 'Day', 'https://twice.example/'), $plain('year', 'Year', 'https://twice.example/'),
				$plain('ask', 'Ask', 'https://ask.example/?k=_API_KEY_', ['status' => 'discontinued']))],
			'ipv6' => ['G6' => $group($plain('open6', 'Open', 'https://open.example/new'))],
			'dnsbl' => []], ['en' => ['d' => 'D']]));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> a stored feed */
	private static function row(string $url, array $more = []): array
	{
		return ['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => 'Mine'] + $more;
	}

	public function testTheCatalogsFeedsAreFoundByTheirIdAlternatesAndDiscontinuedOnesIncluded(): void
	{
		$this->assertSame(['open', 'moved', 'page', 'keyed', 'alt', 'day', 'year', 'ask'], array_keys(pfb_catalog_feeds('ipv4')));
		$this->assertSame('https://alt.example/', pfb_catalog_feeds('ipv4')['alt']['url']);
		$this->assertSame([], pfb_catalog_feeds('dnsbl'));
	}

	/** A catalog need not name its feeds: Core does not refuse one that does not. */
	public function testACatalogWithoutIdsLinksNothing(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['texts' => [], 'categories' => [],
			'catalog' => ['ipv4' => ['G' => ['feeds' => [['header' => 'A', 'url' => 'https://a.example/']]]]]]];
		try {
			$this->assertSame([], pfb_catalog_feeds('ipv4'));
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
	}

	/** A feed of the catalog has the catalog's address and script, and nothing of a script when it needs none. */
	public function testACatalogFeedGivesItsAddressAndItsScript(): void
	{
		$this->assertSame(['url' => 'https://page.example/', 'script_pre' => self::SCRIPT], pfb_catalog_feed_row(pfb_catalog_feeds('ipv4')['page']));
		$this->assertSame(['url' => 'https://open.example/new'], pfb_catalog_feed_row(pfb_catalog_feeds('ipv4')['open']));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> a stored row, and what an Update runs of it, which are Core's own rules */
	public static function rowsNow(): array
	{
		$old = 'https://old.example/';
		$on = ['catalog_source' => 'on'];
		return [
			'its source'                     => [self::row($old, ['catalog_feed' => 'open'] + $on), ['url' => 'https://open.example/new']],
			'a source of its own'            => [self::row($old, ['catalog_feed' => 'open']), []],
			'the source as a whole'          => [self::row('https://me:pw@old.example/', ['catalog_feed' => 'keyed'] + $on),
				['url' => 'https://keyed.example/{token}', 'credential' => 'paid', 'headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]]],
			'a set it no longer uses'        => [self::row($old, ['credential' => 'paid', 'basic_user' => 'u', 'catalog_feed' => 'open'] + $on),
				['url' => 'https://open.example/new', 'credential' => NULL, 'basic_user' => NULL]],
			'its script'                     => [self::row($old, ['script_pre' => 'ip_pre_a.star', 'catalog_feed' => 'page', 'catalog_script' => 'on']), ['script_pre' => self::SCRIPT]],
			'a feed without a script'        => [self::row($old, ['script_pre' => 'ip_pre_a.star', 'catalog_feed' => 'open', 'catalog_script' => 'on']), ['script_pre' => NULL]],
			'an ID the catalog lacks'        => [self::row($old, ['script_pre' => 'ip_pre_a.star', 'catalog_feed' => 'gone', 'catalog_script' => 'on'] + $on), []],
			'a format that is no download'   => [['format' => 'asn'] + self::row('AS1', ['catalog_feed' => 'open'] + $on), []],
			'a source the user fills in'     => [self::row($old, ['catalog_feed' => 'ask'] + $on), []],
			'not linked'                     => [self::row($old, $on), []],
		];
	}

	/** @param array<string, mixed> $changes the cells that differ, NULL for one that is gone */
	#[DataProvider('rowsNow')]
	public function testARowHasWhatTheCatalogSaysNow(array $row, array $changes): void
	{
		$want = array_filter($changes + $row, static fn(mixed $v): bool => $v !== NULL);
		$this->assertEquals($want, pfb_catalog_row_now($row, pfb_catalog_feeds('ipv4')));
	}

	/** A set that a feed uses only through the catalog is in use, so the Credentials page does not delete it. */
	public function testASetThatTheCatalogGivesAFeedIsInUse(): void
	{
		config_set_path(self::FEEDS, [['id' => 'keyed', 'name' => 'Mine', 'url' => 'https://old.example/'], ['id' => 'x', 'catalog_feed' => 'keyed', 'name' => 'Variant', 'url' => 'https://o.example/']]);
		$this->assertSame(['paid' => ['IPv4: Mine']], pfb_credential_set_uses(), 'a variant has a source of its own');
	}

	/** The set of a feed's own source is in use beside the catalog's: Core takes it where its catalog lacks the feed. */
	public function testTheStoredSetOfACatalogFeedIsInUseToo(): void
	{
		config_set_path(self::FEEDS, [['id' => 'keyed', 'name' => 'A', 'credential' => 'former'], ['id' => 'alt', 'name' => 'B', 'credential' => 'paid']]);
		$this->assertSame(['former' => ['IPv4: A'], 'paid' => ['IPv4: A', 'IPv4: B']], pfb_credential_set_uses());
	}
}
