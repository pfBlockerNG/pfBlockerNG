<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/FeedsPredefinedTypeLoader.php';

/**
 * Issues #5692 and #6119 -- a stored feed has an ID of its own (id), names its feed in the feeds catalog by that one's ID (catalog_feed) and
 * takes its source (catalog_source) and its pre-process script (catalog_script) from there: what adding a feed stores, what a row has now,
 * what the Groups page's save makes of the row it posts, how an upgrade finds the catalog feed of a row without an ID, and what the Groups
 * editor, the Feeds page and the setup wizard do with it.
 */
#[CoversFunction('pfb_catalog_feeds')]
#[CoversFunction('pfb_catalog_feed_row')]
#[CoversFunction('pfb_catalog_row_now')]
#[CoversFunction('pfb_catalog_feed_post')]
#[CoversFunction('pfb_catalog_feed_chosen')]
#[CoversFunction('pfb_feed_id_new')]
#[CoversFunction('pfb_feed_row_identify')]
#[CoversFunction('pfb_feed_ids_migrate')]
#[CoversFunction('pfb_feed_alternates_migrate')]
#[CoversFunction('pfb_credential_set_uses')]
final class FeedCatalogLinksTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';
	private const OWN = '0b9c5e6e-7d3f-4c55-9d0e-6a1f2b3c4d5e';
	private const SCRIPT = 'ip_pre_pfB_Page.star';
	private const EDITOR = 'src/usr/local/www/pfblockerng/pfblockerng_category_edit.php';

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
		$group = static fn(array ...$feeds): array => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group(
				$plain('open', 'Open', 'https://open.example/new', ['past_urls' => ['https://open.example/old'], 'legacy_id' => 'former_open']),
				$plain('moved', 'Moved', 'https://moved.example/new', ['script' => self::SCRIPT, 'past_urls' => ['https://moved.example/old']]),
				$plain('page', 'Page', 'https://page.example/', ['script' => self::SCRIPT]),
				$plain('keyed', 'Keyed', 'https://keyed.example/{token}', ['credential' => 'paid', 'headers' => ['X-B' => 'b'], 'legacy_id' => 'former_keyed',
					'alternate' => [$plain('alt', 'Alt', 'https://alt.example/', ['past_urls' => ['https://alt.example/old'], 'legacy_id' => 'former_alt'])]]),
				$plain('day', 'Renamed Day', 'https://twice.example/', ['legacy_id' => 'day']), $plain('year', 'Renamed Year', 'https://twice.example/', ['legacy_id' => 'year']),
				$plain('ask', 'Ask', 'https://ask.example/?k=_API_KEY_', ['status' => 'discontinued']), $plain('heir', 'Heir', 'https://alt.example/old'))],
			'ipv6' => ['G6' => $group($plain('open6', 'Open', 'https://open.example/new', ['legacy_id' => 'former_open']))],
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
		$this->assertSame(['open', 'moved', 'page', 'keyed', 'alt', 'day', 'year', 'ask', 'heir'], array_keys(pfb_catalog_feeds('ipv4')));
		$this->assertSame('https://alt.example/', pfb_catalog_feeds('ipv4')['alt']['url']);
		$this->assertSame([], pfb_catalog_feeds('dnsbl'));
	}

	/** A catalog need not name its feeds: Core does not refuse one that does not. */
	public function testACatalogWithoutIdsLinksNothing(): void
	{
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['texts' => [],
			'catalog' => ['ipv4' => ['G' => ['feeds' => [['header' => 'A', 'url' => 'https://a.example/']]]]]]];
		try {
			$this->assertSame([], pfb_catalog_feeds('ipv4'));
			$this->assertSame(['id'], array_keys(array_diff_key(pfb_feed_row_identify(self::row('https://a.example/'), []), self::row(''))));
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
	}

	/** Adding a feed links it, script included when it has none now; a catalog without IDs links nothing. */
	public function testAnAddedFeedIsLinked(): void
	{
		$this->assertSame(['state' => 'Disabled', 'url' => 'https://page.example/', 'header' => 'Page', 'script_pre' => self::SCRIPT,
			'catalog_feed' => 'page', 'catalog_source' => 'on', 'catalog_script' => 'on'], pfb_catalog_feed_row(pfb_catalog_feeds('ipv4')['page']));
		$this->assertArrayNotHasKey('catalog_source', pfb_catalog_feed_row(pfb_catalog_feeds('ipv4')['ask']), 'the user fills in the address');
		$this->assertSame(['state' => 'Disabled', 'url' => 'https://open.example/new', 'header' => 'Open',
			'catalog_feed' => 'open', 'catalog_source' => 'on', 'catalog_script' => 'on'], pfb_catalog_feed_row(pfb_catalog_feeds('ipv4')['open']));
		$this->assertSame(['state' => 'Disabled', 'url' => 'https://a.example/', 'header' => 'A'], pfb_catalog_feed_row(['url' => 'https://a.example/', 'header' => 'A']));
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

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> the posted columns of row 3, the ones the save then has */
	public static function posts(): array
	{
		$own = ['format-3' => 'auto', 'url-3' => 'https://mine.example/', 'credential-3' => 'mine', 'auth-3' => 'basic', 'basic_user-3' => 'u', 'basic_password-3' => 'p',
			'bearer-3' => '', 'headers-3' => ''];
		$linked = static fn(string $id, string $source, string $script): array => ['catalog_feed-3' => $id, 'catalog_source-3' => $source, 'catalog_script-3' => $script];
		$keyed = ['url-3' => 'https://keyed.example/{token}', 'credential-3' => 'paid', 'auth-3' => 'none', 'basic_user-3' => '', 'basic_password-3' => '', 'bearer-3' => '', 'headers-3' => 'X-B: b'];
		return [
			"the catalog's source, whatever the form had" => [['catalog_source-3' => 'keyed', 'script_pre-3' => ''] + $own, $keyed + ['script_pre-3' => ''] + $linked('keyed', 'on', '')],
			'its own source keeps the ID'                 => [['catalog_source-3' => 'own:keyed'] + $own, $linked('keyed', '', '')],
			"the catalog's script"                        => [['catalog_source-3' => 'own:page', 'script_pre-3' => 'catalog:ip_pre_pfB_Old.star'] + $own, ['script_pre-3' => self::SCRIPT] + $linked('page', '', 'on')],
			'the script of an ID the catalog lacks'       => [['catalog_source-3' => 'gone', 'script_pre-3' => 'catalog:ip_pre_pfB_Old.star'] + $own, ['script_pre-3' => 'ip_pre_pfB_Old.star'] + $linked('gone', 'on', 'on')],
			'another format ends the source'              => [['catalog_source-3' => 'keyed', 'format-3' => 'asn', 'url-3' => 'AS1'] + $own, $linked('keyed', '', '')],
			'a source the user fills in'                  => [['catalog_source-3' => 'ask'] + $own, $linked('ask', '', '')],
			'a feed that is not of the catalog'           => [$own, $linked('', '', '')],
			"the catalog's script without a catalog feed" => [['script_pre-3' => 'catalog:ip_pre_pfB_Old.star'] + $own, ['script_pre-3' => 'ip_pre_pfB_Old.star'] + $linked('', '', '')],
			'another format, of an ID the catalog lacks'  => [['catalog_source-3' => 'gone', 'format-3' => 'asn', 'url-3' => 'AS1'] + $own, $linked('gone', '', '')],
			'no address'                                  => [['catalog_feed-3' => 'junk', 'catalog_source-3' => 'x y', 'catalog_script-3' => 'yes', 'state-3' => 'Disabled'], $linked('', '', '')],
			'no ID'                                       => [['catalog_source-3' => 'No ID'] + $own, $linked('', '', '')],
			'a list'                                      => [['catalog_source-3' => ['x']] + $own, $linked('', '', '')],
			'its ID'                                      => [['id-3' => self::OWN] + $own, ['id-3' => self::OWN] + $linked('', '', '')],
			'cells the form does not have'                => [['catalog_feed-3' => 'open', 'catalog_script-3' => 'on'] + $own, $linked('', '', '')],
		];
	}

	#[DataProvider('posts')]
	public function testAPostedRowIsStoredWithItsChoices(array $post, array $changes): void
	{
		$got = pfb_catalog_feed_post($post + ['other' => 'x'], pfb_catalog_feeds('ipv4'));
		$this->assertMatchesRegularExpression(self::UUID, $got['id-3']);
		$this->assertEquals($changes + $post + ['other' => 'x', 'id-3' => $got['id-3']], $got);
	}

	/** A row keeps its ID; the copy that Add makes of it, a row without one and one with anything else each get a new one. */
	public function testEachPostedRowHasAnIdOfItsOwn(): void
	{
		$post = ['id' => '7', 'url-0' => 'a', 'id-0' => self::OWN, 'url-1' => 'b', 'id-1' => self::OWN, 'url-2' => 'c', 'url-3' => 'd', 'id-3' => 'a/b', 'url-4' => 'e', 'id-4' => ['x'], 'url-5' => 'f', 'id-5' => strtoupper(self::OWN)];
		$got = pfb_catalog_feed_post($post, []);

		$this->assertSame([self::OWN, '7'], [$got['id-0'], $got['id']]);
		$ids = array_map(static fn(int $n): string => $got["id-{$n}"], range(0, 5));
		$this->assertCount(6, array_unique($ids));
		$this->assertSame($ids, preg_grep(self::UUID, $ids));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, string>}> a stored feed, and the cells an upgrade adds beside its ID */
	public static function upgrades(): array
	{
		$link = static fn(string $id, string $script): array => ['catalog_feed' => $id, 'catalog_source' => 'on'] + ($script === '' ? [] : ['catalog_script' => $script]);
		$variant = static fn(string $id): array => ['catalog_feed' => $id];
		$headers = ['headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]];
		return [
			'the same source'                    => [self::row('https://open.example/new'), $link('open', 'on')],
			'a disabled one'                     => [['state' => 'Disabled'] + self::row('https://open.example/new'), $link('open', 'on')],
			'an alternate'                       => [self::row('https://alt.example/'), $link('alt', 'on')],
			'the same source and script'         => [self::row('https://page.example/', ['script_pre' => self::SCRIPT]), $link('page', 'on')],
			'another script'                     => [self::row('https://page.example/', ['script_pre' => 'ip_pre_a.star']), $link('page', '')],
			'no script where the catalog has one' => [self::row('https://page.example/', ['script_pre' => '']), $link('page', '')],
			'a script where the catalog has none' => [self::row('https://open.example/new', ['script_pre' => 'ip_pre_a.star']), $link('open', '')],
			'the same set'                       => [self::row('https://keyed.example/{token}', ['credential' => 'paid', 'basic_user' => ''] + $headers), $link('keyed', 'on')],
			'another set'                        => [self::row('https://keyed.example/{token}', ['credential' => 'mine'] + $headers), $variant('keyed')],
			'other headers'                      => [self::row('https://keyed.example/{token}', ['credential' => 'paid']), $variant('keyed')],
			'two feeds with that address, by name' => [['header' => 'Year'] + self::row('https://twice.example/'), $link('year', 'on')],
			'two feeds with that address, by the name of today' => [['header' => 'renamed year'] + self::row('https://twice.example/'), $link('year', 'on')],
			'two feeds with that address, another name' => [self::row('https://twice.example/'), $link('day', 'on')],
			'a former address'                   => [self::row('https://open.example/old'), $variant('open')],
			'an address that another feed had'   => [self::row('https://alt.example/old'), $link('heir', 'on')],
			'http instead of https'              => [self::row('http://open.example/new'), $variant('open')],
			'http, and a former address'         => [self::row('http://alt.example/old'), $variant('alt')],
			'a login in the source'              => [self::row('https://me:pw@open.example/new'), $variant('open')],
			'a key in the source'                => [self::row('https://keyed.example/s3cret'), $variant('keyed')],
			'an address the user filled in'      => [self::row('https://ask.example/?k=s3cret'), $variant('ask')],
			'an address the user fills in'       => [self::row('https://ask.example/?k=_API_KEY_'), $variant('ask')],
			'another format'                     => [['format' => 'rsync'] + self::row('https://open.example/new'), $variant('open')],
			'the former ID as its name'          => [['header' => 'Former_Open'] + self::row('https://mirror.example/'), $variant('open')],
			'the address goes before the name'   => [['header' => 'Former_Open'] + self::row('https://page.example/', ['script_pre' => self::SCRIPT]), $link('page', 'on')],
			'a former address goes before the name' => [['header' => 'Former_Open'] + self::row('https://moved.example/old'), $variant('moved')],
			'the name of today says nothing'     => [['header' => 'Open'] + self::row('https://mirror.example/'), []],
			'a feed of the user'                 => [self::row('https://mirror.example/'), []],
			'a feed without address and name'    => [['header' => '', 'url' => '', 'format' => 'auto', 'state' => 'Disabled'], []],
			'an ID that is no UUID'              => [self::row('https://open.example/new', ['id' => 'x']), $link('open', 'on')],
			'its place in the catalog'           => [self::row('https://mirror.example/', ['catalog_feed' => 'day', 'catalog_script' => 'on']), $variant('day') + ['catalog_script' => 'on']],
			'cells that are no text'             => [['header' => ['x'], 'url' => ['y'], 'id' => ['z']], []],
		];
	}

	/** @param array<string, string> $cells */
	#[DataProvider('upgrades')]
	public function testTheUpgradeGivesARowItsIdAndItsPlaceInTheCatalog(array $row, array $cells): void
	{
		$sections = [self::V4 => ['', ['aliasname' => 'None', 'row' => ''], ['aliasname' => 'G', 'row' => ['', $row]]], self::V6 => ''];
		$got = pfb_feed_ids_migrate($sections);

		$this->assertSame([self::V4], array_keys($got), 'only the section that changed');
		$now = $got[self::V4][2]['row'][1];
		$this->assertMatchesRegularExpression(self::UUID, $now['id']);
		$catalog = ['catalog_feed' => '', 'catalog_source' => '', 'catalog_script' => ''];
		$this->assertEquals(['id' => $now['id']] + array_diff_key($row, $catalog) + $cells, $now);
		if (($cells['catalog_source'] ?? '') === 'on') {
			$this->assertEquals(array_diff_key($row, $catalog + ['id' => '']), array_diff_key(pfb_catalog_row_now($now, pfb_catalog_feeds('ipv4')) + $row, $catalog + ['id' => '']), 'it runs what it ran');
		}
		$this->assertNull(pfb_feed_ids_migrate($got), 'a second run changes nothing');
	}

	/** A row with an ID was looked at before: the user's own source stays, whatever the address. */
	public function testARowWithAnIdStaysAsItIs(): void
	{
		$row = self::row('https://open.example/new', ['id' => self::OWN]);
		$this->assertSame($row, pfb_feed_row_identify($row, pfb_catalog_feeds('ipv4')));
	}

	/** A type has its own IDs. */
	public function testAnIpv6FeedIsLinkedToTheIpv6Catalog(): void
	{
		$got = pfb_feed_ids_migrate([self::V4 => [], self::V6 => [['row' => [self::row('https://open.example/new'), ['header' => 'Former_Keyed'] + self::row('https://x.example/')]]]]);
		$this->assertSame(['open6', NULL], array_map(static fn(array $row): ?string => $row['catalog_feed'] ?? NULL, $got[self::V6][0]['row']));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: ?array<string, mixed>}> the stored section, and what the upgrade makes of it (NULL: nothing) */
	public static function choices(): array
	{
		return [
			'an alternate'                   => [['feed_g' => 'Mine', 'feed_alt_former_keyed' => 'alt_Former_Alt'], ['feed_g' => 'Mine', 'feed_alt_keyed' => 'alt']],
			'the feed itself'                => [['feed_g' => 'Mine', 'feed_alt_former_keyed' => 'alt_Former_Keyed'], ['feed_g' => 'Mine']],
			'an alternate that is gone'      => [['feed_alt_former_keyed' => 'alt_Gone'], []],
			'a value that is no text'        => [['feed_alt_former_keyed' => ['x']], []],
			'a feed that the catalog lacks'  => [['feed_alt_other' => 'alt_Other'], NULL],
			'a choice by ID'                 => [['feed_alt_keyed' => 'alt'], NULL],
			'a former choice beside a newer one' => [['feed_alt_former_keyed' => 'alt_Former_Alt', 'feed_alt_keyed' => 'keyed'], ['feed_alt_keyed' => 'keyed']],
			'none'                           => [['feed_g' => 'Mine'], NULL],
		];
	}

	#[DataProvider('choices')]
	public function testTheUpgradeStoresTheChosenAlternatesById(array $stored, ?array $want): void
	{
		$this->assertEquals($want, pfb_feed_alternates_migrate($stored));
		$this->assertNull(pfb_feed_alternates_migrate($want ?? $stored), 'a second run changes nothing');
	}

	/** By ID; by the former names too, which a restored backup or a sync from an older version brings. */
	#[TestWith([['feed_alt_keyed' => 'alt'], 'alt'])]
	#[TestWith([['feed_alt_keyed' => 'keyed'], 'keyed'])]
	#[TestWith([['feed_alt_keyed' => 'gone'], 'keyed'])]
	#[TestWith([['feed_alt_keyed' => ''], 'keyed'])]
	#[TestWith([['feed_alt_open' => 'alt'], 'keyed'])]
	#[TestWith([['feed_alt_former_keyed' => 'alt_Former_Alt'], 'alt'])]
	#[TestWith([['feed_alt_former_keyed' => 'alt_Former_Alt', 'feed_alt_keyed' => 'keyed'], 'keyed'])]
	#[TestWith([['feed_alt_former_keyed' => ['x']], 'keyed'])]
	#[TestWith([[], 'keyed'])]
	public function testTheChosenAlternateStandsForItsFeed(array $choices, string $id): void
	{
		$this->assertSame($id, pfb_catalog_feed_chosen(pfb_catalog_feeds('ipv4')['keyed'], $choices)['id']);
	}

	/** A set that a feed uses only through the catalog is in use, so the Credentials page does not delete it. */
	public function testASetThatTheCatalogGivesAFeedIsInUse(): void
	{
		config_set_path(self::V4, [['aliasname' => 'G', 'row' => [self::row('https://old.example/', ['catalog_feed' => 'keyed', 'catalog_source' => 'on']), self::row('https://o.example/')]]]);
		$this->assertSame(['paid' => ['IPv4: G / Mine']], pfb_credential_set_uses());
	}

	/** The set of a feed's own source is in use beside the catalog's: Core takes it where its catalog lacks the feed. */
	public function testTheStoredSetOfACatalogFeedIsInUseToo(): void
	{
		$row = static fn(string $set): array => self::row('https://old.example/', ['catalog_feed' => 'keyed', 'catalog_source' => 'on', 'credential' => $set]);
		config_set_path(self::V4, [['aliasname' => 'G', 'row' => [$row('former'), $row('paid')]]]);
		$this->assertSame(['former' => ['IPv4: G / Mine'], 'paid' => ['IPv4: G / Mine', 'IPv4: G / Mine']], pfb_credential_set_uses());
	}

	/** The rows as the editor shows them. */
	private static function rendered(array $page): array
	{
		return pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '// Add empty row placeholder if no rows defined', '// issue #1496: $input_errors is now unconditionally an array -- isset()'),
			$page + ['pfb_catalog_feeds' => pfb_catalog_feeds('ipv4')])['rowdata'][0]['row'];
	}

	/** A feed that the catalog moved after the last save shows its present address and script. */
	public function testTheEditorShowsWhatTheCatalogSaysNow(): void
	{
		$stored = self::row('https://moved.example/old', ['id' => self::OWN, 'script_pre' => 'ip_pre_pfB_Old.star', 'catalog_feed' => 'moved', 'catalog_source' => 'on', 'catalog_script' => 'on']);
		$this->assertEquals([['url' => 'https://moved.example/new', 'script_pre' => self::SCRIPT] + $stored], self::rendered(['rowid' => 0, 'rowdata' => [['row' => [$stored]]]]));
	}

	/** A row that a sync from an earlier version stored since the upgrade opens with its IDs, so that Save stores them. */
	public function testTheEditorFindsTheCatalogFeedOfARowWithoutAnId(): void
	{
		$rows = self::rendered(['rowid' => 0, 'rowdata' => [['row' => [['header' => 'B', 'state' => 'Enabled', 'url' => 'https://open.example/old'], ['header' => 'A', 'state' => 'Enabled', 'url' => 'https://x.example/']]]]]);
		$this->assertSame(['open', NULL], array_map(static fn(array $row): ?string => $row['catalog_feed'] ?? NULL, $rows));
		$this->assertCount(2, array_unique(preg_grep(self::UUID, array_column($rows, 'id'))));
	}

	/** @return array<string, array{0: string, 1: string, 2: ?string, 3: list<string>}> the action, the ID or group it names, the feed added, or the group's */
	public static function additions(): array
	{
		return [
			'a feed'                                => ['add', 'open', ['open']],
			'a feed with an alternate chosen'       => ['add', 'keyed', ['keyed']],
			'an alternate'                          => ['add', 'alt', ['alt']],
			'a group has the alternate chosen'      => ['addgroup', 'G', ['open', 'moved', 'page', 'alt', 'day', 'year', 'heir']],
			'the name of a feed names none'         => ['add', 'Open', []],
		];
	}

	/** @param list<string> $want */
	#[DataProvider('additions')]
	public function testTheEditorAddsFeedsByTheirId(string $action, string $atype, array $want): void
	{
		config_set_path('installedpackages/pfblockerngglobal', ['feed_alt_keyed' => 'alt']);
		$page = pfb_test_page_eval(pfb_test_page_region(self::EDITOR, "if ((\$action == 'add' || \$action == 'addgroup') && !empty(\$atype)", '// Catalog links prepopulate $rowdata'),
			['action' => $action, 'conf_type' => 'pfblockernglistsv4', 'gtype' => 'ipv4', 'rowid' => 0, 'atype' => pfb_filter($atype, PFB_FILTER_ATYPE), 'input_errors' => []]);
		$rows = array_values($page['rowdata'])[0]['row'];
		$this->assertSame($want, array_values(array_filter(array_map(static fn(array $row): string => $row['catalog_feed'] ?? '', $rows))));
		$this->assertCount($want === [] ? 1 : 0, $page['input_errors']);
	}

	public function testTheEditorTakesAnIdFromItsAddress(): void
	{
		$this->assertSame(self::OWN, pfb_filter(self::OWN, PFB_FILTER_ATYPE));
		$this->assertSame('', pfb_filter('a/b', PFB_FILTER_ATYPE));
	}

	/** The page turns the two selections into the cells before it checks and stores anything. */
	public function testTheEditorReadsTheChoicesOfItsForm(): void
	{
		$form = ['save' => 'save', 'id-0' => self::OWN, 'format-0' => 'auto', 'url-0' => 'https://mine.example/', 'catalog_source-0' => 'own:page', 'script_pre-0' => 'catalog:' . self::SCRIPT];
		$prior = $_POST;
		$_POST = $form;
		try {
			pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '$pfb_catalog_feeds = pfb_catalog_feeds(', '$pfb_script_rows = '), ['gtype' => 'ipv4']);
			$this->assertEquals(['catalog_feed-0' => 'page', 'catalog_source-0' => '', 'catalog_script-0' => 'on', 'script_pre-0' => self::SCRIPT] + $form, $_POST);
			$allowed = pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '$pfb_row_columns = ', '// issue #1723: sanitize at ingestion'), ['gtype' => 'ipv4', 'input_errors' => []]);
			$this->assertSame([], $allowed['input_errors']);
		} finally {
			$_POST = $prior;
		}
	}

	/** @return array<string, array{0: array<string, string>, 1: ?string, 2: string}> a stored row, its source selection as it posts (NULL: none), its script selection */
	public static function editorRows(): array
	{
		return [
			'of no catalog feed' => [['script_pre' => self::SCRIPT], NULL, self::SCRIPT],
			'source and script of the catalog' => [['catalog_feed' => 'page', 'catalog_source' => 'on', 'catalog_script' => 'on', 'script_pre' => self::SCRIPT], 'page', 'catalog:' . self::SCRIPT],
			'its own source and script' => [['catalog_feed' => 'page', 'script_pre' => ''], 'own:page', ''],
			'the same script, chosen' => [['catalog_feed' => 'page', 'catalog_source' => 'on', 'script_pre' => self::SCRIPT], 'page', self::SCRIPT],
			'no script in the catalog' => [['catalog_feed' => 'open', 'catalog_source' => 'on', 'catalog_script' => 'on'], 'open', 'catalog:'],
			'a source the user fills in' => [['catalog_feed' => 'ask'], 'own:ask', ''],
			'a feed this catalog lacks' => [['catalog_feed' => 'gone', 'catalog_source' => 'on', 'catalog_script' => 'on', 'script_pre' => self::SCRIPT], 'gone', 'catalog:' . self::SCRIPT],
		];
	}

	/** Each selection of the editor shows what the row stores, by the value that its save reads back. */
	#[DataProvider('editorRows')]
	public function testTheEditorSelectsWhatTheRowStores(array $row, ?string $source, string $script): void
	{
		$group = new class {
			public array $inputs = [];
			public function add(object $input): object
			{
				return $this->inputs[] = $input;
			}
		};
		$scope = ['row' => ['id' => self::OWN] + $row, 'r_id' => 0, 'numrows' => 0, 'group' => $group, 'pfb_catalog_feeds' => pfb_catalog_feeds('ipv4'), 'pfb_show_scripts' => TRUE,
			'pfb_script_options' => ['pre' => [self::SCRIPT => self::SCRIPT], 'post' => []]];
		$scope = pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '$pfb_catalog_id = is_string(', "\n\t\tif (\$pfb_show_credentials) {"), $scope);
		pfb_test_page_eval(pfb_test_page_region(self::EDITOR, 'if ($pfb_show_scripts) {' . "\n\t\t\tforeach", '$rowcounter++;'), $scope);

		$selected = [];
		$id = array_pop($group->inputs);
		$this->assertStringContainsString('name="id-0"', (string) $id);
		$this->assertStringContainsString(self::OWN, (string) $id);
		foreach ($group->inputs as $input) {
			$this->assertSame(1, preg_match('/name="([^"]+)"/', (string) $input, $name));
			$this->assertSame(1, preg_match_all('/<option value="([^"]*)" selected>/', (string) $input, $value), "one selection of {$name[1]}");
			$selected[$name[1]] = $value[1][0];
		}
		$this->assertSame(($source === NULL ? [] : ['catalog_source-0' => $source]) + ['script_pre-0' => $script, 'script_post-0' => ''], $selected);
	}

	/** The Feeds page's table of $feed in a catalog of that feed alone, for groups that have $rows. */
	private function feedsPage(array $feed, array $choices, array ...$rows): string
	{
		pfb_test_load_feeds_predefined_type_functions();
		$GLOBALS['ex_feeds'] = ['ipv4' => array_map(static fn(array $row): array => $row
			+ ['aliasname' => 'G', 'action' => 'Deny_Both', 'state' => 'Enabled', 'header' => 'Mine', 'url' => 'https://x.example/', 'rowid' => 7], $rows)];
		$GLOBALS['aliasname_found'] = [];
		$GLOBALS['fconfig'] = $choices;
		$GLOBALS['feed_info_row'] = 0;
		ob_start();
		pfb_feeds_render_predefined_type('ipv4', ['G' => ['action' => 'block', 'info' => 'i', 'feeds' => [$feed + ['feed' => 'F', 'website' => 'https://w.example/', 'register' => '']]]]);
		return (string) ob_get_clean();
	}

	/** @return array<string, array{0: array<string, string>, 1: ?string}> a stored row, and what the page says of it (NULL: the group has no such feed) */
	public static function feedsPageRows(): array
	{
		return [
			'linked' => [['catalog_feed' => 'open', 'catalog_source' => 'on'], 'Feed exists in [ G ]"'],
			'a variant' => [['catalog_feed' => 'open'], 'Feed exists in [ G ] with its own source"'],
			'disabled' => [['catalog_feed' => 'open', 'catalog_source' => 'on', 'state' => 'Disabled'], 'Feed exists in [ G ] but is Disabled."'],
			'another feed with the address' => [['url' => 'https://open.example/new', 'catalog_feed' => 'day'], NULL],
			'the address and the name alone' => [['url' => 'https://open.example/new', 'header' => 'Open', 'catalog_feed' => ''], NULL],
		];
	}

	#[DataProvider('feedsPageRows')]
	public function testTheFeedsPageFindsAFeedByItsIdAlone(array $row, ?string $title): void
	{
		$html = $this->feedsPage(pfb_catalog_feeds('ipv4')['open'], [], $row);

		$this->assertSame($title !== NULL, str_contains($html, 'type=ipv4&rowid=7" title="' . $title));
		$this->assertSame($title === NULL, str_contains($html, 'act=add&atype=open"'));
		$this->assertSame($title !== NULL, $GLOBALS['ex_feeds']['ipv4'][0]['found'] ?? FALSE, 'any other is a custom feed');
	}

	public function testTheFeedsPageShowsEachListOfAFeed(): void
	{
		$html = $this->feedsPage(pfb_catalog_feeds('ipv4')['open'], [], ['catalog_feed' => 'open'], ['catalog_feed' => 'open', 'aliasname' => 'H', 'rowid' => 8]);

		$this->assertMatchesRegularExpression('~rowid=7" title="Feed exists in \[ G \][^"]*"><i class="fa-solid fa-check"~', $html);
		$this->assertMatchesRegularExpression('~rowid=8" title="Feed exists in \[ H \][^"]*"><i class="fa-regular fa-circle-check"~', $html);
	}

	/** The page gives that search what it needs of each stored feed. */
	public function testTheFeedsPageReadsTheLinkOfAStoredFeed(): void
	{
		config_set_path(self::V4, [['aliasname' => 'G', 'action' => 'Deny_Both', 'row' => [self::row('https://mirror.example/', ['id' => self::OWN, 'catalog_feed' => 'open', 'catalog_source' => 'on']),
			self::row('https://open.example/old')]]]);
		$page = pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_feeds.php', '$catalog_feeds = pfb_catalog_feeds($gtype);', 'if (!isset($ex_feeds[$feedtype]))'),
			['conf_type' => 'pfblockernglistsv4', 'feedtype' => 'ipv4', 'gtype' => 'ipv4']);
		$cells = static fn(int $n): array => array_map(static fn(string $key): string => $page['ex_feeds']['ipv4'][$n][$key], ['url', 'catalog_feed', 'catalog_source']);
		$this->assertSame(['https://mirror.example/', 'open', 'on'], $cells(0));
		$this->assertSame(['https://open.example/old', 'open', ''], $cells(1), 'one that a sync from an earlier version stored');
	}

	/** @return array<string, array{0: array<string, string>, 1: list<array<string, string>>, 2: string, 3: list<string>}> the choices, the stored rows, the ID that is chosen, the IDs that can be added */
	public static function alternates(): array
	{
		return [
			'the feed is chosen first'       => [[], [], 'keyed', ['keyed']],
			'the alternate is chosen'        => [['feed_alt_keyed' => 'alt'], [], 'alt', ['alt']],
			'the chosen one is in a group'   => [['feed_alt_keyed' => 'alt'], [['catalog_feed' => 'alt']], 'alt', []],
			'the other one is in a group'    => [['feed_alt_keyed' => 'keyed'], [['catalog_feed' => 'alt']], 'keyed', ['keyed']],
		];
	}

	/** An alternate always has a row of its own, whose selection chooses it. */
	#[DataProvider('alternates')]
	public function testTheFeedsPageShowsEachAlternate(array $choices, array $rows, string $chosen, array $added): void
	{
		$html = $this->feedsPage(['credential' => ''] + pfb_catalog_feeds('ipv4')['keyed'], $choices, ...$rows);

		preg_match_all('/<input type="radio" name="alt_keyed" value="(\w+)"( checked="checked")?/', $html, $radios);
		$this->assertSame(['keyed', 'alt'], $radios[1]);
		$this->assertSame([$chosen], array_values(array_filter($radios[1], static fn(int $n): bool => $radios[2][$n] !== '', ARRAY_FILTER_USE_KEY)));
		preg_match_all('/act=add&atype=(\w+)"/', $html, $links);
		$this->assertSame($added, $links[1]);
		$this->assertSame(count($rows), substr_count($html, 'Feed exists in [ G ]'));
	}

	/** The upgrade gives the IDs after the steps that move credentials and scripts to the feeds, and runs on the three kinds of lists. */
	public function testTheUpgradeGivesTheIdsLastOfTheFeedSteps(): void
	{
		$ids = array_column(pfb_migration_registry(), 'id');
		$entry = array_column(pfb_migration_registry(), NULL, 'id')['issue6119-feed-ids'];
		$this->assertSame(array_search('issue5976-scripts-per-feed', $ids, TRUE) + 1, array_search('issue6119-feed-ids', $ids, TRUE));
		config_set_path(self::V6, [['row' => [['header' => 'x', 'url' => 'https://open.example/new', 'format' => 'auto', 'state' => 'Enabled']]]]);

		$result = ($entry['apply'])(array_map(static fn(string $path): mixed => config_get_path($path, []), array_combine($entry['sections'], $entry['sections'])));

		$this->assertSame([self::V6], array_keys($result));
		$this->assertSame('open6', $result[self::V6][0]['row'][0]['catalog_feed']);
		$choices = array_column(pfb_migration_registry(), NULL, 'id')['issue6119-feed-alternates'];
		$this->assertSame(['feed_alt_keyed' => 'alt'], ($choices['apply'])(['feed_alt_former_keyed' => 'alt_Former_Alt']));
		$this->assertSame('installedpackages/pfblockerngglobal', $choices['section']);
	}

	public function testTheWizardsFeedsAreOfTheCatalog(): void
	{
		if (!function_exists('pfb_wizard_group_rows')) {
			eval(pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', 'function pfb_wizard_group_rows(', '// issue #3539: the DNSBL settings section'));
		}
		$feeds = pfb_catalog_feeds('ipv4');
		$rows = pfb_wizard_group_rows(['feeds' => [$feeds['page'], $feeds['keyed'], $feeds['ask']]]);
		$this->assertMatchesRegularExpression(self::UUID, $rows[0]['id']);
		$this->assertEquals([['id' => $rows[0]['id'], 'format' => 'auto', 'state' => 'Enabled', 'url' => 'https://page.example/', 'header' => 'Page', 'script_pre' => self::SCRIPT,
			'catalog_feed' => 'page', 'catalog_source' => 'on', 'catalog_script' => 'on']], $rows);
	}
}
