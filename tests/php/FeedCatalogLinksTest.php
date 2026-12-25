<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';
require_once __DIR__ . '/FeedsPredefinedTypeLoader.php';

/**
 * Issue #5692 -- a feed of a list names its feed in the feeds catalog by ID (catalog_feed) and takes its source (catalog_source) and its
 * pre-process script (catalog_script) from there: what adding a feed stores, what a row has now, what the Groups page's save makes of the
 * two selections it posts, which stored feeds an upgrade links, and what the Groups editor, the Feeds page and the setup wizard do with it.
 */
#[CoversFunction('pfb_catalog_feeds')]
#[CoversFunction('pfb_catalog_feed_row')]
#[CoversFunction('pfb_catalog_row_now')]
#[CoversFunction('pfb_catalog_row_link')]
#[CoversFunction('pfb_catalog_row_offer')]
#[CoversFunction('pfb_catalog_feed_post')]
#[CoversFunction('pfb_catalog_feeds_link')]
#[CoversFunction('pfb_credential_set_uses')]
final class FeedCatalogLinksTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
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
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['texts' => [],
			'catalog' => ['ipv4' => ['G' => ['feeds' => [['header' => 'A', 'url' => 'https://a.example/']]]]]]];
		try {
			$this->assertSame([], pfb_catalog_feeds('ipv4'));
			$this->assertNull(pfb_catalog_feeds_link([self::V4 => [['row' => [self::row('https://a.example/')]]]]));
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
			'cells the form does not have'                => [['catalog_feed-3' => 'open', 'catalog_script-3' => 'on'] + $own, $linked('', '', '')],
		];
	}

	#[DataProvider('posts')]
	public function testAPostedRowIsStoredWithItsChoices(array $post, array $changes): void
	{
		$this->assertEquals($changes + $post + ['other' => 'x'], pfb_catalog_feed_post($post + ['other' => 'x'], pfb_catalog_feeds('ipv4')));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: ?array<string, mixed>}> a stored feed, and the cells an upgrade adds (NULL: none) */
	public static function upgrades(): array
	{
		$link = static fn(string $id, string $script): array => ['catalog_feed' => $id, 'catalog_source' => 'on'] + ($script === '' ? [] : ['catalog_script' => $script]);
		return [
			'the same source'                    => [self::row('https://open.example/new'), $link('open', 'on')],
			'one whose link ended'               => [self::row('https://open.example/new', ['catalog_feed' => '', 'catalog_source' => '']), $link('open', 'on')],
			'a disabled one'                     => [['state' => 'Disabled'] + self::row('https://open.example/new'), $link('open', 'on')],
			'an alternate'                       => [self::row('https://alt.example/'), $link('alt', 'on')],
			'the same source and script'         => [self::row('https://page.example/', ['script_pre' => self::SCRIPT]), $link('page', 'on')],
			'another script'                     => [self::row('https://page.example/', ['script_pre' => 'ip_pre_a.star']), $link('page', '')],
			'no script where the catalog has one' => [self::row('https://page.example/', ['script_pre' => '']), $link('page', '')],
			'a script where the catalog has none' => [self::row('https://open.example/new', ['script_pre' => 'ip_pre_a.star']), $link('open', '')],
			'the same set'                       => [self::row('https://keyed.example/{token}', ['credential' => 'paid', 'basic_user' => '', 'headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]]), $link('keyed', 'on')],
			'another set'                        => [self::row('https://keyed.example/{token}', ['credential' => 'mine', 'headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]]), NULL],
			'other headers'                      => [self::row('https://keyed.example/{token}', ['credential' => 'paid']), NULL],
			'two feeds with that address, by name' => [['header' => 'Year'] + self::row('https://twice.example/'), $link('year', 'on')],
			'two feeds with that address, another name' => [self::row('https://twice.example/'), NULL],
			'a former address'                   => [self::row('https://open.example/old'), NULL],
			'http instead of https'              => [self::row('http://open.example/new'), NULL],
			'a login in the source'              => [self::row('https://me:pw@open.example/new'), NULL],
			'an address the user fills in'       => [self::row('https://ask.example/?k=_API_KEY_'), NULL],
			'another format'                     => [['format' => 'rsync'] + self::row('https://open.example/new'), NULL],
			'a feed that is linked'              => [self::row('https://open.example/new', ['catalog_feed' => 'day']), NULL],
		];
	}

	#[DataProvider('upgrades')]
	public function testTheUpgradeLinksAFeedWithExactlyTheCatalogsSource(array $row, ?array $cells): void
	{
		$sections = [self::V4 => ['', ['aliasname' => 'None', 'row' => ''], ['aliasname' => 'G', 'row' => ['', $row]]], self::V6 => ''];
		$got = pfb_catalog_feeds_link($sections);
		if ($cells === NULL) {
			$this->assertNull($got);
			return;
		}
		$this->assertSame([self::V4], array_keys($got), 'only the section that changed');
		$linked = $got[self::V4][2]['row'][1];
		$this->assertSame(array_merge($row, $cells), $linked);
		$this->assertEquals(array_diff_key($row, $cells), array_diff_key(pfb_catalog_row_now($linked, pfb_catalog_feeds('ipv4')) + $row, $cells), 'it runs what it ran');
		$this->assertNull(pfb_catalog_feeds_link($got), 'a second run changes nothing');
	}

	/** A type has its own IDs. */
	public function testAnIpv6FeedIsLinkedToTheIpv6Catalog(): void
	{
		$got = pfb_catalog_feeds_link([self::V4 => [], self::V6 => [['row' => [self::row('https://open.example/new')]]]]);
		$this->assertSame('open6', $got[self::V6][0]['row'][0]['catalog_feed']);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string, 2: bool}> a stored feed, a catalog feed's ID, whether the page offers to link them */
	public static function offers(): array
	{
		return [
			'a former address'        => [self::row('https://open.example/old'), 'open', TRUE],
			'the present address'     => [self::row('https://twice.example/'), 'day', TRUE],
			'another address'         => [self::row('https://x.example/'), 'open', FALSE],
			'linked'                  => [self::row('https://open.example/old', ['catalog_feed' => 'day']), 'open', FALSE],
			'an address to fill in'   => [self::row('https://ask.example/?k=_API_KEY_'), 'ask', FALSE],
			'another format'          => [['format' => 'rsync'] + self::row('https://open.example/old'), 'open', FALSE],
		];
	}

	#[DataProvider('offers')]
	public function testALinkIsOfferedForAFormerAddress(array $row, string $id, bool $offered): void
	{
		$this->assertSame($offered, pfb_catalog_row_offer($row, pfb_catalog_feeds('ipv4')[$id]));
	}

	/** Accepting the offer takes the catalog's source as a whole. Its new address may need the catalog's script, so a feed without a script takes that too. */
	#[TestWith(['open', 'https://open.example/old', [], 'https://open.example/new', NULL])]
	#[TestWith(['moved', 'https://moved.example/old', [], 'https://moved.example/new', self::SCRIPT])]
	#[TestWith(['moved', 'https://moved.example/old', ['script_pre' => 'ip_pre_a.star'], 'https://moved.example/new', 'ip_pre_a.star'])]
	#[TestWith(['moved', 'https://moved.example/new', [], 'https://moved.example/new', NULL])]
	public function testAcceptingTheOfferTakesTheSource(string $id, string $url, array $script, string $now, ?string $runs): void
	{
		$feeds = pfb_catalog_feeds('ipv4');
		$row = pfb_catalog_row_now(pfb_catalog_row_link(self::row($url, ['credential' => 'mine'] + $script), $feeds[$id]), $feeds);
		$this->assertSame([$now, $id, 'on', NULL, $runs], [$row['url'], $row['catalog_feed'], $row['catalog_source'], $row['credential'] ?? NULL, $row['script_pre'] ?? NULL]);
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

	/** The Groups editor opened by the Feeds page's offer of the catalog feed $id for the group at row 0. */
	private static function openLink(array $rows, string $id): array
	{
		config_set_path(self::V4, [['aliasname' => 'G', 'row' => $rows]]);
		return pfb_test_page_eval(pfb_test_page_region(self::EDITOR, "if (\$action == 'link' && ", '// Catalog links prepopulate $rowdata'),
			['action' => 'link', 'conf_type' => 'pfblockernglistsv4', 'gtype' => 'ipv4', 'rowid' => 0, 'atype' => $id, 'rowdata' => [], 'input_errors' => []]);
	}

	/** The rows as the editor then shows them. */
	private static function rendered(array $page): array
	{
		return pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '// Add empty row placeholder if no rows defined', '// issue #1496: $input_errors is now unconditionally an array -- isset()'),
			$page + ['pfb_catalog_feeds' => pfb_catalog_feeds('ipv4')])['rowdata'][0]['row'];
	}

	/** A feed that the catalog moved after the last save shows its present address and script. */
	public function testTheEditorShowsWhatTheCatalogSaysNow(): void
	{
		$stored = self::row('https://moved.example/old', ['script_pre' => 'ip_pre_pfB_Old.star', 'catalog_feed' => 'moved', 'catalog_source' => 'on', 'catalog_script' => 'on']);
		$this->assertEquals([['url' => 'https://moved.example/new', 'script_pre' => self::SCRIPT] + $stored], self::rendered(['rowid' => 0, 'rowdata' => [['row' => [$stored]]]]));
	}

	/** The page turns the two selections into the cells before it checks and stores anything. */
	public function testTheEditorReadsTheChoicesOfItsForm(): void
	{
		$form = ['save' => 'save', 'format-0' => 'auto', 'url-0' => 'https://mine.example/', 'catalog_source-0' => 'own:page', 'script_pre-0' => 'catalog:' . self::SCRIPT];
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

	/** The offer fills the feed in and stores nothing: the user's Save does. */
	public function testTheOfferLinksTheFeedWithAFormerAddressInTheFormAlone(): void
	{
		$rows = [['header' => 'Other', 'url' => 'https://other.example/', 'format' => 'auto', 'state' => 'Enabled'],
			['header' => 'Mine', 'url' => 'https://open.example/old', 'format' => 'auto', 'state' => 'Hold']];
		$page = self::openLink($rows, 'open');

		$this->assertSame([], $page['input_errors']);
		$this->assertSame($rows[0], $page['rowdata'][0]['row'][0]);
		$this->assertEquals(['catalog_feed' => 'open', 'catalog_source' => 'on', 'catalog_script' => 'on', 'url' => 'https://open.example/new'] + $rows[1], self::rendered($page)[1]);
		$this->assertStringContainsString('[ Mine ]', $page['savemsg']);
		$this->assertStringContainsString('address and credentials', $page['savemsg'], 'the feed can lose its own');
		$loaded = pfb_test_page_eval(pfb_test_page_region(self::EDITOR, "if (\$action == 'addgroup' || \$action == 'add'", "\$pconfig\t\t\t\t= array();"), $page);
		$this->assertSame($page['rowdata'], $loaded['rowdata'], 'the page shows this, not what is stored');
		$this->assertSame($rows, config_get_path(self::V4 . '/0/row'));
	}

	/** A feed that had no script and now runs the catalog's says so before the user saves it. */
	#[TestWith(['moved', 'https://moved.example/old', '', TRUE])]
	#[TestWith(['moved', 'https://moved.example/old', self::SCRIPT, FALSE])]
	#[TestWith(['moved', 'https://moved.example/old', 'ip_pre_a.star', FALSE])]
	#[TestWith(['open', 'https://open.example/old', '', FALSE])]
	public function testTheOfferNamesAScriptThatItAdds(string $id, string $url, string $script, bool $named): void
	{
		$page = self::openLink([self::row($url, ['script_pre' => $script])], $id);
		$this->assertSame($named, str_contains($page['savemsg'], self::SCRIPT));
	}

	#[TestWith(['open', 'https://other.example/'])]
	#[TestWith(['gone', 'https://open.example/old'])]
	public function testAnOfferThatNoLongerFitsSaysSoAndChangesNothing(string $id, string $url): void
	{
		$rows = [['header' => 'Mine', 'url' => $url, 'format' => 'auto', 'state' => 'Enabled']];
		$page = self::openLink($rows, $id);

		$this->assertCount(1, $page['input_errors']);
		$this->assertStringContainsString("[ {$id} ]", $page['input_errors'][0]);
		$this->assertSame($rows, $page['rowdata'][0]['row']);
		$this->assertArrayNotHasKey('savemsg', $page);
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
		$scope = ['row' => $row, 'r_id' => 0, 'numrows' => 0, 'group' => $group, 'pfb_catalog_feeds' => pfb_catalog_feeds('ipv4'), 'pfb_show_scripts' => TRUE,
			'pfb_script_options' => ['pre' => [self::SCRIPT => self::SCRIPT], 'post' => []]];
		$scope = pfb_test_page_eval(pfb_test_page_region(self::EDITOR, '$pfb_catalog_id = is_string(', "\n\t\tif (\$pfb_show_credentials) {"), $scope);
		pfb_test_page_eval(pfb_test_page_region(self::EDITOR, 'if ($pfb_show_scripts) {' . "\n\t\t\tforeach", '$rowcounter++;'), $scope);

		$selected = [];
		foreach ($group->inputs as $input) {
			$this->assertSame(1, preg_match('/name="([^"]+)"/', (string) $input, $name));
			$this->assertSame(1, preg_match_all('/<option value="([^"]*)" selected>/', (string) $input, $value), "one selection of {$name[1]}");
			$selected[$name[1]] = $value[1][0];
		}
		$this->assertSame(($source === NULL ? [] : ['catalog_source-0' => $source]) + ['script_pre-0' => $script, 'script_post-0' => ''], $selected);
	}

	/** The Feeds page's cell of $feed in a catalog of that feed alone, for groups that have $rows. */
	private function feedsPageIcon(array $row, array $feed, array ...$more): string
	{
		pfb_test_load_feeds_predefined_type_functions();
		$GLOBALS['ex_feeds'] = ['ipv4' => array_map(static fn(array $row): array => $row
			+ ['aliasname' => 'G', 'action' => 'Deny_Both', 'state' => 'Enabled', 'header' => 'Mine', 'format' => 'auto', 'rowid' => 7], [$row, ...$more])];
		$GLOBALS['alt_feeds'] = $GLOBALS['fconfig'] = $GLOBALS['feed_alt_selected'] = $GLOBALS['aliasname_found'] = [];
		$GLOBALS['alt_selected'] = '';
		$GLOBALS['feed_info_row'] = 0;
		ob_start();
		pfb_feeds_render_predefined_type('ipv4', ['G' => ['action' => 'block', 'info' => 'i', 'feeds' => [$feed + ['feed' => 'F', 'website' => 'https://w.example/', 'register' => '']]]]);
		return (string) ob_get_clean();
	}

	/** @return array<string, array{0: array<string, string>, 1: bool, 2: bool}> a stored row, whether it is the feed, whether the page offers the link */
	public static function feedsPageRows(): array
	{
		return [
			'the address, no link' => [['url' => 'https://open.example/new'], TRUE, TRUE],
			'a former address, no link' => [['url' => 'https://open.example/old'], TRUE, TRUE],
			'linked' => [['url' => 'https://open.example/new', 'catalog_feed' => 'open', 'catalog_source' => 'on'], TRUE, FALSE],
			'linked, with an address of its own' => [['url' => 'https://mirror.example/', 'catalog_feed' => 'open'], TRUE, FALSE],
			'linked to another feed with the address' => [['url' => 'https://open.example/new', 'catalog_feed' => 'day'], FALSE, FALSE],
			'another address' => [['url' => 'https://mirror.example/'], FALSE, FALSE],
		];
	}

	#[DataProvider('feedsPageRows')]
	public function testTheFeedsPageFindsAFeedByItsIdAndOffersTheLinkToOneWithout(array $row, bool $found, bool $offered): void
	{
		$html = $this->feedsPageIcon($row, pfb_catalog_feeds('ipv4')['open']);

		$this->assertSame($found, str_contains($html, 'Feed exists in [ G ]'));
		$this->assertSame(!$found, str_contains($html, 'act=add&atype=Open'));
		$this->assertSame($found, $GLOBALS['ex_feeds']['ipv4'][0]['found'] ?? FALSE, 'any other is a custom feed');
		$this->assertSame($offered, str_contains($html, 'type=ipv4&rowid=7&act=link&atype=open"'));
	}

	/** Two lists with the feed each keep their own icon, so that a later one does not hide the offer for an earlier one. */
	public function testTheFeedsPageShowsEachListOfAFeed(): void
	{
		$linked = ['url' => 'https://open.example/new', 'catalog_feed' => 'open', 'aliasname' => 'H', 'rowid' => 8];
		$html = $this->feedsPageIcon(['url' => 'https://open.example/old'], pfb_catalog_feeds('ipv4')['open'], $linked);

		$this->assertStringContainsString('type=ipv4&rowid=7&act=link&atype=open"', $html);
		$this->assertStringContainsString('Feed exists in [ G ]', $html);
		$this->assertStringContainsString('Feed exists in [ H ]', $html);
	}

	/** The page gives that search what it needs of each stored feed. */
	public function testTheFeedsPageReadsTheLinkOfAStoredFeed(): void
	{
		config_set_path(self::V4, [['aliasname' => 'G', 'action' => 'Deny_Both', 'row' => [self::row('https://mirror.example/', ['catalog_feed' => 'open'])]]]);
		$page = pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_feeds.php', 'foreach (config_get_path("installedpackages/{$conf_type}/config", []) as $rowid', 'if (!isset($ex_feeds[$feedtype]))'),
			['conf_type' => 'pfblockernglistsv4', 'feedtype' => 'ipv4']);
		$this->assertSame(['https://mirror.example/', 'auto', 'open'], array_map(static fn(string $key): string => $page['ex_feeds']['ipv4'][0][$key], ['url', 'format', 'catalog_feed']));
	}

	/** An alternate has a row and an ID of its own. */
	#[TestWith([['url' => 'https://alt.example/'], TRUE])]
	#[TestWith([['url' => 'https://alt.example/old'], TRUE])]
	#[TestWith([['url' => 'https://mirror.example/', 'catalog_feed' => 'alt'], FALSE])]
	public function testTheFeedsPageFindsAnAlternateToo(array $row, bool $offered): void
	{
		$feed = ['credential' => ''] + pfb_catalog_feeds('ipv4')['keyed'];
		$this->feedsPageIcon($row, $feed);

		$icon = $GLOBALS['alt_feeds']['ipv4']['G']['Keyed'][0]['icon'];
		$this->assertStringContainsString('Feed exists in [ G ]', $icon);
		$this->assertSame($offered, str_contains($icon, 'act=link&atype=alt"'));
	}

	/** The upgrade links after the steps that move credentials and scripts to the feeds, and runs on the three kinds of lists. */
	public function testTheUpgradeRunsTheLinksLastOfTheFeedSteps(): void
	{
		$ids = array_column(pfb_migration_registry(), 'id');
		$entry = array_column(pfb_migration_registry(), NULL, 'id')['issue5692-feeds-by-catalog-id'];
		$this->assertSame(array_search('issue5976-scripts-per-feed', $ids, TRUE) + 1, array_search('issue5692-feeds-by-catalog-id', $ids, TRUE));
		config_set_path(self::V6, [['row' => [['header' => 'x', 'url' => 'https://open.example/new', 'format' => 'auto', 'state' => 'Enabled']]]]);

		$result = ($entry['apply'])(array_map(static fn(string $path): mixed => config_get_path($path, []), array_combine($entry['sections'], $entry['sections'])));

		$this->assertSame([self::V6], array_keys($result));
		$this->assertSame('open6', $result[self::V6][0]['row'][0]['catalog_feed']);
	}

	public function testTheWizardsFeedsAreOfTheCatalog(): void
	{
		if (!function_exists('pfb_wizard_group_rows')) {
			eval(pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', 'function pfb_wizard_group_rows(', '// issue #3539: the DNSBL settings section'));
		}
		$feeds = pfb_catalog_feeds('ipv4');
		$this->assertEquals([['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://page.example/', 'header' => 'Page', 'script_pre' => self::SCRIPT,
			'catalog_feed' => 'page', 'catalog_source' => 'on', 'catalog_script' => 'on']], pfb_wizard_group_rows(['feeds' => [$feeds['page'], $feeds['keyed'], $feeds['ask']]]));
	}
}
