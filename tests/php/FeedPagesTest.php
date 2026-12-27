<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/** Issue #6119 -- what the pages of feeds and groups make of a posted form, what they refuse, and what they store. */
#[CoversFunction('pfb_category_providers')]
#[CoversFunction('pfb_dnsbl_group_name_reserved_error')]
#[CoversFunction('pfb_feed_delete')]
#[CoversFunction('pfb_feed_free_name')]
#[CoversFunction('pfb_feed_frequencies')]
#[CoversFunction('pfb_feed_interfaces')]
#[CoversFunction('pfb_feed_kind')]
#[CoversFunction('pfb_feed_name_errors')]
#[CoversFunction('pfb_feed_now')]
#[CoversFunction('pfb_feed_of_catalog')]
#[CoversFunction('pfb_feed_on')]
#[CoversFunction('pfb_feed_posted')]
#[CoversFunction('pfb_feed_save')]
#[CoversFunction('pfb_feed_url')]
#[CoversFunction('pfb_feed_use_errors')]
#[CoversFunction('pfb_feed_uses')]
#[CoversFunction('pfb_feeds_faults')]
#[CoversFunction('pfb_feeds_store')]
#[CoversFunction('pfb_group_entries_posted')]
#[CoversFunction('pfb_group_entry_search')]
#[CoversFunction('pfb_group_url')]
final class FeedPagesTest extends TestCase
{
	private const OPEN = '11111111-1111-4111-8111-111111111111';
	private const KEYED = '22222222-2222-4222-8222-222222222222';
	private const ASK = '33333333-3333-4333-8333-333333333333';
	private const DOMAINS = '44444444-4444-4444-8444-444444444444';
	private const OWN = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const TYPED = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	private const DOUBLES = ['pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_core_call'];

	private array $prior;
	private string $dir;
	/** @var list<array{0: string, 1: array<mixed>}> */
	private array $calls = [];
	/** @var array<string, array<string, mixed>> Core's answers by method */
	private array $answers = [];

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_pages_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => "{$this->dir}/feeds.bundle", 'core_settings_failed' => "{$this->dir}/failed", 'maxmind_key' => 'k', 'maxmind_account' => '1'] + $GLOBALS['pfb'];
		$feed = static fn(string $id, string $header, string $url, array $more = []): array => ['id' => $id, 'header' => $header, 'url' => $url, 'feed' => "The {$header} list"] + $more;
		$group = static fn(string $cron, array ...$feeds): array => ['description' => ['i18n' => 'd'], 'cron' => $cron, 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group('EveryDay', $feed(self::OPEN, 'Open', 'https://open.example/l', ['script' => 'ip_pre_pfB_Open.star']),
				$feed(self::KEYED, 'Keyed', 'https://keyed.example/{token}', ['credential' => 'paid']), $feed(self::ASK, 'Ask', 'https://ask.example/?k=_API_KEY_'))],
			'ipv6' => [], 'dnsbl' => ['D' => $group('Weekly', $feed(self::DOMAINS, 'Domains', 'https://domains.example/l'))]], ['en' => ['d' => 'D']]));
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params = []): array {
			$this->calls[] = [$method, $params];
			if ($method === 'CheckFeedURL') {
				return ['status' => 200, 'body' => ['allowed' => !str_starts_with($params['url'], 'ftp:'), 'reason' => 'its scheme'], 'error' => NULL];
			}
			return $this->answers[$method] ?? ['status' => 200, 'body' => ['scripts' => [['name' => 'ip_pre_mine.star'], ['name' => 'dnsbl_pre_mine.star']]], 'error' => NULL];
		};
	}

	protected function tearDown(): void
	{
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		rmdir_recursive($this->dir);
	}

	private static function own(array $more = []): array
	{
		return $more + ['id' => self::OWN, 'name' => 'Mine', 'url' => 'https://mine.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
	}

	private static function typed(string $text = '192.0.2.1', array $more = []): array
	{
		return $more + ['id' => self::TYPED, 'name' => 'Typed', 'text' => base64_encode($text), 'state' => 'Enabled', 'cron' => 'Weekly'];
	}

	private static function use(string $id, array $more = []): array
	{
		return $more + ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id];
	}

	/** @param list<array<string, mixed>> $feeds @param array<string, list<array<string, mixed>>> $groups each group's entries by its name */
	private static function store(array $feeds, array $groups = [], string $gtype = 'ipv4'): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', $feeds);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', array_map(static fn(string $name, array $items): array
			=> ['aliasname' => $name, 'action' => $gtype === 'dnsbl' ? 'unbound' : 'Deny_Both', 'item' => $items], array_keys($groups), $groups));
	}

	/** @return list<mixed> */
	private static function stored(string $gtype = 'ipv4'): array
	{
		return pfb_shared_feeds_stored("feeds/{$gtype}", 0);
	}

	/** @return array<string, list<string>> the feeds of each stored group */
	private static function used(string $gtype = 'ipv4'): array
	{
		return array_column(array_map(static fn(array $g): array => [$g['aliasname'], array_column($g['item'], 'feed')], pfb_shared_feeds_stored("feeds/{$gtype}", 1)), 1, 0);
	}

	private static function post(array $more = []): array
	{
		return $more + ['name' => 'New', 'url' => 'https://new.example/l', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay', 'srcint' => '',
			'schedule_override' => '', 'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0', 'script_pre' => '', 'script_post' => ''];
	}

	public function testTheLinksOfAFeedAndOfAGroup(): void
	{
		$this->assertSame(['/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&id=' . self::OWN, '/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&new=typed',
			'/pfblockerng/pfblockerng_category_edit.php?type=ipv6&rowid=3'], [pfb_feed_url('ipv4', self::OWN), pfb_feed_url('dnsbl', '', PFB_FEED_TYPED), pfb_group_url('ipv6', 3)]);
	}

	public function testTheKindsOfAFeed(): void
	{
		$catalog = pfb_catalog_feeds('ipv4');
		$this->assertSame(['own', 'typed', 'catalog', 'variant'], array_map(static fn(array $f): string => pfb_feed_kind($f, $catalog),
			[self::own(), self::typed(), self::own(['id' => self::OPEN]), self::own(['catalog_feed' => self::OPEN])]));
	}

	/** The catalog may have changed since the feed was stored; what the user fills in stays. */
	public function testACatalogFeedIsShownAsTheCatalogHasIt(): void
	{
		$catalog = pfb_catalog_feeds('ipv4');
		$now = pfb_feed_now(self::own(['id' => self::OPEN, 'url' => 'https://former.example/', 'credential' => 'former', 'script_pre' => 'ip_pre_old.star', 'script_post' => 'ip_post_x.star']), $catalog);
		$this->assertSame(['https://open.example/l', 'ip_pre_pfB_Open.star', 'ip_post_x.star', FALSE], [$now['url'], $now['script_pre'], $now['script_post'], isset($now['credential'])]);
		$ask = pfb_feed_now(self::own(['id' => self::ASK, 'url' => 'https://ask.example/?k=mine', 'script_pre' => 'ip_pre_old.star']), $catalog);
		$this->assertSame(['https://ask.example/?k=mine', FALSE], [$ask['url'], isset($ask['script_pre'])]);
		$this->assertSame(self::own(['catalog_feed' => self::OPEN]), pfb_feed_now(self::own(['catalog_feed' => self::OPEN]), $catalog));
	}

	public function testANewFeedOfTheCatalogGetsAFreeName(): void
	{
		$feed = pfb_feed_of_catalog(pfb_catalog_feeds('ipv4')[self::KEYED], 'Weekly', ['Keyed', 'Keyed_2']);
		$this->assertEquals(['id' => self::KEYED, 'name' => 'Keyed_3', 'url' => 'https://keyed.example/{token}', 'credential' => 'paid', 'format' => 'auto', 'state' => 'Enabled',
			'cron' => 'Weekly'], $feed);
		$this->assertSame('EveryDay', pfb_feed_of_catalog(pfb_catalog_feeds('ipv4')[self::OPEN], 'monthly', [])['cron']);
	}

	public function testWhereAFeedIsUsed(): void
	{
		$groups = [['aliasname' => 'On', 'action' => 'Deny_Both', 'item' => [self::use(self::OWN)]], ['aliasname' => 'Without', 'action' => 'Deny_Both', 'item' => ''],
			['aliasname' => 'Off', 'action' => 'Disabled', 'item' => [self::use(self::OWN)]], ['aliasname' => 'EntryOff', 'action' => 'Deny_Both', 'item' => [self::use(self::OWN, ['state' => 'Disabled'])]]];
		$this->assertSame([0 => ['name' => 'On', 'on' => TRUE], 2 => ['name' => 'Off', 'on' => FALSE], 3 => ['name' => 'EntryOff', 'on' => FALSE]], pfb_feed_uses(self::OWN, $groups));
		$this->assertSame([TRUE, TRUE, FALSE], [pfb_feed_on(self::OWN, $groups), pfb_feed_on(self::OWN, [$groups[2]]), pfb_feed_on(self::OWN, [$groups[1], $groups[3]])]);
	}

	/** Core refuses all settings over a feed that is on without an address or without its credentials. */
	public function testWhatKeepsAFeedFromBeingOn(): void
	{
		$this->assertSame([], pfb_feed_use_errors(self::own()));
		$this->assertSame([], pfb_feed_use_errors(self::typed()));
		$this->assertSame(['Address must not be empty.'], pfb_feed_use_errors(self::own(['url' => ''])));
		$this->assertStringContainsString('_API_KEY_', pfb_feed_use_errors(self::own(['url' => 'https://ask.example/?k=_API_KEY_']))[0]);
		$keyed = self::own(['url' => 'https://keyed.example/{token}', 'credential' => 'paid']);
		$this->assertStringContainsString('paid', pfb_feed_use_errors($keyed)[0]);
		config_set_path(PFB_SECTIONS['credentials'], [['id' => 'paid', 'item' => [['name' => 'token', 'value' => 'v']]]]);
		$this->assertSame([], pfb_feed_use_errors($keyed));
	}

	#[TestWith(['', 'must not be empty'])]
	#[TestWith(['a b', 'letters, digits and underscores'])]
	#[TestWith(["a\n", 'letters, digits and underscores'])]
	#[TestWith(['DNSBLIP', 'itself'])]
	public function testANameThatNothingCanHave(string $name, string $why): void
	{
		$this->assertStringContainsString($why, implode(pfb_feed_name_errors($name)));
	}

	public function testANewFeedIsStoredAndJoinsTheChosenGroups(): void
	{
		self::store([self::own()], ['A' => [self::use(self::OWN)], 'B' => []]);
		$saved = pfb_feed_save(self::post(['new' => 'download', 'groups' => ['B'], 'format' => 'regex', 'script_pre' => 'ip_pre_mine.star']), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$this->assertMatchesRegularExpression(PFB_FEED_ID, $saved['id']);
		$this->assertSame(['A' => [self::OWN], 'B' => [$saved['id']]], self::used());
		$this->assertSame(self::own(), self::stored()[0]);
		$this->assertEquals(['id' => $saved['id'], 'name' => 'New', 'url' => 'https://new.example/l', 'format' => 'regex', 'state' => 'Enabled', 'script_pre' => 'ip_pre_mine.star', 'cron' => 'EveryDay',
			'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0'], self::stored()[1]);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertContains('SettingsChanged', array_column($this->calls, 0));
	}

	/** No interface and no script for what is typed, and no Never: its names would not be looked up. */
	public function testACustomSourceHasItsTextAndNoDownload(): void
	{
		$saved = pfb_feed_save(self::post(['new' => 'typed', 'text' => "192.0.2.1  \r\nhost.example", 'cron' => 'Never', 'srcint' => 'em0']), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$this->assertEquals(['id' => $saved['id'], 'name' => 'New', 'text' => base64_encode("192.0.2.1\nhost.example"), 'state' => 'Enabled', 'cron' => 'Weekly',
			'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0'], self::stored()[0]);
		$this->assertArrayNotHasKey('Never', pfb_feed_frequencies(TRUE));
		$this->assertSame(PFB_CORE_FEED_CRON, array_keys(pfb_feed_frequencies(FALSE)));

		$saved = pfb_feed_save(self::post(['new' => 'typed', 'text' => 'ads.example']), 'dnsbl');
		$this->assertEquals([['id' => $saved['id'], 'name' => 'New', 'text' => base64_encode('ads.example'), 'state' => 'Enabled']], self::stored('dnsbl'), 'nothing to look up, so no frequency');
	}

	/** What the form says of the source of a catalog feed is not the user's to change. */
	public function testACatalogFeedKeepsTheCatalogsSource(): void
	{
		self::store([self::own(['id' => self::OPEN, 'name' => 'Open'])], ['A' => [self::use(self::OPEN)]]);
		$saved = pfb_feed_save(self::post(['id' => self::OPEN, 'format' => 'regex', 'credential' => 'x', 'script_pre' => 'ip_pre_mine.star', 'state' => 'Hold', 'cron' => '04hours']), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$this->assertEquals(['id' => self::OPEN, 'name' => 'New', 'url' => 'https://open.example/l', 'format' => 'auto', 'state' => 'Hold', 'script_pre' => 'ip_pre_pfB_Open.star', 'cron' => '04hours',
			'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0'], self::stored()[0]);
	}

	public function testTheKeyOfACatalogFeedIsFilledIn(): void
	{
		self::store([self::own(['id' => self::ASK, 'name' => 'Ask'])]);
		$this->assertSame([], pfb_feed_save(self::post(['id' => self::ASK, 'url' => 'https://ask.example/?k=mine']), 'ipv4')['errors']);
		$this->assertSame('https://ask.example/?k=mine', self::stored()[0]['url']);
		$this->assertStringContainsString('make your own version', implode(pfb_feed_save(self::post(['id' => self::ASK, 'url' => 'https://other.example/?k=mine']), 'ipv4')['errors']));
	}

	/** The groups that the user left out keep the catalog's feed. */
	public function testAnOwnVersionTakesThePlaceOfTheCatalogsFeed(): void
	{
		$items = [self::use(self::OWN), self::use(self::OPEN, ['state' => 'Disabled'])];
		self::store([self::own(['id' => self::OPEN, 'name' => 'Open']), self::own()], ['A' => $items, 'B' => $items]);
		$saved = pfb_feed_save(self::post(['id' => self::OPEN, 'variant' => 'on', 'groups' => ['B'], 'url' => 'https://mirror.example/l']), 'ipv4');
		$this->assertSame([], $saved['errors']);
		$this->assertSame(['A' => [self::OWN, self::OPEN], 'B' => [self::OWN, $saved['id']]], self::used());
		$this->assertSame('Disabled', config_get_path('installedpackages/pfblockernggroupsv4/config/1/item/1/state'));
		$this->assertSame([self::OPEN, self::OWN, $saved['id']], array_column(self::stored(), 'id'));
		$this->assertSame([self::OPEN, 'https://mirror.example/l'], [self::stored()[2]['catalog_feed'], self::stored()[2]['url']]);
		$this->assertStringContainsString('already has the name Open', implode(pfb_feed_save(self::post(['id' => self::OPEN, 'variant' => 'on', 'name' => 'Open']), 'ipv4')['errors']));

		$this->assertSame([], pfb_feed_save(self::post(['id' => $saved['id'], 'name' => 'Mirror']), 'ipv4')['errors']);
		$this->assertSame([self::OPEN, 'Mirror'], [self::stored()[2]['catalog_feed'], self::stored()[2]['name']], 'it stays a version of the catalog feed');
	}

	#[TestWith([['name' => 'Typed'], 'already has the name Typed'])]
	#[TestWith([['name' => 'Germany'], 'The group A already has an entry with the name Germany'])]
	#[TestWith([['url' => ''], 'Address must not be empty'])]
	#[TestWith([['url' => 'https://a.example/"x'], 'quotation marks'])]
	#[TestWith([['url' => 'ftp://a.example/l'], 'Address: the source is not allowed: its scheme'])]
	#[TestWith([['url' => 'https://a.example/_API_KEY_'], 'your own key'])]
	#[TestWith([['script_pre' => 'ip_pre_none.star'], 'ip_pre_none.star is not available'])]
	#[TestWith([['srcint' => 'em9'], 'interface'])]
	#[TestWith([['credential' => 'none', 'url' => 'https://a.example/{token}'], 'none'])]
	#[TestWith([['schedule_override' => 'on', 'schedule_hour' => '24'], 'Schedule hour'])]
	#[TestWith([['id' => 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'], 'does not exist any more'])]
	public function testARefusedFeedStoresNothing(array $post, string $why): void
	{
		self::store([self::own(), self::typed()], ['A' => [self::use(self::OWN), ['kind' => 'country', 'state' => 'Enabled', 'code' => 'DE', 'name' => 'Germany']]]);
		$before = $GLOBALS['config'];
		$saved = pfb_feed_save(self::post($post + ['id' => self::OWN]), 'ipv4');
		$this->assertStringContainsString($why, implode("\n", $saved['errors']));
		$this->assertSame($before, $GLOBALS['config']);
		$this->assertArrayNotHasKey('pfb_test_write_config_calls', $GLOBALS);
	}

	/** A feed that no group has on may wait for its key. */
	public function testAFeedThatIsOffMayLackItsCredentials(): void
	{
		self::store([self::own()], ['A' => [self::use(self::OWN, ['state' => 'Disabled'])]]);
		$this->assertSame([], pfb_feed_save(self::post(['id' => self::OWN, 'credential' => 'none', 'url' => 'https://a.example/{token}']), 'ipv4')['errors']);
		$this->assertSame('none', self::stored()[0]['credential']);
	}

	/** Core has the last word on a typed text; an answer that is no verdict leaves it to the page. */
	public function testCoreRefusesAText(): void
	{
		self::store([self::own()], ['A' => [self::use(self::OWN)]]);
		$before = $GLOBALS['config'];
		$fault = static fn(string $code, array $params, string $field = 'changes.feeds/ipv4.feeds[1].text'): array => ['field' => $field, 'message' => 'm', 'code' => $code, 'params' => $params];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			$fault('typed_line', ['line' => 2, 'value' => 'a/b']), $fault('typed_other_family', ['line' => 3, 'value' => '2001:db8::1']), $fault('typed_as_number', ['line' => 4, 'value' => 'AS1']),
			$fault('unknown_country', ['country' => 'XX'], 'changes.feeds/ipv4.groups[0].entries[0].ref'), $fault('other', [], 'changes')]]], 'error' => NULL];
		$post = self::post(['new' => 'typed', 'text' => "1.1.1.1\na/b"]);
		$this->assertSame(['New: line 2: a/b is no address, network, range or domain name.', 'New: line 3: 2001:db8::1 is of the other IP version.',
			'New: line 4: AS1 is an AS number. Add it to a group instead.', 'A: The GeoIP data has no country XX.', 'm'], pfb_feed_save($post, 'ipv4')['errors']);
		$this->assertSame($before, $GLOBALS['config']);
		[$method, $params] = $this->calls[array_key_last($this->calls)];
		$this->assertSame(['ValidateSettings', ['feeds/ipv4'], ['Mine', 'New'], ['A']],
			[$method, array_keys($params['changes']), array_column($params['changes']['feeds/ipv4']['feeds'], 'name'), array_column($params['changes']['feeds/ipv4']['groups'], 'name')]);

		$this->answers['ValidateSettings'] = ['status' => 0, 'body' => NULL, 'error' => 'down'];
		$this->assertSame([], pfb_feed_save($post, 'ipv4')['errors']);
	}

	public function testAFailedWriteIsAnError(): void
	{
		$GLOBALS['pfb_test_write_config_result'] = -1;
		$this->assertStringContainsString('could not be written', implode(pfb_feed_save(self::post(), 'ipv4')['errors']));
		$this->assertNotContains('SettingsChanged', array_column($this->calls, 0));
	}

	public function testOnlyAFeedThatNoGroupHasIsDeleted(): void
	{
		self::store([self::own(), self::typed()], ['A' => [self::use(self::OWN, ['state' => 'Disabled'])], 'B' => [self::use(self::OWN)]]);
		$this->assertSame(['Mine is still in these groups: A, B. Remove it from them first.'], pfb_feed_delete('ipv4', self::OWN));
		$this->assertSame([], pfb_feed_delete('ipv4', self::TYPED));
		$this->assertSame([self::OWN], array_column(self::stored(), 'id'));
		$this->assertSame(['This feed does not exist any more.'], pfb_feed_delete('ipv4', self::TYPED));
	}

	public function testTheProvidersOfCategories(): void
	{
		$providers = pfb_category_providers();
		$this->assertSame(['ut1'], array_keys($providers));
		$this->assertSame('UT1', $providers['ut1']['title']);
		$this->assertSame(['name' => 'Adult (XXX)', 'info' => '[ Large ] Adult site from erotic to hard pornography.'], $providers['ut1']['categories']['adult']);
		$this->assertStringContainsString('érotique', pfb_category_providers('FR')['ut1']['categories']['adult']['info']);
		$this->assertStringContainsString('Adult site', pfb_category_providers('XX')['ut1']['categories']['adult']['info'], 'English where the language has none');
		$this->assertStringContainsString('UT1', pfb_dnsbl_group_name_reserved_error('UT1'));
		$this->assertSame(['', ''], [pfb_dnsbl_group_name_reserved_error('UT1_mine'), pfb_dnsbl_group_name_reserved_error('Shallalist')]);
	}

	public function testTheSearchFindsEverythingThatAGroupCanHave(): void
	{
		self::store([self::own(), self::typed(), self::own(['id' => self::OPEN, 'name' => 'Opened'])]);
		$this->answers['GetGeoISOs'] = ['status' => 200, 'body' => ['isos' => 'DE [ Germany ],DE_rep [ Germany ],FR [ France ],Africa [Continent]'], 'error' => NULL];
		$this->answers['SearchASN'] = ['status' => 200, 'body' => ['asns' => ['AS64500 [ Example Net ]', 'nonsense']], 'error' => NULL];
		$values = static fn(string $term, string $gtype = 'ipv4'): array => array_column(pfb_group_entry_search($gtype, $term), 'label', 'value');
		$this->assertSame(['feed|' . self::OWN => 'Feed: Mine'], array_slice($values('mine.ex'), 0, 1));
		$this->assertSame(['feed|' . self::OPEN => 'Feed: Opened'], array_slice($values('open'), 0, 1), 'a stored catalog feed is offered once, with its own name');
		$this->assertSame(['feed|' . self::TYPED => 'Custom Source: Typed'], array_slice($values('typed'), 0, 1));
		$this->assertSame('Predefined feed: Keyed', $values('keyed')['feed|' . self::KEYED]);
		$german = $values('germ');
		$this->assertSame(['country|DE' => 'Country: Germany (DE)', 'country|DE_rep' => 'Country: Germany (DE_rep)'], array_slice($german, 0, 2));
		$this->assertStringContainsString('AS64500 Example Net', $values('example net')['asn|AS64500']);
		$this->calls = [];
		$this->assertCount(5, $values(''), 'feeds only, without a term');
		$this->assertSame([], $this->calls);
		$this->assertArrayHasKey('category|ut1/adult', $values('pornography', 'dnsbl'));
		$this->assertSame(['feed|' . self::DOMAINS], array_keys($values('domains list', 'dnsbl')));
	}

	/** @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: list<string>} */
	private static function entries(array $post, array $items = [], array $feeds = [], string $gtype = 'ipv4'): array
	{
		return pfb_group_entries_posted($post, $gtype, $items, $feeds, ['pre' => ['ip_pre_mine.star' => 'ip_pre_mine.star'], 'post' => []], 'Weekly');
	}

	public function testTheEntriesOfAGroupInThePostedOrder(): void
	{
		[$items, $feeds, $errors] = self::entries(['entry-4' => 'asn|AS64500', 'state-4' => 'Enabled', 'name-4' => 'Net', 'script_pre-4' => 'ip_pre_mine.star', 'entry-0' => 'feed|' . self::OWN,
			'state-0' => 'Disabled', 'entry-7' => 'country|DE', 'state-7' => 'Enabled', 'entry-8' => 'feed|' . self::OPEN, 'state-8' => 'Enabled', 'entry-9' => 'feed|' . self::OPEN], [], [self::own()]);
		$this->assertSame([], $errors);
		$this->assertEquals([['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS64500', 'name' => 'Net', 'script_pre' => 'ip_pre_mine.star'], self::use(self::OWN, ['state' => 'Disabled']),
			['kind' => 'country', 'state' => 'Enabled', 'code' => 'DE', 'name' => 'DE'], self::use(self::OPEN)], $items);
		$this->assertSame([self::OWN, self::OPEN], array_column($feeds, 'id'), 'the catalog feed is stored now, once');
		$this->assertSame('Weekly', $feeds[1]['cron']);
	}

	public function testTheEntriesOfADnsblGroup(): void
	{
		[$items, , $errors] = self::entries(['entry-0' => 'category|ut1/adult', 'action-0' => 'Permit', 'entry-1' => 'feed|' . self::DOMAINS, 'action-1' => 'x', 'entry-2' => 'category|ut1/gone', 'state-2' => 'Disabled'],
			[['kind' => 'category', 'provider' => 'ut1', 'category' => 'gone', 'state' => 'Enabled', 'action' => 'Deny']], [], 'dnsbl');
		$this->assertSame([], $errors, 'a stored category stays when the provider drops it');
		$this->assertEquals([['kind' => 'category', 'state' => 'Enabled', 'action' => 'Permit', 'provider' => 'ut1', 'category' => 'adult'], self::use(self::DOMAINS, ['action' => 'Deny']),
			['kind' => 'category', 'state' => 'Disabled', 'action' => 'Deny', 'provider' => 'ut1', 'category' => 'gone']], $items);
	}

	#[TestWith([['entry-0' => 'category|ut1/adult'], 'cannot be added'])]
	#[TestWith([['entry-0' => 'asn|64500'], 'cannot be added'])]
	#[TestWith([['entry-0' => 'feed|cccccccc-cccc-4ccc-8ccc-cccccccccccc'], 'does not exist any more'])]
	#[TestWith([['entry-0' => 'feed|' . self::ASK], 'Ask: Replace'])]
	#[TestWith([['entry-0' => 'country|DE', 'name-0' => 'Mine', 'entry-1' => 'feed|' . self::OWN], 'Two entries have the name Mine'])]
	#[TestWith([['entry-0' => 'country|DE', 'name-0' => 'a b'], 'letters, digits'])]
	#[TestWith([['entry-0' => 'country|DE', 'script_post-0' => 'ip_post_no.star'], 'ip_post_no.star is not available'])]
	public function testAnEntryThatAGroupCannotHave(array $post, string $why): void
	{
		$this->assertStringContainsString($why, implode("\n", self::entries($post, [], [self::own()])[2]));
	}

	public function testAnEntryThatIsOffNeedsNothing(): void
	{
		$GLOBALS['pfb']['maxmind_key'] = '';
		$this->assertSame([], self::entries(['entry-0' => 'feed|' . self::ASK, 'state-0' => 'Disabled', 'entry-1' => 'country|DE', 'state-1' => 'Disabled'])[2]);
		$this->assertStringContainsString('MaxMind', implode(self::entries(['entry-1' => 'country|DE'])[2]));
		$this->assertStringContainsString('ut1/none', implode(self::entries(['entry-0' => 'category|ut1/none'], [], [], 'dnsbl')[2]));
	}
}
