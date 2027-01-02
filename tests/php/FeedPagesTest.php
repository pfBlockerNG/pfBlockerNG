<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6119 -- what the pages of feeds and groups make of a posted form, what they refuse, and what they store. */
#[CoversFunction('pfb_category_choices')]
#[CoversFunction('pfb_category_provider_uses')]
#[CoversFunction('pfb_category_providers')]
#[CoversFunction('pfb_category_providers_on')]
#[CoversFunction('pfb_category_settings_save')]
#[CoversFunction('pfb_dnsbl_blacklist_frequency')]
#[CoversFunction('pfb_custom_source_add')]
#[CoversFunction('pfb_custom_source_posted')]
#[CoversFunction('pfb_custom_source_remove')]
#[CoversFunction('pfb_custom_sources')]
#[CoversFunction('pfb_custom_sources_of')]
#[CoversFunction('pfb_dnsbl_group_name_reserved_error')]
#[CoversFunction('pfb_ip_group_name_reserved_error')]
#[CoversFunction('pfb_failed_item_link')]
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
#[CoversFunction('pfb_catalog_frequencies')]
#[CoversFunction('pfb_feed_use_links')]
#[CoversFunction('pfb_feed_address_html')]
#[CoversFunction('pfb_feeds_rows_html')]
#[CoversFunction('pfb_group_entries')]
#[CoversFunction('pfb_feeds_write')]
#[CoversFunction('pfb_group_choices')]
#[CoversFunction('pfb_group_other_settings')]
#[CoversFunction('pfb_group_prefill')]
#[CoversFunction('pfb_group_row_html')]
#[CoversFunction('pfb_group_rows_posted')]
#[CoversFunction('pfb_group_rows_stored')]
#[CoversFunction('pfb_group_rule_errors')]
#[CoversFunction('pfb_group_save')]
#[CoversFunction('pfb_group_settings_shown')]
#[CoversFunction('pfb_group_entry_search')]
#[CoversFunction('pfb_group_new_list')]
#[CoversFunction('pfb_group_new_ref')]
#[CoversFunction('pfb_group_entry_name')]
#[CoversFunction('pfb_policy_clients_renamed')]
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
	private int $waited = 0;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_pages_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => "{$this->dir}/feeds.bundle", 'core_settings_failed' => "{$this->dir}/failed", 'pending_marker' => "{$this->dir}/pending", 'geoip_provider' => 'maxmind', 'maxmind_key' => 'k', 'maxmind_account' => '1', 'asn_token' => '', 'dnsbl_policy_legacy' => FALSE, 'dnsbl_global_mode' => PfbDnsblGlobalMode::Default,
			'dnsbl_block_response' => 'null', 'dnsbl_block_log' => TRUE] + $GLOBALS['pfb'];
		$feed = static fn(string $id, string $header, string $url, array $more = []): array => ['id' => $id, 'header' => $header, 'url' => $url, 'feed' => "The {$header} list"] + $more;
		$group = static fn(string $cron, array ...$feeds): array => ['description' => ['i18n' => 'd'], 'cron' => $cron, 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group('EveryDay', $feed(self::OPEN, 'Open', 'https://open.example/l', ['script' => 'ip_pre_pfB_Open.star']),
				$feed(self::KEYED, 'Keyed', 'https://keyed.example/{token}', ['credential' => 'paid']), $feed(self::ASK, 'Ask', 'https://ask.example/?k=_API_KEY_'))],
			'ipv6' => [], 'dnsbl' => ['D' => $group('Weekly', $feed(self::DOMAINS, 'Domains', 'https://domains.example/l'))]], ['en' => ['d' => 'D']]));
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params = [], int $timeout = 0): array {
			$this->calls[] = [$method, $params];
			$this->waited = $timeout;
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
	#[TestWith(['0', '100 characters at most, and cannot be 0'])]
	#[TestWith(['aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '100 characters at most'])]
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

	/** Issue #6571: in a DNSBL group that only allows, or only hides IPv6 addresses, the new feed does the same, or blocks if it cannot have that action. */
	#[TestWith([[], 'Deny'])]
	#[TestWith([['Permit'], 'Permit'])]
	#[TestWith([['Permit', 'Permit'], 'Permit'])]
	#[TestWith([['Permit', 'Deny'], 'Deny'])]
	#[TestWith([['Permit', 'NoAAAA'], 'Deny'])]
	#[TestWith([['Permit', NULL], 'Deny'])]
	#[TestWith([['NoAAAA'], 'NoAAAA'])]
	#[TestWith([['NoAAAA'], 'NoAAAA', ['contentkind' => 'tlds', 'text' => 'example']])]
	#[TestWith([['NoAAAA'], 'Deny', ['contentkind' => 'regex']])]
	#[TestWith([['NoAAAA'], 'Deny', ['new' => 'download']])]
	#[TestWith([['Permit'], 'Permit', ['new' => 'download']])]
	public function testANewFeedTakesTheActionThatAllEntriesOfTheGroupHave(array $actions, string $want, array $post = []): void
	{
		$ids = [self::OWN, self::TYPED];
		$entries = [];
		foreach ($actions as $n => $action) {
			$entries[] = self::use($ids[$n], ['state' => $n === 0 ? 'Disabled' : 'Enabled'] + ($action === NULL ? [] : ['action' => $action]));	// one that is off counts too
		}
		self::store([self::typed('a.example', ['id' => self::OWN, 'name' => 'Mine']), self::typed('b.example')], ['B' => [], 'A' => $entries], 'dnsbl');
		$saved = pfb_feed_save(self::post($post + ['new' => 'typed', 'text' => 'ads.example', 'groups' => ['A', 'B']]), 'dnsbl');
		$this->assertSame([], $saved['errors']);
		$items = array_column(config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config'), 'item', 'aliasname');
		$this->assertEquals(self::use($saved['id'], ['action' => $want]), end($items['A']));
		$this->assertSame($entries, array_slice($items['A'], 0, -1), 'the other entries stay');
		$this->assertSame('Deny', $items['B'][0]['action'], 'a group without entries blocks');
	}

	/** Issue #6571: the page says which action the feed gets in the chosen DNSBL groups; an IP group has none. */
	public function testThePageSaysWhichActionANewFeedGets(): void
	{
		foreach (['dnsbl' => TRUE, 'ipv4' => FALSE] as $gtype => $says) {
			self::store([], ['A' => []], $gtype);
			$this->assertSame($says, str_contains(self::text(self::page('feed_edit', ['type' => $gtype])), 'the feed gets the action that all entries of that group have'), $gtype);
		}
		self::store([self::own(['id' => self::DOMAINS, 'name' => 'Domains'])], ['A' => [self::use(self::DOMAINS)]], 'dnsbl');
		$variant = self::text(self::page('feed_edit', ['type' => 'dnsbl', 'id' => self::DOMAINS, 'variant' => 'on']));
		$this->assertStringContainsString('The groups that use your version', $variant);
		$this->assertStringNotContainsString('all entries of that group have', $variant, 'an own version keeps the action of the feed it replaces');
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

	/** Issue #6162: a DNSBL source is a list of domains, of regular expressions or of TLDs; the cell is there for the last two alone. */
	public function testACustomSourceOfAnotherContent(): void
	{
		foreach (['regex', 'tlds'] as $content) {
			self::store([], [], 'dnsbl');
			$text = $content === 'regex' ? "^ads[0-9]+\\. # Ads\n  a\\#b" : 'xyz # spam';
			$saved = pfb_feed_save(self::post(['new' => 'typed', 'text' => $text, 'contentkind' => $content]), 'dnsbl');
			$this->assertSame([], $saved['errors']);
			$this->assertEquals([['id' => $saved['id'], 'name' => 'New', 'text' => base64_encode($text), 'content' => $content, 'state' => 'Enabled']], self::stored('dnsbl'));
			$page = self::page('feed_edit', ['type' => 'dnsbl', 'id' => $saved['id']]);
			$this->assertSame($content, $page->querySelector('[name=contentkind] option[selected]')->getAttribute('value'));

			$typed = self::stored('dnsbl');
			foreach (['domains', 'other', ['regex'], NULL] as $posted) {
				self::store($typed, [], 'dnsbl');
				$this->assertSame([], pfb_feed_save(self::post(['id' => $saved['id'], 'text' => 'ads.example', 'contentkind' => $posted]), 'dnsbl')['errors']);
				$this->assertArrayNotHasKey('content', self::stored('dnsbl')[0]);
			}
		}
		pfb_feed_save(self::post(['new' => 'typed', 'text' => '192.0.2.1', 'contentkind' => 'regex']), 'ipv4');
		$this->assertArrayNotHasKey('content', self::stored()[0], 'an IP source is a list of addresses');
		$this->assertNull(self::page('feed_edit', ['type' => 'ipv4', 'new' => PFB_FEED_TYPED])->querySelector('[name=contentkind]'));
		$this->assertNull(self::page('feed_edit', ['type' => 'dnsbl'])->querySelector('[name=contentkind]'), 'nor has a download one');
	}

	/** What Core says of a line is told in words of the kind of content that the user chose. */
	public function testCoreRefusesALineOfAnotherContent(): void
	{
		$fault = static fn(string $code, array $params): array => ['field' => 'changes.feeds/dnsbl.feeds[0].text', 'message' => 'm', 'code' => $code, 'params' => $params];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			$fault('typed_line', ['line' => 2, 'value' => 'a/b']), $fault('typed_regex', ['line' => 3, 'detail' => 'missing closing )']), $fault('typed_regex_too_long', ['line' => 4, 'max' => 200])]]], 'error' => NULL];
		$errors = static fn(string $content): array => pfb_feed_save(self::post(['new' => 'typed', 'text' => 'x', 'contentkind' => $content]), 'dnsbl')['errors'];
		$rest = ['New: Line 3 is not a regular expression that DNSBL can use: missing closing )', 'New: Line 4 is longer than 200 characters. Limit Regex Length to 200 Characters on DNS > DNSBL refuses it.'];
		$this->assertSame(['New: Line 2: "a/b" is not a domain name or a rule that DNSBL can use.', ...$rest], $errors('domains'));
		$this->assertSame(['New: Line 2: "a/b" is not a top-level domain.', ...$rest], $errors('tlds'));
		$this->assertSame(['New: Line 2: "a/b" has a character that a regular expression cannot have.', ...$rest], $errors('regex'));
	}

	/** Issue #6462: the other refusals of Core are told in the language of the interface too. */
	public function testCoreRefusesAFeedInTheLanguageOfTheInterface(): void
	{
		config_set_path('system/language', 'fr');
		$fault = static fn(string $code, array $params): array => ['field' => 'changes.feeds/ipv4.feeds[0].name', 'message' => 'm', 'code' => $code, 'params' => $params];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			$fault('unknown_asn', ['asn' => 'AS64500']), $fault('unknown_country', ['country' => 'XX'])]]], 'error' => NULL];
		$this->assertSame(["New: AS64500 est absent des données ASN.", "New: Pays absent des données GeoIP\u{a0}: XX."],
			pfb_feed_save(self::post(['new' => 'typed', 'text' => '192.0.2.1']), 'ipv4')['errors']);
	}

	/** A fault that is no object, which only a broken Core sends, is no PHP error. */
	public function testAFaultOfABrokenCoreIsNoError(): void
	{
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => ['broken']]], 'error' => NULL];
		$this->assertCount(1, pfb_feed_save(self::post(['new' => 'typed', 'text' => '192.0.2.1']), 'ipv4')['errors']);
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

	/** The mark $key below a feed's name, on a line of its own behind the warning icon. */
	private static function tlsMark(string $key): string
	{
		return '<div><i class="fa-solid fa-triangle-exclamation text-warning" aria-hidden="true"></i> ' . pfb_text_html($key) . '</div>';
	}

	/** Issue #6582: each of the two TLS settings alone, of a feed of the user's and of the catalog, with either Download Mode; one that is off has no cell. */
	public function testTheTlsSettingsOfAFeed(): void
	{
		foreach ([self::OWN, self::OPEN] as $id) {
			foreach ([['skip_cert' => 'on'], ['old_tls' => 'on', 'state' => 'Hold'], ['skip_cert' => 'on', 'old_tls' => 'on'], [], ['skip_cert' => 'yes', 'old_tls' => ['on']]] as $n => $posted) {
				self::store([self::own(['id' => $id, 'old_tls' => 'on'])]);
				$this->assertSame([], pfb_feed_save(self::post($posted + ['id' => $id]), 'ipv4')['errors']);
				$want = $n === 4 ? [] : array_diff_key($posted, ['state' => 0]);
				$this->assertEquals($want, array_intersect_key(self::stored()[0], ['skip_cert' => 0, 'old_tls' => 0]));
				$page = self::page('feed_edit', ['type' => 'ipv4', 'id' => $id]);
				foreach (['skip_cert', 'old_tls'] as $cell) {
					$box = $page->querySelector("[name={$cell}]");
					$this->assertSame([isset($want[$cell]), FALSE], [$box->hasAttribute('checked'), $box->hasAttribute('disabled')], $cell);
					$this->assertSame(pfb_text('common.enable'), trim($box->closest('label')->textContent), 'pfSense shows markup in a label as text');
				}
				$this->assertSame([2, 0], [count($page->querySelectorAll('.pfb-tls-none[style="display: none"]')), count($page->querySelectorAll('.pfb-tls-help[style]'))], 'the warnings show');
				$this->assertCount(2, $page->querySelectorAll('.pfb-tls-help > i.fa-triangle-exclamation + .text-danger'), 'each warning has its icon');
				$this->assertSame(['Enabled', 'Hold'], array_map(static fn($o): string => $o->getAttribute('value'), iterator_to_array($page->querySelectorAll('[name=state] option'))));
				$marks = pfb_feeds_rows_html('ipv4');
				$this->assertSame([isset($want['skip_cert']), isset($want['old_tls'])], [str_contains($marks, self::tlsMark('feed.skip_cert.mark')), str_contains($marks, self::tlsMark('feed.old_tls.mark'))]);
			}
		}
		$typed = self::page('feed_edit', ['type' => 'ipv4', 'new' => PFB_FEED_TYPED]);
		$this->assertNull($typed->querySelector('[name=skip_cert], [name=old_tls]'), 'what is typed is not downloaded');
	}

	/** Issue #6582: neither goes with a credential set. The page greys both out, and a save that has both all the same is refused with the page's words. */
	public function testNoTlsSettingGoesWithACredentialSet(): void
	{
		config_set_path(PFB_SECTIONS['credentials'], [['id' => 'paid', 'item' => [['name' => 'token', 'value' => 'v']]]]);
		$set = ['url' => 'https://mine.example/{token}', 'credential' => 'paid'];
		foreach ([self::OWN => $set, self::KEYED => []] as $id => $more) {
			foreach (['skip_cert', 'old_tls'] as $cell) {
				self::store([self::own(['id' => $id])]);
				$refused = pfb_feed_save(self::post([$cell => 'on', 'id' => $id] + $more), 'ipv4')['errors'];
				$this->assertSame([pfb_text('feed.tls.credential_set')], $refused);
			}
			$this->assertSame([], pfb_feed_save(self::post(['id' => $id] + $more), 'ipv4')['errors']);
			self::store([['skip_cert' => 'on', 'old_tls' => 'on'] + self::stored()[0]]);
			$page = self::page('feed_edit', ['type' => 'ipv4', 'id' => $id]);
			foreach (['skip_cert', 'old_tls'] as $cell) {
				$box = $page->querySelector("[name={$cell}]");
				$this->assertSame([FALSE, TRUE], [$box->hasAttribute('checked'), $box->hasAttribute('disabled')], $cell);
			}
			$this->assertSame([pfb_text('feed.skip_cert.set'), pfb_text('feed.old_tls.set')], array_map(static fn($why): string => $why->textContent, iterator_to_array($page->querySelectorAll('.pfb-tls-none'))), 'each says its own reason');
			$this->assertSame([2, 0], [count($page->querySelectorAll('.pfb-tls-help[style="display: none"]')), count($page->querySelectorAll('.pfb-tls-none[style]'))], 'the reasons show, not the warnings');
			$this->assertStringNotContainsString(pfb_text_html('feed.old_tls.mark'), pfb_feeds_rows_html('ipv4'), 'nothing of it holds for such a feed');
		}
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

	/** The page hides the headers and the authentication of a feed without a credential set, so what they hold does not count. */
	public function testAFeedWithoutACredentialSetHasNoHeaders(): void
	{
		self::store([self::own(['credential' => 'paid', 'headers' => 'X-List: full'])]);
		$this->assertSame([], pfb_feed_save(self::post(['id' => self::OWN, 'credential' => '', 'auth' => 'none', 'headers' => 'X-List: full']), 'ipv4')['errors']);
		$this->assertArrayNotHasKey('headers', self::stored()[0]);
	}

	/** A refused save of a predefined feed still shows what the form does not post. A Custom Source without a frequency is offered the usual one. */
	public function testTheEditorShowsWhatItsFormDoesNotPost(): void
	{
		self::store([pfb_feed_of_catalog(pfb_catalog_feeds('ipv4')[self::KEYED], 'EveryDay', []), pfb_feed_of_catalog(pfb_catalog_feeds('ipv4')[self::OPEN], 'EveryDay', []), array_diff_key(self::typed(), ['cron' => 0])]);
		$refused = static fn(string $id): Dom\HTMLDocument => self::page('feed_edit', ['type' => 'ipv4', 'id' => $id], ['save' => '1', 'type' => 'ipv4', 'id' => $id] + self::post(['name' => 'a b']));
		$this->assertStringContainsString('Name can only have', self::text($refused(self::OPEN)));
		$this->assertStringContainsString('ip_pre_pfB_Open.star', self::text($refused(self::OPEN)));
		$this->assertNotNull($refused(self::KEYED)->querySelector('a[href="' . pfb_credential_set_url('paid') . '"]'));
		$this->assertSame('Weekly', self::select(self::page('feed_edit', ['type' => 'ipv4', 'id' => self::TYPED]), 'cron')['chosen']);
	}

	/** Core has the last word on a typed text. */
	public function testCoreRefusesAText(): void
	{
		self::store([self::own()], ['A' => [self::use(self::OWN)]]);
		$before = $GLOBALS['config'];
		$fault = static fn(string $code, array $params, string $field = 'changes.feeds/ipv4.feeds[1].text'): array => ['field' => $field, 'message' => 'm', 'code' => $code, 'params' => $params];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			$fault('typed_line', ['line' => 2, 'value' => 'a/b']), $fault('typed_other_family', ['line' => 3, 'value' => '2001:db8::1']), $fault('typed_as_number', ['line' => 4, 'value' => 'AS1']),
			$fault('typed_exempt_size', ['line' => 5, 'min' => 8, 'max' => 32, 'value' => '10.0.0.0/7']),
			$fault('unknown_country', ['country' => 'XX'], 'changes.feeds/ipv4.groups[0].entries[0].ref'), $fault('unknown_asn', ['asn' => 'AS9'], 'changes.feeds/ipv4.groups[0].entries[1].ref'),
			$fault('unknown_category', ['category' => 'ut1/none'], 'changes.feeds/ipv4.groups[0].entries[2].ref'), $fault('other', [], 'changes')]]], 'error' => NULL];
		$post = self::post(['new' => 'typed', 'text' => "1.1.1.1\na/b"]);
		$this->assertSame(['New: Line 2: "a/b" is not an address, a network, a range or a domain name.', 'New: Line 3: "2001:db8::1" is of the other IP version.',
			'New: Line 4: "AS1" is an AS number. Add it to a group instead.', 'New: Line 5: "10.0.0.0/7" is outside the size that a group with the action Exempt takes: /8 to /32.',
			'A: The GeoIP data has no country XX.', 'A: AS9 is not in the ASN data.', 'A: The category ut1/none does not exist.', 'm'], pfb_feed_save($post, 'ipv4')['errors']);
		$this->assertSame($before, $GLOBALS['config']);
		[$method, $params] = $this->calls[array_key_last($this->calls)];
		$this->assertSame(['ValidateSettings', ['feeds/ipv4'], ['Mine', 'New'], ['A']],
			[$method, array_keys($params['changes']), array_column($params['changes']['feeds/ipv4']['feeds'], 'name'), array_column($params['changes']['feeds/ipv4']['groups'], 'name')]);
	}

	/** Issue #6793: a check that did not run is no pass. */
	#[TestWith([['status' => 0, 'body' => NULL, 'error' => 'the pfBlockerNG service did not answer: Timeout was reached'],
		'pfBlockerNG could not check your entries, so nothing was saved: the pfBlockerNG service did not answer: Timeout was reached'])]
	#[TestWith([['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'not now']], 'error' => NULL],
		'pfBlockerNG could not check your entries, so nothing was saved: unavailable: not now'])]
	#[TestWith([['status' => 413, 'body' => ['error' => ['code' => 'payload_too_large', 'message' => 'the request body is larger than 16777216 bytes']], 'error' => NULL],
		'The Custom Lists of this type are too large together, so nothing was saved. Make them shorter, or host a large list on a server and add it as a feed.'])]
	public function testASaveThatCoreDidNotCheckIsRefused(array $answer, string $says): void
	{
		$before = self::stored('ipv4');
		$this->answers['ValidateSettings'] = $answer;
		$post = self::post(['new' => 'typed', 'text' => '1.1.1.1']);
		$this->assertSame([$says], pfb_feed_save($post, 'ipv4')['errors']);
		$this->assertSame(30, $this->waited, 'a large list takes Core some seconds');
		$this->assertSame([], pfb_feed_text_diagnostics($post + ['type' => 'ipv4']), 'the live check marks nothing');
		$this->assertSame(PFB_CORE_VALIDATE_TIMEOUT, $this->waited, 'the live check does not hold a PHP worker');
		$this->assertSame($before, self::stored('ipv4'));

		$this->answers['ValidateSettings'] = ['status' => 200, 'body' => [], 'error' => NULL];
		$this->assertSame([], pfb_feed_save($post, 'ipv4')['errors']);
		$this->assertNotSame($before, self::stored('ipv4'));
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
		$this->answers['ValidateSettings'] = ['status' => 0, 'body' => NULL, 'error' => 'down'];
		$this->assertSame([], pfb_feed_delete('ipv4', self::TYPED), 'a removal has no lines to check');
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
		$this->assertSame(pfb_text('group.error.name_reserved', ['name' => 'DNSBLIP']), pfb_ip_group_name_reserved_error('DNSBLIP'));
		$this->assertSame(pfb_text('group.error.name_reserved', ['name' => 'Africa']), pfb_ip_group_name_reserved_error('Africa'));
		$this->assertSame('', pfb_ip_group_name_reserved_error('DNSBLIP_mine'));
		foreach (['DoT_Block' => TRUE, 'DoT_Block_LAN' => TRUE, 'DNS_Redirect' => TRUE, 'DNS_Redirect_x' => TRUE, 'DoT_Blocked' => FALSE, 'My_DoT_Block' => FALSE, 'DNS_Redirects' => FALSE] as $name => $reserved) {
			$this->assertSame($reserved ? pfb_text('group.error.name_reserved', ['name' => $name]) : '', pfb_ip_group_name_reserved_error($name), 'issue #5532: the start of a description that DoT/DoQ Block or DNS Redirect takes for its own rule');
		}
	}

	/** Issue #6714: the user first says what to add, and the search field finds only that. */
	public function testTheSearchFindsWhatTheUserChose(): void
	{
		self::store([self::own(), self::typed(), self::own(['id' => self::OPEN, 'name' => 'Opened'])]);
		$this->answers['GetGeoISOs'] = ['status' => 200, 'body' => ['isos' => 'DE [ Germany ],DE_rep [ Germany ],FR [ France ],BQ [ Bonaire, Saint Eustatius and Saba ],Africa [Continent],Proxy_and_Satellite [GeoIP]'], 'error' => NULL];
		$this->answers['SearchASN'] = ['status' => 200, 'body' => ['asns' => ['AS64500 [ Example Net ]', 'nonsense']], 'error' => NULL];
		$found = static fn(string $kind, string $term, string $gtype = 'ipv4'): array => array_map(static fn(array $item): array => array_diff_key($item, ['action' => 0, 'noaaaa' => 0]), pfb_group_entry_search($gtype, $kind, $term));

		$this->assertSame([['value' => 'feed|' . self::OWN, 'name' => 'Mine', 'kind' => 'Feed', 'notes' => ['address: <code>https://mine.example/l</code>']]], $found('feed', 'mine.ex'));
		$opened = [['value' => 'feed|' . self::OPEN, 'name' => 'The Open list', 'kind' => 'Feed', 'notes' => ['short name: <code>Opened</code>', 'address: <code>https://open.example/l</code>']]];
		$this->assertSame($opened, $found('feed', 'open'), 'a stored catalog feed is offered once, with the name that the Feeds page shows');
		$this->assertSame($opened, $found('feed', 'opened'), 'the name in the logs finds it too, and changes nothing in what is shown');
		$this->assertSame([['value' => 'feed|' . self::KEYED, 'name' => 'The Keyed list', 'kind' => 'Predefined feed, added with this group', 'tag' => 'Predefined', 'notes' => ['short name: <code>Keyed</code>', 'Account needed']]], $found('feed', 'keyed'));
		self::store([self::own(['id' => self::KEYED, 'name' => 'Keyed', 'url' => 'https://keyed.example/{token}'])]);
		$this->assertSame('Account needed', $found('feed', 'keyed')[0]['notes'][2] ?? '', 'a stored one says so too, as long as it has no credential set');
		self::store([self::own(['catalog_feed' => self::KEYED, 'url' => 'https://keyed.example/{token}', 'credential' => 'paid'])]);
		$this->assertContains('Account needed', $found('feed', 'mine')[0]['notes'], 'and so does an own version of it');
		self::store([self::own(), self::typed()]);
		$this->assertSame([], $found('feed', 'typed'), 'a Custom List has a choice of its own');
		self::store([self::own(['id' => self::ASK, 'name' => 'Ask', 'url' => 'https://ask.example/?k=SECRET'])]);
		$this->assertSame(['short name: <code>Ask</code>', 'address: <code>https://ask.example/?k=_API_KEY_</code>'], $found('feed', 'ask')[0]['notes'], 'not the key that the user typed');
		self::store([self::own(['name' => 'Asked', 'catalog_feed' => self::ASK, 'url' => 'https://ask.example/?k=SECRET']), self::own(['id' => self::TYPED, 'name' => 'The Ask list', 'catalog_feed' => self::ASK, 'url' => ''])]);
		$this->assertSame([['The Ask list (Asked)', ['address: <code>https://ask.example/?k=_API_KEY_</code>']], ['The Ask list', []]], array_map(static fn(array $i): array => [$i['name'], $i['notes']], array_slice($found('feed', 'the ask'), 0, 2)),
			'nor in an own version of the feed; one name is not said twice, and an upgrade can leave a feed without an address');
		$this->assertStringNotContainsString('SECRET', pfb_feeds_rows_html('ipv4'));
		self::store([self::own(), self::typed()]);
		$this->assertSame([['value' => 'feed|' . self::TYPED, 'name' => 'Typed', 'kind' => 'Custom List']], $found('list', ''));

		$this->assertSame([['value' => 'country|DE', 'name' => 'DE', 'kind' => 'Country', 'ref' => 'Germany (DE)', 'title' => 'Germany', 'notes' => ['code: <code>DE</code>']], ['value' => 'country|DE_rep', 'name' => 'DE_rep', 'kind' => 'Country', 'ref' => 'Germany (DE_rep)', 'title' => 'Germany', 'notes' => ['code: <code>DE_rep</code>']]], $found('country', 'germ'));
		$this->assertSame(['country|DE_rep'], array_column($found('country', 'de_REP'), 'value'), 'a country is found by its code too');
		$this->assertSame(['Bonaire, Saint Eustatius and Saba (BQ)'], array_column($found('country', 'bonaire'), 'ref'), 'a comma does not end a name');
		$this->assertSame([['value' => 'country|Africa', 'name' => 'Africa', 'kind' => 'Continent', 'ref' => '']], $found('country', 'africa'), 'a continent is no country');
		$this->assertSame(['GeoIP'], array_column($found('country', 'satellite'), 'kind'));
		$this->assertCount(6, $found('country', ''), 'all of them, before the user types');
		$isos = $this->answers['GetGeoISOs'];
		$this->answers['GetGeoISOs']['body']['isos'] = implode(',', array_map(static fn(int $n): string => "X{$n} [ Land {$n} ]", range(1, 500)));
		$this->assertCount(500, $found('country', ''), 'a list that ends in the middle would look complete');
		$this->answers['GetGeoISOs'] = $isos;
		$this->assertSame([['value' => 'asn|AS64500', 'name' => 'AS64500', 'kind' => 'AS Number', 'ref' => 'AS64500 Example Net', 'notes' => ['name: Example Net']]], $found('asn', 'example net'));

		$this->answers['SearchASN'] = ['status' => 200, 'body' => ['asns' => ['AS64501 [ <b> ]', 'AS64502']], 'error' => NULL];
		$this->assertSame([['name: &lt;b&gt;'], []], array_column($found('asn', 'as6450'), 'notes'), 'the page puts it in its HTML');

		$this->calls = [];
		$this->assertSame([], $found('asn', 'ex'), 'Core is asked from three characters on');
		$this->assertSame([], [...$found('country', '', 'dnsbl'), ...$found('asn', 'example', 'dnsbl'), ...$found('category', 'adult'), ...$found('', ''), ...$found('new', '')], 'what a group of the type cannot have');
		$this->assertSame([], $this->calls);

		[$adult] = $found('category', 'pornography', 'dnsbl');
		$this->assertSame(['category|ut1/adult', 'Adult (XXX)', 'Category of UT1'], [$adult['value'], $adult['name'], $adult['kind']], 'its row says what the stored one says');
		$this->assertSame(['feed|' . self::DOMAINS], array_column($found('feed', 'domains list', 'dnsbl'), 'value'));
	}

	/** Issue #6714: the panel says what is wrong with a new Custom List before it joins the table, as the editor of Custom Lists does. */
	public function testANewCustomListIsCheckedAsItsEditorDoes(): void
	{
		self::store([self::own()], ['A' => [self::use(self::OWN)]]);
		$text = "198.51.100.24 # scanner é\n203.0.113.0/24";
		$new = pfb_group_new_list(['name' => 'Scanners', 'text' => $text], 'ipv4');
		$this->assertSame(['errors' => [], 'item' => ['value' => 'new|domains|' . base64_encode($text), 'name' => 'Scanners', 'kind' => 'New Custom List, saved with this group', 'ref' => '198.51.100.24 # scanner é …', 'noaaaa' => TRUE]], $new);
		$this->assertSame([self::own()], self::stored(), 'nothing is stored yet');
		$checked = array_column($this->calls, 1, 0)['ValidateSettings']['changes']['feeds/ipv4'];
		$this->assertSame(['Mine', 'Scanners'], array_column($checked['feeds'], 'name'), 'Core sees it beside the others');

		$this->assertSame(['errors' => ['Another feed already has the name Mine.']], pfb_group_new_list(['name' => 'Mine', 'text' => $text], 'ipv4'));
		$this->assertSame(['errors' => ['Name must not be empty.']], pfb_group_new_list(['text' => $text], 'ipv4'));
		$this->assertSame(['errors' => ['Enter at least one line.']], pfb_group_new_list(['name' => 'Empty', 'text' => " \n"], 'ipv4'));
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			['field' => 'feeds[1].text', 'code' => 'typed_line', 'params' => ['line' => 2, 'value' => 'x y']]]]], 'error' => NULL];
		$this->assertSame(['errors' => ['Scanners: Line 2: "x y" is not an address, a network, a range or a domain name.']], pfb_group_new_list(['name' => 'Scanners', 'text' => "192.0.2.1\nx y"], 'ipv4'));
	}

	/** Issue #6714: two new lists may have the same lines, but a name belongs to one feed, as in the editor of Custom Lists. */
	public function testNewCustomListsAreToldApartByTheirNames(): void
	{
		self::store([self::own()]);
		$post = ['entry-0' => 'new|domains|MQ==', 'name-0' => 'Office', 'entry-1' => 'new|domains|MQ==', 'name-1' => 'Lab'];
		[$entries, $feeds, $errors] = self::entries($post, [], [self::own()]);
		$this->assertSame([[], ['Mine', 'Office', 'Lab']], [$errors, array_column($feeds, 'name')]);
		$this->assertSame(array_column(array_slice($feeds, 1), 'id'), array_column($entries, 'feed'), 'both are in the group');
		$this->assertContains('Another feed already has the name Office.', self::entries(['name-1' => 'Office'] + $post, [], [self::own()])[2]);
		$this->assertSame(['Name must not be empty.'], self::entries(['name-0' => '', 'name-1' => ''] + $post, [], [self::own()])[2]);
		$this->assertContains('Another feed already has the name Mine.', self::entries(['name-1' => 'Mine'] + $post, [], [self::own()])[2], 'renamed in the table');
	}

	/** Issue #6714: a list of regular expressions stays one, from the panel to the stored feed. */
	public function testANewDnsblListKeepsItsContent(): void
	{
		self::store([], [], 'dnsbl');
		$items = [];
		foreach (['regex' => '^ads', 'tlds' => 'xyz', 'domains' => 'ads.example'] as $content => $text) {
			$items[$content] = pfb_group_new_list(['name' => "My_{$content}", 'text' => $text, 'contentkind' => $content], 'dnsbl')['item'];
		}
		$this->assertSame(['regex' => FALSE, 'tlds' => TRUE, 'domains' => TRUE], array_map(static fn(array $i): bool => $i['noaaaa'], $items));
		$post = [];
		foreach (array_values($items) as $n => $item) {
			$post += ["entry-{$n}" => $item['value'], "name-{$n}" => $item['name'], "action-{$n}" => 'Deny'];
		}
		[$entries, $feeds, $errors] = self::entries($post, [], [], 'dnsbl');
		$this->assertSame([], $errors);
		$this->assertSame([['My_regex', '^ads', 'regex'], ['My_tlds', 'xyz', 'tlds'], ['My_domains', 'ads.example', NULL]],
			array_map(static fn(array $f): array => [$f['name'], base64_decode($f['text']), $f['content'] ?? NULL], $feeds));
		$this->assertSame(array_column($feeds, 'id'), array_column($entries, 'feed'));
		$this->assertStringContainsString('cannot be added', implode(self::entries(['entry-0' => 'new|other|MQ==', 'name-0' => 'A'], [], [], 'dnsbl')[2]));

		$with = ['feeds' => [], 'catalog' => [], 'providers' => [], 'scripts' => ['pre' => [], 'post' => []]];
		$rows = array_map(static fn(array $row): string => pfb_group_row_html('dnsbl', '0', $row, $with), pfb_group_rows_posted($post));	// a refused save shows them again
		$this->assertSame([FALSE, TRUE, TRUE], array_map(static fn(string $html): bool => str_contains($html, 'NoAAAA'), $rows));
		$this->assertStringContainsString('New Custom List, saved with this group', $rows[0]);
		$this->assertStringContainsString('<small class="pfb-entry-ref text-muted">^ads</small>', $rows[0]);
		$this->assertSame(['&lt;b&gt;' . str_repeat('x', 56) . '…'], array_map(static fn(string $text): string => preg_match('~pfb-entry-ref text-muted">(.*?)</small>~', pfb_group_row_html('dnsbl', '0', ['value' => 'new|domains|' . base64_encode($text)] + PFB_ENTRY_ROW, $with), $m) === 1 ? $m[1] : '', ['<b>' . str_repeat('x', 90)]), 'only the start of a long line, and no HTML');
		$this->assertSame('', base64_decode(self::entries(['entry-0' => 'new|domains|' . base64_encode("ads.example\x00"), 'name-0' => 'A'], [], [], 'dnsbl')[1][0]['text']), 'cleaned as in the editor of Custom Lists');
	}

	/** @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: list<string>} */
	private static function entries(array $post, array $items = [], array $feeds = [], string $gtype = 'ipv4'): array
	{
		return pfb_group_entries(pfb_group_rows_posted($post), $gtype, $items, $feeds, ['pre' => ['ip_pre_mine.star' => 'ip_pre_mine.star'], 'post' => []]);
	}

	public function testTheEntriesOfAGroupInThePostedOrder(): void
	{
		[$items, $feeds, $errors] = self::entries(['entry-4' => 'asn|AS64500', 'state-4' => 'Enabled', 'name-4' => 'Net', 'script_pre-4' => 'ip_pre_mine.star', 'entry-0' => 'feed|' . self::OWN,
			'state-0' => 'Disabled', 'entry-7' => 'country|DE', 'state-7' => 'Enabled', 'entry-8' => 'feed|' . self::OPEN, 'state-8' => 'Enabled', 'entry-9' => 'feed|' . self::OPEN], [], [self::own()]);
		$this->assertSame([], $errors);
		$this->assertEquals([['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS64500', 'name' => 'Net', 'script_pre' => 'ip_pre_mine.star'], self::use(self::OWN, ['state' => 'Disabled']),
			['kind' => 'country', 'state' => 'Enabled', 'code' => 'DE', 'name' => 'DE'], self::use(self::OPEN)], $items);
		$this->assertSame([self::OWN, self::OPEN], array_column($feeds, 'id'), 'the catalog feed is stored now, once');
		$this->assertSame('EveryDay', $feeds[1]['cron'], 'as often as its catalog group says');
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
	#[TestWith([['entry-0' => 'feed|' . self::ASK], 'The Ask list: Replace'])]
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
		$GLOBALS['pfb']['geoip_provider'] = 'ipinfo';
		$this->assertStringContainsString('IPinfo requires a token!', implode(self::entries(['entry-1' => 'country|DE'])[2]));
		$GLOBALS['pfb']['asn_token'] = 't';
		$this->assertSame([], self::entries(['entry-1' => 'country|DE'])[2]);
		$this->assertStringContainsString('ut1/none', implode(self::entries(['entry-0' => 'category|ut1/none'], [], [], 'dnsbl')[2]));
	}

	/** The Alerts page's + makes a list of its own: the address goes to a new Custom Source. */
	public function testANewCustomSourceComesWithItsGroup(): void
	{
		self::store([self::own(['name' => 'Whitelist_custom'])], ['Whitelist' => []]);
		[$rowid, $group, $rows] = pfb_group_prefill('ipv4', 'addgroup', 'Whitelist|192.0.2.7|a # b', pfb_shared_feeds_stored('feeds/ipv4', 1));
		$this->assertSame([1, 'Whitelist_2', 'Permit_Outbound'], [$rowid, $group['aliasname'], $group['action']]);
		$post = [];
		foreach ($rows[0] as $cell => $value) {
			$post[($cell === 'value' ? 'entry' : $cell) . '-0'] = $value;
		}
		[$items, $feeds, $errors] = self::entries($post, [], self::stored());
		$this->assertSame([], $errors);
		$this->assertSame(['Whitelist_custom_2', "192.0.2.7 # a # b", 'Weekly'], [$feeds[1]['name'], base64_decode($feeds[1]['text']), $feeds[1]['cron']]);
		$this->assertSame([self::use($feeds[1]['id'])], $items);
		$this->assertStringContainsString('must not be empty', implode(self::entries(['entry-0' => 'new|domains|MQ==', 'name-0' => ''])[2]));
	}

	/** A link of another page has one address and one note, on one line. */
	public function testANoteOfALinkIsOneLine(): void
	{
		$this->assertSame('192.0.2.1 # a <b>| 0.0.0.0/0', base64_decode(substr(pfb_group_prefill('ipv4', 'addgroup', "Whitelist|192.0.2.1|a <b>|\r\n0.0.0.0/0", [])[2][0]['value'], 12)));
		$this->assertSame(' 4.3.2.1', base64_decode(substr(pfb_group_prefill('ipv4', 'addgroup', "Whitelist|\u{202E}4.3.2.1", [])[2][0]['value'], 12)), 'the row would show it as 1.2.3.4');
		$this->assertSame('192.0.2.1 # caf?', base64_decode(substr(pfb_group_prefill('ipv4', 'addgroup', "Whitelist|192.0.2.1|caf\xE9", [])[2][0]['value'], 12)), 'a bad byte does not take the address with it');
		self::store([self::typed(), self::own()], [], 'dnsbl');
		$this->assertSame([[FALSE], [TRUE]], array_map(static fn(string $kind): array => array_map(static fn(array $i): bool => isset($i['action']), array_slice(pfb_group_entry_search('dnsbl', $kind, ''), 0, 1)), ['list', 'feed']), 'a Custom List takes the action of the group');
		$this->assertSame('', pfb_group_entry_name(['value' => 'new|domains|MQ==', 'name' => ''] + PFB_ENTRY_ROW, []), 'a name that the user cleared stays empty');
		$this->assertStringStartsWith('The Ask list: ', pfb_group_entries([['value' => 'feed|' . self::ASK] + PFB_ENTRY_ROW], 'ipv4', [], [], ['pre' => [], 'post' => []])[2][0], 'an error names the feed as the table does');
	}

	/** What a row shows is what a save of it stores again. */
	public function testTheRowsOfStoredEntriesPostThemBack(): void
	{
		$items = [self::use(self::OWN, ['state' => 'Disabled']), ['kind' => 'country', 'state' => 'Enabled', 'code' => 'DE', 'name' => 'Germany', 'script_pre' => 'ip_pre_mine.star'],
			['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS64500', 'name' => 'Net']];
		$with = ['feeds' => [self::OWN => self::own(['name' => '<b>'])], 'catalog' => [], 'providers' => [], 'scripts' => ['pre' => ['ip_pre_mine.star' => 'ip_pre_mine.star'], 'post' => []]];
		$html = '';
		foreach (pfb_group_rows_stored($items) as $n => $row) {
			$html .= pfb_group_row_html('ipv4', (string) $n, $row, $with);
		}
		$dom = Dom\HTMLDocument::createFromString("<!DOCTYPE html><table>{$html}</table>", LIBXML_NOERROR);
		$post = [];
		foreach ($dom->querySelectorAll('input, select') as $field) {
			$post[$field->getAttribute('name')] = $field->tagName === 'SELECT' ? $field->querySelector('option[selected]')->getAttribute('value') : $field->getAttribute('value');
		}
		$this->assertEquals($items, self::entries($post, [], [self::own()])[0]);
		$this->assertSame('<b>', $dom->querySelector('.pfb-entry-name a')->textContent);
		$remove = $dom->querySelector('.pfb-entry-remove');
		$this->assertSame(['', 'Remove from this group', 'Remove from this group', 'button'], [trim($remove->textContent), $remove->getAttribute('title'), $remove->getAttribute('aria-label'), $remove->getAttribute('type')]);
	}

	/** Issue #6714: an entry has the name that the Feeds page shows: the catalog's, and that of the user for a feed or a version of their own. */
	public function testAnEntryHasTheNameOfTheFeedsPage(): void
	{
		$version = self::own(['id' => self::TYPED, 'name' => 'Version', 'catalog_feed' => self::OPEN]);
		$with = ['feeds' => [self::OWN => self::own(), self::TYPED => $version, self::OPEN => self::own(['id' => self::OPEN, 'name' => 'Opened'])], 'catalog' => pfb_catalog_feeds('ipv4')];
		$name = static fn(string $id): string => pfb_group_entry_name(['value' => "feed|{$id}"] + PFB_ENTRY_ROW, $with);
		$this->assertSame(['Mine', 'The Open list (Version)', 'The Open list', 'The Keyed list', 'gone'], array_map($name, [self::OWN, self::TYPED, self::OPEN, self::KEYED, 'gone']));
	}

	/** Issue #6714: the panel has buttons for a country and an AS number, and the editor of a Custom List has none. */
	public function testTheHelpOfACustomListSaysWhereACountryGoes(): void
	{
		$here = 'For a country or an AS number, use the buttons above.';
		$this->assertStringContainsString($here, pfb_group_add_panel('ipv4'));
		$this->assertStringNotContainsString('AS number', pfb_group_add_panel('dnsbl'));
		$this->assertStringContainsString('For a country or an AS number, use <strong>Add Source</strong> on the page of a group.', pfb_feed_text_help('ipv4'));
		$this->assertStringNotContainsString($here, pfb_feed_text_help('ipv4'));
	}

	/** Issue #6700: the kind of an entry is Country or AS number, and which one it is stands with its name. */
	public function testACountryAndAnAsNumberShowWhichOneTheyAre(): void
	{
		$cells = static function (string $value, string $name, array $countries): array {
			$html = pfb_group_row_html('ipv4', '0', ['value' => $value, 'name' => $name] + PFB_ENTRY_ROW, ['feeds' => [], 'catalog' => [], 'providers' => [], 'scripts' => ['pre' => [], 'post' => []], 'countries' => $countries]);
			$dom = Dom\HTMLDocument::createFromString("<!DOCTYPE html><table>{$html}</table>", LIBXML_NOERROR);
			return [$dom->querySelector('.pfb-entry-kind')->textContent, $dom->querySelector('td:first-child .pfb-entry-ref')->textContent];
		};
		$this->assertSame(['Country', 'Netherlands (NL)'], $cells('country|NL', 'NL', ['NL' => 'Netherlands']));
		$this->assertSame(['Country', 'NL'], $cells('country|NL', 'Dutch', []), 'without the country database, its code');
		$this->assertSame(['Country', ''], $cells('country|NL', 'NL', []), 'and nothing twice');
		$this->assertSame(['Continent', ''], $cells('country|Africa', 'Africa', ['Africa' => 'Continent']), 'a continent is no country');
		$this->assertSame(['Continent', 'Africa'], $cells('country|Africa', 'South', ['Africa' => 'Continent']));
		$this->assertSame(['GeoIP', ''], $cells('country|Proxy_and_Satellite', 'Proxy_and_Satellite', ['Proxy_and_Satellite' => 'GeoIP']));
		$this->assertSame(['AS Number', 'AS64500'], $cells('asn|AS64500', 'Net', []));
		$this->assertSame(['AS Number', ''], $cells('asn|AS64500', 'AS64500', []));
	}

	public function testTheHelpAndTheErrorOfTheNameSayWhichLetters(): void
	{
		$this->assertSame([pfb_text('group.error.name')], pfb_group_save(self::form('ipv4', 0, ['aliasname' => 'Réseaux']), 'ipv4', 0)['errors']);
		foreach (['en' => 'Letters without accents,', 'fr' => 'lettres sans accent,', 'pt_BR' => 'letras sem acento,'] as $language => $words) {
			$texts = json_decode((string) file_get_contents(__DIR__ . "/../../src/usr/local/pkg/pfblockerng/i18n/{$language}.json"), TRUE);
			$this->assertStringContainsStringIgnoringCase($words, $texts['group.name.help']);
			$this->assertStringContainsString(lcfirst($words), $texts['group.error.name']);
		}
	}

	public function testTheRowsOfADnsblGroup(): void
	{
		$with = static fn(): array => ['feeds' => [], 'catalog' => pfb_catalog_feeds('dnsbl'), 'providers' => pfb_category_providers(), 'scripts' => ['pre' => [], 'post' => []]];
		$row = static fn(string $value): string => strip_tags(preg_replace('~<select.*</select>~', '', pfb_group_row_html('dnsbl', '0', ['value' => $value] + PFB_ENTRY_ROW, $with())));
		$this->assertStringContainsString('Adult (XXX)Category of UT1', $row('category|ut1/adult'));
		$this->assertStringContainsString('ut1/gone', $row('category|ut1/gone'));
		$off = 'the provider is off on the DNSBL Category page';
		$this->assertStringContainsString($off, $row('category|ut1/adult'));
		$this->assertStringContainsString($off, pfb_group_entry_search('dnsbl', 'category', 'Adult')[0]['warning']);
		pfb_category_settings_save(self::categoryPost());
		$this->assertStringNotContainsString($off, $row('category|ut1/adult'));
		$this->assertArrayNotHasKey('warning', pfb_group_entry_search('dnsbl', 'category', 'Adult')[0]);
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_lang', 'FR');
		$french = pfb_group_entry_search('dnsbl', 'category', 'adult')[0]['name'];
		$this->assertNotSame('Adult (XXX)', $french);
		$this->assertStringContainsString("{$french}Category of UT1", $row('category|ut1/adult'), 'the row has the name that the search showed');
		$this->assertStringContainsString('The Domains listPredefined feed', $row('feed|' . self::DOMAINS));
		$this->assertStringContainsString('does not exist any more', $row('feed|' . self::OWN));
	}

	public function testTheFeedsPageListsEachFeedOnce(): void
	{
		$this->assertStringContainsString('No feeds yet', pfb_feeds_rows_html('ipv4'));
		self::store([self::own(['name' => 'zeta<i>', 'url' => 'javascript:alert(1)']), self::typed(), self::own(['id' => self::OPEN, 'name' => 'Alpha', 'url' => 'https://former.example/']),
			self::own(['id' => self::KEYED, 'name' => 'Beta'])],
			['A' => [self::use(self::OPEN)], 'B' => [self::use(self::OPEN, ['state' => 'Disabled'])]]);
		$dom = Dom\HTMLDocument::createFromString('<!DOCTYPE html><table>' . pfb_feeds_rows_html('ipv4') . '</table>', LIBXML_NOERROR);
		$rows = array_map(static fn($r): array => array_map(static fn($c): string => trim($c->textContent), iterator_to_array($r->querySelectorAll('td'))), iterator_to_array($dom->querySelectorAll('tr')));
		$this->assertSame([["The Keyed list\u{A0}Short Name: Beta", 'Predefined', 'https://keyed.example/{token}', 'Once a day', 'Not used', 'Edit Delete'], ["The Open list\u{A0}Short Name: AlphaPre-Process Script: ip_pre_pfB_Open.star", 'Predefined', 'https://open.example/l', 'Once a day', 'A, B (Off)', 'Edit'], ['Typed', 'Custom List', '', 'Weekly', 'Not used', 'Edit Delete'],
			['zeta<i>', 'Own feed', 'javascript:alert(1)', 'Once a day', 'Not used', 'Edit Delete']], $rows);
		$this->assertNull($dom->querySelector('a[href^=javascript]'));
		$this->assertSame(['https://keyed.example/{token}', 'https://paid.example/'], array_map(static fn($a): string => $a->getAttribute('href'),
			iterator_to_array($dom->querySelectorAll('tr:first-child td:nth-child(3) a'))), 'the address without the token, and where to get an account');
		$this->assertSame([self::KEYED, self::TYPED, self::OWN], array_map(static fn($b): string => $b->getAttribute('value'), iterator_to_array($dom->querySelectorAll('button[name=delete]'))));
	}

	/** The posted form of the stored group at $rowid (a new one when there is none), as the page shows it. */
	private static function form(string $gtype, int $rowid, array $changes = []): array
	{
		$group = pfb_shared_feeds_stored("feeds/{$gtype}", 1)[$rowid] ?? [];
		$post = ['aliasname_loaded' => $group['aliasname'] ?? ''] + pfb_group_settings_shown($gtype, $group);
		foreach (pfb_group_rows_stored($group['item'] ?? []) as $n => $row) {
			foreach ($row as $cell => $value) {
				$post[($cell === 'value' ? 'entry' : $cell) . "-{$n}"] = $value;
			}
		}
		return $changes + $post;
	}

	private static function saved(string $gtype = 'ipv4'): array
	{
		return pfb_shared_feeds_stored("feeds/{$gtype}", 1);
	}

	public function testANewGroupIsStoredWithItsSettingsAndANewSource(): void
	{
		self::store([], ['A' => []]);
		$result = pfb_group_save(self::form('ipv4', 7, ['aliasname' => ' Mine ', 'description' => '<b>', 'action' => 'Deny_Both', 'sort' => ['x'], 'suppression_cidr' => '99', 'autoports_out' => 'on',
			'autoproto_out' => 'tcp', 'entry-0' => 'new|domains|' . base64_encode('192.0.2.1'), 'name-0' => 'Mine_custom']), 'ipv4', 7);
		$this->assertSame(['errors' => [], 'rowid' => 1], $result);
		$group = self::saved()[1];
		$this->assertSame(['Mine', '&lt;b&gt;', 'Deny_Both', 'sort', 'Disabled', 'on', '', 'tcp'],
			array_map(static fn(string $k): string => $group[$k], ['aliasname', 'description', 'action', 'sort', 'suppression_cidr', 'autoports_out', 'autoports_in', 'autoproto_out']));
		$this->assertSame([self::use(pfb_shared_feeds_stored('feeds/ipv4', 0)[0]['id'])], $group['item']);
		$this->assertSame([], array_intersect_key($group, ['block_response' => 0, 'block_log' => 0]));
		$this->assertContains('SettingsChanged', array_column($this->calls, 0));
	}

	/** Opened and saved again without a change, a group is what it was. */
	#[TestWith(['ipv4'])]
	#[TestWith(['dnsbl'])]
	public function testASaveWithoutAChangeChangesNothing(string $gtype): void
	{
		$item = self::use(self::OWN, $gtype === 'dnsbl' ? ['action' => 'Permit'] : []);
		self::store([self::own()], ['A' => [$item]], $gtype);
		$this->assertSame([], pfb_group_save(self::form($gtype, 0), $gtype, 0)['errors']);
		$once = self::saved($gtype);
		$this->assertSame([], pfb_group_save(self::form($gtype, 0), $gtype, 0)['errors']);
		$this->assertSame($once, self::saved($gtype));
		$this->assertEquals([$item], $once[0]['item']);
	}

	/** @param array<string, mixed> $post */
	#[TestWith([['aliasname_loaded' => 'Other'], 'changed by another save'])]
	#[TestWith([['aliasname_loaded' => ['A']], 'changed by another save'])]
	#[TestWith([['aliasname' => ''], 'needs a name'])]
	#[TestWith([['aliasname' => 'a b'], 'letters without accents, digits'])]
	#[TestWith([['aliasname' => 'abcdefghijklmnopqrstuvwxy'], '24 characters'])]
	#[TestWith([['aliasname' => ''], 'needs a name'])]
	#[TestWith([['aliasname' => '0'], 'needs a name'])]	// a sync refuses it, with all that it sends
	#[TestWith([['aliasname' => 'B'], 'another group'])]
	#[TestWith([['aliasname' => 'DNSBLIP'], 'reserved'])]
	#[TestWith([['autoports_in' => 'on'], 'Protocol'])]
	#[TestWith([['autoaddr_out' => 'on'], 'Protocol'])]
	#[TestWith([['action' => 'Deny_Both', 'autoaddrnot_out' => 'on'], 'Invert Destination'])]
	#[TestWith([['action' => 'Deny_Both', 'autoports_in' => 'on', 'autoproto_in' => 'any'], 'the Custom Protocol cannot be Any'])]
	#[TestWith([['action' => 'Permit_Inbound'], 'security of your network'])]
	#[TestWith([['aliasports_in' => 'nothing'], 'has no alias with this name'])]
	#[TestWith([['entry-5' => 'feed|x'], 'cannot be added'])]
	public function testAGroupThatIsRefusedChangesNothing(array $post, string $says): void
	{
		self::store([], ['A' => [], 'B' => []]);
		$before = $GLOBALS['config'];
		$this->assertStringContainsString($says, implode("\n", pfb_group_save(self::form('ipv4', 0, $post), 'ipv4', 0)['errors']));
		$this->assertSame($before, $GLOBALS['config']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	/** Issue #6162: Exempt makes no rule, so what is stored for one does not stop it. Only the IP groups offer it. */
	#[TestWith(['ipv4'])]
	#[TestWith(['ipv6'])]
	public function testAGroupCanBeExempt(string $gtype): void
	{
		self::store([], ['A' => []], $gtype);
		$this->assertSame([], pfb_group_save(self::form($gtype, 0, ['action' => 'Exempt', 'autoaddrnot_out' => 'on']), $gtype, 0)['errors']);
		$this->assertSame('Exempt', self::saved($gtype)[0]['action']);

		$edit = self::page('category_edit', ['type' => $gtype, 'rowid' => '0']);
		$this->assertSame('Exempt', self::select($edit, 'action')['chosen']);
		$this->assertStringContainsString('Takes the addresses of this group out of the block lists of all IP groups, countries in these groups included. It creates no rule and no alias.', self::text($edit));
		$this->assertSame('Exempt', self::select(self::page('category', ['type' => $gtype]), 'action-0')['chosen']);
		$this->assertArrayNotHasKey('Exempt', pfb_group_choices('dnsbl', [])['action']);
	}

	/** The widget counts the entries of the Exempt groups of both IP versions, without the comments and what is off. */
	public function testTheWidgetCountsTheExemptEntries(): void
	{
		$typed = static fn(string $id, string $text): array => ['id' => $id, 'name' => $id, 'text' => base64_encode($text), 'content' => 'ips', 'cron' => 'Weekly'];
		$this->assertSame(0, pfb_exempt_count());
		self::store([$typed('One', "# note\r\n192.0.2.1 # a\r\n192.0.2.2\r\n"), $typed('Off', '192.0.2.3'), $typed('Deny', '192.0.2.4')],
			['E' => [self::use('One'), ['state' => 'Disabled'] + self::use('Off')], 'D' => [self::use('Deny')]]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config/0/action', 'Exempt');
		self::store([$typed('Six', '2001:db8::1')], ['E' => [self::use('Six')]], 'ipv6');
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv6'] . '/config/0/action', 'Exempt');
		$this->assertSame(3, pfb_exempt_count());
	}

	/** The form of a new group whose place another one took meanwhile is still a new group's. */
	public function testANewGroupReplacesNoOther(): void
	{
		self::store([], ['A' => []]);
		$post = self::form('ipv4', 1, ['aliasname' => 'New']);
		self::store([], ['A' => [], 'B' => []]);
		$this->assertSame(2, pfb_group_save($post, 'ipv4', 1)['rowid']);
		$this->assertSame(['A', 'B', 'New'], array_column(self::saved(), 'aliasname'));
	}

	/** A name that a rule refuses now stays with the group that has it (issue #4593). */
	public function testAGroupKeepsAReservedNameItHas(): void
	{
		self::store([], ['DNSBLIP' => []]);
		$this->assertSame([], pfb_group_save(self::form('ipv4', 0), 'ipv4', 0)['errors']);
	}

	public function testARefusalOfCoreOrOfTheWriteLeavesTheGroup(): void
	{
		self::store([], ['A' => []], 'dnsbl');
		$before = $GLOBALS['config'];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'No.']], 'error' => NULL];
		$this->assertSame(['No.'], pfb_group_save(self::form('dnsbl', 0, ['action' => 'unbound']), 'dnsbl', 0)['errors']);
		$this->assertSame($before, $GLOBALS['config']);
		$this->answers = [];
		$GLOBALS['pfb_test_write_config_result'] = -1;
		$this->assertStringContainsString('could not be written', implode(pfb_group_save(self::form('dnsbl', 0), 'dnsbl', 0)['errors']));
	}

	/** Stores the Group Policy "Evening", which uses the DNSBL groups $uses, and the groups $only that serve policies only. */
	private static function policy(array $uses, array $only = []): void
	{
		$groups = static fn(array $names): array => array_map(static fn(string $n): array => ['group' => $n], $names);
		$fields = pfb_core_policy_clients_fields();
		$policy = array_map(static fn(array $f): mixed => match ($f[1]) { 'objects' => [], 'toggle' => FALSE, 'range' => $f[2][0], 'enum' => array_key_first($f[2]), default => '' }, $fields['policies'][2][1]);
		$clients = ['policies' => [['id' => 'p', 'name' => 'Evening', 'dnsblGroups' => $groups($uses)] + $policy], 'policyOnlyGroups' => $groups($only)] + pfb_core_policy_clients_settings();
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies', pfb_core_policy_clients_stored(pfb_core_table_ordered($clients, $fields)));
	}

	/** @return array{0: list<string>, 1: list<string>} the groups the stored policy uses, and those for policies only */
	private static function references(): array
	{
		$clients = pfb_core_policy_clients_settings();
		return [array_column($clients['policies'][0]['dnsblGroups'], 'group'), array_column($clients['policyOnlyGroups'], 'group')];
	}

	/** Two DNSBL groups, a policy that uses Bravo, and an open failure of each group in $failed. */
	private function groupsInPolicy(array $uses = ['Bravo'], array $only = ['Alpha', 'Bravo'], array $failed = ['Bravo'], array $names = ['Alpha', 'Bravo']): void
	{
		$GLOBALS['pfb'] = ['outpostdir' => $this->dir, 'pending_marker' => "{$this->dir}/pending"] + $GLOBALS['pfb'];
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', array_map(static fn(string $n): array => ['aliasname' => $n, 'action' => 'unbound', 'item' => []], $names));
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/global_log_mode', 'default');	// a migrated policy: its upgrade writes nothing
		self::policy($uses, $only);
		foreach ($failed as $name) {
			pfb_sync_status_open('dnsbl', "DNSBL_{$name}", 'download', 'seeded', $this->dir);
		}
	}

	/** @return list<string> the groups with an open failure */
	private function failed(): array
	{
		return array_column(pfb_sync_status_list_open($this->dir), 'item');
	}

	/** Issue #1621: the policies follow a renamed group in the same write, Core is told after it, and the failure of the old name is closed. */
	public function testARenamedGroupKeepsItsPolicies(): void
	{
		$this->groupsInPolicy();
		$at_write = NULL;
		$GLOBALS['pfb_test_write_config_hook'] = function () use (&$at_write): void {
			$at_write = [self::references(), $this->failed(), array_column($this->calls, 0)];
		};
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 1, ['aliasname' => 'Delta']), 'dnsbl', 1)['errors']);
		$this->assertSame([['Delta'], ['Alpha', 'Delta']], $at_write[0]);
		$this->assertSame(['DNSBL_Bravo'], $at_write[1], 'closed only once the write is made');
		$this->assertNotContains('SettingsChanged', $at_write[2]);
		$checked = array_column($this->calls, 1, 0)['ValidateSettings']['changes'];
		$this->assertSame(['Alpha', 'Delta'], array_column($checked['feeds/dnsbl']['groups'], 'name'));
		$this->assertSame([[['group' => 'Delta']], [['group' => 'Alpha'], ['group' => 'Delta']]], [$checked['policy/clients']['policies'][0]['dnsblGroups'], $checked['policy/clients']['policyOnlyGroups']],
			'Core checks the policies as they will be: it refuses one whose group is gone');
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame([], $this->failed());
		$this->assertSame('SettingsChanged', array_slice(array_column($this->calls, 0), -1)[0]);
		$this->assertFileExists("{$this->dir}/pending");
	}

	/** The policies hold a name once, also when they already name, as a missing group, what the group is renamed to: Core reads no list with a name twice. */
	public function testARenameToANameThePoliciesHoldLeavesItOnce(): void
	{
		$this->groupsInPolicy(['Bravo', 'Delta'], ['Alpha', 'Delta', 'Bravo']);
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 1, ['aliasname' => 'Delta']), 'dnsbl', 1)['errors']);
		$this->assertSame([['Delta'], ['Alpha', 'Delta']], self::references());
	}

	/** A policy cannot hold a longer name: renamed so, the group would make every stored policy unreadable. */
	public function testAGroupIsNotRenamedToWhatAPolicyCannotHold(): void
	{
		$this->groupsInPolicy();
		$this->assertStringContainsString('128 characters', implode(pfb_group_save(self::form('dnsbl', 1, ['aliasname' => str_repeat('a', 129)]), 'dnsbl', 1)['errors']));
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 1, ['aliasname' => str_repeat('a', 128)]), 'dnsbl', 1)['errors']);
		$this->assertSame([str_repeat('a', 128)], self::references()[0]);
	}

	public function testAGroupThatAPolicyUsesIsNotDisabled(): void
	{
		$this->groupsInPolicy();
		$this->assertStringContainsString('"Evening"', implode(pfb_group_save(self::form('dnsbl', 1, ['action' => 'Disabled']), 'dnsbl', 1)['errors']));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 0, ['action' => 'Disabled']), 'dnsbl', 0)['errors'], 'a group that no policy uses');
	}

	/** Issue #4111: of two stored groups of one name, a rename of either leaves one of that name: the policies and the open failure stay with it. */
	public function testARenameOfOneOfTwoGroupsOfANameLeavesThePoliciesToTheOther(): void
	{
		$this->groupsInPolicy(['Alpha'], ['Alpha'], ['Alpha'], ['Alpha', 'Alpha']);
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 1, ['aliasname' => 'Delta']), 'dnsbl', 1)['errors']);
		$this->assertSame([['Alpha'], ['Alpha']], self::references());
		$this->assertSame(['DNSBL_Alpha'], $this->failed());
	}

	/** An IP group may have the name of a DNSBL group: no policy uses it. */
	public function testAnIpGroupOfThatNameIsNoPolicys(): void
	{
		$this->groupsInPolicy();
		self::store([], ['Bravo' => []]);
		$this->assertSame([], pfb_group_save(self::form('ipv4', 0, ['aliasname' => 'Delta', 'action' => 'Disabled']), 'ipv4', 0)['errors']);
		$this->assertSame([['Bravo'], ['Alpha', 'Bravo']], self::references());
		$this->assertSame(['DNSBL_Bravo'], $this->failed());
	}

	/** pfSense's write_config() answers FALSE (refused) or -1 (not written): nothing that follows a write happens. */
	#[TestWith([FALSE])]
	#[TestWith([-1])]
	public function testARenameThatIsNotWrittenHasNoEffect(mixed $result): void
	{
		$this->groupsInPolicy();
		$GLOBALS['pfb_test_write_config_result'] = $result;
		$this->assertStringContainsString('could not be written', implode(pfb_group_save(self::form('dnsbl', 1, ['aliasname' => 'Delta']), 'dnsbl', 1)['errors']));
		$this->assertSame(['DNSBL_Bravo'], $this->failed());
		$this->assertNotContains('SettingsChanged', array_column($this->calls, 0));
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	/** Issue #3945: a form names the group that it loaded, and saves that one or none. */
	public function testAFormWhoseGroupIsGoneSavesNothing(): void
	{
		self::store([], ['A' => [], '1e1' => []]);
		$form = self::form('ipv4', 0);
		foreach ([[$form, 7], [array_diff_key($form, ['aliasname_loaded' => '']), 0], [self::form('ipv4', 1, ['aliasname_loaded' => '10']), 1]] as [$post, $rowid]) {
			$this->assertStringContainsString('changed by another save', implode(pfb_group_save($post, 'ipv4', $rowid)['errors']));
		}
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	/** Issue #5979: an alias that the rules cannot use is refused, not cleared. */
	#[TestWith(['Ports', NULL])]
	#[TestWith(['', NULL])]
	#[TestWith(['my_pfB_Ports', NULL])]
	#[TestWith(['0', 'has no alias with this name'])]
	#[TestWith(['Nets', 'name of a port alias.'])]
	#[TestWith(['pfB_Ports', 'must not start with pfB_'])]
	public function testAnAliasOfARule(string $alias, ?string $says): void
	{
		self::store([], ['A' => []]);
		config_set_path('aliases/alias', [['name' => 'Ports', 'type' => 'port'], ['name' => 'Nets', 'type' => 'network'], ['name' => 'pfB_Ports', 'type' => 'port'], ['name' => 'my_pfB_Ports', 'type' => 'port']]);
		$errors = pfb_group_save(self::form('ipv4', 0, ['aliasports_in' => $alias]), 'ipv4', 0)['errors'];
		$this->assertCount($says === NULL ? 0 : 1, $errors);
		$this->assertStringContainsString((string) $says, implode($errors));
	}

	/** The diagnostics download names the class of each setting: one without a class is left out as unknown. */
	public function testEveryCellThatThePagesStoreHasAClassInTheDiagnostics(): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/global_log_mode', 'default');
		$leaves = static function (mixed $value, array $path) use (&$leaves): array {
			return !is_array($value) ? [implode('.', $path)]
				: array_merge([], ...array_map(static fn(int|string $k, mixed $v): array => $leaves($v, is_int($k) ? $path : [...$path, $k]), array_keys($value), $value));
		};
		$entry = ['script_pre' => 'ip_pre_mine.star'];
		config_set_path(PFB_SECTIONS['credentials'], [['id' => 'paid', 'item' => [['name' => 'token', 'value' => 'v']]]]);
		foreach (['ipv4' => [['kind' => 'country', 'code' => 'NL', 'name' => 'NL_v4', 'state' => 'Enabled'] + $entry, ['kind' => 'asn', 'asn' => 'AS64500', 'name' => 'AS64500', 'state' => 'Enabled'] + $entry],
			'dnsbl' => [['kind' => 'category', 'provider' => 'ut1', 'category' => 'adult', 'action' => 'Deny', 'state' => 'Disabled']]] as $gtype => $items) {
			self::store([self::own(['catalog_feed' => self::OPEN, 'credential' => 'paid', 'basic_user' => 'token', 'headers' => ['item' => [['name' => 'A', 'value' => 'b']]]] + self::post()), self::typed()],
				['A' => [self::use(self::OWN), ...$items]], $gtype);
			$this->assertSame([], pfb_group_save(self::form($gtype, 0), $gtype, 0)['errors']);
		}
		$this->assertSame([], pfb_category_settings_save(self::categoryPost()));
		$stored = array_unique($leaves($GLOBALS['config']['installedpackages'], []));
		$this->assertGreaterThan(60, count($stored), 'vacuity guard');
		$this->assertSame([], array_values(array_filter($stored, static fn(string $path): bool => PfbDiagExport::classOf(explode('.', $path)) === NULL)));
	}

	public function testANewGroupFollowsTheGlobalModeAndAStoredOneItsOwn(): void
	{
		$this->assertSame('default', pfb_group_settings_shown('dnsbl', [])['block_response']);
		$this->assertSame('default', pfb_group_settings_shown('dnsbl', pfb_group_prefill('dnsbl', 'add', self::DOMAINS, [])[1])['block_log']);
		$this->assertSame(['null', 'on'], array_map(static fn(string $cell): string => pfb_group_settings_shown('dnsbl', ['aliasname' => 'A'])[$cell], ['block_response', 'block_log']));
		$this->assertSame('Gone', pfb_group_settings_shown('ipv4', ['aliasname' => 'A', 'agateway_in' => 'Gone'])['agateway_in']);
	}

	private static function categoryPost(array $more = []): array
	{
		return $more + ['blacklist_enable' => 'Enable', 'blacklist_lang' => 'DE', 'blacklist_freq' => 'Weekly', 'blacklist_selected' => ['ut1', 'none', ['x']]];
	}

	private static function categories(): array
	{
		return config_get_path('installedpackages/pfblockerngblacklist', []);
	}

	public function testTheProviderSettingsAreStoredAsCoreReadsThem(): void
	{
		$this->assertSame([], pfb_category_settings_save(self::categoryPost(['blacklist_freq' => ['x']])));
		$this->assertSame(['Enable', 'DE', 'Never', 'ut1'], array_map(static fn(string $k): string => self::categories()[$k], ['blacklist_enable', 'blacklist_lang', 'blacklist_freq', 'blacklist_selected']));
		$this->assertSame(['ut1'], pfb_category_providers_on(self::categories()));
		$this->assertSame([['id' => 'ut1', 'selected' => TRUE, 'title' => 'UT1', 'feed' => 'https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz', 'username' => '', 'password' => '']],
			pfb_core_schedule_settings()['categoryProviders']);
		$this->assertContains('SettingsChanged', array_column($this->calls, 0));
	}

	/** Issue #6101: the form shows a first use once a day, and an installation that has the categories on without a frequency as it runs: Never. */
	public function testTheFormShowsTheCategoryFrequencyThatApplies(): void
	{
		$this->assertSame('EveryDay', pfb_dnsbl_blacklist_frequency([]));
		$this->assertSame('EveryDay', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Disable', 'blacklist_freq' => '']));
		$this->assertSame('Never', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Enable']));
		$this->assertSame('Never', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Disable', 'blacklist_freq' => 'Never']));
		$this->assertSame('06hours', pfb_dnsbl_blacklist_frequency(['blacklist_enable' => 'Enable', 'blacklist_freq' => '06hours']));
	}

	/** Issue #6101 */
	public function testTheCategoriesTakeEveryUpdateFrequencyOfAFeed(): void
	{
		foreach (PFB_CORE_FEED_CRON as $frequency) {
			$this->assertSame([], pfb_category_settings_save(self::categoryPost(['blacklist_freq' => $frequency])));
			$this->assertSame($frequency, self::categories()['blacklist_freq']);
		}
	}

	/** Core refuses to disable a group that a policy uses, and turning its provider off would be the same (issue #6102). */
	public function testAProviderThatAPolicyDependsOnStaysOn(): void
	{
		$entry = ['kind' => 'category', 'state' => 'Enabled', 'provider' => 'ut1', 'category' => 'adult', 'action' => 'Deny'];
		self::store([], ['Kids' => [$entry], 'Off' => [['state' => 'Disabled'] + $entry]], 'dnsbl');
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config/0/action', 'unbound');
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config/1/action', 'unbound');
		$this->assertSame([], pfb_category_settings_save(self::categoryPost()));
		$this->assertSame(['Kids'], pfb_category_provider_uses('ut1'));
		self::policy(['Kids']);
		$before = $GLOBALS['config'];
		$this->assertStringContainsString('Kids has its categories, and these Group Policies use that group: Evening', implode(pfb_category_settings_save(self::categoryPost(['blacklist_enable' => 'Disable']))));
		$this->assertSame($before, $GLOBALS['config']);
		$this->assertSame([], pfb_category_settings_save(self::categoryPost()));
	}

	/** A login is stored as it was typed, special characters too (issue #6302), and a password that the user leaves as it is stays. */
	public function testTheLoginOfAProviderIsStoredAsTypedAndAnUnchangedPasswordStays(): void
	{
		defined('DMYPWD') || define('DMYPWD', '********');	// guiconfig.inc's
		$file = 'src/usr/local/pkg/pfblockerng/test_login_global_usage';
		file_put_contents($file, "XML: login\nTITLE: Login\nDESCR: d\nFEED: https://login.example/\nSIZE: 1\nWEBSITE: w\nLICENSE: l\nREG: r\nNAME: a\nNAME EN: A\n");
		try {
			$post = static fn(string $password, string $username = 'u'): array => self::categoryPost(['blacklist_login_username' => $username, 'blacklist_login_password' => $password, 'blacklist_login_password_confirm' => $password]);
			foreach (['a&b<c', DMYPWD, DMYPWD] as $password) {
				$this->assertSame([], pfb_category_settings_save($post($password)));
				$this->assertSame('a&b<c', array_column(self::categories()['item'], 'password', 'xml')['login']);
			}
			foreach (['a&b<c' => 'a&b<c', 'a&amp;b' => 'a&amp;b', "x y\t" => 'x y', ' 0' => '0', '' => ''] as $username => $stored) {
				$this->assertSame([], pfb_category_settings_save($post('n3w', (string) $username)));
				$this->assertSame($stored, array_column(self::categories()['item'], 'username', 'xml')['login']);
			}
			// Issue #6298: what surrounds a password is stripped, and one with a control character inside is refused and not logged.
			foreach (["n3w\t", "\u{A0}n3w \r\n", "\0n3w\x7F\u{200B}"] as $password) {
				$this->assertSame([], pfb_category_settings_save($post('old')));
				$this->assertSame([], pfb_category_settings_save($post($password)));
				$this->assertSame('n3w', array_column(self::categories()['item'], 'password', 'xml')['login']);
			}
			foreach (['0', ' 0 '] as $password) {	// falsy, but a password
				$this->assertSame([], pfb_category_settings_save($post($password)));
				$this->assertSame('0', array_column(self::categories()['item'], 'password', 'xml')['login']);
			}
			$this->assertSame([], pfb_category_settings_save($post('n3w')));
			$GLOBALS['pfb']['errlog'] = "{$this->dir}/refused.log";
			$again = 'A password change is not kept on this page: enter it again before you save.';
			foreach (["SEC\tRET", "SEC\u{200B}RET", "SEC\xffRET"] as $password) {
				$this->assertSame(['The password for Login contains a control character, such as a tab, or another character that cannot be shown.', $again], pfb_category_settings_save($post($password)));
				$this->assertSame('n3w', array_column(self::categories()['item'], 'password', 'xml')['login']);
			}
			foreach (["us\ter", "us\u{200B}er", "us\xffer"] as $username) {
				$says = 'The user name for Login contains a control character, such as a tab, or another character that cannot be shown.';
				foreach ([DMYPWD => [$says], 'n3w' => [$says, $again], 'other' => [$says, $again]] as $password => $errors) {	// the answer does not tell that n3w is the stored one
					$this->assertSame($errors, pfb_category_settings_save($post($password, $username)));
				}
				$this->assertSame(['u', 'n3w'], array_map(static fn(string $field): string => array_column(self::categories()['item'], $field, 'xml')['login'], ['username', 'password']));
			}
			$this->assertFileDoesNotExist("{$this->dir}/refused.log");
			$this->assertSame(['The two passwords for Login are not the same.', $again], pfb_category_settings_save(['blacklist_login_password_confirm' => 'other'] + $post('n3w')));
			$GLOBALS['pfb_test_write_config_result'] = -1;
			$this->assertSame($again, pfb_category_settings_save($post('other'))[1] ?? NULL);
		} finally {
			unlink($file);
		}
	}

	/** Issue #6349: Core requests the stored URL, so a "&" in it stays one. A URL with a control character is still not stored. */
	public function testTheFeedUrlOfAProviderIsStoredAsItsFileNamesIt(): void
	{
		$file = 'src/usr/local/pkg/pfblockerng/test_query_global_usage';
		try {
			foreach (["https://q.example/get?a=1&b='2'" => "https://q.example/get?a=1&b='2'", 'https://q.example/?a=1&amp;b=2' => 'https://q.example/?a=1&amp;b=2', "https://q.example/\t?a" => ''] as $url => $stored) {
				file_put_contents($file, "XML: query\nTITLE: Query\nDESCR: d\nFEED: {$url}\nSIZE: 1\nWEBSITE: w\nLICENSE: l\nNAME: a\nNAME EN: A\nDESC EN: Tom & Co\n");
				$this->assertSame(['Tom &amp; Co'], pfb_group_entry_search('dnsbl', 'category', 'Tom & Co')[0]['notes'], 'the page puts it in its HTML');
				$this->assertSame([], pfb_category_settings_save(self::categoryPost()));
				$this->assertSame($stored, array_column(self::categories()['item'], 'feed', 'xml')['query']);
				$this->assertSame($stored ?: NULL, array_column(pfb_core_schedule_settings()['categoryProviders'], 'feed', 'id')['query'] ?? NULL);
			}
		} finally {
			unlink($file);
		}
	}

	/** Issue #6349: the page that a save opens has ?saved=1 in its address, and its form posts back to that address. The group editor does the same, and DNS > General with ?checkservers=1. */
	#[TestWith(['blacklist', []])]
	#[TestWith(['category_edit', ['type' => 'ipv4', 'rowid' => '0']])]
	#[TestWith(['dns_general', ['checkservers' => '1']])]
	public function testARefusedSaveOfThePageThatASaveOpenedShowsOnlyItsErrors(string $name, array $get): void
	{
		self::store([], ['A' => []]);
		$shown = static function (array $post) use ($name, $get): array {
			$GLOBALS['pfb_test_info_boxes'] = [];
			try {
				return [self::page($name, $get + ['saved' => '1'], $post)->querySelectorAll('.input-errors')->length, count(array_keys(array_column($GLOBALS['pfb_test_info_boxes'], 1), 'success', TRUE))];
			} finally {
				unset($GLOBALS['pfb_test_info_boxes']);
			}
		};
		$GLOBALS['pfb_test_write_config_result'] = -1;
		$this->assertSame([0, 1], $shown([]), 'errors, success boxes');
		$this->assertSame([1, 0], $shown(['save' => 'Save'] + ($name === 'blacklist' ? self::categoryPost() : [])));
	}

	public function testARefusedWriteOfTheProviderSettingsIsSaid(): void
	{
		$GLOBALS['pfb_test_write_config_result'] = -1;
		$this->assertStringContainsString('could not be written', implode(pfb_category_settings_save(self::categoryPost())));
		$this->assertNotContains('SettingsChanged', array_column($this->calls, 0));
	}

	/** The lists that the Alerts page adds to: a Permit group's Custom Sources, or what a DNSBL group blocks with its own. */
	public function testTheCustomSourcesOfTheGroups(): void
	{
		$second = ['id' => self::OWN, 'name' => 'Second'];
		self::store([self::typed("192.0.2.1\r\n# only a note\r\n192.0.2.2 # Bob\r\n"), self::typed('192.0.2.3', $second)],
			['One' => [self::use(self::TYPED), self::use(self::OWN, ['state' => 'Disabled'])], 'Two' => [self::use(self::TYPED), self::use(self::OWN)], 'None' => [], 'Deny' => [self::use(self::TYPED)]]);
		foreach ([0, 1, 2] as $n) {
			config_set_path("installedpackages/pfblockernggroupsv4/config/{$n}/action", 'Permit_Outbound');
		}
		$both = ['192.0.2.1' => "192.0.2.1\r\n", '192.0.2.2' => "192.0.2.2 # Bob\r\n"];
		$this->assertSame(['pfB_One_v4' => ['group' => 0, 'sources' => [self::TYPED => 'Typed'], 'data' => $both],
			'pfB_Two_v4' => ['group' => 1, 'sources' => [self::TYPED => 'Typed', self::OWN => 'Second'], 'data' => $both + ['192.0.2.3' => "192.0.2.3\r\n"]],
			'pfB_None_v4' => ['group' => 2, 'sources' => [], 'data' => []],
			'options' => ['pfB_One_v4:Typed', 'pfB_One_v4:+', 'pfB_Two_v4:Typed', 'pfB_Two_v4:Second', 'pfB_Two_v4:+', 'pfB_None_v4:+']], pfb_custom_sources('ipv4'));
		$new = '(new Custom List)';
		$this->assertSame(['pfB_One_v4:Typed' => '(also changes Two, Deny)', 'pfB_One_v4:+' => $new, 'pfB_Two_v4:Typed' => '(also changes One, Deny)',
			'pfB_Two_v4:Second' => '(also changes One)', 'pfB_Two_v4:+' => $new, 'pfB_None_v4:+' => $new],
			pfb_custom_source_notes('ipv4', pfb_custom_sources('ipv4')), 'the other groups of each source, on or not');

		self::store([self::typed('bücher.example'), self::typed('allowed.example', $second), ['id' => self::DOMAINS] + self::own()],
			['D' => [self::use(self::TYPED, ['action' => 'Deny']), self::use(self::OWN, ['action' => 'Permit']), self::use(self::DOMAINS, ['action' => 'Deny'])], 'Off' => []], 'dnsbl');
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config/1/action', 'Disabled');
		$this->assertSame(['DNSBL_D' => ['group' => 0, 'sources' => [self::TYPED => 'Typed'], 'data' => ['xn--bcher-kva.example' => "bücher.example\r\n"]],
			'options' => ['DNSBL_D:Typed', 'DNSBL_D:+']], pfb_custom_sources('dnsbl'), 'as the logs have a name');
		$this->assertSame(['options' => []], pfb_custom_sources('ipv6'));

		self::store([self::typed('2001:db8::1')], ['E' => [self::use(self::TYPED)], 'P' => [self::use(self::TYPED)]], 'ipv6');
		config_set_path('installedpackages/pfblockernggroupsv6/config/0/action', 'Exempt');
		config_set_path('installedpackages/pfblockernggroupsv6/config/1/action', 'Permit_Both');
		$this->assertSame(['pfB_P_v6:Typed', 'pfB_P_v6:+'], pfb_custom_sources('ipv6')['options']);
		$this->assertSame(['Exempt_E' => ['group' => 0, 'sources' => [self::TYPED => 'Typed'], 'data' => ['2001:db8::1' => "2001:db8::1\r\n"]],
			'options' => ['Exempt_E:Typed', 'Exempt_E:+']], pfb_custom_sources('ipv6', 'Exempt'), 'issue #6162: an Exempt group makes no alias, so it does not go by the name of one');

		foreach (['regex', 'tlds'] as $content) {	// issue #6162: a domain is no line of such a source
			$text = "bad.example\r\n";
			self::store([self::typed($text, ['content' => $content])], ['D' => [self::use(self::TYPED, ['action' => 'Deny'])]], 'dnsbl');
			$this->assertSame(['DNSBL_D' => ['group' => 0, 'sources' => [], 'data' => []], 'options' => ['DNSBL_D:+']], pfb_custom_sources('dnsbl'));
			$this->assertSame([], pfb_custom_source_remove('dnsbl', 0, ['bad.example']));
			$this->assertSame('D_custom', pfb_custom_source_add('dnsbl', 0, '', 'one.example'));
			$this->assertSame([$text, "one.example\r\n"], array_map(static fn(array $f): string => base64_decode($f['text']), self::stored('dnsbl')));
		}
	}

	/** What the user typed stays as it is: only the line of the entry comes or goes. */
	public function testAnEntryJoinsAndLeavesACustomSource(): void
	{
		$text = "# My Notes\r\n192.0.2.1 # Office PC";
		self::store([self::typed($text), self::typed('192.0.2.3', ['id' => self::OWN, 'name' => 'Second'])], ['G' => [self::use(self::TYPED), self::use(self::OWN)]]);
		$texts = static fn(): array => array_map(static fn(array $f): string => (string) base64_decode($f['text']), self::stored());

		$this->assertSame('', pfb_custom_source_add('ipv4', 0, '', '192.0.2.9'), 'of two, the user says which');
		$this->assertSame('', pfb_custom_source_add('ipv4', 0, 'Other', '192.0.2.9'));
		$this->assertSame([$text, '192.0.2.3'], $texts());
		$this->assertSame('Typed', pfb_custom_source_add('ipv4', 0, 'Typed', '192.0.2.9 # New'));
		$this->assertSame(["{$text}\r\n192.0.2.9 # New\r\n", '192.0.2.3'], $texts());

		$this->assertSame(['Typed', 'Second'], pfb_custom_source_remove('ipv4', 0, ['192.0.2.1', '192.0.2.3', '192.0.2.77']));
		$this->assertSame(["# My Notes\r\n192.0.2.9 # New\r\n", ''], $texts());
		$this->assertSame([], pfb_custom_source_remove('ipv4', 0, ['192.0.2.1']));
		config_set_path('installedpackages/pfblockernggroupsv4/config/1', ['aliasname' => 'H', 'action' => 'Deny_Both', 'item' => [self::use(self::TYPED)]]);
		$this->assertSame(['Typed (also changes H)'], pfb_custom_source_remove('ipv4', 0, ['192.0.2.9']));
		$this->assertSame([], pfb_custom_source_remove('ipv4', 7, ['192.0.2.9']));
	}

	/** A list that starts with an Adblock header has no leading dot: `name^` is there the domain with its subdomains, and may have a note. */
	#[TestWith(["[Adblock Plus]\r\n||ads.example^", '||bad.example^ # Mine'])]
	#[TestWith(["ads.example\r\n[Adblock Plus]", '.bad.example # Mine'])]
	public function testADomainWithItsSubdomainsJoinsAListAsItsFormatHasIt(string $text, string $line): void
	{
		self::store([self::typed($text)], ['D' => [self::use(self::TYPED, ['action' => 'Deny'])]], 'dnsbl');
		$this->assertSame('Typed', pfb_custom_source_add('dnsbl', 0, '', '.bad.example # Mine'));
		$this->assertSame('Typed', pfb_custom_source_add('dnsbl', 0, '', 'one.example'));
		$this->assertSame("{$text}\r\n{$line}\r\none.example\r\n", (string) base64_decode(self::stored('dnsbl')[0]['text']));
	}

	#[TestWith(['DNSBL_D', ['DNSBL_D', '']])]
	#[TestWith(['pfB_G_v4:My_Source', ['pfB_G_v4', 'My_Source']])]
	#[TestWith(['pfB_G_v4:+', ['pfB_G_v4', '+']])]
	#[TestWith(['pfB_G_v4:+a', ['', '']])]
	#[TestWith(["pfB_G_v4\n", ['', '']])]
	#[TestWith(['pfB_G_v4:a:b', ['', '']])]
	#[TestWith(['NEW_DNSBL Group', ['', '']])]
	#[TestWith([['pfB_G_v4'], ['', '']])]
	#[TestWith([NULL, ['', '']])]
	public function testAPostedCustomSource(mixed $option, array $read): void
	{
		$this->assertSame($read, pfb_custom_source_posted($option));
	}

	/** The user can keep an entry apart: in a new source, beside the one that the group has. */
	#[TestWith(['ipv4', '192.0.2.9'])]
	#[TestWith(['dnsbl', 'bad.example'])]
	public function testAGroupWithACustomSourceGetsAnotherWhenTheUserAsks(string $gtype, string $line): void
	{
		$use = self::use(self::TYPED, $gtype === 'dnsbl' ? ['action' => 'Deny'] : []);
		self::store([self::typed('kept.example', ['name' => 'G_custom'])], ['G' => [$use], 'Other' => [$use]], $gtype);
		$this->assertSame('G_custom_2', pfb_custom_source_add($gtype, 0, '+', $line));
		[$old, $new] = self::stored($gtype);
		$this->assertSame(['kept.example', "{$line}\r\n"], [base64_decode($old['text']), base64_decode($new['text'])]);
		[$group, $other] = pfb_shared_feeds_stored("feeds/{$gtype}", 1);
		$this->assertSame([self::TYPED, $new['id']], array_column($group['item'], 'feed'));
		$this->assertSame([self::TYPED], array_column($other['item'], 'feed'), 'the other group of the first source does not change');
	}

	public function testAGroupWithoutACustomSourceGetsOne(): void
	{
		self::store([self::own(['name' => 'D_custom'])], ['D' => [self::use(self::OWN, ['action' => 'Deny'])]], 'dnsbl');
		$this->assertSame('D_custom_2', pfb_custom_source_add('dnsbl', 0, '', 'bad.example'));
		$new = self::stored('dnsbl')[1];
		$this->assertSame(['id' => $new['id'], 'name' => 'D_custom_2', 'text' => base64_encode("bad.example\r\n"), 'state' => 'Enabled', 'cron' => 'Weekly'], $new);
		$this->assertMatchesRegularExpression(PFB_FEED_ID, $new['id']);
		$this->assertSame(['kind' => 'feed', 'state' => 'Enabled', 'feed' => $new['id'], 'action' => 'Deny'], pfb_shared_feeds_stored('feeds/dnsbl', 1)[0]['item'][1]);
		$this->assertSame([], pfb_feeds_faults('dnsbl', self::stored('dnsbl'), pfb_shared_feeds_stored('feeds/dnsbl', 1)));

		$long = str_repeat('g', 128);
		self::store([], [$long => []], 'dnsbl');
		$this->assertSame(str_repeat('g', 93) . '_custom', pfb_custom_source_add('dnsbl', 0, '', 'bad.example'), 'a name that Core can take');

		self::store([], ['G' => [['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'G_custom']]]);
		$this->assertSame('G_custom_2', pfb_custom_source_add('ipv4', 0, '', '192.0.2.9'), 'nor the name of another entry, of which Core would take the first');

		self::store([], ['G' => []]);
		$this->assertSame('G_custom', pfb_custom_source_add('ipv4', 0, '', '192.0.2.9'));
		$this->assertSame(['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::stored()[0]['id']], pfb_shared_feeds_stored('feeds/ipv4', 1)[0]['item'][0]);
	}

	/** What the widget links of a failure: the feed's or the group's own page, or nothing when none is stored. */
	#[TestWith(['pfB_G_v4', ['pfB_G', '/pfblockerng/pfblockerng_category_edit.php?type=ipv4&rowid=1']])]
	#[TestWith(['pfB_G_v6', ['pfB_G', '/pfblockerng/pfblockerng_category_edit.php?type=ipv6&rowid=0']])]
	#[TestWith(['pfB_G', ['pfB_G', '/pfblockerng/pfblockerng_category_edit.php?type=ipv4&rowid=1']])]
	#[TestWith(['pfB_Gone_v4', NULL])]
	#[TestWith(['DNSBL_D', ['DNSBL_D', '/pfblockerng/pfblockerng_category_edit.php?type=dnsbl&rowid=0']])]
	#[TestWith(['ip-set/G/ipv6', ['pfB_G', '/pfblockerng/pfblockerng_category_edit.php?type=ipv6&rowid=0']])]
	#[TestWith(['ip-set/D/ipv4', NULL])]
	#[TestWith(['feed/ipv4:Mine_v4', ['Mine', '/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&id=' . self::OWN]])]
	#[TestWith(['feed/ipv4:' . self::OWN, ['Mine', '/pfblockerng/pfblockerng_feed_edit.php?type=ipv4&id=' . self::OWN]])]
	#[TestWith(['feed/ipv6:Mine_v6', NULL])]
	#[TestWith(['feed/ipv4:Dutch_v4', ['Dutch', '/pfblockerng/pfblockerng_category_edit.php?type=ipv4&rowid=1']])]
	#[TestWith(['feed/dnsbl:Typed', ['Typed', '/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&id=' . self::TYPED]])]
	#[TestWith(['feed/dnsbl:Ends_v4', ['Ends_v4', '/pfblockerng/pfblockerng_feed_edit.php?type=dnsbl&id=' . self::DOMAINS]])]
	#[TestWith(['feed/ipv4:', NULL])]
	#[TestWith(['feed/ipv4:"><script>x</script>', NULL])]
	#[TestWith(['feed/blacklist:ut1:adult', NULL])]
	#[TestWith(['geoip', NULL])]
	#[TestWith(['dedup', NULL])]
	public function testTheLinkOfAFailure(string $item, ?array $link): void
	{
		self::store([self::own(), 'no feed', ['id' => 'x', 'name' => '"><script>x</script>']], ['First' => [], 'G' => [self::use(self::OWN), ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'Dutch']]]);
		self::store([], ['G' => []], 'ipv6');
		self::store([self::typed(), self::own(['id' => self::DOMAINS, 'name' => 'Ends_v4'])], ['D' => []], 'dnsbl');
		$this->assertSame($link, pfb_failed_item_link($item));
	}

	/** The page as a request for it shows it. @param array<string, mixed> $get @param array<string, mixed> $post */
	private static function page(string $name, array $get, array $post = []): Dom\HTMLDocument
	{
		$prior = [$_GET, $_POST, $_REQUEST];
		[$_GET, $_POST, $_REQUEST] = [$get, $post, $post + $get];
		try {
			return Dom\HTMLDocument::createFromString('<!DOCTYPE html><body>' . pfb_test_page_render("src/usr/local/www/pfblockerng/pfblockerng_{$name}.php"), LIBXML_NOERROR);
		} finally {
			[$_GET, $_POST, $_REQUEST] = $prior;
		}
	}

	/** @return array<string, ?string> what the select $name offers, and '' => the value selected */
	private static function select(Dom\HTMLDocument $page, string $name): array
	{
		$options = iterator_to_array($page->querySelectorAll("select[name=\"{$name}\"] option"));
		$chosen = array_values(array_filter($options, static fn($o): bool => $o->hasAttribute('selected')));
		return ['chosen' => $chosen === [] ? NULL : implode('|', array_map(static fn($o): string => $o->getAttribute('value'), $chosen)),
			'offered' => array_map(static fn($o): string => $o->getAttribute('value'), $options)];
	}

	private static function text(Dom\HTMLDocument $page): string
	{
		return (string) preg_replace('/\s+/', ' ', $page->body->textContent);
	}

	/** Issue #6676: what to do with a feed comes first, the search is a form of its own, and the settings of the catalog are last. */
	public function testTheFeedsPageHasItsSectionsInOrder(): void
	{
		$page = self::page('feeds', ['type' => 'dnsbl']);
		$titles = array_map(static fn($h): string => $h->textContent, iterator_to_array($page->querySelectorAll('h2')));
		$this->assertSame(['Your Feeds', 'Search', 'Predefined Feeds', 'Feeds Catalog'], $titles);
		$labels = array_map(static fn($l): string => $l->textContent, iterator_to_array($page->querySelectorAll('.pfb-finder label')));
		$this->assertSame(['Name', 'Language', 'License', 'Commercial Use', 'Account', 'Sort By'], $labels);
		foreach (['#pfb_catalog .pfb-finder [data-find]', '#pfb_catalog .list-group > .list-group-item', '#pfb_catalog [role=status] [data-similar][hidden]', '#pfb_catalog [role=status] [data-none][hidden]'] as $part) {
			$this->assertNotNull($page->querySelector($part), $part);
		}
	}

	/** Issue #6676: the note has the owner's words and markup. */
	public function testTheNoteAboveThePredefinedFeeds(): void
	{
		$this->assertSame('Feeds on this page are categorized by what they block. <strong>Note:</strong> <em>pfBlockerNG</em> does not maintain the feeds themselves. '
			. 'They are offered as-is and without guarantees. Use them at your own risk.', self::page('feeds', ['type' => 'ipv4'])->querySelector('.pfb-catalog-note')->innerHTML);
	}

	/** The live check of regular expressions has the length limit that is stored: the page can switch to them, whatever it was opened with. */
	#[TestWith(['regex', 'on', "cap: '1'"])]
	#[TestWith(['domains', 'on', "cap: '1'"])]
	#[TestWith(['regex', '', "cap: '0'"])]
	public function testTheLiveCheckHasTheStoredLimit(string $content, string $cap, string $limit): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_regex_cap', $cap);
		$id = pfb_feed_save(self::post(['new' => 'typed', 'text' => 'ads', 'contentkind' => $content]), 'dnsbl')['id'];
		$page = self::page('feed_edit', ['type' => 'dnsbl', 'id' => $id])->saveHtml();
		$this->assertStringContainsString($limit, $page);
		$this->assertStringContainsString('fromTextareaCustomList(', $page);
	}

	/** Scenario, issue #6760: the live check asks Core what the save asks. GIVEN a stored list that a group uses, or a new one for groups with a rule of their
	 *  own WHEN its editor is checked while one types THEN Core gets the same feeds and groups as at the save, AND nothing is stored. */
	#[TestWith(['ipv4', ['id' => self::TYPED, 'name' => 'Typed']])]
	#[TestWith(['ipv6', ['new' => 'typed', 'name' => 'List', 'groups' => ['A']]])]
	#[TestWith(['dnsbl', ['id' => self::TYPED, 'name' => 'Typed', 'contentkind' => 'tlds']])]
	#[TestWith(['dnsbl', ['new' => 'typed', 'name' => 'List', 'contentkind' => 'domains', 'groups' => ['A']]])]
	public function testTheLiveCheckAsksCoreWhatTheSaveAsks(string $gtype, array $post): void
	{
		self::store([self::own(), self::typed('x y', ['name' => 'Typed'])], ['A' => [self::use(self::TYPED, $gtype === 'dnsbl' ? ['action' => 'NoAAAA'] : [])]], $gtype);
		if ($gtype !== 'dnsbl') {
			config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config/0/action', 'Exempt');
		}
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => []]], 'error' => NULL];
		$before = $GLOBALS['config'];
		$asked = function (callable $ask): string {
			$this->calls = [];
			$ask();
			$params = array_column(array_filter($this->calls, static fn(array $call): bool => $call[0] === 'ValidateSettings'), 1);
			$this->assertCount(1, $params);
			$json = json_encode($params[0], JSON_THROW_ON_ERROR);
			$ids = array_diff(array_column($params[0]['changes'][array_key_first($params[0]['changes'])]['feeds'], 'id'), [self::OWN, self::TYPED]);
			return str_replace([...$ids, ...str_replace('-', '_', $ids), 'List'], 'new', $json);
		};
		$save = $asked(static fn(): array => pfb_feed_save(self::post($post + ['text' => "a b\n# c", 'cron' => 'Weekly']), $gtype));
		$this->assertStringContainsString($gtype === 'dnsbl' ? 'noaaaa' : 'Exempt', $save);
		$this->assertSame($save, $asked(static fn(): array => pfb_feed_text_diagnostics(['type' => $gtype, 'text' => "a b\n# c"] + $post)));
		$this->assertSame($before, $GLOBALS['config']);
	}

	/** An entry of a group can have any name, and Core leaves out the second of two with one name: the new list must not be that one. */
	public function testTheLiveCheckOfANewListKeepsItsPlaceInTheGroup(): void
	{
		self::store([], ['A' => [['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS64500', 'name' => 'List']]], 'ipv4');
		pfb_feed_text_diagnostics(['type' => 'ipv4', 'new' => 'typed', 'groups' => ['A'], 'text' => '10.0.0.0/7']);
		$asked = $this->calls[array_key_last($this->calls)][1]['changes']['feeds/ipv4'];
		$this->assertCount(2, $asked['groups'][0]['entries']);
	}

	/** The live check tells the lines of its own list, in the words of the save, and nothing else: not what another list has, nor what the form lacks yet. */
	public function testTheLiveCheckTellsTheLinesOfItsList(): void
	{
		self::store([self::typed('x')], [], 'dnsbl');
		$fault = static fn(string $field, string $code, array $params): array => ['field' => "changes.feeds/dnsbl.{$field}", 'message' => 'm', 'code' => $code, 'params' => $params];
		$this->answers['ValidateSettings'] = ['status' => 400, 'body' => ['error' => ['code' => 'invalid_argument', 'message' => 'x', 'fieldErrors' => [
			$fault('feeds[0].text', 'typed_line', ['line' => 1, 'value' => 'other']), $fault('feeds[1].name', 'other', []),
			$fault('feeds[1].text', 'typed_line', ['line' => 2, 'value' => 'a/b']), $fault('feeds[1].text', 'typed_regex', ['line' => 3, 'detail' => 'missing closing )'])]]], 'error' => NULL];
		$this->assertSame([['line' => 2, 'message' => 'Line 2: "a/b" is not a domain name or a rule that DNSBL can use.', 'severity' => 'error'],
			['line' => 3, 'message' => 'Line 3 is not a regular expression that DNSBL can use: missing closing )', 'severity' => 'error']],
			pfb_feed_text_diagnostics(['type' => 'dnsbl', 'new' => 'typed', 'text' => "a\na/b\n/(/"]));
		$this->calls = [];
		foreach ([['type' => 'dnsbl', 'id' => self::OWN], ['type' => 'dnsbl', 'id' => 'gone'], ['type' => 'x', 'new' => 'typed'], ['type' => ['dnsbl'], 'new' => 'typed'], ['type' => 'dnsbl'], []] as $none) {
			$this->assertSame([], pfb_feed_text_diagnostics($none + ['text' => 'a/b']));
		}
		$this->assertSame([], $this->calls, 'Core is not asked about what is no Custom List');
	}

	/** Every page over feeds and groups whose texts hold markup: it shows them as they are, and as nothing else. */
	#[TestWith(['ipv4'])]
	#[TestWith(['ipv6'])]
	#[TestWith(['dnsbl'])]
	public function testThePagesShowStoredTextsAsText(string $gtype): void
	{
		$evil = '"><b class="evil">&amp;\'';
		self::store([self::own(['name' => "N{$evil}", 'url' => "https://h.example/{$evil}", 'headers' => ['item' => [['name' => 'A', 'value' => $evil]]], 'credential' => $evil, 'srcint' => $evil,
			'script_pre' => $evil, 'cron' => $evil, 'state' => $evil]), self::typed("192.0.2.1 # {$evil}")], ["G{$evil}" => [self::use(self::OWN), self::use(self::TYPED), self::use($evil)]], $gtype);
		foreach (['description', 'action', 'block_response', 'block_log', 'aliaslog', 'agateway_in', 'aliasports_in', 'sort'] as $key) {
			config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . "/config/0/{$key}", $evil);
		}
		$get = ['type' => $gtype];
		$pages = [['feeds', $get], ['feed_edit', $get + ['id' => self::OWN]], ['feed_edit', $get + ['id' => self::TYPED]], ['feed_edit', $get + ['new' => PFB_FEED_TYPED]], ['feed_edit', $get],
			['category_edit', $get + ['rowid' => '0']], ['category_edit', $get + ['rowid' => '9']], ['category_edit', $get + ['act' => 'add', 'atype' => $evil]], ['category', $get], ['blacklist', []]];
		foreach ($pages as [$name, $request]) {
			$page = self::page($name, $request);
			$this->assertCount(0, $page->querySelectorAll('.evil'), $name . json_encode($request));
			$this->assertGreaterThan(0, $page->querySelectorAll('input, select')->length, $name);
		}
		$editor = self::page('feed_edit', $get + ['id' => self::OWN]);
		$this->assertSame(["N{$evil}", "https://h.example/{$evil}", $evil],
			array_map(static fn(string $f): string => $editor->querySelector("[name={$f}]")->getAttribute('value'), ['name', 'url']) + [2 => self::select($editor, 'srcint')['chosen']]);
		$this->assertSame("192.0.2.1 # {$evil}", self::page('feed_edit', $get + ['id' => self::TYPED])->querySelector('textarea')->textContent);
	}

	/** Issue #3955: after a refusal the form holds what was posted, and still names the group that it was loaded from. */
	public function testARefusedGroupComesBackAsItWasPosted(): void
	{
		self::store([self::own(), self::typed()], ['A' => [self::use(self::OWN)], 'B' => []]);
		$value = static fn(Dom\HTMLDocument $page, string $name): ?string => $page->querySelector("[name=\"{$name}\"]")?->getAttribute('value');
		$page = self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0']);
		$this->assertSame(['A', 'A', 'Deny_Both', '0', 'feed|' . self::OWN], [$value($page, 'aliasname'), $value($page, 'aliasname_loaded'), self::select($page, 'action')['chosen'],
			$value($page, 'rowid'), $value($page, 'entry-0')]);
		$this->assertSame('', $value(self::page('category_edit', ['type' => 'ipv4', 'rowid' => '2']), 'aliasname_loaded'), 'a new group');

		$post = self::form('ipv4', 0, ['aliasname' => 'B', 'description' => 'Posted', 'action' => 'Permit_Outbound', 'entry-0' => 'feed|' . self::TYPED, 'state-0' => 'Disabled', 'save' => '1']);
		self::store([self::own(), self::typed()], ['Another' => [], 'B' => []]);
		$page = self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0'], $post);
		$this->assertCount(1, $page->querySelectorAll('.input-errors li'));
		$this->assertSame(['B', 'A', 'Posted', 'Permit_Outbound', 'feed|' . self::TYPED, 'Disabled'], [$value($page, 'aliasname'), $value($page, 'aliasname_loaded'), $value($page, 'description'),
			self::select($page, 'action')['chosen'], $value($page, 'entry-0'), self::select($page, 'state-0')['chosen']]);
		$this->assertNull($value($page, 'entry-1'));
		unset($post['aliasname_loaded']);
		$this->assertSame('', $value(self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0'], $post), 'aliasname_loaded'), 'a save again is refused again');
	}

	/** Core uses the entries as they are stored, and the page shows them so. A save puts them by name, if the user wants that: what is on first, upper and lower case alike, numbers as numbers. */
	public function testTheOrderOfTheEntriesOfAGroup(): void
	{
		$ids = array_map(static fn(int $n): string => sprintf('cccccccc-cccc-4ccc-8ccc-%012d', $n), range(0, 4));
		$feeds = array_map(static fn(string $id, string $name): array => self::own(['id' => $id, 'name' => $name]), $ids, ['b10', 'B2', 'a', 'c', 'A0']);
		$items = [self::use($ids[0]), self::use($ids[1]), self::use($ids[2], ['state' => 'Disabled']), ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'aa_NL'], self::use($ids[3]), self::use($ids[4])];
		self::store($feeds, ['G' => $items]);
		$shown = static fn(): array => array_map(static fn($r): string => $r->querySelector('input[type=text]')?->getAttribute('value') ?? $r->querySelector('.pfb-entry-name')->textContent,
			iterator_to_array(self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0'])->querySelectorAll('#pfb_entries tbody tr')));
		$stored = ['b10', 'B2', 'a', 'aa_NL', 'c', 'A0'];
		$this->assertSame($stored, $shown());
		$this->assertSame([], pfb_group_save(self::form('ipv4', 0, ['sort' => 'no-sort']), 'ipv4', 0)['errors']);
		$this->assertSame($stored, $shown());
		$this->assertSame([], pfb_group_save(self::form('ipv4', 0, ['sort' => 'sort']), 'ipv4', 0)['errors']);
		$this->assertSame(['A0', 'aa_NL', 'B2', 'b10', 'c', 'a'], $shown());

		self::store([self::own(['id' => self::OPEN, 'name' => 'Aa']), self::own(['name' => 'Mine'])], ['G' => [self::use(self::OPEN), self::use(self::OWN)]]);
		$this->assertSame([], pfb_group_save(self::form('ipv4', 0, ['sort' => 'sort']), 'ipv4', 0)['errors']);
		$this->assertSame(['Mine', 'The Open list'], $shown(), 'by the name that the page shows, not by the stored one');

		$category = static fn(string $code): array => ['kind' => 'category', 'state' => 'Enabled', 'provider' => 'ut1', 'category' => $code, 'action' => 'Deny'];
		self::store([], ['D' => [$category('agressif'), $category('publicite')]], 'dnsbl');
		$this->assertSame([], pfb_group_save(self::form('dnsbl', 0), 'dnsbl', 0)['errors']);
		$this->assertSame(['publicite', 'agressif'], array_column(self::saved('dnsbl')[0]['item'], 'category'), 'Advertisement, then Aggressive');
	}

	/** Issues #5979 and #5983: names that PHP compares as one number are apart, and what is gone stays on offer, so that a save keeps it. */
	public function testWhatIsChosenByNameIsShownAsStored(): void
	{
		config_set_path('gateways', ['gateway_item' => [['name' => 'WAN_DHCP'], ['name' => '1e1']], 'gateway_group' => [['name' => '10e0']]]);
		config_set_path('installedpackages/pfblockerngcredentials/config', array_map(static fn(string $id): array => ['id' => $id, 'item' => [['name' => 'token', 'value' => 'x']]], ['1', '01', '1e0']));
		foreach (['default', 'WAN_DHCP', '1e1', '10e0', '010e0'] as $gateway) {
			self::store([], ['G' => []]);
			config_set_path('installedpackages/pfblockernggroupsv4/config/0/agateway_out', $gateway);
			$page = self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0']);
			$this->assertSame(['chosen' => $gateway, 'offered' => array_values(array_unique(['default', 'WAN_DHCP', '1e1', '10e0', $gateway]))], self::select($page, 'agateway_out'));
			$this->assertSame([], pfb_group_save(self::form('ipv4', 0, ['agateway_out' => $gateway, 'agateway_in' => 'NOWHERE']), 'ipv4', 0)['errors']);
			$this->assertSame(['default', $gateway], [self::saved()[0]['agateway_in'], self::saved()[0]['agateway_out']]);
		}
		foreach (['', '1', '01', '1e0', '001'] as $set) {
			self::store([self::own(['credential' => $set, 'srcint' => 'igb7'])]);
			$page = self::page('feed_edit', ['type' => 'ipv4', 'id' => self::OWN]);
			$this->assertSame(['chosen' => $set, 'offered' => array_values(array_unique(['', '1', '01', '1e0', $set]))], self::select($page, 'credential'));
			$this->assertSame('igb7', self::select($page, 'srcint')['chosen']);
		}
		$this->assertSame([], pfb_feed_save(self::post(['id' => self::OWN, 'srcint' => 'igb7']), 'ipv4')['errors']);
		$this->assertSame('igb7', self::stored()[0]['srcint']);
	}

	/** Issue #1106: a field may arrive as an array, whatever the form has there. */
	public function testAnArrayForEachFieldIsNoText(): void
	{
		self::store([self::own()], ['G' => [self::use(self::OWN)]]);
		$list = static fn(array $post): array => array_map(static fn(mixed $v): array => [$v], $post);
		$this->assertNotSame([], pfb_feed_save($list(self::post()), 'ipv4')['errors']);
		$this->assertNotSame([], pfb_group_save($list(self::form('ipv4', 0)), 'ipv4', 0)['errors']);
		$this->assertNotSame([], pfb_group_save(['aliasname_loaded' => 'G'] + $list(self::form('ipv4', 0)), 'ipv4', 0)['errors']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		foreach (['feed_edit', 'category_edit', 'feeds', 'category'] as $name) {
			self::page($name, ['type' => ['ipv4'], 'id' => ['x'], 'rowid' => ['0'], 'act' => ['add'], 'atype' => ['x'], 'category' => ['x'], 'into' => ['x'], 'groups' => 'x']);
		}
	}

	/** An address that a browser or an import escaped is the one that the server must get, and a second save changes nothing (issue #4903). */
	#[TestWith(['https://h.example/l?a=1&amp;b=2', 'https://h.example/l?a=1&b=2'])]
	#[TestWith(['https://h.example/l?a=1&amp;amp;b=2', 'https://h.example/l?a=1&b=2'])]
	#[TestWith(["https://h.example/l\u{FEFF}?a='1'", "https://h.example/l?a='1'"])]
	public function testAnAddressIsStoredAsTheServerMustGetIt(string $posted, string $want): void
	{
		self::store([self::own()]);
		foreach ([$posted, $want] as $url) {
			$this->assertSame([], pfb_feed_save(self::post(['id' => self::OWN, 'url' => $url]), 'ipv4')['errors']);
			$this->assertSame($want, self::stored()[0]['url']);
			$this->assertSame($want, self::page('feed_edit', ['type' => 'ipv4', 'id' => self::OWN])->querySelector('[name=url]')->getAttribute('value'));
		}
	}

	/** Issue #6411: a post-process script cannot change the entries, but a copy it leaves without content marks an IP feed without entries as empty. */
	public function testTheHelpOfThePostProcessScriptSaysWhenItMarksAFeedAsEmpty(): void
	{
		self::store([self::own()], ['G' => []]);
		$help = self::text(self::page('feed_edit', ['type' => 'ipv4', 'id' => self::OWN]));

		$this->assertStringContainsString('so it cannot add or remove entries.', $help);
		$this->assertStringContainsString('One exception, for an IPv4 or IPv6 feed: a download that would fail because it has no entry that can be read counts as empty, without a failure, '
			. 'when the script leaves its copy without content.', $help);
	}

	/** What the user must know before choosing: when a kept feed is downloaded again (issue #5857), what Permit does not open, what the filter for private and reserved addresses drops (issue #5516). */
	public function testWhatTheEditorsSay(): void
	{
		self::store([self::own(), self::typed()], ['G' => []]);
		self::store([], ['D' => []], 'dnsbl');
		$feed = self::text(self::page('feed_edit', ['type' => 'ipv4', 'id' => self::OWN]));
		$this->assertStringContainsString('Download once: downloads the feed once and keeps the list. It is only downloaded again when its download is lost, or when Force Download on Update is set to All feeds or All downloadable data.', $feed);
		$this->assertStringContainsString('Never skips the scheduled checks. The feed is only downloaded again when its download is lost, or when Force Download on Update is set to All feeds or All downloadable data.', $feed);
		$filter = 'With Private and Reserved Address Filter on, the private and reserved addresses of a domain name are left out';
		$this->assertStringNotContainsString($filter, $feed);
		$this->assertStringContainsString($filter, self::text(self::page('feed_edit', ['type' => 'ipv6', 'new' => PFB_FEED_TYPED])));
		$this->assertStringNotContainsString($filter, self::text(self::page('feed_edit', ['type' => 'dnsbl', 'new' => PFB_FEED_TYPED])));

		$typed = self::text(self::page('feed_edit', ['type' => 'dnsbl', 'new' => PFB_FEED_TYPED]));
		$this->assertStringContainsString('Enter one top-level domain per line, for example xyz. Every domain that ends in it is included, also when it is in the Public Suffix List, such as co.uk.', $typed);

		$page = self::page('category_edit', ['type' => 'dnsbl', 'rowid' => '0']);
		$group = self::text($page);
		$this->assertStringContainsString('Permit allows them. A Custom List on Permit opens every block: example.com allows that name and www.example.com, and .example.com all its subdomains too. A feed on Permit only opens ordinary feed blocks: those of Custom Lists, your settings and rules marked $important stay.', $group);
		$this->assertStringContainsString('When the group is enabled, the Action of each entry blocks or allows its domains.', $group);
		$this->assertStringContainsString((string) preg_replace('/\s+/', ' ', strip_tags(pfb_dnsbl_block_response_help())), $group);
		$this->assertSame(['Disabled' => 'Disabled', 'unbound' => 'Enable'], pfb_group_choices('dnsbl', [])['action']);
		$this->assertSame(['default' => 'Default (Null address)'] + pfb_dnsbl_block_response_labels(), pfb_group_choices('dnsbl', [])['block_response']);
		$this->assertSame(['default' => 'Default (On)', 'on' => 'On', 'off' => 'Off'], pfb_group_choices('dnsbl', [])['block_log']);
	}

	/**
	 * Issue #6385: pfSense escapes each input error itself, so a page gives it plain text. The user reads `>`, `&` and an apostrophe as
	 * they are, not as `&gt;`, `&amp;` and `&#039;`.
	 */
	public function testAnInputErrorShowsItsCharactersAsTheyAre(): void
	{
		$errors = static fn(string $name, array $get, array $post = []): string => (string) self::page($name, $get, $post)->querySelector('.input-errors')?->textContent;
		self::store([pfb_feed_of_catalog(pfb_catalog_feeds('ipv4')[self::KEYED], 'EveryDay', [])], ['First' => [self::use(self::KEYED)]]);
		$shown = ['the feed editor' => $errors('feed_edit', ['type' => 'ipv4', 'id' => self::KEYED],
				['save' => '1', 'type' => 'ipv4', 'id' => self::KEYED] + self::post(['name' => 'Keyed', 'url' => 'https://keyed.example/{token}', 'credential' => 'paid'])),
			'a link of the group editor' => $errors('category_edit', ['type' => 'ipv4', 'act' => 'addgroup', 'atype' => 'Go&ne']),
			'a refused save of the group editor' => $errors('category_edit', ['type' => 'ipv4', 'rowid' => '0'], self::form('ipv4', 0, ['aliasname' => 'pfB_Europe_v4', 'save' => '1']))];

		$this->answers['AcceptFeedCatalog'] = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'the catalog <v3> waits now']], 'error' => NULL];
		$shown['the Feeds page'] = $errors('feeds', ['type' => 'ipv4'], ['accept_catalog' => 'v2']);

		$want = ['the feed editor' => 'Add it under Feeds > Credentials', 'a link of the group editor' => 'has no Go&ne any more',
			'a refused save of the group editor' => 'The Keyed list: The credential set paid does not exist on this firewall. Add it under Feeds > Credentials', 'the Feeds page' => 'conflict: the catalog <v3> waits now'];
		foreach ($want as $page => $part) {
			$this->assertStringContainsString($part, $shown[$page], $page);
		}
	}

	/** Issue #6465: the heading of the groups tells the user to drag only while pfSense lets rows be dragged. */
	public function testTheHeadingOfTheGroupsSaysToDragOnlyWhileRowsCanBeDragged(): void
	{
		$heading = static fn(): string => (string) self::page('category', ['type' => 'ipv4'])->querySelector('h2.panel-title')?->textContent;

		$this->assertStringContainsString('(Drag to change order)', $heading());
		config_set_path('system/webgui/roworderdragging', '');
		$this->assertStringNotContainsString('Drag', $heading());
		$this->assertStringContainsString('Summary', $heading());
	}

	/** Issue #5692: a link of a page drawn from another catalog says that its feed is gone, and its form replaces no group. */
	#[TestWith(['add', self::OPEN, TRUE])]
	#[TestWith(['addgroup', 'Whitelist|192.0.2.1|x', TRUE])]
	#[TestWith(['add', self::OWN, FALSE])]
	#[TestWith(['addgroup', 'Gone', FALSE])]
	public function testALinkOfAnotherCatalogSaysSo(string $action, string $what, bool $known): void
	{
		self::store([], ['First' => [], 'Second' => []]);
		$page = self::page('category_edit', ['type' => 'ipv4', 'act' => $action, 'atype' => $what]);
		$this->assertSame($known ? 0 : 1, $page->querySelectorAll('.input-errors li')->length);
		$this->assertSame(['2', ''], array_map(static fn(string $f): string => $page->querySelector("[name={$f}]")->getAttribute('value'), ['rowid', 'aliasname_loaded']));
	}

	/** Issue #6106: the page gives the feed to the group that the link names, and its choice of another keeps the category. */
	public function testALinkOfACatalogFeedNamesTheGroupAndTheCategory(): void
	{
		self::store([], ['First' => [], 'Second' => []]);
		$evil = '"><script>alert(1)</script>';
		$page = self::page('category_edit', ['type' => 'ipv4', 'act' => 'add', 'atype' => self::OPEN, 'category' => $evil, 'into' => 'Second']);
		$value = static fn(string $name): ?string => $page->querySelector("[name={$name}]")?->getAttribute('value');
		$this->assertSame(['1', 'Second', 'feed|' . self::OPEN], array_map($value, ['rowid', 'aliasname_loaded', 'entry-0']));
		$chosen = $page->querySelector('#pfb_add_to [aria-current]');
		parse_str((string) parse_url($chosen->getAttribute('href'), PHP_URL_QUERY), $query);
		$this->assertSame(['Second', $evil], [$chosen->textContent, $query['category']]);
		$this->assertStringNotContainsString($evil, $page->saveHtml());
		$this->assertSame('2', self::page('category_edit', ['type' => 'ipv4', 'act' => 'add', 'atype' => self::OPEN, 'into' => ''])->querySelector('[name=rowid]')->getAttribute('value'));
		$this->assertCount(0, self::page('category_edit', ['type' => 'ipv4', 'rowid' => '0'])->querySelectorAll('#pfb_add_to'), 'nothing to choose in a group that is opened by itself');
	}

	/** Issue #6731: the help of Download Mode explains both choices, and its first sentence and default stay visible. */
	public function testTheHelpOfDownloadModeHasAnItemForEachChoice(): void
	{
		$mode = self::page('feed_edit', ['type' => 'dnsbl'])->querySelector('select[name=state]')->parentElement;
		$texts = static fn(string $css): array => array_map(static fn($e): string => trim($e->textContent), iterator_to_array($mode->querySelectorAll($css)));
		$this->assertSame(['Normal', 'Download once'], $texts('option'));
		$this->assertSame($texts('option'), $texts('.infoblock > ul > li > strong:first-child'));
		$this->assertCount(2, $texts('.infoblock li'));
		$mode->querySelector('.infoblock')->remove();
		$this->assertMatchesRegularExpression('~When the feed is downloaded\.\s+Default: Normal\.~', $mode->textContent, 'what stays visible');
	}

	/** Issue #6731: the help of Format has one item for each choice that the menu of the tab has, in its order and under its name. */
	#[TestWith(['ipv4', ['Auto' => 'one address, network or range per line', 'Regex' => 'several on one line', 'RSync' => 'rsync://user:password@host/module/path']])]
	#[TestWith(['ipv6', ['Auto' => 'one address, network or range per line', 'Regex' => 'several on one line', 'RSync' => 'rsync://user:password@host/module/path']])]
	#[TestWith(['dnsbl', ['Auto' => 'domain names', 'RSync' => 'rsync://user:password@host/module/path']])]
	public function testTheHelpOfFormatHasAnItemForEachChoice(string $gtype, array $choices): void
	{
		$format = self::page('feed_edit', ['type' => $gtype])->querySelector('select[name=format]')->parentElement;
		$texts = static fn(string $css): array => array_map(static fn($e): string => trim($e->textContent), iterator_to_array($format->querySelectorAll($css)));
		$this->assertSame(array_keys($choices), $texts('option'));
		$this->assertSame(array_keys($choices), $texts('.infoblock > ul > li > strong:first-child'));
		$this->assertCount(count($choices), $texts('.infoblock li'));
		foreach (array_values($choices) as $i => $says) {
			$this->assertStringContainsString($says, $texts('.infoblock li')[$i]);
		}
		$format->querySelector('.infoblock')->remove();
		$this->assertStringContainsString('Default: Auto.', $format->textContent, 'what stays visible');
	}

	/** Issue #6758: what a line needs stays visible, and each other rule is an item. Each content has a block of its own, which goes with it. */
	#[TestWith(['domains', 'Enter one domain name or Adblock rule per line. Start a line with a dot to include all subdomains: .example.com. Use # to add a comment.', [
		'Adblock rules such as ||example.com^ need no header, and you can mix them with plain names. An asterisk stands for any text: ||ads*.example.com^.',
		'An Adblock regular expression between slashes works too: /^ads[0-9]+\./. For regular expressions without slashes, use a Custom List of the type Regular expressions.',
		'To block, the dot does not work for a name in the Public Suffix List, such as .com, .co.uk or .github.io: only that name itself is blocked. On Permit, the dot works for every name.',
		'To block a whole top-level domain, use a Custom List of the type TLDs.',
		'Wildcard Blocking does not apply to these lines.',
		'With an Adblock header at the top, a line such as .example.com does not work: use ||example.com^.']])]
	#[TestWith(['regex', 'Enter one regular expression per line, in RE2 syntax. It matches any part of a name, without regard to case. Use # to add a comment.', [
		'Lookarounds and backreferences do not work.',
		'The text after # names the expression in reports. Use \# to match a #.',
		'DNSBL does not use an expression that is over one of these limits: At most 1,024 bytes. At most 5,000 instructions when compiled. At most 32,768 character-range entries. At most 4 \p or \P escapes. At most 2,048 characters to case-fold in its ranges and classes.']])]
	#[TestWith(['tlds', 'Enter one top-level domain per line, for example xyz. Every domain that ends in it is included, also when it is in the Public Suffix List, such as co.uk. Use # to add a comment.', []])]
	public function testTheHelpOfADnsblCustomListHasAnItemForEachRule(string $content, string $visible, array $items): void
	{
		$help = self::page('feed_edit', ['type' => 'dnsbl', 'new' => PFB_FEED_TYPED])->querySelector("[data-content={$content}]");
		$text = static fn(Dom\Element $e): string => trim((string) preg_replace('/\s+/', ' ', strip_tags(str_replace('<li>', ' <li>', $e->innerHTML))));
		$this->assertSame($items, array_map($text, iterator_to_array($help->querySelectorAll('.infoblock > ul > li'))));
		$this->assertCount($content === 'regex' ? 5 : 0, $help->querySelectorAll('.infoblock li > ul > li'), 'the limits of an expression');
		$this->assertSame($content === 'regex' ? 'https://github.com/google/re2/wiki/Syntax' : NULL, $help->querySelector('a')?->getAttribute('href'));
		$help->querySelector('.infoblock')?->remove();
		$this->assertSame($visible, $text($help));
	}

	/** Issue #6758: the panel of a group has the same help as the editor: what a line needs is visible there too. */
	public function testTheAddPanelHasTheHelpOfTheEditor(): void
	{
		self::store([], ['D' => []], 'dnsbl');
		$help = self::page('category_edit', ['type' => 'dnsbl', 'rowid' => '0'])->querySelector('#pfb_add_panel [data-kind=new] .help-block');
		$this->assertStringStartsWith(pfb_feed_text_help('dnsbl'), $help->innerHTML);
		$this->assertStringEndsWith('once you save this group.', $help->textContent);
	}

	/** Issue #1777: UT1's categories have a name and a description in each language that the page offers, of the package's own file. */
	public function testEveryCategoryOfUt1HasANameInEachLanguage(): void
	{
		$files = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/*_global_usage';
		foreach (array_keys(pfb_category_choices()['blacklist_lang']) as $language) {
			$ut1 = pfb_category_providers((string) $language, $files)['ut1'];
			$this->assertStringStartsWith('https://', $ut1['feed']);
			$this->assertGreaterThan(40, count($ut1['categories']));
			$this->assertSame([], array_filter($ut1['categories'], static fn(array $c): bool => trim($c['name']) === ''), (string) $language);
		}
	}
}
