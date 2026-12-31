<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Issue #6106 -- a feed of the catalog is added to a group of the user's choice, or to a new one that is named for its category. */
#[CoversFunction('pfb_group_prefill')]
#[CoversFunction('pfb_group_add_to')]
#[CoversFunction('pfb_catalog_categories')]
#[CoversFunction('pfb_catalog_frequencies')]
#[CoversFunction('pfb_group_entry_search')]
#[CoversFunction('pfb_feeds_by_category_html')]
final class CatalogFeedToGroupTest extends TestCase
{
	private const SHIPPED = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle';
	private const BOTH = '11111111-1111-4111-8111-111111111111';
	private const CUT = '22222222-2222-4222-8222-222222222222';
	private const DEAD = '33333333-3333-4333-8333-333333333333';
	private const SAME = '55555555-5555-4555-8555-555555555555';
	private const SERVERS = '77777777-7777-4777-8777-777777777777';
	private const ALLOWED = '66666666-6666-4666-8666-666666666666';
	private const DOMAINS = '44444444-4444-4444-8444-444444444444';

	private array $prior;
	private string $bundle;

	protected function setUp(): void
	{
		$this->prior = [$GLOBALS['config'] ?? [], $GLOBALS['pfb']];
		$this->bundle = (string) tempnam(sys_get_temp_dir(), 'pfb_bundle');
		$text = static fn(string $key): array => ['i18n' => $key];
		$category = static fn(string $id): array => ['id' => $id, 'label' => $text("{$id}.l"), 'description' => $text("{$id}.d")];
		$feed = static fn(string $id, string $header, array $more): array => ['id' => $id, 'header' => $header, 'url' => "https://{$header}.example/", 'feed' => $header] + $more;
		$ids = ['cat.ip.attackers', 'cat.ip.file-sharing', 'cat.ip.later'];
		file_put_contents($this->bundle, pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => $text('d'), 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => $text('d'), 'secret' => TRUE]]]],
			'ipv4' => ['PRI9' => ['description' => $text('d'), 'action' => 'block', 'cron' => '04hours', 'feeds' => [
				$feed(self::BOTH, 'Both', ['categories' => $ids, 'update_frequency' => 'PT12H', 'alternate' => [['id' => self::CUT, 'header' => 'Cut', 'url' => 'https://cut.example/', 'credential' => 'paid', 'update_frequency' => 'P1D'],
					['id' => self::SAME, 'header' => 'Same', 'url' => 'https://same.example/']]]),
				$feed(self::DEAD, 'Dead', ['categories' => $ids, 'status' => 'discontinued'])]],
				'OK9' => ['description' => $text('d'), 'action' => 'permit', 'cron' => 'Weekly', 'feeds' => [$feed(self::SERVERS, 'Servers', ['categories' => ['cat.ip.later', 'cat.ip.attackers']])]]],
			'ipv6' => [], 'dnsbl' => ['D' => ['description' => $text('d'), 'action' => 'block', 'cron' => 'Weekly', 'feeds' => [$feed(self::DOMAINS, 'Domains', ['categories' => ['cat.dnsbl.ads']])]],
				'P' => ['description' => $text('d'), 'action' => 'permit', 'cron' => 'Weekly', 'feeds' => [$feed(self::ALLOWED, 'Allowed', ['categories' => ['cat.dnsbl.ads']])]]]],
			['en' => ['d' => 'D', 'cat.dnsbl.ads.l' => 'Ads', 'cat.dnsbl.ads.d' => 'They sell.'] + array_merge(...array_map(static fn(string $id): array => ["{$id}.l" => "Label of {$id}", "{$id}.d" => "About {$id}"], $ids))],
			['ip' => array_map($category, $ids), 'dnsbl' => [$category('cat.dnsbl.ads')]]));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['feeds' => $this->bundle] + $this->prior[1];
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 0, 'body' => NULL, 'error' => 'no service'];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb']] = $this->prior;
		unset($GLOBALS['pfb_test_core_call']);
		unlink($this->bundle);
	}

	/** @return array<string, array{0: string, 1: string, 2: string, 3: array<string, string>}> */
	public static function newGroups(): array
	{
		return [
			'the category of the link' => ['ipv4', self::BOTH, 'cat.ip.file-sharing', ['aliasname' => 'File_sharing', 'description' => 'About cat.ip.file-sharing', 'action' => 'Deny_Outbound']],
			'attackers come in'        => ['ipv4', self::BOTH, 'cat.ip.attackers', ['aliasname' => 'Attackers', 'description' => 'About cat.ip.attackers', 'action' => 'Deny_Inbound']],
			'no category in the link'  => ['ipv4', self::CUT, '', ['aliasname' => 'Attackers', 'description' => 'About cat.ip.attackers', 'action' => 'Deny_Inbound']],
			'one of another feed'      => ['ipv4', self::BOTH, 'cat.dnsbl.ads', ['aliasname' => 'Attackers', 'description' => 'About cat.ip.attackers', 'action' => 'Deny_Inbound']],
			'one of a later release'   => ['ipv4', self::BOTH, 'cat.ip.later', ['aliasname' => 'Later', 'description' => 'About cat.ip.later', 'action' => 'Disabled']],
			'a list to allow'          => ['ipv4', self::SERVERS, 'cat.ip.attackers', ['aliasname' => 'Attackers', 'description' => 'About cat.ip.attackers', 'action' => 'Disabled']],
			'DNSBL'                    => ['dnsbl', self::DOMAINS, 'cat.dnsbl.ads', ['aliasname' => 'Ads', 'description' => 'They sell.', 'action' => 'unbound']],
			'names to allow'           => ['dnsbl', self::ALLOWED, 'cat.dnsbl.ads', ['aliasname' => 'Ads', 'description' => 'They sell.', 'action' => 'unbound']],
		];
	}

	/** @param array<string, string> $want */
	#[DataProvider('newGroups')]
	public function testANewGroupIsNamedForTheCategoryAndHasAFittingAction(string $gtype, string $feed, string $category, array $want): void
	{
		$others = [['aliasname' => "My_{$want['aliasname']}"], ['aliasname' => "{$want['aliasname']}_mine"]];
		[$rowid, $group, $rows] = pfb_group_prefill($gtype, 'add', $feed, $others, $category);
		$this->assertSame(2, $rowid, 'a name that only looks alike is another group');
		$this->assertEquals($want, array_intersect_key($group, $want));
		$this->assertSame(["feed|{$feed}" => $feed === self::CUT ? 'Disabled' : 'Enabled'], array_column($rows, 'state', 'value'), 'off until this firewall has the account');
	}

	public function testTheFeedGoesToTheGroupOfItsCategoryOrToTheChosenOne(): void
	{
		$has = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => self::BOTH];
		$groups = [['aliasname' => 'Mine', 'action' => 'Deny_Both', 'item' => [$has]], ['aliasname' => 'Attackers', 'action' => 'Deny_Both'], ['aliasname' => 'Attackers_2']];
		$open = static fn(?string $into): array => pfb_group_prefill('ipv4', 'add', self::BOTH, $groups, 'cat.ip.attackers', $into);
		$this->assertSame([1, $groups[1]], array_slice($open(NULL), 0, 2), 'the settings of a stored group stay');
		$this->assertCount(1, $open(NULL)[2]);
		$this->assertSame([0, $groups[0], []], $open('Mine'), 'it has the feed already');
		[$rowid, $group] = $open('');
		$this->assertSame([3, 'Attackers_3'], [$rowid, $group['aliasname']], 'a name that no group has');
		$this->assertSame(3, $open('Gone')[0], 'a group that is gone is not another one');
	}

	/** @return array<string, array{0: string, 1: string, 2: bool}> */
	public static function actions(): array
	{
		return ['a rule that allows' => ['Permit_Inbound', self::BOTH, FALSE], 'an alias to allow' => ['Alias_Permit', self::BOTH, FALSE], 'out of all blocklists' => ['Exempt', self::BOTH, FALSE],
			'a rule that blocks' => ['Deny_Both', self::BOTH, TRUE], 'only logged' => ['Match_Both', self::BOTH, TRUE], 'off' => ['Disabled', self::BOTH, TRUE],
			'a list to allow, in rules that block' => ['Deny_Inbound', self::SERVERS, FALSE], 'in an alias to block' => ['Alias_Deny', self::SERVERS, FALSE], 'in rules that allow' => ['Permit_Outbound', self::SERVERS, TRUE],
			'an alias in rules of the user' => ['Alias_Native', self::BOTH, FALSE], 'a list to allow, in such an alias' => ['Alias_Native', self::SERVERS, FALSE]];
	}

	/** Otherwise a blocklist opens the firewall to what it lists, or a list to allow is blocked. */
	#[DataProvider('actions')]
	public function testAGroupThatDoesTheOppositeIsOpenedOnlyWhenTheUserChoosesIt(string $action, string $feed, bool $opens): void
	{
		$groups = [['aliasname' => 'Later', 'action' => $action]];
		$open = static fn(array $groups, ?string $into = NULL): string => pfb_group_prefill('ipv4', 'add', $feed, $groups, 'cat.ip.later', $into)[1]['aliasname'];
		$this->assertSame($opens ? 'Later' : 'Later_2', $open($groups));
		$this->assertSame('Later', $open($groups, 'Later'));
		$this->assertSame($opens ? 'Later' : 'Later_2', $open([...$groups, ['aliasname' => 'Later_2', 'action' => 'Disabled']]), 'the next feed goes where the first one went');
	}

	public function testAListOfNamesToAllowIsNotBlocked(): void
	{
		$this->assertSame(['Permit', 'Deny'], array_map(static fn(string $id): string => pfb_group_prefill('dnsbl', 'add', $id, [])[2][0]['action'], [self::ALLOWED, self::DOMAINS]));
	}

	/** Issue #6558 */
	public function testTheSearchOfTheEditorSaysToAllowSuchAList(): void
	{
		$actions = static fn(): array => array_column(pfb_group_entry_search('dnsbl', 'feed', '.example'), 'action', 'name');
		$this->assertEquals(['Allowed' => 'Permit', 'Domains' => 'Deny'], $actions());
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['dnsbl'] . '/config', [['id' => self::ALLOWED, 'name' => 'Stored', 'url' => 'https://allowed.example/'],
			['id' => '88888888-8888-4888-8888-888888888888', 'name' => 'Own', 'url' => 'https://own.example/'],
			['id' => '99999999-9999-4999-8999-999999999999', 'catalog_feed' => self::ALLOWED, 'name' => 'Version', 'url' => 'https://version.example/']]);
		$this->assertEquals(['Allowed' => 'Permit', 'Own' => 'Deny', 'Allowed (Version)' => 'Permit', 'Domains' => 'Deny'], $actions(), 'also once it is stored, and the own version of it');
	}

	/** Issue #4232: the page shows a feed by its provider, so the editor finds it by that name too. */
	public function testAStoredFeedIsFoundByTheNameOfItsProvider(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [['id' => self::CUT, 'name' => 'Mine', 'url' => 'https://cut.example/'],
			['id' => '99999999-9999-4999-8999-999999999999', 'catalog_feed' => self::BOTH, 'name' => 'Version', 'url' => 'https://version.example/'],
			['id' => '88888888-8888-4888-8888-888888888888', 'name' => 'Own', 'url' => 'https://own.example/']]);
		$this->assertSame([['Both', 'short name: <code>Mine</code>'], ['Both (Version)', 'address: <code>https://version.example/</code>'], ['Both', ''], ['Both', 'short name: <code>Same</code>']],
			array_map(static fn(array $item): array => [$item['name'], $item['notes'][0] ?? ''], pfb_group_entry_search('ipv4', 'feed', 'both')));
	}

	/** As pfb_feed_kind() and Core have it: a stored feed of the catalog is that feed, whatever its catalog_feed says. */
	public function testAStoredFeedOfTheCatalogStartsAsThatFeed(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['dnsbl'] . '/config', [
			['id' => self::DOMAINS, 'catalog_feed' => self::ALLOWED, 'name' => 'Blocks', 'url' => 'https://domains.example/'],
			['id' => self::ALLOWED, 'catalog_feed' => '', 'name' => 'Allows', 'url' => 'https://allowed.example/']]);
		$this->assertEquals(['Domains' => 'Deny', 'Allowed' => 'Permit'], array_column(pfb_group_entry_search('dnsbl', 'feed', '.example'), 'action', 'name'));
	}

	public function testAFeedWhoseAccountThisFirewallHasStartsOn(): void
	{
		config_set_path(PFB_SECTIONS['credentials'], [['id' => 'paid', 'item' => [['name' => 'token', 'value' => 'v']]]]);
		$this->assertSame('Enabled', pfb_group_prefill('ipv4', 'add', self::CUT, [])[2][0]['state']);
	}

	public function testAFeedThatIsNotOnOfferIsNotAdded(): void
	{
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['ipv4'] . '/config', [['id' => self::DEAD, 'name' => 'Dead', 'url' => 'https://dead.example/']]);
		foreach ([self::DEAD, self::DOMAINS, 'PRI9', 'Whitelist|192.0.2.1', ''] as $what) {
			$this->assertNull(pfb_group_prefill('ipv4', 'add', $what, []), $what);
		}
		$this->assertNull(pfb_group_prefill('ipv4', 'addgroup', 'PRI9', []), 'the groups of the catalog are not offered');
		$this->assertSame(['feed|' . self::BOTH, 'feed|' . self::CUT, 'feed|' . self::SAME, 'feed|' . self::SERVERS], array_column(pfb_group_entry_search('ipv4', 'feed', 'example'), 'value'), 'nor does the editor find it, stored or not');
	}

	public function testTheChoiceOfTheGroup(): void
	{
		$choice = static fn(int $rowid): Dom\Element => Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_group_add_to('ipv4', self::BOTH, 'cat.ip.file-sharing', [['aliasname' => 'Mine'], ['aliasname' => 'A<b>']], $rowid), LIBXML_NOERROR)->querySelector('#pfb_add_to');
		$menu = $choice(1);
		$links = [];
		foreach ($menu->querySelectorAll('li a') as $link) {
			parse_str((string) parse_url($link->getAttribute('href'), PHP_URL_QUERY), $query);
			$this->assertSame(['type' => 'ipv4', 'act' => 'add', 'atype' => self::BOTH, 'category' => 'cat.ip.file-sharing'], array_diff_key($query, ['into' => '']));
			$links[$query['into']] = [$link->textContent, $link->getAttribute('aria-current')];
		}
		$this->assertSame(['' => ['A new group: File_sharing', NULL], 'Mine' => ['Mine', NULL], 'A<b>' => ['A<b>', 'true']], $links);
		$button = $menu->querySelector('button');
		$this->assertStringContainsString('A<b>', $button->textContent, 'the group that is open');
		$this->assertSame(['Add Both To', trim($button->textContent)], array_map(static fn(string $id): string => trim($menu->querySelector("#{$id}")->textContent), explode(' ', $button->getAttribute('aria-labelledby'))));
		$this->assertStringContainsString('A new group: File_sharing', $choice(2)->querySelector('button')->textContent);
		$this->assertSame('Add Both To', pfb_group_add_to('ipv4', self::BOTH, '', [], 0)->title, 'the label of its row');
	}

	public function testALinkOfTheFeedsPageNamesItsCategory(): void
	{
		$page = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_feeds_by_category_html('ipv4'), LIBXML_NOERROR);
		$links = array_map(static fn($a): string => $a->getAttribute('href'), iterator_to_array($page->querySelectorAll('tr[data-id="' . self::BOTH . '"] a.fa-plus')));
		$this->assertSame(array_map(static fn(string $id): string => '/pfblockerng/pfblockerng_category_edit.php?type=ipv4&act=add&atype=' . self::BOTH . "&category={$id}",
			['cat.ip.attackers', 'cat.ip.file-sharing', 'cat.ip.later']), $links);
	}

	/** @return array<string, array{0: string, 1: string, 2: string}> */
	public static function frequencies(): array
	{
		return ['minutes' => ['PT5M', '01hour', '01hour'], 'hours' => ['PT12H', '01hour', '12hours'], 'between two choices, the more frequent' => ['PT5H', '01hour', '04hours'], 'a day' => ['P1D', '01hour', 'EveryDay'],
			'days' => ['P3D', '01hour', 'EveryDay'], 'a week' => ['P1W', 'EveryDay', 'Weekly'], 'a month' => ['P1M', '01hour', 'Weekly'], 'never more often than the catalog says' => ['PT1H', 'EveryDay', 'EveryDay'],
			'irregular' => ['irregular', '04hours', '04hours'], 'unknown' => ['', 'Weekly', 'Weekly'],
			'not on a schedule' => ['P1D', 'Never', 'Never'], 'a group that says nothing' => ['PT1H', '', '']];
	}

	#[DataProvider('frequencies')]
	public function testAFeedIsNotCheckedMoreOftenThanItIsUpdated(string $stated, string $cron, string $want): void
	{
		$this->assertSame($want, pfb_catalog_feed_frequency($stated, $cron));
	}

	public function testEachFeedOfTheCatalogHasAFrequency(): void
	{
		$this->assertSame([self::BOTH => '12hours', self::CUT => 'EveryDay', self::SAME => '12hours', self::DEAD => '04hours', self::SERVERS => 'Weekly'], pfb_catalog_frequencies('ipv4'), 'an alternate can state its own');
		$this->assertSame([self::DOMAINS => 'Weekly', self::ALLOWED => 'Weekly'], pfb_catalog_frequencies('dnsbl'));

		[, $feeds, $errors] = pfb_group_entries(pfb_group_prefill('ipv4', 'add', self::BOTH, [])[2], 'ipv4', [], [], ['pre' => [], 'post' => []]);
		$this->assertSame([[], '12hours'], [$errors, $feeds[0]['cron']], 'which the save of the group stores with the feed');
	}

	/** Each category of the shipped catalog names a group that can be saved, whose action fits what is in it. */
	public function testTheNamesForTheShippedCategoriesAreGood(): void
	{
		$GLOBALS['pfb']['feeds'] = self::SHIPPED;
		$in = array_fill_keys(['cat.ip.attackers', 'cat.ip.spam', 'cat.ip.scanners', 'cat.ip.anonymizers', 'cat.ip.block-by-default'], 'Deny_Inbound');
		$out = array_fill_keys(['cat.ip.malware', 'cat.ip.bypass', 'cat.ip.file-sharing'], 'Deny_Outbound');
		$checked = [];
		foreach (['ipv4', 'ipv6', 'dnsbl'] as $gtype) {
			foreach (pfb_catalog_offers($gtype) as $feed) {
				foreach ($feed['categories'] as $category) {
					$group = pfb_group_prefill($gtype, 'add', $feed['id'], [], $category)[1];
					$this->assertMatchesRegularExpression('/^\w{1,22}$/D', $group['aliasname'], 'with room for a number');
					$this->assertSame('', $gtype === 'dnsbl' ? pfb_dnsbl_group_name_reserved_error($group['aliasname']) : pfb_ip_group_name_reserved_error($group['aliasname']));
					$checked[$category] = $group['action'];
				}
			}
		}
		$ip = array_filter($checked, static fn(string $category): bool => str_starts_with($category, 'cat.ip.'), ARRAY_FILTER_USE_KEY);
		$this->assertEquals($in + $out + ['cat.ip.allow' => 'Disabled'], $ip, 'a list of addresses to allow waits for the choice of the user');
		$this->assertSame(['unbound'], array_values(array_unique(array_diff_key($checked, $ip))));
	}
}
