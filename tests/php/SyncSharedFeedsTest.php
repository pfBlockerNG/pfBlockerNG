<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6119 -- HA sync of feeds that exist once and of the groups that refer to them: the merge by a feed's ID, a feed that has another ID
 * on each node, and the payloads of versions whose groups had their feeds as rows.
 */
#[CoversFunction('pfb_sync_policy_merge')]
#[CoversFunction('pfb_sync_path_is_local')]
#[CoversFunction('pfb_sync_feeds_adopt')]
#[CoversFunction('pfb_sync_incoming_now')]
#[CoversFunction('pfb_sync_receive_policy')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv')]
final class SyncSharedFeedsTest extends TestCase
{
	private const A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
	private const C = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
	private const GATE = 'installedpackages/pfblockerngsync/config/0/syncscope';

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config']));
		$this->dir = sys_get_temp_dir() . '/pfb_sync_shared_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		$GLOBALS['config'] = [];
		$empty = ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => [['id' => self::C, 'header' => 'Catalog', 'url' => 'https://catalog.example/']]];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle(['ipv4' => ['G' => $empty], 'ipv6' => [], 'dnsbl' => []], ['en' => ['d' => 'D']]));
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	private static function feed(string $id, string $name, array $more = []): array
	{
		return ['id' => $id, 'name' => $name, 'url' => "https://{$name}.example/", 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'] + $more;
	}

	private static function group(string $name, array $items, array $more = []): array
	{
		return ['aliasname' => $name, 'action' => 'Deny_Both', 'item' => $items] + $more;
	}

	private static function ref(string $id): array
	{
		return ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id];
	}

	/** @return array<string, mixed> bare sections of IPv4 */
	private static function v4(array $feeds, array $groups): array
	{
		return ['pfblockerngfeedsv4' => ['config' => $feeds], 'pfblockernggroupsv4' => ['config' => $groups]];
	}

	// --- the merge ---

	public function testAFeedIsMatchedByItsIdAndKeepsWhatIsLocal(): void
	{
		$out = pfb_sync_policy_merge(
			self::v4([self::feed(self::B, 'New'), self::feed(self::A, 'Renamed', ['srcint' => 'EVIL', 'script_post' => 'EVIL.sh', 'headers' => ['item' => [['name' => 'X-A', 'value' => []]]]])], [self::group('G', [self::ref(self::A)])]),
			self::v4([self::feed(self::A, 'Old', ['srcint' => 'em0', 'script_pre' => 'ip_pre_mine.sh']), self::feed(self::C, 'Gone')], []));
		$this->assertSame([self::B, self::A], array_column($out['pfblockerngfeedsv4']['config'], 'id'));
		$this->assertEquals(self::feed(self::B, 'New', ['srcint' => '']), $out['pfblockerngfeedsv4']['config'][0], 'a new feed gets the default of what is local');
		$this->assertEquals(self::feed(self::A, 'Renamed', ['srcint' => 'em0', 'script_pre' => 'ip_pre_mine.sh', 'headers' => ['item' => [['name' => 'X-A', 'value' => '']]]]), $out['pfblockerngfeedsv4']['config'][1]);
		$this->assertStringNotContainsString('EVIL', serialize($out));
	}

	/** What we ship is on every install: it fills a feed without a script, and never replaces one. */
	#[TestWith(['', 'ip_pre_pfB_Page.star', 'ip_pre_pfB_Page.star', 0])]
	#[TestWith(['ip_pre_mine.sh', 'ip_pre_pfB_Page.star', 'ip_pre_mine.sh', 1])]
	#[TestWith(['', 'ip_pre_theirs.sh', '', 1])]
	#[TestWith(['', 'dnsbl_pre_pfB_Page.star', '', 1])]
	public function testOnlyAShippedScriptTravels(string $here, string $sent, string $stored, int $ignored): void
	{
		$out = pfb_sync_policy_merge(self::v4([self::feed(self::A, 'A', ['script_pre' => $sent])], []), self::v4([self::feed(self::A, 'A', ['script_pre' => $here])], []), $skipped);
		$this->assertSame($stored, $out['pfblockerngfeedsv4']['config'][0]['script_pre']);
		$this->assertCount($ignored, $skipped);
	}

	public function testTheScriptsOfAnEntryFollowItWhereverItIs(): void
	{
		$nl = ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'NL_v4'];
		$be = ['code' => 'BE', 'name' => 'BE_v4'] + $nl;
		$out = pfb_sync_policy_merge(self::v4([], [self::group('G', [$be, self::ref(self::A), ['state' => 'Disabled'] + $nl])]),
			self::v4([], [self::group('G', [$nl + ['script_post' => 'ip_post_mine.sh'], $be], ['agateway_in' => 'GW'])]));
		$group = $out['pfblockernggroupsv4']['config'][0];
		$this->assertSame('GW', $group['agateway_in']);
		$this->assertEquals([$be, self::ref(self::A), ['state' => 'Disabled', 'script_post' => 'ip_post_mine.sh'] + $nl], $group['item']);
	}

	public function testAnEqualPolicyChangesNothing(): void
	{
		$stored = self::v4([self::feed(self::A, 'A', ['srcint' => 'em0'])], [self::group('G', [self::ref(self::A)], ['agateway_in' => 'GW'])]);
		$sent = self::v4([self::feed(self::A, 'A')], [self::group('G', [self::ref(self::A)])]);
		$this->assertSame($stored, pfb_sync_policy_merge($sent, $stored));
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function malformed(): array
	{
		return [
			'an ID that is none'    => [self::v4([self::feed('x', 'A')], [])],
			'an ID twice'           => [self::v4([self::feed(self::A, 'A'), self::feed(self::A, 'B')], [])],
			'a name that is changed when it is read' => [self::v4([self::feed(self::A, 'A B')], [])],
			'headers of another form' => [self::v4([self::feed(self::A, 'A', ['headers' => ['item' => 'x']])], [])],
			'a mirror that is a list' => [self::v4([self::feed(self::A, 'A', ['mirrors' => ['item' => [['x']]]])], [])],
			'a group that is named twice' => [self::v4([], [self::group('G', []), self::group('G', [])])],
			'an entry with a list'  => [self::v4([], [self::group('G', [['kind' => ['x' => 'y']]])])],
			'an entry that is text' => [self::v4([], [self::group('G', ['x'])])],
		];
	}

	#[DataProvider('malformed')]
	public function testAMalformedPayloadIsRefused(array $incoming): void
	{
		$this->expectException(InvalidArgumentException::class);
		pfb_sync_policy_merge($incoming, []);
	}

	// --- one feed with two IDs ---

	/** Each node that is upgraded by itself gives a feed of the user's own another ID. */
	public function testAFeedOfTheSameNameTakesTheIdOfTheSender(): void
	{
		$incoming = self::v4([self::feed(self::B, 'Mine'), self::feed(self::C, 'Other')], []);
		[$current, $ids] = pfb_sync_feeds_adopt($incoming, self::v4([self::feed(self::A, 'Mine', ['srcint' => 'em0']), self::feed(self::C, 'Renamed here')], []));
		$this->assertSame(['ipv4' => [[self::A, self::B]]], $ids);
		$this->assertSame([self::B, self::C], array_column($current['pfblockerngfeedsv4']['config'], 'id'));
		$this->assertSame('em0', pfb_sync_policy_merge($incoming, $current)['pfblockerngfeedsv4']['config'][0]['srcint']);
	}

	/** A name that another feed of the sender took over is not that feed. */
	public function testAFeedThatTheSenderHasKeepsItsId(): void
	{
		$current = self::v4([self::feed(self::A, 'Name')], []);
		$this->assertSame([$current, []], pfb_sync_feeds_adopt(self::v4([self::feed(self::B, 'Name'), self::feed(self::A, 'Before')], []), $current));
	}

	/** Hostile input reaches this before the merge refuses it. */
	public function testAMalformedPayloadAdoptsNothing(): void
	{
		$current = self::v4([self::feed(self::A, 'Name')], []);
		foreach ([[], ['pfblockerngfeedsv4' => 'x'], ['pfblockerngfeedsv4' => ['config' => 'x']], ['pfblockerngfeedsv4' => ['config' => ['x', ['id' => []], ['id' => 'x', 'name' => 'Name']]]]] as $incoming) {
			$this->assertSame([$current, []], pfb_sync_feeds_adopt($incoming, $current));
		}
	}

	// --- receiving ---

	/** As core's xmlrpc.php does: write each path that the hook returns, then call the second hook. */
	private function receive(array $sections, array $gate): array
	{
		$payload = [];
		array_set_path($payload, array_key_first($gate), reset($gate));
		foreach ($sections as $section => $value) {
			array_set_path($payload, "installedpackages/{$section}", $value);
		}
		$returned = pfblockerng_plugin_xmlrpc_recv($payload);
		foreach (array_diff_key($returned, ['xmlrpc_recv_result' => TRUE]) as $path => $value) {
			config_set_path($path, $value);
		}
		return $returned;
	}

	private static function former(string $name = 'Mine', string $url = 'https://mine.example/'): array
	{
		return ['pfblockernglistsv4' => ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => $name]]]]]];
	}

	public function testAPolicyOfThisVersion(): void
	{
		foreach (self::v4([self::feed(self::A, 'Mine', ['srcint' => 'em0'])], [self::group('G', [self::ref(self::A)])]) as $section => $value) {
			config_set_path("installedpackages/{$section}", $value);
		}
		$this->receive(self::v4([self::feed(self::B, 'Mine')], [self::group('G', [self::ref(self::B)])]), [self::GATE => PFB_SYNC_POLICY]);
		$this->assertSame('changed', pfb_sync_receive_state_read($this->dir)['last']['outcome']);
		$this->assertEquals([self::feed(self::B, 'Mine', ['srcint' => 'em0'])], config_get_path('installedpackages/pfblockerngfeedsv4/config'));
		$this->assertSame(self::B, config_get_path('installedpackages/pfblockernggroupsv4/config/0/item/0/feed'));
		$this->assertSame(['ipv4' => [[self::A, self::B]]], pfb_feed_ids(), 'its files and its history follow it');
	}

	/** 4.0.0.b10 merges any `policy` as a whole snapshot and would delete its groups, which are not there: it refuses another word. */
	public function testAnEarlierVersionRefusesThePolicyOfThisOne(): void
	{
		$this->assertNotSame('policy', PFB_SYNC_POLICY);
		$this->assertSame(PFB_SYNC_POLICY, pfb_cfg_registry()['sync/syncscope']['default']);
	}

	/** Sent again and again, it changes the configuration once: every feed keeps its ID. */
	#[TestWith([[self::GATE => 'policy']])]
	#[TestWith([['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto']])]
	public function testAPayloadOfAnEarlierVersionIsConverted(array $gate): void
	{
		config_set_path('installedpackages/pfblockerngfeedsv4/config', [self::feed(self::A, 'Mine')]);
		$this->receive(self::former(), $gate);
		$this->assertSame([self::A], array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config'), 'id'));
		$this->assertSame(['G'], array_column(config_get_path('installedpackages/pfblockernggroupsv4/config'), 'aliasname'));
		$this->assertNull(config_get_path('installedpackages/pfblockernglistsv4'));
		$stored = $GLOBALS['config'];
		$this->receive(self::former(), $gate);
		$this->assertSame($stored, $GLOBALS['config']);
	}

	/** The sender has the feed no more, so neither has this node: a version that knows no unused feeds sends none. */
	public function testAFeedThatAnEarlierVersionRemovedGoes(): void
	{
		$this->receive(self::former('One', 'https://one.example/'), [self::GATE => 'policy']);
		$this->receive(self::former('Two', 'https://two.example/'), [self::GATE => 'policy']);
		$this->assertSame(['Two'], array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config'), 'name'));
	}

	/** What the sender's option made of its Custom List decides, and this node's only where the sender does not send the option (issue #6119). */
	#[TestWith(['on', '', '.site.example'])]
	#[TestWith(['', 'on', 'site.example'])]
	#[TestWith([NULL, 'on', '.site.example'])]
	public function testACustomListOfAnEarlierVersionIsConvertedByTheOptionOfTheSender(?string $sent, string $here, string $text): void
	{
		$GLOBALS['pfb']['dnsbl_psl'] = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';
		foreach ([[self::GATE => 'policy'], ['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto']] as $gate) {
			$GLOBALS['config'] = [];
			config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/tld_wildcard', $here);
			$this->receive(['pfblockerngdnsbl' => ['config' => [['aliasname' => 'G', 'action' => 'unbound', 'cron' => 'EveryDay', 'custom' => base64_encode('site.example')]]]]
				+ ($sent === NULL ? [] : ['pfblockerngdnsblsettings' => ['config' => [['tld_wildcard' => $sent]]]]), $gate);
			$this->assertSame($text, base64_decode((string) config_get_path('installedpackages/pfblockerngfeedsdnsbl/config/0/text')), (string) array_key_first($gate));
		}
	}

	/** The categories of an earlier version are a selection beside the groups. */
	public function testTheCategoriesOfAnEarlierVersionBecomeAGroup(): void
	{
		$this->receive(['pfblockerngblacklist' => ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1',
			'item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://ut1.example/', 'selected' => 'adult']]]], [self::GATE => 'policy']);
		$this->assertSame('adult', config_get_path('installedpackages/pfblockernggroupsdnsbl/config/0/item/0/category'));
		$this->assertNull(config_get_path('installedpackages/pfblockerngblacklist/item/0/selected'));
	}

	/** A policy of the sender that names the provider names the group of its categories too, whose name differs beside a group of the user's (issue #6102). */
	public function testAPolicyOfAnEarlierVersionGetsTheGroupOfTheCategories(): void
	{
		foreach ([[self::GATE => 'policy'], ['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto']] as $gate) {
			$GLOBALS['config'] = [];
			$clients = ['policyOnlyGroups' => [['group' => 'UT1'], ['group' => 'Other']]] + pfb_core_policy_clients_settings();
			$this->receive(['pfblockerngdnsbl' => ['config' => [['aliasname' => 'UT1', 'action' => 'unbound', 'cron' => 'EveryDay', 'custom' => base64_encode('site.example')]]],
				'pfblockerngblacklist' => ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1', 'item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://ut1.example/', 'selected' => 'adult']]],
				'pfblockerngdnsblsettings' => ['config' => [['pfb_client_policies' => pfb_core_policy_clients_stored($clients)]]]], $gate);
			$this->assertEqualsCanonicalizing(['UT1', 'UT1_Category'], array_column(config_get_path('installedpackages/pfblockernggroupsdnsbl/config'), 'aliasname'));
			$this->assertSame(['UT1', 'UT1_Category', 'Other'], array_column(pfb_core_policy_clients_settings()['policyOnlyGroups'], 'group'), (string) array_key_first($gate));
		}
	}

	/** The wire is not trusted: a payload that no version sends is refused, and is no fault here. */
	#[TestWith(['x'])]
	#[TestWith([['config' => 'x']])]
	#[TestWith([['config' => ['x', ['aliasname' => ['x' => 'y'], 'row' => 'x', 'custom' => []], ['aliasname' => 'G', 'row' => [['url' => ['x'], 'header' => [], 'headers' => 'x'], 'y', ['format' => 'asn']]]]]])]
	public function testAHostilePayloadOfAnEarlierVersion(mixed $section): void
	{
		$fault = NULL;
		set_error_handler(static function (int $no, string $text) use (&$fault): bool {
			$fault = $text;
			return TRUE;
		});
		try {
			$this->receive(['pfblockernglistsv4' => $section, 'pfblockerngblacklist' => ['item' => ['x', ['selected' => ['y']], ['title' => 'T', 'selected' => 'a']]]], [self::GATE => 'policy']);
		} finally {
			restore_error_handler();
		}
		$this->assertNull($fault);
		$this->assertContains(pfb_sync_receive_state_read($this->dir)['last']['outcome'], ['changed', 'refused', 'unchanged']);
	}

	// --- the scope "Lists and global settings only": groups arrive, and no IP settings ---

	private const LISTS = ['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto'];

	private static function typed(string $id, string $name, string $text): array
	{
		return ['id' => $id, 'name' => $name, 'text' => base64_encode($text), 'state' => 'Enabled', 'cron' => 'Weekly'];
	}

	/** @return array<string, array<string, string>> by group with its action, each feed with its text or address */
	private static function groupsOfV4(): array
	{
		$feeds = array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config', []), NULL, 'id');
		self::assertCount(count($feeds), array_unique(array_column($feeds, 'name')), 'each name once');
		$out = [];
		foreach (config_get_path('installedpackages/pfblockernggroupsv4/config', []) as $group) {
			$out["{$group['aliasname']} {$group['action']}"] = array_merge(...array_map(static fn(array $i): array => [$feeds[$i['feed']]['name']
				=> isset($feeds[$i['feed']]['text']) ? base64_decode($feeds[$i['feed']]['text']) : $feeds[$i['feed']]['url']], $group['item']));
		}
		return $out;
	}

	/** @return array<string, array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: list<array<string, mixed>>, 3: list<array<string, mixed>>, 4: array<string, array<string, string>>}> what this node has, what the sender has, and the groups after it */
	public static function localExempt(): array
	{
		$exempt = static fn(string $name, string $id): array => ['action' => 'Exempt'] + self::group($name, [self::ref($id)]);
		$list = 'User_IPv4_Whitelist';
		$here = [[self::typed(self::A, $list, 'here')], [$exempt($list, self::A)]];
		$deny = self::group('D', [self::ref(self::C)]);
		$c = self::feed(self::C, 'C');
		$d = ['D Deny_Both' => ['C' => 'https://C.example/']];
		$download = static function (array $here, array $there, bool $two) use ($exempt): array {
			[$mine, $sent] = [$here + self::feed(self::A, 'Mine'), $there + self::feed(self::A, 'Mine')];
			return [[$mine], [$exempt('E', self::A)], [$sent], [self::group('D', [self::ref($sent['id'])])],
				['D Deny_Both' => ['Mine' => $sent['url']], 'E Exempt' => [$two ? 'Mine_2' : 'Mine' => $mine['url']]]];
		};
		return [
			'the sender has none'                     => [...$here, [$c], [$deny], $d + ["{$list} Exempt" => [$list => 'here']]],
			'the sender has its own'                  => [...$here, [$c, self::typed(self::B, $list, 'there')], [$exempt($list, self::B), $deny], $d + ["{$list} Exempt" => [$list => 'here']]],
			'the sender alone has one'                => [[], [], [$c, self::typed(self::B, $list, 'there')], [$exempt($list, self::B), $deny], $d],
			'both have it by one ID'                  => [...$here, [$c, self::typed(self::A, $list, 'there')], [$exempt($list, self::A), $deny], $d + ["{$list} Exempt" => [$list => 'here']]],
			'a Deny group of the sender uses it too'  => [...$here, [self::typed(self::A, $list, 'there')], [$exempt($list, self::A), self::group('D', [self::ref(self::A)])],
				['D Deny_Both' => [$list => 'there'], "{$list} Exempt" => ["{$list}_2" => 'here']]],
			'one of that name, with another ID'       => [...$here, [self::typed(self::B, $list, 'there')], [self::group('D', [self::ref(self::B)])],
				['D Deny_Both' => [$list => 'there'], "{$list} Exempt" => ["{$list}_2" => 'here']]],
			'the same text by another ID'             => [...$here, [self::typed(self::B, $list, 'here')], [self::group('D', [self::ref(self::B)])],
				['D Deny_Both' => [$list => 'here'], "{$list} Exempt" => [$list => 'here']]],
			'a download that a Deny group uses too'   => [[$c], [$exempt('E', self::C)], [$c], [$deny], $d + ['E Exempt' => ['C' => 'https://C.example/']]],
			'a download that the sender does not have' => [[self::feed(self::A, 'Mine')], [$exempt('E', self::A)], [$c], [$deny], $d + ['E Exempt' => ['Mine' => 'https://Mine.example/']]],
			'that ID with another address'            => $download([], ['url' => 'https://other.example/'], TRUE),
			'that name with another address'          => $download([], ['id' => self::B, 'url' => 'https://other.example/'], TRUE),
			'that address with another script'        => $download(['script_pre' => 'ip_pre_mine.sh'], [], TRUE),
			'that address with another format'        => $download(['format' => 'regex'], [], TRUE),
			'that address with other headers'         => $download(['headers' => 'X-A: b'], [], TRUE),
			'that address through another interface'  => $download(['srcint' => 'opt1'], [], TRUE),
			'that address with another schedule'      => $download(['cron' => 'Never', 'schedule_weekday' => '2'], [], FALSE),
			'that address by another ID'              => $download([], ['id' => self::B], FALSE),
			'a feed of the catalog, with its former address here' => [[self::feed(self::C, 'C', ['script_pre' => 'ip_pre_mine.sh'])], [$exempt('E', self::C)],
				[['url' => 'https://catalog.example/'] + $c], [$deny], ['D Deny_Both' => ['C' => 'https://catalog.example/'], 'E Exempt' => ['C' => 'https://catalog.example/']]],
			'a group of that name'                    => [[self::typed(self::A, $list, 'here')], [$exempt('D', self::A)], [$c], [$deny], $d + ['D_2 Exempt' => [$list => 'here']]],
		];
	}

	/** Suppression lists were IP settings, which this scope leaves alone: so is an Exempt group, whatever the sender has. Sent again, nothing changes. */
	#[DataProvider('localExempt')]
	public function testExemptGroupsStayLocalInTheScopeOfTheLists(array $feeds, array $groups, array $sent_feeds, array $sent_groups, array $after): void
	{
		$node = ['installedpackages' => self::v4($feeds, $groups)];
		$GLOBALS['config'] = $node;
		$this->receive(self::v4($sent_feeds, $sent_groups), self::LISTS);
		$this->assertEquals($after, self::groupsOfV4());
		$stored = $GLOBALS['config'];
		$this->receive(self::v4($sent_feeds, $sent_groups), self::LISTS);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');
		$this->assertSame([], pfb_core_shared_feeds_faults(array_map(array_values(...), array_intersect_key(pfb_core_shared_feeds('feeds/ipv4', static fn(): array => []), ['feeds' => 0, 'groups' => 0])),
			'feeds/ipv4', static fn(): array => []), 'Core takes it');

		$GLOBALS['config'] = $node;
		$this->receive(self::v4($sent_feeds, $sent_groups) + ['pfblockerngipsettings' => ['config' => [['suppression' => 'on']]]], self::LISTS);
		$this->assertCount(count($sent_groups), config_get_path('installedpackages/pfblockernggroupsv4/config'), 'the scope with the IP settings takes the groups of the sender');
	}

	/** Two sources with the same text stay two: one is on in the group, the other off. */
	#[TestWith(['there'])]
	#[TestWith(['same'])]
	public function testTwoSourcesOfAnExemptGroupNeverBecomeOne(string $sent): void
	{
		$GLOBALS['config'] = ['installedpackages' => self::v4([self::typed(self::A, 'X', 'same'), self::typed(self::C, 'X_2', 'same')],
			[['action' => 'Exempt'] + self::group('E', [self::ref(self::A), ['state' => 'Disabled'] + self::ref(self::C)])])];
		$this->receive(self::v4([self::typed(self::B, 'X', $sent)], [self::group('D', [self::ref(self::B)])]), self::LISTS);
		$items = array_column(config_get_path('installedpackages/pfblockernggroupsv4/config'), 'item', 'aliasname')['E'];
		$this->assertSame(['Enabled', 'Disabled'], array_column($items, 'state'));
		$this->assertCount(2, array_unique(array_column($items, 'feed')));
		$texts = array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config'), 'text', 'id');
		$this->assertSame(['same', 'same'], array_map(static fn(array $i): string => base64_decode($texts[$i['feed']]), $items));
	}

	/** A sender without groups of a type says nothing about them, so this node's stay, and the sources that they use. */
	#[TestWith([[]])]
	#[TestWith([['pfblockernggroupsv4' => '']])]
	#[TestWith([['pfblockernggroupsv4' => []]])]
	public function testASenderWithoutGroupsLeavesThoseHere(array $sent): void
	{
		foreach ([[], [['action' => 'Exempt'] + self::group('E', [self::ref(self::A)])]] as $exempt) {
			$GLOBALS['config'] = ['installedpackages' => self::v4([self::typed(self::A, 'E', 'here'), self::feed(self::C, 'C')], [self::group('D', [self::ref(self::C)]), ...$exempt])];
			$stored = $GLOBALS['config'];
			$this->receive(['pfblockerngfeedsv4' => ['config' => [self::feed(self::B, 'Other')]]] + $sent, self::LISTS);
			$this->assertSame($stored, $GLOBALS['config'], count($exempt) . ' Exempt groups here');
		}
	}

	public function testAFeedWithoutAnIdOrANameIsNoSourceOfAnExemptGroup(): void
	{
		$GLOBALS['config'] = ['installedpackages' => self::v4([self::typed(self::A, 'E', 'here')], [['action' => 'Exempt'] + self::group('E', [self::ref(self::A)])])];
		$faults = [];
		set_error_handler(static function (int $no, string $text) use (&$faults): bool {
			$faults[] = $text;
			return TRUE;
		});
		try {
			$this->receive(self::v4([['url' => 'https://x.example/']], []), self::LISTS);
		} finally {
			restore_error_handler();
		}
		$this->assertSame([], $faults);
		$this->assertSame('here', base64_decode(array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config'), 'text', 'id')[self::A]));
	}

	/** Sections with nothing in them leave this node's as they are, as before. */
	public function testAnEmptySectionOfTheListsChangesNothing(): void
	{
		$GLOBALS['config'] = ['installedpackages' => self::v4([self::typed(self::A, 'E', 'here'), self::feed(self::C, 'C')],
			[['action' => 'Exempt'] + self::group('E', [self::ref(self::A)]), self::group('D', [self::ref(self::C)])])];
		$stored = $GLOBALS['config'];
		$this->receive(['pfblockerngfeedsv4' => '', 'pfblockernggroupsv4' => ''], self::LISTS);
		$this->assertSame($stored, $GLOBALS['config']);
	}

	/** A sender whose groups have rows, and has no word for Exempt. */
	public function testExemptGroupsStayWithTheListsOfAnEarlierVersion(): void
	{
		$GLOBALS['config'] = ['installedpackages' => self::v4([self::typed(self::A, 'User_IPv4_Whitelist', 'here')],
			[['action' => 'Exempt'] + self::group('User_IPv4_Whitelist', [self::ref(self::A)])])];
		$this->receive(self::former(), self::LISTS);
		$this->assertSame(['here'], array_values(self::groupsOfV4()['User_IPv4_Whitelist Exempt'] ?? []));
		$this->assertCount(2, self::groupsOfV4());
	}

	/** A node of an earlier version, or a restored backup, has the former word stored. */
	public function testTheStoredScopeIsTheWordOfToday(): void
	{
		config_set_path('installedpackages/pfblockerngsync/config/0/syncscope', 'policy');
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(PFB_SYNC_POLICY, pfb_sync_stored_scope());
	}
}
