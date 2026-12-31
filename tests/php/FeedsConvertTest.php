<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6119 -- the conversion of today's groups, whose rows are their feeds, into feeds that exist once and groups that refer to them.
 * With it: Custom Lists and Whois rows become Custom Sources (issue #6130), GeoIP and ASN rows countries and AS numbers (issue #6124), and
 * the categories of DNSBL Category entries of a DNSBL group (issue #6102).
 */
#[CoversFunction('pfb_feeds_convert')]
#[CoversFunction('pfb_feeds_convert_notices')]
#[CoversFunction('pfb_custom_text_split')]
final class FeedsConvertTest extends TestCase
{
	private const OLD = ['ipv4' => 'pfblockernglistsv4', 'ipv6' => 'pfblockernglistsv6', 'dnsbl' => 'pfblockerngdnsbl'];
	private const FEEDS = ['ipv4' => 'pfblockerngfeedsv4', 'ipv6' => 'pfblockerngfeedsv6', 'dnsbl' => 'pfblockerngfeedsdnsbl'];
	private const GROUPS = ['ipv4' => 'pfblockernggroupsv4', 'ipv6' => 'pfblockernggroupsv6', 'dnsbl' => 'pfblockernggroupsdnsbl'];
	private const BLACKLIST = 'installedpackages/pfblockerngblacklist';
	private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';
	private const OPEN = '11111111-1111-4111-8111-111111111111';
	private const PAGE = '22222222-2222-4222-8222-222222222222';
	private const KEYED = '33333333-3333-4333-8333-333333333333';
	private const ASK = '44444444-4444-4444-8444-444444444444';
	private const OPEN6 = '55555555-5555-4555-8555-555555555555';
	private const DAY = '66666666-6666-4666-8666-666666666666';
	private const LIST = '88888888-8888-4888-8888-888888888888';
	private const OTHER = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const PLAIN = '99999999-9999-4999-8999-999999999999';
	private const YEAR = '77777777-7777-4777-8777-777777777777';
	private const MIRRORED = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

	private array $priorPfb;
	private array $priorConfig;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
		$this->dir = sys_get_temp_dir() . '/pfb_convert_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		$GLOBALS['pfb']['dnsbl_psl'] = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/dnsbl_psl';
		$feed = static fn(string $id, string $header, string $url, array $more = []): array
			=> ['id' => $id, 'legacy_id' => strtolower($header), 'header' => $header, 'url' => $url] + $more;
		$group = static fn(array ...$feeds): array => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => $feeds];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => ['G' => $group(
				$feed(self::OPEN, 'Open', 'https://open.example/new', ['past_urls' => ['https://open.example/old']]),
				$feed(self::MIRRORED, 'Mirrored', 'https://mirrored.example/new', ['mirrors' => ['https://mirrored-m1.example/new'], 'past_urls' => ['https://mirrored.example/old']]),
				$feed(self::PAGE, 'Page', 'https://page.example/', ['script' => 'ip_pre_pfB_Page.star']),
				$feed(self::KEYED, 'Keyed', 'https://keyed.example/{token}', ['credential' => 'paid', 'headers' => ['X-B' => 'b']]),
				$feed(self::ASK, 'Ask', 'https://ask.example/?k=_API_KEY_'),
				$feed(self::DAY, 'Day', 'https://twice.example/'), $feed(self::YEAR, 'Year', 'https://twice.example/'))],
			'ipv6' => ['G6' => $group($feed(self::OPEN6, 'Open', 'https://open.example/new'))],
			'dnsbl' => ['P' => $group(
				$feed(self::LIST, 'List', 'https://list.example/{token}/a.csv', ['script' => 'dnsbl_pre_pfB_List.star', 'credential' => 'paid',
					'past_urls' => ['https://list.example/old.csv']]),
				$feed(self::OTHER, 'Other', 'https://other.example/a.csv', ['script' => 'dnsbl_pre_pfB_Other.star']),
				$feed(self::PLAIN, 'Plain', 'https://plain.example/new', ['past_urls' => ['https://plain.example/old']]))]], ['en' => ['d' => 'D']]));
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		$GLOBALS['config'] = $this->priorConfig;
		rmdir_recursive($this->dir);
	}

	/** @return array<string, mixed> a stored row of today */
	private static function row(string $header, string $url, array $more = []): array
	{
		return $more + ['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => $header];
	}

	/** @return array<string, mixed> a stored group of today */
	private static function group(string $name, array $rows, array $more = []): array
	{
		return $more + ['aliasname' => $name, 'description' => '', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'schedule_override' => '',
			'schedule_weekday' => '7', 'schedule_hour' => '0', 'schedule_minute' => '0', 'sort' => 'sort', 'srcint' => '', 'custom' => '', 'row' => $rows];
	}

	private static function dnsbl(string $name, array $rows, array $more = []): array
	{
		return self::group($name, $rows, $more + ['action' => 'unbound', 'logging' => 'default', 'order' => 'default']);
	}

	/**
	 * What the conversion of $old, today's groups by type, makes.
	 *
	 * @param array<string, mixed> $more other stored sections, by path
	 */
	private static function convert(array $old, array $more = []): array
	{
		foreach ($old as $gtype => $groups) {
			$more['installedpackages/' . self::OLD[$gtype] . '/config'] = $groups;
		}
		$result = pfb_feeds_convert($more);
		self::assertNotNull($result);
		return $result;
	}

	private static function feeds(array $result, string $gtype = 'ipv4'): array
	{
		return $result['sections']['installedpackages/' . self::FEEDS[$gtype] . '/config'] ?? [];
	}

	private static function storedGroups(array $result, string $gtype = 'ipv4'): array
	{
		return $result['sections']['installedpackages/' . self::GROUPS[$gtype] . '/config'] ?? [];
	}

	/** @return array<string, list<string>> each group's entries, a feed by its name, and `!` before one that is off */
	private static function entries(array $result, string $gtype = 'ipv4'): array
	{
		$names = array_column(self::feeds($result, $gtype), 'name', 'id');
		$entries = [];
		foreach (self::storedGroups($result, $gtype) as $group) {
			$entries[$group['aliasname']] = array_map(static fn(array $e): string => ($e['state'] === 'Disabled' ? '!' : '') . match ($e['kind']) {
				'feed'     => $names[$e['feed']] . (($e['action'] ?? 'Deny') === 'Permit' ? ' permit' : ''),
				'country'  => "{$e['code']} {$e['name']}",
				'asn'      => "{$e['asn']} {$e['name']}",
				'category' => "{$e['provider']} {$e['category']}",
			}, $group['item'] ?? []);
		}
		return $entries;
	}

	private static function feed(array $result, string $name, string $gtype = 'ipv4'): array
	{
		$found = array_values(array_filter(self::feeds($result, $gtype), static fn(array $f): bool => $f['name'] === $name));
		self::assertCount(1, $found, "one feed {$name}");
		return $found[0];
	}

	private static function text(array $feed): string
	{
		return (string) base64_decode($feed['text'], TRUE);
	}

	// --- one feed of the user's own ---

	public function testARowBecomesAFeedAndAReferenceToIt(): void
	{
		$result = self::convert(['ipv4' => [self::group('Mine', [self::row('A', 'https://a.example/', ['format' => 'Regex', 'state' => 'Flex', 'script_post' => 'ip_post_a.star'])],
			['cron' => 'Weekly', 'schedule_override' => 'on', 'schedule_weekday' => '3', 'schedule_hour' => '4', 'schedule_minute' => '15', 'srcint' => 'igb0',
				'suppression_cidr' => '8', 'whois_convert' => '', 'dow' => '1'])]]);
		[$feed] = self::feeds($result);
		$this->assertMatchesRegularExpression(self::UUID, $feed['id']);
		$this->assertEquals(['id' => $feed['id'], 'name' => 'A', 'url' => 'https://a.example/', 'format' => 'regex', 'srcint' => 'igb0',
			'script_post' => 'ip_post_a.star', 'state' => 'Enabled', 'skip_cert' => 'on', 'old_tls' => 'on', 'cron' => 'Weekly', 'schedule_override' => 'on', 'schedule_weekday' => '3', 'schedule_hour' => '4',
			'schedule_minute' => '15'], $feed);
		$this->assertEquals([['aliasname' => 'Mine', 'description' => '', 'action' => 'Deny_Both', 'sort' => 'sort', 'suppression_cidr' => '8',
			'item' => [['kind' => 'feed', 'feed' => $feed['id'], 'state' => 'Enabled']]]], self::storedGroups($result));
		$this->assertNull($result['sections']['installedpackages/pfblockernglistsv4/config'], 'the section of today goes');
		$this->assertSame(['ipv4' => [['A', $feed['id']]]], $result['ids']);
	}

	public function testNothingToConvert(): void
	{
		$this->assertNull(pfb_feeds_convert(['installedpackages/pfblockernglistsv4/config' => NULL, self::BLACKLIST => ['blacklist_enable' => 'Disable']]));
	}

	/** The section is the trigger, not what is in it. */
	public function testAnEmptySectionIsConvertedToo(): void
	{
		$result = self::convert(['ipv4' => []]);
		$this->assertSame([], self::storedGroups($result));
		$this->assertArrayHasKey('installedpackages/pfblockernglistsv4/config', $result['sections']);
	}

	/** Every kind of entry has to be a list in pfSense's config.xml, also when it is the only one. */
	public function testTheListOfEntriesIsAListTagOfPfsense(): void
	{
		$this->assertArrayHasKey('item', listtags());
		$this->assertTrue(array_is_list(self::storedGroups(self::convert(['ipv4' => [self::group('Mine', [self::row('A', 'https://a.example/')])]]))[0]['item']));
	}

	/** Core takes a name without the characters that are none of a word, so its alias has that name already. */
	public function testAGroupHasTheNameThatCoreReads(): void
	{
		$this->assertSame('MyGroup', self::storedGroups(self::convert(['ipv4' => [self::group('My Group', [self::row('A', 'https://a.example/l')])]]))[0]['aliasname']);
	}

	/** The empty row that the editor stores for a group that has only a Custom List holds nothing. */
	public function testAnEmptyRowIsNoFeed(): void
	{
		$result = self::convert(['ipv4' => [self::group('Mine', [self::row('', ''), ''])]]);
		$this->assertSame([], self::feeds($result));
		$this->assertSame(['Mine' => []], self::entries($result));
	}

	/** The scripts that an earlier release stored on the group are its rows' own before rows are compared. */
	public function testAScriptOfTheGroupIsItsFeeds(): void
	{
		$result = self::convert(['ipv4' => [self::group('Mine', [self::row('A', 'https://a.example/')], ['script_pre' => 'ip_pre_a.star'])]]);
		$this->assertSame('ip_pre_a.star', self::feed($result, 'A')['script_pre']);
		$this->assertArrayNotHasKey('script_pre', self::storedGroups($result)[0]);
	}

	// --- the feeds catalog ---

	/** @return array<string, array{0: array<string, mixed>, 1: string, 2: bool}> a row, its catalog feed, and whether it is that feed unmodified */
	public static function catalogRows(): array
	{
		$keyed = ['credential' => 'paid', 'headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]];
		return [
			'its address'                       => [self::row('Any', 'https://open.example/new'), self::OPEN, TRUE],
			'linked by its former ID'           => [self::row('Any', 'https://open.example/older', ['catalog_feed' => 'open', 'catalog_source' => 'on', 'catalog_script' => 'on']), self::OPEN, TRUE],
			'its script and address'            => [self::row('Any', 'https://page.example/', ['script_pre' => 'ip_pre_pfB_Page.star']), self::PAGE, TRUE],
			'its credential set'                => [self::row('Any', 'https://keyed.example/{token}', $keyed), self::KEYED, TRUE],
			'its address with a key filled in'  => [self::row('Any', 'https://ask.example/?k=secret'), self::ASK, TRUE],
			'told apart by the name'            => [self::row('Year', 'https://twice.example/'), self::YEAR, TRUE],
			'a former address'                  => [self::row('Any', 'https://open.example/old'), self::OPEN, FALSE],
			'http for https'                    => [self::row('Any', 'http://open.example/new'), self::OPEN, FALSE],
			'another address under its name'    => [self::row('Open', 'https://mirror.example/'), self::OPEN, FALSE],
			'another address, and no script'    => [self::row('Page', 'https://mirror.example/'), self::PAGE, FALSE],
			'without its script'                => [self::row('Any', 'https://page.example/'), self::PAGE, TRUE],
			'without its script, http for https' => [self::row('Any', 'http://page.example/'), self::PAGE, FALSE],
			'its address with another script'   => [self::row('Any', 'https://page.example/', ['script_pre' => 'ip_pre_a.star']), self::PAGE, FALSE],
			'a former ID, and no script'        => [self::row('Any', 'https://page.example/', ['catalog_feed' => 'page', 'catalog_source' => 'on', 'catalog_script' => 'on']), self::PAGE, TRUE],
			'another script'                    => [self::row('Any', 'https://open.example/new', ['script_pre' => 'ip_pre_a.star']), self::OPEN, FALSE],
			'another format'                    => [self::row('Any', 'https://open.example/new', ['format' => 'regex']), self::OPEN, FALSE],
			'other headers'                     => [self::row('Any', 'https://keyed.example/{token}', ['credential' => 'paid']), self::KEYED, FALSE],
		];
	}

	#[DataProvider('catalogRows')]
	public function testAFeedOfTheCatalogHasItsIdUnlessItIsAVariant(array $row, string $id, bool $unmodified): void
	{
		$feed = self::feed(self::convert(['ipv4' => [self::group('Mine', [$row])]]), $row['header']);
		if ($unmodified) {
			$this->assertSame($id, $feed['id']);
			$this->assertArrayNotHasKey('catalog_feed', $feed);
			$this->assertSame($id === self::PAGE ? 'ip_pre_pfB_Page.star' : NULL, $feed['script_pre'] ?? NULL, 'the script of the catalog');
		} else {
			$this->assertMatchesRegularExpression(self::UUID, $feed['id']);
			$this->assertNotSame($id, $feed['id']);
			$this->assertSame($id, $feed['catalog_feed']);
			$this->assertSame($row['script_pre'] ?? NULL, $feed['script_pre'] ?? NULL, 'no script that the user did not select');
		}
		$this->assertSame(str_contains($row['url'], 'older') ? 'https://open.example/new' : $row['url'], $feed['url']);
	}

	/** Issue #6713 -- catalog mirrors must not keep an earlier row (at today's address or a past_urls address) from becoming the catalog's feed. */
	public function testUpgradeMatchesCatalogFeedWithMirrors(): void
	{
		$current = self::feed(self::convert(['ipv4' => [self::group('One', [self::row('Mirrored', 'https://mirrored.example/new')])]]), 'Mirrored');
		$this->assertSame(self::MIRRORED, $current['id'], 'row at today\'s address becomes the catalog feed');
		$this->assertArrayNotHasKey('catalog_feed', $current);

		$past = self::feed(self::convert(['ipv4' => [self::group('One', [self::row('Mirrored', 'https://mirrored.example/old', ['catalog_source' => 'on'])])]]), 'Mirrored');
		$this->assertSame(self::MIRRORED, $past['id'], 'row at a past_urls address following the catalog becomes the catalog feed');
		$this->assertArrayNotHasKey('catalog_feed', $past);

		$both = self::convert(['ipv4' => [
			self::group('One', [self::row('MirroredA', 'https://mirrored.example/old', ['catalog_source' => 'on'])]),
			self::group('Two', [self::row('MirroredB', 'https://mirrored.example/new')]),
		]]);
		$this->assertCount(1, self::feeds($both), 'both rows merge into the single catalog feed');
		$this->assertSame(self::MIRRORED, self::feeds($both)[0]['id']);
	}

	/** @return array<string, array{0: array<string, mixed>, 1: ?string, 2: string}> a DNSBL row, its script after the conversion, and its catalog feed */
	public static function csvRows(): array
	{
		$script = 'dnsbl_pre_pfB_List.star';
		return [
			'a former address'               => [self::row('Any', 'https://list.example/old.csv'), $script, self::LIST],
			'http for https'                 => [self::row('Any', 'http://list.example/{token}/a.csv'), $script, self::LIST],
			'a key typed into its address'   => [self::row('Any', 'https://list.example/secret/a.csv'), $script, self::LIST],
			'a login typed into its address' => [self::row('Any', 'https://me:pw@list.example/old.csv'), $script, self::LIST],
			'its former ID, at a former address' => [self::row('Any', 'http://list.example/old.csv', ['catalog_feed' => 'list']), $script, self::LIST],
			'its script was another'         => [self::row('Any', 'https://list.example/old.csv', ['script_pre' => 'dnsbl_pre_a.star']), 'dnsbl_pre_a.star', self::LIST],
			'its name alone'                 => [self::row('List', 'https://mirror.example/domains.txt'), NULL, self::LIST],
			'its former ID, but a mirror'    => [self::row('Any', 'https://mirror.example/domains.txt', ['catalog_feed' => 'list']), NULL, self::LIST],
			'the former ID of another feed'  => [self::row('Any', 'https://list.example/secret/a.csv', ['catalog_feed' => 'other']), $script, self::OTHER],
			'a feed without a script'        => [self::row('Any', 'https://plain.example/old'), NULL, self::PLAIN],
		];
	}

	/** Core read the columns of these lists itself, so a row at an address of the catalog's gets the script that does it now (issue #6138). */
	#[DataProvider('csvRows')]
	public function testADnsblFeedAtAnAddressOfTheCatalogGetsItsScript(array $row, ?string $script, string $id): void
	{
		$feed = self::feed(self::convert(['dnsbl' => [self::dnsbl('Mine', [$row])]]), $row['header'], 'dnsbl');
		$this->assertSame([$script, $id], [$feed['script_pre'] ?? NULL, $feed['catalog_feed']]);
	}

	public function testEachTypeHasItsOwnFeeds(): void
	{
		$row = self::row('Open', 'https://open.example/new');
		$result = self::convert(['ipv4' => [self::group('A', [$row])], 'ipv6' => [self::group('B', [$row])]]);
		$this->assertSame([self::OPEN], array_column(self::feeds($result), 'id'));
		$this->assertSame([self::OPEN6], array_column(self::feeds($result, 'ipv6'), 'id'));
	}

	// --- rows that are one feed ---

	/** @return array<string, array{0: array, 1: array, 2: array, 3: array<string, mixed>}> the second row, its group, the entries, the feed's cells */
	public static function oneFeed(): array
	{
		return [
			'the same'                        => [[], [], ['A', 'A'], ['cron' => 'EveryDay']],
			'one is off'                      => [['state' => 'Disabled'], [], ['A', '!A'], ['state' => 'Enabled']],
			'more often'                      => [[], ['cron' => '04hours', 'schedule_hour' => '9'], ['A', 'A'], ['cron' => '04hours', 'schedule_hour' => '9']],
			'less often'                      => [[], ['cron' => 'Weekly', 'schedule_hour' => '9'], ['A', 'A'], ['cron' => 'EveryDay', 'schedule_hour' => '0']],
			'more often, but off'             => [['state' => 'Disabled'], ['cron' => '01hour'], ['A', '!A'], ['cron' => 'EveryDay']],
			'more often, but its group is off' => [[], ['cron' => '01hour', 'action' => 'Disabled'], ['A', 'A'], ['cron' => 'EveryDay']],
			'never, but its group is off'     => [[], ['cron' => 'Never', 'action' => 'Disabled'], ['A', 'A'], ['cron' => 'EveryDay']],
			'its format in capitals'          => [['format' => 'AUTO'], [], ['A', 'A'], ['format' => 'auto']],
			'an unknown format'               => [['format' => 'gz'], [], ['A', 'A'], ['format' => 'auto']],
		];
	}

	#[DataProvider('oneFeed')]
	public function testRowsWithOneSourceBecomeOneFeed(array $row, array $group, array $entries, array $cells): void
	{
		$result = self::convert(['ipv4' => [self::group('G1', [self::row('A', 'https://a.example/')]), self::group('G2', [self::row('B', 'https://a.example/', $row)], $group)]]);
		$this->assertSame(['G1' => [$entries[0]], 'G2' => [$entries[1]]], self::entries($result));
		$feed = self::feed($result, 'A');
		$this->assertEquals($cells, array_intersect_key($feed, $cells));
		$this->assertSame(['ipv4' => [['A', $feed['id']], ['B', $feed['id']]]], $result['ids'], 'the history of both names goes to the feed');
		$this->assertStringContainsString('B', implode("\n", pfb_feeds_convert_notices($result['notes'])), 'the notice names the name that went away');
	}

	/** An off row does not decide the schedule when the one that runs comes later. */
	public function testTheRowThatRunsDecidesTheScheduleAndTheHold(): void
	{
		$result = self::convert(['ipv4' => [self::group('G1', [self::row('A', 'https://a.example/', ['state' => 'Disabled'])], ['cron' => '01hour']),
			self::group('G2', [self::row('B', 'https://a.example/', ['state' => 'Hold'])], ['cron' => 'Weekly'])]]);
		$this->assertSame(['G1' => ['!A'], 'G2' => ['A']], self::entries($result));
		$this->assertSame(['Hold', 'Weekly'], [self::feed($result, 'A')['state'], self::feed($result, 'A')['cron']]);
	}

	/** @return array<string, array{0: array, 1: array}> what differs in the second row, and in its group */
	public static function twoFeeds(): array
	{
		return [
			'format'      => [['format' => 'regex'], []],
			'pre-script'  => [['script_pre' => 'ip_pre_a.star'], []],
			'post-script' => [['script_post' => 'ip_post_a.star'], []],
			'hold'        => [['state' => 'Hold'], []],
			'flex'        => [['state' => 'Flex'], []],
			'interface'   => [[], ['srcint' => 'igb0']],
			'never'       => [[], ['cron' => 'Never']],
		];
	}

	#[DataProvider('twoFeeds')]
	public function testRowsThatDifferInASettingOfTheFeedStayTwo(array $row, array $group): void
	{
		$result = self::convert(['ipv4' => [self::group('G1', [self::row('Open', 'https://open.example/new')]),
			self::group('G2', [self::row('B', 'https://open.example/new', $row)], $group)]]);
		$this->assertSame(['G1' => ['Open'], 'G2' => ['B']], self::entries($result));
		$this->assertSame(self::OPEN, self::feed($result, 'Open')['id'], 'the first keeps the ID of the catalog');
		$this->assertSame(self::OPEN, self::feed($result, 'B')['catalog_feed']);
		$this->assertNotSame(self::OPEN, self::feed($result, 'B')['id']);
		$flex = ($row['state'] ?? '') === 'Flex' ? [pfb_text('feeds.convert.flex', ['names' => 'B'])] : [];
		$this->assertSame([pfb_text('feeds.convert.variants', ['names' => 'Open / B']), ...$flex], pfb_feeds_convert_notices($result['notes']));
	}

	public function testRowsWithOtherCredentialsStayTwo(): void
	{
		$result = self::convert(['ipv4' => [self::group('G1', [self::row('A', 'https://me:one@a.example/'), self::row('B', 'https://me:two@a.example/')])]]);
		$this->assertSame(['G1' => ['A', 'B']], self::entries($result));
		$this->assertStringNotContainsString('two@', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	/** The same feed twice in a group is one reference; as Deny and as Permit it has to be two feeds. */
	public function testTheSameFeedTwiceInAGroup(): void
	{
		$url = 'https://a.example/';
		$result = self::convert(['dnsbl' => [self::dnsbl('G', [self::row('A', $url, ['state' => 'Disabled', 'action' => 'Deny']), self::row('B', $url, ['action' => 'Deny']),
			self::row('C', $url, ['action' => 'Permit']), self::row('D', $url, ['action' => 'Permit'])])]]);
		$this->assertSame(['G' => ['A', 'C permit']], self::entries($result, 'dnsbl'));
		$this->assertCount(2, self::feeds($result, 'dnsbl'));
	}

	/** Of two rows with one name, Core had the first that it could use: that one keeps the name. */
	public function testARowThatCoreCouldNotUseLeavesItsNameToTheOneThatRan(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('A', ''), self::row('A', 'https://a.example/l'), self::row('B', ''), self::row('B', '')])]]);
		$this->assertSame(['G' => ['!A_2', 'A', 'B', '!B_2']], self::entries($result));
		$this->assertSame('https://a.example/l', self::feed($result, 'A')['url']);
		$this->assertSame(['A_2', 'B_2'], $result['notes']['renamed']);
	}

	public function testRowsWithoutAnAddressAreNotOneFeed(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('A', ''), self::row('B', '')])]]);
		$this->assertSame(['G' => ['A', 'B']], self::entries($result));
	}

	/** Core takes only the first of two feeds of one name today, so the second starts blocking nothing. */
	public function testASecondFeedOfOneNameGetsAFreeNameAndIsOff(): void
	{
		$result = self::convert(['ipv4' => [self::group('G1', [self::row('A', 'https://a.example/'), self::row('A_2', 'https://c.example/')]),
			self::group('G2', [self::row('A', 'https://b.example/')])]]);
		$this->assertSame(['G1' => ['A', 'A_2'], 'G2' => ['!A_3']], self::entries($result));
		$this->assertSame(['A', 'A_2'], array_column($result['ids']['ipv4'], 0));
		$this->assertStringContainsString('A_3', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	/** Core uses no feed without a name or with one of pfBlockerNG's own: it gets a name that Core takes, and starts blocking nothing. */
	public function testAFeedWithoutAUsableNameGetsOneAndIsOff(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('', 'https://a.example/'), self::row('DNSBLIP', 'https://b.example/'), self::row('pfB_Europe', 'https://c.example/'),
			self::row('--', 'NL [ Netherlands ]', ['format' => 'geoip'])])]]);
		$this->assertSame(['G' => ['!Feed', '!DNSBLIP_2', '!pfB_Europe_2', '!NL Feed_2']], self::entries($result));
		$this->assertSame(['Feed', 'DNSBLIP_2', 'pfB_Europe_2', 'Feed_2'], $result['notes']['renamed']);
		$this->assertSame([], $result['ids'], 'none had files');
	}

	/** Core left out a group whose name it could not use, or that another group has once cleaned: it gets a name of its own, and is off. */
	public function testAGroupWithoutAUsableNameGetsOneAndIsOff(): void
	{
		$long = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
		$groups = [self::group('A-B', [self::row('A', 'https://a.example/')]), self::group('AB', [self::row('B', 'https://b.example/')]), self::group('', []), self::group('AB', []),
			self::group($long, []), self::group("{$long}x", []), self::group('C D', [])];
		$result = self::convert(['ipv4' => $groups]);
		$names = ['AB_2', 'AB', 'Group', 'AB_3', substr($long, 0, 24), substr($long, 0, 22) . '_2', 'CD'];
		$this->assertSame($names, array_column(self::storedGroups($result, 'ipv4'), 'aliasname'));
		$this->assertSame(['Disabled', 'Deny_Both', 'Disabled', 'Disabled', 'Disabled', 'Disabled', 'Deny_Both'], array_column(self::storedGroups($result, 'ipv4'), 'action'));
		$this->assertSame(['AB_2', 'Group', 'AB_3', $names[4], $names[5]], $result['notes']['groups']);
		$this->assertStringContainsString('AB_2, Group', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	public function testADnsblGroupMayHaveALongName(): void
	{
		$long = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
		$this->assertSame([[$long, 'unbound']], array_map(static fn(array $g): array => [$g['aliasname'], $g['action']],
			self::storedGroups(self::convert(['dnsbl' => [self::dnsbl($long, [])]]), 'dnsbl')));
	}

	// --- countries and AS numbers ---

	public function testGeoipAndAsnRowsBecomeCountriesAndAsNumbers(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [
			self::row('Germany', 'DE [ Germany ]', ['format' => 'GeoIP', 'state' => 'Hold', 'script_pre' => 'ip_pre_a.star']),
			self::row('Off', 'FR [ France ]', ['format' => 'geoip', 'state' => 'Disabled']),
			self::row('CF', 'AS13335 [ Cloudflare &amp; Co ]', ['format' => 'asn', 'state' => 'Hold'])])]]);
		$this->assertSame(['G' => ['DE Germany', '!FR Off', 'AS13335 CF']], self::entries($result));
		$this->assertSame('ip_pre_a.star', self::storedGroups($result)[0]['item'][0]['script_pre']);
		$this->assertSame([], self::feeds($result));
		$this->assertStringContainsString('CF', implode("\n", pfb_feeds_convert_notices($result['notes'])), 'an AS number on Hold follows its data from now on');
	}

	/** A group has a country and an AS number once, by Core's rules. */
	public function testTheSameCountryTwiceInAGroupIsOneEntry(): void
	{
		$geoip = ['format' => 'geoip'];
		$result = self::convert(['ipv4' => [self::group('G', [self::row('First', 'DE [ Germany ]', $geoip + ['state' => 'Disabled']), self::row('Second', 'DE [ Germany ]', $geoip + ['script_pre' => 'ip_pre_a.star']),
			self::row('CF', 'AS13335', ['format' => 'asn'])], ['whois_convert' => 'on', 'custom' => base64_encode("AS13335")]), self::group('H', [self::row('Third', 'DE', $geoip)])]]);
		$this->assertSame(['G' => ['DE Second', 'AS13335 CF'], 'H' => ['DE Third']], self::entries($result));
		$this->assertSame('ip_pre_a.star', self::storedGroups($result)[0]['item'][0]['script_pre']);
		$this->assertStringContainsString('First', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	/** An AS number of a Custom List has no name of its own, and must not get that of a feed. */
	public function testAnAsNumberGetsAFreeName(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('AS1', 'https://a.example/')], ['whois_convert' => 'on', 'custom' => base64_encode("AS1\nAS2")])]]);
		$this->assertSame(['G' => ['AS1', 'AS1 AS1_2', 'AS2 AS2']], self::entries($result));
	}

	// --- Custom Sources ---

	public function testACustomListBecomesTheLastFeedOfItsGroup(): void
	{
		$text = "# mine\n192.0.2.1 # one\n198.51.100.0/24";
		$result = self::convert(['ipv4' => [self::group('G', [self::row('A', 'https://a.example/')], ['custom' => base64_encode($text)])]]);
		$this->assertSame(['G' => ['A', 'G_custom']], self::entries($result));
		$feed = self::feed($result, 'G_custom');
		$this->assertSame($text, self::text($feed));
		$this->assertEqualsCanonicalizing(['id', 'name', 'text', 'state'], array_keys($feed), 'no address, no interface, and no schedule without a domain name');
		$this->assertSame(['G_custom', $feed['id']], $result['ids']['ipv4'][1]);
		$this->assertArrayNotHasKey('custom', self::storedGroups($result)[0]);
	}

	/** @return array<string, array{0: string, 1: bool, 2: string, 3: list<string>, 4: string, 5: bool}> type, Enable Domain/AS, the text; AS numbers, the text after, whether lines were switched off */
	public static function customTexts(): array
	{
		return [
			'an IPv4 list'              => ['ipv4', FALSE, "192.0.2.1\n2001:db8::1\nsite.example\nAS1\n192.0.2.4-192.0.2.7", [],
				"192.0.2.1\n# 2001:db8::1\n# site.example\n# AS1\n192.0.2.4-192.0.2.7", TRUE],
			'an IPv6 list'              => ['ipv6', FALSE, "2001:db8::/32 # net\n192.0.2.1", [], "2001:db8::/32 # net\n# 192.0.2.1", TRUE],
			'names and AS numbers'      => ['ipv4', TRUE, "# all\nsite.example\nAS13335\nas64500,other.example", ['AS13335', 'AS64500'], "# all\nsite.example\nother.example", FALSE],
			'an address among names'    => ['ipv4', TRUE, "192.0.2.1\n192.0.2.0/24\n2001:db8::1\n192.168.1.5,site.example", [], "# 192.0.2.1\n# 192.0.2.0/24\n# 2001:db8::1\n# 192.168.1.5\nsite.example", TRUE],
			'the other family in names' => ['ipv6', TRUE, "192.0.2.1\nsite.example", [], "# 192.0.2.1\nsite.example", TRUE],
			'a note on an AS number'    => ['ipv4', TRUE, "AS13335 # cdn", ['AS13335'], '# AS13335 # cdn', FALSE],
			'no AS number'              => ['ipv4', TRUE, "AS0\nAS007\nword", [], "# AS0\n# AS007\n# word", TRUE],
			'the same AS number twice'  => ['ipv4', TRUE, "AS1\nas1", ['AS1'], '', FALSE],
			'a DNSBL list'              => ['dnsbl', FALSE, "site.example\n||ads.example^\n/x+/", [], "site.example\n||ads.example^\n/x+/", FALSE],
			'a DNSBL list with dots'    => ['dnsbl', FALSE, " .Site.example # why\r\n.co.uk\t# two\n.bücher.example.\nplain.example", [],
				" Site.example # why\r\nco.uk\t# two\nbücher.example.\nplain.example", FALSE],
			'blank lines between them'  => ['dnsbl', FALSE, "\n\n.xyz\n\n.site.example\n\n# note\n", [], "\n\n# .xyz\n\nsite.example\n\n# note\n", TRUE],
			'a dot after a BOM'         => ['dnsbl', FALSE, "\u{FEFF}.site.example", [], "\u{FEFF}site.example", FALSE],
			'a DNSBL list with a TLD'   => ['dnsbl', FALSE, "a.example\n.xyz\n\t.lan. # home\n.рф", [], "a.example\n# .xyz\n# \t.lan. # home\n# .рф", TRUE],
			// Core reads none of these as a domain with a dot before it. Without the dot, some would do what they do not do today.
			'other dots of a DNSBL list' => ['dnsbl', FALSE, $other = "..two.example\n.192.0.2.1\n.123\n.site.example/ads\n.site.example:80\n.site.example other\n0.0.0.0 .site.example\n# .xyz\n.\n.ads^",
				[], $other, FALSE],
			'a DNSBL list of Adblock rules' => ['dnsbl', FALSE, $adblock = "\r\n\u{FEFF}[Adblock Plus 2.0]\n.site.example\n.xyz", [], $adblock, FALSE],
			'an Adblock header further down' => ['dnsbl', FALSE, "# mine\n[Adblock]\n.site.example", [], "# mine\n[Adblock]\nsite.example", FALSE],
		];
	}

	#[DataProvider('customTexts')]
	public function testTheLinesOfACustomList(string $gtype, bool $names, string $text, array $asns, string $after, bool $switchedOff): void
	{
		[$foundAsns, $foundText, , $foundOff] = pfb_custom_text_split($text, $gtype, $names);
		$this->assertSame([$asns, $after, $switchedOff], [$foundAsns, $foundText, $foundOff]);
	}

	/** A line with a dot that blocked a domain alone keeps to that; one that did nothing stays off, and the user is told (issue #6119). */
	public function testTheDotsOfADnsblCustomListAreConvertedOnce(): void
	{
		$result = self::convert(['dnsbl' => [self::group('G', [], ['action' => 'unbound', 'custom' => base64_encode(".site.example\n.xyz")])]]);
		$this->assertSame("site.example\n# .xyz", self::text(self::feed($result, 'G_custom', 'dnsbl')));
		$this->assertStringContainsString('comments: G_custom.', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	/** @return array<string, array{0: array<string, string>, 1: string, 2: string}> the DNSBL settings, the Custom List, the Custom Source */
	public static function wildcardLists(): array
	{
		$on = ['tld_wildcard' => 'on'];
		$list = static fn(string $text): string => base64_encode($text);
		return [
			'off'                          => [['tld_wildcard' => ''], ".site.example\nplain.example", "site.example\nplain.example"],
			'no settings'                  => [[], "plain.example", "plain.example"],
			'on, with and without a dot'   => [$on, ".site.example\nplain.example", ".site.example\n.plain.example"],
			'the form of the line stays'   => [$on, "\u{FEFF} Site.example # why\r\nshop.co.uk.\t# two\nbücher.de", "\u{FEFF} .Site.example # why\r\n.shop.co.uk.\t# two\n.bücher.de"],
			'a note without a space: Core reads no such line' => [$on, "site.example#why\n.site.example#why", "site.example#why\n.site.example#why"],
			'the full stops of an IDN'     => [$on, "site。example\nshop.co．uk\nads｡site.example", ".site.example\n.shop.co.uk\nads.site.example"],
			'a deeper name'                => [$on, "ads.site.example\n.www.site.example\na.shop.co.uk", "ads.site.example\nwww.site.example\na.shop.co.uk"],
			'a public suffix, which the dot does not widen' => [$on, "co.uk\n.github.io\nfoo.ck", ".co.uk\n.github.io\n.foo.ck"],
			'below a private suffix'       => [$on, "user.github.io", ".user.github.io"],
			'private suffixes are off'     => [$on + ['pfb_psl_include_private' => ''], "user.github.io\ngithub.io", "user.github.io\n.github.io"],
			'exceptions of the suffix list' => [$on, "www.ck\ncity.kawasaki.jp\nx.kawasaki.jp\nkawasaki.jp", ".www.ck\n.city.kawasaki.jp\n.x.kawasaki.jp\n.kawasaki.jp"],
			'the TLD Exclusion List'       => [$on + ['tld_wildcard_exclusion' => $list("Site.example # mine\nco.uk\nnet")], "site.example\nshop.co.uk\nco.uk\na.net\nb.example", "site.example\nshop.co.uk\nco.uk\na.net\n.b.example"],
			'the TLD Blacklist'            => [$on + ['tld_wildcard_blacklist' => $list("xyz\nco.uk")], "a.xyz\nshop.co.uk\nb.example", "a.xyz\nshop.co.uk\n.b.example"],
			'the names of version 3'       => [['pfb_tld' => 'on', 'tldexclusion' => $list('site.example'), 'tldblacklist' => $list('xyz')], "site.example\na.xyz\nb.example", "site.example\na.xyz\n.b.example"],
			'what is no domain'            => [$on, $other = "192.0.2.1\n# note\n\n||ads.example^\nsite.example/ads\n0.0.0.0 site.example\nword", $other],
			'a TLD alone'                  => [$on, ".xyz", "# .xyz"],
		];
	}

	/** Wildcard Blocking does not reach a Custom Source: its dots say what the option said of each line of the Custom List (issue #6119). */
	#[DataProvider('wildcardLists')]
	public function testACustomListKeepsWhatWildcardBlockingMadeOfIt(array $settings, string $text, string $after): void
	{
		$result = self::convert(['dnsbl' => [self::group('G', [], ['action' => 'unbound', 'custom' => base64_encode($text)])]],
			['installedpackages/pfblockerngdnsblsettings/config/0' => $settings]);
		$this->assertSame($after, self::text(self::feed($result, 'G_custom', 'dnsbl')));
		$option = static fn(array $of): array => array_diff_key($of, ['tld_wildcard_blacklist' => 0, 'tldblacklist' => 0]);	// a Custom Source from now on (issue #6162)
		$this->assertSame($option($settings), $option($result['sections']['installedpackages/pfblockerngdnsblsettings/config/0'] ?? $settings), 'the option stays as it is');
	}

	/** 4.0's shell scripts for AWS are the catalog's Starlark ones under their former names (issue #4365). */
	public function testARowWithARetiredShippedScriptIsTheCatalogsFeed(): void
	{
		$bundle = pfb_test_feeds_bundle(['ipv4' => ['G' => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => [['id' => self::PAGE, 'legacy_id' => 'aws_eu', 'header' => 'AWS_EU',
			'url' => 'https://aws.example/', 'script' => 'ip_pre_pfB_AWS_EU.star']]]], 'ipv6' => [], 'dnsbl' => []], ['en' => ['d' => 'D']]);
		file_put_contents($GLOBALS['pfb']['feeds'], $bundle);
		$result = self::convert(['ipv4' => [self::group('G', [self::row('AWS_EU', 'https://aws.example/', ['script_pre' => 'ip_pre_AWS_EU.sh'])])]]);
		$this->assertSame([self::PAGE, 'ip_pre_pfB_AWS_EU.star'], [self::feed($result, 'AWS_EU')['id'], self::feed($result, 'AWS_EU')['script_pre']]);
	}

	public function testAListWithNamesHasTheFrequencyOfItsGroupAndItsAsNumbersAreEntries(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [], ['cron' => '04hours', 'whois_convert' => 'on', 'custom' => base64_encode("site.example\nAS13335")])]]);
		$this->assertSame(['G' => ['AS13335 AS13335', 'G_custom']], self::entries($result));
		$this->assertSame('04hours', self::feed($result, 'G_custom')['cron']);
		$this->assertArrayNotHasKey('whois_convert', self::storedGroups($result)[0]);
	}

	public function testAListOfAsNumbersAloneLeavesNoSource(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [], ['whois_convert' => 'on', 'custom' => base64_encode("AS13335\n")])]]);
		$this->assertSame([], self::feeds($result));
		$this->assertSame(['G' => ['AS13335 AS13335']], self::entries($result));
	}

	#[TestWith([['cron' => 'Never'], []])]
	#[TestWith([[], ['state' => 'Hold']])]
	public function testAWhoisRowBecomesACustomSourceThatIsLookedUpWeeklyWhenItWasNever(array $group, array $row): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('Site', 'site.example', $row + ['format' => 'whois', 'script_pre' => 'ip_pre_a.star'])], $group)]]);
		$feed = self::feed($result, 'Site');
		$this->assertSame(['site.example', 'Weekly', 'Enabled', 'ip_pre_a.star'], [self::text($feed), $feed['cron'], $feed['state'], $feed['script_pre']]);
		$this->assertArrayNotHasKey('url', $feed);
		$this->assertStringContainsString('Site', implode("\n", pfb_feeds_convert_notices($result['notes'])));
	}

	public function testAWhoisRowThatIsOffStaysOff(): void
	{
		$this->assertSame(['G' => ['!Site']], self::entries(self::convert(['ipv4' => [self::group('G', [self::row('Site', 'site.example', ['format' => 'whois', 'state' => 'Disabled'])])]])));
	}

	/** A Whois row with an AS number reads its ranges today, as an ASN row does. */
	public function testAWhoisRowWithAnAsNumberBecomesOne(): void
	{
		$result = self::convert(['ipv4' => [self::group('G', [self::row('Net', 'AS64500', ['format' => 'whois'])])]]);
		$this->assertSame(['G' => ['AS64500 Net']], self::entries($result));
		$this->assertSame([], self::feeds($result));
	}

	// --- DNSBL Category ---

	private static function blacklist(array $more = []): array
	{
		return [self::BLACKLIST => $more + ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1', 'blacklist_freq' => 'Weekly', 'blacklist_logging' => 'nxdomain',
			'item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://ut1.example/', 'selected' => 'adult,games', 'username' => 'u', 'password' => 'p']]]];
	}

	public function testTheCategoriesBecomeAGroupBeforeTheFirstThatIsNotPrimary(): void
	{
		$result = self::convert(['dnsbl' => [self::dnsbl('First', [], ['order' => 'primary']), self::dnsbl('Second', [])]], self::blacklist());
		$this->assertSame(['First' => [], 'UT1' => ['ut1 adult', 'ut1 games'], 'Second' => []], self::entries($result, 'dnsbl'));
		$group = self::storedGroups($result, 'dnsbl')[1];
		$this->assertSame(['unbound', 'nxdomain', '', 'default'], [$group['action'], $group['logging'], $group['filter_top1m'], $group['order']]);
		$this->assertSame('Deny', $group['item'][0]['action']);
		$blacklist = $result['sections'][self::BLACKLIST];
		$this->assertArrayNotHasKey('blacklist_logging', $blacklist);
		$this->assertSame([['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://ut1.example/', 'username' => 'u', 'password' => 'p']], $blacklist['item']);
		$this->assertSame('ut1', $blacklist['blacklist_selected'], 'which provider is on stays with the provider');
		$this->assertSame([], $result['policies']);
	}

	#[TestWith([['blacklist_enable' => 'Disable']])]
	#[TestWith([['blacklist_selected' => '']])]
	public function testTheCategoriesOfAProviderThatIsOffKeepTheirPlaceInADisabledGroup(array $more): void
	{
		$result = self::convert([], self::blacklist($more));
		$this->assertSame(['UT1' => ['ut1 adult', 'ut1 games']], self::entries($result, 'dnsbl'));
		$this->assertSame('Disabled', self::storedGroups($result, 'dnsbl')[0]['action']);
	}

	public function testAProviderWithoutCategoriesMakesNoGroup(): void
	{
		$result = self::convert([], self::blacklist(['item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'f', 'selected' => '']]]));
		$this->assertSame([], self::storedGroups($result, 'dnsbl'));
		$this->assertNull(pfb_feeds_convert($result['sections']), 'converted once');
	}

	/** The user's own group of the name keeps it, and policies that name it mean both. */
	public function testAGroupOfTheUserWithTheNameOfTheProvider(): void
	{
		$result = self::convert(['dnsbl' => [self::dnsbl('UT1', [self::row('A', 'https://a.example/')])]], self::blacklist());
		$this->assertSame(['UT1_Category' => ['ut1 adult', 'ut1 games'], 'UT1' => ['A']], self::entries($result, 'dnsbl'));
		$this->assertSame(['UT1' => 'UT1_Category'], $result['policies']);

		$off = self::convert(['dnsbl' => [self::dnsbl('UT1', [self::row('A', 'https://a.example/')])]], self::blacklist(['blacklist_enable' => 'Disable']));
		$this->assertSame('Disabled', array_column(self::storedGroups($off, 'dnsbl'), 'action', 'aliasname')['UT1_Category']);
		$this->assertSame([], $off['policies'], 'a policy with a group that is off does not apply');
	}

	// --- a section of today that comes back, by a restored backup or a sync from an earlier version ---

	public function testASecondConversionOfTheSameGroupsKeepsEveryId(): void
	{
		$old = ['ipv4' => [self::group('G1', [self::row('Open', 'https://open.example/new'), self::row('A', 'https://a.example/'), self::row('V', 'https://open.example/new', ['format' => 'regex']),
			self::row('Site', 'site.example', ['format' => 'whois'])], ['custom' => base64_encode('192.0.2.1')])],
			'dnsbl' => [self::dnsbl('UT1', [self::row('B', 'https://b.example/')])]];
		$first = self::convert($old, self::blacklist());
		$again = self::convert($old, array_replace($first['sections'], self::blacklist()));
		$this->assertEquals(array_filter($first['sections']), array_filter($again['sections']));
		$this->assertCount(4 + 1, self::feeds($again));
	}

	public function testAFeedThatChangedOnTheSenderKeepsItsId(): void
	{
		$first = self::convert(['ipv4' => [self::group('G', [self::row('A', 'https://a.example/'), self::row('B', 'https://b.example/')])]]);
		$again = self::convert(['ipv4' => [self::group('G', [self::row('A', 'https://new.example/'), self::row('C', 'https://b.example/')])]], $first['sections']);
		$this->assertSame(self::feed($first, 'A')['id'], self::feed($again, 'A')['id'], 'by its name');
		$this->assertSame(self::feed($first, 'B')['id'], self::feed($again, 'C')['id'], 'by its source');
		$this->assertSame('https://new.example/', self::feed($again, 'A')['url']);
	}

	/** Nothing that the user stored is dropped: a feed that no group has any more stays, under a free name. */
	public function testAFeedThatIsAlreadyThereStays(): void
	{
		$own = ['id' => '99999999-9999-4999-8999-999999999999', 'name' => 'Open', 'url' => 'https://other.example/', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'Weekly'];
		$result = self::convert(['ipv4' => [self::group('G', [self::row('Open', 'https://open.example/new')])]], ['installedpackages/pfblockerngfeedsv4/config' => [$own]]);
		$this->assertSame(['Open', 'Open_2'], array_column(self::feeds($result), 'name'));
		$this->assertSame([self::OPEN, $own['id']], array_column(self::feeds($result), 'id'));
	}

	/** Only the type whose section came back is converted; its category groups stay when the selection is not back too. */
	public function testTheOtherTypesAndTheCategoryGroupsStay(): void
	{
		$first = self::convert(['ipv4' => [self::group('G', [self::row('A', 'https://a.example/')])], 'dnsbl' => []], self::blacklist());
		$again = self::convert(['dnsbl' => [self::dnsbl('New', [])]], $first['sections']);
		$this->assertArrayNotHasKey('installedpackages/pfblockernggroupsv4/config', $again['sections']);
		$this->assertSame(['UT1' => ['ut1 adult', 'ut1 games'], 'New' => []], self::entries($again, 'dnsbl'));
	}

	public function testNothingToSayGivesNoNotice(): void
	{
		$this->assertSame([], pfb_feeds_convert_notices(self::convert(['ipv4' => [self::group('G', [self::row('A', 'https://a.example/')])]])['notes']));
	}
}
