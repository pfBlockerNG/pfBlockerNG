<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6119 -- the stored feeds and groups as Core's settings format (docs/misc/core-api-protocol.md), and a save of Core's back in
 * config.xml: what does not reach Core is left out and never touched, and a save changes only the cells whose value differs.
 */
#[CoversFunction('pfb_core_shared_feeds')]
#[CoversFunction('pfb_core_shared_feeds_faults')]
#[CoversFunction('pfb_core_shared_feeds_permit_faults')]
#[CoversFunction('pfb_core_shared_feeds_merge')]
#[CoversFunction('pfb_ip_alias_groups')]
final class SharedFeedsAdapterTest extends TestCase
{
	private const A = 'aaaaaaaa-1111-4111-8111-111111111111';
	private const B = 'bbbbbbbb-2222-4222-8222-222222222222';
	private const C = 'cccccccc-3333-4333-8333-333333333333';
	private const D = 'dddddddd-4444-4444-8444-444444444444';
	private const SECTIONS = ['ipv4' => ['pfblockerngfeedsv4', 'pfblockernggroupsv4'], 'ipv6' => ['pfblockerngfeedsv6', 'pfblockernggroupsv6'],
		'dnsbl' => ['pfblockerngfeedsdnsbl', 'pfblockernggroupsdnsbl']];

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
	}

	/** realif => its IPv4 and its IPv6 address, '' for one it does not have */
	private static function interfaces(): Closure
	{
		return static fn(): array => ['em0' => ['192.0.2.1', '2001:db8::1'], 'em2' => ['', '']];
	}

	private static function store(string $gtype, array $feeds, array $groups): void
	{
		[$f, $g] = self::SECTIONS[$gtype];
		$GLOBALS['config']['installedpackages'][$f]['config'] = $feeds;
		$GLOBALS['config']['installedpackages'][$g]['config'] = $groups;
	}

	private static function feed(string $id, string $name, array $more = []): array
	{
		return $more + ['id' => $id, 'name' => $name, 'url' => 'https://' . strtolower($name) . '.example/', 'format' => 'auto', 'state' => 'Enabled', 'cron' => 'EveryDay'];
	}

	private static function group(string $name, array $items, array $more = []): array
	{
		return $more + ['aliasname' => $name, 'action' => 'Deny_Both', 'aliaslog' => 'enabled', 'item' => $items];
	}

	private static function ref(string $id, array $more = []): array
	{
		return ['kind' => 'feed', 'feed' => $id] + $more + ['state' => 'Enabled'];
	}

	/** What Core reads: its two lists, with the places in the stored sections as keys. */
	private static function read(string $gtype): array
	{
		return pfb_core_shared_feeds("feeds/{$gtype}", self::interfaces());
	}

	/** As Core gets it, and sends it back. */
	private static function wire(array $read): array
	{
		$read['feeds'] = array_values($read['feeds']);
		$read['groups'] = array_values(array_map(static fn(array $g): array => ['entries' => array_values($g['entries'])] + $g, $read['groups']));
		return $read;
	}

	private function save(string $gtype, array $wanted): ?array
	{
		$this->assertSame([], pfb_core_shared_feeds_faults($wanted, "feeds/{$gtype}", self::interfaces()));
		$merged = pfb_core_shared_feeds_merge("feeds/{$gtype}", $wanted, self::interfaces());
		foreach ($merged ?? [] as $path => $value) {
			config_set_path($path, $value);
		}
		if ($merged !== NULL) {
			$this->assertEquals($wanted, self::wire(self::read($gtype)), 'Core reads what it saved');
		}
		return $merged;
	}

	// --- read ---

	public function testADownloadedFeed(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A', ['url' => 'https://me:pw@a.example/l', 'format' => 'regex', 'state' => 'Hold', 'skip_cert' => 'on', 'srcint' => 'em0', 'catalog_feed' => self::B,
			'script_pre' => 'ip_pre_a.star', 'script_post' => 'ip_post_a.sh', 'cron' => 'Weekly', 'schedule_override' => 'on', 'schedule_weekday' => '3', 'schedule_hour' => '4', 'schedule_minute' => '45'])], []);
		$this->assertEquals([['id' => self::A, 'catalogFeed' => self::B, 'name' => 'A', 'typed' => FALSE, 'text' => '', 'state' => 'hold', 'skipCertificateCheck' => TRUE, 'allowOldTls' => FALSE, 'updateFrequency' => 'Weekly', 'ownTime' => TRUE,
			'weekday' => 3, 'hour' => 4, 'minute' => 45, 'format' => 'regex', 'url' => 'https://a.example/l', 'mirrors' => [], 'credentials' => 'me:pw', 'credential' => '', 'basicUser' => '',
			'basicPassword' => '', 'headers' => [], 'bindAddress' => '192.0.2.1', 'bindAddressV6' => '2001:db8::1', 'preScript' => 'ip_pre_a.star', 'postScript' => 'ip_post_a.sh']], self::read('ipv4')['feeds']);
	}

	/** An earlier version stored a script with its folder, and a stored name that is none runs no script: neither leaves a feed or an entry out. */
	public function testAStoredScriptPathIsItsFileName(): void
	{
		$scripts = ['script_pre' => '/usr/local/pkg/pfblockerng/ip_pre_a.sh', 'script_post' => '..'];
		self::store('ipv4', [self::feed(self::A, 'A', $scripts)], [self::group('G', [['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'Dutch'] + $scripts])]);
		$read = self::read('ipv4');
		foreach ([$read['feeds'][0], $read['groups'][0]['entries'][0]] as $one) {
			$this->assertSame(['ip_pre_a.sh', ''], [$one['preScript'], $one['postScript']]);
		}
	}

	public function testACredentialSet(): void
	{
		self::store('dnsbl', [self::feed(self::A, 'A', ['credential' => 'paid', 'basic_user' => 'user', 'basic_password' => 'token', 'headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]])], []);
		$feed = self::read('dnsbl')['feeds'][0];
		$this->assertSame(['paid', 'user', 'token', [['name' => 'X-B', 'value' => 'b']]], [$feed['credential'], $feed['basicUser'], $feed['basicPassword'], $feed['headers']]);
	}

	/** Without a schedule: Never at the default time. A text that is no UTF-8 would cost Core its whole settings. */
	public function testACustomSource(): void
	{
		self::store('ipv4', [['id' => self::A, 'name' => 'Mine', 'text' => base64_encode("192.0.2.1\n\xff"), 'state' => 'Enabled']], []);
		$feed = self::read('ipv4')['feeds'][0];
		$this->assertSame([TRUE, "192.0.2.1\n?", 'Never', FALSE, 7, 0, 0, '', 'auto'],
			[$feed['typed'], $feed['text'], $feed['updateFrequency'], $feed['ownTime'], $feed['weekday'], $feed['hour'], $feed['minute'], $feed['url'], $feed['format']]);
	}

	/** Issue #6162: what a DNSBL source is a list of; a value that is none, as of a later version, is domains, as is that of a download. */
	public function testTheContentOfACustomSource(): void
	{
		$typed = static fn(string $id, string $name, array $more = []): array => $more + ['id' => $id, 'name' => $name, 'text' => base64_encode('xyz'), 'state' => 'Enabled', 'cron' => 'Never'];
		self::store('dnsbl', [$typed(self::A, 'A', ['content' => 'regex']), $typed(self::B, 'B', ['content' => 'later']), $typed(self::C, 'C'), self::feed(self::D, 'D', ['content' => 'tlds'])], []);
		$this->assertSame(['regex', 'domains', 'domains', 'domains'], array_column(self::read('dnsbl')['feeds'], 'content'));
		self::store('ipv4', [$typed(self::A, 'A', ['content' => 'regex', 'text' => base64_encode('192.0.2.1')])], []);
		$this->assertArrayNotHasKey('content', self::read('ipv4')['feeds'][0]);

		$wanted = self::wire(self::read('dnsbl'));
		$wanted['feeds'][0]['content'] = 'domains';
		$wanted['feeds'][2]['content'] = 'tlds';
		$wanted['feeds'][] = ['id' => '00000005-1111-4111-8111-000000000005', 'name' => 'E'] + $wanted['feeds'][2];
		$this->save('dnsbl', $wanted);
		$stored = config_get_path('installedpackages/pfblockerngfeedsdnsbl/config');
		$this->assertSame([NULL, 'later', 'tlds', 'tlds', 'tlds'], array_map(static fn(array $f): ?string => $f['content'] ?? NULL, $stored), 'only what changed is written');

		foreach ([[2, 'asn'], [2, TRUE], [3, 'regex']] as [$n, $content]) {	// one that is none, and one of a download
			$bad = $wanted;
			$bad['feeds'][$n]['content'] = $content;
			$this->assertSame(["feeds/dnsbl.feeds[{$n}].content"], array_column(pfb_core_shared_feeds_faults($bad, 'feeds/dnsbl', self::interfaces()), 'field'));
		}
	}

	/** Core refuses all of its settings over names that are never looked up. */
	#[DataProvider('textsWithoutALookup')]
	public function testACustomSourceThatIsNeverLookedUp(string $gtype, string $text, string $frequency): void
	{
		self::store($gtype, [['id' => self::A, 'name' => 'Mine', 'text' => base64_encode($text), 'state' => 'Enabled', 'cron' => 'Never']], []);
		$this->assertSame($frequency, self::read($gtype)['feeds'][0]['updateFrequency']);
	}

	/** @return array<string, array{0: string, 1: string, 2: string}> */
	public static function textsWithoutALookup(): array
	{
		return [
			'a name'               => ['ipv4', "192.0.2.1\nwww.example.com # mail", 'Weekly'],
			'a name of digits'     => ['ipv6', '1.2.3.example', 'Weekly'],
			'a name in Unicode'    => ['ipv4', 'пример.рф', 'Weekly'],
			'addresses'            => ['ipv4', "192.0.2.0/24\r\n192.0.2.1 - 192.0.2.9 # www.example.com\n# www.example.com", 'Never'],
			'IPv6 addresses'       => ['ipv6', "2001:db8::a\nfe80::/10", 'Never'],
			'an AS number'         => ['ipv4', 'AS64500', 'Never'],
			'the names of a DNSBL' => ['dnsbl', 'www.example.com', 'Never'],
		];
	}

	public function testAnIpGroupAndItsEntries(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('G', [self::ref(self::A, ['state' => 'Disabled']),
			['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'Dutch', 'script_pre' => 'ip_pre_a.star'],
			['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS64500', 'name' => 'Net']], ['suppression_cidr' => '8'])]);
		$none = ['name' => '', 'preScript' => '', 'postScript' => ''];
		$this->assertEquals([['name' => 'G', 'action' => 'Deny_Both', 'cidrLimit' => 8, 'listClass' => 'deny', 'entries' => [
			['kind' => 'feed', 'ref' => self::A, 'enabled' => FALSE] + $none,
			['kind' => 'country', 'ref' => 'NL', 'enabled' => TRUE, 'name' => 'Dutch', 'preScript' => 'ip_pre_a.star', 'postScript' => ''],
			['kind' => 'asn', 'ref' => 'AS64500', 'enabled' => TRUE, 'name' => 'Net', 'preScript' => '', 'postScript' => '']]]], self::read('ipv4')['groups']);
	}

	#[TestWith(['ipv4'])]
	#[TestWith(['ipv6'])]
	public function testAnExemptGroupHasNoAlias(string $gtype): void
	{
		self::store($gtype, [self::feed(self::A, 'A')], [self::group('Block', [self::ref(self::A)]), self::group('Free', [self::ref(self::A)], ['action' => 'Exempt'])]);
		$this->assertSame(['Block', 'Free'], array_column(self::read($gtype)['groups'], 'name'), 'what Core reads');
		$this->assertSame(['Block'], array_column(pfb_ip_alias_groups($gtype, self::interfaces()), 'aliasname'), 'the groups with an alias');
	}

	public function testADnsblGroupAndItsEntries(): void
	{
		self::store('dnsbl', [self::feed(self::A, 'A')], [self::group('UT1', [['kind' => 'category', 'state' => 'Enabled', 'provider' => 'ut1', 'category' => 'adult', 'action' => 'Deny'],
			self::ref(self::A, ['action' => 'Permit'])], ['action' => 'unbound'])]);
		$this->assertEquals([['name' => 'UT1', 'action' => 'unbound', 'entries' => [
			['kind' => 'category', 'ref' => 'ut1/adult', 'enabled' => TRUE, 'action' => 'deny'], ['kind' => 'feed', 'ref' => self::A, 'enabled' => TRUE, 'action' => 'permit']]]], self::read('dnsbl')['groups']);
	}

	/** @return array<string, array{0: array<string, mixed>}> a feed that Core would refuse all of its settings over */
	public static function unusableFeeds(): array
	{
		return [
			'no ID'                       => [['id' => '']],
			'no name'                     => [['name' => '']],
			'a name that is no word'      => [['name' => 'A B']],
			'a reserved name'             => [['name' => 'DNSBLIP']],
			'the name of another feed'    => [['name' => 'Other']],
			'the ID of another feed'      => [['id' => self::C]],
			'no address'                  => [['url' => '']],
			'a key to fill in'            => [['url' => 'https://a.example/?k=_API_KEY_']],
			'a control character'         => [['url' => "https://a.example/\x01"]],
			'headers without a set'       => [['headers' => ['item' => [['name' => 'X-B', 'value' => 'b']]]]],
		];
	}

	/**
	 * Issue #5937: Core fails its download and keeps its list, as 4.0 did. Left out, its group lost the list, or its alias.
	 */
	#[TestWith(['ipv4', 'em2'])]
	#[TestWith(['ipv4', 'em9'])]
	#[TestWith(['ipv6', 'em2'])]
	#[TestWith(['dnsbl', 'em2'])]
	public function testAFeedWhoseInterfaceHasNoAddressStaysInItsGroup(string $gtype, string $srcint): void
	{
		self::store($gtype, [self::feed(self::A, 'A', ['srcint' => $srcint])], [self::group('G', [self::ref(self::A)])]);
		$read = self::read($gtype);
		$this->assertSame([['0.0.0.0', '']], array_map(static fn(array $f): array => [$f['bindAddress'], $f['bindAddressV6']], $read['feeds']), 'an address that binds nothing');
		$this->assertSame([self::A], array_column($read['groups'][0]['entries'], 'ref'));
		if ($gtype !== 'dnsbl') {
			$this->assertSame(['G'], array_column(pfb_ip_alias_groups($gtype, self::interfaces()), 'aliasname'), 'its alias stays');
		}

		$wanted = self::wire($read);
		$wanted['feeds'][0]['name'] = 'Renamed';
		$this->save($gtype, $wanted);
		$stored = config_get_path('installedpackages/' . self::SECTIONS[$gtype][0] . '/config/0');
		$this->assertSame(['Renamed', $srcint], [$stored['name'], $stored['srcint']], 'a save of Core keeps the interface');
	}

	/** Core read the feed while its interface had no address, and saves after it got one. */
	public function testASaveWithoutTheAddressThatTheInterfaceHasIsRefused(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A', ['srcint' => 'em0'])], []);
		$wanted = self::wire(self::read('ipv4'));
		$this->assertSame([], pfb_core_shared_feeds_faults($wanted, 'feeds/ipv4', self::interfaces()));
		$wanted['feeds'][0] = ['bindAddress' => '0.0.0.0', 'bindAddressV6' => ''] + $wanted['feeds'][0];
		$this->assertSame(['feeds/ipv4.feeds[0].bindAddress'], array_column(pfb_core_shared_feeds_faults($wanted, 'feeds/ipv4', self::interfaces()), 'field'));
	}

	/** Its group stays, with its other entries. */
	#[DataProvider('unusableFeeds')]
	public function testAFeedThatCoreCannotUseIsLeftOutWithWhatRefersToIt(array $cells): void
	{
		$feed = self::feed(self::A, 'A', $cells);
		self::store('ipv4', [self::feed(self::C, 'Other'), $feed], [self::group('G', [self::ref(self::A), self::ref(self::B), self::ref(self::C)])]);
		$read = self::read('ipv4');
		$this->assertSame([0], array_keys($read['feeds']));
		$this->assertSame([2 => self::C], array_map(static fn(array $e): string => $e['ref'], $read['groups'][0]['entries']));
	}

	/** The user can prepare a feed, or leave its key out: Core needs the address of one that is on. */
	#[TestWith(['ipv4', ''])]
	#[TestWith(['ipv4', 'https://a.example/?k=_API_KEY_'])]
	#[TestWith(['dnsbl', ''])]
	#[TestWith(['dnsbl', 'https://a.example/?k=_API_KEY_'])]
	public function testAFeedThatIsOnNowhereNeedsNoAddress(string $gtype, string $url): void
	{
		$off = self::ref(self::A, ['state' => 'Disabled']);
		$groups = static fn(array ...$items): array => array_map(static fn(array $i, int $n): array => self::group("G{$n}", $i, $gtype === 'dnsbl' ? ['action' => 'unbound'] : []), $items, array_keys($items));
		$feed = self::feed(self::A, 'A', ['url' => $url]);
		foreach (['in no group' => [], 'off in each' => $groups([$off], [$off])] as $case => $stored) {
			self::store($gtype, [$feed], $stored);
			$read = self::read($gtype);
			$this->assertSame([$url], array_column($read['feeds'], 'url'), $case);
			$this->assertSame(count($stored), count(array_merge([], ...array_column($read['groups'], 'entries'))), $case);
			$this->assertNull($this->save($gtype, self::wire($read)), $case);
		}
		self::store($gtype, [$feed], $groups([$off], [self::ref(self::A)]));
		$this->assertSame([], self::read($gtype)['feeds'], 'on in one of them');
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function unusableEntries(): array
	{
		$country = ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'NL'];
		return [
			'the same feed again'         => [self::ref(self::A)],
			'the same country again'      => [['name' => 'Other'] + $country],
			'a country without a code'    => [['code' => ''] + $country],
			'a country without a name'    => [['code' => 'DE', 'name' => ''] + $country],
			'the name of a feed of it'    => [['code' => 'DE', 'name' => 'A'] + $country],
			'no AS number'                => [['kind' => 'asn', 'state' => 'Enabled', 'asn' => 'AS0', 'name' => 'N']],
			'a category in an IP group'   => [['kind' => 'category', 'state' => 'Enabled', 'provider' => 'ut1', 'category' => 'adult']],
			'an unknown kind'             => [['kind' => 'list', 'state' => 'Enabled']],
			'no entry'                    => [''],
		];
	}

	#[DataProvider('unusableEntries')]
	public function testAnEntryThatCoreCannotUseIsLeftOut(mixed $entry): void
	{
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('G', [self::ref(self::A), ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'NL'], $entry])]);
		$this->assertSame([self::A, 'NL'], array_column(self::read('ipv4')['groups'][0]['entries'], 'ref'));
	}

	/** Core cleans a name (issue #3977), and leaves a stored one alone that is reserved now (issue #4593). */
	#[TestWith(['A B'])]
	#[TestWith(['Europe'])]
	public function testAGroupNameThatIsNoneTodayIsGivenAsStored(string $name): void
	{
		self::store('ipv4', [], [self::group('First', []), self::group($name, [])]);
		$this->assertSame(['First', $name], array_column(self::read('ipv4')['groups'], 'name'));
	}

	#[TestWith([''])]
	#[TestWith(['First'])]
	#[TestWith(['A234567890123456789012345'])]
	public function testAGroupThatCoreCannotUseIsLeftOut(string $name): void
	{
		self::store('ipv4', [], [self::group('First', []), self::group($name, [])]);
		$this->assertSame([0], array_keys(self::read('ipv4')['groups']));
	}

	public function testNothingStored(): void
	{
		$this->assertSame(['feeds' => [], 'groups' => []], self::read('ipv6'));
	}

	// --- save ---

	public function testASaveWithoutAChangeWritesNothing(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A', ['cron' => 'often', 'format' => 'AUTO'])], [self::group('G', [self::ref(self::A), self::ref(self::B)], ['action' => 'gone'])]);
		$this->assertNull($this->save('ipv4', self::wire(self::read('ipv4'))));
	}

	/** Only the cells of what changed are written, and those Core does not know stay. */
	public function testAChangedFeed(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A', ['cron' => 'often', 'other' => 'x'])], []);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['feeds'][0] = ['name' => 'New', 'state' => 'hold', 'url' => 'https://b.example/', 'credentials' => 'me:pw', 'ownTime' => TRUE, 'hour' => 5, 'preScript' => 'ip_pre_a.star',
			'bindAddress' => '192.0.2.1', 'bindAddressV6' => '2001:db8::1'] + $wanted['feeds'][0];
		$this->save('ipv4', $wanted);
		$this->assertEquals([self::feed(self::A, 'New', ['cron' => 'often', 'other' => 'x', 'state' => 'Hold', 'url' => 'https://me:pw@b.example/', 'schedule_override' => 'on', 'schedule_hour' => '5',
			'script_pre' => 'ip_pre_a.star', 'srcint' => 'em0'])], config_get_path('installedpackages/pfblockerngfeedsv4/config'));
	}

	public function testAValueSetBackToNoneLeavesNoCell(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A', ['script_pre' => 'ip_pre_a.star', 'srcint' => 'em0', 'catalog_feed' => self::B])], []);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['feeds'][0] = ['preScript' => '', 'bindAddress' => '', 'bindAddressV6' => '', 'catalogFeed' => ''] + $wanted['feeds'][0];
		$this->save('ipv4', $wanted);
		$this->assertEquals([self::feed(self::A, 'A')], config_get_path('installedpackages/pfblockerngfeedsv4/config'));
	}

	public function testNewFeedsAndANewGroup(): void
	{
		self::store('dnsbl', [self::feed(self::A, 'A')], []);
		$wanted = self::wire(self::read('dnsbl'));
		$new = ['id' => self::B, 'name' => 'B', 'url' => 'https://b.example/', 'updateFrequency' => '04hours'] + $wanted['feeds'][0];
		$typed = ['id' => self::C, 'name' => 'Mine', 'typed' => TRUE, 'text' => 'site.example', 'url' => '', 'updateFrequency' => 'Never'] + $wanted['feeds'][0];
		array_push($wanted['feeds'], $new, $typed);
		$wanted['groups'][] = ['name' => 'G', 'action' => 'unbound', 'entries' => [['kind' => 'feed', 'ref' => self::C, 'enabled' => TRUE, 'action' => 'permit'],
			['kind' => 'category', 'ref' => 'ut1/adult', 'enabled' => FALSE, 'action' => 'deny']]];
		$this->save('dnsbl', $wanted);
		$this->assertEquals([self::feed(self::A, 'A'), self::feed(self::B, 'B', ['cron' => '04hours']),
			['id' => self::C, 'name' => 'Mine', 'text' => base64_encode('site.example'), 'state' => 'Enabled', 'cron' => 'Never']], config_get_path('installedpackages/pfblockerngfeedsdnsbl/config'));
		// Issue #6583: a new group follows the global settings for blocked names, as one of the group editor does
		$this->assertEquals([['aliasname' => 'G', 'action' => 'unbound', 'block_response' => 'default', 'block_log' => 'default', 'item' => [['kind' => 'feed', 'feed' => self::C, 'state' => 'Enabled', 'action' => 'Permit'],
			['kind' => 'category', 'provider' => 'ut1', 'category' => 'adult', 'state' => 'Disabled', 'action' => 'Deny']]]], config_get_path('installedpackages/pfblockernggroupsdnsbl/config'));
	}

	/** How a blocked name is answered (issue #6583) is a setting of DNSBL groups alone. */
	public function testANewIpGroupHasNoAnswerForBlockedNames(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A')], []);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['groups'][] = ['name' => 'G', 'action' => 'Deny_Both', 'entries' => [], 'cidrLimit' => 24, 'listClass' => 'deny'];
		$this->save('ipv4', $wanted);
		$group = config_get_path('installedpackages/pfblockernggroupsv4/config')[0];
		$this->assertSame(['G', FALSE, FALSE], [$group['aliasname'], isset($group['block_response']), isset($group['block_log'])]);
	}

	/** Core's order is taken, and what it was not told of keeps its place. */
	public function testAReorderedAndShortenedGroup(): void
	{
		$gone = self::ref(self::D);
		self::store('ipv4', [self::feed(self::A, 'A'), self::feed(self::B, 'B'), self::feed(self::C, 'C')], [self::group('G', [self::ref(self::A), $gone, self::ref(self::B), self::ref(self::C)])]);
		$wanted = self::wire(self::read('ipv4'));
		$entries = $wanted['groups'][0]['entries'];
		$wanted['groups'][0]['entries'] = [$entries[2], $entries[0]];
		$wanted['groups'][0]['cidrLimit'] = 24;
		$this->save('ipv4', $wanted);
		$group = config_get_path('installedpackages/pfblockernggroupsv4/config')[0];
		$this->assertEquals([self::ref(self::C), $gone, self::ref(self::A)], $group['item']);
		$this->assertSame(['24', 'enabled'], [$group['suppression_cidr'], $group['aliaslog']]);
	}

	public function testADroppedFeedAndADroppedGroupGo(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A'), self::feed(self::B, '')], [self::group('G', []), self::group('', [])]);
		$this->save('ipv4', ['feeds' => [], 'groups' => []]);
		$this->assertSame([self::B], array_column(config_get_path('installedpackages/pfblockerngfeedsv4/config'), 'id'));
		$this->assertSame([''], array_column(config_get_path('installedpackages/pfblockernggroupsv4/config'), 'aliasname'));
	}

	/** The second feed with an ID or a name never reaches Core; the first one's ID and name are still its own. */
	#[TestWith([['id' => self::A, 'name' => 'Other']])]
	#[TestWith([['id' => self::B, 'name' => 'A']])]
	public function testASaveWhileAFeedIsStoredTwice(array $second): void
	{
		self::store('ipv4', [self::feed(self::A, 'A'), $second + self::feed(self::B, 'B')], [self::group('G', [self::ref(self::A)])]);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['groups'][0]['cidrLimit'] = 24;
		$this->save('ipv4', $wanted);
		$this->assertSame($second, array_intersect_key(config_get_path('installedpackages/pfblockerngfeedsv4/config/1'), $second), 'the second one stays');
	}

	/** Issue #6548: a write that changes a group's action to an inbound permit gets the check of the pages, on the stored advanced settings. */
	public function testAChangeToAnInboundPermitThatThePagesRefuseIsAFaultOfTheAction(): void
	{
		$GLOBALS['config']['aliases']['alias'] = [['name' => 'Ports', 'type' => 'port']];
		$closed = ['autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports'];
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('Open', [self::ref(self::A)]), self::group('Closed', [self::ref(self::A)], $closed),
			self::group('Stored', [self::ref(self::A)], ['action' => 'Permit_Both'])]);
		$wanted = self::wire(self::read('ipv4'));
		$with = static fn(int $at, array $change): array => ['groups' => array_replace($wanted['groups'], [$at => $change + $wanted['groups'][$at]])] + $wanted;
		$faults = static fn(array $w, array $renamed = []): array => pfb_core_shared_feeds_permit_faults('feeds/ipv4', $w, self::interfaces(), $renamed);
		$fields = static fn(array $w): array => array_values(array_unique(array_column($faults($w), 'field')));

		$this->assertSame([], $fields($with(2, ['cidrLimit' => 24])), 'a stored permit that is not changed stays, also when the write changes another field');
		foreach (['Permit_Inbound', 'Permit_Both'] as $action) {
			$this->assertSame(['feeds/ipv4.groups[0].action'], $fields($with(0, ['action' => $action])), $action);
		}
		$this->assertContains(['field' => 'feeds/ipv4.groups[0].action', 'message' => pfb_text('group.error.permit_protocol')], $faults($with(0, ['action' => 'Permit_Inbound'])));
		$this->assertSame([], $fields($with(1, ['action' => 'Permit_Inbound'])), 'a protocol and a port in use');
		$this->assertSame([], $fields($with(0, ['action' => 'Permit_Outbound'])), 'no inbound rule');
		$this->assertSame(['feeds/ipv4.groups[3].action'], $fields(['groups' => [...$wanted['groups'], ['name' => 'New', 'action' => 'Permit_Inbound'] + $wanted['groups'][0]]] + $wanted), 'a new group has no advanced settings');
	}

	/** The stored group of a write is the one that the merge gives it: the first of two with one name, and the one that Core cleaned the name of. */
	public function testThePermitCheckReadsTheStoredGroupThatTheMergeChanges(): void
	{
		$closed = ['autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports'];
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('AB', [self::ref(self::A)]), self::group('AB', [self::ref(self::A)], $closed),
			self::group('C D', [self::ref(self::A)], ['action' => 'Permit_Both'])]);
		$wanted = self::wire(self::read('ipv4'));
		$this->assertSame(['AB', 'C D'], array_column($wanted['groups'], 'name'), 'before-state: Core reads the first of the two');
		$renamed = ['C D' => 'CD'];
		$cleaned = ['groups' => [$wanted['groups'][0], ['name' => 'CD', 'cidrLimit' => 24] + $wanted['groups'][1]]] + $wanted;

		$this->assertSame([], pfb_core_shared_feeds_permit_faults('feeds/ipv4', $cleaned, self::interfaces(), $renamed), 'the stored permit of a group that Core cleaned the name of stays');
		$open = ['groups' => [['action' => 'Permit_Both'] + $wanted['groups'][0], $wanted['groups'][1]]] + $wanted;
		$this->assertSame(['feeds/ipv4.groups[0].action'], array_values(array_unique(array_column(pfb_core_shared_feeds_permit_faults('feeds/ipv4', $open, self::interfaces()), 'field'))),
			'the first group has no advanced settings');
	}

	/** The write gets every check that the summary makes of a change of action (issue #6549): Invert Source, and an alias that pfSense no longer has. */
	public function testAChangeOfActionThatTheEditorOfTheGroupRefusesIsAFault(): void
	{
		$GLOBALS['config']['aliases']['alias'] = [['name' => 'Ports', 'type' => 'port']];
		$closed = ['action' => 'Alias_Native', 'autoproto_in' => 'tcp', 'autoports_in' => 'on', 'aliasports_in' => 'Ports'];
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('Invert', [self::ref(self::A)], ['autoaddrnot_in' => 'on'] + $closed),
			self::group('Gone', [self::ref(self::A)], ['aliasports_in' => 'Missing'] + $closed), self::group('Fine', [self::ref(self::A)], $closed)]);
		$wanted = self::wire(self::read('ipv4'));
		$messages = static fn(int $at, string $action): array => array_column(pfb_core_shared_feeds_permit_faults('feeds/ipv4',
			['groups' => array_replace($wanted['groups'], [$at => ['action' => $action] + $wanted['groups'][$at]])] + $wanted, self::interfaces()), 'message');

		$this->assertSame([pfb_text('group.error.invert.in')], $messages(0, 'Permit_Inbound'));
		$this->assertSame([pfb_text('rules.alias.error.missing', ['field' => pfb_text('rules.alias.port_in')])], $messages(1, 'Deny_Both'));
		$this->assertSame([], $messages(2, 'Permit_Inbound'));
		$this->assertSame([], $messages(0, 'Disabled'), 'a group can always be turned off');
	}

	public function testADnsblGroupGetsNoPermitCheck(): void
	{
		self::store('dnsbl', [self::feed(self::A, 'A')], [self::group('G', [self::ref(self::A)], ['action' => 'Disabled'])]);
		$wanted = self::wire(self::read('dnsbl'));
		$wanted['groups'][0]['action'] = 'unbound';

		$this->assertSame([], pfb_core_shared_feeds_permit_faults('feeds/dnsbl', $wanted, self::interfaces()), 'a changed action');
	}

	/** Core names each group whose name it cleaned, with '' for one it left out: that one stays as it is, and so do its cells. */
	public function testGroupsThatCoreCleaned(): void
	{
		self::store('ipv4', [self::feed(self::A, 'A')], [self::group('A B', [self::ref(self::A)], ['description' => 'kept']), self::group('!!', [], ['description' => 'left']), self::group('-5', [])]);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['groups'] = [['name' => 'AB'] + $wanted['groups'][0], ['name' => '5'] + $wanted['groups'][2]];
		$this->assertSame([], pfb_core_shared_feeds_faults($wanted, 'feeds/ipv4', self::interfaces()));
		$merged = pfb_core_shared_feeds_merge('feeds/ipv4', $wanted, self::interfaces(), json_decode('{"A B": "AB", "!!": "", "-5": "5"}', TRUE));
		$this->assertSame([['AB', 'kept'], ['!!', 'left'], ['5', NULL]],
			array_map(static fn(array $g): array => [$g['aliasname'], $g['description'] ?? NULL], $merged['installedpackages/pfblockernggroupsv4/config']));
	}

	/** Core cannot store a feed's list class, so a value of its own is not taken for a change. */
	public function testTheListClassIsNeverStored(): void
	{
		self::store('ipv4', [], [self::group('G', [])]);
		$wanted = self::wire(self::read('ipv4'));
		$wanted['groups'][0]['listClass'] = 'native';
		$this->assertNull(pfb_core_shared_feeds_merge('feeds/ipv4', $wanted, self::interfaces()));
	}

	/** @return array<string, array{0: string, 1: Closure(array): array}> the field that is refused, and the change that has it */
	public static function refusals(): array
	{
		$feed = static fn(array $cells): Closure => static function (array $w) use ($cells): array {
			$w['feeds'][0] = $cells + $w['feeds'][0];
			return $w;
		};
		$entry = static fn(array $cells): Closure => static function (array $w) use ($cells): array {
			$w['groups'][0]['entries'][0] = $cells + $w['groups'][0]['entries'][0];
			return $w;
		};
		return [
			'no such field'                  => ['feeds[0].header', $feed(['header' => 'A'])],
			'an ID that is none'             => ['feeds[0].id', $feed(['id' => 'a'])],
			'a name that is no word'         => ['feeds[0].name', $feed(['name' => 'A B'])],
			'a state of a group\'s entry'    => ['feeds[0].state', $feed(['state' => 'disabled'])],
			'a format that is gone'          => ['feeds[0].format', $feed(['format' => 'whois'])],
			'an address no interface has'    => ['feeds[0].bindAddress', $feed(['bindAddress' => '198.51.100.1'])],
			'no address for a feed without an interface' => ['feeds[0].bindAddress', $feed(['bindAddress' => '0.0.0.0', 'bindAddressV6' => ''])],
			'an address with a key to fill in' => ['feeds[0].url', $feed(['url' => 'https://a.example/_API_KEY_'])],
			'turned on without an address'   => ['feeds[1].url', static function (array $w): array {
				$w['groups'][0]['entries'][1]['enabled'] = TRUE;
				return $w;
			}],
			'an address that is stored otherwise' => ['feeds[0].url', $feed(['url' => 'https://me@a.example/'])],
			'a text of a download'           => ['feeds[0].text', $feed(['text' => 'x'])],
			'a typed feed with an address'   => ['feeds[0].url', $feed(['typed' => TRUE])],
			'a time that is no quarter hour' => ['feeds[0].minute', $feed(['minute' => 7])],
			'a stored feed that Core does not have, by its ID' => ['feeds[0].id', $feed(['id' => self::B])],
			'the same, by its name'          => ['feeds[0].name', $feed(['name' => 'Hidden'])],
			'a group name that is no word'   => ['groups[0].name', static function (array $w): array {
				$w['groups'][0]['name'] = 'A B';
				return $w;
			}],
			'an entry of a feed that is not there' => ['groups[0].entries[0].ref', $entry(['ref' => self::C])],
			'an entry of another kind'       => ['groups[0].entries[0].ref', $entry(['kind' => 'country'])],
			'a name of a feed\'s entry'      => ['groups[0].entries[0].name', $entry(['name' => 'N'])],
			'the feeds as an object'         => ['feeds', static fn(array $w): array => ['feeds' => ['x' => 1]] + $w],
		];
	}

	#[DataProvider('refusals')]
	public function testASaveThatIsRefused(string $field, Closure $change): void
	{
		self::store('ipv4', [self::feed(self::A, 'A'), self::feed(self::D, 'Draft', ['url' => '']), self::feed(self::B, 'Hidden', ['url' => "https://b.example/\x01"])],
			[self::group('G', [self::ref(self::A), self::ref(self::D, ['state' => 'Disabled'])])]);
		$wanted = self::wire(self::read('ipv4'));
		$this->assertSame([], pfb_core_shared_feeds_faults($wanted, 'feeds/ipv4', self::interfaces()));
		$this->assertContains("feeds/ipv4.{$field}", array_column(pfb_core_shared_feeds_faults($change($wanted), 'feeds/ipv4', self::interfaces()), 'field'));
	}
}
