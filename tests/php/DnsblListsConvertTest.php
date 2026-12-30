<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issues #6162 and #6168 -- the DNSBL Whitelist, the TLD Blacklist, the Regex List and the no-AAAA List of an earlier version as Custom Sources,
 * each in a group of its own: at an upgrade, after a restored backup and in a sync from such a version.
 */
#[CoversFunction('pfb_user_list_convert')]
#[CoversFunction('pfb_feeds_convert')]
#[CoversFunction('pfb_feeds_convert_stored')]
#[CoversFunction('pfb_sync_incoming_now')]
#[CoversFunction('pfb_sync_lists_local')]
final class DnsblListsConvertTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const FEEDS = 'installedpackages/pfblockerngfeedsdnsbl/config';
	private const GROUPS = 'installedpackages/pfblockernggroupsdnsbl/config';
	private const WHITE = 'User_DNSBL_Whitelist';
	private const TLDS = 'User_TLD_Blacklist';
	private const REGEX = 'User_Regex_Blacklist';
	private const V4 = 'User_No_AAAA';
	private const TEXTS = [
		self::WHITE => "# shops\r\n.shop.example # all of it\r\n\r\ncdn.example\r\n",
		self::TLDS  => "xyz # spam\r\nco.uk\r\nlan\r\n",
		self::REGEX => "# ads\r\n^zz\\. # Last letters\r\n^ads[0-9]+\\.\r\n",
		self::V4    => "# no IPv6 there\r\nvideo.example # the player\r\n.tv.example\r\n",
	];
	private const ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const POLICY = ['installedpackages/pfblockerngsync/config/0/syncscope' => 'policy'];
	private const POLICY_NOW = ['installedpackages/pfblockerngsync/config/0/syncscope' => PFB_SYNC_POLICY];
	private const LEGACY = ['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto'];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config']));
		$this->dir = sys_get_temp_dir() . '/pfb_dnsbl_lists_convert_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = $GLOBALS['pfb_test_file_notices'] = [];
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		foreach ($this->prior as $name => $value) {
			$GLOBALS[$name] = $value;
		}
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_file_notices']);
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	/** The DNSBL settings of release 4.0 with the four lists, $texts by their new name. */
	private static function dnsbl(array $texts = self::TEXTS, array $more = []): array
	{
		$b64 = static fn(string $list): string => base64_encode($texts[$list] ?? '');
		return $more + ['pfb_dnsbl' => 'on', 'whitelist' => $b64(self::WHITE), 'tld_wildcard' => 'on', 'tld_wildcard_blacklist' => $b64(self::TLDS),
			'pfb_regex' => 'on', 'pfb_regex_list' => $b64(self::REGEX), 'pfb_regex_cap' => 'on',
			'pfb_noaaaa' => 'on', 'pfb_noaaaa_list' => $b64(self::V4)];
	}

	private static function typed(string $name, string $id = self::ID, string $text = 'mine.example', array $more = []): array
	{
		return ['id' => $id, 'name' => $name, 'text' => base64_encode($text)] + $more + ['state' => 'Enabled', 'cron' => 'Weekly'];
	}

	private static function group(string $name, string $id = self::ID, string $action = 'Deny'): array
	{
		return ['aliasname' => $name, 'action' => 'unbound', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id, 'action' => $action]]];
	}

	/** @return array<string, list<string>> each group: its source, the text of that, what it is a list of, the action and the state of the entry */
	private static function stored(): array
	{
		$feeds = array_column(config_get_path(self::FEEDS, []), NULL, 'id');
		$found = [];
		foreach (config_get_path(self::GROUPS, []) as $group) {
			foreach ($group['item'] as $entry) {
				$feed = $feeds[$entry['feed']];
				$found[$group['aliasname']][] = [$feed['name'], str_replace("\r", '', base64_decode($feed['text'])), $feed['content'] ?? '', $entry['action'], $entry['state']];
			}
		}
		return array_map(static fn(array $entries): array => count($entries) === 1 ? $entries[0] : $entries, $found);
	}

	/** What stored() has for the four converted lists. */
	private static function converted(array $texts = self::TEXTS, array $states = []): array
	{
		$made = [];
		foreach ([self::WHITE => ['', 'Permit'], self::TLDS => ['tlds', 'Deny'], self::REGEX => ['regex', 'Deny'], self::V4 => ['', 'NoAAAA']] as $name => [$content, $action]) {
			if (isset($texts[$name])) {
				$made[$name] = [$name, str_replace("\r", '', $texts[$name]), $content, $action, $states[$name] ?? 'Enabled'];
			}
		}
		return $made;
	}

	public function testEachListBecomesACustomSourceInAGroupOfItsOwn(): void
	{
		config_set_path(self::DNSBL, self::dnsbl());
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(self::converted(), self::stored(), 'with its comments, in its order');
		$this->assertSame(['pfb_dnsbl' => 'on', 'tld_wildcard' => 'on', 'pfb_regex_cap' => 'on'], config_get_path(self::DNSBL));
		foreach (config_get_path(self::GROUPS) as $group) {
			$this->assertSame(['unbound', 'default'], [$group['action'], $group['logging']], 'on, with Global Logging/Blocking Mode');
		}
		$notice = implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice'));
		$this->assertStringContainsString(implode(', ', [self::WHITE, self::TLDS, self::REGEX, self::V4]) . '.', $notice, 'the user is told where the lists are');
		$core = pfb_core_shared_feeds('feeds/dnsbl', static fn(): array => []);
		$this->assertSame([], pfb_core_shared_feeds_faults(['feeds' => array_values($core['feeds']), 'groups' => array_values($core['groups'])], 'feeds/dnsbl',
			static fn(): array => []), 'Core takes them');

		$stored = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$stored, 1], [$GLOBALS['config'], count($GLOBALS['pfb_test_write_config_calls'])], 'a second run changes nothing');
	}

	#[TestWith([''])]
	#[TestWith(["\r\n \r\n"])]
	public function testOfAnEmptyListOnlyTheSettingsGo(string $text): void
	{
		config_set_path(self::DNSBL, self::dnsbl(array_fill_keys(array_keys(self::TEXTS), $text)));
		foreach (['first', 'second'] as $run) {
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame(['pfblockerngdnsblsettings' => ['config' => [['pfb_dnsbl' => 'on', 'tld_wildcard' => 'on', 'pfb_regex_cap' => 'on']]]], $GLOBALS['config']['installedpackages'], $run);
			$this->assertSame([1, []], [count($GLOBALS['pfb_test_write_config_calls']), $GLOBALS['pfb_test_file_notices']], $run);
		}
	}

	/** Of a list under its old and its new name, the new one is converted, and the old one goes. */
	public function testTheNewerKeyOfAListIsConverted(): void
	{
		$old = self::of32();
		$now = self::dnsbl([self::WHITE => 'new.example', self::TLDS => 'new']);
		config_set_path(self::DNSBL, array_diff_key($old, ['pfb_tld' => 0]) + $now);
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(['new.example', 'new'], [self::stored()[self::WHITE][1], self::stored()[self::TLDS][1]]);
		$this->assertSame([], array_intersect_key(config_get_path(self::DNSBL), array_flip(['suppression', 'whitelist', 'tldblacklist', 'tld_wildcard_blacklist', 'pfb_regex_list', 'pfb_regex', 'pfb_noaaaa', 'pfb_noaaaa_list'])));
	}

	/** A list that is made again goes to the group of the one before, and works there: the state of its entry is all that its switch decides. */
	#[TestWith(['on', 'Enabled'])]
	#[TestWith(['', 'Disabled'])]
	public function testAGroupThatIsOffIsOnAgainWithTheListThatReplacesIts(string $switch, string $state): void
	{
		config_set_path(self::DNSBL, self::dnsbl());
		$this->assertTrue(pfb_feeds_convert_stored());
		foreach ([0, 1, 2, 3] as $n) {
			config_set_path(self::GROUPS . "/{$n}/action", 'Disabled');
		}
		$texts = [self::WHITE => 'new.example', self::TLDS => 'top', self::REGEX => '^new', self::V4 => 'new.example'];
		config_set_path(self::DNSBL, self::dnsbl($texts, ['pfb_regex' => $switch, 'pfb_noaaaa' => $switch]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(self::converted($texts, [self::REGEX => $state, self::V4 => $state]), self::stored());
		$this->assertSame(['unbound'], array_values(array_unique(array_column(config_get_path(self::GROUPS), 'action'))));
	}

	/** No switch was on without its key. */
	#[TestWith([['tld_wildcard' => '', 'pfb_regex' => '', 'pfb_noaaaa' => '']])]
	#[TestWith([[]])]
	public function testAListOfASwitchThatIsOffIsOff(array $switches): void
	{
		config_set_path(self::DNSBL, $switches + array_diff_key(self::dnsbl(), ['tld_wildcard' => '', 'pfb_regex' => '', 'pfb_noaaaa' => '']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(self::converted(self::TEXTS, [self::TLDS => 'Disabled', self::REGEX => 'Disabled', self::V4 => 'Disabled']), self::stored());
		$this->assertStringContainsString(self::WHITE . ', ' . self::TLDS . ' (off), ' . self::REGEX . ' (off), ' . self::V4 . ' (off).', $GLOBALS['pfb_test_file_notices'][0]['notice']);
	}

	/** 3.2 has other names for the keys, and groups of rows. */
	public function testTheListsOfAVersionWhoseGroupsHaveRows(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', self::former(self::WHITE));
		config_set_path(self::DNSBL, self::of32());
		$this->assertTrue(pfb_feeds_convert_stored());
		$lists = self::converted();
		$this->assertSame([self::WHITE, self::WHITE . '_2', self::TLDS, self::REGEX, self::V4], array_keys(self::stored()));
		$this->assertSame([self::WHITE . '_2', ...array_slice($lists[self::WHITE], 1)], self::stored()[self::WHITE . '_2']);
		$this->assertSame(array_slice($lists, 1), array_slice(self::stored(), 2));
		$this->assertSame([], array_intersect_key(config_get_path(self::DNSBL), self::of32() + self::dnsbl(), array_flip(['suppression', 'whitelist', 'tldblacklist', 'tld_wildcard_blacklist', 'pfb_regex_list'])));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}

	private static function of32(): array
	{
		$now = self::dnsbl();
		return ['pfb_dnsbl' => 'on', 'suppression' => $now['whitelist'], 'pfb_tld' => 'on', 'tldblacklist' => $now['tld_wildcard_blacklist'], 'pfb_regex' => 'on', 'pfb_regex_list' => $now['pfb_regex_list'],
			'pfb_noaaaa' => 'on', 'pfb_noaaaa_list' => $now['pfb_noaaaa_list']];
	}

	private static function former(string $name = 'G'): array
	{
		return [['aliasname' => $name, 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'default', 'custom' => base64_encode('typed.example')]];
	}

	/** @return array<string, array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: string}> */
	public static function taken(): array
	{
		$name = self::WHITE;
		$b = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
		return [
			'the group'                 => [[self::typed('Other')], [self::group($name)], "{$name}_2"],
			'the feed'                  => [[self::typed($name)], [self::group('Other')], "{$name}_2"],
			'a group that denies with a source of that name' => [[self::typed($name)], [self::group($name)], "{$name}_2"],
			'a source of that name with TLDs' => [[self::typed($name, self::ID, 'xyz', ['content' => 'tlds'])], [self::group($name, self::ID, 'Permit')], "{$name}_2"],
			'both, and the first number' => [[self::typed($name), self::typed("{$name}_2", $b)], [self::group($name)], "{$name}_3"],
		];
	}

	#[DataProvider('taken')]
	public function testANameThatIsTakenStaysWithItsOwner(array $feeds, array $groups, string $name): void
	{
		config_set_path(self::FEEDS, $feeds);
		config_set_path(self::GROUPS, $groups);
		config_set_path(self::DNSBL, self::dnsbl([self::WHITE => 'cdn.example']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$name, 'cdn.example', '', 'Permit', 'Enabled'], self::stored()[$name] ?? self::stored());
		$this->assertSame([$feeds, $groups], [array_slice(config_get_path(self::FEEDS), 0, count($feeds)), array_slice(config_get_path(self::GROUPS), 0, 1)]);
	}

	/**
	 * A line is on in the source when the list used it, and a comment when it did not.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}> the list, the line, the line of the source
	 */
	public static function lines(): array
	{
		$same = static fn(string $list, string $line): array => [$list, $line, $line];
		$off = static fn(string $list, string $line): array => [$list, $line, "# {$line}"];
		return [
			'a domain'                              => $same(self::WHITE, 'cdn.example'),
			'a domain with its subdomains'          => $same(self::WHITE, '.cdn.example'),
			'a comment behind it'                   => $same(self::WHITE, "cdn.example\t# x"),
			'a comment without a blank before it'   => [self::WHITE, 'cdn.example#x # y', 'cdn.example #x # y'],
			'a no-break space before a comment'     => [self::WHITE, "cdn.example\u{A0}# x", 'cdn.example # x'],
			'other blanks around a domain'          => [self::WHITE, "\u{2003}cdn.example\u{3000}\u{A0}#x", ' cdn.example  #x'],
			'a no-break space only before a domain' => [self::WHITE, "\u{A0}cdn.example#x", 'cdn.example #x'],
			'a space only before a domain'          => [self::WHITE, ' cdn.example#x', 'cdn.example #x'],
			'capitals'                              => $same(self::WHITE, 'WWW.CDN.Example'),
			'a public suffix with its subdomains'   => $same(self::WHITE, '.co.uk'),
			'a whole TLD'                           => $same(self::WHITE, '.lan'),
			'a dot at the end'                      => $same(self::WHITE, 'cdn.example.'),
			'letters that are not ASCII'            => $same(self::WHITE, '.münchen.example # x'),
			'a byte order mark'                     => [self::WHITE, "\u{FEFF}cdn.example", 'cdn.example'],
			'a TLD alone'                           => $off(self::WHITE, 'lan'),
			'a TLD with a dot at its end'           => $off(self::WHITE, 'com.'),
			'an address'                            => $off(self::WHITE, '192.0.2.1'),
			'an address with a dot'                 => $off(self::WHITE, '.192.0.2.1'),
			'a number at the end'                   => $off(self::WHITE, 'cdn.123'),
			'an Adblock rule'                       => $off(self::WHITE, '||cdn.example^ # x'),
			'an Adblock exception'                  => $off(self::WHITE, '@@||cdn.example^'),
			'an Adblock header'                     => $off(self::WHITE, '[Adblock Plus 2.0]'),
			'a regular expression'                  => $off(self::WHITE, '/cdn/'),
			'two domains'                           => $off(self::WHITE, 'a.example b.example'),
			'a hosts line'                          => $off(self::WHITE, '0.0.0.0 cdn.example'),
			'an address of a page'                  => $off(self::WHITE, 'http://cdn.example/'),
			'a dot'                                 => $off(self::WHITE, '.'),
			'two dots'                              => $off(self::WHITE, '..'),
			'two dots before a domain'              => $off(self::WHITE, '..cdn.example'),
			'two dots behind a domain'              => $off(self::WHITE, 'cdn.example..'),
			'a domain without IPv6'                 => $same(self::V4, 'cdn.example'),
			'one with its subdomains'               => $same(self::V4, '.cdn.example # x'),
			'one with a comment without a blank'    => [self::V4, 'cdn.example#x', 'cdn.example #x'],
			'one that is not ASCII'                 => $same(self::V4, 'münchen.example'),
			'a whole TLD without IPv6'              => $same(self::V4, '.lan'),
			'a rule for no IPv6'                    => $off(self::V4, '||cdn.example^'),
			'an address without IPv6'               => $off(self::V4, '192.0.2.1'),
			'a TLD of the TLD Blacklist'            => $same(self::TLDS, 'xyz'),
			'a TLD with a dot and a comment'        => $same(self::TLDS, '.xyz#x'),
			'a TLD that is on no list'              => $same(self::TLDS, 'lan'),
			'more than one label'                   => $same(self::TLDS, 'a.co.uk'),
			'a TLD in capitals'                     => $same(self::TLDS, 'XYZ'),
			'a TLD that is not ASCII'               => $same(self::TLDS, 'рф'),
			'an underscore'                         => $same(self::TLDS, 'my_lan'),
			'a TLD with a no-break space behind it' => $same(self::TLDS, "xyz\u{A0}# x"),
			'two dots before a TLD'                 => $same(self::TLDS, '..xyz'),
			'a dot for a TLD'                       => $off(self::TLDS, '.'),
			'two dots for a TLD'                    => $off(self::TLDS, '..'),
			'a number'                              => $off(self::TLDS, '123'),
			'an asterisk'                           => $off(self::TLDS, '*.xyz'),
			'two TLDs'                              => $off(self::TLDS, 'xyz top'),
			'a pattern'                             => $same(self::REGEX, '^Ads\.'),
			'a pattern with a description'          => $same(self::REGEX, '^a#b\. # Ads # more'),
			'a pattern that RE2 refuses'            => $same(self::REGEX, '^(?=ads)'),
			'a pattern with a blank'                => $same(self::REGEX, '^ads tracker'),
			'a pattern with a tab'                  => $off(self::REGEX, "^ads\t# x"),
		];
	}

	#[DataProvider('lines')]
	public function testOnlyALineThatTheListUsedStaysOn(string $list, string $line, string $converted): void
	{
		config_set_path(self::DNSBL, self::dnsbl([$list => "# first\r\n{$line}\r\n"]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame("# first\n{$converted}", rtrim(self::stored()[$list][1]));
		$told = str_contains(implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice')), "comments: {$list}");
		$this->assertSame(str_starts_with($converted, '#'), $told, 'the user is told of a new comment');
	}

	/** A pattern without a description is named by its place among the patterns, where a second one of the same text did not count. */
	public function testASecondPatternOfTheSameTextIsAComment(): void
	{
		config_set_path(self::DNSBL, self::dnsbl([self::REGEX => "^a\\.\n^b\\. # b\n  ^a\\.\n^b\\.\n"]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame("^a\\.\n^b\\. # b\n#   ^a\\.\n^b\\.\n", self::stored()[self::REGEX][1]);
	}

	/** Of two lines for one domain, the last one said whether what is below it counts; in a source both would count. */
	public function testOnlyTheLastNoAaaaLineOfADomainStaysOn(): void
	{
		config_set_path(self::DNSBL, self::dnsbl([self::V4 => ".A.example\nb.example # b\na.example\n.b.example\n.c.example\n.c.example # c\n.d.example.\nd.example\n"]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame("# .A.example\n# b.example # b\na.example\n.b.example\n# .c.example\n.c.example # c\n.d.example.\nd.example\n", self::stored()[self::V4][1], 'with and without a dot behind it, both lines counted, and the wider one won');
	}

	/** A backup of before the upgrade, restored: the same names and the same IDs. */
	public function testARestoredBackupGivesTheSame(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', self::former());
		config_set_path('installedpackages/pfblockerng/config/0', ['pfb_schedule_hour' => '1', 'pfb_schedule_minute' => '15']);	// or each run draws one
		config_set_path(self::DNSBL, self::dnsbl());
		$backup = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$first = $GLOBALS['config'];
		$GLOBALS['config'] = $backup;
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame($first, $GLOBALS['config']);
	}

	// --- a sync ---

	private function receive(array $installed, array $gate): void
	{
		$payload = ['installedpackages' => $installed];
		array_set_path($payload, array_key_first($gate), reset($gate));
		foreach (array_diff_key(pfblockerng_plugin_xmlrpc_recv($payload), ['xmlrpc_recv_result' => TRUE]) as $path => $value) {
			config_set_path($path, $value);
		}
	}

	private static function settings(array $dnsbl): array
	{
		return ['pfblockerngdnsblsettings' => ['config' => [$dnsbl]]];
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, string>, 2: array<string, mixed>}> the groups of a sender, the word it sends them with, and its DNSBL settings */
	public static function senders(): array
	{
		$rows = ['pfblockerngdnsbl' => ['config' => self::former()]];
		$shared = ['pfblockerngfeedsdnsbl' => ['config' => [self::typed('Mine')]], 'pfblockernggroupsdnsbl' => ['config' => [self::group('G')]]];
		return [
			'groups of rows, by policy'  => [$rows, self::POLICY, self::dnsbl()],
			'groups of rows, by section' => [$rows, self::LEGACY, self::dnsbl()],
			'3.2'                        => [$rows, self::LEGACY, self::of32()],
			'shared feeds, by policy'    => [$shared, self::POLICY_NOW, self::dnsbl()],
			'shared feeds, by section'   => [$shared, self::LEGACY, self::dnsbl()],
			'no groups, by policy'       => [[], self::POLICY_NOW, self::dnsbl()],
			'no groups, by section'      => [[], self::LEGACY, self::dnsbl()],
		];
	}

	/** Sent again and again, it changes the configuration once, and a change of the sender's lists arrives in the same sources. */
	#[DataProvider('senders')]
	public function testTheListsOfAnEarlierSenderAreConverted(array $sections, array $gate, array $dnsbl): void
	{
		$sent = $sections + self::settings($dnsbl);
		$this->receive($sent, $gate);
		$this->assertSame(self::converted(), array_diff_key(self::stored(), ['G' => 0]));
		$this->assertSame([], array_filter(array_intersect_key(config_get_path(self::DNSBL), array_flip(['suppression', 'whitelist', 'tldblacklist', 'tld_wildcard_blacklist', 'pfb_regex_list']))));
		$stored = $GLOBALS['config'];
		$this->receive($sent, $gate);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');

		$ids = array_column(config_get_path(self::FEEDS), 'id', 'name');
		$texts = [self::WHITE => 'new.example', self::TLDS => 'top', self::REGEX => '^new', self::V4 => 'new.example'];
		$this->receive($sections + self::settings(self::dnsbl($texts, ['pfb_regex' => '', 'pfb_noaaaa' => ''])), $gate);
		$this->assertSame(self::converted($texts, [self::REGEX => 'Disabled', self::V4 => 'Disabled']), array_diff_key(self::stored(), ['G' => 0]));
		$this->assertEquals($ids, array_column(config_get_path(self::FEEDS), 'id', 'name'), 'each source keeps its ID');
	}

	/** This node was upgraded by itself first: the sender's lists go to the same sources. */
	#[DataProvider('senders')]
	public function testTheListsOfAnEarlierSenderMeetThoseThatThisNodeConverted(array $sections, array $gate, array $dnsbl): void
	{
		config_set_path(self::DNSBL, self::dnsbl([self::WHITE => 'old.example', self::TLDS => 'old', self::REGEX => '^old', self::V4 => 'old.example']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$ids = array_column(config_get_path(self::FEEDS), 'id', 'name');
		$this->receive($sections + self::settings($dnsbl), $gate);
		$this->assertSame(self::converted(), array_diff_key(self::stored(), ['G' => 0]));
		$this->assertEquals($ids, array_intersect_key(array_column(config_get_path(self::FEEDS), 'id', 'name'), $ids));
	}

	/** All settings mirror the sender: of its lists, those that it emptied go here too, and nothing else does. */
	#[TestWith([[]])]
	#[TestWith([['pfblockerngfeedsdnsbl' => '', 'pfblockernggroupsdnsbl' => '']])]
	#[TestWith([['pfblockerngfeedsdnsbl' => [], 'pfblockernggroupsdnsbl' => []]])]
	public function testAListThatTheSenderEmptiedGoes(array $sections): void
	{
		config_set_path(self::FEEDS, [self::typed('Mine')]);
		config_set_path(self::GROUPS, [self::group('G')]);
		$before = self::stored();
		$this->receive(self::settings(self::dnsbl()), self::LEGACY);
		$this->assertSame($before + self::converted(), self::stored());

		$one = array_diff_key(self::TEXTS, [self::TLDS => 0]);
		$this->receive(self::settings(self::dnsbl($one)), self::LEGACY);
		$this->assertSame($before + self::converted($one), self::stored(), 'one of the four');
		$empty = $sections + self::settings(self::dnsbl([]));
		$this->receive($empty, self::LEGACY);
		$this->assertSame($before, self::stored(), 'the other group stays');
		$this->assertSame(['Mine'], array_column(config_get_path(self::FEEDS), 'name'));
		$this->assertSame([], array_intersect_key(config_get_path(self::DNSBL), array_flip(['whitelist', 'tld_wildcard_blacklist', 'pfb_regex', 'pfb_regex_list', 'pfb_noaaaa', 'pfb_noaaaa_list'])), 'their settings');
		$stored = $GLOBALS['config'];
		$this->receive($empty, self::LEGACY);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');
	}

	/** A sender that was upgraded has no list to empty, also when a former one was empty there: the group here stays. */
	public function testAnEmptyFormerListOfASenderThatWasUpgradedTakesNothingAway(): void
	{
		config_set_path(self::DNSBL, self::dnsbl([]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$sent = self::settings(config_get_path(self::DNSBL)) + ['pfblockerngfeedsdnsbl' => '', 'pfblockernggroupsdnsbl' => ''];

		$GLOBALS['config'] = [];
		config_set_path(self::DNSBL, self::dnsbl());
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->receive($sent, self::LEGACY);
		$this->assertSame(self::converted(), self::stored());
	}

	/** A policy without groups says that the sender has none. */
	public function testTheGroupsThatTheSenderDeletedGoWithAPolicy(): void
	{
		$this->receive(self::senders()['shared feeds, by policy'][0] + self::settings(self::dnsbl()), self::POLICY_NOW);
		$this->receive(self::settings(self::dnsbl()), self::POLICY_NOW);
		$this->assertSame(self::converted(), self::stored());
	}

	/** A sender of this version has the lists among its groups, and no key for them. */
	public function testAGroupOfASenderOfThisVersionIsNoList(): void
	{
		$sent = ['pfblockerngfeedsdnsbl' => ['config' => [self::typed(self::WHITE, self::ID, 'theirs.example')]],
			'pfblockernggroupsdnsbl' => ['config' => [self::group(self::WHITE, self::ID, 'Permit')]]] + self::settings(['pfb_dnsbl' => 'on']);
		foreach ([self::POLICY_NOW, self::LEGACY] as $gate) {
			$GLOBALS['config'] = [];
			config_set_path(self::DNSBL, self::dnsbl());
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->receive($sent, $gate);
			$this->assertSame([self::WHITE => [self::WHITE, 'theirs.example', '', 'Permit', 'Enabled']], self::stored());
		}
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> the sections of a sender with the scope of the groups and lists only, and what its Custom List is here, where Wildcard Blocking is on */
	public static function sendersOfTheLists(): array
	{
		$b = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
		return [
			'an earlier version' => [['pfblockerngdnsbl' => ['config' => self::former()]], '.typed.example'],
			'this version'       => [['pfblockerngfeedsdnsbl' => ['config' => [self::typed('G_custom', self::ID, 'typed.example'), self::typed(self::WHITE, $b, 'theirs.example')]],
				'pfblockernggroupsdnsbl' => ['config' => [['logging' => 'default'] + self::group('G'), self::group(self::WHITE, $b, 'Permit')]]], 'typed.example'],
		];
	}

	/** The scope of the lists never carried these four, which were DNSBL settings: those here stay, and those of the sender stay with it. */
	#[DataProvider('sendersOfTheLists')]
	public function testTheListsStayLocalInTheScopeOfTheLists(array $sent, string $typed): void
	{
		config_set_path(self::DNSBL, self::dnsbl());
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->receive($sent, self::LEGACY);
		$this->assertSame(['G' => ['G_custom', $typed, '', 'Deny', 'Enabled']] + self::converted(), self::stored());
		$stored = $GLOBALS['config'];
		$this->receive($sent, self::LEGACY);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');
	}

	/** A sender whose own group has the name of the list here: the list gets a number, and is still known as one the next time. */
	public function testAListKeepsItsPlaceBesideAGroupOfTheSenderWithItsName(): void
	{
		config_set_path(self::DNSBL, self::dnsbl([self::WHITE => 'cdn.example']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$sent = ['pfblockerngfeedsdnsbl' => ['config' => [self::typed('Mine')]], 'pfblockernggroupsdnsbl' => ['config' => [self::group(self::WHITE)]]];
		foreach (['first', 'again'] as $time) {
			$this->receive($sent, self::LEGACY);
			$this->assertSame([self::WHITE => ['Mine', 'mine.example', '', 'Deny', 'Enabled'], self::WHITE . '_2' => [self::WHITE, 'cdn.example', '', 'Permit', 'Enabled']], self::stored(), $time);
		}
	}

	/** @return array<string, array{0: array<string, mixed>, 1: string}> a source of the sender with the text of the list here, and the name of the group that it is in */
	public static function twins(): array
	{
		return ['another name' => [self::typed('Mine', self::ID, 'xyz', ['content' => 'tlds']), 'G'], 'another content' => [self::typed(self::TLDS, self::ID, 'xyz'), 'G']];
	}

	/** A source of the sender is that of the list here only when its name and its content are the same too, or the next sync would not know the list. */
	#[DataProvider('twins')]
	public function testAListKeepsItsSourceBesideOneOfTheSenderWithItsText(array $feed, string $group): void
	{
		config_set_path(self::DNSBL, self::dnsbl([self::TLDS => 'xyz']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$sent = ['pfblockerngfeedsdnsbl' => ['config' => [$feed]], 'pfblockernggroupsdnsbl' => ['config' => [self::group($group)]]];
		foreach (['first', 'again'] as $time) {
			$this->receive($sent, self::LEGACY);
			$this->assertSame([$group, self::TLDS], array_keys(self::stored()), $time);
			[$name, $text, $content] = self::stored()[self::TLDS];
			$this->assertSame(['xyz', 'tlds'], [$text, $content], $time);
			$this->assertStringStartsWith(self::TLDS, $name, $time);
		}
	}

	/** The name of a DNSBL group can be longer than that of an IP group: it is not cut to make it free. */
	public function testALongNameOfAListIsNotCut(): void
	{
		$name = self::WHITE . '_10';
		config_set_path(self::FEEDS, [self::typed($name)]);
		config_set_path(self::GROUPS, [self::group($name, self::ID, 'Permit')]);
		$b = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
		$this->receive(['pfblockerngfeedsdnsbl' => ['config' => [self::typed('Mine', $b)]], 'pfblockernggroupsdnsbl' => ['config' => [self::group($name, $b)]]], self::LEGACY);
		$this->assertSame([$name, "{$name}_2"], array_keys(self::stored()));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> the source and the group here */
	public static function kept(): array
	{
		$own = self::group(self::WHITE, self::ID, 'Permit');
		return [
			'another name'       => [self::typed(self::WHITE), ['aliasname' => 'Shops'] + $own],
			'a source that denies' => [self::typed(self::WHITE), self::group(self::WHITE)],
			'another content'    => [self::typed(self::WHITE, self::ID, 'xyz', ['content' => 'tlds']), $own],
			'another entry'      => [self::typed(self::WHITE), ['item' => [...$own['item'], ['kind' => 'category', 'state' => 'Enabled', 'provider' => 'ut1', 'category' => 'games', 'action' => 'Deny']]] + $own],
		];
	}

	/** What the user made or changed is not the converted list. */
	#[DataProvider('kept')]
	public function testAGroupOfTheUserOutlivesTheListOfTheSender(array $feed, array $group): void
	{
		config_set_path(self::FEEDS, [$feed]);
		config_set_path(self::GROUPS, [$group]);
		$this->receive(self::settings(self::dnsbl([])), self::LEGACY);
		$this->assertSame([[$feed], [$group]], [config_get_path(self::FEEDS), config_get_path(self::GROUPS)]);
	}
}
