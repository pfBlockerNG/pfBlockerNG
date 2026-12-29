<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #6162 -- the IPv4 and IPv6 Suppression lists of an earlier version as Custom Sources, each in a group of its own with the action
 * Exempt: at an upgrade, after a restored backup and in a sync from such a version.
 */
#[CoversFunction('pfb_user_list_convert')]
#[CoversFunction('pfb_feeds_convert')]
#[CoversFunction('pfb_feeds_convert_stored')]
#[CoversFunction('pfb_sync_incoming_now')]
final class ExemptConvertTest extends TestCase
{
	private const IP = 'installedpackages/pfblockerngipsettings/config/0';
	private const FEEDS = ['ipv4' => 'installedpackages/pfblockerngfeedsv4/config', 'ipv6' => 'installedpackages/pfblockerngfeedsv6/config'];
	private const GROUPS = ['ipv4' => 'installedpackages/pfblockernggroupsv4/config', 'ipv6' => 'installedpackages/pfblockernggroupsv6/config'];
	private const KEYS = ['ipv4' => 'v4suppression', 'ipv6' => 'v6suppression'];
	private const NAMES = ['ipv4' => 'User_IPv4_Whitelist', 'ipv6' => 'User_IPv6_Whitelist'];
	private const V4 = "# offices\r\n192.0.2.0/24 # Rotterdam\r\n\r\n198.51.100.7/32\r\n";
	private const V6 = "2001:db8:1::/48 # lab\r\n";
	private const ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
	private const POLICY = ['installedpackages/pfblockerngsync/config/0/syncscope' => 'policy'];
	private const POLICY_NOW = ['installedpackages/pfblockerngsync/config/0/syncscope' => PFB_SYNC_POLICY];
	private const LEGACY = ['installedpackages/pfblockerngsync/config/0/varsynconchanges' => 'auto'];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config']));
		$this->dir = sys_get_temp_dir() . '/pfb_exempt_convert_' . bin2hex(random_bytes(8));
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

	private static function ip(string $v4 = self::V4, string $v6 = '', array $more = []): array
	{
		return $more + ['suppression' => 'on', 'suppression_cidr' => '8', 'v4suppression' => base64_encode($v4), 'v6suppression' => base64_encode($v6)];
	}

	private static function typed(string $name, string $id = self::ID): array
	{
		return ['id' => $id, 'name' => $name, 'text' => base64_encode('203.0.113.1'), 'state' => 'Enabled', 'cron' => 'Weekly'];
	}

	private static function group(string $name, string $action = 'Permit_Both', string $id = self::ID): array
	{
		return ['aliasname' => $name, 'action' => $action, 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id]]];
	}

	/** @return array<string, array{0: string, 1: string, 2: string}> each Exempt group: its source, the text of that, and the state of the entry */
	private static function exempt(string $gtype = 'ipv4'): array
	{
		$feeds = array_column(config_get_path(self::FEEDS[$gtype], []), NULL, 'id');
		$found = [];
		foreach (config_get_path(self::GROUPS[$gtype], []) as $group) {
			if ($group['action'] === 'Exempt') {
				[$entry] = $group['item'];
				self::assertCount(1, $group['item']);
				$found[$group['aliasname']] = [$feeds[$entry['feed']]['name'], str_replace("\r", '', base64_decode($feeds[$entry['feed']]['text'])), $entry['state']];
			}
		}
		return $found;
	}

	#[TestWith(['ipv4', self::V4])]
	#[TestWith(['ipv6', self::V6])]
	public function testAListBecomesACustomSourceInAGroupOfItsOwn(string $gtype, string $text): void
	{
		config_set_path(self::IP, $gtype === 'ipv4' ? self::ip($text) : self::ip('', $text));
		$this->assertTrue(pfb_feeds_convert_stored());
		$name = self::NAMES[$gtype];
		$this->assertSame([$name => [$name, str_replace("\r", '', $text), 'Enabled']], self::exempt($gtype), 'with its comments, in its order');
		$this->assertSame([], self::exempt($gtype === 'ipv4' ? 'ipv6' : 'ipv4'), 'an empty list makes nothing');
		$this->assertSame(['suppression' => 'on', 'suppression_cidr' => '8', 'v4suppression' => '', 'v6suppression' => ''], config_get_path(self::IP));
		$this->assertStringContainsString($name, implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice')), 'the user is told where the list is');
		$core = pfb_core_shared_feeds("feeds/{$gtype}", static fn(): array => []);
		$this->assertSame([[], $name], [pfb_core_shared_feeds_faults(['feeds' => array_values($core['feeds']), 'groups' => array_values($core['groups'])], "feeds/{$gtype}",
			static fn(): array => []), $core['groups'][0]['name']], 'Core takes both');

		$stored = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$stored, 1], [$GLOBALS['config'], count($GLOBALS['pfb_test_write_config_calls'])], 'a second run changes nothing');
	}

	#[TestWith(['', ''])]
	#[TestWith(["\r\n \r\n", ''])]
	public function testEmptyListsMakeNothing(string $v4, string $v6): void
	{
		config_set_path(self::IP, self::ip($v4, $v6));
		$stored = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$stored, []], [$GLOBALS['config'], $GLOBALS['pfb_test_write_config_calls']]);
	}

	/** Only a stored '' was off; without the key, Suppression was on. */
	#[TestWith([[], 'Enabled'])]
	#[TestWith([['suppression' => ''], 'Disabled'])]
	public function testAListOfASwitchThatIsOffIsOff(array $switch, string $state): void
	{
		config_set_path(self::IP, $switch + array_diff_key(self::ip(), ['suppression' => '']));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([self::NAMES['ipv4'] => [self::NAMES['ipv4'], str_replace("\r", '', self::V4), $state]], self::exempt());
	}

	/** @return array<string, array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>, 2: string}> */
	public static function taken(): array
	{
		$name = self::NAMES['ipv4'];
		$b = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
		return [
			'the group'           => [[self::typed('Other')], [self::group($name)], "{$name}_2"],
			'the feed'            => [[self::typed($name)], [self::group('Other')], "{$name}_2"],
			'both, and the first number' => [[self::typed($name), self::typed("{$name}_2", $b)], [self::group($name)], "{$name}_3"],
			'an Exempt group of the user with other entries' => [[self::typed('Other')], [self::group($name, 'Exempt')], "{$name}_2"],
		];
	}

	#[DataProvider('taken')]
	public function testANameThatIsTakenStaysWithItsOwner(array $feeds, array $groups, string $name): void
	{
		config_set_path(self::FEEDS['ipv4'], $feeds);
		config_set_path(self::GROUPS['ipv4'], $groups);
		config_set_path(self::IP, self::ip('192.0.2.1/32'));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$name, '192.0.2.1/32', 'Enabled'], self::exempt()[$name] ?? self::exempt());
		$this->assertSame([$feeds, $groups], [array_slice(config_get_path(self::FEEDS['ipv4']), 0, count($feeds)), array_slice(config_get_path(self::GROUPS['ipv4']), 0, 1)]);
	}

	/**
	 * A line is on in the source when Suppression used it, and a comment when it did not.
	 *
	 * @return array<string, array{0: string, 1: string, 2: string}> the IP version, the line, the line of the source
	 */
	public static function lines(): array
	{
		return [
			'a network'                      => ['ipv4', '192.0.2.0/24', '192.0.2.0/24'],
			'the shortest prefix'            => ['ipv4', '10.0.0.0/8', '10.0.0.0/8'],
			'a comment behind it'            => ['ipv4', "192.0.2.1/32\t# x", "192.0.2.1/32\t# x"],
			'capitals'                       => ['ipv6', '2001:DB8::/32', '2001:DB8::/32'],
			'a byte order mark'              => ['ipv4', "\u{FEFF}192.0.2.1/32", '192.0.2.1/32'],
			'a zero-width space'             => ['ipv4', "192.0.2.1\u{200B}/32", '192.0.2.1/32'],
			'a no-break space at the end'    => ['ipv4', "192.0.2.1/32\u{A0}", '192.0.2.1/32'],
			'a name'                         => ['ipv4', 'site.example', '# site.example'],
			'the other IP version'           => ['ipv4', '2001:db8::1/128 # v6', '# 2001:db8::1/128 # v6'],
			'a zero before the length'       => ['ipv4', '10.0.0.0/08', '# 10.0.0.0/08'],
			'a zero before an IPv6 length'   => ['ipv6', '2001:db8::/032', '# 2001:db8::/032'],
			'an address'                     => ['ipv4', '192.0.2.1', '# 192.0.2.1'],
			'an IPv6 address'                => ['ipv6', '2001:db8::1 # x', '# 2001:db8::1 # x'],
			'a range'                        => ['ipv4', '192.0.2.1-192.0.2.9', '# 192.0.2.1-192.0.2.9'],
			'an IPv6 range'                  => ['ipv6', '2001:db8::1-2001:db8::9', '# 2001:db8::1-2001:db8::9'],
			'a network that is too wide'     => ['ipv4', '10.0.0.0/7', '# 10.0.0.0/7'],
			'an IPv6 network that is too wide' => ['ipv6', '2001:db8::/31', '# 2001:db8::/31'],
		];
	}

	#[DataProvider('lines')]
	public function testOnlyALineThatSuppressionUsedStaysOn(string $gtype, string $line, string $converted): void
	{
		config_set_path(self::IP, $gtype === 'ipv4' ? self::ip("# first\r\n{$line}\r\n") : self::ip('', "# first\r\n{$line}\r\n"));
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame("# first\n{$converted}", rtrim(self::exempt($gtype)[self::NAMES[$gtype]][1]));
		$told = str_contains(implode("\n", array_column($GLOBALS['pfb_test_file_notices'], 'notice')), 'comments: ' . self::NAMES[$gtype]);
		$this->assertSame(str_starts_with($converted, '#'), $told, 'the user is told of a new comment');
	}

	private static function former(string $name = 'G'): array
	{
		return [['aliasname' => $name, 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'custom' => base64_encode('192.0.2.9'),
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A']]]];
	}

	/** 3.2 has groups of rows, and a list of IPv4 only. */
	public function testTheListOfAVersionWhoseGroupsHaveRows(): void
	{
		$name = self::NAMES['ipv4'];
		config_set_path('installedpackages/pfblockernglistsv4/config', self::former($name));
		config_set_path(self::IP, ['suppression' => 'on', 'v4suppression' => base64_encode(self::V4)]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([$name, "{$name}_2"], array_column(config_get_path(self::GROUPS['ipv4']), 'aliasname'));
		$this->assertSame(["{$name}_2" => ["{$name}_2", str_replace("\r", '', self::V4), 'Enabled']], self::exempt());
		$this->assertSame(['suppression' => 'on', 'v4suppression' => ''], config_get_path(self::IP));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}

	/** A backup of before the upgrade, restored: the same names and the same IDs. */
	public function testARestoredBackupGivesTheSame(): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', self::former());
		config_set_path('installedpackages/pfblockerng/config/0', ['pfb_schedule_hour' => '1', 'pfb_schedule_minute' => '15']);	// or each run draws one
		config_set_path(self::IP, self::ip(self::V4, self::V6));
		$backup = $GLOBALS['config'];
		$this->assertTrue(pfb_feeds_convert_stored());
		$first = $GLOBALS['config'];
		$GLOBALS['config'] = $backup;
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame($first, $GLOBALS['config']);
	}

	// --- a sync from an earlier version ---

	private function receive(array $installed, array $gate): void
	{
		$payload = ['installedpackages' => $installed];
		array_set_path($payload, array_key_first($gate), reset($gate));
		foreach (array_diff_key(pfblockerng_plugin_xmlrpc_recv($payload), ['xmlrpc_recv_result' => TRUE]) as $path => $value) {
			config_set_path($path, $value);
		}
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, string>}> the sections that a sender has beside its lists, and the word it sends them with */
	public static function senders(): array
	{
		$rows = ['pfblockernglistsv4' => ['config' => self::former()]];
		$shared = ['pfblockerngfeedsv4' => ['config' => [self::typed('Mine')]], 'pfblockernggroupsv4' => ['config' => [self::group('G')]]];
		return [
			'groups of rows, by policy'  => [$rows, self::POLICY],
			'groups of rows, by section' => [$rows, self::LEGACY],
			'shared feeds, by policy'    => [$shared, self::POLICY_NOW],
			'shared feeds, by section'   => [$shared, self::LEGACY],
			'no groups, by policy'       => [[], self::POLICY_NOW],
			'no groups, by section'      => [[], self::LEGACY],
		];
	}

	/** Sent again and again, it changes the configuration once, and a change of the sender's list arrives. */
	#[DataProvider('senders')]
	public function testTheListOfAnEarlierSenderIsConverted(array $sections, array $gate): void
	{
		$name = self::NAMES['ipv4'];
		$sent = $sections + ['pfblockerngipsettings' => ['config' => [self::ip()]]];
		$this->receive($sent, $gate);
		$this->assertSame([$name => [$name, str_replace("\r", '', self::V4), 'Enabled']], self::exempt());
		$this->assertSame('', config_get_path(self::IP . '/v4suppression', ''));
		$stored = $GLOBALS['config'];
		$this->receive($sent, $gate);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');

		$this->receive($sections + ['pfblockerngipsettings' => ['config' => [self::ip('192.0.2.77/32', '', ['suppression' => ''])]]], $gate);
		$this->assertSame([$name => [$name, '192.0.2.77/32', 'Disabled']], self::exempt());
		$this->assertSame($stored['installedpackages']['pfblockerngfeedsv4']['config'][count($stored['installedpackages']['pfblockerngfeedsv4']['config']) - 1]['id'],
			array_column(config_get_path(self::FEEDS['ipv4']), 'id', 'name')[$name], 'the source keeps its ID');
	}

	/** This node was upgraded by itself first: the sender's list goes to the same source. */
	#[DataProvider('senders')]
	public function testTheListOfAnEarlierSenderMeetsTheOneThatThisNodeConverted(array $sections, array $gate): void
	{
		$name = self::NAMES['ipv4'];
		config_set_path(self::IP, self::ip('192.0.2.1/32'));
		$this->assertTrue(pfb_feeds_convert_stored());
		$id = array_column(config_get_path(self::FEEDS['ipv4']), 'id', 'name')[$name];
		$this->receive($sections + ['pfblockerngipsettings' => ['config' => [self::ip()]]], $gate);
		$this->assertSame([$name => [$name, str_replace("\r", '', self::V4), 'Enabled']], self::exempt());
		$this->assertSame($id, array_column(config_get_path(self::FEEDS['ipv4']), 'id', 'name')[$name]);
	}

	/** @return array<string, array{0: mixed}> */
	public static function emptySections(): array
	{
		return ['text' => [''], 'text for the list' => [['config' => '']], 'an empty array' => [[]]];
	}

	/** Over the wire, a section without anything in it can be text. */
	#[DataProvider('emptySections')]
	public function testAnEmptySectionOfAnEarlierSenderIsNoGroups(mixed $section): void
	{
		$name = self::NAMES['ipv4'];
		foreach ([self::POLICY_NOW, self::LEGACY] as $gate) {
			$GLOBALS['config'] = [];
			config_set_path(self::FEEDS['ipv4'], [self::typed('Mine')]);
			config_set_path(self::GROUPS['ipv4'], [self::group('G', 'Deny_Both')]);
			$this->receive(['pfblockerngfeedsv4' => $section, 'pfblockernggroupsv4' => $section, 'pfblockerngipsettings' => ['config' => [self::ip()]]], $gate);
			$this->assertSame([$name], array_keys(self::exempt()));
			$this->assertSame([$name], array_column(config_get_path(self::GROUPS['ipv4']), 'aliasname'));
		}
	}

	/** A policy without groups says that the sender has none; a legacy sync without the sections says nothing of them. */
	#[TestWith([self::POLICY_NOW, [self::NAMES['ipv4']]])]
	#[TestWith([self::LEGACY, ['G', self::NAMES['ipv4']]])]
	public function testTheGroupsThatTheSenderDeletedGoWithAPolicyOnly(array $gate, array $names): void
	{
		$ip = ['pfblockerngipsettings' => ['config' => [self::ip()]]];
		$this->receive(['pfblockerngfeedsv4' => ['config' => [self::typed('Mine')]], 'pfblockernggroupsv4' => ['config' => [self::group('G', 'Deny_Both')]]] + $ip, $gate);
		$id = array_column(config_get_path(self::FEEDS['ipv4']), 'id', 'name')[self::NAMES['ipv4']];

		$this->receive($ip, $gate);
		$this->assertSame($names, array_column(config_get_path(self::GROUPS['ipv4']), 'aliasname'));
		$this->assertSame($id, array_column(config_get_path(self::FEEDS['ipv4']), 'id', 'name')[self::NAMES['ipv4']], 'the source keeps its ID');
	}

	/** The scope with all settings mirrors the sender: a list that it emptied, of an earlier version or a stored '' of this one, exempts nothing here any more. */
	#[TestWith([[]])]
	#[TestWith([['pfblockerngfeedsv4' => '', 'pfblockernggroupsv4' => '']])]
	#[TestWith([['pfblockerngfeedsv4' => [], 'pfblockernggroupsv4' => []]])]
	public function testAListThatTheSenderEmptiedGoes(array $sections): void
	{
		config_set_path(self::FEEDS['ipv4'], [self::typed('Mine')]);
		config_set_path(self::GROUPS['ipv4'], [self::group('G', 'Deny_Both')]);
		config_set_path(self::GROUPS['ipv6'], [self::group('Six', 'Deny_Both')]);
		$before = $GLOBALS['config'];
		$this->receive(['pfblockerngipsettings' => ['config' => [self::ip()]]], self::LEGACY);
		$this->assertCount(1, self::exempt());

		$empty = $sections + ['pfblockerngipsettings' => ['config' => [self::ip('')]]];
		$this->receive($empty, self::LEGACY);
		$this->assertSame([], self::exempt());
		foreach (['FEEDS', 'GROUPS'] as $what) {
			$path = constant("self::{$what}")['ipv4'];
			$this->assertSame(array_get_path($before, $path), config_get_path($path), 'the others stay');
		}
		$stored = $GLOBALS['config'];
		$this->receive($empty, self::LEGACY);
		$this->assertSame($stored, $GLOBALS['config'], 'sent again');
	}

	/** @return array<string, array{0: array<string, mixed>, 1: list<array<string, mixed>>, 2: array<string, mixed>}> the Exempt group here, the other groups, and the IP settings that arrive */
	public static function kept(): array
	{
		$name = self::NAMES['ipv4'];
		$own = self::group($name, 'Exempt');
		$other = ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL', 'name' => 'NL'];
		return [
			'another name'          => [['aliasname' => 'Office'] + $own, [], self::ip('')],
			'another action'        => [['action' => 'Permit_Both'] + $own, [], self::ip('')],
			'another entry'         => [['item' => [...$own['item'], $other]] + $own, [], self::ip('')],
			'a sender without the key' => [$own, [], ['suppression' => 'on']],
		];
	}

	/** What the user made or changed is not the converted list. */
	#[DataProvider('kept')]
	public function testAGroupOfTheUserOutlivesTheListOfTheSender(array $group, array $others, array $ip): void
	{
		config_set_path(self::FEEDS['ipv4'], [self::typed(self::NAMES['ipv4'])]);
		config_set_path(self::GROUPS['ipv4'], [$group, ...$others]);
		$this->receive(['pfblockerngipsettings' => ['config' => [$ip]]], self::LEGACY);
		$this->assertSame([$group, ...$others], config_get_path(self::GROUPS['ipv4']));
		$this->assertCount(1, config_get_path(self::FEEDS['ipv4']));
	}

	/** The source of the converted list stays while another group uses it. */
	public function testASourceThatAnotherGroupUsesStays(): void
	{
		$name = self::NAMES['ipv4'];
		config_set_path(self::FEEDS['ipv4'], [self::typed($name)]);
		config_set_path(self::GROUPS['ipv4'], [self::group($name, 'Exempt'), self::group('P')]);
		$this->receive(['pfblockerngipsettings' => ['config' => [self::ip('')]]], self::LEGACY);
		$this->assertSame(['P'], array_column(config_get_path(self::GROUPS['ipv4']), 'aliasname'));
		$this->assertSame([$name], array_column(config_get_path(self::FEEDS['ipv4']), 'name'));
	}

	/** "+" of Alerts while the converted source is off makes a second one in its group: the list of the sender still goes to the first. */
	public function testTheConvertedGroupIsKnownByItsSource(): void
	{
		$name = self::NAMES['ipv4'];
		$sent = ['pfblockerngipsettings' => ['config' => [self::ip('192.0.2.1/32', '', ['suppression' => ''])]]];
		$this->receive($sent, self::LEGACY);
		$this->assertSame("{$name}_custom", pfb_own_list_add('ipv4', 'Exempt', '', '192.0.2.99'));
		$groups = config_get_path(self::GROUPS['ipv4']);

		$this->receive($sent, self::LEGACY);
		$this->assertSame($groups, config_get_path(self::GROUPS['ipv4']));
		$this->receive(['pfblockerngipsettings' => ['config' => [self::ip('192.0.2.2/32')]]], self::LEGACY);
		$this->assertSame([$name => '192.0.2.2/32', "{$name}_custom" => '192.0.2.99'],
			array_map(static fn(string $text): string => rtrim(base64_decode($text)), array_column(config_get_path(self::FEEDS['ipv4']), 'text', 'name')));
		$groups[0]['item'][0]['state'] = 'Enabled';
		$this->assertSame($groups, config_get_path(self::GROUPS['ipv4']), 'only its own entry follows the switch of the sender');
	}

	/** Two open Alerts pages offer to make the user's own list: the second one adds to what the first one made. */
	public function testAStaleChoiceToMakeTheListKeepsItsEntries(): void
	{
		$name = self::NAMES['ipv4'];
		config_set_path(self::GROUPS['ipv4'], [self::group($name, 'Deny_Both')]);
		$this->assertSame("{$name}_2", pfb_own_list_add('ipv4', 'Exempt', "Exempt_{$name}:+", '192.0.2.1'));
		$this->assertSame("{$name}_2", pfb_own_list_add('ipv4', 'Exempt', "Exempt_{$name}:+", '192.0.2.2'));
		$this->assertSame("192.0.2.1\n192.0.2.2", trim(self::exempt()["{$name}_2"][1]));
	}

	#[TestWith(['on', ': NAME.'])]
	#[TestWith(['', ': NAME (off).'])]
	public function testTheNoticeSaysThatAListIsOff(string $suppression, string $names): void
	{
		config_set_path(self::IP, self::ip(self::V4, '', ['suppression' => $suppression]));
		$this->assertTrue(pfb_feeds_convert_stored());
		$notices = array_column($GLOBALS['pfb_test_file_notices'], 'notice');
		$this->assertStringEndsWith(str_replace('NAME', self::NAMES['ipv4'], $names), $notices[0]);
	}

	/** The installer reads the alias of 2.x, which nothing deletes, where the former key is absent: a peer that never had the key leaves it here. */
	#[TestWith([self::LEGACY, ''])]
	#[TestWith([self::LEGACY, self::V4])]	// not converted yet: the sender's lists replace it
	#[TestWith([self::POLICY_NOW, ''])]
	public function testTheEmptyFormerKeyOutlivesASyncWithoutIt(array $gate, string $stored): void
	{
		config_set_path(self::IP, self::ip($stored, '', ['suppression' => '']));
		$this->receive(['pfblockerngipsettings' => ['config' => [['suppression' => 'on']]]], $gate);
		$this->assertSame(['on', ''], [config_get_path(self::IP . '/suppression'), config_get_path(self::IP . '/v4suppression')]);
	}
}
