<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #6119 -- the conversion of the stored configuration: what is written, in which order, and what the user is told. */
#[CoversFunction('pfb_feeds_convert_stored')]
#[CoversFunction('pfb_feed_ids')]
#[CoversFunction('pfb_feed_ids_add')]
final class FeedsConvertStoredTest extends TestCase
{
	private const OLD = 'installedpackages/pfblockernglistsv4';
	private const FEEDS = 'installedpackages/pfblockerngfeedsv4/config';
	private const GROUPS = 'installedpackages/pfblockernggroupsv4/config';
	private const DOUBLES = ['pfb_test_core_call', 'pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_file_notices', 'pfb_test_config_read_hook'];

	private array $prior;
	private string $dir;

	protected function setUp(): void
	{
		$this->prior = array_intersect_key($GLOBALS, array_flip(['pfb', 'config', ...self::DOUBLES]));
		foreach (self::DOUBLES as $name) {
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_stored_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['config'] = [];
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

	private static function old(): void
	{
		config_set_path(self::OLD, ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A']]]]]);
	}

	public function testNothingToConvertWritesNothing(): void
	{
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame([[], [], []], [$GLOBALS['pfb_test_write_config_calls'] ?? [], $GLOBALS['config'], pfb_feed_ids()]);
	}

	/** The pairs are there before the configuration names an ID: Core would otherwise find no files for it. */
	public function testTheConversionIsOneWriteAfterThePairs(): void
	{
		self::old();
		$seen = NULL;
		$GLOBALS['pfb_test_write_config_hook'] = static function () use (&$seen): void {
			$seen = pfb_feed_ids();
		};
		$this->assertTrue(pfb_feeds_convert_stored());
		$feed = config_get_path(self::FEEDS)[0];
		$this->assertSame(['ipv4' => [['A', $feed['id']]]], $seen);
		$this->assertSame($feed['id'], config_get_path(self::GROUPS)[0]['item'][0]['feed']);
		$this->assertNull(config_get_path(self::OLD));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertArrayNotHasKey('pfb_test_file_notices', $GLOBALS);

		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'once');
	}

	/** A restored backup of before the upgrade: the files are at the IDs of the first conversion, and a list whose source is gone has nothing else. */
	public function testARestoredBackupGetsTheIdsOfBefore(): void
	{
		$old = [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'custom' => base64_encode('192.0.2.1'),
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A'], ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://b.example/l', 'header' => 'B']]]];
		config_set_path(self::OLD . '/config', $old);
		$this->assertTrue(pfb_feeds_convert_stored());
		$first = array_column(config_get_path(self::FEEDS), 'id', 'name');
		$this->assertTrue(pfb_feed_ids_add(['ipv4' => [[$first['B'], $moved = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb']]]));	// a sync gave B another one
		$pairs = pfb_feed_ids();

		$GLOBALS['config'] = [];
		config_set_path(self::OLD . '/config', $old);
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame(['B' => $moved] + $first, array_replace(['B' => ''], array_column(config_get_path(self::FEEDS), 'id', 'name')));
		$this->assertCount(3, $first);
		$this->assertSame($pairs['ipv4'][0], pfb_feed_ids()['ipv4'][0]);
	}

	/** Core's read can come before the installer's steps, after a restore: what they change in the former groups is lost once those are converted. */
	public function testTheMigrationsOfTheFormerGroupsComeFirst(): void
	{
		config_set_path(self::OLD . '/config', [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'Weekly', 'dow' => '3',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => '/usr/local/share/GeoIP/cc/US_v4.txt', 'header' => 'US']]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$feed = config_get_path(self::FEEDS)[0];
		$this->assertSame(['Weekly', 'on', '3'], [$feed['cron'], $feed['schedule_override'] ?? '', $feed['schedule_weekday'] ?? '']);
		$this->assertStringNotContainsString('/usr/local/share/GeoIP', $feed['url']);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}

	/** The groups of 2.x: Core converts them as the installer does, whichever comes first, and the other one changes nothing more. */
	#[\PHPUnit\Framework\Attributes\TestWith([TRUE])]
	#[\PHPUnit\Framework\Attributes\TestWith([FALSE])]
	public function testTheStepsOf2xComeBeforeTheConversionToo(bool $groups): void
	{
		$asked = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use (&$asked): array {
			$asked[] = $method;
			return ['status' => 0, 'body' => NULL, 'error' => 'down'];
		};
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle(['ipv4' => [], 'ipv6' => [], 'dnsbl' => ['EasyList' => ['description' => ['i18n' => 'e'], 'info' => [['i18n' => 'e']],
			'action' => 'unbound', 'feeds' => [['header' => 'On', 'url' => 'https://on.example/']]]]], ['en' => ['e' => 'E']]));
		config_set_path('installedpackages/pfblockerngdnsbleasylist/config', [['aliasname' => '', 'description' => 'E', 'action' => 'unbound', 'cron' => 'Weekly', 'dow' => '3',
			'logging' => 'enabled', 'order' => 'default', 'row' => [['state' => 'Enabled', 'header' => 'On']]]]);
		if (!$groups) {	// the page alone
			$this->assertTrue(pfb_feeds_convert_stored());
			$this->assertSame(['EasyList'], array_column(config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', []), 'aliasname'));
			$this->assertSame([], $asked);
			return;
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config', [['aliasname' => 'Mine', 'action' => 'unbound', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://mine.example/', 'header' => 'Mine']]]]);
		config_set_path(self::OLD . '/config', [['aliasname' => 'G', 'action' => 'Permit_Inbound', 'cron' => 'EveryDay', 'autoports' => 'on', 'aliasports' => 'web', 'autodest' => 'on', 'aliasdest' => 'dmz',
			'autonot' => 'on', 'autoproto' => 'tcp', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A']]]]);

		$this->assertTrue(pfb_feeds_convert_stored());
		$converted = $GLOBALS['config'];
		$this->assertSame(['Mine', 'EasyList'], array_column(config_get_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config'), 'aliasname'));
		$group = config_get_path(self::GROUPS)[0];
		$this->assertSame(['autoports_in' => 'on', 'aliasports_in' => 'web', 'autoaddr_in' => 'on', 'aliasaddr_in' => 'dmz', 'autonot_in' => 'on', 'autoproto_in' => 'tcp'],
			array_intersect_key($group, array_flip(['autoports', 'aliasports', 'autodest', 'aliasdest', 'autonot', 'autoproto', 'autoports_in', 'aliasports_in', 'autoaddr_in', 'aliasaddr_in', 'autonot_in', 'autoproto_in'])));
		$this->assertNull(config_get_path('installedpackages/pfblockerngdnsbleasylist'));
		$this->assertSame([], $asked, 'Core may be waiting for this');

		pfb_run_migrations();
		$this->assertTrue(pfb_feeds_convert_stored());
		foreach ([PFB_GROUPS_SECTIONS, PFB_FEEDS_SECTIONS] as $sections) {
			foreach ($sections as $section) {
				$this->assertSame($converted['installedpackages'][$section] ?? NULL, config_get_path("installedpackages/{$section}"), $section);
			}
		}
	}

	/** Core reads what this process prints as its answer. */
	public function testTheMigrationsPrintNothing(): void
	{
		config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'auto');
		config_set_path(self::OLD . '/config', [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay', 'script_pre' => 'ip_pre_a.sh',
			'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://a.example/l', 'header' => 'A']]]]);
		$GLOBALS['pfb_test_update_status_prints'] = TRUE;
		$printed = '';
		ob_start(static function (string $text) use (&$printed): string {
			$printed .= $text;
			return '';
		});
		try {
			$this->assertTrue(pfb_feeds_convert_stored());
		} finally {
			ob_end_clean();
			unset($GLOBALS['pfb_test_update_status_prints']);
		}
		$this->assertStringContainsString('list scripts moved', implode($GLOBALS['pfb_test_update_status'] ?? []));
		$this->assertSame('', $printed);
	}

	/** The migrations of an upgrade write a section of the former groups back only when they changed it: an empty one would replace the groups of today. */
	public function testAnUpgradeKeepsTheGroupsOfToday(): void
	{
		self::old();
		$this->assertTrue(pfb_feeds_convert_stored());
		$groups = config_get_path(self::GROUPS);
		config_del_path('installedpackages/pfblockerng');	// General was never saved
		pfb_run_migrations();
		$this->assertNotNull(config_get_path('installedpackages/pfblockerng/config/0/pfb_schedule_hour'), 'the schedule was migrated');
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertSame($groups, config_get_path(self::GROUPS));
	}

	public function testAConfigurationThatCannotBeWrittenIsNotConverted(): void
	{
		self::old();
		$stored = $GLOBALS['config'];
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($stored): void {
			$GLOBALS['config'] = $stored;
		};
		$this->assertFalse(pfb_feeds_convert_stored());
		$this->assertSame($stored, $GLOBALS['config']);
		$this->assertArrayNotHasKey('pfb_test_file_notices', $GLOBALS);
	}

	/** Restored and synced configurations come in turn: a pair is there once, and one that is there stays. */
	public function testThePairsAddUp(): void
	{
		$this->assertTrue(pfb_feed_ids_add(['ipv4' => [['A', '1']]]));
		$this->assertTrue(pfb_feed_ids_add(['ipv4' => [['A', '1'], ['1', '2']], 'dnsbl' => [['A', '3']]]));
		$this->assertSame(['ipv4' => [['A', '1'], ['1', '2']], 'dnsbl' => [['A', '3']]], pfb_feed_ids());
		$this->assertSame(['feed_ids.json'], array_values(array_diff(scandir($this->dir), ['.', '..'])));
	}

	public function testAFileOfPairsThatDoesNotReadIsNone(): void
	{
		foreach (['', '{', '[]', '"x"', '{"ipv4": [["A"]]}', '{"ipv4": [["A", 1]]}', '{"other": [["A", "1"]]}', '{"ipv4": {"x": ["A", "1"]}}'] as $text) {
			file_put_contents("{$this->dir}/feed_ids.json", $text);
			$this->assertSame([], pfb_feed_ids(), $text);
		}
	}

	/** Without the pairs a feed is downloaded again, which is better than no feeds at all. */
	public function testPairsThatCannotBeWrittenDoNotStopTheConversion(): void
	{
		self::old();
		$GLOBALS['pfb']['outpostdir'] = "{$this->dir}/gone";
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertCount(1, config_get_path(self::FEEDS));
	}

	public function testTheUserIsTold(): void
	{
		config_set_path(self::OLD, ['config' => [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'Never', 'whois_convert' => 'on',
			'custom' => base64_encode('www.example.com'), 'row' => []]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$this->assertStringContainsString('G_custom', $GLOBALS['pfb_test_file_notices'][0]['notice']);
	}

	/** A policy that blocks the provider's categories by its title still does when their group has another name. */
	public function testAPolicyGetsTheGroupOfTheCategories(): void
	{
		$fields = pfb_core_policy_clients_fields();
		$policy = array_map(static fn(array $f): mixed => match ($f[1]) { 'objects' => [], 'toggle' => FALSE, 'range' => $f[2][0], 'enum' => array_key_first($f[2]), default => '' },
			$fields['policies'][2][1]);
		$clients = ['users' => [], 'userGroups' => [], 'policies' => [['id' => 'p', 'name' => 'P', 'enabled' => TRUE, 'dnsblGroups' => [['group' => 'UT1'], ['group' => 'Other']]] + $policy],
			'policyOnlyGroups' => [['group' => 'UT1']]];
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_client_policies', pfb_core_policy_clients_stored(pfb_core_table_ordered($clients, $fields)));
		$this->assertCount(1, pfb_core_policy_clients_settings()['policies'], 'the policy reads');
		config_set_path('installedpackages/pfblockerngblacklist', ['blacklist_enable' => 'Enable', 'blacklist_selected' => 'ut1',
			'item' => [['title' => 'UT1', 'xml' => 'ut1', 'feed' => 'https://ut1.example/', 'selected' => 'adult']]]);
		config_set_path('installedpackages/pfblockernggroupsdnsbl/config', [['aliasname' => 'UT1', 'action' => 'unbound', 'item' => [['kind' => 'feed', 'state' => 'Enabled', 'feed' => 'x']]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$stored = pfb_core_policy_clients_settings();
		$this->assertSame(['UT1', 'UT1_Category', 'Other'], array_column($stored['policies'][0]['dnsblGroups'], 'group'));
		$this->assertSame(['UT1', 'UT1_Category'], array_column($stored['policyOnlyGroups'], 'group'));
	}

	/** A catalog feed whose key the user never filled in is off today, and so it is after the upgrade, for Core too. */
	public function testARowWithAKeyToFillInStaysAndStaysOff(): void
	{
		$url = 'https://ask.example/?k=_API_KEY_';
		config_set_path('installedpackages/pfblockernglistsv4/config', [['aliasname' => 'G', 'action' => 'Deny_Both', 'cron' => 'EveryDay',
			'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => $url, 'header' => 'Ask']]]]);
		$this->assertTrue(pfb_feeds_convert_stored());
		$read = pfb_core_shared_feeds('feeds/ipv4', static fn(): array => []);
		$this->assertSame([['Ask', $url]], array_map(static fn(array $f): array => [$f['name'], $f['url']], $read['feeds']));
		$this->assertSame([[$read['feeds'][0]['id'], FALSE]], array_map(static fn(array $e): array => [$e['ref'], $e['enabled']], $read['groups'][0]['entries']));
	}

	/** Core asks for its settings while it starts: a call back to it would wait for a Core that waits for this answer. */
	public function testTheConversionReadsThePackagesCatalogAndNeverAsksCore(): void
	{
		self::old();
		$GLOBALS['pfb_test_core_call'] = static fn(string $method): array => throw new LogicException("asked Core for {$method}");
		try {
			$this->assertTrue(pfb_feeds_convert_stored());
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
		$this->assertCount(1, config_get_path(self::FEEDS));
	}
}
