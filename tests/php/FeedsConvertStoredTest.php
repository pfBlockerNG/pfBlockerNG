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
	private const DOUBLES = ['pfb_test_write_config_calls', 'pfb_test_write_config_hook', 'pfb_test_write_config_result', 'pfb_test_file_notices', 'pfb_test_config_read_hook'];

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
