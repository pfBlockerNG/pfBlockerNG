<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4983 -- a feed stored with its key or login in its source, as the catalog offered it before it had credential sets, moves to
 * its provider's set: on upgrade, or by the Credentials page's button on a firewall that sends HA sync. Only an exact catalog source
 * is converted, and the request stays the one it was.
 */
#[CoversFunction('pfb_catalog_feed_values')]
#[CoversFunction('pfb_feed_credentials_convert')]
#[CoversFunction('pfb_feed_credentials_migrate')]
#[CoversFunction('pfb_feed_credentials_move')]
final class FeedCredentialsConvertTest extends TestCase
{
	private const SETS = 'installedpackages/pfblockerngcredentials/config';
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';
	private const SYNC = 'installedpackages/pfblockerngsync/config/0/varsynconchanges';
	private const QFEEDS = 'https://api.qfeeds.com/api?feed_type=malware_ip&api_token=';
	private const QFEEDS_DOMAINS = 'https://api.qfeeds.com/api?feed_type=malware_domains&api_token=';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_convert_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed",
			'feeds' => __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle'] + $this->priorPfb;
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, string> */
	private static function row(string $url, string $header = 'Feed', string $state = 'Enabled', string $format = 'auto'): array
	{
		return ['format' => $format, 'state' => $state, 'url' => $url, 'header' => $header];
	}

	/** @return list<array<string, mixed>> one group */
	private static function group(array ...$rows): array
	{
		return [['aliasname' => 'Paid', 'action' => 'Deny_Inbound', 'row' => $rows]];
	}

	/** Runs the upgrade's step on the stored configuration, as pfb_run_migrations() does. @return array{0: bool, 1: list<string>} whether it wrote, its log */
	private static function upgrade(): array
	{
		$lines = [];
		$entry = array_column(pfb_migration_registry(), NULL, 'id')['issue4983-feed-credential-sets'];
		$sections = array_map(static fn(string $path): mixed => config_get_path($path, []), array_combine($entry['sections'], $entry['sections']));
		$result = ($entry['apply'])($sections, static function (string $line) use (&$lines): void {
			$lines[] = $line;
		});
		foreach ($result ?? [] as $path => $section) {
			config_set_path($path, $section);
		}
		return [$result !== NULL, $lines];
	}

	/** @return array<string, array<string, string>> each stored set's values */
	private static function sets(): array
	{
		return array_map(static fn(array $set): array => array_column($set['item'] ?? [], 'value', 'name'),
			array_column(config_get_path(self::SETS, []), NULL, 'id'));
	}

	/** @return array<string, array{0: string, 1: string, 2: array<string, string>, 3: array<string, string>}> source, set, its values, the row's new cells */
	public static function converted(): array
	{
		$login = ['credential' => 'bambenek', 'basic_user' => 'username', 'basic_password' => 'password'];
		$c2 = 'faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist-high.txt';
		return [
			'a key at the end of the query' => [self::QFEEDS . 's3cret', 'qfeeds', ['api_token' => 's3cret'],
				['credential' => 'qfeeds', 'url' => self::QFEEDS . '{api_token}']],
			'a key inside the query' => ['https://pulsedive.com/premium?key=s3cret&types=ip', 'pulsedive', ['api_key' => 's3cret'],
				['credential' => 'pulsedive', 'url' => 'https://pulsedive.com/premium?key={api_key}&types=ip']],
			'a key in the path, of an alternate' => ['https://data.phishtank.com/data/a%2Fb+c/online-valid.csv.bz2', 'phishtank', ['app_key' => 'a/b+c'],
				['credential' => 'phishtank', 'url' => 'https://data.phishtank.com/data/{app_key}/online-valid.csv.bz2']],
			'a key in the path that ends in =' => ['https://data.phishtank.com/data/abcdef1235=/online-valid.csv.bz2', 'phishtank',
				['app_key' => 'abcdef1235='], ['credential' => 'phishtank', 'url' => 'https://data.phishtank.com/data/{app_key}/online-valid.csv.bz2']],
			'an encoded key, as the server reads it' => [self::QFEEDS . 'a%2Bb+c==%26', 'qfeeds', ['api_token' => 'a+b c==&'],
				['credential' => 'qfeeds', 'url' => self::QFEEDS . '{api_token}']],
			'a raw slash and question mark in the query' => [self::QFEEDS . 'ab/c?d==', 'qfeeds', ['api_token' => 'ab/c?d=='],
				['credential' => 'qfeeds', 'url' => self::QFEEDS . '{api_token}']],
			'a login' => ["https://me%40x.example:p%3Aw:%2F@{$c2}", 'bambenek', ['username' => 'me@x.example', 'password' => 'p:w:/'],
				$login + ['url' => "https://{$c2}"]],
			'a source the old editor escaped' => [str_replace('&', '&amp;', self::QFEEDS) . 's3cret', 'qfeeds', ['api_token' => 's3cret'],
				['credential' => 'qfeeds', 'url' => self::QFEEDS . '{api_token}']],
		];
	}

	#[DataProvider('converted')]
	public function testAKeyInACatalogSourceMovesToTheProvidersSet(string $source, string $set, array $values, array $cells): void
	{
		$other = self::row('https://free.example/list.txt', 'Free');
		config_set_path(self::DNSBL, self::group($other, self::row($source)));

		[$wrote, $log] = self::upgrade();

		$this->assertTrue($wrote);
		$this->assertSame([$set => $values], self::sets());
		$this->assertEquals(self::group($other, $cells + self::row($source)), config_get_path(self::DNSBL));
		$this->assertCount(1, $log);
		$this->assertStringContainsString("[ DNSBL | Paid | Feed ]", $log[0]);
		foreach ($values as $value) {
			$this->assertStringNotContainsString($value, $log[0], 'the log names no value');
		}
		$this->assertSame([], pfb_feed_credential_errors($cells + ['format' => 'auto', 'state' => 'Enabled', 'headers' => '', 'basic_user' => '', 'basic_password' => '']), 'the editor and Core accept the row');
		$this->assertSame([FALSE, []], self::upgrade(), 'a second upgrade finds nothing');
	}

	/** @return array<string, array{0: array<string, mixed>}> a row that stays as it is */
	public static function kept(): array
	{
		return [
			'the old placeholder'            => [self::row(self::QFEEDS . '_API_KEY_')],
			'the old login placeholder'      => [self::row('https://_API_KEY_@faf.bambenekconsulting.com/feeds/dga-feed.gz')],
			'a placeholder replaced in part' => [self::row(self::QFEEDS . '_API_KEY_s3cret')],
			'a login Core reads undecoded'   => [self::row('https://a%2Bb|c:pw@faf.bambenekconsulting.com/feeds/dga-feed.gz')],
			'a login with a broken escape'   => [self::row('https://a%zz%2B:pw@faf.bambenekconsulting.com/feeds/dga-feed.gz')],
			'a raw slash in a key of the path' => [self::row('https://data.phishtank.com/data/a/b/online-valid.csv.bz2')],
			'FLEX, which no set takes'       => [self::row(self::QFEEDS . 's3cret', 'Feed', 'Flex')],
			'a login without a password'     => [self::row('https://me@faf.bambenekconsulting.com/feeds/dga-feed.gz')],
			'a user with a colon'            => [self::row('https://m%3Ae:pw@faf.bambenekconsulting.com/feeds/dga-feed.gz')],
			'no key'                         => [self::row(self::QFEEDS)],
			'the template without its set'   => [self::row(self::QFEEDS . '{api_token}')],
			'another parameter after it'     => [self::row(self::QFEEDS . 's3cret&limit=9')],
			'another type'                   => [self::row('https://api.qfeeds.com/api?feed_type=mine&api_token=s3cret')],
			'a login on a feed without one'  => [self::row('https://me:pw@api.qfeeds.com/api?feed_type=malware_ip&api_token=s3cret')],
			'no encryption'                  => [self::row('http://api.qfeeds.com/api?feed_type=malware_ip&api_token=s3cret')],
			'a broken percent escape'        => [self::row(self::QFEEDS . 's3%zzcret')],
			'a key that config.xml cannot hold' => [self::row(self::QFEEDS . 's3%C3%A9')],
			'a key with a line break'        => [self::row(self::QFEEDS . 's3%0Acret')],
			'a format that takes no set'     => [self::row(self::QFEEDS . 's3cret', 'Feed', 'Enabled', 'rsync')],
			'a set already selected'         => [['credential' => 'mine'] + self::row(self::QFEEDS . 's3cret')],
			'the discontinued feed with no set' => [self::row('https://www.autoshun.org/download/?api_key=s3cret&format=csv')],
			'a custom feed'                  => [self::row('https://mine.example/list?key=s3cret')],
			'a source that is no text'       => [['url' => ['x']] + self::row('')],
		];
	}

	#[DataProvider('kept')]
	public function testAnyOtherFeedIsLeftAlone(array $row): void
	{
		config_set_path(self::V4, self::group($row));
		$this->assertSame([FALSE, []], self::upgrade());
		$this->assertSame(self::group($row), config_get_path(self::V4));
		$this->assertSame([], self::sets());
	}

	public function testFeedsOfOneProviderShareItsSetAndAnotherKeyStaysInItsSource(): void
	{
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 'stale', 'Old', 'Disabled'), self::row(self::QFEEDS . 's3cret', 'Ip')));
		config_set_path(self::V6, self::group(self::row(self::QFEEDS . 's3cret', 'Ip6', 'Disabled')));
		config_set_path(self::DNSBL, self::group(self::row(self::QFEEDS_DOMAINS . 's3cret', 'Domains'), self::row(self::QFEEDS_DOMAINS . 'second', 'Second')));

		[$wrote, $log] = self::upgrade();

		$this->assertTrue($wrote);
		$this->assertSame(['qfeeds' => ['api_token' => 's3cret']], self::sets(), 'the key of a feed in use comes before that of a disabled one');
		$template = ['credential' => 'qfeeds', 'url' => self::QFEEDS . '{api_token}'];
		$domains = ['credential' => 'qfeeds', 'url' => self::QFEEDS_DOMAINS . '{api_token}'];
		$this->assertEquals(self::group(self::row(self::QFEEDS . 'stale', 'Old', 'Disabled'), $template + self::row('', 'Ip')), config_get_path(self::V4));
		$this->assertEquals(self::group($template + self::row('', 'Ip6', 'Disabled')), config_get_path(self::V6));
		$this->assertEquals(self::group($domains + self::row('', 'Domains'), self::row(self::QFEEDS_DOMAINS . 'second', 'Second')), config_get_path(self::DNSBL));
		$this->assertCount(5, $log);
		$this->assertStringContainsString('[ DNSBL | Paid | Second ] keeps', $log[0], 'a key that stays in its source is named');
		$this->assertStringContainsString('[ IPv4 | Paid | Old ] keeps', $log[1]);
		$this->assertStringNotContainsString('second', $log[0]);
	}

	public function testTheKeyOfAFeedInADisabledGroupComesLast(): void
	{
		config_set_path(self::V4, [['action' => 'Disabled'] + self::group(self::row(self::QFEEDS . 'stale'))[0],
			...self::group(self::row(self::QFEEDS . 's3cret'))]);
		self::upgrade();
		$this->assertSame(['qfeeds' => ['api_token' => 's3cret']], self::sets());
	}

	public function testAProvidersSetIsAddedBesideTheStoredOnes(): void
	{
		$mine = ['id' => 'mine', 'item' => [['name' => 'key', 'value' => 'k']]];
		config_set_path(self::SETS, [$mine]);
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 's3cret')));
		self::upgrade();
		$this->assertSame([$mine, ['id' => 'qfeeds', 'item' => [['name' => 'api_token', 'value' => 's3cret']]]], config_get_path(self::SETS));
	}

	public function testAStoredSetKeepsItsValuesAndGetsOnlyTheMissingOne(): void
	{
		$mine = ['id' => 'mine', 'item' => [['name' => 'key', 'value' => 'k']]];
		$note = ['name' => 'note', 'value' => 'n'];
		config_set_path(self::SETS, [$mine, ['id' => 'qfeeds', 'item' => [$note, ['name' => 'api_token', 'value' => '']]],
			['id' => 'pulsedive', 'item' => [['name' => 'api_key', 'value' => 'other']]]]);
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 's3cret'), self::row('https://pulsedive.com/premium?key=s3cret&types=ip', 'Pulse')));

		$this->assertTrue(self::upgrade()[0]);

		$this->assertSame([$mine, ['id' => 'qfeeds', 'item' => [$note, ['name' => 'api_token', 'value' => 's3cret']]],
			['id' => 'pulsedive', 'item' => [['name' => 'api_key', 'value' => 'other']]]], config_get_path(self::SETS));
		$this->assertSame('https://pulsedive.com/premium?key=s3cret&types=ip', config_get_path(self::V4)[0]['row'][1]['url'], "a stored value is not replaced by the feed's");
	}

	public function testMalformedListsAreLeftAlone(): void
	{
		config_set_path(self::SETS, '');
		config_set_path(self::V4, '');
		config_set_path(self::V6, ['junk', ['row' => 'junk'], ['row' => ['junk', []]]]);
		$this->assertSame([FALSE, []], self::upgrade());
	}

	/** An upgrade that stops on one damaged value leaves the package half installed. */
	public function testADamagedValueStopsNoUpgrade(): void
	{
		config_set_path(self::SETS, ['junk', ['id' => 'qfeeds', 'item' => ['junk', ['name' => ['x'], 'value' => 'y']]]]);
		$damaged = ['format' => ['x']] + self::row(self::QFEEDS . 's3cret');
		config_set_path(self::V4, [['aliasname' => ['x'], 'row' => [$damaged, ['header' => ['x']] + self::row(self::QFEEDS . 's3cret')]]]);
		$this->assertCount(1, self::upgrade()[1]);
		$this->assertSame($damaged, config_get_path(self::V4)[0]['row'][0]);
		$this->assertSame(['id' => 'qfeeds', 'item' => [['name' => 'api_token', 'value' => 's3cret']]], config_get_path(self::SETS)[1]);
	}

	/** @return array<string, array{0: string}> */
	public static function syncing(): array
	{
		return ['to its own targets' => ['manual'], "through pfSense's HA sync" => ['auto']];
	}

	/** A peer that still runs an older version would receive a source it cannot read. */
	#[DataProvider('syncing')]
	public function testAFirewallThatSendsItsFeedsWaitsForTheAdministrator(string $mode): void
	{
		$feeds = self::group(self::row(self::QFEEDS . 's3cret'));
		config_set_path(self::SYNC, $mode);
		config_set_path(self::V4, $feeds);

		[$wrote, $log] = self::upgrade();

		$this->assertFalse($wrote);
		$this->assertSame($feeds, config_get_path(self::V4));
		$this->assertCount(1, $log);
		$this->assertStringContainsString('Feeds > Credentials', $log[0]);
		$this->assertStringNotContainsString('s3cret', $log[0]);

		$this->assertNull(pfb_feed_credentials_move(), 'the button converts');
		$this->assertSame(['qfeeds' => ['api_token' => 's3cret']], self::sets());
		$this->assertSame('qfeeds', config_get_path(self::V4)[0]['row'][0]['credential']);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'the sets and the feeds are stored together');
		$this->assertFileExists("{$this->dir}/pending");
		$this->assertSame([FALSE, []], self::upgrade(), 'nothing is left to announce');
	}

	public function testAFirewallThatSendsItsFeedsNamesThoseThatKeepTheirKey(): void
	{
		config_set_path(self::SYNC, 'auto');
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 's3cret'), self::row(self::QFEEDS . 'second', 'Second')));
		$log = implode('', self::upgrade()[1]);
		$this->assertStringContainsString('[ IPv4 | Paid | Second ] keeps', $log);
		$this->assertStringContainsString('1 feed(s)', $log);
	}

	public function testAFirewallWithSyncOffConverts(): void
	{
		config_set_path(self::SYNC, 'disabled');
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 's3cret')));
		$this->assertTrue(self::upgrade()[0]);
	}

	public function testAMoveThatCouldNotBeWrittenSaysSo(): void
	{
		config_set_path(self::V4, self::group(self::row(self::QFEEDS . 's3cret')));
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$this->assertStringContainsString('could not be written', (string) pfb_feed_credentials_move());
		$this->assertFileDoesNotExist("{$this->dir}/pending");
	}

	public function testTheMoveWithNothingToMoveStoresNothing(): void
	{
		$this->assertNotNull(pfb_feed_credentials_move());
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/**
	 * Moved by the button, after the upgrade gave the feeds their IDs: one that has exactly the source of its catalog feed now follows it from
	 * then on. Another feed with that address, also of another type, does not take its place.
	 */
	public function testAFeedOfTheCatalogTakesItsSourceFromThereOnceItsKeyMoved(): void
	{
		$GLOBALS['pfb']['feeds'] = "{$this->dir}/feeds.bundle";
		$feed = static fn(string $id, array $more = []): array => ['id' => $id, 'header' => $id, 'url' => 'https://paid.example/{token}', 'credential' => 'paid'] + $more;
		$group = static fn(array ...$feeds): array => ['G' => ['description' => ['i18n' => 'd'], 'cron' => 'EveryDay', 'feeds' => $feeds]];
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle([
			'credentials' => ['paid' => ['label' => ['i18n' => 'd'], 'register' => 'https://paid.example/', 'fields' => ['token' => ['label' => ['i18n' => 'd'], 'secret' => TRUE]]]],
			'ipv4' => $group($feed('first'), $feed('second', ['script' => 'ip_pre_pfB_New.star']), ['url' => 'https://other.example/'] + $feed('other')),
			'ipv6' => $group($feed('six')), 'dnsbl' => []], ['en' => ['d' => 'D']]));
		$old = ['id' => '0b9c5e6e-7d3f-4c55-9d0e-6a1f2b3c4d5e'] + self::row('https://paid.example/s3cret');
		$cases = [
			'its script is the catalog\'s'    => [self::V4, ['catalog_feed' => 'second', 'script_pre' => 'ip_pre_pfB_New.star'], ['catalog_source' => 'on', 'catalog_script' => 'on']],
			'a script of its own'             => [self::V4, ['catalog_feed' => 'second', 'script_pre' => 'ip_pre_a.star'], ['catalog_source' => 'on']],
			'the script of an older catalog'  => [self::V4, ['catalog_feed' => 'second', 'script_pre' => 'ip_pre_pfB_Old.star', 'catalog_script' => 'on'], ['catalog_source' => 'on']],
			'IPv6'                            => [self::V6, ['catalog_feed' => 'six'], ['catalog_source' => 'on', 'catalog_script' => 'on']],
			'a variant of a feed elsewhere'   => [self::V4, ['catalog_feed' => 'other'], []],
			'a feed of the user'              => [self::V4, [], []],
			'an ID the catalog lacks'         => [self::V4, ['catalog_feed' => 'gone'], []],
		];
		foreach ($cases as $case => [$path, $cells, $gets]) {
			[$changed] = pfb_feed_credentials_convert([$path => self::group($cells + $old)]);
			$this->assertEquals($gets + $cells + ['url' => 'https://paid.example/{token}', 'credential' => 'paid'] + $old, $changed[$path][0]['row'][0], $case);
		}
	}
}
