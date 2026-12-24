<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #4983 -- the feeds catalog's credential sets: a renamed field, the row that adding a feed
 * makes, and which stored feed is which catalog feed.
 */
#[CoversFunction('pfb_catalog_credentials')]
#[CoversFunction('pfb_catalog_feed_row')]
#[CoversFunction('pfb_catalog_feed_url')]
#[CoversFunction('pfb_credential_set_fields')]
#[CoversFunction('pfb_core_credentials_settings')]
#[CoversFunction('convert_feeds_json')]
final class FeedCatalogCredentialsTest extends TestCase
{
	private const SETS = 'installedpackages/pfblockerngcredentials/config';
	private const SHIPPED = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/core/share/feeds.bundle';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_catalog_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb'] = ['log' => "{$this->dir}/p.log", 'errlog' => "{$this->dir}/e.log", 'runlog' => '',
			'pending_marker' => "{$this->dir}/pending", 'core_settings_failed' => "{$this->dir}/failed",
			'feeds' => "{$this->dir}/feeds.bundle"] + $this->priorPfb;
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle(['credentials' => ['paid' => [
			'label' => ['i18n' => 'paid'], 'register' => 'https://paid.example/join',
			'fields' => ['token' => ['label' => ['i18n' => 'paid.token'], 'secret' => TRUE, 'was' => ['api_key', 'key']],
				'user' => ['label' => ['i18n' => 'paid.user'], 'secret' => FALSE]]]]], ['en' => ['paid' => 'Paid', 'paid.token' => 'Token', 'paid.user' => 'User']]));
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_args']);
		rmdir_recursive($this->dir);
	}

	private function store(array $values): void
	{
		config_set_path(self::SETS, [['id' => 'paid', 'item' => array_map(
			static fn(string $name, string $value): array => ['name' => $name, 'value' => $value], array_keys($values), $values)]]);
	}

	/** @return array<string, array{0: array<string, string>, 1: array<string, string>}> the stored values, what Core then reads */
	public static function renames(): array
	{
		return [
			'stored under its old name' => [['api_key' => 'k'], ['api_key' => 'k', 'token' => 'k', 'key' => 'k']],
			'stored under its new name, for a feed that still has the old one' => [['token' => 'k'], ['token' => 'k', 'api_key' => 'k', 'key' => 'k']],
			'stored under both' => [['key' => 'old', 'token' => 'new'], ['key' => 'old', 'token' => 'new', 'api_key' => 'new']],
			'stored under two old names, where the catalog\'s first one counts, as in Core' => [['key' => 'older', 'api_key' => 'old'],
				['key' => 'older', 'api_key' => 'old', 'token' => 'old']],
			'not stored' => [['user' => 'u'], ['user' => 'u']],
		];
	}

	/** A renamed field works without a configuration write, by either name. */
	#[DataProvider('renames')]
	public function testARenamedFieldIsReadByEitherName(array $stored, array $want): void
	{
		$this->store($stored);
		$this->assertSame($want, pfb_credential_sets()['paid']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** Core may use a newer catalog than the package's. */
	public function testARenameOfTheCatalogThatCoreServesIsApplied(): void
	{
		$this->store(['api_key' => 'k']);
		$GLOBALS['pfb_test_core_call'] = static fn(): array => ['status' => 200, 'error' => NULL, 'body' => ['texts' => [],
			'catalog' => ['credentials' => ['paid' => ['fields' => ['secret' => ['was' => ['api_key']]]]]]]];
		try {
			$this->assertSame(['api_key' => 'k', 'secret' => 'k'], pfb_credential_sets()['paid']);
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}
	}

	/** The editor was drawn from a catalog that renames api_key to token, which Core no longer uses: a blank token must not drop the stored key. */
	public function testASaveThatWouldKeepAValueThatIsGoneIsRefused(): void
	{
		$this->store(['api_key' => 'k']);
		file_put_contents("{$this->dir}/feeds.bundle", pfb_test_feeds_bundle(['credentials' => []], []));
		$post = ['loaded' => 'paid', 'id' => 'paid', 'stored' => 'api_key token', 'name-0' => 'token', 'value-0' => ''];
		$this->assertStringContainsString('token', implode(pfb_credential_set_save($post)));
		$this->assertSame(['api_key' => 'k'], pfb_credential_sets()['paid']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		// a field that was empty on the page, a new value and Clear lose nothing
		$this->assertSame([], pfb_credential_set_save(['stored' => 'api_key', 'name-1' => 'api_key', 'value-1' => ''] + $post));
		$this->assertEquals(['token' => '', 'api_key' => 'k'], pfb_credential_sets()['paid']);
		$this->assertSame([], pfb_credential_set_save(['clear-0' => 'on'] + $post));
		$this->assertSame([], pfb_credential_set_save(['value-0' => 'new'] + $post));
		$this->assertSame(['token' => 'new'], pfb_credential_sets()['paid']);
	}

	/** Without a catalog entry of its name, a set is read as it is stored. */
	public function testASetTheCatalogDoesNotHaveIsReadAsStored(): void
	{
		config_set_path(self::SETS, [['id' => 'mine', 'item' => [['name' => 'api_key', 'value' => 'k']]]]);
		$this->assertSame(['mine' => ['api_key' => 'k']], pfb_credential_sets());
		$this->assertSame(['api_key' => NULL], pfb_credential_set_fields('mine', ['api_key' => 'k']));
	}

	/** The editor shows the catalog's fields, a missing one among them, then a stored one it has no more; an old name is not a field. */
	public function testTheFieldsOfASetAreThoseOfTheCatalogThenTheStoredOnes(): void
	{
		$catalog = pfb_catalog_credentials()['paid']['fields'];
		$this->store(['retired' => 'r', 'api_key' => 'k']);
		$this->assertSame(['token' => $catalog['token'], 'user' => $catalog['user'], 'retired' => NULL],
			pfb_credential_set_fields('paid', pfb_credential_sets()['paid']));
		$this->assertSame($catalog, pfb_credential_set_fields('paid', []));
	}

	/** A save of the editor's rows moves a renamed field's value to its new name. */
	public function testASaveKeepsARenamedFieldsValue(): void
	{
		$this->store(['api_key' => 'k']);
		$this->assertSame([], pfb_credential_set_save(['loaded' => 'paid', 'id' => 'paid', 'name-0' => 'token', 'value-0' => '', 'name-1' => 'user', 'value-1' => 'u']));
		$this->assertSame(['token' => 'k', 'user' => 'u'], array_column(config_get_path(self::SETS . '/0/item'), 'value', 'name'));
	}

	/** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}> a catalog feed, the row that adding it makes */
	public static function feeds(): array
	{
		return [
			'open'    => [['url' => 'https://a.example/l', 'header' => 'A', 'info' => 'x'], ['state' => 'Disabled', 'url' => 'https://a.example/l', 'header' => 'A']],
			'a field' => [['url' => 'https://a.example/{token}', 'header' => 'A', 'credential' => 'paid'],
				['state' => 'Disabled', 'url' => 'https://a.example/{token}', 'header' => 'A', 'credential' => 'paid']],
			'Basic'   => [['url' => 'https://a.example/l', 'header' => 'A', 'credential' => 'paid', 'basic' => ['user', 'token']],
				['state' => 'Disabled', 'url' => 'https://a.example/l', 'header' => 'A', 'credential' => 'paid', 'basic_user' => 'user', 'basic_password' => 'token']],
			'headers' => [['url' => 'https://a.example/l', 'header' => 'A', 'credential' => 'paid', 'headers' => ['Key' => '{token}', 'X-B' => 'b']],
				['state' => 'Disabled', 'url' => 'https://a.example/l', 'header' => 'A', 'credential' => 'paid',
					'headers' => ['item' => [['name' => 'Key', 'value' => '{token}'], ['name' => 'X-B', 'value' => 'b']]]]],
			'none'    => [[], ['state' => 'Disabled', 'url' => '', 'header' => '']],
		];
	}

	#[DataProvider('feeds')]
	public function testAnAddedFeedIsDisabledAndUsesItsCredentialSet(array $feed, array $row): void
	{
		$this->assertSame($row, pfb_catalog_feed_row($feed));
	}

	/** Every shipped feed of a credential set can be enabled once the set has its values: the Groups page accepts its row. */
	public function testEveryShippedFeedOfACredentialSetIsAccepted(): void
	{
		$GLOBALS['pfb']['feeds'] = self::SHIPPED;
		foreach (pfb_catalog_credentials() as $id => $set) {
			config_set_path(self::SETS . '/' . count(config_get_path(self::SETS, [])), ['id' => $id, 'item' => array_map(
				static fn(string $name): array => ['name' => $name, 'value' => 'v'], array_keys($set['fields']))]);
		}
		$checked = 0;
		foreach (array_diff_key(convert_feeds_json(), ['count' => 0]) as $groups) {
			foreach ($groups as $group) {
				foreach ($group['feeds'] as $feed) {
					foreach ([$feed, ...$feed['alternate'] ?? []] as $one) {
						if (isset($one['credential'])) {
							$row = ['state' => 'Enabled'] + pfb_catalog_feed_row($one) + ['format' => 'auto', 'basic_user' => '', 'basic_password' => '', 'headers' => ''];
							$this->assertSame([], pfb_feed_credential_errors($row), $one['header']);
							$this->assertNotSame('', $one['register'], $one['header']);
							$checked++;
						}
					}
				}
			}
		}
		$this->assertGreaterThan(0, $checked);
	}

	/** The credential sets are no feed category, and a feed of one links to the set's registration page. */
	public function testTheCatalogsFeedsCarryTheRegistrationPageOfTheirSet(): void
	{
		$GLOBALS['pfb']['feeds'] = self::SHIPPED;
		$info = convert_feeds_json();
		$this->assertSame(['ipv4', 'ipv6', 'dnsbl', 'count'], array_keys($info));
		$phish = array_column($info['dnsbl']['Phishing']['feeds'], NULL, 'header')['PhishTank'];
		$this->assertArrayNotHasKey('register', $phish);
		$this->assertSame('https://www.phishtank.com/register.php', $phish['alternate'][0]['register']);
	}

	/** The setup wizard enables what it installs, so it leaves out each feed that waits for credentials. */
	public function testTheWizardInstallsNoFeedThatNeedsCredentials(): void
	{
		if (!function_exists('pfb_wizard_group_rows')) {
			eval(pfb_test_page_region('src/usr/local/www/wizards/pfblockerng_wizard.inc', 'function pfb_wizard_group_rows(', '// issue #3539: the DNSBL settings section'));
		}
		$GLOBALS['pfb']['feeds'] = self::SHIPPED;
		$catalog = pfb_feeds_catalog();
		$paid = $installed = [];
		foreach (array_merge(...array_map('array_values', [$catalog['ipv4'], $catalog['ipv6'], $catalog['dnsbl']])) as $group) {
			$paid = [...$paid, ...array_column(array_filter($group['feeds'], static fn(array $feed): bool => isset($feed['credential'])), 'header')];
			$installed = [...$installed, ...array_column(pfb_wizard_group_rows($group), 'header')];
		}
		$this->assertContains('QFeeds_Malware_IP', $paid);
		$this->assertNotSame([], $installed);
		$this->assertSame([], array_intersect($paid, $installed));
	}

	/** @return array<string, array{0: string, 1: string, 2: string}> a stored source, a catalog feed's, the source as compared to it */
	public static function sources(): array
	{
		$query = 'https://a.example/api?type=ip&token={token}';
		$tail = 'https://a.example/?key={key}&types=ip';
		$path = 'https://a.example/data/{key}/list.bz2';
		$basic = 'https://a.example/list.txt';
		return [
			'the template itself'       => [$query, $query, $query],
			'a key in the query'        => ['https://a.example/api?type=ip&token=s3cret', $query, $query],
			'the old placeholder'       => ['https://a.example/api?type=ip&token=_API_KEY_', $query, $query],
			'a key before the tail'     => ['https://a.example/?key=s%2F3&types=ip', $tail, $tail],
			'a key the catalog still marks the old way' => ['https://a.example/?key=s3cret&format=csv', 'https://a.example/?key=_API_KEY_&format=csv', 'https://a.example/?key=_API_KEY_&format=csv'],
			'a key in the path'         => ['https://a.example/data/s3cret/list.bz2', $path, $path],
			'a parameter added after the key' => ['https://a.example/api?type=ip&token=s3cret&limit=9', $query, $query],
			'text after the path'       => ['https://a.example/data/s3cret/list.bz2.old', $path, 'https://a.example/data/s3cret/list.bz2.old'],
			'a login'                   => ['https://me:s3cret@a.example/list.txt', $basic, $basic],
			'the old login placeholder' => ['https://_API_KEY_@a.example/list.txt', $basic, $basic],
			'over http'                 => ['http://me:s3cret@a.example/list.txt', $basic, 'http://a.example/list.txt'],
			'another type'              => ['https://a.example/api?type=domain&token=s3cret', $query, 'https://a.example/api?type=domain&token=s3cret'],
			'a path that names the host' => ['https://b.example/x@a.example/list.txt', $basic, 'https://b.example/x@a.example/list.txt'],
			'another host'              => ['https://b.example/list.txt', $basic, 'https://b.example/list.txt'],
			'the feed without a key'    => ['https://a.example/data/list.bz2', $path, 'https://a.example/data/list.bz2'],
			'a local file'              => ['/var/db/x.txt', '/var/db/x.txt', '/var/db/x.txt'],
		];
	}

	#[DataProvider('sources')]
	public function testAStoredFeedWithItsKeyInTheSourceIsItsCatalogFeed(string $stored, string $catalog, string $want): void
	{
		$this->assertSame($want, pfb_catalog_feed_url($stored, $catalog));
	}
}
