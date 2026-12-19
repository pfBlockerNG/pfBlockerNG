<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #4983: the settings adapter's read-only `credentials` projection and the feed fields that use a credential set, held to the
 * parity fixture tests/core/fixtures/settings_credentials_parity.json, which go/pfb_core/settings passes too.
 *   - `sets`: the sets config.xml holds (`stored`) and what the adapter answers for them (`native`).
 *   - `rows`: a group's stored row and the feed the adapter answers for it (NULL: the row does not project).
 *   - `feeds`: a native feed and whether a write may hold it.
 */
#[CoversFunction('pfb_core_credentials_settings')]
#[CoversFunction('pfb_core_feed_credential_fault')]
#[CoversFunction('pfb_core_feed_group_patch')]
#[CoversFunction('pfb_feed_rows_keep_credentials')]
final class CoreSettingsCredentialsParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_credentials_parity.json';
	private const SETS = 'installedpackages/pfblockerngcredentials/config';
	private const GROUPS = 'installedpackages/pfblockernglistsv4/config';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_credentials_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_lock_events'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_lock_events'], $GLOBALS['pfb_test_write_config_calls']);
		rmdir_recursive($this->dir);
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	private static function cases(string $kind): array
	{
		$cases = [];
		foreach (json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR)[$kind] as $case) {
			$cases[$case['id']] = [$case];
		}
		return $cases;
	}

	public static function sets(): array
	{
		return self::cases('sets');
	}

	public static function rows(): array
	{
		return self::cases('rows');
	}

	public static function feeds(): array
	{
		return self::cases('feeds');
	}

	/** @return array<string, mixed> what the adapter's read answers */
	private function read(): array
	{
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read']);
		$this->assertArrayHasKey('settings', $reply, json_encode($reply));
		return $reply;
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('sets')]
	public function testTheAdapterReadsTheFixturesSetsAndTakesThemBack(array $case): void
	{
		if ($case['stored'] !== NULL) {
			config_set_path(self::SETS, $case['stored']);
		}

		$read = $this->read();

		$this->assertSame(['sets' => $case['native']], $read['settings']['credentials'], $case['description']);
		$written = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']]);
		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $written);
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('rows')]
	public function testTheAdapterReadsTheFixturesRow(array $case): void
	{
		config_set_path(self::GROUPS, [['aliasname' => 'G', 'row' => [$case['stored']]]]);

		$this->assertSame($case['native'] === NULL ? [] : [$case['native']], $this->read()['settings']['feeds/ipv4']['groups'][0]['feeds']);
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('feeds')]
	public function testTheAdapterGivesTheFixturesVerdictOnAFeed(array $case): void
	{
		$faults = pfb_core_feed_faults($case['feed'], 'ipv4', 'f');
		$this->assertSame($case['valid'], $faults === [], json_encode($faults));
	}

	/** A write stores a feed's credential fields in its row, and a later one that takes the set away clears them. */
	public function testAWriteStoresAndClearsAFeedsCredentialFields(): void
	{
		config_set_path(self::GROUPS, [['aliasname' => 'G', 'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feed.example/list', 'header' => 'F', 'own' => 'x']]]]);
		$write = function (array $fields): void {
			$read = $this->read();
			$settings = $read['settings'];
			$settings['feeds/ipv4']['groups'][0]['feeds'][0] = array_replace($settings['feeds/ipv4']['groups'][0]['feeds'][0], $fields);
			$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);
			$this->assertArrayNotHasKey('error', $reply, json_encode($reply));
			$this->assertSame($settings['feeds/ipv4'], $this->read()['settings']['feeds/ipv4'], 'what was written reads back');
		};
		$row = static fn(): array => config_get_path(self::GROUPS . '/0/row/0');

		$write(['credential' => 's', 'basicUser' => 'username', 'basicPassword' => 'password', 'headers' => [['name' => 'X-Key', 'value' => '{key}']]]);
		$this->assertSame(['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feed.example/list', 'header' => 'F', 'own' => 'x', 'credential' => 's',
			'basic_user' => 'username', 'basic_password' => 'password', 'headers' => ['item' => [['name' => 'X-Key', 'value' => '{key}']]]], $row());

		$write(['credential' => '0', 'basicUser' => '0', 'basicPassword' => '0', 'headers' => []]);
		$this->assertSame(['0', '0', '0', ''], [$row()['credential'], $row()['basic_user'], $row()['basic_password'], $row()['headers']], '0 is a name like any other');

		$write(['credential' => '', 'basicUser' => '', 'basicPassword' => '', 'headers' => []]);
		$this->assertSame(['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feed.example/list', 'header' => 'F', 'own' => 'x', 'credential' => '',
			'basic_user' => '', 'basic_password' => '', 'headers' => ''], $row());
	}

	/** A value that is not UTF-8 reads as none: one such byte would leave the whole reply without its JSON. */
	public function testAValueThatIsNotUtf8ReadsAsNone(): void
	{
		config_set_path(self::SETS, [['id' => 's', 'item' => [['name' => 'key', 'value' => "a\xff"]]]]);

		$this->assertSame(['sets' => [['id' => 's', 'values' => [['name' => 'key', 'value' => '']]]]], $this->read()['settings']['credentials']);
	}

	/** The Groups page posts its rows sorted, under new indexes: a credential set stays with its feed, by header or else by url, and reaches no other. */
	public function testAGroupsPageSaveKeepsEachCredentialSetWithItsFeed(): void
	{
		$set = ['credential' => 'paid', 'basic_user' => 'user', 'headers' => ['item' => [['name' => 'X-Key', 'value' => '{key}']]]];
		$row = static fn(string $header, string $url): array => ['format' => 'auto', 'state' => 'Enabled', 'url' => $url, 'header' => $header];
		config_set_path(self::GROUPS, [['aliasname' => 'G', 'row' => [$row('Zeta', 'https://paid.example/{key}') + $set, $row('Alpha', 'https://other.example/list'),
			$row('Gone', 'https://gone.example/{key}') + ['credential' => 'third'], $row('Off', 'https://off.example/list'),
			$row('Beta', 'https://old.example/{key}') + ['credential' => 'second']]]]);
		$post = [];
		foreach ([$row('Alpha', 'https://other.example/list'), $row('Renamed', 'https://old.example/{key}'), $row('New', 'https://new.example/list'), $row('Zeta', 'https://paid.example/{key}')] as $i => $posted) {
			foreach ($posted as $key => $value) {
				$post["{$key}-{$i}"] = $value;
			}
		}
		$priorPost = $_POST;
		$_POST = $post;
		try {
			pfb_test_page_eval(pfb_test_page_region('src/usr/local/www/pfblockerng/pfblockerng_category_edit.php', 'config_set_path("installedpackages/{$conf_type}/config/{$rowid}/custom", base64_encode($_POST[\'custom\'] ?? \'\'));',
				'// Remove unused xml tag'), ['conf_type' => 'pfblockernglistsv4', 'rowid' => 0]);
		} finally {
			$_POST = $priorPost;
		}

		$this->assertEquals([$row('Alpha', 'https://other.example/list'), $row('Renamed', 'https://old.example/{key}') + ['credential' => 'second'],
			$row('New', 'https://new.example/list'), $row('Zeta', 'https://paid.example/{key}') + $set], config_get_path(self::GROUPS . '/0/row'));
	}

	/** @return array<string, array{0: list<array<string, string>>, 1: list<array<string, string>>, 2: list<?string>}> */
	public static function savedRows(): array
	{
		$row = static fn(string $header, string $url, string $format = 'auto'): array => ['format' => $format, 'header' => $header, 'url' => $url];
		$paid = $row('F', 'https://paid.example/{key}') + ['credential' => 's'];
		return [
			'another source on the same server, which may redirect' => [[$paid], [$row('F', 'https://paid.example/redirect?to=https://other.example/{key}')], [NULL]],
			'a source on another server' => [[$paid], [$row('F', 'https://other.example/{key}')], [NULL]],
			'a source on another port' => [[$paid], [$row('F', 'https://paid.example:8443/{key}')], [NULL]],
			'a source with a login of its own' => [[$paid], [$row('F', 'https://u:p@paid.example/{key}')], [NULL]],
			'a format that takes no set' => [[$paid], [$row('F', 'https://paid.example/{key}', 'rsync')], [NULL]],
			'a header stored twice, the set first' => [[$paid, $row('F', 'https://paid.example/free')],
				[$row('F', 'https://paid.example/free'), $row('F', 'https://paid.example/{key}')], [NULL, 's']],
			'a header stored twice, the set last' => [[$row('F', 'https://paid.example/free'), $paid],
				[$row('F', 'https://paid.example/{key}'), $row('F', 'https://paid.example/free')], ['s', NULL]],
			'a feed renamed to a removed one' => [[$row('A', 'https://paid.example/a') + ['credential' => 'old'], $paid], [$row('A', 'https://paid.example/{key}')], ['s']],
			'a header given to another feed' => [[['url' => 'https://h.example/private', 'credential' => 'one'] + $row('A', ''), ['url' => 'https://h.example/public', 'credential' => 'two'] + $row('B', '')],
				[$row('C', 'https://h.example/private'), $row('A', 'https://h.example/public')], ['one', 'two']],
			'a copy of the source under a new header' => [[$paid], [$row('F', 'https://paid.example/{key}'), $row('G', 'https://paid.example/{key}')], ['s', NULL]],
		];
	}

	/** A save gives a set only to the row that is its feed still, with the same source: a secret never goes where the set was not given for. */
	#[DataProvider('savedRows')]
	public function testASavedRowKeepsItsCredentialSetOnlyWhileItIsTheSameFeed(array $was, array $rows, array $want): void
	{
		$this->assertSame($want, array_map(static fn(array $row): ?string => $row['credential'] ?? NULL, pfb_feed_rows_keep_credentials($was, $rows)));
	}

	/** Core cannot change a set, and the refusal names no value. */
	public function testAWriteThatChangesASetIsRefusedWithoutItsValue(): void
	{
		config_set_path(self::SETS, [['id' => 's', 'item' => [['name' => 'key', 'value' => 's3cret']]]]);
		$read = $this->read();
		$settings = $read['settings'];
		$settings['credentials']['sets'][0]['values'][0]['value'] = 'other';

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame(['credentials.sets'], array_column($reply['error']['fieldErrors'], 'field'));
		$this->assertStringNotContainsString('s3cret', json_encode($reply));
		$this->assertSame([['id' => 's', 'item' => [['name' => 'key', 'value' => 's3cret']]]], config_get_path(self::SETS));
	}

	/** The sets stay on this node: no scope of the sync sends their section. */
	public function testTheSyncSendsNoCredentialSet(): void
	{
		foreach ([pfblockerng_sync_sections(TRUE), pfblockerng_sync_sections(FALSE), pfb_sync_policy_sections()] as $sections) {
			$this->assertNotContains('pfblockerngcredentials', $sections);
		}
	}
}
