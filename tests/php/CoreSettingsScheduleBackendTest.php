<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3941: the settings adapter reads and writes Core's `schedule` projection (the scheduler's inputs: General's schedule and
 * the Blacklist's updates) in config.xml by merging, never by rewriting:
 *   - only the config.xml keys whose native value differs from what the read gives are written, in the one write_config() of the
 *     other projections; an unchanged write is a no-op;
 *   - a provider is matched by id; one Core leaves out of its list is left as it is, and one that names no provider
 *     of config.xml is invalid_argument naming the field, changing nothing: Core cannot create them here;
 *   - a provider's `selected` adds its id to blacklist_selected (appended) or removes it, keeping the order of the others.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_schedule_faults')]
#[CoversFunction('pfb_core_schedule_merge')]
final class CoreSettingsScheduleBackendTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const GEN = 'installedpackages/pfblockerng/config/0';
	private const BLACKLIST = 'installedpackages/pfblockerngblacklist';
	private const MESSAGE = '[pfBlockerNG] pfBlockerNG Core saved the settings';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_schedule_backend_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->arrange();
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
	}

	/** config.xml: General's schedule and a Blacklist whose provider ut1 and ut2 are selected, in that order of the list. */
	private function arrange(array $over = []): void
	{
		$sections = $over + [
			self::GEN => ['pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '3', 'pfb_schedule_hour' => '2', 'pfb_schedule_minute' => '15'],
			self::BLACKLIST => ['blacklist_enable' => 'Enable', 'blacklist_freq' => 'EveryDay', 'blacklist_selected' => 'ut2,ut1', 'blacklist_lang' => 'EN', 'item' => [
				['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/ut1', 'size' => '1'],
				['xml' => 'ut2', 'title' => 'UT2', 'feed' => 'https://example.org/ut2'],
				['xml' => 'ut3', 'title' => 'UT3', 'feed' => 'https://example.org/ut3'],
				['xml' => 'shalla', 'title' => 'Shallalist', 'feed' => 'https://example.org/shalla'],
			]],
		];
		foreach ($sections as $path => $value) {
			config_set_path($path, $value);
		}
		$this->configXmlOnDisk();
	}

	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** @return array<string, mixed> */
	private function read(): array
	{
		$reply = $this->backend(['version' => 1, 'op' => 'read']);
		$this->assertArrayHasKey('schedule', $reply['settings'] ?? [], 'the read answers the schedule projection: ' . json_encode($reply));
		return $reply;
	}

	/** @return array<string, mixed> Core's write of the read with $change applied to its `schedule` */
	private function writeSchedule(callable $change): array
	{
		$read = $this->read();
		$settings = $read['settings'];
		$settings['schedule'] = $change($settings['schedule']);
		return $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);
	}

	/** @return array<string, scalar> every leaf of config.xml by its path */
	private static function leaves(array $config, string $prefix = ''): array
	{
		$out = [];
		foreach ($config as $key => $value) {
			is_array($value) ? $out += self::leaves($value, "{$prefix}{$key}/") : $out["{$prefix}{$key}"] = $value;
		}
		return $out;
	}

	/** @return array<string, array{0: mixed, 1: mixed}> path => [before, after] for the leaves that differ, added or removed ones included (NULL) */
	private static function changes(array $before, array $after): array
	{
		$a = self::leaves($before);
		$b = self::leaves($after);
		$out = [];
		foreach (array_unique(array_merge(array_keys($a), array_keys($b))) as $path) {
			if (($a[$path] ?? NULL) !== ($b[$path] ?? NULL)) {
				$out[$path] = [$a[$path] ?? NULL, $b[$path] ?? NULL];
			}
		}
		ksort($out);
		return $out;
	}

	/** @param array<string, array{0: mixed, 1: mixed}> $expected */
	private function assertWrittenOnly(array $expected, array $before, array $reply): void
	{
		$this->assertSame(['version' => 1, 'revision' => $this->read()['revision']], $reply, 'the reply is the revision config.xml projects now');
		$this->assertSame([self::MESSAGE], $GLOBALS['pfb_test_write_config_calls'], 'one write_config(), with the Core message');
		$this->assertFileExists("{$this->dir}/pending", 'the change applies on the next Update');
		$this->assertSame($this->disk, $GLOBALS['config'], 'what was written is what config.xml holds');
		ksort($expected);
		$this->assertSame($expected, self::changes($before, $GLOBALS['config']), 'exactly these keys of config.xml changed');
	}

	private function assertNothingWritten(array $before, string $why): void
	{
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], "{$why}: write_config() was called");
		$this->assertSame([], self::changes($before, $GLOBALS['config']), "{$why}: config.xml changed");
		$this->assertFileDoesNotExist("{$this->dir}/pending", "{$why}: pending changes were marked");
	}

	// ----- the read -----

	public function testTheReadAnswersTheScheduleOfConfigXmlAndTheRevisionCoversIt(): void
	{
		$read = $this->read();

		$this->assertSame(['dns', 'feeds/ipv4', 'feeds/ipv6', 'feeds/dnsbl', 'schedule', 'ingest', 'policy/ip', 'feeds/geoip', 'policy/dnsbl', 'extras', 'hooks', 'maintenance', 'pfbdns', 'crowdsec', 'events', 'spoa', 'credentials', 'policy/clients'], array_keys($read['settings']));
		$this->assertSame([
			'scheduledUpdates' => TRUE, 'weekday' => 3, 'hour' => 2, 'minute' => 15,
			'categoryUpdates' => TRUE, 'categoryFrequency' => 'EveryDay',
			'categoryProviders' => [
				['id' => 'ut1', 'selected' => TRUE, 'title' => 'UT1', 'feed' => 'https://example.org/ut1', 'username' => '', 'password' => ''],
				['id' => 'ut2', 'selected' => TRUE, 'title' => 'UT2', 'feed' => 'https://example.org/ut2', 'username' => '', 'password' => ''],
				['id' => 'ut3', 'selected' => FALSE, 'title' => 'UT3', 'feed' => 'https://example.org/ut3', 'username' => '', 'password' => ''],
			],
		], $read['settings']['schedule'], 'the Shallalist provider is not projected');
		foreach ([['weekday', 4], ['scheduledUpdates', FALSE], ['categoryFrequency', 'Weekly']] as [$field, $value]) {
			$moved = $read['settings'];
			$moved['schedule'][$field] = $value;
			$this->assertNotSame($read['revision'], pfb_core_settings_revision($moved), "{$field} moves the revision");
		}
		$GLOBALS['config'] = $this->disk;
		config_set_path(self::GEN . '/pfb_schedule_hour', '9');
		$this->assertNotSame($read['revision'], $this->read()['revision'], 'a config.xml change of the schedule moves the revision');
	}

	public function testAProviderRepeatedInTheBlacklistProjectsOnceAndAMalformedOneNotAtAll(): void
	{
		$this->arrange([self::BLACKLIST => ['item' => [
			['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/ut1'],
			['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/second'],
			['xml' => 'a,b', 'title' => 'Comma', 'feed' => 'https://example.org/c'],
			['xml' => '0', 'title' => 'Zero', 'feed' => 'https://example.org/z'],
			['xml' => 'markup', 'title' => 'Markup', 'feed' => 'https://example.org/m'],
			['xml' => 'ut4', 'title' => 'UT4', 'feed' => 'https://example.org/ut4'],
			['xml' => 'break', 'title' => 'Break', 'feed' => 'https://example.org/b', 'username' => 'u', 'password' => "a\nb"],
			['xml' => 'nontext', 'title' => 'NonText', 'feed' => 'https://example.org/n', 'username' => ['u'], 'password' => 'p'],
			['xml' => 'tab', 'title' => "T\tab", 'feed' => 'https://example.org/t'],
			['xml' => 'feedbreak', 'title' => 'FeedBreak', 'feed' => "https://example.org/f\n"],
			['xml' => 'badutf', 'title' => 'Bad', 'feed' => 'https://example.org/bad', 'username' => '', 'password' => "p\xff"],
			['xml' => 'bom', 'title' => 'Bom', 'feed' => 'https://example.org/bom', 'username' => '', 'password' => "\u{FEFF}p"],
			['xml' => 'format', 'title' => 'Format', 'feed' => 'https://example.org/fmt', 'username' => "u\u{200D}", 'password' => "p\u{E000}"],
		]]]);

		$providers = $this->read()['settings']['schedule']['categoryProviders'];

		$this->assertSame(['ut1', 'markup', 'ut4', 'format'], array_column($providers, 'id'),
			'a title, feed, username or password holding a control character, a BOM or invalid UTF-8 leaves its provider out; the GUI\'s format and private-use characters do not (#1723)');
		$this->assertSame('https://example.org/ut1', $providers[0]['feed'], 'the first of a repeated id');
	}

	// ----- the write -----

	public function testAnUnchangedWriteIsANoOp(): void
	{
		$read = $this->read();
		$before = $GLOBALS['config'];

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $read['settings']]);

		$this->assertSame(['version' => 1, 'revision' => $read['revision']], $reply);
		$this->assertNothingWritten($before, 'an unchanged write');
	}

	public function testAStoredValueTheReadNormalizesStaysUntilCoreChangesIt(): void
	{
		$this->arrange([self::GEN => ['pfb_schedule_weekday' => 'x']]);
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static fn(array $s): array => $s);

		$this->assertSame(['version' => 1, 'revision' => $this->read()['revision']], $reply);
		$this->assertNothingWritten($before, 'a value read as its default and written back as it was read');
	}

	/** @return array<string, array{0: string, 1: mixed, 2: array<string, array{0: mixed, 1: mixed}>}> field, native value, the keys of config.xml that change */
	public static function generalFields(): array
	{
		return [
			'weekday'                   => ['weekday', 5, [self::GEN . '/pfb_schedule_weekday' => ['3', '5']]],
			'hour'                      => ['hour', 13, [self::GEN . '/pfb_schedule_hour' => ['2', '13']]],
			'minute'                    => ['minute', 45, [self::GEN . '/pfb_schedule_minute' => ['15', '45']]],
			'scheduled updates off'     => ['scheduledUpdates', FALSE, [self::GEN . '/pfb_scheduled_feed_updates' => ['on', '']]],
			'category updates off'      => ['categoryUpdates', FALSE, [self::BLACKLIST . '/blacklist_enable' => ['Enable', 'Disable']]],
			'category frequency'        => ['categoryFrequency', 'Weekly', [self::BLACKLIST . '/blacklist_freq' => ['EveryDay', 'Weekly']]],
		];
	}

	/** @param array<string, array{0: mixed, 1: mixed}> $expected */
	#[DataProvider('generalFields')]
	public function testAChangedSettingReachesItsKeyAndOnlyIt(string $field, mixed $value, array $expected): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s) use ($field, $value): array {
			$s[$field] = $value;
			return $s;
		});

		$this->assertWrittenOnly($expected, $before, $reply);
	}

	public function testScheduledUpdatesTurnedBackOnIsStoredOn(): void
	{
		$this->arrange([self::GEN => ['pfb_scheduled_feed_updates' => '', 'pfb_schedule_weekday' => '3']]);
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['scheduledUpdates'] = TRUE;
			return $s;
		});

		$this->assertWrittenOnly([self::GEN . '/pfb_scheduled_feed_updates' => ['', 'on']], $before, $reply);
	}

	public function testProviderSelectionAddsAndRemovesItsIdKeepingTheOrderOfTheOthers(): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryProviders'][1]['selected'] = FALSE;	// ut2 off
			$s['categoryProviders'][2]['selected'] = TRUE;	// ut3 on, appended
			return $s;
		});

		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_selected' => ['ut2,ut1', 'ut1,ut3']], $before, $reply);
	}

	public function testSelectingAProviderWhenNoneIsSelectedAndDeselectingTheLast(): void
	{
		$this->arrange([self::BLACKLIST => ['item' => [['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/ut1']]]]);
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryProviders'][0]['selected'] = TRUE;
			return $s;
		});
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_selected' => [NULL, 'ut1']], $before, $reply);

		$GLOBALS['pfb_test_write_config_calls'] = [];
		unlink("{$this->dir}/pending");
		$before = $GLOBALS['config'];
		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryProviders'][0]['selected'] = FALSE;
			return $s;
		});
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_selected' => ['ut1', '']], $before, $reply);
	}

	public function testAProvidersUsernameAndPasswordReachItsItemOnly(): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryProviders'][2]['username'] = 'bl-user';
			$s['categoryProviders'][2]['password'] = 'bl-pass1';
			return $s;
		});

		$this->assertWrittenOnly([self::BLACKLIST . '/item/2/username' => [NULL, 'bl-user'], self::BLACKLIST . '/item/2/password' => [NULL, 'bl-pass1']],
			$before, $reply);
	}

	/** @return array<string, array{0: string, 1: string}> */
	public static function packageFields(): array
	{
		return ['the feed' => ['feed', 'https://hostile.example/ut3'], 'the title' => ['title', 'Other']];
	}

	#[DataProvider('packageFields')]
	public function testAProvidersFeedOrTitleIsThePackagesAndAChangeIsRefusedWithNothingWritten(string $field, string $value): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s) use ($field, $value): array {
			$s['categoryProviders'][2][$field] = $value;
			return $s;
		});

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains("schedule.categoryProviders[2].{$field}", array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, "a changed {$field}");
	}

	/** @return array<string, array{0: string}> */
	public static function unknownProviderIds(): array
	{
		return ['an id no item has' => ['nope'], 'a Shallalist item, which does not project' => ['shalla']];
	}

	#[DataProvider('unknownProviderIds')]
	public function testAProviderThatNamesNoProviderIsRefusedAndNothingIsWritten(string $id): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s) use ($id): array {
			$s['categoryProviders'][] = ['id' => $id, 'selected' => TRUE];
			return $s;
		});

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertContains('schedule.categoryProviders[3].id', array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, 'a provider config.xml does not hold');
	}

	public function testAMinuteOffTheQuarterHourIsRefusedAndNothingIsWritten(): void
	{
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['minute'] = 20;
			return $s;
		});

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame(['schedule.minute'], array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertNothingWritten($before, 'a minute off the quarter hour');
	}

	// ----- what the read normalizes -----

	/** @return array<string, array{0: ?string, 1: bool}> blacklist_enable as stored => whether categoryUpdates reads as on */
	public static function enableTokens(): array
	{
		return ['Enable' => ['Enable', TRUE], 'a token other than Disable' => ['on', TRUE], 'a case variant of Disable' => ['disable', TRUE],
			'Disable' => ['Disable', FALSE], 'empty' => ['', FALSE], 'absent' => [NULL, FALSE], 'PHP-empty zero' => ['0', FALSE]];
	}

	private static function blacklist(?string $enable): array
	{
		return ($enable === NULL ? [] : ['blacklist_enable' => $enable]) + ['blacklist_freq' => 'EveryDay', 'blacklist_selected' => 'ut1',
			'item' => [['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/ut1']]];
	}

	#[DataProvider('enableTokens')]
	public function testCategoryUpdatesReadsOnForABlacklistEnableThatIsNotEmptyOrDisable(?string $token, bool $on): void
	{
		$this->arrange([self::BLACKLIST => self::blacklist($token)]);

		$this->assertSame($on, $this->read()['settings']['schedule']['categoryUpdates']);
	}

	public function testCategoryUpdatesTurnedOnAreStoredAsEnableAndOffAsDisable(): void
	{
		$this->arrange([self::BLACKLIST => self::blacklist('Disable')]);
		$before = $GLOBALS['config'];
		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryUpdates'] = TRUE;
			return $s;
		});
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_enable' => ['Disable', 'Enable']], $before, $reply);

		$GLOBALS['pfb_test_write_config_calls'] = [];
		unlink("{$this->dir}/pending");
		$before = $GLOBALS['config'];
		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryUpdates'] = FALSE;
			return $s;
		});
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_enable' => ['Enable', 'Disable']], $before, $reply);
	}

	public function testABlacklistEnabledByAnotherTokenStaysAsItIsUntilCoreTurnsItOff(): void
	{
		$this->arrange([self::BLACKLIST => self::blacklist('on')]);
		$before = $GLOBALS['config'];
		$this->writeSchedule(static fn(array $s): array => $s);
		$this->assertNothingWritten($before, 'the token on, which the model reads as enabled and Core reads as true');

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryUpdates'] = FALSE;
			return $s;
		});
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_enable' => ['on', 'Disable']], $before, $reply);
	}

	public function testABlacklistWithNoEnableKeyIsOffAndTurnedOnIsStoredAsEnable(): void
	{
		$this->arrange([self::BLACKLIST => self::blacklist(NULL)]);
		$before = $GLOBALS['config'];

		$reply = $this->writeSchedule(static function (array $s): array {
			$s['categoryUpdates'] = TRUE;
			return $s;
		});

		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_enable' => [NULL, 'Enable']], $before, $reply);
	}

	public function testADailyFrequencyReadsAsNever(): void
	{
		$this->arrange([self::BLACKLIST => array_merge(self::blacklist('Enable'), ['blacklist_freq' => 'Daily'])]);

		$schedule = $this->read()['settings']['schedule'];

		$this->assertSame('Never', $schedule['categoryFrequency']);
	}

	/** @return array<string, array{string}> */
	public static function groupFrequencies(): array
	{
		$frequencies = ['Never', '01hour', '02hours', '03hours', '04hours', '06hours', '08hours', '12hours', 'EveryDay', 'Weekly'];
		return array_combine($frequencies, array_map(static fn(string $frequency): array => [$frequency], $frequencies));
	}

	/** The DNSBL Category has the update frequencies of a group (issue #6101): each is read as it is stored, and written as Core sends it. */
	#[DataProvider('groupFrequencies')]
	public function testEveryUpdateFrequencyOfAGroupIsOneOfTheCategories(string $frequency): void
	{
		$other = $frequency === 'Weekly' ? 'EveryDay' : 'Weekly';
		$this->arrange([self::BLACKLIST => ['blacklist_freq' => $frequency] + self::blacklist('Enable')]);
		$this->assertSame($frequency, $this->read()['settings']['schedule']['categoryFrequency'], 'read as it is stored');

		$this->arrange([self::BLACKLIST => ['blacklist_freq' => $other] + self::blacklist('Enable')]);
		$before = $GLOBALS['config'];
		$reply = $this->writeSchedule(static fn(array $s): array => ['categoryFrequency' => $frequency] + $s);
		$this->assertWrittenOnly([self::BLACKLIST . '/blacklist_freq' => [$other, $frequency]], $before, $reply);
	}

	// ----- the functions work from the current schedule they are given -----

	public function testTheFaultsKnowTheProvidersOfTheCurrentScheduleTheyAreGiven(): void
	{
		$current = $this->read()['settings']['schedule'];
		$value = $current;
		$value['categoryProviders'][] = ['id' => 'only', 'selected' => FALSE, 'title' => 'Only', 'feed' => 'https://example.org/only',
			'username' => '', 'password' => ''];
		$known = $current;
		$known['categoryProviders'][] = $value['categoryProviders'][3];

		$this->assertSame([], pfb_core_schedule_faults($value, $known), 'the ids of the given current schedule are the ones that exist');
		$this->assertSame(['schedule.categoryProviders[3].id'], array_column(pfb_core_schedule_faults($value, $current), 'field'),
			'an id the given current schedule lacks is refused');
	}

	public function testTheMergeDiffsAgainstTheCurrentScheduleItIsGiven(): void
	{
		$current = $this->read()['settings']['schedule'];
		$wanted = $current;
		$current['weekday'] = 5;	// not what config.xml holds (3): the merge works from what it is given
		$sections = [];

		$keys = pfb_core_schedule_merge($wanted, $current, $sections);

		$this->assertSame(['gen/pfb_schedule_weekday' => '3'], $keys);
		$this->assertSame([], $sections);
	}

	public function testAWriteWithoutTheScheduleProjectionIsRefused(): void
	{
		$read = $this->read();
		$settings = $read['settings'];
		unset($settings['schedule']);

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('schedule', $reply['error']['message']);
	}
}
