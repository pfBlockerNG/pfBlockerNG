<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3941: freezes today's PHP behaviour for Core's `schedule` projection as the parity fixture
 * tests/core/fixtures/settings_schedule_parity.json; go/pfb_core/settings and go/pfb_core/schedule pass the same file.
 *   - A case is a config.xml: the settings adapter's read answers the case's `schedule` and the feed projections it holds. The
 *     adapter's own write validation accepts what its read answered. The case's `model` is the frozen record of what
 *     pfb_schedule_runtime_config() computed from the configuration before its groups were converted (null: it rejected the config), with each
 *     entry under its feed's ID (issue #6119); that function went with the tick (#4614), and go/pfb_core/schedule builds the same model.
 *   - A refused row is hostile input: the adapter's write validation refuses it, naming `field`.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
final class CoreSettingsScheduleParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_schedule_parity.json';

	private array $priorConfig;
	private array $priorPfb;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		unset($GLOBALS['pfb_test_logger_calls']);
	}

	/** @return array<string, mixed> */
	private static function fixture(): array
	{
		return json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function cases(): array
	{
		$cases = [];
		foreach (self::fixture()['cases'] as $case) {
			$cases[$case['id']] = [$case];
		}
		return $cases;
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function refused(): array
	{
		$rows = [];
		foreach (self::fixture()['refused'] as $row) {
			$rows[$row['id']] = [$row];
		}
		return $rows;
	}

	/** config.xml as the case holds it: General's keys, the sections of the feeds and groups, the Blacklist. @param array<string, mixed> $config */
	private static function arrange(array $config): void
	{
		$paths = ['gen' => 'installedpackages/pfblockerng/config/0', 'blacklist' => 'installedpackages/pfblockerngblacklist'];
		foreach ($config as $key => $value) {
			config_set_path($paths[$key] ?? "installedpackages/{$key}/config", $value);
		}
	}

	public function testTheFixtureHoldsTheCoverageMatrixAndHostileRows(): void
	{
		$doc = self::fixture();
		$this->assertSame(1, $doc['schema']);
		$this->assertSame('schedule', $doc['projection']);
		$ids = array_column($doc['cases'], 'id');
		$this->assertSame(array_values(array_unique($ids)), $ids, 'a case id appears once');
		foreach (['defaults', 'scheduled-off', 'default-slot', 'override-on', 'override-on-absent-slot', 'override-on-invalid-slot', 'override-off-stored-slot',
			'three-families-in-order', 'groups-that-do-not-project', 'blacklist-disabled', 'blacklist-weekly', 'blacklist-selected-without-categories',
			'blacklist-provider-excluded', 'blacklist-provider-not-selected', 'blacklist-never', 'feed-states', 'override-token-not-on',
			'blacklist-frequency-daily', 'blacklist-enable-on-token', 'blacklist-enable-lowercase-disable', 'blacklist-enable-zero-token',
			'blacklist-credentials', 'blacklist-credentials-format-characters'] as $id) {
			$this->assertContains($id, $ids, "the coverage matrix row {$id}");
		}
		$refused = array_column($doc['refused'], 'id');
		$this->assertSame(array_values(array_unique($refused)), $refused, 'a refused row id appears once');
		foreach (['provider-id-zero', 'provider-id-comma', 'provider-id-empty', 'weekday-zero', 'weekday-eight', 'hour-24', 'minute-60',
			'minute-negative', 'minute-20', 'scheduled-updates-string', 'provider-username-line-break', 'provider-password-line-break',
			'provider-password-tab', 'provider-username-bom'] as $id) {
			$this->assertContains($id, $refused, "the hostile row {$id}");
		}
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testTodaysPhpGivesTheFixturesProjections(array $case): void
	{
		self::arrange($case['config']);

		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read'], '/nonexistent', static fn(): array => []);

		$this->assertArrayHasKey('settings', $reply, "{$case['id']}: the read answered " . json_encode($reply));
		$this->assertSame($case['schedule'], $reply['settings']['schedule'] ?? NULL, "{$case['id']}: the schedule projection");
		$this->assertSame($case['feeds'], array_intersect_key($reply['settings'], $case['feeds']), "{$case['id']}: the feed projections the model is built from");
		$this->assertNull(pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $reply['revision'], 'settings' => $reply['settings']],
			static fn(): array => []), "{$case['id']}: the adapter's write validation accepts what its read answered");
	}

	/**
	 * @param array<string, mixed> $row
	 */
	#[DataProvider('refused')]
	public function testTheAdaptersWriteValidationRefusesTheFixturesHostileInputNamingTheField(array $row): void
	{
		// A provider ut1 exists: the refusal is the value's, not an id that names nothing
		config_set_path('installedpackages/pfblockerngblacklist', ['item' => [['xml' => 'ut1', 'title' => 'UT1', 'feed' => 'https://example.org/ut1']]]);
		$schedule = array_merge(['scheduledUpdates' => TRUE, 'weekday' => 7, 'hour' => 0, 'minute' => 0, 'categoryUpdates' => FALSE,
			'categoryFrequency' => 'Never', 'categoryProviders' => []], $row['schedule']);
		$provider = ['selected' => FALSE, 'title' => 'UT1', 'feed' => 'https://example.org/ut1', 'username' => '', 'password' => ''];
		$schedule['categoryProviders'] = array_map(static fn(array $p): array => $p + $provider, $schedule['categoryProviders']);
		$ingest = json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_ingest_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'];
		$ingest['requireConverterScripts'] = FALSE;	// issue #5136: absent is off on pfSense, where Core's default is on
		$settings = ['dns' => pfb_core_dns_settings(), 'feeds/ipv4' => ['feeds' => [], 'groups' => []], 'feeds/ipv6' => ['feeds' => [], 'groups' => []], 'feeds/dnsbl' => ['feeds' => [], 'groups' => []], 'schedule' => $schedule,
			'ingest' => $ingest, 'maintenance' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_maintenance_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'policy/ip' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_ip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'feeds/geoip' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_feeds_geoip_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'policy/dnsbl' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_policy_dnsbl_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'extras' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_extras_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'], 'hooks' => ['rows' => []],
			'pfbdns' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_pfbdns_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'crowdsec' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_crowdsec_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'],
			'spoa' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_spoa_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults'], 'credentials' => ['sets' => []], 'policy/clients' => ['users' => [], 'userGroups' => [], 'policies' => [], 'policyOnlyGroups' => []],
			'events' => json_decode((string) file_get_contents(__DIR__ . '/../core/fixtures/settings_events_parity.json'), TRUE, 512, JSON_THROW_ON_ERROR)['defaults']];

		$refusal = pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => 1, 'settings' => $settings], static fn(): array => []);

		$this->assertSame('invalid_argument', $refusal['error']['code'] ?? NULL, "{$row['id']}: " . json_encode($refusal));
		$this->assertContains("schedule.{$row['field']}", array_column($refusal['error']['fieldErrors'] ?? [], 'field'), "{$row['id']}: {$row['description']}");
	}
}
