<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';
require_once __DIR__ . '/PfbNoPhpWarningTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3975: freezes today's PHP behaviour for Core's read-only `ingest` projection (what the feed phase reads of the package
 * settings and the platform) as the parity fixture tests/core/fixtures/settings_ingest_parity.json; go/pfb_core/settings passes the
 * same file.
 *   - A case is a config.xml (and the addresses the box lists): `php` is what today's readers say of it (pfb_global(),
 *     pfb_list_cidr_floors(), pfb_feed_filter_enabled(), pfb_feed_internal_allowlist(), the cURL proxy options),
 *     `ingest` (over the fixture's defaults) is what the settings adapter's read answers. Where PHP and Core differ (a value the
 *     page never offers, an entry Core's lists cannot hold) the case says why.
 *   - Issue #4038: the inputs of the Core Updater loop no projection carried. `skipfeedCap` is today's retry cap at each of the
 *     fixture's `skipFeedFailures` (pfb_global()'s skipfeed, compared as pfblockerng_cron.inc compares it), `feedSanity` the ADR-49
 *     switch as its two readers test it, `pendingApply` pfb_core_update_pending_apply() on the case's pending marker and ledger: the
 *     read answers it as `platform.pendingApply`, outside the settings and their revision.
 *   - A refused row is a value Core refuses to read; the adapter's write refuses it too, naming the field: the projection is
 *     read-only, config.xml and the platform own it.
 */
#[CoversFunction('pfb_core_ingest_settings')]
#[CoversFunction('pfb_core_ingest_faults')]
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_settings_request_refusal')]
#[CoversFunction('pfb_core_update_pending_apply')]
final class CoreSettingsIngestParityTest extends TestCase
{
	use ConfigXmlDiskTrait;
	use PfbNoPhpWarningTrait;

	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_ingest_parity.json';
	private const GLOBALS_SEEDED = ['pfb_test_configured_ip_addresses', 'pfb_test_configured_ipv6'];

	private array $priorConfig;
	private array $priorG;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorG = $GLOBALS['g'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_ingest_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['config'] = [];
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0', ['pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443']);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '192.0.2.53');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '');
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');	// the package on: the rows of the master switch store their own
		// as a fresh install stores it: absent it reads as off, where Core's default is on (RequireConverterScriptsSettingTest)
		config_set_path('installedpackages/pfblockerng/config/0/pfb_require_converter_scripts', 'on');
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		foreach ([CURLOPT_PROXY, CURLOPT_PROXYPORT, CURLOPT_PROXYAUTH, CURLOPT_PROXYUSERPWD] as $option) {
			unset($GLOBALS['pfb']['curl_defaults'][$option]);
		}
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['dbdir'] = "{$this->dir}/db";
		$GLOBALS['pfb']['outpostdir'] = "{$this->dir}/db";
		$this->assertTrue(mkdir("{$this->dir}/db", 0700));
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_lock_events'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['g'] = $this->priorG;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls',
			'config_read_lock_held', 'lock_events', 'lock_held', 'try_lock_fail', ...array_map(static fn(string $g): string => substr($g, 9), self::GLOBALS_SEEDED)] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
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

	/**
	 * config.xml as the case holds it, and the addresses the box lists: the doubles pfSense's own functions answer from
	 * (is_ipaddr_configured() knows every listed address, as the real one does through the same lists).
	 *
	 * @param array<string, mixed> $case
	 */
	private function arrange(array $case): void
	{
		$paths = PFB_SECTIONS + ['system' => 'system'];
		foreach ($case['config'] as $section => $keys) {
			foreach ($keys as $key => $value) {
				config_set_path("{$paths[$section]}/{$key}", $value);
			}
		}
		if (isset($case['allowlistText'])) {
			config_set_path(PFB_SECTIONS['gen'] . '/pfb_feed_internal_allowlist', base64_encode($case['allowlistText']));
		}
		if (isset($case['vips'])) {
			config_set_path('virtualip/vip', $case['vips']);
		}
		$marker = pfb_cron_disable_path();
		match ($case['cronDisable'] ?? NULL) {
			'empty'     => $this->assertSame(0, file_put_contents($marker, '')),
			'content'   => $this->assertSame(3, file_put_contents($marker, 'off')),
			'directory' => $this->assertTrue(mkdir($marker)),
			'symlink'   => $this->assertTrue(file_put_contents("{$this->dir}/target", '') === 0 && symlink("{$this->dir}/target", $marker)),
			NULL        => NULL,
		};
		$pending = $case['pending'] ?? [];
		if (array_key_exists('marker', $pending)) {
			$this->assertNotFalse(file_put_contents(pfb_pending_changes_marker(), $pending['marker']));
		}
		if (array_key_exists('applied', $pending)) {
			$this->assertNotFalse(file_put_contents(pfb_pending_changes_marker() . '.applied', $pending['applied']));
		}
		if (array_key_exists('ledger', $pending)) {
			$this->assertTrue(pfb_due_ledger_update_entry('cron', static fn (): array => ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => $pending['ledger']],
				$GLOBALS['pfb']['dbdir']));
		}
		$platform = $case['platform'] ?? ['ipv4' => [], 'ipv6' => []];
		$GLOBALS['pfb_test_configured_ip_addresses'] = $platform['ipv4'];
		$GLOBALS['pfb_test_configured_ipv6'] = $platform['ipv6'];
	}

	/** @return array<string, mixed> the adapter's read */
	private function read(): array
	{
		$reply = pfb_core_settings_backend(['version' => 1, 'op' => 'read'], "{$this->dir}/node_exporter", static fn(): array => []);
		$this->assertArrayHasKey('settings', $reply, 'the read answered ' . json_encode($reply));
		$this->assertArrayHasKey('ingest', $reply['settings'], 'the read answers the ingest projection: ' . json_encode($reply));
		return $reply;
	}

	private function backend(array $request): array
	{
		return pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => []);
	}

	/** @return array<string, mixed> Core's write of the read with $change applied to its `ingest` */
	private function writeIngest(callable $change, ?int $revision = NULL): array
	{
		$read = $this->read();
		$settings = $read['settings'];
		$settings['ingest'] = $change($settings['ingest']);
		return $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $revision ?? $read['revision'], 'settings' => $settings]);
	}

	public function testTheFixtureHoldsTheCoverageMatrixAndHostileRows(): void
	{
		$doc = self::fixture();
		$this->assertSame(1, $doc['schema']);
		$this->assertSame('ingest', $doc['projection']);
		$ids = array_column($doc['cases'], 'id');
		$this->assertSame(array_values(array_unique($ids)), $ids, 'a case id appears once');
		foreach (['defaults', 'suppression-on', 'suppression-off', 'cidr-disabled', 'cidr-v4-lowest', 'cidr-v4-highest-v6-highest', 'cidr-out-of-range', 'cidr-garbage',
			'dnsbl-ip-disabled', 'dnsbl-ip-deny-inbound', 'parse-mode-strict', 'parse-mode-ports', 'parse-mode-lenient', 'parse-mode-legacy-on', 'parse-mode-legacy-off', 'parse-mode-absent', 'filter-on', 'filter-off', 'filter-absent',
			'allowlist-valid', 'allowlist-invalid-dropped', 'allowlist-base64-garbage', 'allowlist-spaces-and-blank-lines', 'allowlist-ipv6-zone',
			'proxy-none', 'proxy-host-and-port', 'proxy-host-port-user-and-password', 'proxy-user-without-password', 'proxy-url-with-userinfo', 'proxy-url-with-crlf',
			'proxy-url-with-https-scheme', 'proxy-url-with-socks5-scheme', 'proxy-url-with-socks4-scheme', 'proxy-port-negative', 'proxy-port-beyond-65535',
			'proxy-ipv6-host', 'proxy-port-zero-is-empty', 'proxy-port-leading-digits',
			'proxy-url-port-beats-proxyport-http', 'proxy-url-port-beats-proxyport-socks5', 'proxy-https-default-port',
			'proxy-ipv6-url-with-port', 'proxy-ipv6-url-without-port', 'proxy-ipv6-socks5h', 'proxy-ipv6-userinfo',
			'proxy-explicit-credentials-override-userinfo', 'proxy-uppercase-scheme', 'proxy-host-whitespace', 'proxy-nonscalar-url',
			'proxy-trailing-slash', 'proxy-path-is-ignored', 'proxy-query-is-ignored', 'proxy-fragment-is-ignored',
			'self-interface-and-vip', 'self-link-local-excluded', 'self-hostile-addresses',
			'package-on', 'package-off', 'scheduled-work-no-marker', 'scheduled-work-empty-marker', 'scheduled-work-marker-with-content', 'scheduled-work-marker-is-a-directory',
			'scheduled-work-marker-is-a-symlink', 'skipfeed-blank', 'skipfeed-no-limit', 'skipfeed-lowest', 'skipfeed-fresh-default', 'skipfeed-highest',
			'skipfeed-words', 'skipfeed-array', 'skipfeed-beyond-page', 'skipfeed-leading-zero', 'skipfeed-fraction', 'skipfeed-negative',
			'feed-sanity-on', 'feed-sanity-off', 'feed-sanity-upper-case', 'feed-sanity-yes',
			'converter-scripts-on', 'converter-scripts-off', 'pending-none', 'pending-marker', 'pending-marker-applied',
			'pending-marker-newer', 'pending-empty-marker', 'pending-ledger', 'pending-ledger-cleared'] as $id) {
			$this->assertContains($id, $ids, "the coverage matrix row {$id}");
		}
		$refused = array_column($doc['refused'], 'id');
		$this->assertSame(array_values(array_unique($refused)), $refused, 'a refused row id appears once');
		foreach (['proxy-url-with-userinfo', 'proxy-url-with-crlf', 'allowlist-with-spaces', 'allowlist-ipv6-zone', 'self-unspecified-v4', 'self-unspecified-v6', 'self-mapped-ipv4',
			'package-disabled-string', 'scheduled-work-disabled-string', 'dnsbl-parse-mode-unknown', 'dnsbl-parse-mode-bool', 'skipfeed-limit-beyond-page', 'skipfeed-limit-negative', 'skipfeed-limit-string', 'feed-sanity-string', 'converter-scripts-string'] as $id) {
			$this->assertContains($id, $refused, "the hostile row {$id}");
		}
		$this->assertSame(['suppression', 'suppressionCidrV4', 'suppressionCidrV6', 'dnsblIp', 'dnsblParseMode', 'feedHostFilter', 'feedHostAllowlist', 'selfAddresses',
			'proxyUrl', 'proxyUser', 'proxyPassword', 'proxyUnusable', 'scheduledWorkDisabled', 'packageDisabled', 'applyWindow', 'skipFeedLimit', 'feedSanity',
			'requireConverterScripts'], array_keys($doc['defaults']), 'the defaults name every field in the protocol order');
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testTodaysPhpGivesTheFixturesObservationsAndTheAdapterTheFixturesProjection(array $case): void
	{
		$this->arrange($case);
		if ($case['php'] !== []) {	// a case without observations holds a value today's readers warn about
			pfb_global();
		}
		$pfb = $GLOBALS['pfb'];
		$curl = $pfb['curl_defaults'];
		$seen = [
			'supp'    => static fn(): bool => $pfb['supp'] === PfbToggle::On,
			'dnsblIp' => static fn(): bool => pfb_dnsblip_action_value($pfb['dnsblconfig']['action'] ?? NULL) !== 'Disabled',
			'parseMode' => static fn(): string => $pfb['dnsbl_parse_mode']->value,
			'filter'  => static fn(): bool => pfb_feed_filter_enabled(),
			'allow'   => static fn(): array => pfb_feed_internal_allowlist(),
			'cronDisabled' => static fn(): bool => pfb_cron_disabled(),
			'vip4'    => static fn(): string => $pfb['dnsbl_vip4'],
			'vip6'    => static fn(): string => $pfb['dnsbl_vip6'],
			// today's retry cap: pfb_global()'s skipfeed, compared as pfb_update_check() compares it (pfblockerng_cron.inc)
			'skipfeedCap' => static fn(): array => array_map(static fn(int $failed): bool => $pfb['skipfeed'] != 0 && $failed >= $pfb['skipfeed'],
				self::fixture()['skipFeedFailures']),
			'feedSanity'   => static fn(): bool => PfbConfig::read('gen/pfb_feed_sanity') === PfbToggle::On,
			'requireConverterScripts' => static fn(): bool => PfbConfig::read('gen/pfb_require_converter_scripts') === PfbToggle::On,
			'pendingApply' => static fn(): bool => pfb_core_update_pending_apply(),
			'proxy'   => static fn(): array => ['host' => $curl[CURLOPT_PROXY] ?? NULL, 'port' => $curl[CURLOPT_PROXYPORT] ?? NULL, 'userpwd' => $curl[CURLOPT_PROXYUSERPWD] ?? NULL],
		];
		foreach ($case['php'] as $key => $expected) {
			if ($key === 'floors') {	// issue #3977: pfb_list_cidr_floors() left with the PHP Update pass; Go reads the limits
				continue;
			}
			if ($key === 'self') {	// issue #4510: pfb_ip_is_self() left with the PHP feed-host check; Core reads selfAddresses
				continue;
			}
			$actual = $seen[$key]();
			$this->assertSame($expected, $actual, "{$case['id']}: today's PHP reading of {$key}");
		}

		$reply = $this->read();

		$this->assertSame(array_replace(self::fixture()['defaults'], $case['ingest']), $reply['settings']['ingest'], "{$case['id']}: the ingest projection");
		if (array_key_exists('pendingApply', $case['php'])) {
			$this->assertSame($case['php']['pendingApply'], $reply['platform']['pendingApply'] ?? NULL, "{$case['id']}: platform.pendingApply");
		}
		$this->assertSame([], $GLOBALS['pfb_test_lock_events'], 'a read takes no lock');
		$this->assertNull(pfb_core_settings_request_refusal(['version' => 1, 'op' => 'write', 'expectedRevision' => $reply['revision'], 'settings' => $reply['settings']],
			static fn(): array => []), "{$case['id']}: the adapter's write validation accepts what its read answered");
	}

	public function testTheReadAnswersTheProxyPasswordInClearForCoreToHide(): void
	{
		config_set_path('system', ['proxyurl' => 'proxy.example.com', 'proxyport' => '3128', 'proxyuser' => 'alice', 'proxypass' => 'hunter2']);

		$ingest = $this->read()['settings']['ingest'];

		$this->assertSame('hunter2', $ingest['proxyPassword'], 'the adapter carries it as it carries feed credentials: only Core hides it');
	}

	/** @param array<string, mixed> $row */
	#[DataProvider('refused')]
	public function testTheAdaptersWriteRefusesAChangedIngestNamingTheFieldAndWritesNothing(array $row): void
	{
		$this->configXmlOnDisk();
		$before = $GLOBALS['config'];

		$reply = $this->writeIngest(static fn(array $ingest): array => array_replace($ingest, $row['ingest']));

		$field = 'ingest.' . preg_replace('/[\[.].*$/', '', $row['field']);
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, "{$row['id']}: " . json_encode($reply));
		$this->assertContains($field, array_column($reply['error']['fieldErrors'] ?? [], 'field'), "{$row['id']}: {$row['description']}");
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], "{$row['id']}: write_config() was called");
		$this->assertSame($before, $GLOBALS['config'], "{$row['id']}: config.xml changed");
		$this->assertFileDoesNotExist("{$this->dir}/pending", "{$row['id']}: pending changes were marked");
		$this->assertEmpty($GLOBALS['pfb_test_lock_held'] ?? FALSE, "{$row['id']}: the config lock is still held");
	}

	public function testAWriteThatLeavesIngestAsItWasStoresTheOtherProjectionsAndAnUnchangedWriteIsANoOp(): void
	{
		config_set_path('system', ['proxyurl' => 'proxy.example.com', 'proxyport' => '3128', 'proxyuser' => 'alice', 'proxypass' => 'hunter2']);
		$this->configXmlOnDisk();

		$unchanged = $this->writeIngest(static fn(array $ingest): array => $ingest);

		$this->assertSame(['version' => 1, 'revision' => $this->read()['revision']], $unchanged, 'an unchanged write answers the revision it was at');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written for an unchanged write');

		$read = $this->read();
		$settings = $read['settings'];
		$settings['dns']['control'] = TRUE;
		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('on', $this->onDisk('installedpackages/pfblockerngdnsblsettings/config/0/pfb_control'), 'the dns change reached config.xml');
		$this->assertSame($read['settings']['ingest'], $this->read()['settings']['ingest'], 'ingest is as it was');
		$this->assertSame($this->read()['revision'], $reply['revision'] ?? NULL, 'the reply is the revision config.xml projects now');
		$this->assertSame('hunter2', $this->onDisk('system/proxypass'), 'the proxy the platform owns is untouched');
	}

	public function testAChangedIngestBeneathAStaleRevisionIsAConflictNotARefusal(): void
	{
		$this->configXmlOnDisk();
		$read = $this->read();
		$settings = $read['settings'];
		$GLOBALS['pfb_test_configured_ip_addresses'] = ['lan' => '192.168.1.1'];

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('conflict', $reply['error']['code'] ?? NULL, 'Core read the box before its address changed: it reads again, it did not ask to change ingest: ' . json_encode($reply));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
	}

	public function testAWriteWithoutIngestIsMalformed(): void
	{
		$read = $this->read();
		$settings = $read['settings'];
		unset($settings['ingest']);

		$reply = $this->backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('ingest', $reply['error']['message'] ?? '', 'the refusal names the projections a write holds');
	}

	/** @return array<string, array{0: mixed}> */
	public static function notAnObject(): array
	{
		return ['a string' => ['x'], 'null' => [NULL], 'an int' => [7], 'a bool' => [FALSE]];
	}

	#[DataProvider('notAnObject')]
	public function testAWriteWhoseIngestIsNotAnObjectIsMalformedNotAFatalError(mixed $ingest): void
	{
		$this->configXmlOnDisk();

		$reply = $this->writeIngest(static fn(array $current): mixed => $ingest);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertStringContainsString('ingest', $reply['error']['message'] ?? '', 'the refusal names the projections a write holds');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
	}

	public function testAWriteThatLeavesAnIngestFieldOutIsRefusedNamingIt(): void
	{
		$this->configXmlOnDisk();

		$reply = $this->assertNoPhpWarning(fn(): array => $this->writeIngest(static function (array $ingest): array {
			unset($ingest['proxyUrl']);
			return $ingest;
		}));

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame([['field' => 'ingest.proxyUrl', 'message' => 'read-only: config.xml and the platform own it']], $reply['error']['fieldErrors'] ?? NULL, 'exactly the field left out');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
	}

	public function testAWriteThatAddsAnIngestFieldCoreDoesNotKnowIsRefusedNamingIt(): void
	{
		$this->configXmlOnDisk();

		$reply = $this->assertNoPhpWarning(fn(): array => $this->writeIngest(static fn(array $ingest): array => $ingest + ['bogus' => TRUE]));

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame([['field' => 'ingest.bogus', 'message' => 'no such field']], $reply['error']['fieldErrors'] ?? NULL, 'exactly the field added');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'nothing is written');
	}

	public function testTheRevisionMovesWhenASelfAddressOrTheProxyChanges(): void
	{
		$reset = static function (): void {
			$GLOBALS['config'] = [];
			unset($GLOBALS['pfb_test_configured_ip_addresses'], $GLOBALS['pfb_test_configured_ipv6']);
		};
		$reset();
		$base = $this->read()['revision'];
		$moves = [
			'a VIP is added'              => static function (): void { $GLOBALS['pfb_test_configured_ip_addresses'] = ['_vip1' => '192.168.1.2']; },
			'an interface address moves'  => static function (): void { $GLOBALS['pfb_test_configured_ip_addresses'] = ['lan' => '192.168.1.9']; },
			'an IPv6 address appears'     => static function (): void { $GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1']; },
			'the proxy host changes'      => static function (): void { config_set_path('system/proxyurl', 'proxy.example.com'); },
			'the proxy port changes'      => static function (): void { config_set_path('system/proxyurl', 'proxy.example.com'); config_set_path('system/proxyport', '8080'); },
			'the proxy password changes'  => static function (): void { config_set_path('system/proxyurl', 'proxy.example.com'); config_set_path('system/proxyuser', 'u'); config_set_path('system/proxypass', 'p'); },
		];
		$seen = [$base => 'the start'];
		foreach ($moves as $why => $move) {
			$reset();
			$move();
			$revision = $this->read()['revision'];
			$this->assertArrayNotHasKey($revision, $seen, "{$why}: the revision moves, to one no other change gave");
			$seen[$revision] = $why;
		}
		$reset();
		$this->assertSame($base, $this->read()['revision'], 'the same box gives the same revision');
	}

	public function testTheRevisionMovesWhenScheduledWorkIsDisabled(): void
	{
		$base = $this->read();
		$this->assertFalse($base['settings']['ingest']['scheduledWorkDisabled'], 'before-state: no marker');

		touch(pfb_cron_disable_path());
		$disabled = $this->read();
		$this->assertTrue($disabled['settings']['ingest']['scheduledWorkDisabled']);
		$this->assertNotSame($base['revision'], $disabled['revision'], 'the marker appearing moves the revision');

		unlink(pfb_cron_disable_path());
		$this->assertSame($base['revision'], $this->read()['revision'], 'the marker going moves it back');
	}
}
