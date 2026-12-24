<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3452 -- the apply record: state key `apply` = NULL | {time, outcome: waiting|failed|applied,
 * reason?} in {dbdir}/pfb_sync_receive.json (docs/specs/xmlrpc-per-field-sync.md, "Reporting",
 * acceptance 10). A changed receive opens it as `waiting`; the tick and the apply end only move an
 * OPEN record, so a purely local apply never creates or changes one. The receive record (`last`)
 * keeps its own vocabulary whatever the apply does.
 *
 * Also pins the state file write: an owner-only (0600) regular file, no temp file left behind.
 */
#[CoversFunction('pfb_sync_receive_state_read')]
#[CoversFunction('pfb_sync_apply_record')]
#[CoversFunction('pfb_sync_receive_record')]
#[CoversFunction('pfb_sync_receive_accepted_clear')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv_done')]
#[CoversFunction('pfblockerng_tick')]
#[CoversFunction('sync_package_pfblockerng')]
final class SyncPolicyApplyRecordTest extends TestCase
{
	private const REASON_WINDOW = 'outside the apply window';
	private const REASON_FAILED = 'apply failed; pending changes kept';
	private const REASON_RELOAD = 'firewall reload not confirmed; pending changes kept';
	private const REASON_APPLIED = 'update pass completed'; // these passes change no rule, so no reload is launched

	private string $dir = '';
	private string $stateDir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;

	protected function setUp(): void
	{
		$this->originalPfb    = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG      = $GLOBALS['g'] ?? NULL;

		$this->dir      = sys_get_temp_dir() . '/pfb_apply_record_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->stateDir = $this->dir . '/state';
		mkdir($this->stateDir, 0755, TRUE);
		$GLOBALS['pfb']['dbdir']              = $this->dir;
		$GLOBALS['pfb']['pending_marker']     = $this->dir . '/pfb_pending_changes';
		$GLOBALS['pfb']['schedule_state_dir'] = $this->stateDir;
		$GLOBALS['pfb']['runlog']             = $this->dir . '/run.log';
		$GLOBALS['pfb']['extraslog']          = $this->dir . '/extras.log';
		$GLOBALS['pfb']['log']                = $this->dir . '/pfb.log';
		$GLOBALS['pfb']['logdir']             = $this->dir;
		$GLOBALS['pfb']['errlog']             = $this->dir . '/error.log';
		$GLOBALS['pfb']['denydir']            = $this->dir . '/deny';
		$GLOBALS['pfb']['matchdir']           = $this->dir . '/match';
		$GLOBALS['pfb']['permitdir']          = $this->dir . '/permit';
		$GLOBALS['pfb']['nativedir']          = $this->dir . '/native';
		$GLOBALS['pfb']['dnsdir']             = $this->dir . '/dnsbl';
		foreach (['denydir', 'matchdir', 'permitdir', 'nativedir', 'dnsdir'] as $dir) {
			mkdir($GLOBALS['pfb'][$dir], 0755, TRUE);
		}
		$GLOBALS['pfb']['enable']    = PfbToggle::On;
		$GLOBALS['pfb']['blconfig']  = [];
		$GLOBALS['pfb']['php']       = $this->dir . '/php-recorder';
		$GLOBALS['pfb_test_mwexec_bg']    = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['config'] = [];
		pfb_sync_receive_changed(FALSE);

		$now      = new DateTimeImmutable('now', new DateTimeZone(date_default_timezone_get()));
		$slot     = $now->modify('-15 minutes');
		$general  = [
			'pfb_scheduled_feed_updates' => 'on',
			'pfb_schedule_weekday'       => $slot->format('N'),
			'pfb_schedule_hour'          => $slot->format('G'),
			'pfb_schedule_minute'        => (string) (intdiv((int) $slot->format('i'), 15) * 15),
			'pfb_quiet_hours'            => '',
			'skipfeed'                   => '0',
		];
		foreach ($general as $key => $value) {
			config_set_path('installedpackages/pfblockerng/config/0/' . $key, $value);
		}
		foreach (['suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled', 'asn_token' => '', 'maxmind_account' => '', 'maxmind_key' => ''] as $key => $value) {
			config_set_path('installedpackages/pfblockerngipsettings/config/0/' . $key, $value);
		}
		foreach (['pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443'] as $key => $value) {
			config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/' . $key, $value);
		}
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb']    = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		if ($this->originalG === NULL) {
			unset($GLOBALS['g']);
		} else {
			$GLOBALS['g'] = $this->originalG;
		}
		unset($GLOBALS['pfb_test_mwexec_bg'], $GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_vip_list']);
		pfb_sync_receive_changed(FALSE);
		$this->remove($this->dir);
	}

	private function remove(string $path): void
	{
		if (is_link($path) || is_file($path)) {
			@unlink($path);
			return;
		}
		foreach (glob($path . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
			if (!in_array(basename($entry), ['.', '..'], TRUE)) {
				$this->remove($entry);
			}
		}
		@rmdir($path);
	}

	// ---- helpers -----------------------------------------------------------------------

	/** @return array<string,mixed> */
	private function state(): array
	{
		return pfb_sync_receive_state_read($this->dir);
	}

	/** @return array<string,mixed>|NULL */
	private function apply(): ?array
	{
		return $this->state()['apply'] ?? NULL;
	}

	/** Seeds the state file as a peer's earlier publication. */
	private function seedState(array $state): void
	{
		file_put_contents($this->dir . '/pfb_sync_receive.json', json_encode($state));
	}

	/** Seeds the state as a prior changed receive that opened an apply record $age seconds ago. */
	private function seedRecord(string $outcome, string $reason = '', int $age = 100): int
	{
		$time  = time() - $age;
		$apply = ['time' => $time, 'outcome' => $outcome] + ($reason === '' ? [] : ['reason' => $reason]);
		$this->seedState([
			'accepted_digest' => 'ab' . str_repeat('0', 62),
			'last'            => ['time' => $time, 'outcome' => 'changed'],
			'apply'           => $apply,
		]);

		return $time;
	}

	private function assertLastStillChanged(): void
	{
		$this->assertSame('changed', $this->state()['last']['outcome'] ?? NULL, 'the receive record keeps its own vocabulary');
	}

	/** Runs a policy receive and applies the result as core's xmlrpc.php does. @return array<string,mixed> */
	private function receive(array $sections): array
	{
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
		foreach ($result as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		return $result;
	}

	/** @return array<string,mixed> */
	private static function policyPayload(string $scope = 'policy'): array
	{
		return [
			'pfblockerngsafesearch' => ['safesearch_enable' => 'on'],
			'pfblockerngsync'       => ['config' => [0 => ['syncscope' => $scope]]],
		];
	}

	private function tick(callable $manual): void
	{
		pfblockerng_tick(
			[], NULL, NULL, 5.0, NULL, NULL, 5.0,
			static fn (string $_job, string $_argument = ''): bool => TRUE,
			static function (): void {},
			$manual
		);
	}

	/** A pending manual apply in the due ledger (or, with $ledgerPending FALSE, only due), the cache regenerated for the current model. */
	private function seedPendingCron(bool $outsideWindow, bool $ledgerPending = TRUE): void
	{
		if ($outsideWindow) {
			$start = ((int) date('G') + 12) % 24;
			PfbConfig::writeSystem('gen/pfb_quiet_hours', sprintf('%02d:00-%02d:01', $start, $start));
		}
		$model = pfb_schedule_runtime_config();
		$this->assertIsArray($model);
		$this->assertTrue(pfb_schedule_cache_refresh(
			$model, ['schema' => 1, 'items' => []], time(), new DateTimeZone(date_default_timezone_get()), $this->dir
		));
		$cache = pfb_due_ledger_read_cache($this->dir, $model['config_hash']);
		$this->assertIsArray($cache);
		$cache['cron'] = ['last_run' => time() - 3600, 'next_due' => time() - 1, 'jitter' => 0] + ($ledgerPending ? ['pending_apply' => TRUE] : []);
		$state = ['schema' => 1, 'items' => []];
		foreach ($model['entries'] as $id => $entry) {
			if (str_starts_with($id, 'extra:') && $entry['enabled']) {
				$cache[$id]         = ['last_run' => time(), 'next_due' => time() + 86400, 'jitter' => 0];
				$state['items'][$id] = ['last_completed_occurrence' => time(), 'completion_outcome' => 'success'];
			}
		}
		$this->assertTrue(pfb_schedule_state_write($state, $this->stateDir));
		unset($cache['_meta']);
		$this->assertTrue(pfb_due_ledger_write_cache($cache, $model['config_hash'], $this->dir));
		foreach (['dcc', 'bl', 'ss_refresh', 'apply_reconcile'] as $job) {
			$entry = ['last_run' => time() + 86399, 'next_due' => time() + 86400, 'jitter' => 0];
			$this->assertTrue(pfb_due_ledger_write_entry($job, $entry, $this->dir));
		}
	}

	// ---- (a) the receive opens the record -----------------------------------------------

	public function testChangedReceiveOpensAWaitingApplyRecord(): void
	{
		$this->receive(self::policyPayload());
		$this->assertNull($this->apply(), 'before-state: the receive itself opens nothing');

		$before = time();
		pfblockerng_plugin_xmlrpc_recv_done(NULL);

		$apply = $this->apply();
		$this->assertIsArray($apply);
		$this->assertSame('waiting', $apply['outcome']);
		$this->assertArrayNotHasKey('reason', $apply);
		$this->assertGreaterThanOrEqual($before, $apply['time']);
		$this->assertLessThanOrEqual(time(), $apply['time']);
		$this->assertLastStillChanged();
		$this->assertCount(1, $GLOBALS['pfb_test_mwexec_bg'], 'the tick is still started once');
	}

	public function testUnchangedReceiveOpensNoApplyRecord(): void
	{
		$this->receive(self::policyPayload());
		pfblockerng_plugin_xmlrpc_recv_done(NULL);
		$this->seedState(['apply' => NULL] + $this->state());
		$this->assertSame([], $this->receive(self::policyPayload()), 'before-state: the second receive changes nothing');

		pfblockerng_plugin_xmlrpc_recv_done(NULL);

		$this->assertNull($this->apply());
		$this->assertSame('unchanged', $this->state()['last']['outcome']);
	}

	public function testLegacyReceiveOpensNoApplyRecord(): void
	{
		$payload = ['pfblockerngglobal' => ['feed_foo' => 'off'], 'pfblockerngsync' => ['config' => [0 => ['varsynconchanges' => 'auto']]]];
		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $payload]));

		pfblockerng_plugin_xmlrpc_recv_done(NULL);

		$this->assertNull($this->apply());
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_receive.json');
	}

	public function testRefusedReceiveOpensNoApplyRecord(): void
	{
		$this->assertSame([], $this->receive(self::policyPayload('all')));

		pfblockerng_plugin_xmlrpc_recv_done(NULL);

		$this->assertNull($this->apply());
		$this->assertSame('refused', $this->state()['last']['outcome']);
	}

	// ---- (b) tick outside the window ----------------------------------------------------

	public function testTickOutsideTheWindowSettlesAnOpenRecordAsWaitingWithReason(): void
	{
		$this->seedRecord('failed', self::REASON_FAILED);
		$this->seedPendingCron(TRUE);
		$manualRuns = 0;

		$this->tick(static function () use (&$manualRuns): bool {
			$manualRuns++;
			return TRUE;
		});

		$this->assertSame(0, $manualRuns, 'the apply stays deferred outside its window');
		$this->assertTrue(pfb_due_ledger_read_entry('cron', $this->dir)['pending_apply'] ?? FALSE, 'pending changes are kept');
		$apply = $this->apply();
		$this->assertSame('waiting', $apply['outcome'] ?? NULL);
		$this->assertSame(self::REASON_WINDOW, $apply['reason'] ?? NULL);
		$this->assertLastStillChanged();
	}

	// ---- (c) manual apply fails inside the window ---------------------------------------

	public function testFailedManualApplySettlesAnOpenRecordAsFailed(): void
	{
		$this->seedRecord('waiting');
		$this->seedPendingCron(FALSE);
		$manualRuns = 0;

		$this->tick(static function () use (&$manualRuns): bool {
			$manualRuns++;
			return FALSE;
		});

		$this->assertSame(1, $manualRuns, 'the apply was dispatched');
		$this->assertTrue(pfb_pending_changes(), 'the pending mark is kept for the next tick');
		$apply = $this->apply();
		$this->assertSame('failed', $apply['outcome'] ?? NULL);
		$this->assertSame(self::REASON_FAILED, $apply['reason'] ?? NULL);
		$this->assertLastStillChanged();
	}

	// ---- (d) a completed apply: the real end of sync_package_pfblockerng() ---------------

	private function seedApplyEnvironment(): void
	{
		$gen = 'installedpackages/pfblockerng/config/0';
		foreach (['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'pfb_interval' => '24', 'pfb_reuse' => '', 'enable_cb' => 'on'] as $key => $value) {
			config_set_path("{$gen}/{$key}", $value);
		}
		foreach (['enable_dup', 'enable_agg', 'enable_float', 'enable_log', 'killstates', 'ip_placeholder', 'inbound_deny_action', 'outbound_deny_action', 'pass_order', 'autorule_suffix'] as $key) {
			config_set_path("installedpackages/pfblockerngipsettings/config/0/{$key}", '');
		}
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock', 'etmatch', 'p24_max_var', 'p24_dmax_var', 'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		foreach (['top1m_enable', 'top1m_count', 'top1m_inclusion', 'pfb_py_reply', 'pfb_regex', 'pfb_regex_list', 'pfb_cname', 'tld_allow', 'pfb_py_nolog', 'pfb_noaaaa', 'pfb_noaaaa_list', 'pfb_gp', 'pfb_gp_bypass_list', 'pfb_dnsbl_rule', 'tld_wildcard', 'pfb_control'] as $key) {
			config_set_path("{$dnsbl}/{$key}", '');
		}
		$GLOBALS['g']['pfblockerng_install'] = FALSE;
		$GLOBALS['pfb']['install']      = FALSE;
		$GLOBALS['pfb']['domain_clear'] = FALSE;
		$GLOBALS['pfb']['save']         = FALSE;
		pfb_mark_pending_changes();
	}

	public function testCompletedApplySettlesAnOpenRecordAsApplied(): void
	{
		$this->seedRecord('waiting');
		$this->seedApplyEnvironment();

		sync_package_pfblockerng();

		$this->assertFalse(pfb_pending_changes(), 'before-state check: the pass applied the pending mark');
		$apply = $this->apply();
		$this->assertSame('applied', $apply['outcome'] ?? NULL);
		$this->assertSame(self::REASON_APPLIED, $apply['reason'] ?? NULL, 'a pass that launched no reload does not claim one');
		$this->assertLastStillChanged();
	}

	/** issue #5435: a whole pass goes on past an Adblock list line that holds only a dot, and keeps the names around it. */
	public function testAPassGoesOnPastAnAdblockLineOfADotAlone(): void
	{
		$this->seedRecord('waiting');
		$this->seedDnsblEnvironment();
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'Lists',
			'action'    => 'unbound',
			'cron'      => 'EveryDay',
			'logging'   => 'enabled',
			'order'     => 'default',
			'row'       => [],
			'custom'    => base64_encode("[Adblock Plus 2.0]\none.example.com\n.\n0.0.0.0 .\ntwo.example.com\n"),
		]]);

		sync_package_pfblockerng();

		$this->assertSame('applied', $this->apply()['outcome'] ?? NULL, 'the pass reaches its end');
		$this->assertSame(
			['["d","one.example.com"]', '["d","two.example.com"]'],
			file($GLOBALS['pfb']['dnsdir'] . '/Lists_custom.txt', FILE_IGNORE_NEW_LINES)
		);
	}

	/** @return array<string,mixed> a group whose Custom List blocks one name */
	private static function customGroup(string $name, string $logging = 'enabled', string $order = 'default', string $top1m = ''): array
	{
		return ['aliasname' => $name, 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => $logging, 'order' => $order,
			'filter_top1m' => $top1m, 'row' => [], 'custom' => base64_encode("one.example.com\n")];
	}

	/** Runs one Update with the given groups and settings. @return array<string,mixed> the published manifest */
	private function updateWith(array $groups, array $settings = []): array
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
		foreach ($settings as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$this->assertFalse(pfb_pending_changes(), 'the pass applied the pending mark');

		return json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	private function seedDnsblEnvironment(): void
	{
		$this->seedApplyEnvironment();
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = $this->dir . '/' . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['unbound_py_top1m'] = "{$this->dir}/pfb_py_top1m.txt";
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		foreach (['whitelist' => '', 'tld_wildcard' => 'on', 'tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => ''] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
	}

	/** @return list<string> group/log flag, plus the row's TOP1M mark */
	private static function manifestRows(array $manifest): array
	{
		return array_map(static fn (array $feed): string => "{$feed['group']}/{$feed['log_flag']}" . (isset($feed['top1m']) ? '/top1m' : ''), $manifest['feeds']);
	}

	/** @return iterable<string,array{0:list<array<string,mixed>>,1:list<string>}> */
	public static function changedGroups(): iterable
	{
		$a = self::customGroup('A');
		$b = self::customGroup('B', 'nxdomain_log');
		yield 'B moved before A'   => [[$b, $a], ['DNSBL_B/3', 'DNSBL_A/1']];
		yield 'B set to Primary'   => [[$a, self::customGroup('B', 'nxdomain_log', 'primary')], ['DNSBL_B/3', 'DNSBL_A/1']];
		yield 'A set to NXDOMAIN'  => [[self::customGroup('A', 'nxdomain_log'), $b], ['DNSBL_A/3', 'DNSBL_B/3']];
		yield 'A filtered by TOP1M' => [[self::customGroup('A', 'enabled', 'default', 'on'), $b], ['DNSBL_A/1/top1m', 'DNSBL_B/3']];
	}

	/**
	 * issue #5497. Given two groups whose lists are built and published
	 * When a group's place, mode or TOP1M filter changes and an Update builds no list again
	 * Then the manifest the resolver reads carries the change.
	 */
	#[DataProvider('changedGroups')]
	public function testAnUpdatePublishesChangedGroupsWithoutBuildingAList(array $groups, array $rows): void
	{
		$this->seedDnsblEnvironment();
		$first = $this->updateWith([self::customGroup('A'), self::customGroup('B', 'nxdomain_log')]);
		$this->assertSame(['DNSBL_A/1', 'DNSBL_B/3'], self::manifestRows($first), 'before-state: both groups are published');
		file_put_contents($GLOBALS['pfb']['log'], '');

		$manifest = $this->updateWith($groups);

		$this->assertSame($rows, self::manifestRows($manifest));
		$this->assertSame(2, preg_match_all('/\[ [AB]_custom \]\s+exists\./', (string) file_get_contents($GLOBALS['pfb']['log'])), 'no list was built again');
	}

	/** @return iterable<string,array{0:array<string,string>,1:string,2:mixed}> */
	public static function changedSettings(): iterable
	{
		yield 'global mode' => [['global_log' => 'nxdomain_log'], 'builtin_log_flag', '3'];
		yield 'TLD Blacklist' => [['tld_wildcard_blacklist' => base64_encode("zip\n")], 'tld_wildcard_blacklist', ['zip']];
		yield 'TLD Exclusion' => [['tld_wildcard_exclusion' => base64_encode("example.com\n")], 'tld_wildcard_exclusion', ['example.com']];
	}

	/** issue #5497: the same for a DNSBL setting that the manifest carries. */
	#[DataProvider('changedSettings')]
	public function testAnUpdatePublishesChangedManifestSettingsWithoutBuildingAList(array $settings, string $key, mixed $want): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B', 'nxdomain_log')];
		$this->assertNotSame($want, $this->updateWith($groups)['config'][$key], 'before-state: the setting is not published');

		$this->assertSame($want, $this->updateWith($groups, $settings)['config'][$key]);
	}

	/** @return iterable<string,array{0:list<string>}> */
	public static function refusedGroups(): iterable
	{
		yield 'a list added'    => [['C', 'A', 'B']];
		yield 'a list replaced' => [['C', 'A']];
	}

	/**
	 * issue #5497. Given a publication refused because the lists do not fit in RAM
	 * When the next Update brings a whitelist edit and the lists still do not fit
	 * Then that edit is applied to the lists in use, and once they fit an Update publishes the refused change.
	 */
	#[DataProvider('refusedGroups')]
	public function testARefusedPublicationHoldsNoLaterChangeAndGoesOutOnceItFits(array $names): void
	{
		$this->seedDnsblEnvironment();
		config_set_path('unbound/enable', '');	// only a pass with the Resolver on writes the whitelist
		$this->updateWith([self::customGroup('A'), self::customGroup('B')]);
		$groups = array_map(self::customGroup(...), $names);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		try {
			$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], self::manifestRows($this->updateWith($groups)), 'before-state: the new lists are refused');

			$manifest = $this->updateWith($groups, ['whitelist' => base64_encode("allowed.example.com\n")]);
			$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], self::manifestRows($manifest), 'still refused');
			$this->assertContains('allowed.example.com', $manifest['config']['user_whitelist']);
			$this->assertStringContainsString('allowed.example.com', (string) file_get_contents($GLOBALS['pfb']['unbound_py_wh']));
			$this->assertEmpty($GLOBALS['pfb']['dnsbl_publish_failed'], 'the reload is not held');
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}

		$this->assertSame(array_map(static fn (string $name): string => "DNSBL_{$name}/1", $names), self::manifestRows($this->updateWith($groups)));
	}

	/** @return list<string> the messages of the sync-status ledger's open DNSBL publish entries */
	private function refusals(): array
	{
		return array_column(array_filter(pfb_sync_status_list_open($this->dir, 'dnsbl'), static fn (array $e): bool => $e['stage'] === 'publish'), 'message');
	}

	/** Two groups are published; then an Update adds a third while RAM is too small for any list. @return list<array<string,mixed>> the three groups */
	private function refuseAThirdGroup(): array
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$this->assertSame([], $this->refusals(), 'before-state: no open entry');
		$groups[] = self::customGroup('C');
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], self::manifestRows($this->updateWith($groups)), 'before-state: the new lists are refused');
		return $groups;
	}

	/**
	 * Given a publication refused because the lists do not fit in RAM
	 * When the lists in use are found converged, as the tick does
	 * Then the ledger still says that an update waits and why, until an Update publishes it.
	 */
	public function testARefusedPublicationStaysInTheLedgerUntilItGoesOut(): void
	{
		try {
			$groups = $this->refuseAThirdGroup();
			$refused = $this->refusals();
			$this->assertCount(1, $refused);
			$this->assertStringContainsString('the new lists do not fit in RAM even on their own', $refused[0]);

			file_put_contents("{$this->dir}/unbound.conf", "python-script: pfb_unbound.py\n");
			$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;
			$this->assertTrue(pfb_dnsbl_apply_ledger_update(), 'given: the lists in use are converged');
			$this->assertSame($refused, $this->refusals(), 'converged lists say nothing about the ones that wait');
			$this->updateWith($groups);
			$this->assertSame($refused, $this->refusals(), 'refused again: one entry');
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem'], $GLOBALS['pfb_test_process_running']);
		}

		$this->assertCount(3, self::manifestRows($this->updateWith($groups)), 'given: it fits now');
		$this->assertSame([], $this->refusals());
	}

	/** @return iterable<string,array{0:string,1:string}> a published file, and a path it cannot be written to */
	public static function unwritableFiles(): iterable
	{
		yield 'the manifest'                      => ['unbound_py_sources', 'missing/file'];
		yield 'the folder of the lists'           => ['unbound_py_rawdir', 'missing/file'];
		yield 'the TOP1M list'                    => ['unbound_py_top1m', 'missing/file'];
		yield 'a folder instead of the TOP1M list' => ['unbound_py_top1m', 'folder'];
	}

	/** The entry names the cause that holds the lists back now, not the one that did first. */
	#[DataProvider('unwritableFiles')]
	public function testTheEntryNamesTheCauseOfTheLastTry(string $file, string $unwritable): void
	{
		try {
			$groups = $this->refuseAThirdGroup();
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		mkdir("{$this->dir}/folder");
		file_put_contents("{$this->dir}/pfbalexawhitelist.txt", "example.com\n");
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/top1m_enable', $file === 'unbound_py_top1m' ? 'on' : '');
		$path = $GLOBALS['pfb'][$file];
		$GLOBALS['pfb'][$file] = "{$this->dir}/{$unwritable}";	// room now, but this file cannot be written
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
		sync_package_pfblockerng();
		$GLOBALS['pfb'][$file] = $path;

		$this->assertSame([PFB_DNSBL_UPDATE_FAILED_NOTICE], $this->refusals());

		$this->updateWith($groups, ['top1m_enable' => '']);
		$this->assertSame([], $this->refusals(), 'published: closed');
	}

	/** @return iterable<string,array{0:bool}> */
	public static function refusedChanges(): iterable
	{
		yield 'a new list'        => [TRUE];
		yield 'a new group order' => [FALSE];	// no list is built, so none is recorded as waiting
	}

	/** With every group removed an Update publishes the empty manifest. When that fails, the published lists are not what is configured. */
	#[DataProvider('refusedChanges')]
	public function testTheEntryStaysWhenTheEmptyPublicationFails(bool $new_list): void
	{
		try {
			$new_list ? $this->refuseAThirdGroup() : $this->refuseTheReversedOrder();
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$raw = $GLOBALS['pfb']['unbound_py_rawdir'];
		$GLOBALS['pfb']['unbound_py_rawdir'] = "{$this->dir}/missing/raw";
		sync_package_pfblockerng();
		$GLOBALS['pfb']['unbound_py_rawdir'] = $raw;
		$this->assertSame($new_list, file_exists("{$this->dir}/pfb_dnsbl_unapplied"), 'given');
		$this->assertCount(1, $this->refusals());

		$this->assertSame([], $this->updateWith([])['feeds']);
		$this->assertSame([], $this->refusals(), 'the empty manifest is published: closed');
	}

	/** Without a group an Update publishes the empty manifest again. While that fails, its notice comes once. */
	public function testARepeatedFailureOfTheEmptyPublicationIsToldOnce(): void
	{
		$this->seedDnsblEnvironment();
		$this->updateWith([self::customGroup('A')]);
		$this->assertSame([], $this->updateWith([])['feeds'], 'given: the empty manifest is published');
		$raw = $GLOBALS['pfb']['unbound_py_rawdir'];
		$GLOBALS['pfb']['unbound_py_rawdir'] = "{$this->dir}/missing/raw";
		$GLOBALS['pfb_test_file_notices'] = [];

		sync_package_pfblockerng();
		sync_package_pfblockerng();

		$this->assertCount(1, $this->refusals());
		$this->assertCount(1, array_filter($GLOBALS['pfb_test_file_notices'], static fn (array $n): bool => in_array(PFB_DNSBL_UPDATE_FAILED_NOTICE, $n, TRUE)));
		$GLOBALS['pfb']['unbound_py_rawdir'] = $raw;
		$this->updateWith([]);
		$this->assertSame([], $this->refusals(), 'published: closed');
	}

	/** An older release wrote a feed without its provenance: such a manifest is not what is configured, and is written again. */
	public function testAManifestWithoutAProvenanceIsPublishedAgain(): void
	{
		$this->seedDnsblEnvironment();
		$manifest = $this->updateWith([self::customGroup('A')]);
		unset($manifest['feeds'][0]['provenance']);
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], json_encode($manifest));

		$this->assertSame('user', $this->updateWith([self::customGroup('A')])['feeds'][0]['provenance'] ?? NULL);
	}

	/** Two groups are published; then an Update with their order reversed is refused. @return list<array<string,mixed>> the published order */
	private function refuseTheReversedOrder(): array
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->updateWith(array_reverse($groups));
		$this->assertCount(1, $this->refusals(), 'before-state: the new group order is refused');
		return $groups;
	}

	/** @return iterable<string,array{0:bool}> */
	public static function updateKinds(): iterable
	{
		yield 'full Update'      => [FALSE];
		yield 'scheduled Update' => [TRUE];
	}

	/** Without its TOP1M list an Update publishes no group order or setting (issue #5497). The change still waits. */
	#[DataProvider('updateKinds')]
	public function testTheEntryStaysWhileTheTop1mListIsMissing(bool $scheduled): void
	{
		try {
			$groups = $this->refuseTheReversedOrder();
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/top1m_enable', 'on');
		if ($scheduled) {
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		}

		sync_package_pfblockerng();

		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], self::manifestRows($manifest), 'given: the reversed order is not published');
		$this->assertCount(1, $this->refusals());

		unset($GLOBALS['pfb']['scheduled_runtime_cron']);
		$this->assertSame(['DNSBL_B/1', 'DNSBL_A/1'], self::manifestRows($this->updateWith(array_reverse($groups), ['top1m_enable' => ''])), 'TOP1M is off');
		$this->assertSame([], $this->refusals());
	}

	/** @return iterable<string,array{0:string}> */
	public static function withdrawals(): iterable
	{
		yield 'the change is taken back' => ['revert'];
		yield 'DNSBL is turned off'      => ['off'];
	}

	/** A refused change that no longer waits leaves no entry behind. */
	#[DataProvider('withdrawals')]
	public function testARefusedChangeThatIsWithdrawnLeavesTheLedger(string $how): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		try {
			$this->updateWith(array_reverse($groups));
			$this->assertCount(1, $this->refusals(), 'before-state: the new group order is refused');
			if ($how === 'off') {
				PfbConfig::write('dnsbl/pfb_dnsbl', '');
				$GLOBALS['pfb']['save'] = TRUE;	// the DNSBL page saves
			} else {
				config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
			}

			pfb_mark_pending_changes();
			sync_package_pfblockerng();

			$this->assertSame([], $this->refusals());
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
	}

	/** A scheduled pass tries no saved change, so a refused one still waits after it. */
	public function testAScheduledPassKeepsTheEntryOfARefusedSavedChange(): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		try {
			$this->updateWith(array_reverse($groups));
			$this->assertCount(1, $this->refusals(), 'before-state: the new group order is refused');
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;

			sync_package_pfblockerng();

			$this->assertCount(1, $this->refusals());
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
	}

	/** @return iterable<string,array{0:callable(list<array<string,mixed>>): list<array<string,mixed>>,1:int}> what the configuration becomes, the entries left */
	public static function reverts(): iterable
	{
		yield 'to what is published' => [static fn (array $groups): array => $groups, 0];
		yield 'to a third state, neither refused nor published' => [static fn (array $groups): array => [$groups[0], self::customGroup('B', 'nxdomain_log')], 1];
		// C has no list yet and its download is refused, so the pass has the published rows and no row for C.
		yield 'to what is published plus a feed the pass has no list of' => [static fn (array $groups): array => [...$groups, ['custom' => '',
			'row' => [['url' => 'http://127.0.0.1:9/list.txt', 'state' => 'Enabled', 'header' => 'C_feed', 'format' => 'auto']]] + self::customGroup('C')], 1];
	}

	/**
	 * Given a refused group order, and a configuration history revert, which marks nothing pending, so no full Update comes for it
	 * When a scheduled Update runs
	 * Then it closes the entry only when the whole configuration is what is published.
	 */
	#[DataProvider('reverts')]
	public function testAScheduledPassClosesTheEntryOnlyWhenTheConfigurationIsWhatIsPublished(callable $revert, int $left): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		try {
			$this->updateWith(array_reverse($groups));
			$this->assertCount(1, $this->refusals(), 'before-state: the new group order is refused');
			config_set_path('installedpackages/pfblockerngdnsbl/config', $revert($groups));
			$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;

			sync_package_pfblockerng();

			$this->assertCount($left, $this->refusals());
			$this->assertSame($left === 1, file_exists("{$this->dir}/pfb_dnsbl_told"), 'closed with its record, so the same change is told again');
			$rows = self::manifestRows(json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE));
			$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], $rows, 'given: the pass published nothing');
		} finally {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
	}

	/** issue #5497: a publication that fails for another reason, here no room for the new lists, holds no other change either. */
	public function testAFailedPublicationHoldsNoOtherChangeAndIsRetried(): void
	{
		$this->seedDnsblEnvironment();
		config_set_path('unbound/enable', '');	// only a pass with the Resolver on writes the whitelist
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$reversed = array_reverse($groups);
		$raw_dir = $GLOBALS['pfb']['unbound_py_rawdir'];
		$GLOBALS['pfb']['unbound_py_rawdir'] = "{$this->dir}/missing/raw";

		$manifest = $this->updateWith($reversed, ['whitelist' => base64_encode("allowed.example.com\n")]);

		$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], self::manifestRows($manifest), 'the publication failed');
		$this->assertContains('allowed.example.com', $manifest['config']['user_whitelist']);
		$this->assertEmpty($GLOBALS['pfb']['dnsbl_publish_failed'], 'the reload is not held');

		$GLOBALS['pfb']['unbound_py_rawdir'] = $raw_dir;
		$this->assertSame(['DNSBL_B/1', 'DNSBL_A/1'], self::manifestRows($this->updateWith($reversed)));
	}

	/** issue #5497: a scheduled pass builds only the lists that are due and leaves saved changes pending, so it publishes none. */
	public function testAScheduledPassDoesNotPublishASavedChange(): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B')];
		$this->updateWith($groups);
		$GLOBALS['pfb']['scheduled_runtime_cron'] = TRUE;
		config_set_path('installedpackages/pfblockerngdnsbl/config', array_reverse($groups));

		sync_package_pfblockerng();

		$rows = self::manifestRows(json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE));
		$this->assertSame(['DNSBL_A/1', 'DNSBL_B/1'], $rows);
	}

	/** issue #5497: with no list left the pass takes its own branch, which publishes the empty manifest. */
	public function testAnUpdateWithoutListsPublishesTheEmptyManifestWithTheSettings(): void
	{
		$this->seedDnsblEnvironment();
		$this->updateWith([self::customGroup('A')]);

		$manifest = $this->updateWith([], ['tld_wildcard_blacklist' => base64_encode("zip\n")]);

		$this->assertSame([], $manifest['feeds']);
	}

	/** issue #5497: a Permit list compares equal to its published row. */
	public function testAPublishedPermitListIsNotOutdated(): void
	{
		$this->seedDnsblEnvironment();
		$this->updateWith([self::customGroup('A')]);
		$rows = [pfb_feed_manifest_row('A_custom', 'DNSBL_A', '1', 'feed', 'permit', 'on')];
		$this->assertTrue(pfb_dnsbl_manifest_outdated($rows), 'before-state: it is published as a block list');

		$this->assertIsArray(pfb_unbound_python_sources($rows));

		$this->assertFalse(pfb_dnsbl_manifest_outdated($rows));
	}

	/** issue #5497: without its TOP1M source a publication fails and holds the reload of every other change. */
	public function testAMissingTop1mSourceDoesNotAskForAPublication(): void
	{
		$this->seedDnsblEnvironment();
		$this->updateWith([self::customGroup('A')]);
		$rows = [pfb_feed_manifest_row('A_custom', 'DNSBL_A', '1', 'user')];
		$this->assertFalse(pfb_dnsbl_manifest_outdated($rows), 'before-state: nothing changed');
		$GLOBALS['pfb']['dnsbl_top1m'] = PfbToggle::On;

		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertFalse(pfb_dnsbl_manifest_outdated($rows), 'TOP1M is on, its list is not there yet');
		$this->assertStringContainsString('TOP1M list is missing', (string) file_get_contents($GLOBALS['pfb']['log']), 'the log says why the change waits');
		file_put_contents($this->dir . '/pfbalexawhitelist.txt', "example.com\n");
		$this->assertTrue(pfb_dnsbl_manifest_outdated($rows), 'its list arrived');
	}

	/** issue #5497: an Update with nothing to apply publishes nothing, so the resolver does not reload. */
	public function testAnUpdateWithNoChangeKeepsThePublishedManifest(): void
	{
		$this->seedDnsblEnvironment();
		$groups = [self::customGroup('A'), self::customGroup('B', 'nxdomain_log', 'primary', 'on')];
		$this->updateWith($groups);
		$inode = fileinode($GLOBALS['pfb']['unbound_py_sources']);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->updateWith($groups);

		clearstatcache();
		$this->assertSame($inode, fileinode($GLOBALS['pfb']['unbound_py_sources']), 'the manifest was not replaced');
		$this->assertStringNotContainsString('Assembling DNSBL database', (string) file_get_contents($GLOBALS['pfb']['log']));
	}

	public function testUnclearedPendingMarkerSettlesAnOpenRecordAsFailed(): void
	{
		$this->seedRecord('waiting');
		$this->seedApplyEnvironment();
		// A due-ledger entry that cannot be rewritten keeps the marker, as an unconfirmed reload does.
		$this->assertTrue(pfb_due_ledger_write_entry('cron', ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => TRUE], $this->dir));
		$ledger = json_decode((string) file_get_contents($this->dir . '/pfb_due_ledger.json'), TRUE);
		$ledger['dcc'] = 'not-an-entry';
		file_put_contents($this->dir . '/pfb_due_ledger.json', json_encode($ledger));

		sync_package_pfblockerng();

		$apply = $this->apply();
		$this->assertSame('failed', $apply['outcome'] ?? NULL);
		$this->assertSame(self::REASON_RELOAD, $apply['reason'] ?? NULL);
		$this->assertTrue(pfb_pending_changes(), 'the pending mark survives');
		$this->assertLastStillChanged();
	}

	// ---- (d2) what a completed pass records for the receiver (#3453) ---------------------

	/** Manual VIP mode with a VIP that fails validation: pfb_global() force-disables DNSBL (#331). */
	private function seedInvalidVip(): void
	{
		$GLOBALS['pfb_test_vip_list'] = [];
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', '');
		PfbConfig::write('dnsbl/dnsbl_interface', 'opt-double');
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip4', '_vip_test_missing');
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/tld_allow', 'on');	// issue #3539: a built-in answers with the VIP, so it is validated
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/tld_allow_gtld', 'com');	// TLD Allow is on only with a selection
	}

	/** @return list<string> */
	private function noticeTitles(): array
	{
		return array_column($GLOBALS['pfb_test_file_notices'], 'id');
	}

	public function testLocalApplyWithoutAReceiveRecordRecordsNoFindings(): void
	{
		$this->seedApplyEnvironment();
		$this->seedInvalidVip();

		sync_package_pfblockerng();

		$this->assertFalse(pfb_pending_changes(), 'before-state check: the pass completed');
		$this->assertContains('pfBlockerNG DNSBL', $this->noticeTitles(), 'before-state check: the VIP failed validation');
		$this->assertNotContains('pfBlockerNG Sync', $this->noticeTitles(), 'a node that never received policy raises no Sync notice');
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_findings.json');
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_receive.json', 'and no receive record is created');
	}

	public function testCompletedApplyWithAReceiveRecordRecordsTheFindingsOnce(): void
	{
		$this->seedRecord('waiting');
		$this->seedApplyEnvironment();
		$this->seedInvalidVip();
		config_set_path('installedpackages/pfblockernglistsv4/config', [[
			'aliasname' => 'Top', 'action' => 'Deny_Inbound', 'cron' => 'EveryDay', 'autoproto_in' => '', 'autoproto_out' => '', 'agateway_in' => 'default', 'agateway_out' => 'default',
			'row'       => [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/top', 'header' => 'DNSBLIP']],
		]]);

		sync_package_pfblockerng();
		$this->seedApplyEnvironment();
		$this->seedInvalidVip();
		sync_package_pfblockerng();

		$findings = pfb_sync_findings_read($this->dir)['findings'];
		$this->assertContains('DNSBL disabled: the DNSBL VIP failed validation', $findings);
		$this->assertContains('Header skipped as reserved: DNSBLIP (pfblockernglistsv4)', $findings, 'the pass captured its reserved-header skips');
		$this->assertSame(1, count(array_keys($this->noticeTitles(), 'pfBlockerNG Sync', TRUE)), 'one notice for unchanged findings');
	}

	public function testARefusedOnlyReceiveRecordRecordsNoFindings(): void
	{
		$this->seedState(['accepted_digest' => NULL, 'last' => ['time' => time() - 100, 'outcome' => 'refused', 'reason' => 'syncscope is not policy']]);
		$this->seedApplyEnvironment();
		$this->seedInvalidVip();

		sync_package_pfblockerng();

		$this->assertFalse(pfb_pending_changes(), 'before-state check: the pass completed');
		$this->assertContains('pfBlockerNG DNSBL', $this->noticeTitles(), 'before-state check: the VIP failed validation');
		$this->assertNotContains('pfBlockerNG Sync', $this->noticeTitles(), 'a node that never accepted a policy raises no Sync notice');
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_findings.json');
	}

	public function testTheSyncPageSaveStopsTheFindingsAndForgetsTheRecordedOnes(): void
	{
		$this->seedRecord('waiting');
		$this->seedApplyEnvironment();
		$this->seedInvalidVip();
		sync_package_pfblockerng();
		$this->assertFileExists($this->dir . '/pfb_sync_findings.json', 'before-state check: an accepting receiver records them');

		pfb_sync_receive_accepted_clear($this->dir);

		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_findings.json', 'the role flip forgets the stored findings');
		$this->seedApplyEnvironment();
		sync_package_pfblockerng();

		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_findings.json', 'a former receiver records nothing on the next pass');
		$this->assertSame(1, count(array_keys($this->noticeTitles(), 'pfBlockerNG Sync', TRUE)), 'and raises no further Sync notice');
		$panel = pfb_sync_receiver_panel(pfb_sync_receive_state_read($this->dir), NULL, pfb_sync_findings_read($this->dir), []);
		$this->assertNotSame('', $panel, 'the receive record keeps the panel');
		$this->assertStringNotContainsString('failed validation', $panel, 'and it lists no findings');
	}

	// A pass that saw the accepted digest just before a Sync save can write the findings after the save removed them.
	public function testAFormerReceiverShowsNoFindingsAnApplyWroteAfterTheSyncSave(): void
	{
		$this->seedRecord('waiting');
		pfb_sync_receive_accepted_clear($this->dir);
		pfb_sync_findings_record(['DNSBL disabled: the DNSBL VIP failed validation'], $this->dir);
		$this->assertFileExists($this->dir . '/pfb_sync_findings.json', 'before-state check: the late write landed');

		$panel = pfb_sync_receiver_panel(pfb_sync_receive_state_read($this->dir), NULL, pfb_sync_findings_read($this->dir), []);

		$this->assertNotSame('', $panel, 'the receive record keeps the panel');
		$this->assertStringNotContainsString('failed validation', $panel, 'a node that no longer accepts policy lists no findings');
	}

	public function testCompletedApplyRecordsTheCopiedAliasAndFilterState(): void
	{
		$this->seedApplyEnvironment();
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', ''); // a disabled pass still reconciles both writers
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_copied.json', 'before-state check');

		sync_package_pfblockerng();

		$recorded = pfb_sync_copied_read($this->dir)['recorded'];
		$this->assertArrayHasKey('aliases', $recorded, 'the alias writer ran the detector');
		$this->assertArrayHasKey('filter', $recorded, 'the filter writer ran the detector');
	}

	/** The pass's own apply reconciliation fails, so it leaves the pending mark unsettled, as an unconfirmed reload does. */
	private function breakTheDueLedger(): void
	{
		$this->assertTrue(pfb_due_ledger_write_entry('cron', ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => TRUE], $this->dir));
		$ledger = json_decode((string) file_get_contents($this->dir . '/pfb_due_ledger.json'), TRUE);
		$ledger['dcc'] = 'not-an-entry';
		file_put_contents($this->dir . '/pfb_due_ledger.json', json_encode($ledger));
	}

	/**
	 * Runs $action once from inside the next pass; the logger double is the pass's first observable
	 * call after it captured its start. Waits for the next second first unless $sameSecond.
	 */
	private function duringPass(callable $action, bool $sameSecond = FALSE): ArrayObject
	{
		$probe = new ArrayObject(['fired' => FALSE]);
		$GLOBALS['pfb_test_logger_calls'] = new class ($action, $probe, $sameSecond) implements ArrayAccess {
			public function __construct(private $action, private ArrayObject $probe, private bool $sameSecond) {}
			public function offsetExists(mixed $o): bool { return FALSE; }
			public function offsetGet(mixed $o): mixed { return NULL; }
			public function offsetSet(mixed $o, mixed $v): void
			{
				if (!$this->probe['fired']) {
					$this->probe['fired'] = TRUE;
					$this->sameSecond || time_sleep_until(floor(microtime(TRUE)) + 1);
					($this->action)();
				}
			}
			public function offsetUnset(mixed $o): void {}
		};

		return $probe;
	}

	/** @return array<string,mixed> outcome and reason of the apply record, nothing else */
	private function settled(): array
	{
		return array_intersect_key($this->apply() ?? [], ['outcome' => 1, 'reason' => 1]);
	}

	/** @return iterable<string,array{0:bool,1:array<string,string>}> */
	public static function passKinds(): iterable
	{
		yield 'completed pass'   => [FALSE, ['outcome' => 'applied', 'reason' => self::REASON_APPLIED]];
		yield 'unconfirmed pass' => [TRUE, ['outcome' => 'failed', 'reason' => self::REASON_RELOAD]];
	}

	/** @param array<string,string> $settled */
	#[DataProvider('passKinds')]
	public function testTickRestampDuringAPassDoesNotHideThatThePassSettledTheRecord(bool $unconfirmed, array $settled): void
	{
		// The tick re-stamps an open record as waiting (outside the window) on every run, before it takes any lock.
		$this->seedRecord('waiting', '', 100);
		$this->seedApplyEnvironment();
		$unconfirmed && $this->breakTheDueLedger();
		$probe = $this->duringPass(fn () => pfb_sync_apply_record('waiting', self::REASON_WINDOW, $this->dir));

		sync_package_pfblockerng();

		$this->assertTrue($probe['fired'], 'before-state check: the re-stamp ran inside the pass');
		$this->assertSame($unconfirmed, pfb_pending_changes(), 'before-state check: the pass ended as the case says');
		$this->assertSame($settled, $this->settled());
		$this->assertLastStillChanged();
	}

	/** @param array<string,string> $settled */
	#[DataProvider('passKinds')]
	public function testPassLeavesARecordReopenedAfterItStartedWaiting(bool $unconfirmed, array $settled): void
	{
		$this->seedRecord('waiting', '', 100);
		$this->seedApplyEnvironment();
		$unconfirmed && $this->breakTheDueLedger();
		// recv_done's order: open the record, then mark pending.
		$probe = $this->duringPass(function (): void {
			pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
			pfb_mark_pending_changes();
		});

		sync_package_pfblockerng();

		$this->assertTrue($probe['fired'], 'before-state check: the receive reopened the record inside the pass');
		$this->assertTrue(pfb_pending_changes(), 'the receive the pass did not apply stays pending, so the next tick applies it');
		$this->assertSame(['outcome' => 'waiting'], $this->settled(), 'the pass did not apply that receive');
		$this->assertLastStillChanged();
	}

	// ---- (e) a mark taken during a pass belongs to the next pass -------------------------

	/**
	 * Given a pass that starts with a pending mark and finishes cleanly
	 * When a mark is taken inside the pass
	 * Then the marker survives it, because the pass cleared only the mark it saw at its start
	 */
	public function testAMarkTakenInsideACompletedPassSurvivesIt(): void
	{
		$this->seedApplyEnvironment();
		$this->assertFileExists($GLOBALS['pfb']['pending_marker'], 'before-state check: the pass starts with a mark');
		$atStart = (string) file_get_contents($GLOBALS['pfb']['pending_marker']);
		$probe = $this->duringPass(static fn () => pfb_mark_pending_changes(), TRUE);

		sync_package_pfblockerng();

		$this->assertTrue($probe['fired'], 'before-state check: the mark was taken inside the pass');
		$this->assertTrue(pfb_pending_changes(), 'a mark taken during the pass must survive it, so the next tick applies what the pass did not see');
		$this->assertNotSame($atStart, (string) file_get_contents($GLOBALS['pfb']['pending_marker']), 'and it is the mark of the pass, not the one the pass started with');
	}

	/**
	 * Given a pass that starts with no pending mark and finishes cleanly
	 * When a mark is taken inside the pass
	 * Then the marker survives it, because the pass saw no mark and so clears none
	 */
	public function testAMarkTakenInsideACompletedPassThatStartedCleanSurvivesIt(): void
	{
		$this->seedApplyEnvironment();
		unlink($GLOBALS['pfb']['pending_marker']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'before-state check: the pass starts with no mark');
		$probe = $this->duringPass(static fn () => pfb_mark_pending_changes(), TRUE);

		sync_package_pfblockerng();

		$this->assertTrue($probe['fired'], 'before-state check: the mark was taken inside the pass');
		$this->assertTrue(pfb_pending_changes(), 'a mark taken during a pass that saw none must survive it');
	}

	public function testACompletedPassAppliesTheMarkItSawAtItsStart(): void
	{
		$this->seedApplyEnvironment();
		$this->assertFileExists($GLOBALS['pfb']['pending_marker'], 'before-state check: the pass starts with a mark');

		sync_package_pfblockerng();

		$this->assertFalse(pfb_pending_changes(), 'an untouched mark is applied by the pass');
	}

	public function testASurvivingMarkDoesNotKeepTheLedgerPending(): void
	{
		$this->seedApplyEnvironment();
		$this->assertTrue(pfb_due_ledger_write_entry('cron', ['last_run' => 0, 'next_due' => 0, 'jitter' => 0, 'pending_apply' => TRUE], $this->dir));
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir), 'before-state check: the ledger starts pending');
		$this->duringPass(static fn () => pfb_mark_pending_changes(), TRUE);

		sync_package_pfblockerng();

		$this->assertTrue(pfb_pending_changes(), 'before-state check: the mark survived the pass');
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir), 'the ledger is settled; the surviving marker alone carries the next apply');
	}

	public function testTickAppliesAPendingMarkTheLedgerDoesNotCarry(): void
	{
		$this->seedRecord('waiting');
		$this->seedPendingCron(FALSE, FALSE);
		$manualRuns = 0;
		$manual     = static function () use (&$manualRuns): bool {
			$manualRuns++;
			return TRUE;
		};

		$this->tick($manual);
		$this->assertSame(0, $manualRuns, 'before-state check: neither the ledger nor a marker is pending, so nothing is applied');

		pfb_mark_pending_changes();
		$this->tick($manual);

		$this->assertSame(1, $manualRuns, 'the marker alone makes the tick apply');
	}

	public function testASavePassLeavesTheMarkerAlone(): void
	{
		$this->seedApplyEnvironment();
		$GLOBALS['pfb']['save'] = TRUE;
		$this->assertFileExists($GLOBALS['pfb']['pending_marker'], 'before-state check: the pass starts with a mark');

		sync_package_pfblockerng();

		$this->assertTrue(pfb_pending_changes(), 'a settings-save pass applies no deferred change, so it stays pending');
	}

	/**
	 * Given a changed receive
	 * When recv_done writes the pending marker
	 * Then the apply record is already open: a pass that cleared an earlier mark either settles the record or leaves record and mark both
	 */
	public function testReceiveOpensTheRecordBeforeItMarksPending(): void
	{
		$this->receive(self::policyPayload());
		$this->assertNull($this->apply(), 'before-state check: the receive itself opens nothing');
		$markWriter = new class {
			public static array $outcomes = [];
			public static string $dir = '';
			public $context;
			public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
			{
				self::$outcomes[] = pfb_sync_receive_state_read(self::$dir)['apply']['outcome'] ?? NULL;
				return TRUE;
			}
			public function stream_write(string $data): int { return strlen($data); }
			public function stream_close(): void {}
		};
		$markWriter::$dir = $this->dir;
		$GLOBALS['pfb']['pending_marker'] = 'pfbmark://marker';
		$this->assertTrue(stream_wrapper_register('pfbmark', $markWriter::class), 'before-state check: the probe sees the marker write');

		try {
			pfblockerng_plugin_xmlrpc_recv_done(NULL);
		} finally {
			stream_wrapper_unregister('pfbmark');
		}

		$this->assertSame(['waiting'], $markWriter::$outcomes, 'the marker is written once, after the apply record opened');
	}

	// The settle compares the record's OPEN time with the pass start: opened in the pass's own second still settles.
	public function testSettleBoundaryIsTheSecondTheRecordWasOpenedIn(): void
	{
		$passStarted = time() - 10;
		$seed = fn (int $opened) => $this->seedState([
			'accepted_digest' => NULL,
			'last'            => NULL,
			'apply'           => ['time' => $passStarted + 5, 'opened' => $opened, 'outcome' => 'waiting'],
		]);

		$seed($passStarted);
		pfb_sync_apply_record('applied', '', $this->dir, FALSE, $passStarted);
		$this->assertSame(['outcome' => 'applied'], $this->settled(), 'opened in the pass start second, last moved later');

		$seed($passStarted + 1);
		pfb_sync_apply_record('applied', '', $this->dir, FALSE, $passStarted);
		$this->assertSame(['outcome' => 'waiting'], $this->settled(), 'opened the second after the pass started');
	}

	public function testLaterMovesKeepTheOpenTimeAndReopeningResetsIt(): void
	{
		$opened = time() - 100;
		$this->seedState(['accepted_digest' => NULL, 'last' => NULL, 'apply' => ['time' => $opened, 'opened' => $opened, 'outcome' => 'waiting']]);

		pfb_sync_apply_record('failed', self::REASON_FAILED, $this->dir);
		$this->assertSame($opened, $this->apply()['opened'] ?? NULL, 'a move keeps when the record was opened');
		$this->assertGreaterThan($opened, $this->apply()['time'] ?? 0);

		pfb_sync_apply_record('waiting', '', $this->dir, TRUE);
		$this->assertGreaterThan($opened, $this->apply()['opened'] ?? 0, 'opening again restarts it');
	}

	private function resetEnvironment(): void
	{
		$this->tearDown();
		$this->setUp();
	}

	// ---- (e) a local apply never creates or changes a record ----------------------------

	public function testLocalApplyWithNoOpenRecordLeavesTheApplyRecordNull(): void
	{
		$this->seedPendingCron(TRUE);
		$this->tick(static fn (): bool => TRUE);
		$this->assertNull($this->apply(), 'deferred outside the window');

		$this->resetEnvironment();
		$this->seedPendingCron(FALSE);
		$this->tick(static fn (): bool => FALSE);
		$this->assertNull($this->apply(), 'failed inside the window');

		$this->resetEnvironment();
		$this->seedApplyEnvironment();
		sync_package_pfblockerng();
		$this->assertNull($this->apply(), 'a completed local apply');
		$this->assertFileDoesNotExist($this->dir . '/pfb_sync_receive.json', 'no state file is created for it');
	}

	public function testAnAppliedRecordIsNotReopenedByALaterLocalFailureOrDeferral(): void
	{
		$time = $this->seedRecord('applied');
		$this->seedPendingCron(FALSE);
		$this->tick(static fn (): bool => FALSE);
		$this->assertSame(['time' => $time, 'outcome' => 'applied'], $this->apply(), 'a failed local apply');

		$this->resetEnvironment();
		$time = $this->seedRecord('applied');
		$this->seedPendingCron(TRUE);
		$this->tick(static fn (): bool => TRUE);
		$this->assertSame(['time' => $time, 'outcome' => 'applied'], $this->apply(), 'a deferred local apply');
	}

	// ---- (g) the receive helpers keep the apply record ----------------------------------

	public function testStateReadCarriesApplyOnlyWhenItIsAnArray(): void
	{
		// SyncPolicyReceiveTest pins the two-key shape for a state without an apply record.
		$this->assertSame(['accepted_digest' => NULL, 'last' => NULL], $this->state(), 'a missing file');

		file_put_contents($this->dir . '/pfb_sync_receive.json', json_encode(['accepted_digest' => NULL, 'last' => NULL, 'apply' => 'garbage']));
		$this->assertSame(['accepted_digest' => NULL, 'last' => NULL], $this->state(), 'a non-array apply is dropped');

		$time = $this->seedRecord('waiting');
		$this->assertSame(['time' => $time, 'outcome' => 'waiting'], $this->state()['apply'] ?? NULL);
	}

	public function testReceiveRecordKeepsAnExistingApplyRecord(): void
	{
		$time = $this->seedRecord('waiting');

		pfb_sync_receive_record('unchanged', str_repeat('c', 64), '', $this->dir);

		$this->assertSame(['time' => $time, 'outcome' => 'waiting'], $this->state()['apply'] ?? NULL);
		$this->assertSame('unchanged', $this->state()['last']['outcome']);
	}

	public function testAcceptedClearKeepsAnExistingApplyRecord(): void
	{
		$time = $this->seedRecord('failed', self::REASON_FAILED);

		pfb_sync_receive_accepted_clear($this->dir);

		$this->assertNull($this->state()['accepted_digest']);
		$this->assertSame(['time' => $time, 'outcome' => 'failed', 'reason' => self::REASON_FAILED], $this->state()['apply'] ?? NULL);
	}

	// ---- state file write ---------------------------------------------------------------

	public function testStateWriteIsAnOwnerOnlyRegularFile(): void
	{
		pfb_sync_receive_record('unchanged', str_repeat('d', 64), '', $this->dir);

		$path = $this->dir . '/pfb_sync_receive.json';
		$this->assertFalse(is_link($path));
		$this->assertTrue(is_file($path));
		clearstatcache();
		$this->assertSame(0600, fileperms($path) & 0777);
		$this->assertSame('unchanged', $this->state()['last']['outcome']);
		$this->assertSame(str_repeat('d', 64), $this->state()['accepted_digest']);
	}

	public function testStateWriteLeavesNoTempFileBehind(): void
	{
		pfb_sync_receive_record('unchanged', str_repeat('e', 64), '', $this->dir);

		// The writer stages through a '.pfb_schedule.' temp file beside an empty '.lock' sidecar.
		$leftovers = array_values(array_diff(
			array_map('basename', glob($this->dir . '/{.pfb_schedule.,pfb_sync_receive}*', GLOB_BRACE) ?: []),
			['pfb_sync_receive.json', 'pfb_sync_receive.json.lock']
		));
		$this->assertSame([], $leftovers);
	}
}
