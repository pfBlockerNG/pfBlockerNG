<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #2607 — a DNSBL manifest that is GONE must get an update pass from the very
 * next tick, whatever else is or is not due.
 *
 * The manifest is Python's sole DNSBL source (ADR-65). A real `pkg delete` tears it
 * down, and the reinstall's resync is a config-save pass, whose feed section — and
 * with it the pfb_dnsbl_manifest_missing() rebuild gate — is guarded by !$pfb['save'].
 * So the resolver comes back up matching nothing and stays that way until a feed
 * happens to fall due: minutes on an hourly schedule, a day on a daily one.
 *
 * This is a failure condition, not a change waiting for a convenient moment, so it
 * dispatches on the same footing as a *.fail marker.
 */
final class DnsblManifestTickRecoveryTest extends TestCase
{
	private string $dir = '';
	private string $stateDir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;
	private int $feedRuns = 0;
	/** @var list<mixed> what the last scheduled run was told */
	private array $feedArguments = [];

	/** One DNSBL group. Its feed is on Hold, so it is never due. */
	private const DNSBL_GROUPS = [[
		'aliasname' => 'T1', 'action' => 'unbound', 'cron' => 'EveryDay', 'schedule_override' => '',
		'row' => [['header' => 'held', 'url' => 'https://example.test/held', 'state' => 'Hold']],
	]];

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG = $GLOBALS['g'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_manifest_tick_' . getmypid() . '_' . uniqid();
		$this->stateDir = $this->dir . '/state';
		mkdir($this->stateDir, 0755, TRUE);
		$GLOBALS['pfb']['dbdir'] = $this->dir;
		$GLOBALS['pfb']['pending_marker'] = $this->dir . '/pfb_pending_changes';
		$GLOBALS['pfb']['schedule_state_dir'] = $this->stateDir;
		$GLOBALS['pfb']['runlog'] = $this->dir . '/run.log';
		$GLOBALS['pfb']['extraslog'] = $this->dir . '/extras.log';
		$GLOBALS['pfb']['log'] = $this->dir . '/pfb.log';
		$GLOBALS['pfb']['logdir'] = $this->dir;
		$GLOBALS['pfb']['errlog'] = $this->dir . '/error.log';
		$GLOBALS['pfb']['denydir'] = $this->dir . '/deny';
		$GLOBALS['pfb']['matchdir'] = $this->dir . '/match';
		$GLOBALS['pfb']['permitdir'] = $this->dir . '/permit';
		$GLOBALS['pfb']['nativedir'] = $this->dir . '/native';
		$GLOBALS['pfb']['dnsdir'] = $this->dir . '/dnsbl';
		foreach (['denydir', 'matchdir', 'permitdir', 'nativedir', 'dnsdir'] as $dir) {
			mkdir($GLOBALS['pfb'][$dir], 0755, TRUE);
		}
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['pfb']['blconfig'] = [];
		$GLOBALS['pfb']['php'] = $this->recorder();
		$GLOBALS['pfb']['unbound_py_sources'] = $this->dir . '/pfb_py_sources.json';
		$GLOBALS['config'] = [];

		// Live Python mode: the manifest is the resolver's only blocklist source.
		$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];

		// A schedule whose next occurrence is a day out: nothing is due this tick, so a
		// dispatch can only have come from the missing manifest.
		$now = new DateTimeImmutable('now', new DateTimeZone(date_default_timezone_get()));
		$slot = $now->modify('+1 day');
		$minute = intdiv((int) $slot->format('i'), 15) * 15;

		$general = [
			'pfb_scheduled_feed_updates' => 'on',
			'pfb_schedule_weekday' => $slot->format('N'),
			'pfb_schedule_hour' => $slot->format('G'),
			'pfb_schedule_minute' => (string) $minute,
			'skipfeed' => '0',
		];
		foreach ($general as $key => $value) {
			config_set_path('installedpackages/pfblockerng/config/0/' . $key, $value);
		}
		foreach (['suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en',
			'asn_reporting' => 'disabled', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => ''] as $key => $value) {
			config_set_path('installedpackages/pfblockerngipsettings/config/0/' . $key, $value);
		}
		foreach (['pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081',
			'pfb_dnsport_ssl' => '8443'] as $key => $value) {
			config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/' . $key, $value);
		}
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		// ADR-13 auto-VIP: without it, pfb_global()'s manual-mode VIP validation force-disables
		// DNSBL at runtime for these VIP-less fixtures, so the box under test would not be one
		// where DNSBL is actually live.
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip_auto', PfbToggle::On);
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		config_set_path('installedpackages/pfblockernglistsv4/config', [[
			'action' => 'Deny_Inbound',
			'cron' => 'EveryDay',
			'schedule_override' => '',
			'row' => [['header' => 'runtime', 'url' => 'https://example.test/feed', 'state' => 'Enabled']],
		]]);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', self::DNSBL_GROUPS);

		$model = pfb_schedule_runtime_model(
			[
				'pfb_scheduled_feed_updates' => 'on',
				'pfb_schedule_weekday' => $slot->format('N'),
				'pfb_schedule_hour' => $slot->format('G'),
				'pfb_schedule_minute' => (string) $minute,
			],
			[
				'ipv4' => config_get_path('installedpackages/pfblockernglistsv4/config', []),
				'ipv6' => [],
				'dnsbl' => self::DNSBL_GROUPS,
			]
		);
		$this->assertIsArray($model);
		$future = time() + 86400;
		$this->assertTrue(pfb_due_ledger_write_cache([
			'cron' => ['last_run' => time(), 'next_due' => $future, 'jitter' => 0],
			'dcc' => ['last_run' => $future - 1, 'next_due' => $future, 'jitter' => 0],
			'bl' => ['last_run' => $future - 1, 'next_due' => $future, 'jitter' => 0],
			'ss_refresh' => ['last_run' => $future - 1, 'next_due' => $future, 'jitter' => 0],
			'apply_reconcile' => ['last_run' => $future - 1, 'next_due' => $future, 'jitter' => 0],
		], $model['config_hash'], $this->dir));

		// Published lists and settings are the healthy baseline every test starts from.
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['unbound_py_top1m'] = $this->dir . '/pfb_py_top1m.txt';
		$GLOBALS['pfb']['unbound_py_conf'] = $this->dir . '/pfb_unbound.ini';
		file_put_contents($GLOBALS['pfb']['unbound_py_conf'], "[MAIN]\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"version":1,"config":{},"feeds":[]}');

		// Settle the schedule: a feed that has never run counts its current occurrence as
		// pending, which would dispatch on its own and mask what these tests measure. One
		// warm-up tick completes it, leaving a steady state with nothing outstanding.
		$this->warmUp();
		$GLOBALS['pfb_test_logger_calls'] = [];
	}

	/** Drive one tick that completes every pending occurrence, then reset the counters. */
	private function warmUp(): void
	{
		pfblockerng_tick(
			[], NULL, NULL, 5.0, static fn (): bool => TRUE, NULL, 5.0,
			static fn (string $_job, string $_argument = ''): bool => TRUE,
			function (): void {
				$state = pfb_schedule_state_read($this->stateDir);
				foreach ($state['items'] ?? [] as $id => $item) {
					if (!str_starts_with($id, 'extra:') && isset($item['pending_occurrence'])) {
						pfb_schedule_state_record_outcome(
							$id, PfbScheduleTerminalResult::Success, $this->stateDir
						);
					}
				}
			},
			static fn (): bool => TRUE
		);
		$this->feedRuns = 0;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		$GLOBALS['g'] = $this->originalG;
		unset($GLOBALS['pfb_test_logger_calls']);
		$this->remove($this->dir);
	}

	/** Neutered $pfb['php'] so any real dispatch branch records instead of spawning. */
	private function recorder(): string
	{
		$path = $this->dir . '/php-recorder';
		file_put_contents($path, "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> " . escapeshellarg($this->dir . '/spawns') . "\n");
		chmod($path, 0755);
		return $path;
	}

	private function remove(string $path): void
	{
		if (is_dir($path) && !is_link($path)) {
			foreach (scandir($path) ?: [] as $entry) {
				if ($entry !== '.' && $entry !== '..') {
					$this->remove("{$path}/{$entry}");
				}
			}
			@rmdir($path);
			return;
		}
		@unlink($path);
	}

	/** The list of the fixture is due: its last download failed. */
	private function leaveAFailedDownload(): void
	{
		touch("{$GLOBALS['pfb']['denydir']}/runtime_v4.fail");
	}

	private function tick(?callable $manual = NULL): void
	{
		pfblockerng_tick(
			[], NULL, NULL, 5.0, static fn (): bool => TRUE, NULL, 5.0,
			static fn (string $_job, string $_argument = ''): bool => TRUE,
			function (mixed ...$arguments): void {
				$this->feedRuns++;
				$this->feedArguments = $arguments;
			},
			$manual ?? static fn (): bool => TRUE
		);
	}

	/**
	 * Scenario: nothing is due.
	 *   Given a published manifest, the tick dispatches nothing;
	 *   When the manifest is gone (the teardown of a real `pkg delete`),
	 *   Then the very next tick runs an update pass anyway.
	 */
	public function testMissingManifestDispatchesAnUpdatePassWithNothingDue(): void
	{
		$this->tick();
		$this->assertSame(0, $this->feedRuns,
			'before-state: with the manifest published and nothing due, the tick dispatches nothing');

		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));
		$this->tick();

		$this->assertSame(1, $this->feedRuns,
			'a missing DNSBL manifest must dispatch an update pass on the next tick, rather than leaving '
			. 'the resolver matching nothing until a feed falls due');
		$messages = array_column($GLOBALS['pfb_test_logger_calls'] ?? [], 'message');
		$this->assertContains(
			'Tick: running scheduled feed pass.',
			$messages,
			'the recovery pass must be visible in the log, not silent'
		);
		$this->assertContains(
			'Tick: DNSBL manifest absent - this pass rebuilds it.',
			$messages,
			'a pass that nothing was due for needs its reason on the record, or the operator sees only '
			. 'an update that ran when they asked for none to'
		);
	}

	/** @return array<string,array{callable():mixed}> */
	public static function goneFiles(): array
	{
		$pfb = static fn (string $key): string => $GLOBALS['pfb'][$key];
		return [
			'the manifest is a folder'          => [static fn () => unlink($pfb('unbound_py_sources')) && mkdir($pfb('unbound_py_sources') . '/in', 0755, TRUE)],
			'the manifest has a second name'    => [static fn () => link($pfb('unbound_py_sources'), $pfb('unbound_py_sources') . '.second')],
			'the TOP1M list it names is gone'   => [static fn () => file_put_contents($pfb('unbound_py_sources'), '{"version":1,"config":{"top1m_enabled":true},"feeds":[]}')],
			'the settings are gone'             => [static fn () => unlink($pfb('unbound_py_conf'))],
			'the settings are a folder'         => [static fn () => unlink($pfb('unbound_py_conf')) && mkdir($pfb('unbound_py_conf') . '/in', 0755, TRUE)],
		];
	}

	/** What the boot or an installation removes is written again without anyone asking for it. */
	#[\PHPUnit\Framework\Attributes\DataProvider('goneFiles')]
	public function testAFileOfTheModuleThatIsGoneStartsAnUpdate(callable $remove): void
	{
		$this->tick();
		$this->assertSame(0, $this->feedRuns, 'before: nothing is due');
		$remove();

		$this->tick();

		$this->assertSame(1, $this->feedRuns);
		$this->assertSame([TRUE], $this->feedArguments, 'the scheduled run is told why');
	}

	/** @return array<string,array{string}> */
	public static function switches(): array
	{
		return ['pfBlockerNG is off' => ['enable'], 'the DNS Resolver is off' => ['unbound_state'], 'DNSBL is off' => ['dnsbl']];
	}

	/** An Update writes none of these files then, although config.xml still names the module for the Resolver. */
	#[\PHPUnit\Framework\Attributes\DataProvider('switches')]
	public function testNoUpdateIsStartedWhileSomethingIsOff(string $switch): void
	{
		unlink($GLOBALS['pfb']['unbound_py_sources']);
		unlink($GLOBALS['pfb']['unbound_py_conf']);
		$GLOBALS['pfb'][$switch] = PfbToggle::Off;

		$this->tick();

		$this->assertSame(0, $this->feedRuns);
	}

	/** Saved changes are applied first. When that did not bring the file back, a second Update right after it would not either. */
	public function testAnAppliedChangeThatDidNotHelpIsNotFollowedByASecondUpdate(): void
	{
		unlink($GLOBALS['pfb']['unbound_py_sources']);
		pfb_mark_pending_changes();
		$applied = 0;

		$this->tick(static function () use (&$applied): bool {
			$applied++;
			return TRUE;
		});

		$this->assertSame([1, 0], [$applied, $this->feedRuns]);
		$this->assertEqualsWithDelta(time() + 3600, pfb_due_ledger_read_entry('dnsbl_files', $this->dir)['next_due'], 30);
	}

	/** A list that failed to download is due: that run is told that no file is gone, or it would rebuild everything. */
	public function testARunForAnotherReasonIsNotToldOfAMissingFile(): void
	{
		$this->leaveAFailedDownload();

		$this->tick();

		$this->assertSame([1, [FALSE]], [$this->feedRuns, $this->feedArguments]);
	}

	/** Only the reason of the missing file is dropped after the saved changes. */
	public function testAnAppliedChangeThatDidNotHelpKeepsADueListDue(): void
	{
		unlink($GLOBALS['pfb']['unbound_py_sources']);
		$this->leaveAFailedDownload();
		pfb_mark_pending_changes();

		$this->tick();

		$this->assertSame([1, [FALSE]], [$this->feedRuns, $this->feedArguments]);
	}

	/** Saved changes that are applied while the hour runs do not make it longer. */
	public function testAnAppliedChangeDoesNotMakeTheHourLonger(): void
	{
		unlink($GLOBALS['pfb']['unbound_py_sources']);
		$due = time() + 600;
		$this->assertTrue(pfb_due_ledger_write_entry('dnsbl_files', ['last_run' => time() - 3000, 'next_due' => $due, 'jitter' => 0], $this->dir));
		pfb_mark_pending_changes();

		$this->tick();

		$this->assertSame($due, pfb_due_ledger_read_entry('dnsbl_files', $this->dir)['next_due']);
	}

	/** When it did bring the file back, the next loss is not kept waiting. */
	public function testAnAppliedChangeThatHelpedLeavesNothingToWaitFor(): void
	{
		$manifest = $GLOBALS['pfb']['unbound_py_sources'];
		unlink($manifest);
		pfb_mark_pending_changes();

		$this->tick(static fn (): bool => file_put_contents($manifest, '{"version":1,"config":{},"feeds":[]}') !== FALSE);
		$this->assertSame(0, $this->feedRuns);

		pfb_clear_pending_changes();
		unlink($manifest);
		$this->tick();
		$this->assertSame(1, $this->feedRuns);
	}

	/** A new box: DNSBL is on, and there is no list to publish yet. */
	public function testWithoutAListNoUpdateIsStarted(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$this->warmUp();
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns);
	}

	/** An Update that cannot write the files is not started again in every check, but once an hour. */
	public function testAnUpdateThatDoesNotHelpIsRepeatedOnceAnHour(): void
	{
		unlink($GLOBALS['pfb']['unbound_py_sources']);
		$this->tick();
		$this->tick();
		$this->tick();
		$this->assertSame(1, $this->feedRuns, 'the files are still missing');

		$entry = pfb_due_ledger_read_entry('dnsbl_files', $this->dir);
		$this->assertEqualsWithDelta(time() + 3600, $entry['next_due'], 30);
		$this->assertTrue(pfb_due_ledger_write_entry('dnsbl_files', ['next_due' => time()] + $entry, $this->dir));
		$this->tick();
		$this->assertSame(2, $this->feedRuns, 'an hour later');
	}

	/** Once the files were there again, the next loss is not kept waiting. */
	public function testANewLossStartsAnUpdateAtOnce(): void
	{
		$manifest = $GLOBALS['pfb']['unbound_py_sources'];
		unlink($manifest);
		$this->tick();
		$this->assertSame(1, $this->feedRuns);
		file_put_contents($manifest, '{"version":1,"config":{},"feeds":[]}');
		$this->tick();
		$this->assertSame(1, $this->feedRuns, 'nothing is missing');

		unlink($manifest);
		$this->tick();

		$this->assertSame(2, $this->feedRuns);
	}

	/**
	 * Scheduled Feed Updates OFF is an explicit opt-out of automatic dispatch, and the
	 * *.fail marker this recovery is modelled on honours it (its due-condition is gated on
	 * $runtime_model['scheduled']). A missing manifest gets the same treatment, and the box
	 * is not left silent about it: the GUI notice pfb_dnsbl_manifest_failure_notice() raises
	 * from the pass that found the manifest gone is independent of both the tick and this
	 * toggle. Only the automatic rebuild waits for the Update the operator runs themselves.
	 */
	public function testMissingManifestIsIgnoredWhenScheduledFeedUpdatesAreOff(): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/pfb_scheduled_feed_updates', '');
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns,
			'with scheduled feed updates opted out, a missing manifest must not force an '
			. 'automatic pass -- the same gate the *.fail dispatch respects');
	}

	/**
	 * With DNSBL switched off, a dispatched pass takes the disable branch and publishes no
	 * manifest — so dispatching on its absence would repeat every tick forever without ever
	 * repairing anything. There is nothing to repair: DNSBL is off.
	 */
	public function testMissingManifestIsIgnoredWhenDnsblIsDisabled(): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::Off);
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns,
			'with DNSBL disabled no pass can publish a manifest, so dispatching on its absence '
			. 'would be an unbounded retry loop');
	}

	/**
	 * DNSBL can be enabled in the configuration and still be OFF at runtime: manual VIP mode
	 * with a missing or invalid sinkhole VIP makes pfb_global() force-disable it (issue #331).
	 * A pass dispatched in that state publishes no manifest either, so the gate has to read
	 * the effective value, not the stored one.
	 */
	public function testMissingManifestIsIgnoredWhenAnInvalidVipDisablesDnsblAtRuntime(): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip_auto', PfbToggle::Off);
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		$this->assertSame(PfbToggle::On, PfbConfig::read('dnsbl/pfb_dnsbl'),
			'before-state: the stored setting still says DNSBL is enabled');
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns,
			'a runtime-disabled DNSBL publishes no manifest, so dispatching on its absence '
			. 'would retry every tick forever -- the gate must read the effective state');
	}

	/**
	 * A manifest path that is empty rather than merely missing is a broken configuration,
	 * not an empty resolver: file_exists('') is false, so without this guard every tick
	 * would read it as "manifest gone" and dispatch forever.
	 */
	public function testEmptyManifestPathDoesNotDispatch(): void
	{
		$GLOBALS['pfb']['unbound_py_sources'] = '';

		$this->tick();

		$this->assertSame(0, $this->feedRuns,
			'an unset manifest path must not be read as an absent manifest');
	}

	/**
	 * issue #6207: DNSBL and the Resolver are on and the Resolver's settings do not name the module, so nothing is blocked.
	 * Every file is there. An Update writes the setting again; one that does not help is repeated once an hour.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('lostScripts')]
	public function testAModuleThatTheResolverDoesNotNameStartsAnUpdate(array $python): void
	{
		$this->tick();
		$this->assertSame(0, $this->feedRuns, 'before: nothing is due');
		$GLOBALS['config']['unbound'] = ['enable' => ''] + $python;

		$this->tick();
		$this->assertSame(1, $this->feedRuns);
		$this->assertSame([TRUE], $this->feedArguments, 'the scheduled run is told why');

		$this->tick();
		$this->assertSame(1, $this->feedRuns, 'not again at once');
	}

	/** @return array<string,array{array<string,string>}> */
	public static function lostScripts(): array
	{
		return [
			'nothing is named'                    => [['python_order' => '', 'python_script' => '']],
			'the settings were never there'       => [[]],
			'Python is off'                       => [['python_script' => 'pfb_unbound']],
			'Python is off, another name is left' => [['python_script' => 'mine']],
			'Python is on without a name'         => [['python' => '', 'python_script' => '']],
			'the observer, and pfB-DNS is off'    => [['python' => '', 'python_script' => 'pfb_upstream_observer']],
		];
	}

	/** An Update would not change these: the Resolver is off, or it runs a script of the administrator's own. */
	#[\PHPUnit\Framework\Attributes\DataProvider('scriptsThatStay')]
	public function testNoUpdateIsStartedForAScriptThatStays(array $unbound): void
	{
		$GLOBALS['config']['unbound'] = $unbound;
		$GLOBALS['pfb']['unbound_state'] = isset($unbound['enable']) ? PfbToggle::On : PfbToggle::Off;
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns);
	}

	/** @return array<string,array{array<string,string>}> */
	public static function scriptsThatStay(): array
	{
		return [
			'the Resolver is off'     => [['python_script' => '']],
			"the administrator's own" => [['enable' => '', 'python' => '', 'python_script' => 'mine']],
		];
	}

	/**
	 * issue #3515: with the DNS proxy hosting the module the Resolver carries no python keys, yet the
	 * manifest is still the module's only blocklist source -- its absence is the same outage.
	 */
	public function testMissingManifestDispatchesAnUpdatePassWhenTheProxyHostsThePythonModule(): void
	{
		// The proxy hosts the module only while DNSBL is on, and the tick re-reads the toggles through pfb_global()
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip_auto', PfbToggle::On);
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::On;
		$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => '', 'python_script' => ''];
		$keys = [];
		foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		config_set_path(
			'installedpackages/pfblockerngdns/config/0/pfb_dns_saved',
			base64_encode((string) json_encode($keys))
		);
		$this->tick();
		$this->assertSame(0, $this->feedRuns, 'before-state: a published manifest dispatches nothing');

		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));
		$this->tick();

		$this->assertSame(1, $this->feedRuns,
			'a missing manifest must dispatch a pass in proxy mode too, not only when Unbound carries the python keys');
	}
}
