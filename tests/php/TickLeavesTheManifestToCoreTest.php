<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #3977: the tick leaves a missing DNSBL manifest to Core. pfB-DNS builds from the manifest Core publishes into its own
 * cache folder, and Core's Updater plans a retry when its DNSBL publication has none (worklist ManifestMissing). PHP no longer
 * writes /var/unbound/pfb_py_sources.json, so a tick that asked for a `retry` Update on its absence would ask on every tick.
 */
final class TickLeavesTheManifestToCoreTest extends TestCase
{
	private string $dir = '';
	private string $stateDir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;
	private int $feedRuns = 0;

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
		$GLOBALS['pfb']['blconfig'] = [];
		$GLOBALS['pfb']['php'] = $this->recorder();
		$GLOBALS['pfb']['unbound_py_sources'] = $this->dir . '/pfb_py_sources.json';
		$GLOBALS['config'] = [];

		// pfB-DNS owns the Resolver with DNSBL on, so the proxy hosts the module (issue #3770): the manifest is its only blocklist
		// source. The tick re-reads the toggles through pfb_global(), so pfBlockerNG and pfB-DNS are enabled in config.xml too, and
		// the Resolver the proxy fronts is enabled: a disabled one makes the tick stand pfB-DNS down and restore it.
		$GLOBALS['config']['unbound']['enable'] = '';
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		$keys = [];
		foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		config_set_path(
			'installedpackages/pfblockerngdns/config/0/pfb_dns_saved',
			base64_encode((string) json_encode($keys))
		);

		// A schedule whose next occurrence is a day out: nothing is due this tick, so a
		// dispatch can only have come from the missing manifest.
		$now = new DateTimeImmutable('now', new DateTimeZone(date_default_timezone_get()));
		$slot = $now->modify('+1 day');
		$minute = intdiv((int) $slot->format('i'), 15) * 15;

		// An apply window that does NOT contain now, so a queued manual apply would be
		// deferred out of this tick entirely.
		$closed_from = $now->modify('+2 hours');
		$closed_to = $now->modify('+3 hours');
		$quiet_hours = $closed_from->format('H:i') . '-' . $closed_to->format('H:i');

		$general = [
			'pfb_scheduled_feed_updates' => 'on',
			'pfb_schedule_weekday' => $slot->format('N'),
			'pfb_schedule_hour' => $slot->format('G'),
			'pfb_schedule_minute' => (string) $minute,
			'pfb_quiet_hours' => $quiet_hours,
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
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		// ADR-13 auto-VIP: without it, pfb_global()'s manual-mode VIP validation force-disables
		// DNSBL at runtime for these VIP-less fixtures, so the box under test would not be one
		// where DNSBL is actually live.
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		config_set_path('installedpackages/pfblockernglistsv4/config', [[
			'action' => 'Deny_Inbound',
			'cron' => 'EveryDay',
			'schedule_override' => '',
			'row' => [['header' => 'runtime', 'url' => 'https://example.test/feed', 'state' => 'Enabled']],
		]]);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);

		// A published manifest is the healthy baseline every test starts from.
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"version":1,"config":{},"feeds":[]}');

		$GLOBALS['pfb_test_logger_calls'] = [];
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

	/** One tick against a Core that admits every Update; each `StartUpdate` it makes counts in $this->feedRuns. */
	private function tick(): void
	{
		pfblockerng_tick(
			ps_lines: [],
			apply_reconcile: static fn (): bool => TRUE,
			core_settings: static fn (): ?string => NULL,
			core_call: function (string $method, array $params = []): array {
				if ($method === 'StartUpdate') {
					$this->assertSame('retry', $params['trigger'], 'the tick asks for a retry only');
					$this->feedRuns++;
				}
				return ['status' => 200, 'body' => $method === 'GetUpdate' ? ['running' => FALSE, 'update' => NULL, 'log' => '', 'next' => 0] : [], 'error' => NULL];
			}
		);
	}

	/**
	 * Scenario: nothing is due.
	 *   Given a tick that asked for nothing,
	 *   When the old manifest path holds no file,
	 *   Then the next tick asks Core for no Update and logs no absent manifest.
	 */
	public function testAnAbsentOldManifestAsksCoreForNoUpdate(): void
	{
		$this->tick();
		$this->assertSame(0, $this->feedRuns, 'before-state: nothing is due');
		$this->assertTrue(unlink($GLOBALS['pfb']['unbound_py_sources']));

		$this->tick();

		$this->assertSame(0, $this->feedRuns, 'an absent /var/unbound manifest must not ask Core for a retry Update');
		$messages = array_column($GLOBALS['pfb_test_logger_calls'] ?? [], 'message');
		$this->assertNotContains('Tick: DNSBL manifest absent - asking Core for a retry Update that rebuilds it.', $messages);
	}
}
