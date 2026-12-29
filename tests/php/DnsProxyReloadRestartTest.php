<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- in proxy mode the module lives in the DNS proxy, which re-reads the lists and the ini only
 * when it boots. Every pfb_reload_unbound() path that restarts the Resolver (a config change, a data update
 * the data fast path cannot take, a dead host) therefore restarts the proxy too, after Unbound is back;
 * the data fast path, whose data the proxy takes from Core, never restarts it; and outside proxy mode the
 * proxy service is never touched.
 *
 * restart_service() returns before the new proxy has written its pidfile, so the apply ledger -- which reads
 * that pidfile -- must wait (bounded) for the proxy to come up before it decides whether the apply converged;
 * a proxy that never comes up opens the ledger entry, worded for the proxy, not for Unbound.
 *
 * A proxy-mode row is pfB-DNS serving in Unbound mode (pfb_dns_proxy_unbound_serves(), issue #4303). The restart
 * is observed through the restart_service() double: each call snapshots, at call time, how many Unbound
 * start attempts had happened and whether the proxy's rc script had been (re)generated.
 */
#[CoversFunction('pfb_reload_unbound')]
#[CoversFunction('pfb_update_unbound')]
final class DnsProxyReloadRestartTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const PROXY_PIDFILE = PFB_DNS_PROXY_PIDFILE;
	private const GLOBALS = [
		'pfb', 'config', 'g', 'pfb_test_process_running', 'pfb_test_valid_pids', 'pfb_test_service_calls',
		'pfb_test_service_hook', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles', 'pfb_test_mwexec', 'pfb_test_mwexec_hook',
		'pfb_test_file_notices',
		'pfb_test_interface_ip', 'pfb_test_interface_info', 'pfb_test_interfaces',
		'pfb_test_unbound_configure_calls', 'pfb_test_unbound_configure_resolver', 'pfb_test_unbound_configure_hook',
		'pfb_test_config_read_hook',
	];

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_proxy_reload_' . getmypid() . '_' . uniqid();
		mkdir("{$this->dir}/dnsdir", 0777, TRUE);

		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'] ?? [], [
			'dnsbldir' => $this->dir,
			'dbdir' => $this->dir, 'outpostdir' => $this->dir,
			'dnsbl_file' => "{$this->dir}/pfb_dnsbl",
			'dnsdir' => "{$this->dir}/dnsdir",
			'dnsbl_cache' => "{$this->dir}/pfb_py_cache.sqlite",
			'unbound_py_sources' => "{$this->dir}/pfb_py_sources.json",
			'unbound_py_rawdir' => "{$this->dir}/pfb_py_raw",
			'chroot_cmd' => '/bin/echo',
			'dnsbl_python_unmount' => FALSE,

			'enable' => PfbToggle::On,
			// pfB-DNS off unless a test serves it in Unbound mode (setProxyMode())
			'pfb_dns' => PfbToggle::Off,
			'unbound_state' => PfbToggle::On,
			'dnsbl' => PfbToggle::On,
			'save' => TRUE,
			'dnsbl_unlock' => "{$this->dir}/dnsbl_unlock",
			'keep' => PfbToggle::On,
			'install' => FALSE,
			'errlog' => "{$this->dir}/error.log",
			'log' => "{$this->dir}/pfblockerng.log",
			'php' => PHP_BINARY,
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['pfb_test_process_running'] = ['unbound' => FALSE];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		unset($GLOBALS['pfb_test_rcfile_writes'], $GLOBALS['pfb_test_rcfiles'], $GLOBALS['pfb_test_service_hook']);
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		unset($GLOBALS['pfb_test_unbound_configure_hook']);
		// The Resolver the proxy took over listened on lan: configured, up and addressed, so a healthy start has no warning to report
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => ''];
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		$this->tearDownUpstreamFixture();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE); // Core's script, which a test's proxy hosts the gateway in (#4303)
		rmdir_recursive($this->dir);
	}

	/** pfB-DNS serving in Unbound mode (issue #4303): pfBlockerNG, pfB-DNS and the Resolver on, the Resolver on lan and moved off port 53. */
	private function setProxyMode(): void
	{
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
		config_set_path('unbound/enable', '');
		config_set_path('unbound/active_interface', 'lan');
		file_put_contents("{$this->dir}/unbound.conf", "server:\n" . PFB_DNS_PROXY_MARKER . "\n# takeover {}\n");
	}

	private function startAttempts(): int
	{
		$log = (string) $GLOBALS['pfb_test_unbound_start_log'];
		return file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0;
	}

	/**
	 * Record, at each service call, the Unbound start attempts so far and the proxy rc script's write count.
	 * The restarted proxy is up as soon as it is asked to restart, unless $proxyComesUp is FALSE.
	 */
	private function observeServiceCalls(array &$seen, bool $proxyComesUp = TRUE): void
	{
		$record = function (array $call) use (&$seen, $proxyComesUp): void {
			$seen[] = [
				'call'   => $call,
				'starts' => $this->startAttempts(),
				'rcfile' => $GLOBALS['pfb_test_rcfile_writes']['pfb_core.sh'] ?? 0,
			];
			if ($proxyComesUp) {
				$this->proxyServes();
				$this->seedRunningGateway();
			} else {
				$this->clearProxyFiles();
			}
		};
		$GLOBALS['pfb_test_service_hook'] = static function (string $fn, string $service) use ($record): void {
			$record([$fn, $service]);
		};
		// #4303: Core restarts the proxy in-process while it runs, and starts it with itself, through its rc script, while it is down
		$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command) use ($record): int {
			if ($command === PFB_DNS_PROXY_RCFILE . ' start') {
				$record(['restart', 'pfb_core']);
			}
			return 0;
		};
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($record): array {
			if ($method !== 'SettingsChanged') {
				return pfb_test_core_default_call($method, $params);
			}
			$record(['restart', 'pfb_core']);
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
	}

	private function seedSwapFixture(): void
	{
		file_put_contents("{$this->dir}/unbound.conf", "python-script: pfb_unbound.py\n", FILE_APPEND);	// a moved one stays moved
	}

	public function testProxyModeRestartPathRestartsTheProxyAfterUnboundAndAfterRegeneratingItsScript(): void
	{
		// Given pfB-DNS in Unbound mode and the pass changed the module's config (restart path)
		$this->setProxyMode();
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		// When the Resolver is reloaded
		pfb_reload_unbound('enabled', TRUE);

		// Then the proxy is restarted exactly once, after Unbound's start attempt, with a fresh rc script
		$this->assertCount(1, $seen, 'exactly one service call');
		$this->assertSame(['restart', 'pfb_core'], $seen[0]['call']);
		$this->assertGreaterThan($before, $seen[0]['starts'], 'the proxy is restarted after Unbound was started');
		$this->assertSame(1, $seen[0]['rcfile'], 'the rc script was regenerated before the restart');
	}

	/** @return array<string,array{bool,bool,bool,string}> pfSense's regeneration runs the Resolver hook, Unbound runs after it, the pass starts Unbound itself, and the log line */
	public static function regenerations(): array
	{
		return [
			'the hook moves the Resolver: the pass never starts it on port 53' => [TRUE, TRUE, FALSE, 'Moved the Unbound Resolver behind pfB-DNS'],
			'moved, but Unbound did not start: said once, and not started a second time' => [TRUE, FALSE, FALSE, 'Unbound did not start after pfSense moved it behind pfB-DNS. See the Resolver log.'],
			'the hook did not run: the pass restarts the Resolver as it is' => [FALSE, FALSE, TRUE, 'Starting Unbound Resolver'],
		];
	}

	/**
	 * Issue #6326: the Update after an upgrade takes the package's module out of Unbound, whose unbound.conf still has it on port 53.
	 * Started from that file, Unbound answers there with nothing blocked until pfB-DNS moves it.
	 */
	#[DataProvider('regenerations')]
	public function testAResolverThatIsNotMovedYetIsMovedInsteadOfStartedOnPort53(bool $hookRuns, bool $runs, bool $starts, string $logged): void
	{
		// Given pfB-DNS in Unbound mode, its hook named, and an unbound.conf that has Unbound on port 53
		$this->setProxyMode();
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		config_set_path('unbound/python_script', 'pfb_core');
		file_put_contents("{$this->dir}/unbound.conf", "server:\nport: 53\n");
		$GLOBALS['pfb_test_unbound_configure_hook'] = function () use ($hookRuns, $runs): void {
			$GLOBALS['pfb_test_process_running']['unbound'] = $runs;
			if ($hookRuns) {
				file_put_contents("{$this->dir}/unbound.conf", "server:\n" . PFB_DNS_PROXY_MARKER . "\n# takeover " . json_encode(pfb_dns_resolver_takeover()) . "\nport: 5354\n");
			}
		};
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		// When the pass reloads the Resolver
		pfb_reload_unbound('enabled', TRUE);

		// Then pfSense regenerated it once, and pfB-DNS starts after it
		$this->assertSame([FALSE], $GLOBALS['pfb_test_unbound_configure_calls'], 'one regeneration, without the DHCP server');
		$this->assertSame($starts, $this->startAttempts() > $before);
		$this->assertSame([['restart', 'pfb_core']], array_column($seen, 'call'));
		$log = (string) file_get_contents("{$this->dir}/pfblockerng.log");
		$this->assertStringContainsString($logged, $log);
		$this->assertSame($runs, str_contains($log, 'Moved the Unbound Resolver'), 'a move is logged only once Unbound runs');
	}

	public function testTheResolverIsMovedWithTheSettingsStoredByThen(): void
	{
		// Given an unmoved Resolver, and a host override that an admin applied after the pass had read config.xml
		$this->setProxyMode();
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		config_set_path('unbound/python_script', 'pfb_core');
		file_put_contents("{$this->dir}/unbound.conf", "server:\nport: 53\n");
		$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
			config_set_path('unbound/hosts', [['host' => 'nas', 'domain' => 'example.com', 'ip' => '192.0.2.10']]);
		};
		$hosts = NULL;
		$GLOBALS['pfb_test_unbound_configure_hook'] = static function () use (&$hosts): void {
			$hosts = config_get_path('unbound/hosts');
		};

		// When the pass moves the Resolver
		pfb_reload_unbound('enabled', TRUE);

		// Then pfSense generates it with the override
		$this->assertSame('nas', $hosts[0]['host'] ?? NULL);
	}

	public function testStandaloneModeLeavesAnUnmovedResolverWhereItIs(): void
	{
		// Given pfB-DNS that serves without Unbound, and an unbound.conf that has Unbound on port 53
		$this->setProxyMode();
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns_mode', 'standalone');
		PfbConfig::writeSystem('dns/pfb_dns_servers', 'custom');
		PfbConfig::writeSystem('dns/pfb_dns_custom_servers', pfb_dns_custom_rows_stored([['transport' => 'normal', 'host' => '', 'address' => '192.0.2.53', 'descr' => '']]));
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Standalone mode serves');
		file_put_contents("{$this->dir}/unbound.conf", "server:\nport: 53\n");

		pfb_reload_unbound('enabled', TRUE);

		// Then
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'pfSense does not regenerate the Resolver');
	}

	public function testAResolverThatRunsMovedIsRestartedAsBefore(): void
	{
		// Given pfB-DNS in Unbound mode with Unbound moved already
		$this->setProxyMode();
		$before = $this->startAttempts();

		pfb_reload_unbound('enabled', TRUE);

		// Then
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls']);
		$this->assertGreaterThan($before, $this->startAttempts());
	}

	public function testARestartedProxyThatServesIsLoggedAsReadyAndNothingIsRestored(): void
	{
		// Given the restart path and a proxy that serves once restarted
		$this->setProxyMode();
		$seen = [];
		$this->observeServiceCalls($seen);

		// When the Resolver is reloaded
		pfb_reload_unbound('enabled', TRUE);

		// Then the log says the proxy is ready, and nothing was restored (no notice, no second service call)
		$this->assertStringContainsString('the DNS proxy is ready', (string) file_get_contents($GLOBALS['pfb']['log']));
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
		$this->assertCount(1, $seen);
	}

	public function testProxyModeDataUpdateTheFastPathCannotTakeRestartsTheProxyToo(): void
	{
		// Given a data update while the proxy host is down: no fast path
		$this->setProxyMode();
		$this->seedSwapFixture();
		$GLOBALS['pfb_test_valid_pids'][self::PROXY_PIDFILE] = FALSE;
		$seen = [];
		$this->observeServiceCalls($seen);

		pfb_reload_unbound('enabled', FALSE, TRUE);

		$this->assertSame([['restart', 'pfb_core']], array_column($seen, 'call'));
	}

	public function testProxyModeDataFastPathNeverRestartsTheProxyOrUnbound(): void
	{
		// Given a data update while the live proxy hosts the module
		$this->setProxyMode();
		$this->seedSwapFixture();
		$GLOBALS['pfb_test_valid_pids'][self::PROXY_PIDFILE] = TRUE;
		pfb_test_core_hosts_dns(TRUE);
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		$swapped = pfb_reload_unbound('enabled', FALSE, TRUE);

		$this->assertTrue($swapped, 'before: the data took the fast path');
		$this->assertSame([], $seen, 'the proxy takes the data from Core itself: no restart');
		$this->assertSame($before, $this->startAttempts());
	}

	/** @return array<string,array{bool,bool,bool}> a patch of unbound.conf is staged, its backup can be made, and whether Unbound restarts */
	public static function stagedPatches(): array
	{
		return [
			'a patch that goes live: Unbound restarts from it' => [TRUE, TRUE, TRUE],
			'no patch: pfB-DNS takes the data from Core' => [FALSE, TRUE, FALSE],
			'a patch that could not go live: the conf Unbound runs from is unchanged' => [TRUE, FALSE, FALSE],
		];
	}

	/** Issue #6236: the Update makes its patch live before it decides on the restart, so a patch must still be known to it then. */
	#[DataProvider('stagedPatches')]
	public function testAnUpdateRestartsUnboundOnlyForAPatchOfUnboundConfThatWentLive(bool $patch, bool $backup, bool $restarts): void
	{
		// Given an Update that could take the data fast path, but for its patch of unbound.conf
		$this->setProxyMode();
		$this->seedSwapFixture();
		$GLOBALS['pfb_test_valid_pids'][self::PROXY_PIDFILE] = TRUE;
		pfb_test_core_hosts_dns(TRUE);
		mkdir("{$this->dir}/pfb");
		if ($patch) {
			file_put_contents("{$this->dir}/pfb/unbound.tmp", "server:\n");
		}
		if (!$backup) {
			mkdir("{$this->dir}/pfb/unbound.bk"); // the copy cannot take this name
		}
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		// When the Update reaches Unbound
		pfb_update_unbound('enabled', $patch, FALSE);

		// Then
		$this->assertSame($restarts, $this->startAttempts() > $before);
	}

	public function testAnUpdateThatRestartsUnboundLogsNoMountsAndNeverCallsDnsblPython(): void
	{
		// Given an Update whose DNSBL config changed: the restart path (issue #3850)
		$this->setProxyMode();

		// When the Resolver is reloaded
		pfb_reload_unbound('enabled', TRUE);

		// Then Unbound was restarted, with no mount step and no "python" anywhere in what the Update logged
		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('Starting Unbound Resolver', $log, 'before: the Update restarted Unbound');
		$this->assertStringNotContainsStringIgnoringCase('mounts', $log, 'the Update logged a mount step: ' . $log);
		$this->assertStringNotContainsStringIgnoringCase('python', $log, 'the Update calls DNSBL python: ' . $log);
	}

	public function testAnUpdateTakingTheDataFastPathNamesDnsblWithoutPython(): void
	{
		// Given a data update while the live proxy hosts the module (issue #3850)
		$this->setProxyMode();
		$this->seedSwapFixture();
		$GLOBALS['pfb_test_valid_pids'][self::PROXY_PIDFILE] = TRUE;
		pfb_test_core_hosts_dns(TRUE);

		$this->assertTrue(pfb_reload_unbound('enabled', FALSE, TRUE), 'before: the data took the fast path');

		// Then the reload's line names DNSBL, not python
		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString("Reloading Unbound Resolver (DNSBL) [ pfB-DNS takes the data from Core ]", $log, $log);
		$this->assertStringNotContainsStringIgnoringCase('python', $log, $log);
	}

	/**
	 * @return array<string,array{string,string,bool}> the part the gateway reports degraded, its reason, and whether the data fast path is still
	 *   taken (docs/misc/dns-gateway-transports.md "Applied status": only the decider's two reasons, no snapshot and no settings, are a module an Update or a settings notice ends, #4303)
	 */
	public static function degradedParts(): array
	{
		return [
			'DNSBL is not blocking: the gateway booted without its module (a boot error)' =>
				['dnsbl', 'decider: init_standard: [MAIN] python_enable: not a boolean', FALSE],
			'DNSBL is not blocking: the gateway booted without its module (a boot timeout)' => ['dnsbl', 'decider did not boot within 5m0s', FALSE],
			'DNSBL is not blocking: the module booted with no ini, which only a restart reads (issue #3889)' =>
				['dnsbl', 'Failed to load ini configuration. Ini file missing.', FALSE],
			'DNSBL is not blocking for a reason this package does not know: the restart is the safe path' => ['dnsbl', 'a newer gateway\'s reason', FALSE],
			'DNSBL is not blocking: the module booted before an Update wrote a snapshot, which the next Update ends (#4303)' =>
				['dnsbl', 'No DNSBL snapshot -- DNSBL not loaded: DNSBL snapshot /usr/local/etc/pfb_core/dnsbl.snapshot: open: no such file or directory', TRUE],
			'DNSBL is not blocking: the module read no settings, which the settings notice ends (#4303)' =>
				['dnsbl', 'No DNSBL settings from Core -- DNSBL not loaded', TRUE],
			'another part is degraded: the module is there' => ['ddr', '--ddr needs --dns-name', TRUE],
		];
	}

	#[DataProvider('degradedParts')]
	public function testTheFastPathIsNotTakenWhileTheGatewayBootedWithoutItsModule(string $part, string $reason, bool $swapped): void
	{
		// Given a data update, a live proxy that hosts the module, and a gateway whose applied status lists a degraded part
		$this->setProxyMode();
		$this->seedSwapFixture();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayStatus(['degraded' => [['part' => $part, 'reason' => $reason]]]);
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		// When the reload runs as a data-only update
		$taken = pfb_reload_unbound('enabled', FALSE, TRUE);

		// Then a module-less gateway is restarted (the restart boots the module again); a module with no DNSBL build takes the next
		// build from Core, and any other degraded part leaves the fast path as it was
		$this->assertSame($swapped, $taken);
		$this->assertSame($swapped ? [] : [['restart', 'pfb_core']], array_column($seen, 'call'));
		$this->assertSame($swapped, $this->startAttempts() === $before, 'Unbound restarted only on the restart path');
	}

	public function testWithoutProxyModeTheRestartPathNeverTouchesTheProxyService(): void
	{
		// Given pfB-DNS off: the Resolver is Unbound's, as today
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		pfb_reload_unbound('enabled', TRUE);

		$this->assertGreaterThan($before, $this->startAttempts(), 'before: the restart path ran');
		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'toggle off: not one call about the proxy');
		$this->assertArrayNotHasKey('pfb_dns_proxy.sh', $GLOBALS['pfb_test_rcfile_writes'] ?? [], 'nor its rc script');
	}

	public function testADisabledPassNeverRestartsTheProxyEvenInUnboundMode(): void
	{
		// Given a disabled pass (DNSBL off) while pfB-DNS serves in Unbound mode
		$this->setProxyMode();
		$seen = [];
		$this->observeServiceCalls($seen);
		$before = $this->startAttempts();

		pfb_reload_unbound('disabled', TRUE);

		$this->assertGreaterThan($before, $this->startAttempts(), 'before: the restart path ran');
		$this->assertSame([], $seen, 'a disabled pass is not a reason to bring the proxy up');
	}

	public function testTheLedgerWaitsForTheProxyToServeBeforeItDecides(): void
	{
		// Given a restart-path apply, and a proxy that Core reports serving only a few probes after the
		// restart call returned (the real start is asynchronous)
		$this->setProxyMode();
		$state = ['restarted' => FALSE, 'probes' => 0];
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = FALSE;
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use (&$state): array {
			if ($method === 'GetDNSStatus' && $state['restarted'] && ++$state['probes'] === 3) {
				$this->proxyServes();
				$this->seedRunningGateway();
			}
			return pfb_test_core_default_call($method, $params);
		};
		// #4303: Core, which is down, starts with the proxy through its rc script
		$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command) use (&$state): int {
			$state['restarted'] = $state['restarted'] || $command === PFB_DNS_PROXY_RCFILE . ' start';
			return 0;
		};

		// When the Resolver is reloaded
		[$clock, $reload] = $this->clockedReload();
		$reload('enabled', TRUE);

		// Then the ledger saw the serving proxy: no "not converged" entry is open
		$this->assertGreaterThanOrEqual(3, $state['probes'], 'the proxy was waited for until it served');
		$this->assertSame([100000, 100000], $clock->sleeps, 'the ledger waited two ticks of 100 ms for the proxy, then read it');
		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'), 'a proxy that came up converged');
		$this->assertSame([], $GLOBALS['pfb_test_file_notices'], 'and nothing was restored');
	}

	public function testAProxyThatNeverComesUpOpensTheLedgerEntryWordedForTheProxy(): void
	{
		// Given a restart-path apply in Unbound mode whose proxy never becomes ready: the proxy stays the host of the module
		$this->setProxyMode();
		$seen = [];
		$this->observeServiceCalls($seen, FALSE);

		// When the Resolver is reloaded
		pfb_reload_unbound('enabled', TRUE);

		// Then the apply is reported as not converged, and the message names the DNS proxy, not Unbound
		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open);
		$this->assertStringContainsString('not converged', $open[0]['message']);
		$this->assertStringContainsString('DNS proxy', $open[0]['message']);
		$this->assertStringNotContainsString('Unbound not fully live', $open[0]['message']);
	}

	public function testOutsideProxyModeTheNotConvergedMessageSaysPfbDnsIsNotActive(): void
	{
		// Given pfB-DNS off, so nothing hosts the module: not converged
		pfb_reload_unbound('enabled', TRUE);

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'before: the apply did not converge');
		$this->assertStringContainsString('pfB-DNS is not active', $open[0]['message']);
		$this->assertStringNotContainsString('DNS proxy', $open[0]['message']);
		$this->assertStringNotContainsString('Unbound', $open[0]['message']);
	}
}
