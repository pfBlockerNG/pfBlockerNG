<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- what pfB-DNS in Unbound mode does and does not lose while it runs: pfB-DNS turned off by the admin, the installer's
 * restart, and the passes that find a proxy ready, unready or its backend gone and change nothing. config.xml keeps the Resolver as the
 * admin set it (issue #4303: the move is made at runtime). What must never turn pfB-DNS off by itself is pinned by
 * DnsProxyNeverRollsBackTest.
 */
#[CoversFunction('pfb_dns_proxy_confirm_ready')]
#[CoversFunction('pfb_dns_proxy_ensure_running')]
#[CoversFunction('pfb_dns_proxy_restart')]
#[CoversFunction('pfblockerng_maintenance')]
final class DnsProxyMovedResolverTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testAnUpgradeInstallRestartsTheProxyThatPfSenseUnregisteredBeforeTheInstallCommand(): void
	{
		// Given a moved Resolver and a proxy that serves once started, in the state an upgrade runs the install command in
		$this->activate(TRUE);
		$this->behaviour = 'serves';
		$this->upgradeInstallState();

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then the proxy was restarted and serves: pfB-DNS stays on, config.xml keeps the Resolver as the admin set it
		$this->assertSame(['rc restart'], $this->proxyCalls, 'Core, which hosts the proxy, was restarted through its rc script (#4303)');
		$this->assertTrue(pfb_dns_proxy_ready());
		$this->assertSame('on', $this->toggleStored(), 'pfB-DNS is not turned off');
		$this->assertSame('lan,opt1', $this->onDisk('unbound/active_interface'), 'config.xml keeps the Resolver on its interfaces');
		$this->assertSame([], $this->notices());
		$this->assertContains('pfb_core', array_column($this->onDisk('installedpackages/service', []), 'name'),
			'the registration is in config.xml, so a fresh read keeps it');
		$this->assertSame([['pfBlockerNG: registered the package services before the DNS proxy restart', FALSE, TRUE]],
			$GLOBALS['pfb_test_write_config_args'], 'one write, of config.xml only: no backup, CARP sync or package plugins');
	}

	public function testAnUpgradeInstallWhoseProxyNeverServesLeavesItRunningAndTheResolverMoved(): void
	{
		// Given the same upgrade, and a proxy that lives and never serves
		$this->activate(TRUE);
		$this->upgradeInstallState();
		$resolver = self::sorted($this->onDisk('unbound'));

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then the restart reaches the service, nothing stops the proxy, and config.xml's Resolver is untouched
		$this->assertSame(['rc restart'], $this->proxyCalls, 'Core was restarted with the proxy and nothing stopped it');
		$this->assertSame('on', $this->toggleStored());
		$this->assertSame($resolver, self::sorted($this->onDisk('unbound')), 'config.xml keeps the Resolver as it was');
	}

	/** @return array<string, array{0: array<string,string>, 1: bool}> */
	public static function resolverScripts(): array
	{
		return ['the DNSBL module of an earlier version' => [['python' => '', 'python_script' => 'pfb_unbound'], FALSE],
			'its upstream observer' => [['python' => '', 'python_script' => PFB_DNS_PROXY_OBSERVER], FALSE],
			'a script of the admin' => [['python' => '', 'python_script' => 'my_script'], TRUE],
			'the name of the module with the Python Module off' => [['python_script' => 'pfb_unbound'], TRUE]];
	}

	/**
	 * issue #6181: the Resolver keeps port 53 while its Python Module is on, and the Update that follows the install removes the
	 * package's own script, once Core has the DNSBL data. The install does not wait for what comes after it, and leaves the script to
	 * that Update. Nobody but the admin turns off the admin's own script, so the install still waits there, and reports it.
	 */
	#[DataProvider('resolverScripts')]
	public function testAnUpgradeInstallWaitsForPfbDnsOnlyWhenTheUpdateDoesNotHandItTheResolver(array $python, bool $waits): void
	{
		// Given an upgrade with a script in the DNS Resolver, and a proxy that cannot serve yet
		$this->activate(TRUE);
		$GLOBALS['config']['unbound'] = array_diff_key($GLOBALS['config']['unbound'], ['python' => 0]);
		$GLOBALS['config']['unbound'] = array_merge($GLOBALS['config']['unbound'], $python);
		$this->upgradeInstallState();
		$GLOBALS['pfb_test_update_status'] = [];
		$asked = 0;
		$core = $GLOBALS['pfb_test_core_call'];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use ($core, &$asked): array {
			$asked += (int) ($method === 'GetDNSStatus');
			return $core($method, $params);
		};

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then Core runs the new binary, the script stays, and only a proxy that no Update helps is waited for and reported
		$this->assertSame(['rc restart'], $this->proxyCalls);
		$this->assertEquals($python, array_intersect_key((array) $this->onDisk('unbound'), ['python' => 0, 'python_script' => 0]));
		$this->assertSame($waits, $asked > 0, "Core was asked {$asked} times whether pfB-DNS serves");
		$said = implode('', (array) $GLOBALS['pfb_test_update_status']);
		$this->assertSame($waits, str_contains($said, 'did not become ready'), $said);
		$this->assertSame(!$waits, str_contains($said, 'pfB-DNS takes over with the Update that follows'), $said);
	}

	/** issue #6181: the Update hands DNS over only to a Core that runs */
	public function testAnUpgradeInstallReportsACoreThatDoesNotStartWithTheOldModuleStillOn(): void
	{
		// Given an upgrade with the module of an earlier version in the DNS Resolver, and a Core that does not start
		$this->activate(TRUE);
		$GLOBALS['config']['unbound'] = array_merge($GLOBALS['config']['unbound'], ['python' => '', 'python_script' => 'pfb_unbound']);
		$this->upgradeInstallState();
		$GLOBALS['pfb_test_update_status'] = [];
		$hook = $GLOBALS['pfb_test_mwexec_hook'];
		$GLOBALS['pfb_test_mwexec_hook'] = static fn (string $command): int => $command === PFB_DNS_PROXY_RCFILE . ' restart' ? 1 : $hook($command);

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then the install says so
		$said = implode('', (array) $GLOBALS['pfb_test_update_status']);
		$this->assertStringContainsString('did not become ready', $said);
		$this->assertStringNotContainsString('pfB-DNS takes over with the Update that follows', $said);
	}

	#[DataProvider('refusedWrites')]
	public function testAnUpgradeInstallWhoseRegistrationIsNotWrittenStillRestartsTheProxyAndSaysSo(mixed $answer): void
	{
		// Given the same upgrade, a proxy that serves once started, and config.xml refusing the registration's write
		$this->activate(TRUE);
		$this->behaviour = 'serves';
		$this->upgradeInstallState();
		$this->configXmlOnDisk($answer, 'registered the package services');

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then Core is still restarted with the proxy (stopping it instead would leave the moved Resolver unserved), and the log says the
		// registration is not in config.xml
		$this->assertSame(['rc restart'], $this->proxyCalls);
		$this->assertSame('on', $this->toggleStored());
		$this->assertStringContainsString('the package services could not be written to config.xml', $this->pfbLog());
	}

	public function testAnUpgradeInstallWithPfbDnsOffRestartsCoreWithoutTheProxy(): void
	{
		// Given pfB-DNS off, in the state an upgrade runs the install command in
		$this->activate(TRUE);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		$this->assertFalse(pfb_dns_proxy_unbound_serves(), 'before: pfB-DNS does not serve');
		$this->upgradeInstallState();

		// When the installer's DNS proxy block runs
		$this->runInstallProxyBlock();

		// Then Core's rc script is written without the proxy and Core restarted from it (#4303): nothing starts the proxy
		$this->assertSame([], $this->proxyCalls);
		$this->assertArrayHasKey('pfb_core.sh', $GLOBALS['pfb_test_rcfile_writes'] ?? [], 'the rc script is written');
		$this->assertFalse(pfb_dns_proxy_ready(), 'without the gateway');
		$this->assertContains(['restart_service', 'pfb_core'], $GLOBALS['pfb_test_service_calls']);
	}

	public function testAProxyThatBecomesReadyIsLeftAlone(): void
	{
		// Given a first activation whose proxy serves once started
		$this->activate(TRUE);
		$this->behaviour = 'serves';

		// When the apply starts it and waits for it
		$ok = pfb_dns_proxy_ensure_running();

		// Then the activation stands: no toggle write, no stop, no notice, config.xml keeps the Resolver as the admin set it (#4303)
		// and Unbound runs no pfBlockerNG python
		$this->assertTrue($ok, 'before: a ready proxy is success');
		$this->assertSame('on', $this->toggleStored(), 'no false Off');
		$this->assertSame(['rc restart'], $this->proxyCalls);
		$this->assertSame('lan,opt1', config_get_path('unbound/active_interface'));
		$this->assertFalse(config_path_enabled('unbound', 'python'), 'Unbound runs no pfBlockerNG python (#4303)');
		$this->assertSame([], $this->notices());
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testAHealthyProxyThatIsAlreadyServingNeedsNoStartAndIsLeftAlone(): void
	{
		// Given a proxy that serves since before this apply, with the Resolver's certificate written
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$GLOBALS['pfb_test_service_calls'] = [];

		$ok = pfb_dns_proxy_ensure_running();

		$this->assertTrue($ok);
		$this->assertSame([], $this->proxyCalls);
		$this->assertSame('on', $this->toggleStored());
		$this->assertSame([], $this->notices());
	}

	public function testAnUnchangedLiveProxyWithoutAReadyMarkerIsStartedAgainAndReportedWhileItStaysUnready(): void
	{
		// Given a live proxy whose script is unchanged (the old check was: the pidfile names a live process), no marker
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyLivesButNeverServes();
		$GLOBALS['pfb_test_service_calls'] = [];
		$resolver = config_get_path('unbound');

		// When the apply checks it
		$ok = pfb_dns_proxy_ensure_running();

		// Then (#4303: Core serves no gateway, so it is not running) the apply starts it once, and one that stays unready is reported
		// while the toggle and the Resolver stay as they were: nothing rolls back
		$this->assertFalse($ok);
		$this->assertSame('on', $this->toggleStored());
		$this->assertSame($resolver, config_get_path('unbound'));
		$this->assertTrue(pfb_dns_proxy_launched());
		$this->assertSame(['rc restart'], $this->proxyCalls);
		$startup = array_values(array_filter($this->notices(), static fn (array $notice): bool => $notice['id'] === 'pfBlockerNG DNS Proxy startup'));
		$this->assertCount(1, $startup);
		$this->assertStringContainsString('did not become ready', $startup[0]['notice']);
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($this->notices(), 'id'));
	}

	public function testAPassNeverStartsAResolverTheAdminDisabled(): void
	{
		// Given a Resolver with nothing of ours moved, and Unbound stopped; first enabled: a restart starts it once
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$before = $this->startAttempts();
		$started = pfb_stop_start_unbound();
		$this->assertSame(0, $started['retval']);
		$this->assertSame($before + 1, $this->startAttempts(), 'before: an enabled Resolver is started by the restart');

		// When the admin disables the Resolver and a pass restarts Unbound again
		config_del_path('unbound/enable');
		$disabled = pfb_stop_start_unbound();

		// Then nothing is started, and the restart reports no failure
		$this->assertSame($before + 1, $this->startAttempts(), 'a disabled Resolver is not started');
		$this->assertTrue($disabled['start_completed']);
		$this->assertSame(0, $disabled['retval']);
		$this->assertStringContainsString('disabled', $this->pfbLog());
	}

	public function testADnsblReloadWithPfbDnsOffRestartsAnEnabledResolverAndLeavesADisabledOneStopped(): void
	{
		// Given pfB-DNS off and nothing moved (the DNSBL-only path), and Unbound stopped
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertSame('', $this->toggleStored(), 'before: pfB-DNS is off');
		$this->assertFalse(pfb_dns_proxy_unbound_serves(), 'before: pfB-DNS does not serve');
		$before = $this->startAttempts();

		// When the DNSBL reload restarts Unbound with the Resolver enabled, then again with it disabled
		pfb_reload_unbound('enabled', TRUE);
		$enabled = $this->startAttempts();
		config_del_path('unbound/enable');
		pfb_reload_unbound('', TRUE);

		// Then only the enabled Resolver was started
		$this->assertSame($before + 1, $enabled, 'an enabled Resolver is restarted as before');
		$this->assertSame($enabled, $this->startAttempts(), 'a disabled Resolver is left stopped');
	}

	public function testTurningPfbDnsOffLeavesTheResolverAsTheAdminSetItAndTheStatusSaysPfbDnsIsOff(): void
	{
		// Given pfB-DNS serving in Unbound mode
		$this->activate(TRUE);
		$this->proxyServes();

		// When the admin turns pfB-DNS off and the next apply runs
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		pfb_unbound_python('enabled');

		// Then config.xml holds the Resolver as the admin set it (nothing to put back: #4303), and the status says pfB-DNS is off
		$this->assertResolverIsTheOriginal('turned off by the admin');
		pfb_global();
		$this->assertSame('Off: the DNS Resolver serves clients itself', pfb_dns_status()['mode']);
	}

	public function testASuccessfulActivationShowsAWorkingProxyInTheStatus(): void
	{
		// Given a first activation whose proxy serves once started
		$this->activate(TRUE);
		$this->behaviour = 'serves';

		// When the apply starts it and waits for it
		$this->assertTrue(pfb_dns_proxy_ensure_running());

		// Then no failure is on record and the status shows a working proxy
		pfb_global();
		$this->assertSame('On, with DNSBL: pfB-DNS answers blocked names and forwards everything else', pfb_dns_status()['mode']);
		$this->assertSame('on', $this->toggleStored());
	}

	public function testTheMaintenanceLeavesAGatewayThatIsNotReadyToCore(): void
	{
		// Given pfB-DNS on in Unbound mode, and a gateway process alive that never becomes ready
		$this->activate(TRUE);
		$this->proxyLivesButNeverServes();
		$this->assertTrue(pfb_dns_proxy_launched(), 'before: the gateway is alive');
		$this->assertFalse(pfb_dns_proxy_running(), 'before: Core serves no gateway');
		$resolver = config_get_path('unbound');

		// When the quarter-hour maintenance runs
		$this->tick();

		// Then (#4303: Core retries a start that failed itself) the maintenance starts, stops and files nothing; Core wakes pfB-DNS to
		// read the platform again after it (issue #4599), unasked; config.xml's Resolver is untouched
		$this->assertSame([], $this->proxyCalls);
		$this->assertNotContains('PlatformChanged', $this->tickCoreCalls);
		$this->assertSame([], $this->notices());
		$this->assertSame('on', $this->toggleStored());
		$this->assertSame($resolver, config_get_path('unbound'));
	}

	public function testTheMaintenanceWaitsForNothingAndChangesNothingWhenNoGatewayProcessLives(): void
	{
		// Given pfB-DNS on in Unbound mode, and no gateway process alive; the readiness predicate counts its probes
		$this->activate(TRUE);
		$probes = 0;
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = static function () use (&$probes): bool {
			$probes++;
			return FALSE;
		};

		// When the quarter-hour maintenance runs
		$this->tick();

		// Then the tick neither waits for the proxy nor files or changes anything: a start-budget wait would poll readiness
		$this->assertSame(0, $probes, 'the tick never waits for readiness; a start-budget wait would poll it');
		$this->assertSame([], $this->notices());
		$this->assertSame([], $this->proxyCalls);
		$this->assertSame('on', $this->toggleStored(), 'pfB-DNS is still requested');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testTheMaintenanceLeavesAReadyProxyAlone(): void
	{
		// Given pfB-DNS on in Unbound mode, and a proxy that serves
		$this->activate(TRUE);
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->assertSame('on', $this->toggleStored(), 'before: pfB-DNS is requested');

		// When the quarter-hour maintenance runs
		$this->tick();

		// Then nothing is restored and no Resolver notice is filed
		$this->assertSame('on', $this->toggleStored(), 'pfB-DNS is still on');
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($this->notices(), 'id'));
		$this->assertSame([], $this->proxyCalls, 'the proxy is neither stopped nor started');
	}

	public function testTheMaintenanceKeepsAReadyGatewayAndResolverWhenUnboundIsMissingAndTheServiceLineNamesTheBackend(): void
	{
		// Given a ready gateway left by an earlier pass, with its Resolver backend now missing
		$this->activate(TRUE);
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->seedUnbound(alive: FALSE);
		$this->assertNull(pfb_dns_proxy_certificate_export());
		$resolver = config_get_path('unbound');

		// When the tick checks a gateway it did not start
		$this->tick();

		// Then nothing is restored: the existing gateway and Resolver stay untouched, with Service saying the backend does not answer
		$this->assertSame([], $this->proxyCalls);
		$this->assertSame($resolver, config_get_path('unbound'));
		$this->assertTrue(pfb_dns_proxy_running());
		$this->assertTrue(pfb_dns_proxy_ready());
		$this->assertFalse(pfb_dns_proxy_serving_ready());
		$this->assertSame('Resolver backend not answering: the DNS Resolver is not running, so pfB-DNS forwards to the fallback DNS servers', pfb_dns_status()['service']);
		$this->assertNotContains('pfBlockerNG DNS Proxy', array_column($this->notices(), 'id'));

		// ... and the maintenance leaves the fallback to Core, which notices it itself (issue #4298) and has pfB-DNS read the
		// platform again after the maintenance run (issue #4599)
		$this->assertNotContains('PlatformChanged', $this->tickCoreCalls);
	}

	public function testAFailedConfirmationQuotesTheErrorCoreReportsAndLeavesTheProxyRunning(): void
	{
		// Given a start Core reports failed (issue #4707)
		$this->activate(TRUE);
		$this->proxyLivesButNeverServes();
		pfb_test_dns_set(['error' => 'no address could be bound']);

		// When the confirmation of this start finds the proxy not ready
		$ready = pfb_dns_proxy_confirm_ready();

		// Then the proxy is left running, and the startup notice names Core's error
		$this->assertFalse($ready);
		$this->assertSame([], array_values(array_intersect($this->proxyCalls, ['stop_service', 'rc stop'])), 'the proxy is not stopped');
		$startup = array_values(array_filter($this->notices(), static fn (array $notice): bool => $notice['id'] === 'pfBlockerNG DNS Proxy startup'));
		$this->assertCount(1, $startup, 'one startup notice');
		$this->assertStringContainsString(' (last error: no address could be bound)', $startup[0]['notice']);
	}

	public function testAFailedStartReportsListenerWarnings(): void
	{
		// Given pfB-DNS serving in Unbound mode on lan and opt1, a proxy that never serves, and opt1 now configured with no address
		$this->activate(TRUE);
		$this->proxyLivesButNeverServes();
		$this->configXmlOnDisk();
		$GLOBALS['pfb_test_interface_ip']['opt1'] = '';

		// When the activation confirms the start, which fails
		$this->assertFalse(pfb_dns_proxy_confirm_ready());

		// Then the startup notice names the interface whose listener has no address, and pfB-DNS stays on
		$startup = array_values(array_filter($this->notices(), static fn (array $notice): bool => $notice['id'] === 'pfBlockerNG DNS Proxy startup'));
		$this->assertCount(1, $startup, 'one startup notice');
		$this->assertStringContainsString('opt1', $startup[0]['notice'], 'the startup notice names the interface with no address');
		$this->assertSame('on', $this->toggleStored(), 'pfB-DNS stays on after the diagnosis');
	}
}
