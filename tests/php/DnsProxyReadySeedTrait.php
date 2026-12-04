<?php

declare(strict_types=1);

require_once __DIR__ . '/support/PfbFlockClockFixture.php';
require_once __DIR__ . '/support/LiveListenerStandIn.php';

/**
 * Seeds the child pidfile and listener-ready marker as real sandbox files; isvalidpid() supplies liveness. seedRunningGateway()
 * adds the applied status on the shared Unix control stand-in, without starting a DNS gateway or consulting desired settings.
 * No fixture reads or writes the appliance's /var/run or /var/unbound.
 */
trait DnsProxyReadySeedTrait
{
	use LiveListenerStandIn;

	/** @var array<string,string|false> */
	private array $upstreamFiles = [];
	private array $upstreamPidState = [];
	private array $upstreamRcDirState = [];

	private function unboundPidfile(): string
	{
		return $GLOBALS['g']['varrun_path'] . '/unbound.pid';
	}

	private function setUpUpstreamFixture(): void
	{
		$this->upstreamRcDirState = [
			array_key_exists('pfb_test_rcfile_dir', $GLOBALS),
			$GLOBALS['pfb_test_rcfile_dir'] ?? NULL,
		];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		foreach ([$this->unboundPidfile(), PFB_DNS_PROXY_RCFILE] as $file) {
			$this->upstreamFiles[$file] = is_file($file) ? file_get_contents($file) : FALSE;
		}
		$this->upstreamPidState = [
			array_key_exists($this->unboundPidfile(), $GLOBALS['pfb_test_valid_pids'] ?? []),
			$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] ?? NULL,
		];
		$this->seedUnbound();
	}

	private function tearDownUpstreamFixture(): void
	{
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_core_restarts']);
		$this->unlinkSandboxStatus();
		$this->standInsStop();
		foreach ($this->upstreamFiles as $file => $contents) {
			if ($contents === FALSE) {
				@unlink($file);
			} else {
				file_put_contents($file, $contents);
			}
		}
		[$existed, $value] = $this->upstreamPidState;
		if ($existed) {
			$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = $value;
		} else {
			unset($GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()]);
		}
		$this->upstreamFiles = [];
		[$existed, $value] = $this->upstreamRcDirState;
		if ($existed) {
			$GLOBALS['pfb_test_rcfile_dir'] = $value;
		} else {
			unset($GLOBALS['pfb_test_rcfile_dir']);
		}
	}

	/** Backend health (Unbound's pidfile names a live process) is independent of the gateway's marker: failed-backend tests never get it from proxyServes(). */
	private function seedUnbound(bool $alive = TRUE): void
	{
		file_put_contents($this->unboundPidfile(), "5151\n");
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = $alive;
	}

	private function proxyPidfile(): string
	{
		return (string) $GLOBALS['pfb']['dns_proxy_pidfile'];
	}

	private function proxyMarker(): string
	{
		return (string) $GLOBALS['pfb']['dns_proxy_ready'];
	}

	/** A proxy whose child is $child: its pidfile names it and the double says it lives; the marker is $marker ('' = absent). */
	private function seedProxy(string $child, ?string $marker, bool $alive = TRUE): void
	{
		// Identity is not seeded here: a caller's or stand-in's applied response is never written over (seedRunningGateway() supplies identity).
		// Core hosts pfB-DNS (#4303): its rc script starts it with the gateway's flags; the marker says whether it serves
		if (!pfb_test_core_serves_by_settings()) {
			pfb_test_core_hosts_dns(TRUE);
		}
		file_put_contents($this->proxyPidfile(), "{$child}\n");
		if ($marker === NULL) {
			@unlink($this->proxyMarker());
		} else {
			file_put_contents($this->proxyMarker(), $marker);
		}
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = $alive;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $alive;
	}

	/** The proxy as the real one comes up: child 4242, and the marker it publishes once it serves. */
	private function proxyServes(string $child = '4242'): void
	{
		$this->seedProxy($child, "{$child}\n");
	}

	/** A process that lives and never publishes the marker: a listener that failed to bind or to initialize. */
	private function proxyLivesButNeverServes(string $child = '4242'): void
	{
		$this->seedProxy($child, NULL);
	}

	/**
	 * Applied identity and upstream of the running gateway. A gateway started here serves the listeners the rc script's command names,
	 * as a healthy start does; one already on the control socket keeps the listeners its test gave it.
	 */
	private function seedRunningGateway(string $child = '4242', ?string $upstream = '127.0.0.1:5353'): void
	{
		$this->gatewayStatus(['pid' => (int) $child, 'upstream' => $upstream]);
		if (!file_exists($this->controlSocket())) {
			$this->standIn($this->controlSocket(), [], ['listening' => $this->commandListeners()]);
		}
	}

	/** @return list<string> `<kind> <host:port>` of the plain DNS listeners Core serves from the stored settings (loopback included) */
	private function commandListeners(): array
	{
		$listening = [];
		foreach (array_unique([...pfb_dns_proxy_listen(), ...PFB_DNS_PROXY_LOOPBACK]) as $address) {
			$listening[] = 'udp+tcp ' . pfb_dns_proxy_host_port($address, pfb_dns_proxy_port());
		}
		return $listening;
	}

	private function clearProxyFiles(): void
	{
		$this->unlinkSandboxStatus();
		$this->standInsStop();
		pfb_test_core_serves_dns(FALSE);
		@unlink($this->proxyPidfile());
		@unlink($this->proxyMarker());
		@unlink($GLOBALS['pfb']['dns_proxy_log']);	// a start an earlier test logged would read as a gateway still booting
		unset($GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()], $GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE]);
		file_put_contents($GLOBALS['pfb_test_ps_output'], '');
	}

	/**
	 * A proxy as a running box has it: child and supervisor pidfiles valid, the marker naming the child. Every stop the proxy is
	 * asked for (the rc script's own, through mwexec(), and stop_service()) clears all of it, so a test that must not stop the
	 * proxy reads that state back instead of counting calls.
	 */
	private function seedLiveProxyThatAStopClears(): void
	{
		$this->proxyServes();
		$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
		// Core reads its settings again (SettingsChanged, #4303): pfB-DNS turned off, the gateway's marker goes, Core runs on
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			if ($method === 'SettingsChanged' && !pfb_test_core_serves_by_settings()) {
				@unlink($this->proxyMarker());
			}
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
	}

	/** The proxy seeded by seedLiveProxyThatAStopClears() is untouched: Core lives, and the marker names it. */
	private function assertProxyStillServes(string $why): void
	{
		$this->assertTrue(isvalidpid('/var/run/pfb_core_daemon.pid'), "{$why}: Core's supervisor still lives");
		$this->assertTrue(pfb_dns_proxy_running(), "{$why}: pfB-DNS still runs");
		$this->assertSame("4242\n", (string) @file_get_contents($this->proxyPidfile()), "{$why}: Core's pidfile is kept");
		$this->assertSame("4242\n", (string) @file_get_contents($this->proxyMarker()), "{$why}: the ready marker is kept");
		$this->assertTrue(pfb_dns_proxy_ready(), "{$why}: the proxy still serves");
	}

	/** The proxy seeded by seedLiveProxyThatAStopClears() is stopped in Core, which runs on: Core's script without it, no marker. */
	private function assertProxyWasStopped(string $why): void
	{
		$this->assertFalse(pfb_dns_proxy_ready(), "{$why}: Core's script no longer starts the gateway");
		$this->assertFalse(pfb_dns_proxy_running(), "{$why}: pfB-DNS no longer runs");
		$this->assertFileDoesNotExist($this->proxyMarker(), "{$why}: the ready marker is gone");
		$this->assertFalse(pfb_dns_proxy_ready(), "{$why}: the proxy no longer serves");
	}

	/**
	 * pfb_reload_unbound() with the waits it reaches loaded onto a virtual clock: the proxy's readiness wait (restart, confirm,
	 * await). Its polls are ticks, so no test waits on the host.
	 *
	 * @return array{0: PfbFlockClockFixture, 1: string} the clock, and the reload's name in the namespace it was loaded into
	 */
	private function clockedReload(): array
	{
		$clock = new PfbFlockClockFixture();
		$namespace = $clock->loadChain(
			['pfb_reload_unbound', 'pfb_dns_proxy_restart', 'pfb_dns_proxy_confirm_ready', 'pfb_dns_proxy_await_ready'],
			['PFB_DNS_PROXY_START_WAIT' => 1]
		);

		return [$clock, $namespace . '\\pfb_reload_unbound'];
	}
}
