<?php

declare(strict_types=1);

require_once __DIR__ . '/support/PfbFlockClockFixture.php';
require_once __DIR__ . '/support/LiveListenerStandIn.php';

/**
 * Seeds Core's pidfile as a real sandbox file (isvalidpid() supplies liveness) and pfB-DNS as the fake Core reports it (GetDNSStatus,
 * support/CoreHostsDns.php). seedRunningGateway() adds the applied status, without starting a DNS gateway or consulting desired
 * settings. No fixture reads or writes the appliance's /var/run or /var/unbound.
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
		pfb_test_dns_reset();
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

	/** Backend health (Unbound's pidfile names a live process) is independent of the gateway's state: failed-backend tests never get it from proxyServes(). */
	private function seedUnbound(bool $alive = TRUE): void
	{
		file_put_contents($this->unboundPidfile(), "5151\n");
		$GLOBALS['pfb_test_valid_pids'][$this->unboundPidfile()] = $alive;
	}

	private function proxyPidfile(): string
	{
		return (string) $GLOBALS['pfb']['dns_proxy_pidfile'];
	}

	/** Core runs as $child (its pidfile names it and the double says whether it lives); pfB-DNS serves, or (FALSE) its start failed. A dead Core does not answer. */
	private function seedProxy(string $child, bool $serving, bool $alive = TRUE): void
	{
		// The applied status is not seeded here: a caller's is never written over (seedRunningGateway() supplies it).
		// Core hosts pfB-DNS (#4303): it reports whether it serves (#4459)
		if (!pfb_test_core_serves_by_settings()) {
			pfb_test_core_hosts_dns(TRUE);
		}
		file_put_contents($this->proxyPidfile(), "{$child}\n");
		pfb_test_dns_set(['state' => !$alive ? 'down' : ($serving ? 'serving' : 'failed')]);
		$GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()] = $alive;
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $alive;
	}

	/** The proxy as the real one comes up: Core 4242, serving pfB-DNS. */
	private function proxyServes(string $child = '4242'): void
	{
		$this->seedProxy($child, TRUE);
	}

	/** Core lives and pfB-DNS never comes up: its start failed (a listener that did not bind, a decider that did not initialize). */
	private function proxyLivesButNeverServes(string $child = '4242'): void
	{
		$this->seedProxy($child, FALSE);
	}

	/**
	 * Applied identity and upstream of the running gateway. A gateway started here serves the listeners the rc script's command names,
	 * as a healthy start does; one already on the control socket keeps the listeners its test gave it.
	 */
	private function seedRunningGateway(string $child = '4242', ?string $upstream = '127.0.0.1:5353'): void
	{
		$this->gatewayStatus(['pid' => (int) $child, 'upstream' => $upstream]);
		if (!isset($GLOBALS['pfb_test_dns']['listening'])) {
			$this->standIn(['listening' => $this->commandListeners()]);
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
		pfb_test_dns_reset();
		@unlink($this->proxyPidfile());
		@unlink($GLOBALS['pfb']['dns_proxy_log']);	// a start an earlier test logged would read as a gateway still booting
		unset($GLOBALS['pfb_test_valid_pids'][$this->proxyPidfile()], $GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE]);
		file_put_contents($GLOBALS['pfb_test_ps_output'], '');
	}

	/**
	 * A proxy as a running box has it: Core's and its supervisor's pidfiles valid, pfB-DNS serving. Every stop the proxy is asked for
	 * (SettingsChanged with pfB-DNS off) stops it, so a test that must not stop the proxy reads that state back instead of counting calls.
	 */
	private function seedLiveProxyThatAStopClears(): void
	{
		$this->proxyServes();
		$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
		// Core reads its settings again (SettingsChanged, #4303): pfB-DNS turned off, the gateway stops, Core runs on
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params): array {
			if ($method === 'SettingsChanged' && !pfb_test_core_serves_by_settings()) {
				pfb_test_dns_set(['state' => 'stopped']);
			}
			return pfb_test_core_dns_reply($method) ?? ['status' => 200, 'body' => [], 'error' => NULL];
		};
	}

	/** The proxy seeded by seedLiveProxyThatAStopClears() is untouched: Core lives, and pfB-DNS serves. */
	private function assertProxyStillServes(string $why): void
	{
		$this->assertTrue(isvalidpid('/var/run/pfb_core_daemon.pid'), "{$why}: Core's supervisor still lives");
		$this->assertTrue(pfb_dns_proxy_running(), "{$why}: pfB-DNS still runs");
		$this->assertSame("4242\n", (string) @file_get_contents($this->proxyPidfile()), "{$why}: Core's pidfile is kept");
		$this->assertTrue(pfb_dns_proxy_ready(), "{$why}: the proxy still serves");
	}

	/** The proxy seeded by seedLiveProxyThatAStopClears() is stopped in Core, which runs on. */
	private function assertProxyWasStopped(string $why): void
	{
		$this->assertFalse(pfb_dns_proxy_ready(), "{$why}: Core's script no longer starts the gateway");
		$this->assertFalse(pfb_dns_proxy_running(), "{$why}: pfB-DNS no longer runs");
		$this->assertSame('stopped', pfb_dns_core_status()['outcome']['state'] ?? NULL, "{$why}: Core reports pfB-DNS stopped");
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
