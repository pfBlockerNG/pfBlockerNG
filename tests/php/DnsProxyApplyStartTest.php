<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- an apply that finds nothing to reload restarts nothing, so a DNS proxy whose supervisor died since
 * the last reload would stay down until the next reload or boot, with the Resolver on loopback and no DNS on
 * port 53. The apply therefore calls pfb_dns_proxy_ensure_running() after its reload decision, whichever branch ran:
 * in proxy mode it regenerates the rc script and starts a proxy that is not running, and restarts a live one whose
 * script changed (it bakes in the addresses the proxy listens on, so an interface that got a new address is only
 * served after a restart); a live proxy whose script is unchanged is left alone, and in every other state nothing
 * happens.
 *
 * issue #3513 -- the script also carries the DoH/DoQ settings, so a changed setting restarts a running proxy the
 * same way. After a reload the script is already current (pfb_reload_unbound() restarted the proxy itself), so the
 * call is then a no-op; after a zero-downtime swap, which restarts nothing, it is what applies a changed setting.
 *
 * A proxy-mode row is a Resolver whose saved snapshot exists (pfb_dns_proxy_saved() !== NULL); "running" is the
 * proxy's child pidfile naming a live process.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyApplyStartTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';
	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_service_calls', 'pfb_test_service_hook', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_interface_ip', 'pfb_test_interface_info',
		'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses', 'pfb_test_mwexec', 'pfb_test_mwexec_hook',
	];

	/** @var ?array{0: resource, 1: array<int, resource>} Core's API stand-in */
	private ?array $core = NULL;

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_proxy_apply_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir,
			'log'    => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			// The rc script names the control socket it is given: sandboxed from the start, so no later seeding changes it
			'dns_proxy_ctl' => "{$this->dir}/ctl.sock",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		pfb_test_core_restart_as_service_call();
		@unlink(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		if ($this->core !== NULL) {
			proc_terminate($this->core[0]);
			fclose($this->core[1][1]);
			fclose($this->core[1][2]);
			proc_close($this->core[0]);
		}
		$this->tearDownUpstreamFixture();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->clearProxyFiles();
		$this->savedGlobals = [];
		@unlink(PFB_DNS_PROXY_RCFILE);
		@unlink($GLOBALS['pfb']['dns_proxy_gateway_applied']);
		rmdir_recursive($this->dir);
	}

	/** config.xml as a proxy-On apply leaves it: a valid Resolver snapshot of a Resolver that listened on $interfaces. */
	private function setProxyMode(string $lanAddress = '192.0.2.1', string $interfaces = 'lan'): void
	{
		$keys = [];
		foreach (['active_interface' => $interfaces, 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		config_set_path(self::SAVED, base64_encode((string) json_encode($keys)));
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => $lanAddress];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
	}

	/**
	 * A proxy-mode box with two addressed interfaces, a package that ships pfb-dns and a running proxy.
	 *
	 * @return string the package's dns_proxy directory
	 */
	private function runningGatewayBox(): string
	{
		PfbConfig::write('dns/pfb_dns_name', 'fw.example.lan');
		$gateway = "{$this->dir}/dns_proxy";
		mkdir("{$gateway}/bin/freebsd-amd64", 0777, TRUE);
		file_put_contents("{$gateway}/bin/freebsd-amd64/pfb-dns", "#!/bin/sh\n");
		chmod("{$gateway}/bin/freebsd-amd64/pfb-dns", 0555);
		// The running gateway records the sha256 of the binary it runs (issue #3566): unchanged, so no update restarts it
		file_put_contents($GLOBALS['pfb']['dns_proxy_gateway_applied'], hash_file('sha256', "{$gateway}/bin/freebsd-amd64/pfb-dns") . "\n");
		$this->setProxyMode('192.0.2.1', 'lan,opt1');
		$up = ['status' => 'up', 'enable' => TRUE];
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => $up, 'opt1' => $up];
		$this->proxyServes();
		$this->seedRunningGateway();
		return $gateway;
	}

	/** @param array<string,string> $settings */
	private function configure(array $settings): void
	{
		foreach ($settings as $key => $value) {
			config_set_path(PFB_SECTIONS[explode('/', pfb_dns_config_key($key), 2)[0]] . '/' . $key, $value);
		}
	}

	public function testProxyModeWithTheProxyDownRegeneratesItsScriptThenStartsItOnce(): void
	{
		// Given proxy mode and a proxy that is not running
		$this->setProxyMode();
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [[$fn, $service], $GLOBALS['pfb_test_rcfile_writes']['pfb_core.sh'] ?? 0];
			$this->proxyServes();
			$this->seedRunningGateway();
		};

		// When the apply finds nothing to reload
		$ready = pfb_dns_proxy_ensure_running();

		// Then Core is restarted exactly once, after its rc script was written (by the apply, and again by the restart, #4303), and it is ready
		$this->assertSame([[['rc restart', 'pfb_core'], 2]], $seen);
		$this->assertTrue($ready);
	}

	public function testProxyModeWithALiveProxyAndAnUnchangedScriptRestartsNothing(): void
	{
		// Given proxy mode, the script a start would run already on disk, and the proxy running
		$this->setProxyMode();
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();

		// When the apply finds nothing to reload
		$ready = pfb_dns_proxy_ensure_running();

		// Then the proxy is neither started nor restarted
		$this->assertSame([], $GLOBALS['pfb_test_service_calls']);
		$this->assertTrue($ready);
	}

	public function testProxyModeWithALiveProxyWhoseListenAddressesChangedRestartsItWithTheNewScript(): void
	{
		// Given a live proxy started from a script naming the LAN's old address ...
		$this->setProxyMode('192.0.2.1');
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->assertStringContainsString("'192.0.2.1'", (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'before: the old address');
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [[$fn, $service], (string) file_get_contents(PFB_DNS_PROXY_RCFILE)];
			$this->proxyServes();
			$this->seedRunningGateway();
		};

		// When the LAN gets a new address and the apply runs
		// The running gateway has no control answer before the restart: the change is then a restart, and the restarted gateway serves
		$this->standInsStop();
		$this->setProxyMode('192.0.2.77');
		pfb_dns_proxy_ensure_running();

		// Then the proxy is restarted once, and the script it restarts from names the new address only
		$this->assertCount(1, $seen, 'exactly one service call');
		$this->assertSame(['rc restart', 'pfb_core'], $seen[0][0]);
		$this->assertStringContainsString("'192.0.2.77'", $seen[0][1]);
		$this->assertStringNotContainsString("'192.0.2.1'", $seen[0][1]);
	}

	public function testProxyModeWithALiveProxyWhoseDnsReplyLoggingPreferenceChangedRestartsItWithTheNewScript(): void
	{
		// Given DNSBL off with DNS Reply Logging off, and a live proxy started from that script (no --reply-log)
		$GLOBALS['pfb']['enable'] = PfbToggle::On;
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_py_reply'] = PfbToggle::Off;
		$this->setProxyMode();
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->assertStringNotContainsString('--reply-log', (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'before: not logging');
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [[$fn, $service], (string) file_get_contents(PFB_DNS_PROXY_RCFILE)];
			$this->proxyServes();
			$this->seedRunningGateway();
		};

		// When the preference is switched on and the apply finds nothing to reload
		$GLOBALS['pfb']['dnsbl_py_reply'] = PfbToggle::On;
		pfb_dns_proxy_ensure_running();

		// Then the proxy restarts once, from a script that launches it with --reply-log (a running proxy reads its flags only at start)
		$this->assertCount(1, $seen, 'exactly one service call');
		$this->assertSame(['rc restart', 'pfb_core'], $seen[0][0]);
		$this->assertStringContainsString(' --no-module --reply-log', $seen[0][1]);
	}

	/** @return array<string,array{array<string,string>,array<string,string>}> settings already saved, the setting that changes */
	public static function listenerSettingChanges(): array
	{
		$doh = ['pfb_dns_doh' => 'on'];
		$doq = ['pfb_dns_doq' => 'on'];
		return [
			'DoH turned on'  => [[], $doh],
			'DoH port'       => [$doh, ['pfb_dns_doh_port' => '8443']],
			'DoH interfaces' => [$doh, ['pfb_dns_doh_interface' => 'opt1']],
			'DoH trusted'    => [$doh, ['pfb_dns_doh_trusted' => '192.0.2.10']],
			'DoQ turned on'  => [[], $doq],
			'DoQ port'       => [$doq, ['pfb_dns_doq_port' => '8853']],
			'DoQ interfaces' => [$doq, ['pfb_dns_doq_interface' => 'opt1']],
		];
	}

	/**
	 * @param array<string,string> $saved
	 * @param array<string,string> $change
	 */
	#[DataProvider('listenerSettingChanges')]
	public function testAChangedDohOrDoqSettingRewritesTheScriptThenRestartsTheRunningProxy(array $saved, array $change): void
	{
		// Given a running proxy started from the script these settings generate
		$gateway = $this->runningGatewayBox();
		$this->configure($saved);
		pfb_core_service();
		$script = (string) file_get_contents(PFB_DNS_PROXY_RCFILE);
		pfb_dns_proxy_ensure_running($gateway);
		$writes = $GLOBALS['pfb_test_rcfile_writes']['pfb_core.sh'];
		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'before: unchanged settings leave the running proxy alone');

		// When one setting changes and the next apply runs
		// The running gateway has no control answer before the restart: the change is then a restart, and the restarted gateway serves
		$this->standInsStop();
		$this->configure($change);
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [[$fn, $service], $GLOBALS['pfb_test_rcfile_writes']['pfb_core.sh'] ?? 0];
			$this->proxyServes();
			$this->seedRunningGateway();
		};
		pfb_dns_proxy_ensure_running($gateway);

		// Then the script was rewritten first and the running proxy was restarted: not started, not left on the old script
		$this->assertSame([[['rc restart', 'pfb_core'], $writes + 2]], $seen); // written by the apply, and again by Core's restart (#4303)
		$this->assertNotSame($script, (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'the script on disk carries the change');
	}

	/** Core's API, a stand-in that answers RestartDNS: the file each request is recorded in, one JSON line per request. */
	private function coreAnswersRestartDns(): string
	{
		return $this->coreAnswers(['RestartDNS' => [200, []], 'GetDNS' => [200, ['serving' => TRUE, 'args' => ['--listen', '192.0.2.1']]]]);
	}

	/**
	 * Core's API, a stand-in that answers $script (method => [status, reply]): the file each request is recorded in.
	 *
	 * @param array<string, array{0: int, 1: array<string, mixed>}> $script
	 */
	private function coreAnswers(array $script): string
	{
		$GLOBALS['pfb']['core_socket'] = "{$this->dir}/api.sock";
		$record = "{$this->dir}/core_requests";
		$this->core = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $GLOBALS['pfb']['core_socket'], $record,
			json_encode($script, JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->core[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the Core stand-in never listened');
			}
		}
		return $record;
	}

	/** @return list<array{method: string, body: array<string, mixed>}> */
	private static function requests(string $record): array
	{
		return array_map(static fn (string $line): array => json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR),
		    file_exists($record) ? file($record, FILE_IGNORE_NEW_LINES) : []);
	}

	/**
	 * issue #4303: Core is the truth of what pfB-DNS serves. A Resolver move (or a backend move) writes Core's script with the gateway's
	 * flags before Core serves them; a Core that does not serve them (GetDNS) is started by the apply, however the script reads. The VM
	 * cases: an activation whose move came first, and a freed loopback pair after every pair was taken, left DNS unserved.
	 */
	public function testACoreThatServesNoGatewayIsStartedThoughItsScriptNamesOne(): void
	{
		// Given Core serving no gateway (its API answers first: the script names its socket)
		$this->coreAnswers(['GetDNS' => [200, ['serving' => FALSE, 'args' => []]]]);
		// and the script a start would run already on disk, Core alive with the gateway's files as a serving one leaves them
		$this->setProxyMode();
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [$fn, $service];
		};

		pfb_dns_proxy_ensure_running();

		$this->assertSame([['rc restart', 'pfb_core']], $seen, 'the apply starts the gateway Core does not serve');
	}

	/** issue #4303: the apply inside Core's Update restarts the gateway alone, in Core: a Core restart would end the Update it runs. */
	public function testInsideCoresUpdateAChangedDohSettingRestartsTheGatewayInCoreAndNeverCore(): void
	{
		// Given a running proxy started from the script these settings generate, and Core's API
		$gateway = $this->runningGatewayBox();
		$this->configure(['pfb_dns_doh' => 'on']);
		pfb_core_service();
		pfb_dns_proxy_ensure_running($gateway);
		$record = $this->coreAnswersRestartDns();

		// When the DoH trusted front end changes and the apply runs inside Core's Update
		$this->standInsStop();
		$this->configure(['pfb_dns_doh_trusted' => '192.0.2.10']);
		$GLOBALS['pfb']['core_update'] = TRUE;
		pfb_dns_proxy_ensure_running($gateway);

		// Then Core is not restarted: its gateway is, with the flags of the script the apply wrote
		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'no rc restart of Core');
		$requests = self::requests($record);
		$restarts = array_values(array_filter($requests, static fn (array $r): bool => $r['method'] === 'RestartDNS'));
		$this->assertCount(1, $restarts);
		$args = $restarts[0]['body']['args'];
		$this->assertSame('--listen', $args[0]);
		$this->assertContains('--port', $args);
		$this->assertSame(['--doh-trusted', '192.0.2.10/32'], array_slice($args, (int) array_search('--doh-trusted', $args, TRUE), 2));
		$this->assertSame(['--ready-file', $GLOBALS['pfb']['dns_proxy_ready']], array_slice($args, -2));
		$this->assertStringContainsString("--doh-trusted '192.0.2.10/32'", (string) file_get_contents(PFB_DNS_PROXY_RCFILE),
		    'the script carries the change for the next start of Core');
	}

	/** issue #4303: the tick runs inside Core's maintenance (core_maintenance): its gateway restart is in Core too, never Core's restart. */
	public function testInsideCoresMaintenanceARestartRestartsTheGatewayInCoreAndNeverCore(): void
	{
		$record = $this->coreAnswersRestartDns();
		$this->runningGatewayBox();
		$GLOBALS['pfb']['core_maintenance'] = TRUE;
		$GLOBALS['pfb_test_mwexec'] = [];

		$this->assertTrue(pfb_dns_proxy_core_restart());

		$this->assertSame(['RestartDNS'], array_values(array_filter(array_column(self::requests($record), 'method'), static fn (string $m): bool => $m !== 'GetDNS')));
		$this->assertSame([], array_values(array_filter($GLOBALS['pfb_test_mwexec'], static fn (string $c): bool => str_contains($c, PFB_DNS_PROXY_RCFILE))),
		    'no rc restart of Core');
	}

	/** issue #4303: a restore inside Core's Update stops the gateway in Core, under the lock, before Unbound takes the port back. */
	public function testInsideCoresUpdateTheRestoresStopStopsTheGatewayInCoreAndNeverCore(): void
	{
		$this->runningGatewayBox();
		pfb_core_service();
		$record = $this->coreAnswersRestartDns();
		$GLOBALS['pfb']['core_update'] = TRUE;
		$GLOBALS['pfb_test_mwexec'] = [];

		$this->assertTrue(pfb_dns_proxy_core_stop());

		$restarts = array_values(array_filter(self::requests($record), static fn (array $r): bool => $r['method'] === 'RestartDNS'));
		$this->assertCount(1, $restarts);
		$this->assertSame([], $restarts[0]['body']['args'], 'no flags: the gateway stops');
		$this->assertStringNotContainsString(' --listen ', (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'the script starts Core without pfB-DNS');
		$this->assertSame([], array_values(array_filter($GLOBALS['pfb_test_mwexec'], static fn (string $c): bool => str_contains($c, PFB_DNS_PROXY_RCFILE))),
		    'no rc stop of Core');
	}

	public function testAChangedSettingWithTheProxyDownOnlyStartsIt(): void
	{
		$gateway = $this->runningGatewayBox();
		pfb_core_service();
		$this->clearProxyFiles();
		$GLOBALS['pfb_test_service_hook'] = function (): void {
			$this->proxyServes();
			$this->seedRunningGateway();
		};
		$this->configure(['pfb_dns_doh' => 'on']);

		pfb_dns_proxy_ensure_running($gateway);

		$this->assertSame([['rc restart', 'pfb_core']], $GLOBALS['pfb_test_service_calls']);
	}

	public function testWithoutProxyModeTheProxyIsNeverStartedEvenThoughItIsNotRunning(): void
	{
		// Given the toggle is off: no snapshot, and the proxy is of course not running (same state as the first test)
		$this->assertNull(pfb_dns_proxy_saved());
		$this->assertFalse(pfb_dns_proxy_running());

		pfb_dns_proxy_ensure_running();

		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'toggle off: not one call about the proxy');
		$this->assertFileDoesNotExist(PFB_DNS_PROXY_RCFILE, 'nor its rc script');
	}


	/** @return array<string,array{?string}> the marker as stored: lost, or a value that is no snapshot */
	public static function orphanedMarkers(): array
	{
		return ['marker lost' => [NULL], 'marker not a snapshot' => ['!!!not-a-snapshot!!!']];
	}

	/**
	 * With our block and no snapshot the apply's check fails: nothing is started or restarted and no rc script is written with
	 * listen addresses that cannot be known, so no TRUE is reported for an activation that did not happen.
	 */
	#[DataProvider('orphanedMarkers')]
	public function testAnOrphanedResolverIsNeverStartedAndTheApplyCheckFails(?string $marker): void
	{
		// Given our block is in the Resolver and no snapshot says what it was moved from
		$GLOBALS['config']['unbound'] = [
			'active_interface' => 'lo0',
			'custom_options'   => base64_encode("server:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy"),
		];
		if ($marker !== NULL) {
			config_set_path(self::SAVED, $marker);
		}

		// When the apply checks the proxy
		$ready = pfb_dns_proxy_ensure_running();

		// Then the apply reports the proxy not ready, and nothing is started, restarted or written
		$this->assertFalse($ready, 'nothing serves the Resolver: the proxy is not ready');
		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'no start, no restart');
		$this->assertFileDoesNotExist(PFB_DNS_PROXY_RCFILE, 'no rc script with invented listen addresses');
	}
}
