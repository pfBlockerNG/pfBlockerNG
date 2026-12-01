<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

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
		'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses', 'pfb_test_mwexec', 'pfb_test_mwexec_hook', 'pfb_test_core_call',
		'pfb_test_core_restarts',
	];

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
		// pfB-DNS wanted: what Core reads from the settings to serve it (#4303)
		foreach (['enable', 'pfb_dns', 'unbound_state'] as $key) {
			$GLOBALS['pfb'][$key] = PfbToggle::On;
		}
	}

	/** A proxy-mode box with two addressed interfaces and a running proxy. */
	private function runningGatewayBox(): void
	{
		PfbConfig::write('dns/pfb_dns_name', 'fw.example.lan');
		$this->setProxyMode('192.0.2.1', 'lan,opt1');
		$up = ['status' => 'up', 'enable' => TRUE];
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1', 'opt1' => '198.51.100.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => $up, 'opt1' => $up];
		$this->proxyServes();
		$this->seedRunningGateway();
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

		// Then Core is started exactly once, after its rc script was written (by the apply, and again by the start, #4303), and it is ready
		$this->assertSame([[['rc start', 'pfb_core'], 2]], $seen);
		$this->assertTrue($ready);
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
	 * issue #4303: Core is the truth of what pfB-DNS serves, through its gateway's ready file. A Resolver move (or a backend move) writes
	 * Core's script with the gateway's flags before Core serves them; a Core whose gateway wrote no ready file is started by the apply,
	 * however the script reads. The VM cases: an activation whose move came first, and a freed loopback pair after every pair was taken,
	 * left DNS unserved.
	 */
	public function testACoreThatServesNoGatewayIsStartedThoughItsScriptNamesOne(): void
	{
		// Given the script a start would run already on disk, and Core alive with no ready file of its gateway
		$this->setProxyMode();
		pfb_core_service();
		$this->proxyLivesButNeverServes();
		$seen = [];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use (&$seen): void {
			$seen[] = [$fn, $service];
		};

		pfb_dns_proxy_ensure_running();

		$this->assertSame([['restart', 'pfb_core']], $seen, 'the apply starts the gateway Core does not serve');
	}

	public function testAChangedSettingWithTheProxyDownOnlyStartsIt(): void
	{
		$this->runningGatewayBox();
		pfb_core_service();
		$this->clearProxyFiles();
		$GLOBALS['pfb_test_service_hook'] = function (): void {
			$this->proxyServes();
			$this->seedRunningGateway();
		};
		$this->configure(['pfb_dns_doh' => 'on']);

		pfb_dns_proxy_ensure_running();

		$this->assertSame([['rc start', 'pfb_core']], $GLOBALS['pfb_test_service_calls']);
	}

	/**
	 * issue #4303: Core serves Standalone mode while pfBlockerNG and pfB-DNS are on, whether or not the Resolver is enabled (it answers
	 * in Unbound's place), so the apply starts Core for it with the Resolver disabled too.
	 */
	public function testStandaloneWithTheResolverDisabledIsStartedAsCoreServesIt(): void
	{
		// Given Standalone mode with a System server to forward to, pfBlockerNG and pfB-DNS on, the Resolver disabled, nothing moved,
		// and Core not running
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::Off;
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Core serves Standalone');
		$GLOBALS['pfb_test_service_hook'] = function (): void {
			$this->proxyServes();
			$this->seedRunningGateway();
		};

		// When the apply checks pfB-DNS
		$ready = pfb_dns_proxy_ensure_running();

		// Then Core is started, and serves
		$this->assertSame([['rc start', 'pfb_core']], $GLOBALS['pfb_test_service_calls']);
		$this->assertTrue($ready);
	}

	/**
	 * issue #4303: Core does not take Standalone over with no server to forward to (dnsConfigOf()): a System server that is loopback or
	 * one of the box's own addresses would be pfB-DNS itself. Then Core does not serve it, and the apply neither starts it nor waits.
	 */
	public function testStandaloneWithNoUsableServerIsNotServedSoTheApplyDoesNotWaitForIt(): void
	{
		// Given Standalone mode, pfBlockerNG and pfB-DNS on, nothing moved, and a System server to forward to
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
		$GLOBALS['pfb_test_configured_ip_addresses'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1'];
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Core serves Standalone');

		// When the System servers are only loopback or the box's own addresses
		config_set_path('system/dnsserver', ['127.0.0.1', '::1', '192.0.2.1', '2001:db8::1']);

		// Then Core does not serve Standalone, and the apply starts nothing
		$this->assertFalse(pfb_dns_proxy_standalone_serves());
		$this->assertTrue(pfb_dns_proxy_ensure_running());
		$this->assertSame([], $GLOBALS['pfb_test_service_calls']);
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
