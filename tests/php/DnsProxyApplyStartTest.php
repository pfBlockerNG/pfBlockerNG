<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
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
 * A proxy-mode row is pfB-DNS serving in Unbound mode (pfb_dns_proxy_unbound_serves(): pfBlockerNG, pfB-DNS and the Resolver on,
 * issue #4303); "running" is the proxy's child pidfile naming a live process.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyApplyStartTest extends TestCase
{
	use DnsProxyReadySeedTrait;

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

	/** pfB-DNS serving in Unbound mode in front of an enabled Resolver that listens on $interfaces. */
	private function setProxyMode(string $lanAddress = '192.0.2.1', string $interfaces = 'lan'): void
	{
		config_set_path('unbound/enable', '');
		config_set_path('unbound/active_interface', $interfaces);
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => $lanAddress];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		// pfB-DNS wanted: what Core reads from the settings to serve it (#4303)
		foreach (['enable', 'pfb_dns', 'unbound_state'] as $key) {
			$GLOBALS['pfb'][$key] = PfbToggle::On;
		}
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'before: pfB-DNS serves in Unbound mode');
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
	 * issues #4303, #4672: a System server that is loopback or one of the box's own addresses would be pfB-DNS itself, so Core has nothing
	 * to forward Standalone to (dnsConfigOf()) and serves through Unbound until it has: the apply starts it. With the Resolver disabled
	 * nothing can answer, and the apply neither starts it nor waits.
	 */
	public function testStandaloneWithNoUsableServerIsServedThroughUnboundUnlessTheResolverIsDisabled(): void
	{
		// Given Standalone mode, pfBlockerNG and pfB-DNS on, and a System server to forward to
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['pfb_test_configured_ip_addresses'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1'];
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->assertSame([TRUE, FALSE], [pfb_dns_proxy_standalone_serves(), pfb_dns_proxy_unbound_serves()], 'before: Core serves Standalone');

		// When the System servers are only loopback or the box's own addresses
		config_set_path('system/dnsserver', ['127.0.0.1', '::1', '192.0.2.1', '2001:db8::1']);

		// Then Core serves Unbound mode
		$this->assertSame([FALSE, TRUE], [pfb_dns_proxy_standalone_serves(), pfb_dns_proxy_unbound_serves()]);

		// And with the Resolver disabled it serves nothing, so the apply starts nothing
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::Off;
		$this->assertFalse(pfb_dns_proxy_standalone_serves() || pfb_dns_proxy_unbound_serves());
		$this->assertTrue(pfb_dns_proxy_ensure_running());
		$this->assertSame([], $GLOBALS['pfb_test_service_calls']);
	}

	public function testWithoutProxyModeTheProxyIsNeverStartedEvenThoughItIsNotRunning(): void
	{
		// Given the toggle is off, and the proxy is of course not running (same state as the first test)
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		$this->assertFalse(pfb_dns_proxy_unbound_serves());
		$this->assertFalse(pfb_dns_proxy_running());

		pfb_dns_proxy_ensure_running();

		$this->assertSame([], $GLOBALS['pfb_test_service_calls'], 'toggle off: not one call about the proxy');
		$this->assertFileDoesNotExist(PFB_DNS_PROXY_RCFILE, 'nor its rc script');
	}
}
