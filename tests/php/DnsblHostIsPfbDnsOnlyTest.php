<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3770 -- DNSBL runs only through pfB-DNS, so the only host of the DNSBL module is the DNS proxy while it serves (Unbound mode
 * or Standalone, issue #4303) and DNSBL is on. Unbound is never asked: not by the liveness predicate, the convergence verdict nor the data
 * fast path -- whatever its process, its unbound.conf or the python keys in config.xml still say. Every "not hosted" row starts
 * from a legacy box that really runs Unbound with pfb_unbound.py wired (process up, conf and config.xml naming it), so a verdict
 * that still consults Unbound would answer the opposite and fail it. The texts say where DNSBL runs when pfB-DNS does not.
 */
#[CoversFunction('pfb_unbound_py_host_running')]
#[CoversFunction('pfb_dnsbl_converged')]
#[CoversFunction('pfb_dnsbl_apply_ledger_update')]
#[CoversFunction('pfb_reload_unbound')]
#[CoversFunction('pfb_dns_status')]
final class DnsblHostIsPfbDnsOnlyTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const PROXY_PIDFILE = PFB_DNS_PROXY_PIDFILE;
	private const LEGACY_CONF = "server:\n\tmodule-config: \"python validator iterator\"\n\npython:\npython-script: pfb_unbound.py\n";

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'g'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dnsbl_host_pfbdns_' . getmypid() . '_' . uniqid();
		mkdir("{$this->dir}/dnsdir", 0777, TRUE);

		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'] ?? [], [
			'dnsbldir' => $this->dir,
			'dbdir' => $this->dir,
			'dnsbl_file' => "{$this->dir}/pfb_dnsbl",
			'dnsdir' => "{$this->dir}/dnsdir",
			'dnsbl_cache' => "{$this->dir}/pfb_py_cache.sqlite",
			'unbound_py_count' => "{$this->dir}/pfb_py_count",
			'unbound_py_sources' => "{$this->dir}/pfb_py_sources.json",
			'unbound_py_rawdir' => "{$this->dir}/pfb_py_raw",
			'unbound_py_reject_stats' => "{$this->dir}/pfb_py_reject_stats.json",
			'chroot_cmd' => '/bin/echo',
			'dnsbl_python_unmount' => FALSE,

			'enable' => PfbToggle::On,
			'dnsbl' => PfbToggle::On,
			'pfb_dns' => PfbToggle::On,	// requested: DNSBL runs only while pfB-DNS is on, so "not hosted" rows are about serving, not the switch
			'unbound_state' => PfbToggle::On,
			'save' => TRUE,
			'dnsbl_tld_wildcard' => FALSE,
			'domain_update' => FALSE,
			'reuse_dnsbl' => '',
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
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		$this->clearProxyFiles();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		unset(
			$GLOBALS['pfb_test_process_running'],
			$GLOBALS['pfb_test_valid_pids'],
			$GLOBALS['pfb_test_file_notices'],
			$GLOBALS['pfb_test_swap_wait_s'],
			$GLOBALS['pfb_test_service_hook']
		);
		rmdir_recursive($this->dir);
	}

	/** pfB-DNS serves in Unbound mode (issue #4303): pfBlockerNG, pfB-DNS and the Resolver on, as setUp() leaves them. */
	private function pfbDnsOwnsTheResolver(): void
	{
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'before: pfB-DNS serves in Unbound mode');
	}

	/** pfB-DNS on but not serving: Standalone mode with no usable DNS server to forward to (no System server configured). */
	private function pfbDnsDoesNotServe(): void
	{
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		$this->assertFalse(pfb_dns_proxy_unbound_serves() || pfb_dns_proxy_standalone_serves(), 'before: pfB-DNS does not serve');
	}

	/** A box as it was before this change: Unbound runs and loads pfb_unbound.py (process, unbound.conf and config.xml). */
	private function legacyUnboundLoadsTheModule(): void
	{
		$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => 'on', 'python_script' => 'pfb_unbound'];
		file_put_contents("{$this->dir}/unbound.conf", self::LEGACY_CONF);
		$GLOBALS['pfb_test_process_running']['unbound'] = TRUE;
	}

	private function setProxyUp(bool $up): void
	{
		$GLOBALS['pfb_test_valid_pids'][self::PROXY_PIDFILE] = $up;
		pfb_test_core_hosts_dns($up);
	}

	/** Unbound answers "up" everywhere except inside its own stop/start, which the double models as a clean restart. */
	private function unboundUpExceptDuringRestart(): void
	{
		$GLOBALS['pfb_test_process_running']['unbound'] = static function (): bool {
			foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
				if (($frame['function'] ?? '') === 'pfb_stop_start_unbound') {
					return FALSE;
				}
			}
			return TRUE;
		};
	}

	/** @return list<array<string,string>> the open DNSBL apply entries */
	private function openApplyEntries(): array
	{
		return pfb_sync_status_list_open($this->dir, 'dnsbl');
	}

	// -----------------------------------------------------------------------
	// The host predicates: pfB-DNS only
	// -----------------------------------------------------------------------

	/** @return array<string, array{bool}> proxy pid valid */
	public static function proxyPidRows(): array
	{
		return ['a dead proxy pid' => [FALSE], 'a stale live proxy pid while pfB-DNS does not serve' => [TRUE]];
	}

	#[DataProvider('proxyPidRows')]
	public function testAnUnboundLoadingThePythonModuleIsNotAHostWhenPfbDnsDoesNotServe(bool $proxyUp): void
	{
		// Given DNSBL on, a legacy Unbound that is up with pfb_unbound.py wired, and pfB-DNS on but not serving
		$this->legacyUnboundLoadsTheModule();
		$this->pfbDnsDoesNotServe();
		$this->setProxyUp($proxyUp);

		// Then nothing hosts the module: not live, not converged, and the apply entry says why
		$this->assertFalse(pfb_unbound_py_host_running(), 'Unbound is never the module host');
		$this->assertFalse(pfb_dnsbl_converged(), 'a wired, running Unbound does not converge DNSBL');
		$this->assertFalse(pfb_dnsbl_apply_ledger_update());
		$open = $this->openApplyEntries();
		$this->assertCount(1, $open);
		$this->assertStringContainsString('DNSBL is not blocking', $open[0]['message']);
		$this->assertStringContainsString('pfB-DNS is not active yet', $open[0]['message']);
		$this->assertStringContainsString('pfB-DNS status', $open[0]['message']);
		$this->assertStringNotContainsString('DNS > General', $open[0]['message'], 'pfB-DNS is already requested: no instruction to turn it on');
		$this->assertStringNotContainsString('pfb_unbound.py', $open[0]['message'], 'no word of an Unbound-hosted module');
	}

	public function testTheProxyServingWithDnsblOnAndRunningConvergesWhateverUnboundIs(): void
	{
		// Given pfB-DNS serving in Unbound mode, DNSBL on, the proxy up, and an Unbound that is down with a conf without the module
		$this->pfbDnsOwnsTheResolver();
		$this->setProxyUp(TRUE);
		file_put_contents("{$this->dir}/unbound.conf", "server:\n\tmodule-config: \"validator iterator\"\n");

		// Then the proxy is the live host and DNSBL converges, closing the apply entry
		$this->assertTrue(pfb_unbound_py_host_running());
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertTrue(pfb_dnsbl_apply_ledger_update());
		$this->assertSame([], $this->openApplyEntries());
	}

	public function testStandaloneServingHostsTheModuleWithNoResolverMovedAndTakesTheDataFastPath(): void
	{
		// Given Standalone mode serving with DNSBL on and the proxy up: Core forwards itself, so no Resolver is moved
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$this->setProxyUp(TRUE);
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'before: Core serves Standalone');
		$this->assertFalse(pfb_dns_proxy_unbound_serves(), 'before: not Unbound mode, so no Resolver is moved');
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "10\n");
		$log = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$starts = file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0;

		// Then the proxy hosts the module and DNSBL converges, closing the apply entry
		$this->assertTrue(pfb_unbound_py_host_running(), 'Standalone pfB-DNS hosts the DNSBL module');
		$this->assertTrue(pfb_dnsbl_apply_ledger_update());
		$this->assertSame([], $this->openApplyEntries());

		// And a data-only update takes the fast path: no restart
		$this->assertTrue(pfb_reload_unbound('enabled', FALSE, TRUE));
		$this->assertSame($starts, file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0, 'no restart');
	}

	public function testAProxyThatServesButIsDownKeepsTheProxyNamingMessageWhateverUnboundIs(): void
	{
		// Given pfB-DNS serving in Unbound mode with DNSBL on, the proxy down, and a legacy Unbound up and wired
		$this->pfbDnsOwnsTheResolver();
		$this->legacyUnboundLoadsTheModule();
		$this->setProxyUp(FALSE);

		// Then it is not live nor converged, and the entry names the proxy, not pfB-DNS inactive
		$this->assertFalse(pfb_unbound_py_host_running());
		$this->assertFalse(pfb_dnsbl_apply_ledger_update());
		$open = $this->openApplyEntries();
		$this->assertCount(1, $open);
		$this->assertStringContainsString('the DNS proxy is not fully live', $open[0]['message']);
		$this->assertStringNotContainsString('pfB-DNS is not active', $open[0]['message']);
	}

	// -----------------------------------------------------------------------
	// The data fast path: pfB-DNS only
	// -----------------------------------------------------------------------

	public function testADataUpdateRestartsWhenPfbDnsDoesNotHostEvenWithAnUnboundWiredToThePythonModule(): void
	{
		// Given DNSBL on, pfB-DNS on but not serving, a legacy Unbound up with pfb_unbound.py in config.xml and unbound.conf
		$this->pfbDnsDoesNotServe();
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "10\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{"version":1,"config":{},"feeds":[]}');
		file_put_contents($GLOBALS['pfb']['unbound_py_reject_stats'], '[]');
		$this->legacyUnboundLoadsTheModule();
		$this->unboundUpExceptDuringRestart();
		$log = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$starts = file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0;

		// When a data-only update reloads the Resolver
		pfb_reload_unbound('enabled', FALSE, TRUE);

		// Then the restart path ran: an Unbound that does not host the module takes no fast path
		$this->assertGreaterThan($starts, file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0, 'the restart path ran');
	}

	public function testADataUpdateWhilePfbDnsHostsPublishesNothingWaitsForNothingAndConverges(): void
	{
		// Given pfB-DNS serving in Unbound mode and up: it polls Core for the DNSBL data itself (#3977), so no watcher reads a
		// sentinel and nothing writes an applied marker. The RAM gate would allow a swap, and the swap wait is cut to 1 s.
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "10\n");
		$this->pfbDnsOwnsTheResolver();
		$this->setProxyUp(TRUE);
		$this->unboundUpExceptDuringRestart();
		$GLOBALS['pfb_test_swap_wait_s'] = 1;
		$log = (string) $GLOBALS['pfb_test_unbound_start_log'];
		$starts = file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0;

		// When a data-only update reloads the Resolver
		$applied = pfb_reload_unbound('enabled', FALSE, TRUE);

		// Then it is applied at once: no sentinel, no restart, and the DNSBL apply entry is closed
		$this->assertTrue($applied, 'pfB-DNS takes the data from Core: there is nothing to wait for');
		$this->assertFileDoesNotExist("{$this->dir}/pfb_py_reload", 'no sentinel is published');
		$this->assertSame([], $this->openApplyEntries(), 'DNSBL converges while pfB-DNS runs');
		$this->assertSame($starts, file_exists($log) ? count(file($log, FILE_IGNORE_NEW_LINES) ?: []) : 0, 'no restart');
	}

	// -----------------------------------------------------------------------
	// The texts: where DNSBL runs when pfB-DNS does not
	// -----------------------------------------------------------------------

	public function testTheStatusOfAPfbDnsThatIsOnButNotServingSaysDnsblDoesNotBlockWhenDnsblIsOn(): void
	{
		// Given pfB-DNS on, pfBlockerNG and the Resolver enabled, and pfB-DNS not serving (Standalone with no usable server)
		$this->pfbDnsDoesNotServe();

		$on = pfb_dns_status()['mode'];

		$this->assertStringContainsString('On, but not active: Standalone mode has no usable DNS server to forward to', $on);
		$this->assertStringContainsString('DNSBL does not block until pfB-DNS is active', $on);
		$this->assertStringNotContainsString('with DNSBL if that is on', $on, 'the Resolver no longer serves DNSBL itself');

		// And with DNSBL off the status says nothing about DNSBL
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		$off = pfb_dns_status()['mode'];
		$this->assertStringContainsString('The DNS Resolver serves clients itself', $off);
		$this->assertStringNotContainsString('DNSBL', $off);
	}
}
