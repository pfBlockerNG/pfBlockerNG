<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * ADR-61: the quarter-hour maintenance (the tick before issue #4599) re-runs the DNSBL apply convergence decision (pfb_dnsbl_apply_ledger_update(): pfB-DNS running, #3977) for an
 * open (dnsbl,dnsbl,apply) entry, so the entry closes once pfB-DNS runs. It is a status reading, not an apply: issue #4598 moved
 * every apply retry to Core and kept this one here. Kept from the retired TickApplyReconciliationTest, with its tripwire.
 */
#[CoversFunction('pfblockerng_maintenance')]
final class MaintenanceDnsblApplyConvergenceTest extends TestCase
{
	private string $dir;

	/** @var array<string,mixed> saved $GLOBALS['pfb'] keys (sentinel FALSE = was unset) */
	private array $saved = [];

	/** @var string[] temp mock-pfctl scripts / counter files to remove in tearDown */
	private array $tmpfiles = [];

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_tick_dnsbl_apply_convergence_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0755, TRUE);

		foreach (['dbdir', 'outpostdir', 'schedule_state_dir', 'aliasdir', 'dnsbldir', 'pfctl', 'php', 'log', 'errlog', 'runlog', 'extraslog',
			  'dnsbl_file', 'dnsbl_python_unmount', 'pending_marker', 'enable', 'pfb_dns', 'dnsbl', 'unbound_py_sources'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}

		$GLOBALS['pfb']['dbdir']      = $this->dir;
		$GLOBALS['pfb']['outpostdir']      = $this->dir;
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb']['schedule_state_dir'] = $this->dir;
		$GLOBALS['pfb']['aliasdir']   = $this->dir;
		$GLOBALS['pfb']['dnsbldir']   = $this->dir;
		$GLOBALS['pfb']['log']        = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog']     = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog']     = "{$this->dir}/run.log";
		$GLOBALS['pfb']['extraslog']  = "{$this->dir}/extras.log";
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/dnsbl_file";
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);

		$GLOBALS['pfb_test_process_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = [];

		$this->seedTickPrereqs();
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		$this->saved = [];
		unset($GLOBALS['pfb_test_process_running'], $GLOBALS['pfb_test_valid_pids'], $GLOBALS['config']['unbound']);

		foreach ($this->tmpfiles as $f) {
			if (is_file($f)) {
				@unlink($f);
			}
		}
		$this->tmpfiles = [];

		foreach (glob($this->dir . '/*') ?: [] as $file) {
			@unlink($file);
		}
		@rmdir($this->dir);
	}

	/**
	 * Minimum config keys pfb_global() reads (avoids undefined-array-key warnings), plus
	 * legacy interval fields retained only for this historical fixture.
	 */
	private function seedTickPrereqs(): void
	{
		$gen   = 'installedpackages/pfblockerng/config/0';
		$ip    = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

		config_set_path("{$gen}/pfb_min",        '0');
		config_set_path("{$gen}/pfb_hour",       '0');
		config_set_path("{$gen}/pfb_dailystart", '0');
		config_set_path("{$gen}/skipfeed",       '0');
		config_set_path("{$gen}/pfb_interval",    'Disabled');
		config_set_path("{$gen}/pfb_quiet_hours", '');

		config_set_path("{$ip}/suppression",     '');
		config_set_path("{$ip}/database_cc",     '');
		config_set_path("{$ip}/maxmind_locale",  'en');
		config_set_path("{$ip}/asn_reporting",   'disabled');
		config_set_path("{$ip}/asn_token",       '');
		config_set_path("{$ip}/maxmind_account", '');
		config_set_path("{$ip}/maxmind_key",     '');

		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');

		config_set_path("{$dnsbl}/pfb_dnsvip4",     '');
		config_set_path("{$dnsbl}/pfb_dnsvip6",     '');
		config_set_path("{$dnsbl}/pfb_dnsport",     '8081');
		config_set_path("{$dnsbl}/pfb_dnsport_ssl", '8443');
		config_set_path("{$dnsbl}/top1m_enable",    '');
		config_set_path("{$dnsbl}/pfb_py_reply",    '');
		config_set_path("{$dnsbl}/pfb_regex",       '');
		config_set_path("{$dnsbl}/pfb_regex_list",  '');
		config_set_path("{$dnsbl}/pfb_cname",       '');
		config_set_path("{$dnsbl}/tld_allow",       '');
		config_set_path("{$dnsbl}/pfb_py_nolog",    '');
		config_set_path("{$dnsbl}/pfb_noaaaa",      '');
		config_set_path("{$dnsbl}/pfb_noaaaa_list", '');
		config_set_path("{$dnsbl}/pfb_gp",          '');
		config_set_path("{$dnsbl}/pfb_gp_bypass_list", '');

		if (!isset($GLOBALS['g']['unbound_chroot_path'])) {
			$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		}
	}

	/**
	 * pfB-DNS owns the Resolver with DNSBL on (in config.xml, so a tick's pfb_global() reads it too), its proxy up or down:
	 * the module host (issue #3770; Unbound never is).
	 */
	private function pfbDnsHostsTheModule(bool $up): void
	{
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsbl', 'on');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns', 'on');
		config_set_path('unbound/active_interface', 'lan');
		$GLOBALS['pfb']['enable'] = $GLOBALS['pfb']['pfb_dns'] = $GLOBALS['pfb']['dnsbl'] = PfbToggle::On;
		// pfB-DNS is on and the Resolver it fronts is enabled: pfB-DNS serves in Unbound mode (issue #4303)
		$GLOBALS['config']['unbound']['enable'] = '';
		// The manifest exists, so the tick dispatches no feed pass to rebuild it: this suite stays isolated to the DNSBL convergence check.
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], '{}');
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = $up;
		pfb_test_core_hosts_dns($up);
	}

	private function tick(): void
	{
		pfb_global();
		pfblockerng_maintenance();
	}

	/**
	 * Scenario:
	 *   Given an open (dnsbl,dnsbl,apply) entry with pfB-DNS owning the Resolver and its proxy down.
	 *   When  pfblockerng_maintenance() runs once with the proxy still down.
	 *   Then  the entry is STILL open (no backoff, no counter).
	 */
	public function testTickLeavesOpenDnsblApplyEntryOpenWhileThePfbDnsProxyIsDown(): void
	{
		$this->pfbDnsHostsTheModule(FALSE);

		// Seed via the real decision function -- matches how production opens this key.
		pfb_dnsbl_apply_ledger_update();
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'), 'seed: entry must be open before the tick');

		$this->tick();

		$open = pfb_sync_status_list_open($this->dir, 'dnsbl');
		$this->assertCount(1, $open, 'the proxy is still down, so the entry must stay open');
		$this->assertSame('dnsbl', $open[0]['item']);
		$this->assertSame('apply', $open[0]['stage']);
	}

	/**
	 * Scenario:
	 *   Given the SAME seeded open (dnsbl,dnsbl,apply) entry as above.
	 *   And   the pfB-DNS proxy comes up before the tick runs.
	 *   When  pfblockerng_maintenance() runs once.
	 *   Then  the entry clears at the next tick, no restart / Force Reload.
	 */
	public function testTickClearsDnsblApplyEntryOnceThePfbDnsProxyRuns(): void
	{
		$this->pfbDnsHostsTheModule(FALSE);
		pfb_dnsbl_apply_ledger_update();
		$this->assertCount(1, pfb_sync_status_list_open($this->dir, 'dnsbl'));

		$this->pfbDnsHostsTheModule(TRUE);

		$this->tick();

		$this->assertSame([], pfb_sync_status_list_open($this->dir, 'dnsbl'),
			'a running pfB-DNS proxy must clear the entry at the next maintenance');
	}
}
