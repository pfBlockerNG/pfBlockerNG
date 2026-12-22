<?php

declare(strict_types=1);

require_once __DIR__ . '/SyncPrereqSeedTrait.php';

/**
 * Runs real update passes (sync_package_pfblockerng()) of IPv4 groups on a temp tree.
 *
 * Doubles: the reload script is a temp script that records each launch, and pfctl a script that lists the tables of
 * "{$this->dir}/tables" and records its calls in "{$this->dir}/pfctl.log".
 */
trait UpdatePassTrait
{
	use SyncPrereqSeedTrait;

	private string $dir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;

	protected function setUp(): void
	{
		$this->originalPfb    = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG      = $GLOBALS['g'] ?? NULL;

		$this->dir = sys_get_temp_dir() . '/pfb_reload_retry_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir("{$this->dir}/state", 0755, TRUE);
		mkdir("{$this->dir}/bin", 0755, TRUE);	// the doubles are no log, so they stay out of the log folder
		$pfb = &$GLOBALS['pfb'];
		foreach (['denydir' => 'deny', 'matchdir' => 'match', 'permitdir' => 'permit', 'nativedir' => 'native', 'dnsdir' => 'dnsbl',
			'aliasdir' => 'aliastables', 'origdir' => 'orig'] as $key => $sub) {
			$pfb[$key] = "{$this->dir}/{$sub}";
			mkdir($pfb[$key], 0755, TRUE);
		}
		$pfb['dbdir']              = $this->dir;
		$pfb['pending_marker']     = "{$this->dir}/pfb_pending_changes";
		$pfb['schedule_state_dir'] = "{$this->dir}/state";
		$pfb['runlog']             = "{$this->dir}/run.log";
		$pfb['extraslog']          = "{$this->dir}/extras.log";
		$pfb['log']                = "{$this->dir}/pfb.log";
		$pfb['logdir']             = $this->dir;
		$pfb['errlog']             = "{$this->dir}/error.log";
		$pfb['ip_cache']           = "{$this->dir}/ip_cache";
		$pfb['ip_unlock']          = "{$this->dir}/ip_unlock";
		$pfb['pass_status']        = "{$this->dir}/pfb_pass_status.json";
		foreach (['metrics_enabled', 'metrics_lock', 'metrics_dir_missing', 'metrics_sentinel_missing'] as $key) {
			$pfb[$key] = "{$this->dir}/{$key}";
		}
		$pfb['pfctl']              = "{$this->dir}/bin/pfctl.sh";
		$pfb['enable']             = PfbToggle::On;
		$pfb['blconfig']           = [];
		$pfb['install']            = FALSE;
		$pfb['domain_clear']       = FALSE;
		$pfb['save']               = FALSE;
		unset($pfb);

		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\necho launched >> " . escapeshellarg("{$this->dir}/reload.log") . "\n");
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("{$this->dir}/pfctl.log")
			. "\n[ \"\$1\" = -s ] && cat " . escapeshellarg("{$this->dir}/tables") . " 2>/dev/null\nexit 0\n");
		chmod("{$this->dir}/bin/reload.sh", 0755);
		chmod("{$this->dir}/bin/pfctl.sh", 0755);

		$GLOBALS['config'] = [];
		$GLOBALS['g']['pfblockerng_install'] = FALSE;
		$GLOBALS['pfb_test_file_notices']     = [];
		$GLOBALS['pfb_test_service_calls']    = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		pfb_sync_receive_changed(FALSE);

		$this->seedSyncPrereqs();
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', 'on');
		config_set_path('installedpackages/pfblockerng/config/0/pfb_reuse', '');
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		foreach (['enable_dup' => '', 'enable_agg' => '', 'enable_float' => '', 'enable_log' => '', 'killstates' => '', 'ip_placeholder' => '',
			'inbound_deny_action' => 'block', 'outbound_deny_action' => 'reject', 'pass_order' => 'order_0', 'autorule_suffix' => 'autorule',
			'inbound_interface' => 'wan', 'outbound_interface' => 'lan'] as $key => $value) {
			config_set_path("{$ip}/{$key}", $value);
		}
		foreach (['top1m_count', 'top1m_inclusion', 'pfb_dnsbl_rule', 'tld_wildcard', 'pfb_control'] as $key) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
		}
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock', 'etmatch', 'p24_max_var', 'p24_dmax_var',
			'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		config_set_path('interfaces', ['wan' => ['if' => 'vtnet0', 'descr' => 'WAN', 'enable' => ''], 'lan' => ['if' => 'vtnet1', 'descr' => 'LAN', 'enable' => '']]);
		config_set_path('filter/rule', []);
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb']    = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		if ($this->originalG === NULL) {
			unset($GLOBALS['g']);
		} else {
			$GLOBALS['g'] = $this->originalG;
		}
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_write_config_calls']);
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	/** An IPv4 group whose Custom List holds $address. @return array<string, mixed> */
	private static function group(string $name, string $action, string $address = '192.0.2.1'): array
	{
		return [
			'aliasname' => $name, 'description' => '', 'action' => $action, 'cron' => 'Never', 'aliaslog' => 'enabled',
			'stateremoval' => 'enabled', 'srcint' => '', 'whois_convert' => '', 'autoproto_in' => '', 'agateway_in' => 'default',
			'aaddr_in' => '', 'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '',
			'custom' => base64_encode("{$address}\n"), 'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => '']],
		];
	}

	/**
	 * One update pass of the given IPv4 groups, its reload script present or missing; the number of reloads it launched.
	 *
	 * @param array<string, mixed> ...$groups
	 */
	private function updatePass(bool $reloadPresent, array ...$groups): int
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', $groups);
		$GLOBALS['pfb']['filter_configure_sync'] = $reloadPresent ? "{$this->dir}/bin/reload.sh" : "{$this->dir}/bin/missing.sh";
		@unlink("{$this->dir}/reload.log");
		@unlink("{$this->dir}/pfctl.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();

		sync_package_pfblockerng();

		$log = "{$this->dir}/reload.log";
		if ($reloadPresent && str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'applying Filter Reload')) {
			// the reload double runs detached: await the launch the pass logged, capped at 30 s
			for ($i = 0; $i < 300 && !is_file($log); $i++) {
				usleep(100000);
			}
		}
		return is_file($log) ? count(file($log, FILE_SKIP_EMPTY_LINES)) : 0;
	}
}
