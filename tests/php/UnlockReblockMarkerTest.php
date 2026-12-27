<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SyncPrereqSeedTrait.php';

/**
 * An upgrade that cannot carry an old unlock store's rows over leaves a re-block marker beside the new store
 * ("{store}.reblock"). The next Update must block again what was unlocked, as it does for a pending store.
 *
 * The marker is a file of its own: the Alerts page reads the store (pfb_unlock('read')), which removes an empty store,
 * and locking the last unlocked entry removes the store too. Neither may drop the marker before the Update.
 *
 * Doubles: pfctl is a script that lists the tables of "{dir}/tables" and records its calls; the reload script records
 * each launch.
 */
#[CoversFunction('pfb_unlock_pending')]
#[CoversFunction('pfb_unlock')]
#[CoversFunction('pfb_update_unbound')]
#[CoversFunction('sync_package_pfblockerng')]
final class UnlockReblockMarkerTest extends TestCase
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

		$this->dir = sys_get_temp_dir() . '/pfb_unlock_reblock_' . getmypid() . '_' . bin2hex(random_bytes(4));
		mkdir("{$this->dir}/state", 0755, TRUE);
		mkdir("{$this->dir}/bin", 0755, TRUE);	// the doubles are no log, so they stay out of the log folder
		$pfb = &$GLOBALS['pfb'];
		$pfb['ip_unlock']    = "{$this->dir}/ip_unlock";
		$pfb['dnsbl_unlock'] = "{$this->dir}/dnsbl_unlock";
		$pfb['log']          = "{$this->dir}/pfb.log";
		$pfb['errlog']       = "{$this->dir}/error.log";
		unset($pfb);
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
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_write_config_calls'],
			$GLOBALS['pfb_test_process_running'], $GLOBALS['pfb_test_unbound_py_sentinel_published']);
		pfb_sync_receive_changed(FALSE);
		rmdir_recursive($this->dir);
	}

	/** @return array<string,array{string}> */
	public static function types(): array
	{
		return ['IP' => ['ip'], 'DNSBL' => ['dnsbl']];
	}

	#[DataProvider('types')]
	public function testTheAlertsPageLeavesTheReblockMarkerInPlace(string $type): void
	{
		$store = $GLOBALS['pfb']["{$type}_unlock"];
		touch("{$store}.reblock");

		$this->assertSame([], pfb_unlock('read', $type, '', '', ''));
		pfb_unlock('unlock', $type, [], '198.51.100.20', 'pfB_Deny_v4');
		pfb_unlock('lock', $type, pfb_unlock('read', $type, '', '', ''), '198.51.100.20', 'pfB_Deny_v4');
		pfb_unlock('read', $type, '', '', '');

		$this->assertFileDoesNotExist($store, 'given: locking the last entry, then a read, removes the store');
		$this->assertFileExists("{$store}.reblock", 'reading or editing the unlocks dropped the re-block marker');
		$this->assertTrue(pfb_unlock_pending($store), 'the marker alone no longer asks the next Update to block again');
	}

	public function testAnUnlockIsPendingWhileItsStoreOrItsMarkerExists(): void
	{
		$store = $GLOBALS['pfb']['ip_unlock'];
		$this->assertFalse(pfb_unlock_pending($store));
		touch($store);
		$this->assertTrue(pfb_unlock_pending($store));
		unlink($store);
		touch("{$store}.reblock");
		$this->assertTrue(pfb_unlock_pending($store));
	}

	/** The IP update pass: one IPv4 group, its rules already applied, so a pass changes no rule. */
	private function seedIpPass(): void
	{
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
		$pfb['logdir']             = $this->dir;
		$pfb['ip_cache']           = "{$this->dir}/ip_cache";
		$pfb['pass_status']        = "{$this->dir}/pfb_pass_status.json";
		foreach (['metrics_enabled', 'metrics_lock', 'metrics_dir_missing', 'metrics_sentinel_missing'] as $key) {
			$pfb[$key] = "{$this->dir}/{$key}";
		}
		$pfb['pfctl']                 = "{$this->dir}/bin/pfctl.sh";
		$pfb['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		$pfb['enable']                = PfbToggle::On;
		$pfb['blconfig']              = [];
		$pfb['install']               = FALSE;
		$pfb['domain_clear']          = FALSE;
		$pfb['save']                  = FALSE;
		unset($pfb);

		file_put_contents("{$this->dir}/bin/reload.sh", "#!/bin/sh\necho launched >> " . escapeshellarg("{$this->dir}/reload.log") . "\n");
		file_put_contents("{$this->dir}/bin/pfctl.sh", "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("{$this->dir}/pfctl.log")
			. "\n[ \"\$1\" = -s ] && cat " . escapeshellarg("{$this->dir}/tables") . " 2>/dev/null"
			// a live table holds what its alias file holds, so only a forced re-block replaces it
			. "\n[ \"\$4\" = show ] && cat " . escapeshellarg("{$this->dir}/aliastables") . "/\"\$2.txt\" 2>/dev/null\nexit 0\n");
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
		config_set_path('installedpackages/pfblockernglistsv4/config', [[
			'aliasname' => 'Abuse', 'description' => '', 'action' => 'Deny_Inbound', 'cron' => 'Never', 'aliaslog' => 'enabled',
			'stateremoval' => 'enabled', 'srcint' => '', 'whois_convert' => '', 'autoproto_in' => '', 'agateway_in' => 'default',
			'aaddr_in' => '', 'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '',
			'custom' => base64_encode("192.0.2.1\n"), 'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => '']],
		]]);
	}

	/** One update pass; the pfctl calls it made. */
	private function ipPass(): string
	{
		@unlink("{$this->dir}/pfctl.log");
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		return (string) @file_get_contents("{$this->dir}/pfctl.log");
	}

	/** @return array<string,array{string}> */
	public static function pendingForms(): array
	{
		return ['a pending store' => ['store'], 'the re-block marker' => ['marker']];
	}

	// The re-block after an Alerts read: the table is replaced from its alias file although no list changed.
	#[DataProvider('pendingForms')]
	public function testTheNextUpdateBlocksAgainAfterTheAlertsPageWasOpened(string $form): void
	{
		$this->seedIpPass();
		$this->ipPass();
		file_put_contents("{$this->dir}/tables", "pfB_Abuse_v4\n");
		$this->ipPass();
		$this->assertStringNotContainsString('pfB_Abuse_v4 -T replace', $this->ipPass(),
			'given: a pass with nothing changed and nothing unlocked leaves the table alone');

		$store = $GLOBALS['pfb']['ip_unlock'];
		if ($form === 'store') {
			file_put_contents($store, "192.0.2.1,pfB_Abuse_v4\n");
		} else {
			touch("{$store}.reblock");
		}
		pfb_unlock('read', 'ip', '', '', '');

		$this->assertStringContainsString('pfB_Abuse_v4 -T replace', $this->ipPass(), 'the unlocked entry was not blocked again; log: '
			. @file_get_contents($GLOBALS['pfb']['log']));
		$this->assertFalse(pfb_unlock_pending($store), 'the Update that blocked again left the unlock pending');
	}

	// A pass whose rules change reloads the filter, which loads every table from its alias file: the unlock is consumed
	// there, marker included.
	#[DataProvider('pendingForms')]
	public function testAPassThatChangesTheRulesConsumesThePendingUnlock(string $form): void
	{
		$this->seedIpPass();
		$this->ipPass();
		$store = $GLOBALS['pfb']['ip_unlock'];
		if ($form === 'store') {
			file_put_contents($store, "192.0.2.1,pfB_Abuse_v4\n");
		} else {
			touch("{$store}.reblock");
		}
		config_set_path('installedpackages/pfblockernglistsv4/config/0/action', 'Deny_Both');
		@unlink("{$this->dir}/reload.log");

		$this->ipPass();

		// the reload double runs detached: await its launch, capped at 30 s
		for ($i = 0; $i < 300 && !is_file("{$this->dir}/reload.log"); $i++) {
			usleep(100000);
		}
		$this->assertFileExists("{$this->dir}/reload.log", 'given: the rule change reloads the filter; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$this->assertFalse(pfb_unlock_pending($store), 'the filter reload left the unlock pending');
	}

	/** pfb_update_unbound()'s data-swap inputs, as PfbUpdateUnboundCachePolicyTest sets them. */
	private function seedDnsblReload(): void
	{
		mkdir("{$this->dir}/dnsdir");
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], [
			'dnsbldir' => $this->dir,
			'dbdir' => $this->dir,
			'dnsbl_file' => "{$this->dir}/pfb_dnsbl",
			'dnsdir' => "{$this->dir}/dnsdir",
			'dnsbl_cache' => "{$this->dir}/pfb_py_cache.sqlite",
			'unbound_py_count' => "{$this->dir}/pfb_py_count",
			'unbound_py_sources' => "{$this->dir}/pfb_py_sources.json",
			'unbound_py_rawdir' => "{$this->dir}/pfb_py_raw",
			'unbound_py_data' => "{$this->dir}/pfb_py_data",
			'unbound_py_zone' => "{$this->dir}/pfb_py_zone",
			'unbound_py_reject_stats' => "{$this->dir}/pfb_py_reject_stats.json",
			'chroot_cmd' => "{$this->dir}/bin/unbound-control-recorder",
			'dnsbl_python_unmount' => FALSE,
			'dnsbl_cache_flush' => PfbToggle::Off,
			'enable' => PfbToggle::On,
			'dnsbl' => PfbToggle::On,
			'save' => TRUE,
			'dnsbl_tld_wildcard' => FALSE,
			'domain_update' => FALSE,
			'reuse_dnsbl' => '',
			'keep' => PfbToggle::On,
			'install' => FALSE,
		]);
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['config']['unbound'] = ['python' => 'on', 'python_script' => 'pfb_unbound'];
		$GLOBALS['pfb_test_process_running'] = ['unbound' => TRUE];
		file_put_contents("{$this->dir}/bin/unbound-control-recorder", "#!/bin/sh\nexit 0\n");
		chmod("{$this->dir}/bin/unbound-control-recorder", 0755);
		file_put_contents($GLOBALS['pfb']['unbound_py_count'], "1\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_reject_stats'], '[]');
		file_put_contents("{$this->dir}/unbound.conf", "python-script: pfb_unbound.py\n");
		$GLOBALS['pfb_test_unbound_py_sentinel_published'] = static function (string $path, int $generation): void {
			file_put_contents("{$path}.applied", "{$generation}\n");	// the module has loaded it
		};
	}

	// The reload re-locks: the domain an earlier store unlocked leaves the resolver's allow list, and the marker goes.
	#[DataProvider('pendingForms')]
	public function testTheDnsblReloadLocksAgainAfterTheAlertsPageWasOpened(string $form): void
	{
		$this->seedDnsblReload();
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'],
			json_encode(['feeds' => [], 'config' => ['user_unlock' => ['unlocked.example']]]));
		$store = $GLOBALS['pfb']['dnsbl_unlock'];
		if ($form === 'store') {
			file_put_contents($store, "unlocked.example,DNSBL\n");
		} else {
			touch("{$store}.reblock");
		}
		pfb_unlock('read', 'dnsbl', '', '', '');

		pfb_update_unbound('enabled', FALSE, FALSE);

		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$this->assertSame([], $manifest['config']['user_unlock'] ?? NULL, 'the unlocked domain is still allowed');
		$this->assertFalse(pfb_unlock_pending($store), 'the reload that locked again left the unlock pending');
	}

	public function testTheUpdatePassCountsTheMarkerAsAPendingDnsblUnlock(): void
	{
		// The pass decides whether to reload Unbound before pfb_update_unbound() runs; a full DNSBL pass is not run here
		$source = (string) file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$this->assertStringContainsString("\$pfb_dnsbl_unlock_forced = pfb_unlock_pending(\$pfb['dnsbl_unlock']);", $source);
	}
}
