<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * #3977: the uninstall disable pass is Outpost apply code with no Update. pfb_outpost_disable_pass() turns pfBlockerNG off
 * through the apply steps alone (the settings, the DNS teardown, the alias and rule teardown, the hooks through pfb-core): it
 * fetches and parses nothing, so a MaxMind key with the GeoIP files missing starts no download. The boot branch is
 * pfb_outpost_boot(), which runs no pass. sync_package_pfblockerng() is gone.
 */
#[CoversFunction('pfb_outpost_disable_pass')]
#[CoversFunction('pfb_teardown_aggregate_aliases')]
final class OutpostDisablePassTest extends TestCase
{
	private string $dir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;

	protected function setUp(): void
	{
		$this->originalPfb    = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG      = $GLOBALS['g'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_disable_pass_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$pfb = &$GLOBALS['pfb'];
		foreach (['dbdir' => '', 'outpostdir' => '/outpost', 'schedule_state_dir' => '/state', 'denydir' => '/deny', 'matchdir' => '/match', 'permitdir' => '/permit',
			'nativedir' => '/native', 'dnsdir' => '/dnsbl', 'geoipshare' => '/geoip', 'ccdir' => '/geoip/cc', 'aliasdir' => '/aliases'] as $key => $sub) {
			$pfb[$key] = $this->dir . $sub;
			if (!is_dir($pfb[$key])) {
				mkdir($pfb[$key], 0755, TRUE);
			}
		}
		$pfb['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		foreach (['runlog' => 'run.log', 'extraslog' => 'extras.log', 'log' => 'pfb.log', 'errlog' => 'error.log'] as $key => $file) {
			$pfb[$key] = "{$this->dir}/{$file}";
		}
		$pfb['logdir'] = $this->dir;
		$pfb['php'] = "{$this->dir}/php-recorder";
		file_put_contents($pfb['php'], "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> " . escapeshellarg("{$this->dir}/spawns") . "\n");
		chmod($pfb['php'], 0755);
		$pfb['blconfig'] = [];
		$pfb['save'] = $pfb['install'] = TRUE;
		$pfb['hook_lifecycle'] = 'uninstall';
		unset($pfb);
		$GLOBALS['pfb_test_mwexec_bg'] = $GLOBALS['pfb_test_logger_calls'] = $GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['g']['pfblockerng_install'] = FALSE;

		$gen = 'installedpackages/pfblockerng/config/0';
		foreach (['enable_cb' => 'on', 'pfb_keep' => '', 'skipfeed' => '0', 'pfb_quiet_hours' => '', 'pfb_interval' => '24'] as $key => $value) {
			config_set_path("{$gen}/{$key}", $value);
		}
		foreach (['suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled', 'asn_token' => '',
			'maxmind_account' => '123456', 'maxmind_key' => 'aMaxmindKey123', 'enable_dup' => '', 'enable_agg' => '', 'enable_float' => '',
			'enable_log' => '', 'killstates' => '', 'ip_placeholder' => '', 'inbound_deny_action' => '', 'outbound_deny_action' => '',
			'pass_order' => '', 'autorule_suffix' => ''] as $key => $value) {
			config_set_path("installedpackages/pfblockerngipsettings/config/0/{$key}", $value);
		}
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock', 'etmatch', 'p24_max_var',
			'p24_dmax_var', 'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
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
		unset($GLOBALS['pfb_test_mwexec_bg'], $GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_file_notices']);
		pfb_feed_pass_release();
		pfb_schedule_dispatch_release();
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testTheDisablePassFetchesNothingAndTurnsPfblockerngOff(): void
	{
		$this->assertFileDoesNotExist("{$this->dir}/geoip/GeoLite2-Country.mmdb", 'before-state: a MaxMind key and no GeoIP files');

		$this->assertTrue(pfb_outpost_disable_pass());

		$this->assertFileDoesNotExist("{$this->dir}/spawns", 'no pfblockerng.php re-entry (the MaxMind download) ran');
		$this->assertSame(PfbToggle::Off, $GLOBALS['pfb']['enable']);
		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringNotContainsString('MaxMind Database downloading', $log);
		$this->assertSame(2, substr_count($log, '[ hooks ] no pfb-core'), "the pre and post hooks go to pfb-core alone:\n{$log}");
	}

	/** issue #5290: the uninstall loads no list, so it leaves an empty Firewall Maximum Table Entries as it is. */
	public function testTheDisablePassLeavesTheTableEntriesLimit(): void
	{
		$this->assertTrue(pfb_outpost_disable_pass());

		$this->assertNull(config_get_path('system/maximumtableentries'));
	}

	/**
	 * issue #4450: root writes nothing in Core's database folder, so the disable pass leaves Core's lists, even with keep off: the
	 * keep-off uninstall that runs it removes the database folder whole afterwards.
	 */
	public function testTheDisablePassLeavesCoresLists(): void
	{
		$pfb = $GLOBALS['pfb'];
		file_put_contents("{$pfb['denydir']}/list.txt", "192.0.2.1\n");
		file_put_contents("{$pfb['dnsdir']}/list.txt", "example.com\n");
		$calls = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method) use (&$calls): array {
			$calls[] = $method;
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};

		try {
			$this->assertTrue(pfb_outpost_disable_pass());
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}

		$this->assertFileExists("{$pfb['denydir']}/list.txt");
		$this->assertFileExists("{$pfb['dnsdir']}/list.txt");
		$this->assertNotContains('ClearFeedData', $calls);
	}

	/**
	 * ADR-11: the disable pass tears down every aggregate ("Uber") alias a box built, even a selected one, and builds none: its
	 * file and the scratch beside it go, and its pf table is killed. A type never built is left alone, and 4.0's retired .lst in Core's
	 * folder is left for Core (issue #4450).
	 */
	public function testTheDisablePassTearsDownTheAggregateAliasesAndBuildsNone(): void
	{
		$pfb = &$GLOBALS['pfb'];
		config_set_path('installedpackages/pfblockerng/config/0/pfb_agg_types', 'Deny,Permit');
		$pfb['pfctl'] = "{$this->dir}/pfctl-recorder";
		file_put_contents($pfb['pfctl'], "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> " . escapeshellarg("{$this->dir}/pfctl-calls") . "\n");
		chmod($pfb['pfctl'], 0755);
		$built = "{$pfb['aliasdir']}/pfB_Deny_Aggregated_v4.txt";
		$lst = "{$pfb['dbdir']}/pfB_Permit_Aggregated_v6.lst";
		foreach ([$built, "{$built}.members", "{$built}.tmp", $lst] as $file) {
			file_put_contents($file, "192.0.2.0/24\n");
		}
		unset($pfb);

		$this->assertTrue(pfb_outpost_disable_pass());

		$this->assertFileExists($lst, "root leaves 4.0's retired .lst in Core's folder (issue #4450)");
		$this->assertSame([], glob("{$GLOBALS['pfb']['aliasdir']}/pfB_*_Aggregated_*"), 'the built aggregate and its scratch go, and none is built');
		$calls = (string) @file_get_contents("{$this->dir}/pfctl-calls");
		$this->assertSame(1, substr_count($calls, '-T kill'), "only the built aggregate's table is killed:\n{$calls}");
		$this->assertStringContainsString('-t pfB_Deny_Aggregated_v4 -T kill', $calls);
		preg_match_all('/pfB_\w+_Aggregated_v[46]/', $calls, $named);
		$this->assertSame(['pfB_Deny_Aggregated_v4'], array_values(array_unique($named[0])), "a type never built is left alone:\n{$calls}");
	}

	public function testTheUninstallAndTheBootBranchCallTheOutpostCodeAlone(): void
	{
		$inc = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng.inc');
		$start = strpos($inc, 'function pfblockerng_php_pre_deinstall_command');
		$this->assertNotFalse($start);
		$this->assertStringContainsString('pfb_outpost_disable_pass();', substr($inc, $start, 20000));
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertMatchesRegularExpression('~if \(!\$pfb_install && !\$pfb_lists_moved && pfb_resync_at_boot\(\)\) \{[^}]*pfb_outpost_boot\(\);~s', $xml);
	}
}
