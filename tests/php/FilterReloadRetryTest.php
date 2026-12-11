<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4597 on release/4.0 (scope recorded on #4598): a firewall reload that fails to launch stays owed until a
 * later pass actually launches one.
 *
 * The pass writes the new rules to config.xml before it launches the reload. When the launch fails, the change stays
 * pending, but the next pass compares config.xml's rules, which already match, with the rules it builds, and so skips
 * the reload and settles the change as applied. pf then keeps the old ruleset.
 *
 * Scenario: three real update passes on a temp tree
 *   Given an IPv4 group whose Deny_Inbound rules were applied
 *   When  it changes to Deny_Both and the pass cannot launch the reload
 *   And   the next pass runs with the reload available
 *   Then  that pass launches the reload, and only then settles the pending change.
 *
 * Doubles: the reload script is a temp script that records each launch, and pfctl is /bin/true.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class FilterReloadRetryTest extends TestCase
{
	private const GROUPS = 'installedpackages/pfblockernglistsv4/config';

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
		$pfb['pfctl']              = '/bin/true';
		$pfb['enable']             = PfbToggle::On;
		$pfb['blconfig']           = [];
		$pfb['install']            = FALSE;
		$pfb['domain_clear']       = FALSE;
		$pfb['save']               = FALSE;
		unset($pfb);

		file_put_contents("{$this->dir}/reload.sh", "#!/bin/sh\necho launched >> " . escapeshellarg("{$this->dir}/reload.log") . "\n");
		chmod("{$this->dir}/reload.sh", 0755);

		$GLOBALS['config'] = [];
		$GLOBALS['g']['pfblockerng_install'] = FALSE;
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_file_notices']     = [];
		$GLOBALS['pfb_test_service_calls']    = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		pfb_sync_receive_changed(FALSE);

		$gen = 'installedpackages/pfblockerng/config/0';
		foreach (['enable_cb' => 'on', 'pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'pfb_interval' => '24', 'pfb_reuse' => '',
			'pfb_quiet_hours' => '', 'skipfeed' => '0'] as $key => $value) {
			config_set_path("{$gen}/{$key}", $value);
		}
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		foreach (['suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled', 'asn_token' => '',
			'maxmind_account' => '', 'maxmind_key' => '', 'enable_dup' => '', 'enable_agg' => '', 'enable_float' => '', 'enable_log' => '',
			'killstates' => '', 'ip_placeholder' => '', 'inbound_deny_action' => 'block', 'outbound_deny_action' => 'reject', 'pass_order' => 'order_0',
			'autorule_suffix' => 'autorule', 'inbound_interface' => 'wan', 'outbound_interface' => 'lan'] as $key => $value) {
			config_set_path("{$ip}/{$key}", $value);
		}
		foreach (['pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443'] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';
		foreach (['top1m_enable', 'top1m_count', 'top1m_inclusion', 'pfb_py_reply', 'pfb_regex', 'pfb_regex_list', 'pfb_cname', 'tld_allow', 'pfb_py_nolog',
			'pfb_noaaaa', 'pfb_noaaaa_list', 'pfb_gp', 'pfb_gp_bypass_list', 'pfb_dnsbl_rule', 'tld_wildcard', 'pfb_control'] as $key) {
			config_set_path("{$dnsbl}/{$key}", '');
		}
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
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
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	/** One update pass of the IPv4 group Abuse with $action, its reload script present or missing; the number of reloads it launched. */
	private function pass(string $action, bool $reloadPresent): int
	{
		config_set_path(self::GROUPS, [[
			'aliasname' => 'Abuse', 'description' => '', 'action' => $action, 'cron' => 'Never', 'aliaslog' => 'enabled',
			'stateremoval' => 'enabled', 'srcint' => '', 'whois_convert' => '', 'autoproto_in' => '', 'agateway_in' => 'default',
			'aaddr_in' => '', 'aports_in' => '', 'autoproto_out' => '', 'agateway_out' => 'default', 'aaddr_out' => '', 'aports_out' => '',
			'custom' => base64_encode("192.0.2.1\n"), 'row' => [['format' => 'auto', 'state' => 'Disabled', 'url' => '', 'header' => '']],
		]]);
		$GLOBALS['pfb']['filter_configure_sync'] = $reloadPresent ? "{$this->dir}/reload.sh" : "{$this->dir}/missing.sh";
		@unlink("{$this->dir}/reload.log");
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();

		sync_package_pfblockerng();

		return $this->launches($reloadPresent);
	}

	/** The launches the detached reload double recorded: it runs in the background, so a launched reload is awaited, capped at 30 s. */
	private function launches(bool $reloadPresent): int
	{
		$log = "{$this->dir}/reload.log";
		for ($i = 0; $reloadPresent && $i < 300 && !is_file($log) && str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), 'Firewall rule changes found'); $i++) {
			usleep(100000);
		}
		return is_file($log) ? count(file($log, FILE_SKIP_EMPTY_LINES)) : 0;
	}

	/** @return list<string> the descriptions of the pfB rules in config.xml */
	private static function ruleDescriptions(): array
	{
		return array_values(array_map(static fn(array $rule): string => (string) ($rule['descr'] ?? ''), config_get_path('filter/rule', [])));
	}

	public function testAReloadThatFailedToLaunchIsLaunchedByTheNextPass(): void
	{
		$this->assertSame(1, $this->pass('Deny_Inbound', TRUE), 'given: the first pass applies the inbound rules with a reload; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$inbound = self::ruleDescriptions();

		$this->assertSame(0, $this->pass('Deny_Both', FALSE), 'when: the reload script is missing, nothing is launched');
		$this->assertNotSame($inbound, self::ruleDescriptions(), 'before: config.xml already holds the Deny_Both rules');
		$this->assertTrue(pfb_pending_changes(), 'before: the failed launch keeps the change pending');

		$this->assertSame(1, $this->pass('Deny_Both', TRUE), 'the next pass launches the reload the failed pass owed; log: ' . @file_get_contents($GLOBALS['pfb']['log']));
		$this->assertFalse(pfb_pending_changes(), 'once the reload is launched, the change is settled');
	}

	public function testTheOwedReloadIsLaunchedOnceAndThenNoLongerOwed(): void
	{
		$this->pass('Deny_Inbound', TRUE);
		$this->assertSame(0, $this->pass('Deny_Both', FALSE), 'given: the reload could not be launched');
		$this->assertSame(1, $this->pass('Deny_Both', TRUE), 'given: the next pass launched the owed reload');

		$this->assertSame(0, $this->pass('Deny_Both', TRUE), 'a launched reload is no longer owed, so an unchanged pass launches none');
	}

	public function testAPassWithNoRuleChangeAndNothingOwedLaunchesNoReload(): void
	{
		$this->assertSame(1, $this->pass('Deny_Inbound', TRUE), 'given: the first pass applies the rules with a reload');

		$this->assertSame(0, $this->pass('Deny_Inbound', TRUE), 'an unchanged ruleset with no reload owed needs no reload');
		$this->assertFalse(pfb_pending_changes());
	}
}
