<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4102 — pfb_global() validates the DNSBL VIP on every call (each package page, the
 * dashboard widget, log maintenance) and used to append the same pfblockerng.log row, and for a
 * manual-mode failure a file_notice(), every time. The decision stays in pfb_global(); the row and
 * the notice are once per update pass.
 *
 * Scenario: IPv4 VIP only, resolver listening on IPv6
 *   Given DNSBL answers with the VIP, a valid IPv4 VIP, no IPv6 VIP, auto-create off.
 *   When  pfb_global() runs three times and then one update pass runs.
 *   Then  the log gains the IPv6 warning once, from the pass, and no DNSBL notice is raised.
 *
 * Scenario: manual mode, VIP id that does not resolve
 *   Then  three refreshes force-disable DNSBL without a log row or a notice, and the pass logs
 *         and notices once.
 *
 * Scenario: auto-create, same unresolved VIP
 *   Then  DNSBL stays on, three refreshes are silent, and the pass logs the deferral once.
 *
 * Scenario: a valid IPv4 VIP and the resolver not listening on IPv6
 *   Then  refreshes and the pass add none of these rows.
 */
#[CoversFunction('pfb_global')]
#[CoversFunction('sync_package_pfblockerng')]
final class DnsblVipValidationLogOnceTest extends TestCase
{
	private const IPV6_WARNING = 'DNSBL: the DNS Resolver listens on IPv6 but no IPv6 sinkhole VIP is configured; '
		. "AAAA blocks will not be sinkholed. Enable 'Create VIPs automatically' or add an IPv6 VIP.";

	private const MANUAL_NOTICE = 'DNSBL disabled: invalid IPv4 VIP';

	private const AUTO_DEFERRAL = 'DNSBL auto-VIP: VIP validation deferred to auto-create (invalid IPv4 VIP)';

	private string $root = '';

	private string $log = '';

	private bool $hadPfb = FALSE;

	/** @var array<string, mixed> */
	private array $originalPfb = [];

	private bool $hadConfig = FALSE;

	private mixed $originalConfig = NULL;

	/** @var array<string, mixed> */
	private array $originalGlobals = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		foreach (['pfb_test_file_notices', 'pfb_test_vip_list', 'pfb_test_configured_ipv6', 'pfb_test_specialnet'] as $name) {
			$this->originalGlobals[$name] = $GLOBALS[$name] ?? NULL;
		}

		$this->root = sys_get_temp_dir() . '/pfb_vip_log_once_' . uniqid('', TRUE);
		mkdir($this->root, 0755, TRUE);
		$this->log = $this->root . '/pfblockerng.log';
		file_put_contents($this->log, '');
		$GLOBALS['pfb']['log'] = $this->log;
		$GLOBALS['pfb']['schedule_state_dir'] = $this->root;
		$GLOBALS['pfb']['unbound_py_conf'] = "{$this->root}/pfb_unbound.ini";
		$GLOBALS['pfb']['unbound_py_wh'] = "{$this->root}/pfb_py_whitelist.txt";
		$GLOBALS['pfb']['save'] = TRUE;
		$GLOBALS['pfb']['install'] = FALSE;
		$GLOBALS['pfb']['domain_clear'] = FALSE;

		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_vip_list'] = [];
		unset($GLOBALS['pfb_test_specialnet'], $GLOBALS['pfb_test_configured_ipv6']);
		$this->seed();
	}

	protected function tearDown(): void
	{
		if (function_exists('pfb_schedule_dispatch_release')) {
			pfb_schedule_dispatch_release();
		}
		if (function_exists('pfb_feed_pass_release')) {
			pfb_feed_pass_release();
		}
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
		foreach ($this->originalGlobals as $name => $value) {
			if ($value === NULL) {
				unset($GLOBALS[$name]);
			} else {
				$GLOBALS[$name] = $value;
			}
		}
		$this->removeTree($this->root);
	}

	public function testIpv4OnlyVipIsSilentOnRefreshAndLoggedOncePerUpdatePass(): void
	{
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_valid' => '203.0.113.10'];
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip4', '_vip_test_valid');
		config_set_path('unbound', ['enable' => '', 'active_interface' => 'all']);
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8:1::1'];

		$this->assertSame('', $this->logText(), 'before-state: pfblockerng.log is empty');
		$this->refreshThreeTimes();

		$this->assertSame(0, substr_count($this->logText(), self::IPV6_WARNING),
			'page, widget and log-maintenance refreshes must not append the IPv6 VIP warning; log: ' . $this->logText());
		$this->assertSame([], $this->dnsblNotices(), 'the IPv6 warning is not a GUI notice');
		$this->assertSame(PfbToggle::On, $GLOBALS['pfb']['dnsbl'], 'DNSBL stays on');
		$this->assertFalse($GLOBALS['pfb']['dnsbl_vip_disabled']);
		$this->assertSame(self::IPV6_WARNING, $GLOBALS['pfb']['dnsbl_vip_finding']);

		$this->assertTrue(sync_package_pfblockerng());
		$this->assertSame(1, substr_count($this->logText(), self::IPV6_WARNING),
			'one update pass logs the IPv6 VIP warning once');
		$this->assertSame([], $this->dnsblNotices(), 'the pass still does not raise a DNSBL notice');
	}

	public function testManualInvalidVipIsSilentOnRefreshAndNoticedOncePerUpdatePass(): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip4', '_vip_test_missing');

		$this->assertSame('', $this->logText(), 'before-state: pfblockerng.log is empty');
		$this->assertSame([], $this->dnsblNotices(), 'before-state: no DNSBL notice');
		$this->refreshThreeTimes();

		$this->assertSame(0, substr_count($this->logText(), 'DNSBL disabled:'),
			'refreshes must not append the force-disable row; log: ' . $this->logText());
		$this->assertSame([], $this->dnsblNotices(), 'refreshes must not raise the force-disable notice');
		$this->assertSame(PfbToggle::Off, $GLOBALS['pfb']['dnsbl'], 'an unresolved VIP still force-disables DNSBL');
		$this->assertTrue($GLOBALS['pfb']['dnsbl_vip_disabled']);
		$this->assertSame(self::MANUAL_NOTICE, $GLOBALS['pfb']['dnsbl_vip_finding']);

		$this->assertTrue(sync_package_pfblockerng());
		$this->assertSame(1, substr_count($this->logText(), self::MANUAL_NOTICE),
			'one update pass logs the force-disable once');
		$this->assertCount(1, $this->dnsblNotices(), 'one update pass raises one DNSBL notice');
		$notice = $this->dnsblNotices()[0];
		$this->assertSame('pfBlockerNG DNSBL', $notice['id']);
		$this->assertSame(self::MANUAL_NOTICE, $notice['notice']);
		$this->assertSame('pfBlockerNG', $notice['category']);
		$this->assertSame('/pfblockerng/pfblockerng_dnsbl.php', $notice['url']);
		$this->assertSame(2, $notice['priority']);
	}

	public function testAutoCreateDefersQuietlyOnRefreshAndLogsOncePerUpdatePass(): void
	{
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip4', '_vip_test_missing');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');

		$this->assertSame('', $this->logText(), 'before-state: pfblockerng.log is empty');
		$this->refreshThreeTimes();

		$this->assertSame(0, substr_count($this->logText(), self::AUTO_DEFERRAL),
			'refreshes must not append the auto-create deferral; log: ' . $this->logText());
		$this->assertSame([], $this->dnsblNotices(), 'auto-create does not raise a DNSBL notice');
		$this->assertSame(PfbToggle::On, $GLOBALS['pfb']['dnsbl'], 'auto-create does not force-disable DNSBL');
		$this->assertFalse($GLOBALS['pfb']['dnsbl_vip_disabled']);
		$this->assertSame(self::AUTO_DEFERRAL, $GLOBALS['pfb']['dnsbl_vip_finding']);

		$this->assertTrue(sync_package_pfblockerng());
		$this->assertSame(1, substr_count($this->logText(), self::AUTO_DEFERRAL),
			'one update pass logs the deferral once');
		$this->assertSame([], $this->dnsblNotices(), 'the pass does not raise a DNSBL notice');
	}

	public function testAValidIpv4VipWithNoIpv6ListenerStaysQuiet(): void
	{
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_valid' => '203.0.113.10'];
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsvip4', '_vip_test_valid');

		$this->assertSame('', $this->logText(), 'before-state: pfblockerng.log is empty');
		$this->refreshThreeTimes();
		$this->assertTrue(sync_package_pfblockerng());

		$log = $this->logText();
		$this->assertSame(0, substr_count($log, self::IPV6_WARNING), 'no IPv6 warning when the resolver is not listening on IPv6');
		$this->assertSame(0, substr_count($log, 'DNSBL disabled:'), 'a valid VIP is not a force-disable');
		$this->assertSame(0, substr_count($log, 'VIP validation deferred'), 'auto-create is off and the VIP is valid');
		$this->assertSame([], $this->dnsblNotices());
		$this->assertSame(PfbToggle::On, $GLOBALS['pfb']['dnsbl']);
		$this->assertSame('', $GLOBALS['pfb']['dnsbl_vip_finding'] ?? '');
	}

	private function refreshThreeTimes(): void
	{
		pfb_global();
		pfb_global();
		pfb_global();
	}

	private function logText(): string
	{
		return (string) file_get_contents($this->log);
	}

	/** @return list<array<string, mixed>> */
	private function dnsblNotices(): array
	{
		$notices = $GLOBALS['pfb_test_file_notices'] ?? [];
		return array_values(array_filter(
			$notices,
			static fn (array $notice): bool => ($notice['id'] ?? '') === 'pfBlockerNG DNSBL'
		));
	}

	/** Minimum config pfb_global() reads, plus one VIP-answering group and the keys a short update pass touches. */
	private function seed(): void
	{
		$gen   = 'installedpackages/pfblockerng/config/0';
		$ip    = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = 'installedpackages/pfblockerngdnsblsettings/config/0';

		config_set_path("{$gen}/pfb_min", '0');
		config_set_path("{$gen}/pfb_hour", '0');
		config_set_path("{$gen}/pfb_dailystart", '0');
		config_set_path("{$gen}/skipfeed", '0');
		config_set_path("{$gen}/pfb_interval", '24');
		config_set_path("{$gen}/pfb_reuse", '');
		config_set_path("{$gen}/enable_cb", 'on');

		foreach ([
			'suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
			'asn_token' => '', 'maxmind_account' => '', 'maxmind_key' => '', 'enable_dup' => '', 'enable_agg' => '',
			'enable_float' => '', 'enable_log' => '', 'killstates' => '', 'ip_placeholder' => '',
			'inbound_deny_action' => '', 'outbound_deny_action' => '', 'pass_order' => '', 'autorule_suffix' => '',
		] as $key => $value) {
			config_set_path("{$ip}/{$key}", $value);
		}
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		foreach ([
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '', 'pfb_cname' => '',
			'tld_allow' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '', 'pfb_gp' => '',
			'pfb_gp_bypass_list' => '', 'top1m_count' => '', 'top1m_inclusion' => '', 'pfb_dnsbl_rule' => '',
			'tld_wildcard' => '', 'pfb_control' => '',
		] as $key => $value) {
			config_set_path("{$dnsbl}/{$key}", $value);
		}
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock', 'etmatch', 'p24_max_var', 'p24_dmax_var', 'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);

		$list = $this->root . '/list.txt';
		file_put_contents($list, "example.test\n");
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'T1',
			'action'    => 'unbound',
			'logging'   => 'enabled',
			'row'       => [['url' => 'file://' . $list, 'state' => 'Enabled', 'header' => 'T1_a', 'format' => 'auto']],
		]]);

		$GLOBALS['g']['unbound_chroot_path'] ??= '/var/unbound';
		$GLOBALS['g']['pfblockerng_install'] = FALSE;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', '');
		PfbConfig::write('dnsbl/dnsbl_interface', 'opt-double');
	}

	private function removeTree(string $path): void
	{
		if (is_file($path) || is_link($path)) {
			unlink($path);
			return;
		}
		if (!is_dir($path)) {
			return;
		}
		foreach (scandir($path) ?: [] as $entry) {
			if ($entry === '.' || $entry === '..') {
				continue;
			}
			$this->removeTree($path . '/' . $entry);
		}
		rmdir($path);
	}
}
