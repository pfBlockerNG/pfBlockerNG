<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

define('PFB_VIP_APPLY_PFB_BASELINE', $GLOBALS['pfb']);

/**
 * issue #3539 — the real apply pass (sync_package_pfblockerng()) runs the web server / NAT / auto-VIP
 * lifecycle in the order that keeps the live DNSBL generation served:
 *
 *   - while demand has just ended and the web server still serves, the VIP, NAT and web server are NOT
 *     touched before the resolver reload; they are torn down after it, and only once pfb_dnsbl_converged();
 *   - empty web server ports abort the DNSBL pass only while a block answers with the VIP;
 *   - the port alias and the DNSBL floating rules exist only while a block answers with the VIP;
 *   - the boot / install resync serves (or tears down) through pfb_create_dnsbl() only for an enabled
 *     package with DNSBL on and the resolver on.
 *
 * The pass runs for real on a temp tree. Doubles: pfSense services (recorded), the resolver process (a
 * flag), the resolver start (suppressed by the bootstrap). The pass log is the clock: the line
 * "DNSBL update [ feed lines" is written once the resolver reload has finished.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_create_dnsbl')]
#[CoversFunction('pfb_manage_dnsbl_vip')]
#[CoversFunction('pfb_sync_receive_suppressed')]
final class DnsblVipApplyLifecycleTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const RELOAD_DONE = 'DNSBL update [ feed lines';
	private const VIP_WRITE = 'pfBlockerNG: saving DNSBL auto-VIP changes';
	private const NAT_WRITE = 'pfBlockerNG: saving DNSBL changes';
	private const PORTS_ABORT = 'DNSBL Ports are not defined. Exiting';
	private const DNSBL_PROCESSING = 'Loading DNSBL SafeSearch...';
	private const USER_NAT = ['descr' => 'user rule', 'interface' => 'wan', 'target' => '10.0.0.9'];

	private string $dir;
	/** @var array<string,array{bool,mixed}> */
	private array $savedGlobals = [];
	/** @var list<array{string,string,bool}> [function, service, resolver reload already finished] */
	private array $serviceEvents = [];
	/** @var list<array{string,bool}> [write_config description, resolver reload already finished] */
	private array $configWrites = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'g', 'pfb_test_sysctl'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_vip_apply_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir("{$this->dir}/deny", 0755, TRUE);
		$this->serviceEvents = [];
		$this->configWrites  = [];

		$GLOBALS['pfb_test_service_calls']    = [];
		$GLOBALS['pfb_test_file_notices']     = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_service_hook']       = function (string $function, string $service): void {
			$this->serviceEvents[] = [$function, $service, $this->reloadFinished()];
		};
		$GLOBALS['pfb_test_write_config_hook']  = function (string $description): void {
			$this->configWrites[] = [$description, $this->reloadFinished()];
		};
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		unset(
			$GLOBALS['pfb_test_service_calls'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_write_config_calls'],
			$GLOBALS['pfb_test_cert_create'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_service_hook'], $GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_process_running'],
			$GLOBALS['pfb_test_xmlrpc_connection'], $GLOBALS['pfb_test_xmlrpc_connections'], $GLOBALS['pfb_test_xmlrpc_calls']
		);
		rmdir_recursive($this->dir);
		pfb_sync_receive_changed(FALSE);
	}

	private function reloadFinished(): bool
	{
		return str_contains((string) @file_get_contents($GLOBALS['pfb']['log']), self::RELOAD_DONE);
	}

	private function passLog(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	/**
	 * @param array{save?:bool,demand?:bool,rowState?:string,ports?:bool,enable?:bool,dnsbl?:bool,unbound?:bool,install?:bool,served?:bool,up?:bool} $o
	 *   save    GUI/resync save pass (no feed processing) vs a full update pass
	 *   demand  a group answers with the VIP (logging 'enabled'), else Null Blocking ('disabled_log')
	 *   rowState state of the group's one feed row ('Disabled' = the group has no blocking row)
	 *   served  the web server serves: marked VIP, DNSBL NAT, conf and certificate exist
	 *   up      the resolver process is running (so a finished reload is converged)
	 */
	private function arrange(array $o = []): void
	{
		$o += ['save' => TRUE, 'demand' => FALSE, 'rowState' => 'Enabled', 'ports' => TRUE, 'enable' => TRUE, 'dnsbl' => TRUE,
			'unbound' => TRUE, 'install' => FALSE, 'served' => FALSE, 'up' => TRUE];
		$dir = $this->dir;

		$GLOBALS['pfb'] = array_merge(PFB_VIP_APPLY_PFB_BASELINE, [
			'dbdir' => $dir, 'schedule_state_dir' => $dir, 'log' => "{$dir}/pfblockerng.log", 'errlog' => "{$dir}/error.log",
			'runlog' => "{$dir}/run.log", 'denydir' => "{$dir}/deny", 'dnsbldir' => $dir, 'dnsbl_conf' => "{$dir}/lighty.conf",
			'dnsbl_cert' => "{$dir}/cert.pem", 'chroot_cmd' => '/bin/echo', 'php' => PHP_BINARY, 'dnsbl_python_unmount' => FALSE,
			'install' => FALSE, 'domain_clear' => FALSE, 'save' => $o['save'], 'unbound_py_vip' => "{$dir}/pfb_py_vip",
			'dnsbl_info' => "{$dir}/info.sqlite", 'dnsbl_resolver' => "{$dir}/resolver.sqlite",
			'dnsbl_file' => "{$dir}/pfb_dnsbl", 'pending_marker' => "{$dir}/pending",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['g']['varrun_path']          = $dir;
		$GLOBALS['g']['unbound_chroot_path']  = '/var/unbound';
		$GLOBALS['g']['pfblockerng_install']  = $o['install'];

		$gen   = 'installedpackages/pfblockerng/config/0';
		$ip    = 'installedpackages/pfblockerngipsettings/config/0';
		$dnsbl = self::DNSBL;
		foreach (['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0', 'pfb_interval' => '24',
			'pfb_reuse' => '', 'enable_cb' => $o['enable'] ? 'on' : ''] as $key => $value) {
			config_set_path("{$gen}/{$key}", $value);
		}
		foreach (['suppression' => '', 'database_cc' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled', 'asn_token' => '',
			'maxmind_account' => '', 'maxmind_key' => '', 'enable_dup' => '', 'enable_agg' => '', 'enable_float' => '', 'enable_log' => '',
			'killstates' => '', 'ip_placeholder' => '', 'inbound_deny_action' => '', 'outbound_deny_action' => '', 'pass_order' => '',
			'autorule_suffix' => ''] as $key => $value) {
			config_set_path("{$ip}/{$key}", $value);
		}
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_enable', 'Disable');
		foreach (['enable_dedup', 'enable_pdup', 'enable_rep', 'et_update', 'ccwhite', 'ccblack', 'etblock', 'etmatch', 'p24_max_var',
			'p24_dmax_var', 'p24_pmax_var', 'ccexclude'] as $key) {
			config_set_path("installedpackages/pfblockerngreputation/config/0/{$key}", '');
		}
		foreach (['pfb_dnsvip4' => '_vipauto4', 'pfb_dnsvip6' => '', 'pfb_dnsport' => $o['ports'] ? '8081' : '',
			'pfb_dnsport_ssl' => $o['ports'] ? '8443' : '', 'top1m_enable' => '', 'top1m_count' => '', 'top1m_inclusion' => '',
			'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '', 'pfb_cname' => '', 'tld_allow' => '',
			'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '', 'pfb_gp' => '', 'pfb_gp_bypass_list' => '',
			'pfb_dnsbl_rule' => 'on', 'tld_wildcard' => '', 'pfb_control' => '', 'whitelist' => '', 'dnsbl_allow_int' => 'lan'] as $key => $value) {
			config_set_path("{$dnsbl}/{$key}", $value);
		}
		PfbConfig::write('dnsbl/pfb_dnsbl', $o['dnsbl'] ? 'on' : '');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		PfbConfig::write('dnsbl/dnsbl_interface', 'opt1');
		if ($o['unbound']) {
			$GLOBALS['config']['unbound'] = ['enable' => ''];
		}
		config_set_path('installedpackages/pfblockernglistsv4/config', []);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);

		// A refused connection, never a download, if a regression ever lets a full pass reach the feed.
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'T1', 'action' => 'unbound', 'order' => 'default', 'logging' => $o['demand'] ? 'enabled' : 'disabled_log',
			'row' => [['url' => 'http://127.0.0.1:9/list.txt', 'state' => $o['rowState'], 'header' => 'T1_a', 'format' => 'auto']],
		]]);
		config_set_path('virtualip/vip', [[
			'mode' => 'ipalias', 'interface' => 'opt1', 'type' => 'single', 'subnet' => '172.16.53.1', 'subnet_bits' => '32',
			'descr' => PFB_AUTO_VIP_DESCR_V4, 'uniqid' => 'auto4',
		]]);
		config_set_path('nat/rule', $o['served'] ? [self::USER_NAT, self::dnsblNatRow()] : [self::USER_NAT]);
		if ($o['served']) {
			file_put_contents($GLOBALS['pfb']['dnsbl_conf'], "serving\n");
			touch($GLOBALS['pfb']['dnsbl_cert']);
		}

		// The module is wired into the resolver; whether the resolver is up decides if a finished reload converged.
		file_put_contents("{$dir}/unbound.conf", "python-script: pfb_unbound.py\n");
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess($o['up']);
	}

	/** The resolver process double: never running, or running except while pfb_stop_start_unbound() restarts it (so a finished reload is converged). */
	private static function resolverProcess(bool $up): mixed
	{
		return $up
			? static function (): bool {
				foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
					if (($frame['function'] ?? '') === 'pfb_stop_start_unbound') {
						return FALSE;
					}
				}
				return TRUE;
			}
			: FALSE;
	}

	/** @return array<string,mixed> */
	private static function dnsblNatRow(): array
	{
		return [
			'source' => ['any' => ''], 'destination' => ['address' => '172.16.53.1', 'port' => '80'], 'protocol' => 'tcp',
			'target' => '127.0.0.1', 'local-port' => '8081', 'interface' => 'opt1', 'descr' => PFB_MANAGED_NAT_DESCR,
			'associated-rule-id' => 'pass', 'natreflection' => 'purenat',
		];
	}

	private function runPass(): bool
	{
		// The restart branch link()s the real lighttpd binary, which the sandbox lacks.
		set_error_handler(static fn (int $no, string $message): bool => str_starts_with($message, 'link('));
		try {
			return sync_package_pfblockerng();
		} finally {
			restore_error_handler();
		}
	}

	/** @return list<array<string,mixed>> */
	private function dnsblNat(): array
	{
		return array_values(array_filter(config_get_path('nat/rule', []), static fn (array $row): bool => ($row['descr'] ?? '') === PFB_MANAGED_NAT_DESCR));
	}

	/** @return list<array{string,string,bool}> */
	private function events(string $function, string $service = 'pfb_dnsbl'): array
	{
		return array_values(array_filter($this->serviceEvents, static fn (array $e): bool => $e[0] === $function && $e[1] === $service));
	}

	/** @return list<array{string,bool}> */
	private function lifecycleWrites(): array
	{
		return array_values(array_filter($this->configWrites, static fn (array $w): bool => in_array($w[0], [self::VIP_WRITE, self::NAT_WRITE], TRUE)));
	}

	private function assertServedStateIntact(): void
	{
		$this->assertSame([PFB_AUTO_VIP_DESCR_V4], array_column(config_get_path('virtualip/vip', []), 'descr'), 'the auto-VIP is still in config');
		$this->assertSame('_vipauto4', config_get_path(self::DNSBL . '/pfb_dnsvip4'), 'the stored VIP id still names it');
		$this->assertNotSame([], $this->dnsblNat(), 'the DNSBL NAT is still in config');
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_cert']);
	}

	/**
	 * A full update pass, served web server, no group left (so no block answers with the VIP). The pass publishes the empty
	 * manifest, or fails to when $publish is FALSE (the raw generation directory cannot be staged).
	 */
	private function arrangeFullPass(bool $up, bool $publish): void
	{
		$this->arrange(['save' => FALSE, 'served' => TRUE, 'demand' => FALSE, 'up' => $up]);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$this->publishTo($publish);
	}

	/** Point the manifest publication at the temp tree, or (when $publish is FALSE) at a raw directory that cannot be staged. */
	private function publishTo(bool $publish): void
	{
		$dir = $this->dir;
		$GLOBALS['pfb']['unbound_py_sources']      = "{$dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['unbound_py_rawdir']       = $publish ? "{$dir}/pfb_py_raw" : "{$dir}/missing/pfb_py_raw";
		$GLOBALS['pfb']['unbound_py_top1m']        = "{$dir}/pfb_py_top1m.txt";
		$GLOBALS['pfb']['unbound_py_count']        = "{$dir}/pfb_py_count";
		$GLOBALS['pfb']['unbound_py_regex_count']  = "{$dir}/pfb_py_regex_count";
		$GLOBALS['pfb']['unbound_py_reject_stats'] = "{$dir}/pfb_py_reject_stats.json";
	}

	private function modelMountedModule(): void
	{
		$GLOBALS['pfb']['unbound_py_wh'] = "{$this->dir}/whitelist.txt";
		$GLOBALS['pfb']['unbound_py_conf'] = "{$this->dir}/module.ini";
		$grep = "{$this->dir}/mounted-grep";
		$real_grep = escapeshellarg($GLOBALS['pfb']['grep']);
		$mounts = escapeshellarg("{$this->dir}/usr/local/bin") . '|' . escapeshellarg("{$this->dir}/usr/local/lib") . '|' . escapeshellarg("{$this->dir}/lib");
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in\n{$mounts}) printf '%s\\n' \"\$1\" ;;\n*) exec {$real_grep} \"\$@\" ;;\nesac\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
	}

	private function accountingDatabase(): SQLite3
	{
		foreach (['dnsdir', 'dnsorigdir', 'aliasdir', 'origdir', 'snapdir'] as $path) {
			$GLOBALS['pfb'][$path] = "{$this->dir}/{$path}";
			mkdir($GLOBALS['pfb'][$path]);
		}
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/info.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/resolver.sqlite";
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl(groupname TEXT,timestamp TEXT,entries INTEGER,counter INTEGER)');
		$db->exec("INSERT INTO dnsbl VALUES ('DNSBL_Kept','old',3,12),('DNSBL_Deleted','old',2,8)");
		$db->exec('CREATE TABLE dnsbl_group_epochs(owner TEXT,origin TEXT,epoch TEXT,PRIMARY KEY(owner,origin))');
		$db->exec("INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_Kept','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('DNSBL_Deleted','custom','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')");
		$db->exec('CREATE TABLE dns_metric_totals(owner TEXT,origin TEXT,groupname TEXT,count INTEGER,PRIMARY KEY(owner,origin,groupname))');
		$db->exec("INSERT INTO dns_metric_totals VALUES ('DNSBL_Kept','custom','DNSBL_Kept',3),('DNSBL_Deleted','custom','DNSBL_Deleted',2)");
		$db->exec('CREATE TABLE dns_metric_blocks(owner TEXT,origin TEXT,groupname TEXT,qtype TEXT,transport TEXT,count INTEGER)');
		$db->exec("INSERT INTO dns_metric_blocks VALUES ('DNSBL_Kept','custom','DNSBL_Kept','A','UDP',3),('DNSBL_Deleted','custom','DNSBL_Deleted','A','UDP',2)");
		return $db;
	}

	private function arrangeAccountingFailure(bool $served): SQLite3
	{
		$this->arrange(['save' => FALSE, 'served' => $served, 'demand' => FALSE, 'up' => TRUE]);
		$this->publishTo(TRUE);
		$this->modelMountedModule();
		$GLOBALS['pfb']['filter_configure_sync'] = '/bin/true';
		$db = $this->accountingDatabase();
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		file_put_contents("{$this->dir}/pfb_py_reload", "7\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "7\n");
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		$this->assertTrue(pfb_dnsbl_converged(), 'the prior live generation starts converged');
		$this->assertTrue($db->exec("CREATE TRIGGER refuse BEFORE DELETE ON dnsbl_group_epochs BEGIN SELECT RAISE(ABORT,'real reconciliation refusal'); END"));
		return $db;
	}

	private function arrangeUnrecordedAccountingFailure(): SQLite3
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/missing/pfb_dnsbl";	// its folder is not there: the marker cannot be written
		$this->assertFalse($this->runPass());
		$this->assertServedStateIntact();
		$this->assertSame('1', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertTrue($db->exec('DROP TRIGGER refuse'));
		return $db;
	}

	/** A full pass with one group whose list is disabled, SafeSearch on with one address row and one refused name. */
	private function arrangeSafeSearch(): void
	{
		$this->arrange(['save' => FALSE, 'served' => TRUE, 'rowState' => 'Disabled']);
		$this->publishTo(TRUE);
		$this->modelMountedModule();
		$GLOBALS['pfb']['filter_configure_sync'] = '/bin/true';
		$GLOBALS['pfb']['unbound_py_ss'] = "{$this->dir}/pfb_py_ss.txt";
		$GLOBALS['pfb']['dnsbl_safesearch'] = "{$this->dir}/safesearch.conf";
		file_put_contents($GLOBALS['pfb']['dnsbl_safesearch'],
			"local-data: \"www.example.com A 192.0.2.1\"\nlocal-data: \"www.example.com AAAA 2001:db8::1\"\nlocal-zone: \"example.net\" always_nxdomain\n");
		$this->accountingDatabase()->close();
		file_put_contents("{$this->dir}/pfb_py_reload", "7\n");
		file_put_contents("{$this->dir}/pfb_py_reload.applied", "7\n");
		PfbConfig::write('ss/safesearch_enable', 'Enable');
	}

	/** @return array<string,array{int,int,int}> what a write changes, for the files a pass keeps for the module */
	private function dataFiles(): array
	{
		clearstatcache();
		$files = [];
		foreach (['pfb_py_ss.txt', 'whitelist.txt', 'module.ini', 'pfb_py_vip', 'pfb_py_reload'] as $name) {
			$stat = stat("{$this->dir}/{$name}");
			$files[$name] = [$stat['ino'], $stat['mtime'], $stat['ctime']];
		}
		return $files;
	}

	private const SAFESEARCH_ROWS = "example.com,192.0.2.1,2001:db8::1\nwww.example.com,192.0.2.1,2001:db8::1\nexample.net,nxdomain,nxdomain\n";

	/** What one more pass did to the Resolver: "restarted", "reloaded" (it goes on with the new lists) or "left alone". */
	private function nextPass(): string
	{
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		if (!$this->reloadFinished()) {
			return 'left alone';
		}
		return str_contains($this->passLog(), 'Reloading Unbound Resolver') ? 'reloaded' : 'restarted';
	}

	public function testTheSafeSearchListIsWrittenAsANewFile(): void
	{
		$this->arrangeSafeSearch();
		$other = "{$this->dir}/other";
		file_put_contents($other, "old\n");
		link($other, $GLOBALS['pfb']['unbound_py_ss']);
		// The work file of an earlier version, left by a pass that was stopped, is no part of the list.
		file_put_contents("{$this->dir}/pfb_py_ss.raw", "example.org,nxdomain,nxdomain\n");

		$this->assertTrue($this->runPass());

		$this->assertSame(self::SAFESEARCH_ROWS, file_get_contents($GLOBALS['pfb']['unbound_py_ss']));
		$this->assertSame("old\n", file_get_contents($other), 'the list is a new file');
		$this->assertTrue(pfb_own_file($GLOBALS['pfb']['unbound_py_ss']));
	}

	/** SafeSearch on and off: each change restarts the Resolver once, and a pass without a change writes nothing. */
	public function testASafeSearchChangeRestartsTheResolverOnce(): void
	{
		$this->arrangeSafeSearch();
		PfbConfig::write('ss/safesearch_enable', 'Disable');
		$this->runPass();
		$this->runPass();
		$this->assertSame('left alone', $this->nextPass(), 'before: nothing changes');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_ss']);

		PfbConfig::write('ss/safesearch_enable', 'Enable');
		$this->assertSame('restarted', $this->nextPass());
		$this->assertSame(self::SAFESEARCH_ROWS, file_get_contents($GLOBALS['pfb']['unbound_py_ss']));
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$before = $this->dataFiles();
		$this->assertSame('left alone', $this->nextPass());
		$this->assertSame($before, $this->dataFiles(), 'a pass without a change writes nothing');

		PfbConfig::write('ss/safesearch_enable', 'Disable');
		$this->assertSame('restarted', $this->nextPass());
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_ss']);
		$this->assertSame('left alone', $this->nextPass());
	}

	/** The request for a reload is a file of its own, also when a link has that name. */
	public function testTheReloadMarkerIsAFileOfItsOwn(): void
	{
		$this->arrangeSafeSearch();
		symlink("{$this->dir}/absent", "{$GLOBALS['pfb']['dnsbl_file']}.reload");

		$this->assertTrue($this->runPass());

		$this->assertFileDoesNotExist("{$this->dir}/absent");
		$this->assertTrue($this->reloadFinished());
	}

	/** The record of what the published lists answer with is a new file too. */
	public function testTheVipRecordIsWrittenAsANewFile(): void
	{
		$this->arrangeFullPass(TRUE, TRUE);
		$other = "{$this->dir}/other";
		file_put_contents($other, '1');
		link($other, $GLOBALS['pfb']['unbound_py_vip']);

		$this->runPass();

		$this->assertSame('0', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertSame('1', file_get_contents($other));
		$this->assertSame(0640, fileperms($GLOBALS['pfb']['unbound_py_vip']) & 07777);
	}

	/** Every data file of the module is in use: a Custom List, a whitelisted name and SafeSearch. */
	private function arrangeEveryDataFile(): void
	{
		$this->arrangeSafeSearch();
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'T1', 'action' => 'unbound', 'order' => 'default', 'logging' => 'disabled_log', 'custom' => base64_encode("blocked.example\n"),
		]]);
		config_set_path(self::DNSBL . '/whitelist', base64_encode('allowed.example.org'));
		foreach (range(1, 3) as $pass) {
			$this->runPass();
		}
		$this->assertSame('left alone', $this->nextPass(), 'before: nothing changes');
		$this->assertFalse(pfb_pending_changes());
		foreach (self::DATA_FILES as $key) {
			$this->assertTrue(pfb_own_file($GLOBALS['pfb'][$key]), "before: {$key}");
		}
	}

	private const DATA_FILES = ['unbound_py_conf', 'unbound_py_wh', 'unbound_py_ss', 'unbound_py_sources'];

	/** @return array<string,string> */
	private function dataContents(): array
	{
		$contents = [];
		foreach (self::DATA_FILES as $key) {
			$contents[$key] = preg_replace('/File created: [^\]]*/', '', (string) file_get_contents($GLOBALS['pfb'][$key]));
		}
		return $contents;
	}

	/** Another program writes to each pipe that is still there after a while, so that a reader goes on and the test can tell. */
	private function releasePipes(string $pipe): mixed
	{
		$script = 'while sleep 5; do if [ -p "$1" ]; then echo waited > "$2"; echo waited > "$1"; fi; done';
		$process = proc_open(['/bin/sh', '-c', $script, 'sh', $pipe, "{$this->dir}/waited"], [], $pipes);
		$this->assertIsResource($process);
		return $process;
	}

	/** @return array<string,array{string,string}> */
	public static function otherKindsOfDataFiles(): array
	{
		$cases = [];
		foreach (['the settings' => 'unbound_py_conf', 'the Whitelist' => 'unbound_py_wh', 'the SafeSearch list' => 'unbound_py_ss',
		    'the manifest' => 'unbound_py_sources'] as $file => $key) {
			foreach (['a second name', 'a folder', 'a pipe', 'a link'] as $kind) {
				$cases["{$file}: {$kind}"] = [$key, $kind];
			}
		}
		return $cases;
	}

	/** One Update without a change in the lists puts the file back: this process's, with one name and the same content. */
	#[DataProvider('otherKindsOfDataFiles')]
	public function testOnePassPutsADataFileBack(string $key, string $kind): void
	{
		$this->arrangeEveryDataFile();
		$before = $this->dataContents();
		$path = $GLOBALS['pfb'][$key];
		$process = NULL;
		if ($kind === 'a second name') {
			link($path, "{$this->dir}/second");
		} else {
			unlink($path);
			match ($kind) {
				'a folder' => mkdir("{$path}/in", 0755, TRUE),
				'a pipe'   => posix_mkfifo($path, 0600),
				'a link'   => symlink("{$this->dir}/absent", $path),
			};
		}
		if ($kind === 'a pipe') {
			$process = $this->releasePipes($path);
		}

		try {
			$ok = $this->runPass();
		} finally {
			if ($process !== NULL) {
				proc_terminate($process);
				proc_close($process);
			}
		}

		$this->assertFileDoesNotExist("{$this->dir}/waited", 'the pass does not wait for a pipe');
		$this->assertTrue($ok);
		foreach (self::DATA_FILES as $file) {
			$this->assertTrue(pfb_own_file($GLOBALS['pfb'][$file]), $file);
		}
		$this->assertSame($before, $this->dataContents());
		$this->assertFileDoesNotExist("{$this->dir}/absent");
		$this->assertFalse(pfb_pending_changes());
	}

	private function scheduledRunWithNothingDue(bool $told = FALSE, string $scheduled = 'on'): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/cron', 'EveryDay');
		foreach (['pfb_scheduled_feed_updates' => $scheduled, 'pfb_schedule_weekday' => '1', 'pfb_schedule_hour' => '1', 'pfb_schedule_minute' => '0'] as $key => $value) {
			config_set_path("installedpackages/pfblockerng/config/0/{$key}", $value);
		}
		$GLOBALS['pfb_test_logger_calls'] = [];
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($told ? pfblockerng_sync_cron(module_file_gone: TRUE) : pfblockerng_sync_cron(), $this->passLog() . json_encode($GLOBALS['pfb_test_logger_calls']));
	}

	/** Nothing is due, and the scheduled check has found a file of the module gone: a whole Update runs, not only a save. */
	public function testAScheduledCheckWritesAMissingFileAgain(): void
	{
		$this->arrangeEveryDataFile();
		$before = $this->dataContents();
		unlink($GLOBALS['pfb']['unbound_py_sources']);

		$this->scheduledRunWithNothingDue(told: TRUE);

		$this->assertTrue(pfb_own_file($GLOBALS['pfb']['unbound_py_sources']), $this->passLog());
		$this->assertSame($before, $this->dataContents());
	}

	/** @return array<string,array{string}> */
	public static function scheduledUpdates(): array
	{
		return ['scheduled updates are on' => ['on'], 'scheduled updates are off' => ['']];
	}

	/** Only the scheduled check decides about a missing file. A run that something else starts ends as it did. */
	#[DataProvider('scheduledUpdates')]
	public function testARunThatSomethingElseStartsOnlySaves(string $scheduled): void
	{
		$this->arrangeEveryDataFile();
		unlink($GLOBALS['pfb']['unbound_py_sources']);

		$this->scheduledRunWithNothingDue(scheduled: $scheduled);

		$this->assertStringContainsString('No Updates required', $this->passLog());
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources']);
	}

	/** @return array<string,array{string,string}> the package's number, the module's */
	public static function tooHighNumbers(): array
	{
		return [
			'both'          => ['5000000000000', '5000000000000'],
			"the package's" => ['5000000000000', '1'],
			"the module's"  => ['7', '5000000000000'],
		];
	}

	/** A box that restarts the Resolver instead of swapping: the module takes the number from the file at its start. */
	#[DataProvider('tooHighNumbers')]
	public function testAPassStartsTheCountAgainWhenANumberIsTooHigh(string $package, string $module): void
	{
		$this->arrangeEveryDataFile();
		$marker = "{$this->dir}/pfb_py_reload";
		file_put_contents($marker, "{$package}\n");
		file_put_contents("{$marker}.applied", "{$module}\n");

		$this->assertSame('restarted', $this->nextPass());

		$this->assertSame("1\n", file_get_contents($marker));
		$this->assertFileDoesNotExist("{$marker}.applied");
		$this->assertFalse(pfb_dnsbl_converged(), 'nothing counts as loaded before the module has written its number');
		file_put_contents("{$marker}.applied", "1\n");	// what the module writes at its start
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertSame('left alone', $this->nextPass());
	}

	/** Lists that do not fit in RAM are refused and the Resolver goes on with the earlier ones, so the numbers stay too. */
	#[DataProvider('tooHighNumbers')]
	public function testARefusedPublicationLeavesTheNumbersAsTheyWere(string $package, string $module): void
	{
		$this->arrangeEveryDataFile();
		$marker = "{$this->dir}/pfb_py_reload";
		file_put_contents($marker, "{$package}\n");
		file_put_contents("{$marker}.applied", "{$module}\n");
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';

		$this->runPass();

		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_refused'], 'before: the lists were refused');
		$this->assertSame(["{$package}\n", "{$module}\n"], [file_get_contents($marker), file_get_contents("{$marker}.applied")]);
		$this->assertFalse(pfb_dnsbl_converged());
	}

	/** Nothing writes the module's number while the Resolver is off, so a restart in every Update would change nothing. */
	#[DataProvider('tooHighNumbers')]
	public function testANumberThatIsTooHighWaitsWhileTheResolverIsOff(string $package, string $module): void
	{
		$this->arrangeEveryDataFile();
		unset($GLOBALS['config']['unbound']['enable']);
		$this->nextPass();
		$marker = "{$this->dir}/pfb_py_reload";
		file_put_contents($marker, "{$package}\n");
		file_put_contents("{$marker}.applied", "{$module}\n");

		$this->assertSame('left alone', $this->nextPass());
		$this->assertSame("{$package}\n", file_get_contents($marker));

		$GLOBALS['config']['unbound']['enable'] = '';
		$this->assertSame('restarted', $this->nextPass());
		$this->assertSame("1\n", file_get_contents($marker), 'when it is on again');
	}

	/** @return array<string,array{bool}> */
	public static function dnsblStates(): array
	{
		return ['DNSBL is on and every file is there' => [TRUE], 'DNSBL is off and no file is there' => [FALSE]];
	}

	#[DataProvider('dnsblStates')]
	public function testAScheduledCheckOnlySavesWhenNoFileIsNeeded(bool $on): void
	{
		$this->arrangeEveryDataFile();
		if (!$on) {
			PfbConfig::write('dnsbl/pfb_dnsbl', '');
			$this->runPass();
			foreach (self::DATA_FILES as $key) {
				@unlink($GLOBALS['pfb'][$key]);
			}
		}

		$this->scheduledRunWithNothingDue();

		$this->assertStringContainsString('No Updates required', $this->passLog());
	}

	/** The record of what the lists answer with counts only as the package's own file. */
	public function testAVipRecordThatIsNoFileOfThisProcessIsAMissingOne(): void
	{
		$this->arrange(['served' => FALSE]);
		pfb_global();
		$record = $GLOBALS['pfb']['unbound_py_vip'];
		$GLOBALS['pfb'] = ['dnsbl_vip_demand' => FALSE, 'dnsbl_vip4' => '172.16.53.1', 'dnsbl_port' => '8081', 'dnsbl_port_ssl' => '8443'] + $GLOBALS['pfb'];
		file_put_contents($record, '1');
		link($record, "{$this->dir}/second");

		$this->assertFalse(pfb_dnsbl_web_hold());

		unlink("{$this->dir}/second");
		$this->assertTrue(pfb_dnsbl_web_hold(), 'the same record as a file of its own');
	}

	/** While the web server is kept for the earlier lists, the Update reads the record. */
	public function testAPassDoesNotWaitForAPipeAtTheVipRecord(): void
	{
		$this->arrangeFullPass(TRUE, TRUE);
		$record = $GLOBALS['pfb']['unbound_py_vip'];
		@unlink($record);
		posix_mkfifo($record, 0600);
		$process = $this->releasePipes($record);

		try {
			$this->runPass();
		} finally {
			proc_terminate($process);
			proc_close($process);
		}

		$this->assertFileDoesNotExist("{$this->dir}/waited");
		$this->assertTrue(pfb_own_file($record));
	}

	/** @return array<string,array{string}> */
	public static function writtenByEveryPass(): array
	{
		return ['the settings' => ['unbound_py_conf'], 'the Whitelist' => ['unbound_py_wh'], 'the SafeSearch list' => ['unbound_py_ss']];
	}

	/** The Update does not report a change as applied when its file could not be written, and the next one writes it. */
	#[DataProvider('writtenByEveryPass')]
	public function testAPassThatCannotWriteADataFileKeepsTheChangePending(string $key): void
	{
		$this->arrangeEveryDataFile();
		$path = $GLOBALS['pfb'][$key];
		$GLOBALS['pfb'][$key] = "{$this->dir}/missing/" . basename($path);	// its folder is not there
		pfb_mark_pending_changes();	// as after a Save

		$this->assertFalse($this->runPass());
		$this->assertTrue(pfb_pending_changes());

		$GLOBALS['pfb'][$key] = $path;
		unlink($path);
		$this->assertTrue($this->runPass());
		$this->assertTrue(pfb_own_file($path));
		$this->assertFalse(pfb_pending_changes());
	}

	/** The generation of the lists goes on after its marker was lost: an earlier number would load nothing. */
	public function testALostReloadGenerationGoesOnFromTheOneInUse(): void
	{
		$this->arrangeEveryDataFile();
		$marker = "{$this->dir}/pfb_py_reload";
		unlink($marker);
		mkdir("{$marker}/in", 0755, TRUE);

		$this->runPass();

		$this->assertTrue(pfb_own_file($marker));
		$this->assertGreaterThanOrEqual(7, pfb_unbound_py_marker_generation($marker));
		$this->runPass();
		$this->assertSame('left alone', $this->nextPass());
	}

	/** A folder with the name of the marker does not keep an Update from noting its retry. */
	public function testAnAccountingRetryIsNotedWhereAFolderWas(): void
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		mkdir("{$GLOBALS['pfb']['dnsbl_file']}.reload/in", 0755, TRUE);

		$this->assertFalse($this->runPass());

		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
		$this->assertStringNotContainsString('DNSBL accounting retry could not be recorded', $this->passLog());
		$db->close();
	}

	public static function accountingMembershipSources(): array
	{
		return ['regular disabled' => ['regular'], 'blacklist master disabled' => ['blacklist'], 'regular no data' => ['empty']];
	}

	#[DataProvider('accountingMembershipSources')]
	public function testCompleteSourceMembershipSurvivesRuntimePruning(string $source): void
	{
		$this->arrange(['save' => FALSE]);
		$this->publishTo(TRUE);
		$db = $this->accountingDatabase();
		config_set_path('installedpackages/pfblockerngdnsbl/config', $source === 'blacklist' ? [] : [[
			'aliasname'=>'Kept','action'=>'unbound','order'=>'default','logging'=>'disabled_log',
			'row'=>$source === 'empty' ? [] : [['url'=>'http://127.0.0.1:9/none','state'=>'Disabled','header'=>'Kept_a','format'=>'auto']],
		]]);
		if ($source === 'blacklist') {
			config_set_path('installedpackages/pfblockerngblacklist/blacklist_selected', 'provider');
			config_set_path('installedpackages/pfblockerngblacklist/item', [['xml'=>'provider','title'=>'Kept','selected'=>'category']]);
		}
		$this->runPass();
		$this->assertSame(['DNSBL_Kept'], $GLOBALS['pfb']['alias_dnsbl_configured']);
		$this->assertSame(12, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_Kept'"));
		$this->assertSame(3, $db->querySingle("SELECT count FROM dns_metric_totals WHERE owner='DNSBL_Kept'"));
		$this->assertSame(0, $db->querySingle("SELECT count(*) FROM dnsbl WHERE groupname='DNSBL_Deleted'"));
		$this->assertSame('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', $db->querySingle("SELECT epoch FROM dnsbl_group_epochs WHERE owner='DNSBL_Kept'"));
		$db->close();
	}

	public function testAPassAfterARefusedPublicationInTheSameProcessWritesItsModuleIni(): void
	{
		// A publication earlier in this process was refused for RAM; this save pass publishes nothing, so it writes its ini.
		$this->arrange(['save' => TRUE]);
		$this->publishTo(TRUE);
		$this->modelMountedModule();
		$GLOBALS['pfb']['dnsbl_publish_refused'] = TRUE;
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_conf'], 'before-state: no module ini');
		$this->runPass();
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_conf'], 'the pass writes the module ini');
	}

	public function testMembershipOnlySecondPassReconcilesWithoutReload(): void
	{
		$this->arrange(['save'=>FALSE]);
		$this->publishTo(TRUE);
		$this->modelMountedModule();
		$db = $this->accountingDatabase();
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname'=>'Kept','action'=>'unbound','order'=>'default','logging'=>'disabled_log','row'=>[],
		]]);
		$this->runPass();
		$db->exec("INSERT INTO dnsbl VALUES ('DNSBL_Deleted','old',2,8)");
		$db->exec("INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_Deleted','custom','dddddddddddddddddddddddddddddddd')");
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->runPass();
		$this->assertFalse($this->reloadFinished(), 'unchanged data need no reload');
		$this->assertFalse($GLOBALS['pfb']['domain_update']);
		$this->assertSame(['DNSBL_Kept'], $GLOBALS['pfb']['alias_dnsbl_configured']);
		$this->assertSame(0, $db->querySingle("SELECT count(*) FROM dnsbl WHERE groupname='DNSBL_Deleted'"));
		$this->assertSame(12, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_Kept'"));
		$db->close();
	}

	public function testReconcileFailurePreventsActivationAndRollsBack(): void
	{
		$this->arrange(['save'=>FALSE]);
		$this->publishTo(TRUE);
		$db = $this->accountingDatabase();
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$db->exec("CREATE TRIGGER refuse BEFORE DELETE ON dnsbl_group_epochs BEGIN SELECT RAISE(ABORT,'refuse'); END");
		$this->runPass();
		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_failed']);
		$this->assertFalse($this->reloadFinished());
		$this->assertSame(20, $db->querySingle('SELECT sum(counter) FROM dnsbl'));
		$this->assertSame(5, $db->querySingle('SELECT sum(count) FROM dns_metric_totals'));
		$this->assertSame(5, $db->querySingle('SELECT sum(count) FROM dns_metric_blocks'));
		$db->close();
	}

	public function testAccountingFailureKeepsTheOldVipGenerationAndPendingApply(): void
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		$ok = $this->runPass();
		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_failed']);
		$this->assertFalse($this->reloadFinished());
		$this->assertSame([], json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE)['feeds']);
		$this->assertSame(20, $db->querySingle('SELECT sum(counter) FROM dnsbl'));
		$this->assertServedStateIntact();
		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFalse($ok);
		$db->close();
	}

	/** A file with a second name is not the marker a pass wrote: it asks for no retry, and a failure writes a new one. */
	public function testAnAccountingMarkerWithASecondNameAsksForNothing(): void
	{
		// Given lists that are published, live and unchanged
		$db = $this->arrangeAccountingFailure(FALSE);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '0');
		$this->assertTrue($db->exec('DROP TRIGGER refuse'));
		$this->runPass();
		$this->runPass();
		$this->assertFalse(pfb_pending_changes(), 'before-state: nothing to retry');
		$marker = "{$GLOBALS['pfb']['dnsbl_file']}.reload";
		file_put_contents("{$this->dir}/other", 'accounting');
		link("{$this->dir}/other", $marker);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->runPass();

		$this->assertFalse($this->reloadFinished(), 'no reload for the retry');
		$this->assertFalse(pfb_pending_changes(), 'nothing is left to retry');
		$db->close();

		@unlink($marker);
		link("{$this->dir}/other", $marker);
		pfb_dnsbl_accounting_failure();
		$this->assertTrue(pfb_own_file($marker));
		$this->assertSame('accounting', file_get_contents($marker));
	}

	public function testAccountingRecoveryReloadsAnIdenticalPublicationOnce(): void
	{
		$db = $this->arrangeAccountingFailure(FALSE);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '0');	// no web server serves, so the prior generation answers with no VIP
		$this->runPass();
		$published = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);
		$this->assertTrue($db->exec('DROP TRIGGER refuse'));
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->assertTrue($this->runPass());
		$this->assertFalse($GLOBALS['pfb']['dnsbl_publish_failed']);
		$this->assertSame($published, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertSame(0, $db->querySingle("SELECT count(*) FROM dnsbl_group_epochs WHERE origin='custom'"));
		$this->assertTrue($this->reloadFinished(), 'successful reconciliation must activate the unchanged published files');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));

		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertFalse($this->reloadFinished(), 'a subsequent unchanged pass must not repeat the accounting retry');
		$db->close();
	}

	public function testAccountingRetryKeepsItsMarkerAndVipUntilActivationConverges(): void
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		$this->runPass();
		$this->assertTrue($db->exec('DROP TRIGGER refuse'));
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(FALSE);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$ok = $this->runPass();
		$this->assertTrue($this->reloadFinished(), 'the retry must attempt activation before testing convergence');
		$this->assertFalse(pfb_dnsbl_converged());
		$this->assertServedStateIntact();
		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFalse($ok);

		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertTrue($this->reloadFinished());
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertCount(1, $this->events('stop_service'));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$db->close();
	}

	public function testAccountingRetryWriteFailureIsVisibleAndKeepsTheVip(): void
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/missing/pfb_dnsbl";
		$ok = $this->runPass();
		$this->assertStringContainsString('DNSBL accounting retry could not be recorded', $this->passLog());
		$this->assertStringContainsString('DNSBL accounting retry could not be recorded', json_encode($GLOBALS['pfb_test_file_notices']));
		$this->assertServedStateIntact();
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFalse($ok);
		$db->close();
	}

	public function testUnrecordedAccountingRetryStaysPendingWhileMarkerIsUnwritable(): void
	{
		$db = $this->arrangeUnrecordedAccountingFailure();
		$published = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->assertFalse($this->runPass(), 'an unwritable retry path must not acknowledge an unactivated generation');
		$this->assertFalse($this->reloadFinished());
		$this->assertSame($published, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertServedStateIntact();
		$this->assertSame('1', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertSame(7, pfb_unbound_py_marker_generation("{$this->dir}/pfb_py_reload"));
		$this->assertSame(7, pfb_unbound_py_marker_generation("{$this->dir}/pfb_py_reload.applied"));
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertStringContainsString('DNSBL accounting retry could not be recorded', $this->passLog());
		$db->close();
	}

	public function testRepairedAccountingRetryActivatesBeforeEndingVipIntent(): void
	{
		$db = $this->arrangeUnrecordedAccountingFailure();
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/pfb_dnsbl";
		$published = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->assertTrue($this->runPass());
		$this->assertTrue($this->reloadFinished(), 'repairing the marker must not release the VIP without activation');
		$this->assertSame($published, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertSame('0', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertCount(1, $this->events('stop_service'));

		$applied_ini = (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertSame('172.16.53.1', parse_ini_string($applied_ini, TRUE, INI_SCANNER_RAW)['MAIN']['dnsbl_ipv4']);
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$settled_ini = (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertNotSame($applied_ini, $settled_ini, 'VIP teardown changes the selected module address');
		$this->assertSame('', parse_ini_string($settled_ini, TRUE, INI_SCANNER_RAW)['MAIN']['dnsbl_ipv4']);
		$this->assertTrue($this->reloadFinished(), 'changed module configuration still requires its ordinary reload');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));

		$settled_data = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertSame($settled_ini, file_get_contents($GLOBALS['pfb']['unbound_py_conf']), 'the module input is truly unchanged');
		$this->assertSame($settled_data, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']), 'the data input is truly unchanged');
		$this->assertFalse($this->reloadFinished(), 'a completed repaired retry must not force a genuine no-op pass');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$db->close();
	}

	public function testRepairedAccountingRetryRetainsIntentDuringUnconfirmedActivation(): void
	{
		$db = $this->arrangeUnrecordedAccountingFailure();
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/pfb_dnsbl";
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(FALSE);
		file_put_contents($GLOBALS['pfb']['log'], '');

		$this->assertFalse($this->runPass());
		$this->assertTrue($this->reloadFinished(), 'the repaired retry must request activation');
		$this->assertFalse(pfb_dnsbl_converged());
		$this->assertServedStateIntact();
		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));

		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertTrue($this->reloadFinished());
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertSame('0', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertCount(1, $this->events('stop_service'));
		$db->close();
	}

	public function testDeferredTldRetryActivatesThePreviousPublicationAndReleasesVip(): void
	{
		$db = $this->arrangeAccountingFailure(TRUE);
		$this->assertTrue($db->exec('DROP TRIGGER refuse'));
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'Kept', 'action' => 'unbound', 'order' => 'default',
			'logging' => 'disabled_log', 'custom' => base64_encode("blocked.example\n"),
		]]);
		config_set_path(self::DNSBL . '/tld_wildcard', 'on');
		$this->assertTrue($db->exec("CREATE TRIGGER tld_refuse BEFORE UPDATE ON dnsbl WHEN NEW.entries != OLD.entries BEGIN SELECT RAISE(ABORT,'TLD deferred refusal'); END"));

		$this->assertFalse($this->runPass());
		$this->assertTrue($GLOBALS['pfb']['domain_update']);
		$this->assertSame('on', $GLOBALS['pfb']['dnsbl_tld_wildcard']);
		$this->assertStringContainsString('Saving DNSBL statistics... completed', $this->passLog());
		$this->assertStringContainsString('TLD deferred refusal', $this->passLog());
		$this->assertFalse($this->reloadFinished());
		$this->assertServedStateIntact();
		$this->assertSame('1', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertSame('accounting', file_get_contents("{$GLOBALS['pfb']['dnsbl_file']}.reload"));
		$this->assertTrue(pfb_pending_changes());
		$this->assertTrue(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertNotEmpty(json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE)['feeds']);
		$this->assertSame(12, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_Kept'"));
		$published = pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']);

		$this->assertTrue($db->exec('DROP TRIGGER tld_refuse'));
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertTrue($this->reloadFinished());
		$this->assertSame($published, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertTrue(pfb_dnsbl_converged());
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'the activated prior publication must release its no-VIP hold');
		$this->assertSame('0', file_get_contents($GLOBALS['pfb']['unbound_py_vip']));
		$this->assertCount(1, $this->events('stop_service'));
		$this->assertSame([self::USER_NAT], config_get_path('nat/rule'));
		$this->assertSame([], config_get_path('virtualip/vip', []));
		$this->assertSame(12, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_Kept'"));

		$applied_ini = (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$settled_ini = (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertNotSame($applied_ini, $settled_ini, 'VIP teardown changes the selected module address');
		$this->assertSame('172.16.53.1', parse_ini_string($applied_ini, TRUE, INI_SCANNER_RAW)['MAIN']['dnsbl_ipv4']);
		$this->assertSame('', parse_ini_string($settled_ini, TRUE, INI_SCANNER_RAW)['MAIN']['dnsbl_ipv4']);
		$this->assertTrue($this->reloadFinished(), 'the changed module input requires its ordinary reload');
		file_put_contents($GLOBALS['pfb']['log'], '');
		$this->assertTrue($this->runPass());
		$this->assertSame($settled_ini, file_get_contents($GLOBALS['pfb']['unbound_py_conf']));
		$this->assertSame($published, pfb_dnsbl_reload_fingerprint($GLOBALS['pfb']));
		$this->assertFalse($this->reloadFinished(), 'identical TLD data and module inputs must not repeat a completed retry');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbl_file']}.reload");
		$this->assertFalse(pfb_pending_changes());
		$this->assertFalse(pfb_due_ledger_is_pending('cron', $this->dir));
		$db->close();
	}

	public function testSelectedProviderWithoutItemCannotDeleteAccounting(): void
	{
		$this->arrange(['save' => FALSE]);
		$this->publishTo(TRUE);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		config_set_path('installedpackages/pfblockerngblacklist/blacklist_selected', 'selected-provider');
		config_set_path('installedpackages/pfblockerngblacklist/item', []);
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/info.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/resolver.sqlite";
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl(groupname TEXT,timestamp TEXT,entries INTEGER,counter INTEGER)');
		$db->exec("INSERT INTO dnsbl VALUES ('DNSBL_Category','old',3,12)");
		$db->exec('CREATE TABLE dnsbl_group_epochs(owner TEXT,origin TEXT,epoch TEXT,PRIMARY KEY(owner,origin))');
		$db->exec("INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_Category','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')");
		$db->exec('CREATE TABLE dns_metric_totals(owner TEXT,origin TEXT,groupname TEXT,count INTEGER,PRIMARY KEY(owner,origin,groupname))');
		$db->exec("INSERT INTO dns_metric_totals VALUES ('DNSBL_Category','custom','DNSBL_Category',3)");
		$db->exec('CREATE TABLE dns_metric_blocks(owner TEXT,origin TEXT,groupname TEXT,qtype TEXT,transport TEXT,count INTEGER)');
		$db->exec("INSERT INTO dns_metric_blocks VALUES ('DNSBL_Category','custom','DNSBL_Category','A','UDP',3)");
		$this->runPass();
		$this->assertNull($GLOBALS['pfb']['alias_dnsbl_configured'], 'unrepresented selected provider is not complete authority');
		$this->assertSame(12, $db->querySingle('SELECT counter FROM dnsbl'));
		$this->assertSame(3, $db->querySingle('SELECT count FROM dns_metric_totals'));
		$this->assertSame(3, $db->querySingle('SELECT count FROM dns_metric_blocks'));
		$this->assertSame('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', $db->querySingle("SELECT epoch FROM dnsbl_group_epochs WHERE owner='DNSBL_Category'"));
		$db->close();
	}

	public function testFailedPublicationKeepsAccountingBeforeReload(): void
	{
		$this->arrange(['save' => FALSE, 'served' => TRUE]);
		$this->publishTo(TRUE);
		foreach (['dnsdir', 'dnsorigdir', 'aliasdir', 'origdir', 'snapdir'] as $path) {
			$GLOBALS['pfb'][$path] = "{$this->dir}/{$path}";
			mkdir($GLOBALS['pfb'][$path]);
		}
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/info.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/resolver.sqlite";
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'B', 'action' => 'unbound', 'order' => 'default', 'logging' => 'disabled_log',
			'custom' => base64_encode("blocked.example\n"),
		]]);
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)');
		$db->exec("INSERT INTO dnsbl VALUES ('DNSBL_A','old',5,12),('DNSBL_B','old',7,9)");
		$db->exec('CREATE TABLE dns_metric_blocks (owner TEXT,origin TEXT,groupname TEXT,qtype TEXT,transport TEXT,count INTEGER)');
		$db->exec("INSERT INTO dns_metric_blocks VALUES ('DNSBL_A','custom','DNSBL_A','A','UDP',3),('DNSBL_B','custom','DNSBL_B','AAAA','DoH',4)");
		$db->exec('CREATE TABLE dnsbl_group_epochs (owner TEXT,origin TEXT,epoch TEXT NOT NULL,PRIMARY KEY(owner,origin))');
		$db->exec("INSERT INTO dnsbl_group_epochs VALUES ('DNSBL_A','custom','aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),('DNSBL_B','custom','bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')");
		$before = [];
		foreach (['dnsbl', 'dns_metric_blocks', 'dnsbl_group_epochs'] as $table) {
			$before[$table] = $db->querySingle("SELECT json_group_array(json_object('row', rowid, 'value', " . ($table === 'dnsbl_group_epochs' ? 'owner' : 'groupname') . ")) FROM {$table}");
		}
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/missing/pfb_py_sources.json";	// its folder is not there
		$this->runPass();
		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_failed'], 'real manifest publication must fail');
		$this->assertFalse($this->reloadFinished(), 'failed publication cannot activate generation');
		$this->assertSame(12, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_A'"));
		$this->assertSame(9, $db->querySingle("SELECT counter FROM dnsbl WHERE groupname='DNSBL_B'"));
		$this->assertSame('old', $db->querySingle("SELECT timestamp FROM dnsbl WHERE groupname='DNSBL_B'"), 'failed publication must not save metadata either');
		foreach ($before as $table => $rows) {
			$this->assertSame($rows, $db->querySingle("SELECT json_group_array(json_object('row', rowid, 'value', " . ($table === 'dnsbl_group_epochs' ? 'owner' : 'groupname') . ")) FROM {$table}"));
		}
		$this->assertSame(7, $db->querySingle('SELECT sum(count) FROM dns_metric_blocks'));
		$this->assertSame('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', $db->querySingle("SELECT epoch FROM dnsbl_group_epochs WHERE origin='custom' AND owner='DNSBL_A'"));
		$this->assertSame('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', $db->querySingle("SELECT epoch FROM dnsbl_group_epochs WHERE origin='custom' AND owner='DNSBL_B'"));
		$db->close();
	}

	// ------------------------------------------------------------------------------------------
	// Generation hand-off
	// ------------------------------------------------------------------------------------------

	public function testEndedDemandTearsTheServedStateDownOnlyAfterTheNewGenerationIsLive(): void
	{
		// GIVEN a serving web server (marked VIP, NAT, conf, certificate) whose last VIP-answering group became Null Blocking,
		// and a resolver that is up
		$this->arrangeFullPass(TRUE, TRUE);
		$this->assertServedStateIntact();
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources'], 'before-state: no manifest published yet');

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the pass published a new manifest and reloaded the resolver
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_sources'], 'the pass published no manifest');
		$this->assertStringContainsString(self::RELOAD_DONE, $this->passLog());
		// AND the web server was stopped once, after that reload, and never restarted
		$stops = $this->events('stop_service');
		$this->assertCount(1, $stops, 'stop_service(pfb_dnsbl) calls');
		$this->assertTrue($stops[0][2], 'the web server was stopped before the reload finished');
		$this->assertSame([], $this->events('restart_service'));
		// AND the VIP and NAT were removed only after it as well
		$writes = $this->lifecycleWrites();
		$this->assertNotSame([], $writes, 'the teardown wrote no VIP/NAT change');
		foreach ($writes as [$description, $reloaded]) {
			$this->assertTrue($reloaded, "'{$description}' was written before the reload finished");
		}
		// AND the end state is fully torn down
		$this->assertSame([], array_column(config_get_path('virtualip/vip', []), 'descr'));
		$this->assertEmpty(config_get_path(self::DNSBL . '/pfb_dnsvip4'));
		$this->assertSame([self::USER_NAT], config_get_path('nat/rule'));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_cert']);
	}

	public function testEndedDemandTearsNothingDownWhileTheNewGenerationIsNotLive(): void
	{
		// GIVEN the same serving web server, but a resolver that is not running after the reload (not converged)
		$this->arrange(['served' => TRUE, 'demand' => FALSE, 'up' => FALSE]);
		$this->assertServedStateIntact();

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the reload ran (the absence below is not vacuous)
		$this->assertStringContainsString(self::RELOAD_DONE, $this->passLog());
		// AND nothing was torn down, stopped, restarted or rewritten: the old generation keeps its VIP and web server
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->events('restart_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	public function testClearingEveryFeedDropsTheCountsTheModuleEmittedForTheOldLists(): void
	{
		// GIVEN a full pass with no DNSBL group left, and the counts the module emitted for the loaded lists
		$this->arrangeFullPass(TRUE, TRUE);
		$GLOBALS['pfb']['unbound_py_resident_count'] = "{$this->dir}/pfb_py_resident_count";
		$emitted = ['unbound_py_count', 'unbound_py_regex_count', 'unbound_py_resident_count'];
		foreach ($emitted as $key) {
			file_put_contents($GLOBALS['pfb'][$key], "5\n");
		}

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the pass published the empty manifest, and no count describes the lists it cleared
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_sources']);
		foreach ($emitted as $key) {
			$this->assertFileDoesNotExist($GLOBALS['pfb'][$key], "{$key} outlived the lists it counts");
		}
	}

	/**
	 * Given  a full pass with no DNSBL group left, the counts the module emitted for the live lists, and too little RAM
	 *        for even the empty publication (the resident HSTS/PSL inputs and the headroom still count)
	 * When   the apply pass runs
	 * Then   the publication is refused and the live lists stay, so their counts stay too: the next reload can still
	 *        project a swap instead of falling back to a restart
	 */
	public function testARefusedEmptyPublicationKeepsTheCountsOfTheLiveLists(): void
	{
		$this->arrangeFullPass(TRUE, TRUE);
		$GLOBALS['pfb']['unbound_py_resident_count'] = "{$this->dir}/pfb_py_resident_count";
		$emitted = ['unbound_py_count', 'unbound_py_regex_count', 'unbound_py_resident_count'];
		foreach ($emitted as $key) {
			file_put_contents($GLOBALS['pfb'][$key], "5\n");
		}
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = '1';
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources'], 'before-state: nothing published yet');

		$this->runPass();

		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources'], 'the empty publication is refused');
		foreach ($emitted as $key) {
			$this->assertStringEqualsFile($GLOBALS['pfb'][$key], "5\n", "{$key} of the live lists must stay");
		}
	}

	public function testAPassWithoutAConfTearsTheLeftOversDownAtOnce(): void
	{
		// GIVEN a save pass, no web server conf (nothing can be serving), no block answering with the VIP, a resolver that is
		// not up (no hold can be released), and a left-over DNSBL NAT rule beside the package's VIP
		$this->arrange(['save' => TRUE, 'served' => FALSE, 'demand' => FALSE, 'up' => FALSE]);
		config_set_path('nat/rule', [self::USER_NAT, self::dnsblNatRow()]);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'before-state: no conf');
		$this->assertNotSame([], $this->dnsblNat(), 'before-state: the DNSBL NAT exists');
		$this->assertNotSame([], config_get_path('virtualip/vip', []), 'before-state: the auto-VIP exists');

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the pass reloaded and tore the left-overs down in the same pass: with no conf there is no generation to hold for
		$this->assertStringContainsString(self::RELOAD_DONE, $this->passLog());
		$this->assertSame([self::USER_NAT], config_get_path('nat/rule'));
		$this->assertSame([], array_column(config_get_path('virtualip/vip', []), 'descr'));
	}

	public function testASavePassWithoutAPublicationRecordKeepsHoldingEvenWhenTheResolverIsConverged(): void
	{
		// GIVEN the serving web server, no VIP demand, a resolver that is up (converged), a save pass, and no record of the
		// last published generation (an upgrade from before the record): that generation may still answer with the VIP
		$this->arrange(['save' => TRUE, 'served' => TRUE, 'demand' => FALSE, 'up' => TRUE]);
		$this->assertServedStateIntact();

		// WHEN the pass runs
		$this->runPass();

		// THEN the pass reloaded (the absence below is not vacuous) and nothing was torn down, stopped or rewritten
		$this->assertStringContainsString(self::RELOAD_DONE, $this->passLog());
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	public function testAFailedPublicationWithoutAPublicationRecordKeepsHoldingEvenWhenTheResolverIsConverged(): void
	{
		// GIVEN the serving web server, a full update pass whose manifest publication fails, no record of an earlier
		// generation, and a resolver that is up
		$this->arrangeFullPass(TRUE, FALSE);
		$this->assertServedStateIntact();

		// WHEN the pass runs
		$this->runPass();

		// THEN the publication did fail, and nothing was torn down, stopped or rewritten
		$this->assertTrue($GLOBALS['pfb']['dnsbl_publish_failed'], 'the manifest publication did not fail');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_sources']);
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	public function testAPublishedGenerationThatIsNotLiveKeepsHolding(): void
	{
		// GIVEN the serving web server, a full update pass that publishes the empty manifest, and a resolver that is not up
		$this->arrangeFullPass(FALSE, TRUE);
		$this->assertServedStateIntact();

		// WHEN the pass runs
		$this->runPass();

		// THEN the manifest was published and the resolver reloaded, and still nothing was torn down, stopped or rewritten
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_sources']);
		$this->assertStringContainsString(self::RELOAD_DONE, $this->passLog());
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	public function testALaterConvergedPassReleasesTheHoldOfAPublishedGenerationWithoutTheVip(): void
	{
		// GIVEN pass 1: a full pass publishes the generation without VIP answers while the resolver is not up, so it holds
		$this->arrangeFullPass(FALSE, TRUE);
		$this->runPass();
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'), 'before-state: pass 1 held the web server');

		// WHEN pass 2 publishes nothing (a save pass) and the resolver has converged on that generation
		$GLOBALS['pfb']['save'] = TRUE;
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);
		$this->runPass();

		// THEN the live generation answers with no VIP, so the hold is released and the web server torn down
		$this->assertCount(1, $this->events('stop_service'), 'stop_service(pfb_dnsbl) calls');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertSame([self::USER_NAT], config_get_path('nat/rule'));
		$this->assertSame([], array_column(config_get_path('virtualip/vip', []), 'descr'));
	}

	public function testAConvergedLaterPassKeepsHoldingWhileTheLiveGenerationAnswersWithTheVip(): void
	{
		// GIVEN pass 1: a full pass with a group answering with the VIP publishes that generation on a converged resolver
		$this->arrange(['save' => FALSE, 'served' => TRUE, 'demand' => TRUE, 'up' => TRUE]);
		$this->publishTo(TRUE);
		$this->runPass();
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_sources'], 'before-state: pass 1 published the VIP generation');

		// WHEN pass 2 is a save pass after the group became Null Blocking: it publishes nothing, so the live generation is
		// still the one that answers with the VIP
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/logging', 'disabled_log');
		$GLOBALS['pfb']['save'] = TRUE;
		$this->runPass();

		// THEN the web server keeps serving it
		$this->assertSame([], $this->events('stop_service'), 'pass 2 stopped the web server the live generation still needs');
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
	}

	public function testDemandKeepsServingThroughThePass(): void
	{
		// GIVEN the serving web server and a group that still answers with the VIP
		$this->arrange(['served' => TRUE, 'demand' => TRUE, 'up' => TRUE]);
		$this->assertServedStateIntact();

		// WHEN the apply pass runs
		$this->runPass();

		// THEN VIP, both port forwards and a freshly written conf are in place and the web server was not stopped
		$this->assertSame([PFB_AUTO_VIP_DESCR_V4], array_column(config_get_path('virtualip/vip', []), 'descr'));
		$this->assertSame(['80', '443'], array_map(static fn (array $row): string => $row['destination']['port'], $this->dnsblNat()));
		$this->assertSame(pfb_create_lighttpd(), file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_cert']);
		$this->assertSame([], $this->events('stop_service'));
		$this->assertNotSame([], $this->events('restart_service'), 'a changed conf restarts the web server');
	}

	// ------------------------------------------------------------------------------------------
	// Ports
	// ------------------------------------------------------------------------------------------

	public function testEmptyPortsAbortTheDnsblPassWhileABlockAnswersWithTheVip(): void
	{
		// GIVEN a full update pass, a group answering with the VIP, and no web server ports
		$this->arrange(['save' => FALSE, 'demand' => TRUE, 'ports' => FALSE]);

		// WHEN the pass runs
		$this->runPass();

		// THEN the DNSBL pass exits on the missing ports and never starts processing
		$this->assertStringContainsString(self::PORTS_ABORT, $this->passLog());
		$this->assertStringNotContainsString(self::DNSBL_PROCESSING, $this->passLog());
	}

	public function testEmptyPortsDoNotStopDnsblProcessingWithoutDemand(): void
	{
		// GIVEN a full update pass, a group with no blocking row (no VIP demand), and no web server ports
		$this->arrange(['save' => FALSE, 'demand' => FALSE, 'rowState' => 'Disabled', 'ports' => FALSE]);

		// WHEN the pass runs
		$this->runPass();

		// THEN DNSBL processing runs and the missing ports are not an error
		$this->assertStringContainsString(self::DNSBL_PROCESSING, $this->passLog());
		$this->assertStringNotContainsString(self::PORTS_ABORT, $this->passLog());
	}

	// ------------------------------------------------------------------------------------------
	// Port alias and floating rules
	// ------------------------------------------------------------------------------------------

	/** @return array<string,array{bool}> */
	public static function demandRows(): array
	{
		return ['a block answers with the VIP' => [TRUE], 'no block answers with the VIP' => [FALSE]];
	}

	#[DataProvider('demandRows')]
	public function testPortsAliasAndFloatingRulesExistOnlyWhileABlockAnswersWithTheVip(bool $demand): void
	{
		// GIVEN DNSBL with ports, an allowed interface, DNSBL floating rules on, and a group that does / does not answer with the VIP
		$this->arrange(['demand' => $demand]);

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the DNSBL port alias and the ping + permit floating rules exist exactly when demand does
		$this->assertPortsAliasAndFloatingRules($demand, $demand ? 'demand' : 'no demand');
	}

	private function assertPortsAliasAndFloatingRules(bool $present, string $when): void
	{
		$aliases = array_column(config_get_path('aliases/alias', []), 'name');
		$rules   = array_column(config_get_path('filter/rule', []), 'descr');
		$this->assertSame($present, in_array('pfB_DNSBL_Ports', $aliases, TRUE), "{$when}: pfB_DNSBL_Ports alias: " . json_encode($aliases));
		$this->assertSame($present, in_array('pfB_DNSBL_Ping auto rule', $rules, TRUE), "{$when}: ping rule: " . json_encode($rules));
		$this->assertSame($present, in_array('pfB_DNSBL_Permit auto rule', $rules, TRUE), "{$when}: permit rule: " . json_encode($rules));
	}

	public function testPortsAliasAndFloatingRulesStayWhileTheServedGenerationIsHeldAndGoOnceItIsReleased(): void
	{
		// GIVEN pass 1: a serving web server and a group answering with the VIP -- the alias and both rules are written
		$this->arrange(['save' => TRUE, 'served' => TRUE, 'demand' => TRUE, 'up' => TRUE]);
		$this->runPass();
		$this->assertPortsAliasAndFloatingRules(TRUE, 'before-state, pass 1 with demand');

		// WHEN pass 2 finds the demand ended but the resolver is not converged: the old generation still answers with the VIP
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/logging', 'disabled_log');
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(FALSE);
		$this->runPass();

		// THEN the web server is held and so are the alias and rules that let clients reach it
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf'], 'pass 2 did not hold the web server');
		$this->assertSame([], $this->events('stop_service'), 'pass 2 stopped the web server');
		$this->assertPortsAliasAndFloatingRules(TRUE, 'pass 2, demand ended and the resolver not converged');

		// WHEN pass 3 publishes the new generation and the resolver converges
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$GLOBALS['pfb']['save'] = FALSE;
		$this->publishTo(TRUE);
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);
		$this->runPass();

		// THEN the hold is released: the web server is torn down and the alias and rules are gone with it
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'pass 3 did not release the hold');
		$this->assertPortsAliasAndFloatingRules(FALSE, 'pass 3, converged publish');
	}

	/** A manual VIP stays in the configuration, so only the end of the hold takes the alias and the rules away. */
	public function testTheAliasAndTheRulesOfAManualVipGoWhenItsHoldEnds(): void
	{
		// GIVEN a VIP of the administrator's own, served for a group that answers with it
		$this->arrange(['save' => TRUE, 'served' => TRUE, 'demand' => TRUE, 'up' => TRUE]);
		$vip = ['mode' => 'ipalias', 'interface' => 'opt-double', 'type' => 'single', 'subnet' => '203.0.113.10', 'subnet_bits' => '32',
			'descr' => 'my own', 'uniqid' => '_test_4'];
		config_set_path('virtualip/vip', [$vip]);
		config_set_path(self::DNSBL . '/pfb_dnsvip4', '_vip_test_4');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', '');
		PfbConfig::write('dnsbl/dnsbl_interface', 'opt-double');
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_4' => $vip['subnet']];
		try {
			$this->runPass();
			$this->assertPortsAliasAndFloatingRules(TRUE, 'before, with demand');

			// WHEN the demand ends while the earlier lists are still in use
			config_set_path('installedpackages/pfblockerngdnsbl/config', []);
			$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(FALSE);
			$this->runPass();
			$this->assertPortsAliasAndFloatingRules(TRUE, 'held');

			// AND the new lists are in use after the next Update
			$GLOBALS['pfb']['save'] = FALSE;
			$this->publishTo(TRUE);
			$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);
			$this->runPass();
			$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'the hold is over');
			$this->assertPortsAliasAndFloatingRules(FALSE, 'in the Update that ends the hold');

			$GLOBALS['pfb']['save'] = TRUE;
			$this->runPass();
			$this->assertPortsAliasAndFloatingRules(FALSE, 'in an Update without a hold');
		} finally {
			unset($GLOBALS['pfb_test_vip_list']);
		}
		$this->assertSame([$vip], config_get_path('virtualip/vip'), 'the VIP is the administrator\'s');
		$this->assertSame('203.0.113.10', $GLOBALS['pfb']['dnsbl_vip4']);
	}

	// ------------------------------------------------------------------------------------------
	// Boot / install resync
	// ------------------------------------------------------------------------------------------

	/** @return array<string,array{array<string,bool>,bool}> */
	public static function bootRows(): array
	{
		return [
			'package on, DNSBL on, resolver on' => [[], TRUE],
			'package off' => [['enable' => FALSE], FALSE],
			'DNSBL off' => [['dnsbl' => FALSE], FALSE],
			'resolver off' => [['unbound' => FALSE], FALSE],
		];
	}

	/** @param array<string,bool> $state */
	#[DataProvider('bootRows')]
	public function testBootResyncServesOnlyForAnEnabledPackageWithDnsblAndTheResolverOnAndOtherwiseTearsDownALeftOverServedState(array $state, bool $serves): void
	{
		// GIVEN the boot/install resync, a group answering with the VIP, and -- unless the web server may serve -- the
		// served state an older version left behind (conf, certificate, NAT, marked auto-VIP)
		$this->arrange($state + ['install' => TRUE, 'demand' => TRUE, 'served' => !$serves]);
		$this->assertCount($serves ? 0 : 1, $this->dnsblNat(), 'before-state: the DNSBL NAT is left over exactly when nothing may serve');
		$this->assertSame(!$serves, file_exists($GLOBALS['pfb']['dnsbl_conf']), 'before-state: the conf is left over exactly when nothing may serve');

		// WHEN the resync runs
		$this->runPass();

		// THEN the pass took the boot/install branch
		$this->assertStringContainsString('Sync terminated during boot process.', $this->passLog());
		// AND package, DNSBL and resolver all on serve (conf and NAT) -- anything else leaves no conf, certificate or NAT
		$this->assertCount($serves ? 2 : 0, $this->dnsblNat(), 'DNSBL NAT');
		$this->assertSame($serves, file_exists($GLOBALS['pfb']['dnsbl_conf']), 'web server conf');
		$this->assertSame($serves, file_exists($GLOBALS['pfb']['dnsbl_cert']), 'web server certificate');
		// AND the web server was stopped and the auto-VIP removed exactly when nothing may serve
		$this->assertCount($serves ? 0 : 1, $this->events('stop_service'), 'stop_service(pfb_dnsbl) calls');
		$this->assertSame($serves ? [PFB_AUTO_VIP_DESCR_V4] : [], array_column(config_get_path('virtualip/vip', []), 'descr'), 'auto-VIP');
	}

	public function testBootResyncLeavesAServingWebServerAloneWhileTheOnDiskGenerationMayStillAnswerWithTheVip(): void
	{
		// GIVEN the boot/install resync with a serving web server (its conf is on disk) whose demand ended while the box was off
		$this->arrange(['install' => TRUE, 'served' => TRUE, 'demand' => FALSE]);
		$this->assertServedStateIntact();

		// WHEN the resync runs
		$this->runPass();

		// THEN the pass took the boot branch and left VIP, NAT, conf and certificate alone: the next publishing pass tears down
		$this->assertStringContainsString('Sync terminated during boot process.', $this->passLog());
		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	/**
	 * pfSense empties /var/etc at every boot, so the conf is gone although the on-disk generation still answers with the VIP. The record
	 * of the published generation says so: conf and certificate are made again, and the VIP and the NAT stay.
	 */
	public function testBootResyncMakesTheConfAgainWhileThePublishedGenerationAnswersWithTheVip(): void
	{
		$this->arrange(['install' => TRUE, 'served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb']['dnsbl_conf']);
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb_test_cert_create'] = ['prv' => "KEY\n", 'crt' => "CERT\n"];

		$this->runPass();

		$this->assertStringContainsString('Sync terminated during boot process.', $this->passLog());
		$this->assertServedStateIntact();
		$this->assertSame(pfb_create_lighttpd(), file_get_contents($GLOBALS['pfb']['dnsbl_conf']));
		$this->assertSame("KEY\nCERT\n", file_get_contents($GLOBALS['pfb']['dnsbl_cert']));
		$this->assertSame([], $this->events('stop_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	/** @return array<string,array{bool}> */
	public static function bootPasses(): array
	{
		return ['the pass of an installation' => [TRUE], 'the pass of a normal boot and of an upgrade' => [FALSE]];
	}

	/** pfSense ends its boot before it starts the packages, so the pass of a normal boot is a save pass like any other. */
	#[DataProvider('bootPasses')]
	public function testTheWebServerIsHeldWithoutAConfWhileThePublishedGenerationAnswersWithTheVip(bool $install): void
	{
		$this->arrange(['install' => $install, 'served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb']['dnsbl_conf']);
		unlink($GLOBALS['pfb']['dnsbl_cert']);

		$this->runPass();

		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('stop_service'));
		$this->assertCount(1, $this->events('restart_service'), 'the web server runs on the new files');
		$this->assertSame([], $this->lifecycleWrites());
	}

	/** An update of the package stops the web server and leaves /var/etc alone: the files are there, the server is not. */
	#[DataProvider('bootPasses')]
	public function testAStoppedWebServerIsStartedAgainWhileThePublishedGenerationAnswersWithTheVip(bool $install): void
	{
		$this->arrange(['install' => $install, 'served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => FALSE];

		$this->runPass();

		$this->assertServedStateIntact();
		$this->assertSame("serving\n", file_get_contents($GLOBALS['pfb']['dnsbl_conf']), 'the conf that is there stays');
		$this->assertCount(1, $this->events('restart_service'));
		$this->assertSame([], $this->lifecycleWrites());
	}

	/** The web server reads its certificate only when it starts. */
	public function testAMissingCertificateIsMadeAndTheRunningWebServerRestarted(): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => TRUE];

		$this->runPass();

		$this->assertServedStateIntact();
		$this->assertCount(1, $this->events('restart_service'));
	}

	/** @return array<string,array{bool,bool}> the certificate can be made; the web server runs */
	public static function heldRestarts(): array
	{
		return ['only the conf is missing' => [TRUE, TRUE], 'no certificate, and the server does not run' => [FALSE, FALSE]];
	}

	#[DataProvider('heldRestarts')]
	public function testAHeldWebServerIsRestartedOnceFor(bool $certificate, bool $running): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb'][$certificate ? 'dnsbl_conf' : 'dnsbl_cert']);
		$GLOBALS['pfb_test_cert_create'] = $certificate ? ['prv' => 'KEY', 'crt' => 'CERT'] : FALSE;
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => $running];

		$this->runPass();

		$this->assertCount(1, $this->events('restart_service'));
	}

	/** Without its certificate a restart would only end the web server that runs. */
	public function testARunningHeldWebServerIsLeftAloneWhenItsCertificateCannotBeMade(): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb']['dnsbl_conf']);
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb_test_cert_create'] = FALSE;
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => TRUE];

		$this->runPass();

		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertSame([], $this->events('restart_service'));
	}

	/** @return array<string,array{?string}> */
	public static function recordsWithoutTheVip(): array
	{
		return ['the last published lists answer with no VIP' => ['0'], 'no record' => [NULL]];
	}

	/** While the VIP is held its web server runs, whatever the record says: an update of the package stopped it. */
	#[DataProvider('recordsWithoutTheVip')]
	public function testAHeldWebServerThatStoppedIsStartedAgainWithoutTheRecordToo(?string $record): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE, 'up' => FALSE]);	// the Resolver has not loaded the new lists
		if ($record !== NULL) {
			file_put_contents($GLOBALS['pfb']['unbound_py_vip'], $record);
		}
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => FALSE];

		$this->runPass();

		$this->assertServedStateIntact();
		$this->assertSame("serving\n", file_get_contents($GLOBALS['pfb']['dnsbl_conf']), 'the conf that is there stays');
		$this->assertCount(1, $this->events('restart_service'));
		$this->assertSame([], $this->events('stop_service'));
	}

	/** The start script ends the running server first and starts nothing without a configuration. */
	public function testARunningHeldWebServerIsLeftAloneWhenItsConfCannotBeSaved(): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		$GLOBALS['pfb']['dnsbl_conf'] = "{$this->dir}/missing/lighty.conf";
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$GLOBALS['pfb_test_cert_create'] = ['prv' => 'KEY', 'crt' => 'CERT'];
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => TRUE];

		$this->runPass();

		$this->assertSame('KEYCERT', file_get_contents($GLOBALS['pfb']['dnsbl_cert']));
		$this->assertSame([], $this->events('restart_service'));
	}

	#[DataProvider('bootPasses')]
	public function testARunningHeldWebServerIsNotRestarted(bool $install): void
	{
		$this->arrange(['install' => $install, 'served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		$GLOBALS['pfb_test_service_running'] = ['pfb_dnsbl' => TRUE];

		$this->runPass();

		$this->assertServedStateIntact();
		$this->assertSame([], $this->events('restart_service'));
	}

	/** @return array<string,array{string,string}> the DNSBL setting that is gone */
	public static function missingWebServerSettings(): array
	{
		return ['no VIP' => ['pfb_dnsvip4'], 'no HTTP port' => ['pfb_dnsport'], 'no HTTPS port' => ['pfb_dnsport_ssl']];
	}

	/** The configuration needs the address and both ports: without one of them the web server is taken down. */
	#[DataProvider('missingWebServerSettings')]
	public function testTheWebServerIsNotMadeAgainWithoutItsAddressAndPorts(string $key): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', '');
		config_set_path(self::DNSBL . "/{$key}", '');
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		unlink($GLOBALS['pfb']['dnsbl_conf']);

		$this->runPass();

		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertSame([], $this->events('restart_service'));
	}

	public function testAHeldWebServerWhoseFilesCannotBeMadeIsReported(): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '1');
		$GLOBALS['pfb']['dnsbl_conf'] = "{$this->dir}/missing/lighty.conf";
		$GLOBALS['pfb']['dnsbl_cert'] = "{$this->dir}/missing/cert.pem";

		$this->runPass();

		$log = (string) file_get_contents($GLOBALS['pfb']['errlog']);
		$this->assertStringContainsString('DNSBL web server configuration could not be saved', $log);
		$this->assertStringContainsString('DNSBL certificate could not be created', $log);
	}

	/** A published generation recorded as answering with no VIP needs no web server: the boot tears down as without a record. */
	public function testBootResyncWithoutAConfTearsDownWhenThePublishedGenerationAnswersWithNoVip(): void
	{
		$this->arrange(['install' => TRUE, 'served' => TRUE, 'demand' => FALSE]);
		file_put_contents($GLOBALS['pfb']['unbound_py_vip'], '0');
		unlink($GLOBALS['pfb']['dnsbl_conf']);

		$this->runPass();

		$this->assertSame([], $this->dnsblNat());
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_cert']);
	}

	/** The boot makes conf and certificate again every time; config.xml, which has not changed, is not written for that. */
	#[DataProvider('bootPasses')]
	public function testTheConfMadeAgainAtBootWritesNoConfig(bool $install): void
	{
		$this->arrange(['install' => $install, 'demand' => TRUE]);
		$this->runPass();
		$this->assertCount(1, array_filter($this->lifecycleWrites(), static fn (array $w): bool => $w[0] === self::NAT_WRITE), 'before-state: the first pass writes the NAT rules');
		unlink($GLOBALS['pfb']['dnsbl_conf']);
		unlink($GLOBALS['pfb']['dnsbl_cert']);
		$this->configWrites = [];
		$this->serviceEvents = [];

		$this->runPass();

		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_cert']);
		$this->assertCount(1, $this->events('restart_service'), 'the web server is restarted on the new conf');
		$this->assertSame([], $this->lifecycleWrites());
	}

	public function testBootResyncWithoutAConfRunsTheDemandRule(): void
	{
		// GIVEN the boot/install resync, no web server conf (nothing can be serving), no block answering with the VIP,
		// and a left-over DNSBL NAT rule beside the package's VIP
		$this->arrange(['install' => TRUE, 'served' => FALSE, 'demand' => FALSE]);
		config_set_path('nat/rule', [self::USER_NAT, self::dnsblNatRow()]);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'before-state: no conf');
		$this->assertNotSame([], $this->dnsblNat(), 'before-state: the DNSBL NAT exists');

		// WHEN the resync runs
		$this->runPass();

		// THEN the demand rule applied: the NAT and the package's VIP are gone
		$this->assertSame([self::USER_NAT], config_get_path('nat/rule'));
		$this->assertSame([], array_column(config_get_path('virtualip/vip', []), 'descr'));
	}

	public function testAnUnusableHeaderDoesNotServeButANormalizableHeaderAndAliasDo(): void
	{
		$this->arrange(['demand' => TRUE]);
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/header', '!!!');
		$this->runPass();
		$this->assertSame('', config_get_path('installedpackages/pfblockerngdnsbl/config/0/row/0/header'), 'apply strips header punctuation');
		$this->assertFalse($GLOBALS['pfb']['dnsbl_vip_demand'], 'no consumable feed row');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf']);

		config_set_path('installedpackages/pfblockerngdnsbl/config/0/aliasname', '!!!');
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/header', 'T1-a!');
		$this->runPass();
		$this->assertSame('', config_get_path('installedpackages/pfblockerngdnsbl/config/0/aliasname'), 'apply permits the empty alias suffix of DNSBL_');
		$this->assertSame('T1a', config_get_path('installedpackages/pfblockerngdnsbl/config/0/row/0/header'));
		$this->assertTrue($GLOBALS['pfb']['dnsbl_vip_demand'], 'the normalized feed header is consumable');
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
	}

	public function testAReservedDnsblipRowIsLoadedToTheVipAndKeepsTheVipServing(): void
	{
		// GIVEN a full update pass whose only feed row carries the reserved DNSBLIP header: the resolver still loads that row
		// and logs it to the VIP, so the row must demand the VIP and a live web server exactly as any other header does
		$this->arrange(['save' => FALSE, 'demand' => TRUE]);
		$this->publishTo(TRUE);
		$feed = "{$this->dir}/dnsblip-feed.txt";
		file_put_contents($feed, "reservedprobe3539.example.com\n");
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/url', $feed);
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row/0/header', 'DNSBLIP');

		// WHEN the apply pass runs
		$this->runPass();

		// THEN the manifest carries the DNSBLIP row as a feed that logs to the VIP
		$feeds   = json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE)['feeds'] ?? [];
		$dnsblip = array_values(array_filter($feeds, static fn (array $f): bool => ($f['feed'] ?? '') === 'DNSBLIP'));
		$this->assertCount(1, $dnsblip, 'the manifest carries the DNSBLIP feed');
		$this->assertSame('1', $dnsblip[0]['log_flag'] ?? NULL, 'the DNSBLIP feed logs to the VIP');
		// AND the row demands the VIP, so the marked auto-VIP, both port forwards and a live conf and certificate are in place
		$this->assertTrue($GLOBALS['pfb']['dnsbl_vip_demand'], 'the DNSBLIP row does not demand the VIP');
		$this->assertSame([PFB_AUTO_VIP_DESCR_V4], array_column(config_get_path('virtualip/vip', []), 'descr'));
		$this->assertSame(['80', '443'], array_map(static fn (array $row): string => $row['destination']['port'], $this->dnsblNat()));
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_cert']);
	}

	public function testBootTeardownRemovesTheMarkedAutoVipAndKeepsAManualVipAtTheSameAddress(): void
	{
		// GIVEN the boot/install resync with the package off (nothing may serve), the served state an older version left behind,
		// and a manual VIP at the auto-VIP's address, listed first so a delete that ignores the marker would take it
		$this->arrange(['install' => TRUE, 'enable' => FALSE, 'demand' => TRUE, 'served' => TRUE]);
		config_set_path('virtualip/vip', array_merge([[
			'mode' => 'ipalias', 'interface' => 'opt1', 'type' => 'single', 'subnet' => '172.16.53.1', 'subnet_bits' => '32',
			'descr' => 'manual VIP', 'uniqid' => 'manual4',
		]], config_get_path('virtualip/vip', [])));
		$this->assertSame(['manual VIP', PFB_AUTO_VIP_DESCR_V4], array_column(config_get_path('virtualip/vip', []), 'descr'), 'before-state');

		// WHEN the resync runs
		$this->runPass();

		// THEN the pass took the boot branch, and only the marked auto-VIP is removed: the manual VIP stays at its address
		$this->assertStringContainsString('Sync terminated during boot process.', $this->passLog());
		$this->assertSame(['manual VIP' => '172.16.53.1'], array_column(config_get_path('virtualip/vip', []), 'subnet', 'descr'));
	}

	public function testNoDemandHoldDoesNotReuseAConflictFromAnEarlierVipManagementPass(): void
	{
		$this->arrange(['save' => FALSE, 'served' => TRUE, 'demand' => TRUE, 'up' => FALSE]);
		file_put_contents("{$this->dir}/pfb_sync_receive.json", json_encode(['accepted_digest' => 'd']));
		PfbConfig::write('dnsbl/pfb_dnsvip_auto4', '192.168.53.1');
		PfbConfig::write('dnsbl/pfb_dnsvip4', '_vip_gone_missing');
		pfb_global();
		pfb_manage_dnsbl_vip('enabled');
		$conflict = 'DNSBL auto-VIP: the synced IPv4 address is not free on this node';
		$this->assertContains($conflict, pfb_sync_effective_findings(pfb_sync_effective_facts()));

		// No group needs the address now, but the previous generation still holds the live VIP.
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		$this->publishTo(TRUE);
		$this->runPass();

		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf'], 'the unconverged generation must keep the hold');
		$this->assertSame([], $this->events('stop_service'));
		$this->assertNotContains($conflict, pfb_sync_effective_findings(pfb_sync_effective_facts()));
		$this->assertSame([], pfb_sync_effective_facts()['vip_conflict']);
	}

	// ------------------------------------------------------------------------------------------
	// Received-policy suppression (issue #3674)
	// ------------------------------------------------------------------------------------------

	/**
	 * A node that sends in scope all to a manual target, accepted a policy receive, and whose stored auto-VIP id the pass will
	 * rewrite; $config (path => value) is stored before the receive.
	 */
	private function arrangeAcceptedReceiveInScopeAll(array $o, array $config = []): void
	{
		$this->arrange($o + ['demand' => TRUE]);
		foreach ($config as $path => $value) {
			config_set_path($path, $value);
		}
		config_set_path(self::DNSBL . '/pfb_dnsvip4', '');
		config_set_path('installedpackages/pfblockerngsync/config/0', [
			'varsynconchanges' => 'manual', 'varsynctimeout' => '5', 'syncscope' => 'all',
			'row' => [['varsyncdestinenable' => 'on', 'varsyncipaddress' => '192.0.2.10', 'varsyncport' => '443',
				'varsyncpassword' => 'target-pass', 'varsyncprotocol' => 'https', 'varsyncusername' => 'admin']],
		]);
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => pfb_sync_stored_sections() + [
			'pfblockerngsync' => ['config' => [0 => ['syncscope' => 'policy']]],
		]]);
		foreach ($result as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		$this->assertTrue(pfb_sync_receive_suppressed(), 'before-state: the accepted receive suppresses the send');
	}

	/**
	 * GIVEN that node
	 * WHEN the apply pass runs
	 * THEN its own VIP write, which the all payload carries, originates no sync on either send path
	 */
	public function testTheApplyOfAnAcceptedReceiveSendsNothingAfterItsOwnVipWrite(): void
	{
		$this->arrangeAcceptedReceiveInScopeAll([]);

		$this->runPass();

		$this->assertContains(self::VIP_WRITE, array_column($this->configWrites, 0), 'control: the apply wrote the VIP');
		$this->assertSame('_vipauto4', config_get_path(self::DNSBL . '/pfb_dnsvip4'), 'control: the apply rewrote the stored VIP id');
		$this->assertArrayNotHasKey('pfb_test_xmlrpc_connection', $GLOBALS, 'the apply of a received policy must not sync');
		config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'auto');
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'nor hand pfSense HA sync a pfBlockerNG path');
	}

	/** The boot resync writes the VIP id and returns before the sync step; pfSense HA sync, later, must not carry it either. */
	public function testTheBootResyncOfAnAcceptedReceiveHandsHaSyncNothingAfterItsOwnVipWrite(): void
	{
		$this->arrangeAcceptedReceiveInScopeAll(['install' => TRUE]);

		$this->runPass();

		$this->assertStringContainsString('Sync terminated during boot process.', $this->passLog(), 'control: the boot branch ran');
		$this->assertSame('_vipauto4', config_get_path(self::DNSBL . '/pfb_dnsvip4'), 'control: the resync rewrote the stored VIP id');
		config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'auto');
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'the resync of a received policy must not hand pfSense HA sync a pfBlockerNG path');
	}

	/** A pass the operator's own edit lifted the suppression for must send that edit: it absorbs nothing. */
	public function testAnOperatorEditAfterAnAcceptedReceiveIsSentByTheNextPass(): void
	{
		$this->arrangeAcceptedReceiveInScopeAll([]);
		config_set_path('installedpackages/pfblockernglistsv4/config/0/srcint', 'edited-by-the-operator');
		$this->assertFalse(pfb_sync_receive_suppressed(), 'before-state: the edit lifted the suppression');

		$this->runPass();

		$this->assertArrayHasKey('pfb_test_xmlrpc_connection', $GLOBALS, 'the operator edit must be sent');
	}

	/** The MaxMind failure abort returns after the VIP write and before the sync step; HA sync, later, must not carry it. */
	public function testAMaxMindAbortOfAnAcceptedReceiveHandsHaSyncNothingAfterItsOwnVipWrite(): void
	{
		$ip = 'installedpackages/pfblockerngipsettings/config/0';
		$this->arrangeAcceptedReceiveInScopeAll([], ["{$ip}/maxmind_account" => 'acct', "{$ip}/maxmind_key" => 'key']);
		$GLOBALS['pfb']['geoipshare'] = "{$this->dir}/geoip";
		$GLOBALS['pfb']['timeout']    = '/bin/false';	// the MaxMind download re-entry fails at once

		$this->runPass();

		$this->assertStringContainsString('MaxMind processing failed; update deferred.', $this->passLog(), 'control: the pass aborted');
		$this->assertSame('_vipauto4', config_get_path(self::DNSBL . '/pfb_dnsvip4'), 'control: the pass rewrote the stored VIP id');
		config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'auto');
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'the aborted apply of a received policy must not hand pfSense HA sync a pfBlockerNG path');
	}

	// ------------------------------------------------------------------------------------------
	// DNSBL switched off while unbound.conf cannot be saved
	// ------------------------------------------------------------------------------------------

	private const RESOLVER_CONF = "server:\nmodule-config: \"python validator iterator\"\npython:\npython-script: pfb_unbound.py\n";

	/** The real dnsbl_cache step of the package's script, with the folders of the test. This user is root in it. */
	private function dnsblCacheStep(string $unbound, string $group): string
	{
		$package = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng';
		$step = "PFB_SOURCED=1\n. " . escapeshellarg("{$package}/pfblockerng.sh") . "\n";
		foreach (['pfbchroot' => $this->dir, 'pfbpkgdir' => $package, 'pfbdb' => "{$this->dir}/db", 'dnsblarchive' => "{$this->dir}/archive.tar",
			'pathtar' => '/usr/bin/tar', 'errorlog' => "{$this->dir}/stage.log",
			'pfbowner' => (string) posix_geteuid(), 'pfbunbound' => $unbound, 'pfbgroup' => $group] as $name => $value) {
			$step .= $name . '=' . escapeshellarg($value) . "\n";
		}
		return $step . "dnsbl_cache \"\$2\"\n";
	}

	/** DNSBL was on, the Resolver runs with its module, and DNSBL is off in the settings now. The staging script is the real one. */
	private function arrangeSwitchedOff(bool $up): void
	{
		$this->arrange(['save' => FALSE, 'dnsbl' => FALSE, 'up' => $up]);
		$this->publishTo(TRUE);
		$this->modelMountedModule();
		$GLOBALS['pfb']['filter_configure_sync'] = '/bin/true';
		$this->accountingDatabase()->close();
		$GLOBALS['config']['unbound'] = ['enable' => '', 'python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound'];
		file_put_contents("{$this->dir}/unbound.conf", self::RESOLVER_CONF);
		foreach (['access_lists', 'host_entries', 'domainoverrides', 'remotecontrol'] as $name) {
			touch("{$this->dir}/{$name}.conf");	// what pfSense writes beside it
		}
		file_put_contents("{$this->dir}/stage.sh", "#!/bin/sh\n[ \"\$1\" = dnsbl_cache ] || exit 0\n" . $this->dnsblCacheStep('unbound', 'unbound'));
		chmod("{$this->dir}/stage.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/stage.sh";
		exec(escapeshellarg($GLOBALS['pfb']['script']) . ' dnsbl_cache stage 2>/dev/null');
		$this->assertFileExists("{$this->dir}/pfb_unbound.py", 'before: the module is there');
		@unlink((string) $GLOBALS['pfb_test_unbound_start_log']);
	}

	private function resolverStarts(): int
	{
		$log = (string) $GLOBALS['pfb_test_unbound_start_log'];
		return is_file($log) ? count((array) file($log)) : 0;
	}

	/** Neither works for root either. */
	private function refuseTheConf(string $where): void
	{
		if ($where === 'the new file') {
			touch("{$this->dir}/resolver");		// no folder can be made there
		} else {
			mkdir("{$this->dir}/resolver/unbound.bk/in", 0700, TRUE);	// no file can be renamed over it
		}
	}

	/** @return array<string,array{string}> */
	public static function refusedConfRows(): array
	{
		return ['the new file cannot be written' => ['the new file'], 'the new file cannot be put in place' => ['the backup']];
	}

	/** The old unbound.conf names the module: a Resolver that is stopped then, or that loses the file, does not start again. */
	#[DataProvider('refusedConfRows')]
	public function testARunningResolverKeepsRunningWhenDnsblIsSwitchedOffAndItsConfCannotBeSaved(string $where): void
	{
		$this->arrangeSwitchedOff(TRUE);
		$this->refuseTheConf($where);

		$this->runPass();

		$this->assertSame(self::RESOLVER_CONF, file_get_contents("{$this->dir}/unbound.conf"), 'the conf is the old one');
		$this->assertSame(0, $this->resolverStarts(), 'the Resolver is not restarted');
		$this->assertStringNotContainsString('Stopping Unbound', $this->passLog());
		$this->assertStringNotContainsString('Unmounting', $this->passLog(), 'the Resolver needs its Python folders');
		$this->assertFileExists("{$this->dir}/pfb_unbound.py", 'the conf still names the module');
		$errors = (string) file_get_contents($GLOBALS['pfb']['errlog']);
		$this->assertStringContainsString('The DNS Resolver configuration could not be saved', $errors);
		$this->assertStringContainsString('The DNS Resolver is not restarted and still blocks with DNSBL', $errors);
		$this->assertStringNotContainsString('DNSBL is disabled', $this->passLog(), 'it is not off yet');

		if ($where === 'the backup') {
			$this->refuseTheConf($where);	// the pass removed what was in the way
		}
		$this->runPass();
		$this->assertSame(0, $this->resolverStarts(), 'nor by an Update that cannot save it either');

		// The next Update that can save the file switches DNSBL off.
		rmdir_recursive("{$this->dir}/resolver");
		@unlink("{$this->dir}/resolver");
		$this->runPass();

		$this->assertStringNotContainsString('python', (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertGreaterThan(0, $this->resolverStarts(), 'the Resolver is restarted without the module');
		$this->assertFileDoesNotExist("{$this->dir}/pfb_unbound.py");
		$this->assertStringContainsString('Unmounting', $this->passLog());
		$this->assertStringContainsString('DNSBL is disabled', $this->passLog());
	}

	/** A Resolver that is down is started as before, and finds what its old conf names. */
	#[DataProvider('refusedConfRows')]
	public function testAStoppedResolverIsStartedWithWhatItsOldConfNames(string $where): void
	{
		$this->arrangeSwitchedOff(FALSE);
		$this->refuseTheConf($where);

		$this->runPass();

		$this->assertGreaterThan(0, $this->resolverStarts());
		$this->assertFileExists("{$this->dir}/pfb_unbound.py");
		$this->assertStringNotContainsString('Unmounting', $this->passLog());
		$this->assertStringContainsString('DNSBL is not switched off yet', (string) file_get_contents($GLOBALS['pfb']['errlog']));
	}

	/** With a conf that can be saved, one pass does all of it, and the next one leaves the Resolver alone. */
	public function testSwitchingDnsblOffTakesTheModuleAwayInOnePass(): void
	{
		$this->arrangeSwitchedOff(TRUE);

		$this->runPass();

		$this->assertStringNotContainsString('python', (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertGreaterThan(0, $starts = $this->resolverStarts());
		$this->assertFileDoesNotExist("{$this->dir}/pfb_unbound.py");
		$this->assertFileExists("{$this->dir}/pfb_unbound_include.inc", 'the hook stays');

		$this->runPass();
		$this->assertSame($starts, $this->resolverStarts());

		// With nothing to save, a folder that cannot be written changes nothing, also for a Resolver that is down.
		rmdir_recursive("{$this->dir}/resolver");
		$this->refuseTheConf('the new file');
		$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(FALSE);
		$this->runPass();
		$this->assertSame($starts, $this->resolverStarts());
	}

	/** Issue #6312: a conf that cannot be saved leaves the change pending. */
	#[DataProvider('refusedConfRows')]
	public function testSwitchingDnsblOffWhenItsConfCannotBeSavedStaysPending(string $where): void
	{
		$this->arrangeSwitchedOff(TRUE);
		$this->refuseTheConf($where);

		$this->runPass();

		$this->assertTrue(pfb_pending_changes(), 'DNSBL is still loaded, so the change is not applied');
		$this->assertSame(self::RESOLVER_CONF, (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertStringContainsString('still blocks with DNSBL', (string) file_get_contents($GLOBALS['pfb']['errlog']));

		rmdir_recursive("{$this->dir}/resolver");
		@unlink("{$this->dir}/resolver");
		$this->runPass();

		$this->assertFalse(pfb_pending_changes(), 'the Update that saved the conf applied the change');
		$this->assertStringNotContainsString('python', (string) file_get_contents("{$this->dir}/unbound.conf"));
	}

	// ------------------------------------------------------------------------------------------
	// A block answers with the VIP, and there is no IPv4 VIP
	// ------------------------------------------------------------------------------------------

	private const NO_VIP4 = 'The DNSBL block page is not served: there is no IPv4 VIP';

	/** @return array<string,array{bool}> */
	public static function noIpv4VipRows(): array
	{
		return ['automatic VIPs, no IPv4 address is free' => [TRUE], 'manual VIPs, only an IPv6 one is selected' => [FALSE]];
	}

	/** DNSBL goes on blocking with the null address. Nothing is made with an empty address, and the log says why. */
	#[DataProvider('noIpv4VipRows')]
	public function testWithoutAnIpv4VipNothingIsServedAndDnsblGoesOnBlocking(bool $auto): void
	{
		// Before: served at the VIP
		$this->arrange(['served' => TRUE, 'demand' => TRUE, 'up' => TRUE]);
		$this->modelMountedModule();
		$this->runPass();
		$this->assertPortsAliasAndFloatingRules(TRUE, 'before');
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
		$this->assertSame(['172.16.53.1', ''], $this->moduleVips(), 'before: a blocked name gets the VIP');
		$this->assertStringNotContainsString(self::NO_VIP4, $this->passLog());
		$before = [config_get_path('virtualip/vip'), config_get_path(self::DNSBL . '/pfb_dnsvip4')];

		// The IPv4 VIP goes, an IPv6 one is there
		$v6 = ['mode' => 'ipalias', 'interface' => $auto ? 'opt1' : 'opt-double', 'type' => 'single', 'subnet' => 'fd00:53:53:53:53:53:53:1',
			'subnet_bits' => '128', 'descr' => $auto ? PFB_AUTO_VIP_DESCR_V6 : 'my own', 'uniqid' => '_test_6'];
		config_set_path('virtualip/vip', [$v6]);
		config_set_path(self::DNSBL . '/pfb_dnsvip4', '');
		config_set_path(self::DNSBL . '/pfb_dnsvip6', '_vip_test_6');
		$GLOBALS['pfb_test_vip_list'] = ['_vip_test_6' => $v6['subnet']];
		$GLOBALS['pfb_test_configured_subnets'] = ['172.16.0.0/12', '192.168.0.0/16', '10.0.0.0/8'];
		if (!$auto) {
			PfbConfig::write('dnsbl/pfb_dnsvip_auto', '');
			PfbConfig::write('dnsbl/dnsbl_interface', 'opt-double');
		}
		file_put_contents($GLOBALS['pfb']['log'], '');
		try {
			$this->runPass();
		} finally {
			unset($GLOBALS['pfb_test_configured_subnets'], $GLOBALS['pfb_test_vip_list']);
		}

		$this->assertSame(PfbToggle::On, $GLOBALS['pfb']['dnsbl'], 'DNSBL stays on');
		$this->assertSame('pfb_unbound', config_get_path('unbound/python_script'), 'the Resolver runs the module');
		$this->assertSame(['0.0.0.0', '::'], $this->moduleVips(), 'a blocked name gets the null address');
		$this->assertSame([], $this->dnsblNat());
		$this->assertFileDoesNotExist($GLOBALS['pfb']['dnsbl_conf'], 'no web server configuration without an address');
		$this->assertSame([], array_slice($this->events('restart_service'), 1), 'the web server is not started again');
		$this->assertNotSame([], $this->events('stop_service'));
		$this->assertPortsAliasAndFloatingRules(FALSE, 'no IPv4 VIP');
		$this->assertNotContains('pfB_DNSBL_VIPs', array_column(config_get_path('aliases/alias', []), 'name'));
		$this->assertStringContainsString(self::NO_VIP4, $this->passLog());
		if (!$auto) {
			$this->assertStringContainsString('DNSBL: an IPv4 VIP is required, an IPv6 VIP alone cannot serve the block page', $this->passLog());
		}

		// The IPv4 VIP is back: served again
		config_set_path('virtualip/vip', $before[0]);
		config_set_path(self::DNSBL . '/pfb_dnsvip4', $before[1]);
		config_set_path(self::DNSBL . '/pfb_dnsvip6', '');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		PfbConfig::write('dnsbl/dnsbl_interface', 'opt1');
		$this->runPass();
		$this->assertSame(['172.16.53.1', ''], $this->moduleVips());
		$this->assertPortsAliasAndFloatingRules(TRUE, 'after');
		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf']);
	}

	/** @return array{string,string} what the module answers a blocked A and AAAA with, from its settings */
	private function moduleVips(): array
	{
		$ini = (string) file_get_contents($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertSame(1, preg_match('/^dnsbl_ipv4\t= (.*)\ndnsbl_ipv6\t= (.*)$/m', $ini, $found), $ini);
		return [$found[1], $found[2]];
	}

	/** A web server that is held for the lists still in use has no rule without an address either. */
	public function testAHeldWebServerWhoseVipIsGoneHasNoRuleWithoutAnAddress(): void
	{
		$this->arrange(['served' => TRUE, 'demand' => FALSE, 'up' => FALSE]);
		config_set_path('virtualip/vip', []);

		$this->runPass();

		$this->assertFileExists($GLOBALS['pfb']['dnsbl_conf'], 'the web server is held');
		$this->assertPortsAliasAndFloatingRules(FALSE, 'held without a VIP');
	}

	// ------------------------------------------------------------------------------------------
	// The DNS Resolver switched off and on again with DNSBL on (issue #6207)
	// ------------------------------------------------------------------------------------------

	/** DNSBL runs with every file in place, the staging script is the real one, and its calls are noted. */
	private function arrangeRunningModule(): void
	{
		$this->arrangeEveryDataFile();
		foreach (['access_lists', 'host_entries', 'domainoverrides', 'remotecontrol'] as $name) {
			touch("{$this->dir}/{$name}.conf");	// what pfSense writes beside it
		}
		file_put_contents("{$this->dir}/unbound.conf", self::RESOLVER_CONF);
		file_put_contents("{$this->dir}/stage.sh", "#!/bin/sh\n[ \"\$1\" = dnsbl_cache ] || exit 0\necho \"\$2\" >> " . escapeshellarg("{$this->dir}/stage.calls")
			. "\n[ \"\$2\" != save ] || exit 0\n" . $this->dnsblCacheStep((string) posix_geteuid(), (string) posix_getegid()));
		chmod("{$this->dir}/stage.sh", 0755);
		$GLOBALS['pfb']['script'] = "{$this->dir}/stage.sh";
		$this->nextPass();
		$this->assertSame('left alone', $this->nextPass(), 'before: nothing changes');
		$this->assertSame('pfb_unbound', config_get_path('unbound/python_script'), 'before: the Resolver loads the module');
		@unlink((string) $GLOBALS['pfb_test_unbound_start_log']);
	}

	private function switchResolverOff(): void
	{
		unset($GLOBALS['config']['unbound']['enable']);
		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
	}

	/** What pfSense starts Unbound with: the script when it is named and its file is there, else none. The hook mounts what the module needs. */
	private function assertUnboundStartsWithTheModule(): void
	{
		$this->assertTrue(config_path_enabled('unbound', 'python'));
		$this->assertSame(['pre_validator', 'pfb_unbound'], [config_get_path('unbound/python_order'), config_get_path('unbound/python_script')]);
		foreach (['pfb_unbound.py', 'pfb_dnsbl_regex_rules.py', 'dnsbl_psl', 'pfb_unbound_include.inc'] as $file) {
			$this->assertFileExists("{$this->dir}/{$file}");
			$this->assertTrue(pfb_own_file("{$this->dir}/{$file}"), $file);
		}
		foreach (self::DATA_FILES as $key) {
			$this->assertTrue(pfb_own_file($GLOBALS['pfb'][$key]), $key);
		}
	}

	/** An Update with the Resolver off keeps DNSBL ready, with the changes of today, so it blocks from the first query after the Resolver is on. */
	public function testAnUpdateWithTheResolverOffKeepsDnsblReadyForItsNextStart(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		config_set_path(self::DNSBL . '/whitelist', base64_encode('other.example.org'));
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/custom', base64_encode("blocked.example\nnew.example\n"));
		file_put_contents("{$this->dir}/pfb_dnsbl.reload", '');

		$this->nextPass();

		$this->assertUnboundStartsWithTheModule();
		$this->assertStringContainsString('other.example.org', (string) file_get_contents($GLOBALS['pfb']['unbound_py_wh']));
		$this->assertStringContainsString("\nmodule-config: \"python validator iterator\"\n", (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertStringContainsString('python-script: pfb_unbound.py', (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame(0, $this->resolverStarts(), 'a Resolver that is off is not started');

		// More Updates change nothing, also when the package brought a new module that no Resolver has loaded yet.
		$GLOBALS['pfb']['unbound_py_module_applied'] = "{$this->dir}/none.applied";
		$GLOBALS['pfb']['unbound_py_module_src'] = ["{$this->dir}/pfb_unbound.py"];
		$this->configWrites = [];
		$this->assertSame('left alone', $this->nextPass());
		$this->assertSame('left alone', $this->nextPass());
		$this->assertSame([], $this->configWrites);

		// The Resolver is on again: the module is loaded at its start, and the scheduled check finds nothing to do.
		$GLOBALS['config']['unbound']['enable'] = '';
		pfb_global();
		$this->assertTrue(pfb_unbound_py_mode_active());
		$this->assertFalse(pfb_dnsbl_module_file_gone($GLOBALS['pfb']));
	}

	/** 'dnsbl_python_unmount' is set only by an Update that takes the module out of the settings: any other one runs without it. */
	public function testARestartWithTheResolverOffRaisesNoWarningWithoutAnUnmount(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);
		$warnings = [];
		set_error_handler(static function (int $no, string $message) use (&$warnings): bool {
			$warnings[] = $message;
			return TRUE;
		}, E_WARNING);
		try {
			pfb_stop_start_unbound('');
		} finally {
			restore_error_handler();
		}

		$this->assertSame(0, $this->resolverStarts(), 'a Resolver that is off is not started');
		$this->assertNotContains('Undefined array key "dnsbl_python_unmount"', $warnings);
	}

	/** A box an earlier version has taken the module from, or where DNSBL is new, gets it while the Resolver is off. */
	public function testAnUpdateWithTheResolverOffPutsTheModuleBackOnce(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		$this->withoutTheScript();

		$this->nextPass();

		$this->assertUnboundStartsWithTheModule();
		$this->assertSame(0, $this->resolverStarts());
		$this->configWrites = [];
		$this->assertSame('left alone', $this->nextPass());
		$this->assertSame([], $this->configWrites);
	}

	/** What an Update of an earlier version left with the Resolver off. */
	private function withoutTheScript(): void
	{
		unset($GLOBALS['config']['unbound']['python']);
		config_set_path('unbound/python_order', '');
		config_set_path('unbound/python_script', '');
		file_put_contents("{$this->dir}/unbound.conf", "server:\nmodule-config: \"validator iterator\"\n");
	}

	/** @return array<string,array{callable}> */
	public static function dnsblEndsRows(): array
	{
		return [
			'DNSBL is switched off'       => [static fn () => PfbConfig::write('dnsbl/pfb_dnsbl', '')],
			'pfBlockerNG is switched off' => [static fn () => config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '')],
			'the package is removed'      => [static function (): void { $GLOBALS['pfb']['install'] = TRUE; }],
		];
	}

	/** With the Resolver off, DNSBL ends as with it on: nothing names the module, and its file is gone. */
	#[DataProvider('dnsblEndsRows')]
	public function testDnsblEndsWhileTheResolverIsOff(callable $end): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		$this->nextPass();
		$this->assertUnboundStartsWithTheModule();

		$end();
		$this->nextPass();

		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertSame('', config_get_path('unbound/python_script'));
		$this->assertStringNotContainsString('python', (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertFileDoesNotExist("{$this->dir}/pfb_unbound.py");
		$this->assertSame(0, $this->resolverStarts());
	}

	/** A script of the administrator's own stays while the Resolver is off, and no Update is started for it when it is on. */
	public function testAScriptOfTheAdministratorsOwnStays(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		config_set_path('unbound/python_script', 'mine');

		$this->nextPass();

		$this->assertSame('mine', config_get_path('unbound/python_script'));
		$this->assertTrue(config_path_enabled('unbound', 'python'));
		$GLOBALS['config']['unbound']['enable'] = '';
		pfb_global();
		$this->assertFalse(pfb_dnsbl_module_file_gone($GLOBALS['pfb']));
	}

	/** An Update that finds the Resolver off under pfB-DNS gives the module its place back, not the observer. */
	public function testAnUpdateThatEndsPfbDnsForAResolverThatIsOffLeavesTheModule(): void
	{
		$this->arrangeRunningModule();
		$snapshot = [];
		foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$snapshot[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns_saved', base64_encode((string) json_encode($snapshot)));
		config_set_path('unbound/active_interface', 'lo0');
		config_set_path('unbound/python_script', PFB_DNS_PROXY_OBSERVER);
		$this->switchResolverOff();

		$this->nextPass();

		$this->assertNull(pfb_dns_proxy_saved(), 'pfB-DNS gave the Resolver back');
		$this->assertUnboundStartsWithTheModule();
	}

	/** @return array<string,array{array<string,string>}> */
	public static function noScriptRows(): array
	{
		return [
			'Python is on without a name'         => [['python' => '', 'python_order' => 'pre_validator', 'python_script' => '']],
			'Python is off, another name is left' => [['python_order' => 'pre_validator', 'python_script' => 'mine']],
		];
	}

	/** Unbound runs no script in these states, so there is none of the administrator's own to keep. */
	#[DataProvider('noScriptRows')]
	public function testDnsblGetsReadyWhereTheResolverRunsNoScript(array $unbound): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		$this->withoutTheScript();
		$GLOBALS['config']['unbound'] = $unbound;

		$this->nextPass();

		$this->assertUnboundStartsWithTheModule();
	}

	/** Each Update with other lists makes a new folder for them. With the Resolver off nothing reads the earlier ones: they go before the archive is written. */
	public function testChangingListsLeaveOneFolderAndOneInTheArchive(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		config_set_path('system/use_mfs_tmpvar', '');
		config_set_path('system/earlyshellcmd', ['/usr/bin/true']);
		$archive = "{$this->dir}/archive.tar";
		$GLOBALS['pfb']['dnsblarchive'] = $archive;
		// The save runs too
		$script = str_replace("[ \"\$2\" != save ] || exit 0\n", '', (string) file_get_contents($GLOBALS['pfb']['script']), $replaced);
		$this->assertSame(1, $replaced);
		file_put_contents($GLOBALS['pfb']['script'], $script);

		$seen = [];
		foreach (['one', 'two', 'three'] as $name) {
			config_set_path('installedpackages/pfblockerngdnsbl/config/0/custom', base64_encode("{$name}.example\n"));
			unlink("{$GLOBALS['pfb']['dnsdir']}/T1_custom.txt");	// as a Save of the group does
			$this->nextPass();

			$paths = pfb_unbound_py_manifest_raw_paths($GLOBALS['pfb']['unbound_py_sources']);
			$this->assertCount(1, $paths);
			$this->assertStringContainsString("{$name}.example", (string) file_get_contents($paths[0]), 'the lists of this Update');
			$folder = dirname($paths[0]);
			$this->assertNotContains($folder, $seen, 'a new folder');
			$seen[] = $folder;
			$this->assertSame([realpath($folder)], array_map('realpath', glob("{$this->dir}/pfb_py_raw*", GLOB_ONLYDIR)), "after {$name}");
			exec('bsdtar -tPf ' . escapeshellarg("{$archive}.zst"), $names, $status);
			$this->assertSame(0, $status);
			preg_match_all('~/pfb_py_raw\.[0-9a-f]{32}(?=/)~', implode("\n", $names), $found);
			$this->assertSame(['/' . basename($folder)], array_values(array_unique($found[0])), "in the archive after {$name}");
			$names = [];
		}
	}

	/** Something may still read the earlier lists while Unbound runs, or while pfB-DNS hosts the module: nothing is removed. */
	#[DataProvider('readerRows')]
	public function testEarlierListsStayWhileSomethingMayReadThem(bool $unbound): void
	{
		$this->arrangeRunningModule();
		$old = "{$this->dir}/pfb_py_raw." . str_repeat('a', 32);
		mkdir($old);
		$this->switchResolverOff();
		pfb_global();
		if ($unbound) {
			$GLOBALS['pfb_test_process_running']['unbound'] = self::resolverProcess(TRUE);	// started again by something else
		} else {
			$saved = ['active_interface' => ['present' => FALSE, 'value' => NULL], 'enablessl' => ['present' => FALSE, 'value' => NULL],
				'custom_options' => ['present' => FALSE, 'value' => NULL]];
			PfbConfig::writeSystem('dns/pfb_dns_saved', base64_encode((string) json_encode($saved)));
			$this->assertTrue(pfb_dns_proxy_hosts_module(), 'before: pfB-DNS hosts the module');
		}

		pfb_reload_unbound('');
		$this->assertDirectoryExists($old);

		$GLOBALS['pfb_test_process_running']['unbound'] = FALSE;
		PfbConfig::writeSystem('dns/pfb_dns_saved', '');
		pfb_reload_unbound('');
		$this->assertDirectoryDoesNotExist($old, 'with no reader it goes');
	}

	/** @return array<string,array{bool}> */
	public static function readerRows(): array
	{
		return ['Unbound still runs' => [TRUE], 'pfB-DNS hosts the module' => [FALSE]];
	}

	/** With /var on a RAM disk, lists built while the Resolver is off are archived too: a reboot does not bring older ones back. */
	public function testListsBuiltWithTheResolverOffAreArchivedForTheRamDisk(): void
	{
		$this->arrangeRunningModule();
		$this->switchResolverOff();
		config_set_path('system/use_mfs_tmpvar', '');
		config_set_path('system/earlyshellcmd', ['/usr/bin/true']);
		$GLOBALS['pfb']['dnsblarchive'] = "{$this->dir}/archive.tar";
		touch("{$this->dir}/archive.tar.zst");
		$this->nextPass();
		$this->nextPass();
		file_put_contents("{$this->dir}/stage.calls", '');
		$this->nextPass();
		$this->assertStringNotContainsString('save', (string) file_get_contents("{$this->dir}/stage.calls"), 'before: nothing new to archive');

		config_set_path(self::DNSBL . '/whitelist', base64_encode('other.example.org'));
		$this->nextPass();

		$this->assertStringContainsString("save\n", (string) file_get_contents("{$this->dir}/stage.calls"));
	}

	/** A box that is in this state already: the scheduled check itself starts one Update, and that puts the module back. */
	public function testTheScheduledCheckPutsTheModuleBack(): void
	{
		$this->arrangeRunningModule();
		$this->withoutTheScript();
		foreach (['pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '1', 'pfb_schedule_hour' => '1', 'pfb_schedule_minute' => '0'] as $key => $value) {
			config_set_path("installedpackages/pfblockerng/config/0/{$key}", $value);
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/row', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config/0/cron', 'EveryDay');
		$GLOBALS['pfb']['extraslog'] = "{$this->dir}/extras.log";
		pfb_global();

		$this->realScheduledCheck();

		$this->assertUnboundStartsWithTheModule();
		$this->assertGreaterThan(0, $starts = $this->resolverStarts(), 'the Resolver is restarted with it');
		$this->realScheduledCheck();
		$this->assertSame($starts, $this->resolverStarts(), 'once');
	}

	/** The scheduled check with its own Update; only the jobs beside it are stand-ins. */
	private function realScheduledCheck(): void
	{
		set_error_handler(static fn (int $no, string $message): bool => str_starts_with($message, 'link('));
		try {
			pfblockerng_tick([], static function (): void {}, NULL, 5.0, static function (): void {}, NULL, 5.0,
				static fn (string $_job, string $_argument = ''): bool => TRUE);
		} finally {
			restore_error_handler();
		}
	}
}
