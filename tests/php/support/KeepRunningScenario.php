<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/DnsProxyReadySeedTrait.php';

/**
 * issue #3566 -- the box a package upgrade leaves behind, as real files under one directory: a moved Resolver (the snapshot), a
 * proxy that serves, its rc script, the gateway binary the package installs and the gateway's record of the binary it runs, a
 * pending-restart marker or none. krApply() makes one such state, quiet by default (nothing differs, so nothing restarts) and
 * changed only by what a scenario names; the service calls pfSense would get are recorded.
 *
 * Used by the in-process tests and by support/KeepRunningWorker.php, which runs the same state under a pkg(8) ancestor.
 */
trait KeepRunningScenario
{
	use DnsProxyReadySeedTrait;

	private string $krDir = '';
	private string $krProxyDir = '';
	/** @var list<array{string,string}> the service calls the proxy got, in order: [function, service] */
	private array $krCalls = [];

	private function krSeed(string $dir): void
	{
		$this->krDir = $dir;
		$this->krProxyDir = "{$dir}/dns_proxy";
		mkdir("{$dir}/dnsdir", 0777, TRUE);
		$this->krPsDouble();
		$GLOBALS['pfb_test_ps_output'] = "{$dir}/gateway.ps";
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'] ?? [], [
			'dnsbldir' => $dir, 'dbdir' => $dir, 'dnsdir' => "{$dir}/dnsdir", 'dnsbl_file' => "{$dir}/pfb_dnsbl",
			'dnsbl_cache' => "{$dir}/pfb_py_cache.sqlite", 'unbound_py_count' => "{$dir}/pfb_py_count",
			'unbound_py_sources' => "{$dir}/pfb_py_sources.json", 'unbound_py_rawdir' => "{$dir}/pfb_py_raw",
			'unbound_py_reject_stats' => "{$dir}/pfb_py_reject_stats.json", 'dnsbl_unlock' => "{$dir}/dnsbl_unlock",
			'chroot_cmd' => '/bin/echo', 'dnsbl_python_unmount' => FALSE,
			'enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'dnsbl' => PfbToggle::On, 'save' => TRUE,
			'keep' => PfbToggle::On, 'install' => FALSE, 'errlog' => "{$dir}/error.log", 'log' => "{$dir}/pfblockerng.log",
			'php' => PHP_BINARY, 'ps' => "{$dir}/ps",
			'dns_proxy_restart_pending' => "{$dir}/restart.pending", 'dns_proxy_gateway_applied' => "{$dir}/gateway.sha256",
			'dns_proxy_ctl' => "{$dir}/ctl.sock", 'dns_proxy_rc_kept' => "{$dir}/rc.kept", 'dns_proxy_log' => "{$dir}/dns_proxy.log",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['g']['varrun_path'] = $dir;
		$GLOBALS['pfb_test_process_running'] = ['unbound' => FALSE];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		unset($GLOBALS['pfb_test_rcfile_writes'], $GLOBALS['pfb_test_rcfiles'], $GLOBALS['pfb_test_try_lock_fail']);
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		// The Resolver the proxy took over listened on lan: configured, up and addressed, so a healthy start has no warning to report
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => ''];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$this->krCalls = [];
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE);
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service): void {
			$this->krCalls[] = [$fn, $service];
			// A stopped proxy is gone: no pidfile, no marker, no control socket
			if ($fn === 'stop_service') {
				$this->clearProxyFiles();
				unset($GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid']);
			}
			// A started or restarted proxy is up at once, as the readiness wait's first probe finds it
			if ($fn !== 'stop_service') {
				$this->proxyServes();
				$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
				$this->seedRunningGateway();
			}
		};
		// #4303: a running Core starts, restarts and stops pfB-DNS in-process (RestartDNS, recorded as an "rc restart" of Core's script,
		// whose flags it serves), and a Core that is down starts it with itself; a script without the gateway stops it
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params): array {
			return ($method === 'RestartDNS' && ($GLOBALS['pfb_test_mwexec_hook'])(PFB_DNS_PROXY_RCFILE . ' restart') === 0)
			    ? ['status' => 200, 'body' => [], 'error' => NULL] : ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
		};
		$GLOBALS['pfb_test_mwexec_hook'] = function (string $command): int {
			if ($command !== PFB_DNS_PROXY_RCFILE . ' restart' && ($command !== PFB_DNS_PROXY_RCFILE . ' start' || isvalidpid(PFB_DNS_PROXY_PIDFILE))) {
				return 0;
			}
			$this->krCalls[] = ['rc restart', 'pfb_core'];
			if (pfb_dns_proxy_rc_command() === '') {
				$this->clearProxyFiles();
				return 0;
			}
			$this->proxyServes();
			$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
			$this->seedRunningGateway();
			return 0;
		};
	}

	/** The globals krSeed() touches, for a test's setUp()/tearDown() to save and restore. */
	private static function krGlobals(): array
	{
		return [
			'pfb', 'config', 'g', 'pfb_test_process_running', 'pfb_test_valid_pids', 'pfb_test_service_calls', 'pfb_test_service_hook',
			'pfb_test_rcfile_writes', 'pfb_test_rcfiles', 'pfb_test_rcfile_dir', 'pfb_test_try_lock_fail', 'pfb_test_file_notices',
			'pfb_test_interface_ip', 'pfb_test_interface_info', 'pfb_test_interfaces', 'pfb_test_configured_ipv6',
			
			'pfb_test_ps_output', 'pfb_test_mwexec', 'pfb_test_mwexec_hook', 'pfb_test_core_call',
		];
	}

	/** The `ps` the code under test runs ($pfb['ps']): the gateway's single-pid list (-ww -o args= -p PID) answers from gateway.ps, the PID command line rows the seed helpers write there, exit 1 with no output when the pid is absent; any other list exits 2. */
	private function krPsDouble(): void
	{
		$gw = escapeshellarg("{$this->krDir}/gateway.ps");
		file_put_contents("{$this->krDir}/ps", "#!/bin/sh\ncase \"\$*\" in\n'-ww -o args= -p '[0-9]*) [ \$# -eq 5 ] || exit 2; [ -f {$gw} ] || exit 1; awk -v p=\"\$5\" '\$1 == p { sub(/^[^ ]+ /, \"\"); print; found = 1 } END { exit(found ? 0 : 1) }' {$gw} ;;\n*) exit 2 ;;\nesac\n");
		chmod("{$this->krDir}/ps", 0755);
	}

	/**
	 * The scenario's state. Keys (defaults make a quiet box):
	 *   snapshot  bool            the Resolver is moved aside (pfB-DNS on); FALSE = pfB-DNS off
	 *   proxy     serves | dead
	 *   rc        same | stale | python_decider   the rc script on disk equals what the next pass writes | differs from it | is the launch line of the package before the single-binary cutover
	 *   marker    ?string         the pending-restart marker's content, NULL = none
	 *   gateway   equal | equal_one_of_two | different | absent | unreadable | none
	 *             the record of the binary the gateway runs against the installed pfb-dns binaries (none = nothing installed)
	 *   ctl       ?string         the control socket's path, NULL = nobody listens
	 *   dot       bool            a DoT listener on lan (192.0.2.1:853) is configured
	 *   port      ?string         the plain DNS port the rc script is written with (unbound/port), NULL = 53
	 *   lan       ?string         the IPv4 address lan has when the NEXT pass runs; the rc script on disk was written with 192.0.2.1, NULL = it still has it
	 *   lan6      ?string         the IPv6 address lan has when the next pass runs (the rc script on disk was written with none), NULL = none
	 */
	private function krApply(array $s): void
	{
		// serving: the Unbound backend answers too, so a full confirmation can pass; a worker passes FALSE, and its package rows prove a deferred pass needs no confirmation
		$s += ['snapshot' => TRUE, 'proxy' => 'serves', 'rc' => 'same', 'marker' => NULL, 'gateway' => 'equal', 'ctl' => NULL, 'serving' => TRUE, 'dot' => FALSE, 'port' => NULL, 'lan' => NULL, 'lan6' => NULL];
		// The rc script bakes the control socket's path in: it is set before the script is written
		if ($s['ctl'] !== NULL) {
			$GLOBALS['pfb']['dns_proxy_ctl'] = $s['ctl'];
		}
		if ($s['port'] !== NULL) {
			config_set_path('unbound/port', $s['port']);
		}
		if ($s['snapshot']) {
			$keys = [];
			foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
				$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
			}
			config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_saved', base64_encode((string) json_encode($keys)));
		}
		if ($s['proxy'] === 'serves') {
			$this->proxyServes();
			$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
		} elseif ($s['proxy'] === 'lives') {
			// Alive, and never publishing its marker: a listener that failed to start
			$this->proxyLivesButNeverServes();
			$GLOBALS['pfb_test_valid_pids']['/var/run/pfb_core_daemon.pid'] = TRUE;
		} else {
			$this->clearProxyFiles();
		}
		if ($s['serving']) {
			// The Unbound backend answers, and a gateway that serves forwards to it: a full confirmation needs both
			$this->seedUnbound();
			if ($s['proxy'] === 'serves') {
				$this->seedRunningGateway();
			}
		}
		if ($s['dot']) {
			$this->krEnableDot();
		}
		if ($s['rc'] === 'same' || $s['rc'] === 'python_decider') {
			pfb_core_service();
		}
		if ($s['rc'] === 'python_decider') {
			$this->krOldPythonDeciderLine();
		} elseif ($s['rc'] === 'stale') {
			file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n# the rc script an older package wrote\n");
		}
		if ($s['lan'] !== NULL) {
			$GLOBALS['pfb_test_interface_ip'] = ['lan' => $s['lan']];
		}
		if ($s['lan6'] !== NULL) {
			$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => $s['lan6']];
		}
		if ($s['marker'] !== NULL) {
			file_put_contents($GLOBALS['pfb']['dns_proxy_restart_pending'], "{$s['marker']}\n");
		}
		$this->krGateway($s['gateway']);
	}

	/** Rewrite the generated rc script's launch line into the one the package before the single-binary cutover wrote: the Python decider after `--`. */
	private function krOldPythonDeciderLine(): void
	{
		$text = (string) file_get_contents(PFB_DNS_PROXY_RCFILE);
		$text = str_replace(' --module-dir /var/unbound --unbound-conf', ' --unbound-conf', $text);
		$text = (string) preg_replace(
			"/(--ready-file '[^']*')/",
			'$1 -- /usr/local/pkg/pfblockerng/pfb_python.sh -u /usr/local/pkg/pfblockerng/dns_proxy/pfb_dns_proxy.py --decision-fd 3 --module-dir /var/unbound --user unbound',
			$text,
			1
		);
		file_put_contents(PFB_DNS_PROXY_RCFILE, $text);
	}

	/** A DoT listener on lan (192.0.2.1:853), configured as pfB-DNS on DNS > General configures it: the gateway's log decides whether it is reported. */
	private function krEnableDot(): void
	{
		// A stored plain interface list: without one, the one-time seed (pfb_dns_proxy_seed_values()) turns DoT off
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_interface', 'lan');
		PfbConfig::write('dns/pfb_dns_name', 'fw.example.lan');
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot', 'on');
		config_set_path('installedpackages/pfblockerngdns/config/0/pfb_dns_dot_interface', 'lan');
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot_port', '853');
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
	}

	private function krGateway(string $mode): void
	{
		$record = $GLOBALS['pfb']['dns_proxy_gateway_applied'];
		$installed = ['freebsd-amd64' => 'gateway binary, amd64'];
		if ($mode === 'equal_one_of_two' || $mode === 'different') {
			$installed['freebsd-arm64'] = 'gateway binary, arm64';
		}
		if ($mode !== 'none') {
			foreach ($installed as $arch => $bytes) {
				mkdir("{$this->krProxyDir}/bin/{$arch}", 0777, TRUE);
				file_put_contents("{$this->krProxyDir}/bin/{$arch}/pfb-dns", $bytes);
			}
		}
		$hash = hash('sha256', 'gateway binary, ' . ($mode === 'equal_one_of_two' ? 'arm64' : 'amd64'));
		match ($mode) {
			'equal', 'equal_one_of_two' => file_put_contents($record, "{$hash}\n"),
			'different', 'none' => file_put_contents($record, str_repeat('0', 64) . "\n"),
			'unreadable' => mkdir($record),
			'absent' => NULL,
		};
	}

	private function krEnsure(): bool
	{
		return pfb_dns_proxy_ensure_running($this->krProxyDir);
	}

	/** The cron tick with every scheduled job behind a seam, so only its pfB-DNS check acts; its ledger and state stay under krDir. $apply runs a pending apply it dispatches. */
	private function krTick(array $ps = [], ?callable $core = NULL): void
	{
		$GLOBALS['pfb']['schedule_state_dir'] = $this->krDir;
		$GLOBALS['pfb']['runlog'] = "{$this->krDir}/run.log";
		$GLOBALS['pfb']['extraslog'] = "{$this->krDir}/extras.log";
		$GLOBALS['pfb']['pending_marker'] = "{$this->krDir}/pfb_pending_changes";
		// The tick ends with pfb_log_mgmt(), which reads these back through pfb_global(): a stored value each, so that it has nothing to warn about
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '0');
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsport', '8081');
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0/pfb_dnsport_ssl', '8443');
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		// Core is not running here: the tick's calls to it are unanswered, so nothing is started
		pfblockerng_tick(
			$ps, static function (): void {}, NULL, 5.0, static function (): void {}, NULL, 5.0,
			static fn (): ?string => NULL,
			$core ?? static fn (): array => ['status' => 0, 'body' => NULL, 'error' => 'no Core in this test']
		);
	}

	private function krMarker(): ?string
	{
		$text = @file_get_contents($GLOBALS['pfb']['dns_proxy_restart_pending']);
		return $text === FALSE ? NULL : rtrim($text, "\n");
	}

	private function krLog(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']) . (string) @file_get_contents($GLOBALS['pfb']['errlog']);
	}

	/** @return list<string> the calls the proxy got, as "function service" */
	private function krProxyCalls(): array
	{
		return array_map(static fn (array $call): string => "{$call[0]} {$call[1]}", array_values(array_filter($this->krCalls, static fn (array $call): bool => $call[1] === 'pfb_dns_proxy' || $call[1] === 'pfb_core')));
	}
}
