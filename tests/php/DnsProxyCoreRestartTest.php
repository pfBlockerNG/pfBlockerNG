<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';
require_once __DIR__ . '/support/ProcessRunner.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- Core hosts pfB-DNS and is the truth of whether it serves. While Core runs, every start, restart and stop of pfB-DNS
 * is RestartDNS with the flags of the script pfb_core_service() just wrote (none stop it), whoever asks: an apply, the tick, a page,
 * Core's own Update. Core's rc script starts pfB-DNS only with Core itself, when Core does not run. Core's script is always written,
 * and only the gateway's own flags decide whether the gateway restarts.
 */
#[CoversFunction('pfb_dns_proxy_core_restart')]
#[CoversFunction('pfb_core_service')]
#[CoversFunction('pfb_dns_proxy_ensure_running')]
#[CoversFunction('pfb_dns_proxy_resolver')]
final class DnsProxyCoreRestartTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';
	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_service_calls', 'pfb_test_service_hook', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_interface_ip', 'pfb_test_interface_info',
		'pfb_test_configured_ipv6', 'pfb_test_mwexec', 'pfb_test_mwexec_hook',
	];

	/** @var ?array{0: resource, 1: array<int, resource>} Core's API stand-in */
	private ?array $core = NULL;
	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_core_restart_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err",
			'dns_proxy_ctl' => "{$this->dir}/ctl.sock",
			// No Core answers unless a test starts its stand-in
			'core_socket' => "{$this->dir}/api.sock",
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_mwexec'] = [];
		$GLOBALS['pfb_test_mwexec_hook'] = static fn (string $command): int => 0;
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		if ($this->core !== NULL) {
			proc_terminate($this->core[0]);
			fclose($this->core[1][1]);
			fclose($this->core[1][2]);
			proc_close($this->core[0]);
		}
		$this->tearDownUpstreamFixture();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->dir);
	}

	/** config.xml as a proxy-On apply leaves it: a valid Resolver snapshot of a Resolver that listened on lan. */
	private function setProxyMode(): void
	{
		$keys = [];
		foreach (['active_interface' => 'lan', 'enablessl' => NULL, 'custom_options' => NULL] as $key => $value) {
			$keys[$key] = ['present' => $value !== NULL, 'value' => $value];
		}
		config_set_path(self::SAVED, base64_encode((string) json_encode($keys)));
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
	}

	/** Core runs: its pidfile names a live process. */
	private function coreRuns(): void
	{
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = TRUE;
	}

	/**
	 * Core's API, a stand-in that answers RestartDNS with $status: the file each request is recorded in.
	 */
	private function coreAnswersRestartDns(int $status = 200): string
	{
		$record = "{$this->dir}/core_requests";
		$reply = $status === 200 ? [] : ['error' => ['code' => 'invalid_argument', 'message' => 'pfB-DNS flags refused']];
		$this->core = pfb_test_start_process([PHP_BINARY, __DIR__ . '/support/CoreSettingsStandIn.php', $GLOBALS['pfb']['core_socket'], $record,
			json_encode(['RestartDNS' => [$status, $reply]], JSON_THROW_ON_ERROR)]);
		$deadline = hrtime(TRUE) + 10_000_000_000;
		for ($out = ''; !str_contains($out, 'ready'); usleep(1000)) {
			$out .= (string) stream_get_contents($this->core[1][1]);
			if (hrtime(TRUE) > $deadline) {
				throw new RuntimeException('STUCK/ENVIRONMENT: the Core stand-in never listened');
			}
		}
		return $record;
	}

	/** @return list<list<string>> the args of each RestartDNS Core got, in order */
	private static function restarts(string $record): array
	{
		$restarts = [];
		foreach (file_exists($record) ? file($record, FILE_IGNORE_NEW_LINES) : [] as $line) {
			$request = json_decode($line, TRUE, 512, JSON_THROW_ON_ERROR);
			if ($request['method'] === 'RestartDNS') {
				$restarts[] = $request['body']['args'];
			}
		}
		return $restarts;
	}

	/** @return list<string> the commands run through Core's rc script */
	private static function rcCommands(): array
	{
		return array_values(array_filter($GLOBALS['pfb_test_mwexec'] ?? [], static fn (string $c): bool => str_contains($c, PFB_DNS_PROXY_RCFILE)));
	}

	public function testWithCoreRunningAStartOfPfbDnsIsRestartDnsWithTheFlagsOfCoresScript(): void
	{
		$this->setProxyMode();
		$this->coreRuns();
		$record = $this->coreAnswersRestartDns();

		$this->assertTrue(pfb_dns_proxy_core_restart());

		$restarts = self::restarts($record);
		$this->assertCount(1, $restarts, 'one RestartDNS');
		$args = $restarts[0];
		$this->assertSame(['--listen', '192.0.2.1'], array_slice($args, 0, 2));
		$this->assertSame(['--ready-file', $GLOBALS['pfb']['dns_proxy_ready']], array_slice($args, -2));
		$script = (string) file_get_contents(PFB_DNS_PROXY_RCFILE);
		$this->assertStringContainsString(' ' . implode(' ', array_map(static fn (string $a): string => str_starts_with($a, '--') ? $a : escapeshellarg($a), $args)),
		    $script, 'Core got the flags its script carries');
		$this->assertSame([], self::rcCommands(), 'Core itself is neither restarted nor started');
	}

	public function testWithCoreRunningAStopOfPfbDnsIsRestartDnsWithNoFlags(): void
	{
		$this->setProxyMode();
		pfb_core_service();
		$this->coreRuns();
		$record = $this->coreAnswersRestartDns();

		$this->assertTrue(pfb_dns_proxy_core_restart(FALSE));

		$this->assertSame([[]], self::restarts($record), 'one RestartDNS, with no flags');
		$this->assertStringNotContainsString(' --listen ', (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'the script starts Core without pfB-DNS');
		$this->assertSame([], self::rcCommands(), 'Core itself is not stopped');
	}

	public function testWithCoreDownAStartOfPfbDnsStartsCoreThroughItsScript(): void
	{
		$this->setProxyMode();

		$this->assertTrue(pfb_dns_proxy_core_restart());

		$this->assertSame([PFB_DNS_PROXY_RCFILE . ' start'], self::rcCommands());
		$this->assertStringContainsString(" --listen '192.0.2.1'", (string) file_get_contents(PFB_DNS_PROXY_RCFILE));
	}

	public function testWithCoreDownAStopOfPfbDnsRunsNothing(): void
	{
		$this->setProxyMode();
		pfb_core_service();

		$this->assertTrue(pfb_dns_proxy_core_restart(FALSE));

		$this->assertSame([], self::rcCommands());
		$this->assertStringNotContainsString(' --listen ', (string) file_get_contents(PFB_DNS_PROXY_RCFILE));
	}

	public function testARestartCoreRefusesFailsAndLeavesCoresNewScript(): void
	{
		$this->setProxyMode();
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n# the script Core was started from\n");
		$this->coreRuns();
		$this->coreAnswersRestartDns(400);

		$this->assertFalse(pfb_dns_proxy_core_restart());

		$this->assertStringContainsString(" --listen '192.0.2.1'", (string) file_get_contents(PFB_DNS_PROXY_RCFILE),
		    'the script is the one written for this start: Core starts from it next time');
		$this->assertSame([], self::rcCommands());
	}

	public function testARestoreStopsPfbDnsInCoreAndNeverStopsOrStartsCore(): void
	{
		// Given a moved Resolver whose gateway Core runs
		$GLOBALS['config']['unbound'] = ['enable' => '', 'port' => '53', 'active_interface' => 'lan', 'custom_options' => ''];
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$GLOBALS['pfb_test_configured_ipv6'] = [];
		$this->assertTrue(pfb_dns_proxy_resolver(TRUE));
		pfb_core_service();
		$this->coreRuns();
		$record = $this->coreAnswersRestartDns();
		$GLOBALS['pfb_test_mwexec'] = [];

		// When pfB-DNS is turned off
		$this->assertTrue(pfb_dns_proxy_resolver(FALSE), 'the Resolver is restored');

		// Then Core stopped its gateway, and Core itself was neither stopped nor started
		$this->assertNull(pfb_dns_proxy_saved());
		$this->assertSame([[]], self::restarts($record));
		$this->assertSame([], self::rcCommands());
	}

	public function testAListenPortConflictStillWritesCoresScriptAndKeepsTheGatewaysFlags(): void
	{
		// Given Core's script serving the gateway on the Resolver's port 53
		$this->setProxyMode();
		pfb_core_service();
		$this->assertStringNotContainsString('--spoa-listen', (string) file_get_contents(PFB_DNS_PROXY_RCFILE), 'before: no SPOA');

		// When the Listen Port moves onto Unbound's backend pair and SPOA is turned on
		config_set_path('unbound/port', pfb_dns_proxy_backend_port());
		$this->assertNotNull(pfb_dns_proxy_listen_port_conflict(), 'test bootstrap: the Listen Port meets the pair');
		PfbConfig::write('ip/spoa_enable', PfbToggle::On);
		pfb_core_service();

		// Then Core's script carries SPOA, and the gateway keeps port 53: a script on the pair's port would collide with Unbound
		$script = (string) file_get_contents(PFB_DNS_PROXY_RCFILE);
		$this->assertStringContainsString('--spoa-listen', $script);
		$this->assertMatchesRegularExpression("/ --listen '192\\.0\\.2\\.1' .* --port '?53'? /", $script);
	}

	public function testACoreOnlyChangeLeavesTheServingGatewayAlone(): void
	{
		// Given a serving gateway started from the script these settings give
		$this->setProxyMode();
		pfb_core_service();
		$this->coreRuns();
		$this->proxyServes();
		$this->seedRunningGateway();
		$record = $this->coreAnswersRestartDns();

		// When only Core's own settings change (SPOA) and the apply runs
		PfbConfig::write('ip/spoa_enable', PfbToggle::On);
		$this->assertTrue(pfb_dns_proxy_ensure_running());

		// Then Core's script carries the change, and the gateway was not restarted
		$this->assertStringContainsString('--spoa-listen', (string) file_get_contents(PFB_DNS_PROXY_RCFILE));
		$this->assertSame([], self::restarts($record));
		$this->assertSame([], self::rcCommands());
	}
}
