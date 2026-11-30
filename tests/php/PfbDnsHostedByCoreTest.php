<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #4303 slice B-c: Core hosts pfB-DNS in its own process. The gateway's flags are on pfb_core's rc line while the Resolver is moved
 * aside for it, and pfB-DNS is started, restarted and stopped by regenerating that script, with or without the gateway, and restarting
 * Core through it: the restore of the Resolver stops pfB-DNS that way under its lock, and a restart brings it back.
 *
 * The lock, the config re-read, write_rcfile() and mwexec() are the pfsense_doubles.php doubles.
 */
final class PfbDnsHostedByCoreTest extends TestCase
{
	private const DOUBLE_GLOBALS = ['pfb_test_lock_events', 'pfb_test_lock_held', 'pfb_test_try_lock_fail', 'pfb_test_config_read_hook',
		'pfb_test_config_read_fails', 'pfb_test_config_read_calls', 'pfb_test_config_read_lock_held', 'pfb_test_write_config_hook',
		'pfb_test_write_config_result', 'pfb_test_write_config_calls', 'pfb_test_file_notices', 'pfb_test_service_calls', 'pfb_test_service_hook',
		'pfb_test_valid_pids', 'pfb_test_rcfiles', 'pfb_test_rcfile_writes', 'pfb_test_mwexec', 'pfb_test_mwexec_hook'];

	private string $tmp;
	private array $originalPfb = [];
	private array $originalConfig = [];

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? [];
		foreach (self::DOUBLE_GLOBALS as $name) {
			unset($GLOBALS[$name]);
		}
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_hosted_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, ['logdir' => $this->tmp, 'log' => "{$this->tmp}/pfb.log", 'errlog' => "{$this->tmp}/pfb.err",
			'dns_proxy_backend_blocked' => "{$this->tmp}/blocked"]);
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan', 'custom_options' => '']];
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n");
	}

	protected function tearDown(): void
	{
		foreach (self::DOUBLE_GLOBALS as $name) {
			unset($GLOBALS[$name]);
		}
		$GLOBALS['pfb'] = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->tmp);
	}

	/** The Resolver moved aside for pfB-DNS, the doubles recording from a clean slate afterwards. */
	private function moveResolver(): void
	{
		$this->assertTrue(pfb_dns_proxy_resolver(TRUE), 'test bootstrap: the move happens');
		$this->assertNotNull(pfb_dns_proxy_saved());
		foreach (['pfb_test_rcfiles', 'pfb_test_mwexec', 'pfb_test_service_calls'] as $name) {
			unset($GLOBALS[$name]);
		}
	}

	/** The start body of pfb_core.sh as last generated; '' when it was not generated. */
	private static function coreStart(): string
	{
		return (string) ($GLOBALS['pfb_test_rcfiles']['pfb_core.sh']['start'] ?? '');
	}

	public function testWhileTheResolverIsMovedCoresLineCarriesTheGateway(): void
	{
		$this->moveResolver();
		pfb_core_service();
		$start = self::coreStart();
		$this->assertMatchesRegularExpression("~/usr/sbin/daemon .*\"\\$\\{binary\\}\" --socket .* --listen '127\\.0\\.0\\.1' .*--upstream .* --module-dir /var/unbound " .
			"--unbound-conf /var/unbound/unbound\\.conf --maxmind-db '/usr/local/share/GeoIP/GeoLite2-Country\\.mmdb' --ready-file '[^']+pfb_dns_ready'~",
			$start, 'Core is started with the gateway\'s flags');
		$this->assertStringNotContainsString('--core-socket', $start, 'Core takes no DNSBL data from itself over its API');
		$this->assertStringNotContainsString('--client-uid', $start, 'no further local client');
		$this->assertStringNotContainsString(' --user ', $start, 'Core gives up no privilege for pfB-DNS');
		$this->assertMatchesRegularExpression('~if \[ -n "\$\{dns\}" \]; then\n\t\t/usr/sbin/daemon .* --listen .*\n\telse\n\t\t/usr/sbin/daemon (?:(?! --listen).)*\n\tfi~',
			$start, 'a start the gate refuses runs Core without the gateway');
	}

	/**
	 * #4303 removed the upstream observer (owner, 2026-11-30): upstream-block reporting is off until #4346, so the gateway is
	 * asked for no report socket even in the mode that used to have one, DNSBL on and the Resolver forwarding.
	 */
	public function testWithDnsblOnAndTheResolverForwardingCoresLineAsksForNoUpstreamObserver(): void
	{
		$this->moveResolver();
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], ['enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'dnsbl' => PfbToggle::On]);
		config_set_path('unbound/forwarding', '');
		$this->assertTrue(pfb_dnsbl_active(), 'before: DNSBL is on');

		pfb_core_service();

		$start = self::coreStart();
		$this->assertStringContainsString(" --listen '127.0.0.1'", $start, 'Core serves the gateway');
		$this->assertStringNotContainsString('--no-module', $start, 'with the DNSBL decider');
		$this->assertStringNotContainsString('--observer', $start, 'and no upstream observer');
	}

	public function testWithoutAMovedResolverCoreServesNoGateway(): void
	{
		pfb_core_service();
		$this->assertStringContainsString('/usr/sbin/daemon ', self::coreStart());
		$this->assertStringNotContainsString(' --listen ', self::coreStart());
	}

	/**
	 * The restore holds the DNS config lock, and a settings save waits 10 s for it (PFB_DNS_CONFIG_LOCK_WAIT): only Core's stop
	 * (at most 7 s) may run under it, as the proxy's stop did; Core's start (up to 20 s on its own start lock) runs once it is
	 * let go, or a save queued behind the restore gives up.
	 */
	public function testARestoreStopsCoreWithoutPfbDnsUnderTheLockAndStartsItOnceTheLockIsFree(): void
	{
		// Given a moved Resolver that pfB-DNS serves
		$this->moveResolver();
		$seen = [];
		$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command) use (&$seen): int {
			$seen[] = str_replace(PFB_DNS_PROXY_RCFILE, 'rc', $command) . ':' . (empty($GLOBALS['pfb_test_lock_held']) ? 'free' : 'held') .
			    ':' . (str_contains(self::coreStart(), ' --listen ') ? 'with' : 'without');
			return 0;
		};

		// When it is turned off
		$this->assertTrue(pfb_dns_proxy_resolver(FALSE));

		// Then Core was stopped through its rc script under the lock, and started again from it once the lock was free, from a
		// script without the gateway
		$this->assertSame(['rc stop:held:without', 'rc start:free:without'], $seen);
		$this->assertNull(pfb_dns_proxy_saved());
	}

	public function testARestartOfPfbDnsRestartsCoreWithTheGateway(): void
	{
		$this->moveResolver();
		pfb_dns_proxy_restart();
		$this->assertContains(PFB_DNS_PROXY_RCFILE . ' restart', $GLOBALS['pfb_test_mwexec'] ?? [], 'Core is restarted through its rc script');
		$this->assertStringContainsString(" --listen '127.0.0.1'", self::coreStart(), 'from a script with the gateway');
		$this->assertSame([], array_filter($GLOBALS['pfb_test_service_calls'] ?? [], static fn (array $c): bool => in_array('pfb_dns_proxy', $c, TRUE)),
			'no separate pfB-DNS service is asked for');
	}
}
