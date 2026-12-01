<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #4303 slice B-c: the restore of the Resolver stops pfB-DNS by restarting Core from a script without the gateway. A Core that outlives
 * that stop still serves on the Resolver's port: the restart fails, and the restore is abandoned with the snapshot kept, so Unbound never
 * collides with it.
 */
final class PfbDnsRestoreSurvivorTest extends TestCase
{
	private array $pfb = [];
	private array $config = [];
	private string $tmp;

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'] ?? [];
		$this->config = $GLOBALS['config'] ?? [];
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_survivor_' . uniqid('', TRUE);
		mkdir($this->tmp, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->pfb, ['logdir' => $this->tmp, 'log' => "{$this->tmp}/pfb.log", 'errlog' => "{$this->tmp}/pfb.err",
			'dns_proxy_backend_blocked' => "{$this->tmp}/blocked", 'dns_proxy_pidfile' => "{$this->tmp}/core.pid", 'dns_proxy_ready' => "{$this->tmp}/ready"]);
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan', 'custom_options' => '']];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n");
	}

	protected function tearDown(): void
	{
		foreach (['pfb_test_mwexec', 'pfb_test_mwexec_hook', 'pfb_test_valid_pids', 'pfb_test_rcfiles', 'pfb_test_rcfile_dir', 'pfb_test_file_notices',
			'pfb_test_core_call', 'pfb_test_core_restarts'] as $name) {
			unset($GLOBALS[$name]);
		}
		$GLOBALS['pfb'] = $this->pfb;
		$GLOBALS['config'] = $this->config;
		pfb_test_core_serves_dns(FALSE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->tmp);
	}

	public function testARestoreWhoseStopCoreOutlivesKeepsTheResolverMoved(): void
	{
		// Given a moved Resolver that Core serves with pfB-DNS: its script starts the gateway, its pid lives, its marker names it
		$this->assertTrue(pfb_dns_proxy_resolver(TRUE));
		pfb_core_service();
		$this->assertTrue(pfb_test_core_serves_by_settings(), 'test bootstrap: Core\'s script starts the gateway');
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4242\n");
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = TRUE;
		// and a Core that does not take the stop of its gateway
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params): array {
			$GLOBALS['pfb_test_core_restarts'][] = pfb_test_core_serves_by_settings() ? 'restart' : 'stop';
			return !pfb_test_core_serves_by_settings() ? ['status' => 0, 'body' => NULL, 'error' => 'no answer'] : ['status' => 200, 'body' => [], 'error' => NULL];
		};

		// When pfB-DNS is turned off
		$this->assertFalse(pfb_dns_proxy_resolver(FALSE), 'the restore is abandoned');

		// Then the Resolver stays moved for the next apply to retry
		$this->assertNotNull(pfb_dns_proxy_saved(), 'the snapshot is kept');
		$this->assertContains('stop', $GLOBALS['pfb_test_core_restarts'], 'Core was asked to stop pfB-DNS');
	}
	public function testAnApplyWithNothingMovedStopsTheGatewayARestoredConfigurationLeftRunning(): void
	{
		// Given Core serving pfB-DNS for a moved Resolver
		$before = $GLOBALS['config']['unbound'];
		$this->assertTrue(pfb_dns_proxy_resolver(TRUE));
		pfb_core_service();
		$this->assertTrue(pfb_test_core_serves_by_settings(), 'test bootstrap: Core\'s script starts the gateway');
		$GLOBALS['pfb_test_valid_pids'][PFB_DNS_PROXY_PIDFILE] = TRUE;
		pfb_test_core_serves_dns(TRUE);
		// Core serves the gateway as its settings say (#4303: its ready file)
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params): array {
			$GLOBALS['pfb_test_core_restarts'][] = pfb_test_core_serves_by_settings() ? 'restart' : 'stop';
			pfb_test_core_serves_dns(pfb_test_core_serves_by_settings());
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		// and a configuration restored under it: the Resolver back as it was, no snapshot, pfB-DNS off
		$GLOBALS['config']['unbound'] = $before;
		PfbConfig::writeSystem('dns/pfb_dns_saved', '');
		$this->assertTrue(pfb_dns_proxy_running(), 'test bootstrap: the gateway still runs');
		$GLOBALS['pfb_test_mwexec'] = [];

		// When the apply sees pfB-DNS off with nothing to restore
		$this->assertFalse(pfb_dns_proxy_resolver(FALSE), 'nothing was moved, so nothing is restored');

		// Then Core stops the gateway, which would collide with the Resolver on its port
		$this->assertFalse(pfb_dns_proxy_ready(), 'Core\'s script no longer starts the gateway');
		$this->assertSame(['stop'], $GLOBALS['pfb_test_core_restarts']);
		$this->assertFalse(pfb_dns_proxy_running(), 'pfB-DNS no longer runs');
	}
}
