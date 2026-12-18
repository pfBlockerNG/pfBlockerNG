<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3452 -- three receive properties the other Sync tests pin only by outcome, each mutation
 * proven: the pending marker exists before Core is told of it, a suppressed manual sync returns
 * before its banner, and a leading-zero leaf change counts as a change (strict comparison).
 */
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv_done')]
#[CoversFunction('pfblockerng_sync_on_changes')]
#[CoversFunction('pfb_sync_receive_policy')]
final class SyncPolicyReceiveOrderTest extends TestCase
{
	private string $dir;
	private mixed $savedConfig;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb    = $GLOBALS['pfb'] ?? NULL;

		$this->dir = sys_get_temp_dir() . '/pfb_sync_order_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb']['dbdir']          = $this->dir;
		$GLOBALS['pfb']['outpostdir']          = $this->dir;
		$GLOBALS['pfb']['log']            = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb_test_mwexec_bg']    = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		unset($GLOBALS['pfb_test_xmlrpc_connection']);
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $file) {
			unlink($file);
		}
		rmdir($this->dir);

		$GLOBALS['config'] = $this->savedConfig;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		}
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->savedPfb === NULL) {
			unset($GLOBALS['pfb']);
		}
		unset($GLOBALS['pfb_test_mwexec_bg'], $GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_xmlrpc_connection']);
		pfb_sync_receive_changed(FALSE);
	}

	/** @return array<string,mixed> */
	private static function alpha(string $action): array
	{
		return [
			'aliasname' => 'Alpha', 'action' => $action, 'cron' => 'EveryDay', 'srcint' => 'LOCAL-SENTINEL-srcint',
			'row' => [0 => ['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://feeds.example/Alpha', 'header' => 'HdrAlpha']],
		];
	}

	private function seedNode(): void
	{
		$GLOBALS['config'] = ['installedpackages' => [
			'pfblockerng'        => ['config' => [0 => ['pfb_schedule_hour' => '7']]],
			'pfblockernglistsv4' => ['config' => [0 => self::alpha('Deny_Inbound')]],
			'pfblockerngsync'    => ['config' => [0 => [
				'varsynconchanges' => 'manual', 'varsynctimeout' => '5', 'syncscope' => 'policy',
				'row' => [0 => [
					'varsyncdestinenable' => 'on', 'varsyncipaddress' => '192.0.2.10', 'varsyncport' => '443',
					'varsyncprotocol' => 'https', 'varsyncusername' => 'admin', 'varsyncpassword' => 'target-pass',
				]],
			]]],
		]];
	}

	/** Runs a policy receive and applies its result the way core's xmlrpc.php does. @return array<string,mixed> */
	private function receive(array $sections): array
	{
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections + [
			'pfblockerngsync' => ['config' => [0 => ['syncscope' => 'policy']]],
		]]);
		foreach ($result as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		return $result;
	}

	// M1: the marker is already on disk, and the apply record already reads 'waiting', when Core is told of the pending change.
	public function testPendingMarkerExistsBeforeCoreIsTold(): void
	{
		$this->seedNode();
		$this->receive(['pfblockernglistsv4' => ['config' => [0 => self::alpha('Alias_Native')]]]);
		$marker = $GLOBALS['pfb']['pending_marker'];
		$this->assertFileDoesNotExist($marker, 'before-state: the receive itself marks nothing');

		$seen = [];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use (&$seen, $marker): array {
			$seen[] = [$method, $params, file_exists($marker), pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL];
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		try {
			pfblockerng_plugin_xmlrpc_recv_done(NULL);
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}

		// a received CrowdSec setting also has the bouncer tell Core that the settings changed; that notice says nothing pending
		$pending = array_values(array_filter($seen, static fn (array $call): bool => $call[1] === ['pendingApply' => TRUE]));
		$this->assertSame([['SettingsChanged', ['pendingApply' => TRUE], TRUE, 'waiting']], $pending,
			'the pending marker exists and the apply record reads waiting when Core is told');
	}

	// issue #4798: the Resolver VIPs the received settings name are in place when Core is told, so pfB-DNS serves on them at once
	public function testTheResolverVipsAreInPlaceWhenCoreIsTold(): void
	{
		$doubles = ['pfb_test_vip_list', 'pfb_test_configured_subnets', 'pfb_test_interface_ip', 'pfb_test_configured_ipv6', 'pfb_test_interfaces',
			'pfb_test_interface_info', 'pfb_test_write_config_calls', 'pfb_test_unbound_configure_calls', 'pfb_test_dhcpd_configure_calls'];
		$saved = [];
		foreach ($doubles as $name) {
			$saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$GLOBALS['pfb_test_vip_list'] = $GLOBALS['pfb_test_configured_subnets'] = $GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1', 'lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1', 'lo0' => '::1'];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		$this->seedNode();
		// Given a receive that left Resolver addresses on with an automatic IPv4 VIP that no VIP row backs yet
		$this->receive(['pfblockernglistsv4' => ['config' => [0 => self::alpha('Alias_Native')]]]);
		PfbConfig::write('gen/pfb_dns_listen_vip', 'on');
		PfbConfig::write('gen/pfb_dns_listen_vip4', 'auto');
		PfbConfig::write('gen/pfb_dns_listen_auto4', '172.16.53.53');
		$this->assertSame([], config_get_path('virtualip/vip', []), 'before: no VIP row');

		$seen = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$seen): array {
			$seen[] = [$method, $params, array_column(config_get_path('virtualip/vip', []), 'descr')];
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		try {
			// When the receive is done
			pfblockerng_plugin_xmlrpc_recv_done(NULL);
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
			foreach ($saved as $name => [$existed, $value]) {
				if ($existed) {
					$GLOBALS[$name] = $value;
				} else {
					unset($GLOBALS[$name]);
				}
			}
		}

		// Then Core is told of the received settings once the VIP is in place
		$pending = array_values(array_filter($seen, static fn (array $call): bool => $call[1] === ['pendingApply' => TRUE]));
		$this->assertSame([['SettingsChanged', ['pendingApply' => TRUE], ['pfB_DNS_LISTEN_VIP_v4']]], $pending);
	}

	// issue #4798: a received pfB-DNS switch takes over the Resolver when Core is told, which needs the Resolver hook named by then
	public function testTheResolverHookIsNamedWhenCoreIsToldOfAReceivedPfbDnsSwitch(): void
	{
		$this->seedNode();
		$this->receive(['pfblockernglistsv4' => ['config' => [0 => self::alpha('Alias_Native')]]]);
		// Given a receive that turned pfB-DNS on over a running Resolver, in a request that never read the settings into $pfb
		config_set_path('unbound/enable', '');
		PfbConfig::write('gen/enable_cb', 'on');
		PfbConfig::write('dns/pfb_dns', 'on');
		unset($GLOBALS['pfb']['enable'], $GLOBALS['pfb']['pfb_dns'], $GLOBALS['pfb']['unbound_state']);
		$this->assertSame('', config_get_path('unbound/python_script', ''), 'before: no hook');

		$seen = [];
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$seen): array {
			$seen[] = [$method, $params, config_get_path('unbound/python_script')];
			return ['status' => 200, 'body' => [], 'error' => NULL];
		};
		try {
			// When the receive is done
			pfblockerng_plugin_xmlrpc_recv_done(NULL);
		} finally {
			unset($GLOBALS['pfb_test_core_call']);
		}

		// Then the hook is named by the time Core is told
		$pending = array_values(array_filter($seen, static fn (array $call): bool => $call[1] === ['pendingApply' => TRUE]));
		$this->assertSame([['SettingsChanged', ['pendingApply' => TRUE], 'pfb_core']], $pending);
	}

	// M2: a suppressed manual sync returns before it announces itself.
	public function testSuppressedManualSyncReturnsBeforeTheBanner(): void
	{
		$this->seedNode();
		$this->receive(['pfblockernglistsv4' => ['config' => [0 => self::alpha('Alias_Native')]]]);
		$this->assertTrue(pfb_sync_receive_suppressed(), 'before-state: the received policy suppresses the send');

		pfblockerng_sync_on_changes();

		$this->assertArrayNotHasKey('pfb_test_xmlrpc_connection', $GLOBALS);
		$this->assertNotContains('XMLRPC sync is starting.', array_column($GLOBALS['pfb_test_logger_calls'], 'message'));
		$this->assertStringNotContainsString('===[  XMLRPC Sync ]', (string) @file_get_contents("{$this->dir}/pfblockerng.log"));

		pfb_sync_receive_accepted_clear($this->dir);
		pfblockerng_sync_on_changes();

		$this->assertContains('XMLRPC sync is starting.', array_column($GLOBALS['pfb_test_logger_calls'], 'message'), 'control: unsuppressed, the banner shows');
		$this->assertStringContainsString('===[  XMLRPC Sync ]', (string) @file_get_contents("{$this->dir}/pfblockerng.log"));
	}

	// M4: '7' -> '007' is a change (strict !==, never numeric-string equality).
	public function testLeadingZeroLeafChangeIsReportedAsChanged(): void
	{
		$this->seedNode();

		$result = $this->receive(['pfblockerng' => ['config' => [0 => ['pfb_schedule_hour' => '007']]]]);

		$this->assertArrayHasKey('installedpackages/pfblockerng', $result);
		$this->assertSame('007', $result['installedpackages/pfblockerng']['config'][0]['pfb_schedule_hour']);
		$this->assertSame('changed', pfb_sync_receive_state_read($this->dir)['last']['outcome']);
	}
}
