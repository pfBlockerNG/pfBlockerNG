<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: the Outpost asks for Unbound back through Core's settings job (`pfblockerng.inc core_settings`), a process that never runs
 * pfb_global(), so nothing there says whether pfB-DNS wants Unbound mode. The give-back after a refused move must leave the refusal's
 * notice standing: the smoke saw it closed and filed again at every Up.
 */
#[CoversFunction('pfb_core_settings_backend')]
#[CoversFunction('pfb_core_unbound')]
final class DnsProxyMoveNoticeSettingsJobTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_move_notice_job_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		// the settings job's $pfb: paths only, none of the toggles pfb_global() reads
		$GLOBALS['pfb'] = array_diff_key(array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]),
			array_flip(['enable', 'pfb_dns', 'unbound_state']));
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan',
			'custom_options' => base64_encode("prefetch: yes\nport: 5300")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		// pfB-DNS on in Unbound mode, as config.xml stores it: the job reads only that
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_service_running'], $GLOBALS['pfb_test_interface_ip']] = $this->saved;
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->dir);
	}

	public function testTheGiveBackAfterARefusedMoveLeavesItsNoticeStanding(): void
	{
		// Given a move the settings job refused for the admin's port: line
		$refused = pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move']);
		$this->assertArrayHasKey('error', $refused, 'premise: the move is refused');

		// When the Outpost gives Unbound back through the settings job, as it does after every refused move
		$this->assertSame(['version' => 1], pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'start']));

		// Then the notice still says why pfB-DNS does not serve
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
	}
}
