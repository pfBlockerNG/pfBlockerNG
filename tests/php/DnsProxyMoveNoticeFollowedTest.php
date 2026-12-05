<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: a refused move's notice tells the admin to correct the Resolver or leave Unbound mode. Set to Standalone, the Outpost
 * has Core's settings job stop Unbound at its next Up, and that closes the notice: the job never runs pfb_global(), so what pfB-DNS
 * wants comes from config.xml. Leaving pfB-DNS off another way gives Unbound nothing back (the refusal gave it back already): the
 * apply closes the notice then (pfb_unbound_python()).
 */
#[CoversFunction('pfb_dns_wanted')]
#[CoversFunction('pfb_core_unbound')]
final class DnsProxyMoveNoticeFollowedTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_move_notice_followed_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		// the settings job's $pfb: paths only, none of the toggles pfb_global() reads
		$GLOBALS['pfb'] = array_diff_key(array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir,
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]),
			array_flip(['enable', 'pfb_dns', 'unbound_state']));
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan',
			'custom_options' => base64_encode("prefetch: yes\nport: 5300")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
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

	public function testStandaloneClosesTheRefusedMovesNotice(): void
	{
		// Given a move the settings job refused, with pfB-DNS on in Unbound mode as config.xml stores it
		$this->assertArrayHasKey('error', pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move']), 'premise: refused');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'), 'premise: the notice is filed');

		// When the admin sets pfB-DNS to Standalone and the Outpost has the settings job stop Unbound (Core's gateway holds port 53 first;
		// the harness shows Unbound already stopped)
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->assertSame(['version' => 1], pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'stop']));

		// Then the notice is gone, with no Update
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}
}
