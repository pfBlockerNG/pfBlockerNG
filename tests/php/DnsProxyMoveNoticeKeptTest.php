<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: a refused runtime move gives Unbound back at once (the Outpost releases it), and the refusal still stands while pfB-DNS
 * wants Unbound mode: its notice stays until a move is made or pfB-DNS no longer wants Unbound mode.
 */
#[CoversFunction('pfb_core_unbound')]
final class DnsProxyMoveNoticeKeptTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_move_notice_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err",
			'enable' => PfbToggle::On, 'pfb_dns' => PfbToggle::On, 'unbound_state' => PfbToggle::On]);
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan',
			'custom_options' => base64_encode("prefetch: yes\nport: 5300")]];
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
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

	public function testARefusedMovesNoticeStaysThroughTheGiveBackThatFollowsIt(): void
	{
		// Given pfB-DNS on in Unbound mode and a move refused for the admin's port: line
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'premise: pfB-DNS wants Unbound mode');
		$this->assertNotNull(pfb_core_unbound('move'));

		// When the Outpost gives Unbound back, as it does after every refused move
		$this->assertNull(pfb_core_unbound('start'));

		// Then the notice still says why pfB-DNS does not serve, and is not filed (or logged) again at the next Up
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
		$this->assertNotNull(pfb_core_unbound('move'));
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
	}
}
