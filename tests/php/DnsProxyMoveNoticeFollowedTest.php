<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: a refused move's notice tells the admin to correct the Resolver or leave Unbound mode. Once they leave it (pfB-DNS off,
 * pfBlockerNG off, the Resolver disabled, Standalone), Core's settings job hands Unbound back or stops it, and that closes the notice:
 * the job never runs pfb_global(), so what pfB-DNS wants comes from config.xml, and no Update is needed.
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
		$GLOBALS['pfb'] = array_diff_key(array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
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

	/** @return array<string, array{callable(): void, string}> */
	public static function leaving(): array
	{
		return [
			'pfB-DNS turned off'       => [static fn () => PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off), 'start'],
			'pfBlockerNG disabled'     => [static fn () => PfbConfig::writeSystem('gen/enable_cb', PfbToggle::Off), 'start'],
			'the Resolver disabled'    => [static function (): void { unset($GLOBALS['config']['unbound']['enable']); }, 'start'],
			// Core's gateway holds port 53 before it stops Unbound; the harness shows Unbound already stopped
			'Standalone mode'          => [static function (): void {
				PfbConfig::write('dns/pfb_dns_mode', 'standalone');
				$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
			}, 'stop'],
		];
	}

	#[DataProvider('leaving')]
	public function testLeavingUnboundModeClosesTheRefusedMovesNotice(callable $leave, string $action): void
	{
		// Given a move the settings job refused, with pfB-DNS on in Unbound mode as config.xml stores it
		$this->assertArrayHasKey('error', pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => 'move']), 'premise: refused');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'), 'premise: the notice is filed');

		// When the admin follows the notice and the settings job hands Unbound back (or stops it, for Standalone)
		$leave();
		$this->assertSame(['version' => 1], pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => $action]));

		// Then the notice is gone, with no Update
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}
}
