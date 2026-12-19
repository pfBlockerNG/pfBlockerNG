<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issues #4303, #4672: a refused move's notice tells the admin to correct the Resolver or leave Unbound mode. In Standalone pfB-DNS
 * serves all the same, and the notice says what the refusal still costs: Unbound answers on port 53 at each boot until pfB-DNS stops it.
 * A corrected Resolver, or pfB-DNS turned off, closes it at the Outpost's next request: the settings job never runs pfb_global(), so
 * what pfB-DNS wants comes from config.xml.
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
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan', 'python_script' => 'pfb_core',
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
			$GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_unbound_configure_hook']);
		rmdir_recursive($this->dir);
	}

	private function unbound(string $action): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'unbound', 'action' => $action]);
	}

	public function testStandaloneSaysWhatARefusedMoveStillCosts(): void
	{
		// Given a move the settings job refused, with pfB-DNS on in Unbound mode as config.xml stores it
		$this->assertArrayHasKey('error', $this->unbound('move'), 'premise: refused');
		$this->assertStringContainsString('pfB-DNS does not serve', $GLOBALS['pfb_test_file_notices'][0]['notice'] ?? '', 'premise: the notice is filed');

		// When the admin sets pfB-DNS to Standalone and the Outpost has the settings job stop Unbound
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->assertSame(['version' => 1], $this->unbound('stop'));

		// Then pfB-DNS serves, so one notice stands, and says only that Unbound answers unfiltered at boot until pfB-DNS starts (#4672)
		$rows = array_values($GLOBALS['pfb_test_file_notices']);
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($rows, 'id'));
		$this->assertStringContainsString('each boot', $rows[0]['notice']);
		$this->assertStringNotContainsString('does not serve', $rows[0]['notice']);
	}

	/** @return array<string, array{0: callable(): mixed}> */
	public static function fixes(): array
	{
		return ['the Resolver corrected' => [static fn() => config_set_path('unbound/custom_options', '')],
			'pfB-DNS turned off' => [static fn() => PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off)]];
	}

	#[DataProvider('fixes')]
	public function testFollowingTheNoticeClosesIt(callable $fix): void
	{
		$this->unbound('move');
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'premise: the notice is filed');

		$fix();
		$GLOBALS['pfb_test_unbound_configure_hook'] = fn () => file_put_contents("{$this->dir}/unbound.conf", "server:\n" . PFB_DNS_PROXY_MARKER . "\n");
		$this->unbound('start');

		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
	}
}
