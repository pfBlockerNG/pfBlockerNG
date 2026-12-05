<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303: what a refused move's notice tells the admin. It names the conflict in plain words, says DNSBL does not block while
 * pfB-DNS does not serve (when DNSBL is on), and names where to correct it with the menus' own breadcrumbs: the Resolver's settings,
 * or pfB-DNS's own page to turn it off or to Standalone.
 */
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_dns_proxy_moved_resolver')]
final class DnsProxyMoveNoticeWordingTest extends TestCase
{
	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_service_running'] ?? NULL,
			$GLOBALS['pfb_test_interface_ip'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_move_notice_wording_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		// the settings job's $pfb: paths only, none of the toggles pfb_global() reads
		$GLOBALS['pfb'] = array_diff_key(array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'dns_unbound_moved' => "{$this->dir}/moved",
			'logdir' => $this->dir, 'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err"]),
			array_flip(['enable', 'pfb_dns', 'unbound_state', 'dnsbl']));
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

	/** The notice a refused move files, with DNSBL stored as given. */
	private function refusedNotice(PfbToggle $dnsbl): string
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', $dnsbl);
		$this->assertNotNull(pfb_core_unbound('move'), 'premise: the admin\'s port: line refuses the move');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], array_column($GLOBALS['pfb_test_file_notices'], 'id'));
		return $GLOBALS['pfb_test_file_notices'][0]['notice'];
	}

	public function testTheNoticeNamesWhereToCorrectItWithTheMenusBreadcrumbs(): void
	{
		$notice = $this->refusedNotice(PfbToggle::Off);

		$this->assertStringContainsString('Services > DNS Resolver', $notice);
		$this->assertStringContainsString('Firewall > pfBlockerNG > DNS > General', $notice);
		$this->assertStringContainsString('Standalone', $notice, 'leaving Unbound mode for Standalone also resolves it');
		$this->assertStringNotContainsString('"DNS" > "General"', $notice);
	}

	/** @return array<string, array{PfbToggle, bool}> */
	public static function dnsbl(): array
	{
		return ['DNSBL on' => [PfbToggle::On, TRUE], 'DNSBL off' => [PfbToggle::Off, FALSE]];
	}

	#[DataProvider('dnsbl')]
	public function testTheNoticeSaysDnsblDoesNotBlockOnlyWhenDnsblIsOn(PfbToggle $dnsbl, bool $said): void
	{
		$this->assertSame($said, str_contains($this->refusedNotice($dnsbl), 'DNSBL does not block'));
	}

	public function testAPortLineIsExplainedWithoutAStrayColon(): void
	{
		$notice = $this->refusedNotice(PfbToggle::Off);

		$this->assertMatchesRegularExpression("/pfB-DNS sets Unbound's port to \\d+, and the Listen Port field sets the port clients use; remove that line/", $notice);
		$this->assertStringNotContainsString('sets port: to', $notice);
		$this->assertStringNotContainsString('the port: remove', $notice);
	}
}
