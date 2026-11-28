<?php

declare(strict_types=1);

require_once __DIR__ . '/support/LiveListenerStandIn.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

#[CoversFunction('pfb_dns_ddr_status')]
final class PfbDnsDdrAppliedStatusTest extends TestCase
{
	use LiveListenerStandIn;

	private array $saved;
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [];
		foreach (['pfb', 'config', 'pfb_test_valid_pids', 'pfb_test_interfaces', 'pfb_test_interface_ip', 'pfb_test_configured_ipv6', 'pfb_test_interface_info'] as $key) {
			$this->saved[$key] = [array_key_exists($key, $GLOBALS), $GLOBALS[$key] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/ddr_probe_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb'] = ['dns_proxy_pidfile' => "{$this->dir}/pid", 'dns_proxy_ready' => "{$this->dir}/ready", 'dns_proxy_ctl' => "{$this->dir}/ctl"];
		$GLOBALS['config'] = [];
		file_put_contents($GLOBALS['pfb']['dns_proxy_pidfile'], "4242\n");
		file_put_contents($GLOBALS['pfb']['dns_proxy_ready'], "4242\n");
		$GLOBALS['pfb_test_valid_pids'] = [$GLOBALS['pfb']['dns_proxy_pidfile'] => TRUE];
		$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
		PfbConfig::write('dns/pfb_dns_name', 'dns.example.com');
		PfbConfig::write('dns/pfb_dns_interface', 'lan');
		PfbConfig::write('dns/pfb_dns_dot_interface', 'lan');
		PfbConfig::write('dns_shared/pfb_dns_ddr', 'on');
		PfbConfig::write('dns_shared/pfb_dns_dot', 'on');
		PfbConfig::write('dns_shared/pfb_dns_dot_port', '853');
	}

	protected function tearDown(): void
	{
		$this->standInsStop();
		rmdir_recursive($this->dir);
		foreach ($this->saved as $key => [$present, $value]) {
			if ($present) {
				$GLOBALS[$key] = $value;
			} else {
				unset($GLOBALS[$key]);
			}
		}
	}

	public function testMetadataShowsTheAppliedRowsAndTimestampWithoutDnsProcesses(): void
	{
		$this->gatewayServes(['udp+tcp 192.0.2.1:5353', 'dot 192.0.2.1:853', 'udp+tcp [2001:db8::1]:5354', 'dot [2001:db8::1]:853']);
		$this->gatewayAdvertisement('192.0.2.1');
		$status = pfb_dns_ddr_status();
		$this->assertMatchesRegularExpression('/\A\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\z/', (string) $status['queried']);
		$this->assertSame(['192.0.2.1:5353', '[2001:db8::1]:5354'], array_column($status['rows'], 'address'));
		$this->assertSame(['matched', 'no_transport'], array_column($status['rows'], 'state'));
		foreach ($status['rows'] as $row) {
			$this->assertArrayNotHasKey('name', $row);
		}
	}

	/** Applied state governs the row: a saved name, DDR or transport change made after the snapshot does not alter it. */
	public function testAppliedStateGovernsTheRowAndSavedChangesCannotOverrideIt(): void
	{
		$this->gatewayServes(['udp+tcp 192.0.2.1:53'], ['dot 192.0.2.1:853' => 'refused']);
		$this->gatewayStatus(['dns_name' => 'dns.example.com', 'ddr' => TRUE,
			'advertisements' => (object) ['192.0.2.1' => ['records' => [], 'additional' => []]]]);
		$this->assertSame('no_transport', pfb_dns_ddr_status()['rows'][0]['state']);
		PfbConfig::write('dns/pfb_dns_name', '');
		PfbConfig::write('dns_shared/pfb_dns_ddr', '');
		$this->assertSame('no_transport', pfb_dns_ddr_status()['rows'][0]['state'], 'Saved name and DDR changes do not override the applied row');
		$this->gatewayStatus(['ddr' => FALSE, 'dns_name' => 'dns.example.com']);
		PfbConfig::write('dns_shared/pfb_dns_ddr', 'on');
		$this->assertSame('off', pfb_dns_ddr_status()['rows'][0]['state'], 'Applied DDR off wins over saved DDR on');
	}

	/** The actual bound nonstandard port stays advertised until it is applied; the unapplied saved port (853, set in setUp) does not override it. */
	public function testAppliedBoundPortWinsOverAnUnappliedSavedPort(): void
	{
		$this->gatewayServes(['udp+tcp 192.0.2.1:53', 'dot 192.0.2.1:8853']);
		$this->gatewayAdvertisement('192.0.2.1', 'dot', 8853);
		$row = pfb_dns_ddr_status()['rows'][0];
		$this->assertSame('matched', $row['state']);
		$this->assertStringContainsString('dot dns.example.com:8853 (192.0.2.1)', $row['reason']);
	}

	/** An address with no owned DNS Name mapping shows its applied advertisement as forwarded, never as a verified name. */
	public function testLoopbackWithoutOwnedNameIsAdvertisedAsForwardedNotChecked(): void
	{
		$this->gatewayServes(['udp+tcp 127.0.0.1:53', 'dot 127.0.0.1:853']);
		$this->gatewayAdvertisement('127.0.0.1');
		$row = pfb_dns_ddr_status()['rows'][0];
		$this->assertSame('matched', $row['state']);
		$this->assertStringContainsString('DNS Name queries are forwarded', $row['reason']);
	}

}
