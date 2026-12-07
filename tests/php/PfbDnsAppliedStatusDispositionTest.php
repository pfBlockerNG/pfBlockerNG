<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The listeners are Core's applied inventory (issue #4303): an address the gateway refused is a row of its own, with the reason it gave.
 */
#[CoversFunction('pfb_dns_status')]
final class PfbDnsAppliedStatusDispositionTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_service_calls', 'pfb_test_service_hook', 'pfb_test_rcfile_writes', 'pfb_test_rcfiles',
		'pfb_test_valid_pids', 'pfb_test_rcfile_dir', 'pfb_test_interface_ip', 'pfb_test_interface_info',
		'pfb_test_configured_ipv6', 'pfb_test_configured_ip_addresses',
	];

	private string $dir;
	private array $savedGlobals = [];
	private ?string $savedChroot = NULL;

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_applied_disposition_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir,
			'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'pfb_dns' => PfbToggle::On,
			'unbound_state' => PfbToggle::On,
			'enable' => PfbToggle::On,
		]);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
		$this->setProxyMode();
		// A restart re-reads the package's settings: the keys it reads are present, as in DnsMetricLifecycleTest, not undefined.
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0', ['pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443']);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '192.0.2.53');
		config_set_path('installedpackages/pfblockerng/config/0/skipfeed', '');
		$this->savedChroot = $GLOBALS['g']['unbound_chroot_path'] ?? NULL;
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
	}

	protected function tearDown(): void
	{
		$this->tearDownUpstreamFixture();
		$this->clearProxyFiles();
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		if ($this->savedChroot === NULL) {
			unset($GLOBALS['g']['unbound_chroot_path']);
		} else {
			$GLOBALS['g']['unbound_chroot_path'] = $this->savedChroot;
		}
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->dir);
	}

	/** A box where pfB-DNS serves in Unbound mode (issue #4303): pfBlockerNG, pfB-DNS and a Resolver that listens on lan enabled. */
	private function setProxyMode(): void
	{
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		config_set_path('unbound/active_interface', 'lan');
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
	}

	/**
	 * @param list<array{kind:string,address:string,state:string,reason:string}> $listeners
	 * @param list<string> $locals the hosts of the listening plain listeners, each with an empty advertisement
	 */
	private static function snapshot(array $listeners, array $locals): array
	{
		$advertisements = [];
		foreach ($locals as $host) {
			$advertisements[$host] = ['records' => [], 'additional' => []];
		}
		return [
			'version' => 1, 'pid' => 4242,
			'ready' => TRUE, 'upstream' => '127.0.0.1:5353', 'dns_name' => 'fw.example.lan',
			'listeners' => $listeners, 'name_answers' => (object) [], 'ddr' => FALSE,
			'advertisements' => (object) $advertisements,
		];
	}

	/** @return array<string,array{state:string,reason:string}> address => state and reason, over one transport's rows */
	private static function rowsOf(array $status, string $transport): array
	{
		$rows = [];
		foreach ($status['transports'][$transport]['rows'] ?? [] as $row) {
			foreach ($row['addresses'] as $address) {
				$rows[$address] = ['state' => $row['state'], 'reason' => $row['reason']];
			}
		}
		ksort($rows);
		return $rows;
	}

	public function testAListenerTheGatewayRefusedKeepsTheReasonItGaveForIt(): void
	{
		// Given a gateway that serves 192.0.2.1 and refuses 192.0.2.2 with a reason
		$this->proxyServes();
		pfb_test_dns_set(['raw' => self::snapshot([
			['kind' => 'udp+tcp', 'address' => '192.0.2.1:53', 'state' => 'listening', 'reason' => ''],
			['kind' => 'udp+tcp', 'address' => '192.0.2.2:53', 'state' => 'refused', 'reason' => 'Address in use'],
		], ['192.0.2.1'])]);

		// When the status is read
		$rows = self::rowsOf(pfb_dns_status(), 'plain');

		// Then the refusal is what the row says
		$this->assertSame([
			'192.0.2.1:53' => ['state' => 'listening', 'reason' => ''],
			'192.0.2.2:53' => ['state' => 'not_listening', 'reason' => 'Address in use'],
		], $rows);
	}
}
