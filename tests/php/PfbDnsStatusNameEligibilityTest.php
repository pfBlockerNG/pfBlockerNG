<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * The DNS Name the status shows, by mode. The off returns (not in use, recovery, on but not active) show ''. A moved box that is on is
 * expected to run, and a gateway whose child process is alive is running: when no valid applied snapshot answers for either, the name is
 * NULL (Unavailable). Otherwise it is ''. A valid applied snapshot names the gateway it describes, even while pfB-DNS is being turned off.
 */
#[CoversFunction('pfb_dns_status')]
final class PfbDnsStatusNameEligibilityTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const GLOBALS = [
		'pfb', 'config', 'pfb_test_service_calls', 'pfb_test_valid_pids', 'pfb_test_rcfile_dir',
		'pfb_test_interface_ip', 'pfb_test_interface_info',
	];

	private string $dir;
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);
		}
		$this->dir = sys_get_temp_dir() . '/pfb_name_eligibility_' . getmypid() . '_' . uniqid();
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
		PfbConfig::write('dns/pfb_dns_name', 'saved.example.com');
		$GLOBALS['pfb_test_service_calls'] = [];
		$GLOBALS['pfb_test_valid_pids'] = [];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		@unlink(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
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
		@unlink(PFB_DNS_PROXY_RCFILE);
		rmdir_recursive($this->dir);
	}

	/** The Resolver pfB-DNS fronts in Unbound mode (issue #4303: config.xml keeps it as the admin set it): it listens on lan. */
	private function moved(): void
	{
		config_set_path('unbound/active_interface', 'lan');
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
	}

	public function testAnOffBoxThatIsNotRunningKeepsAnEmptyName(): void
	{
		// Given a moved Resolver with pfB-DNS off, and no gateway running
		$this->moved();
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		$this->clearProxyFiles();

		// When the status is read
		$status = pfb_dns_status();

		// Then nothing is applied, and the name stays empty
		$this->assertFalse($status['active']);
		$this->assertSame('', $status['name']);
	}

	public function testABoxNotInUseKeepsAnEmptyName(): void
	{
		// Given pfB-DNS off, so it does not serve, and no gateway running
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::Off;
		$this->clearProxyFiles();

		// When the status is read
		$status = pfb_dns_status();

		// Then the box is not in use, and its name stays empty
		$this->assertSame('Not in use', $status['service']);
		$this->assertSame('', $status['name']);
	}

	public function testAnOnBoxThatIsNotActiveKeepsAnEmptyName(): void
	{
		// Given pfB-DNS on but pfBlockerNG disabled, so it does not serve
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		$this->clearProxyFiles();

		// When the status is read
		$status = pfb_dns_status();

		// Then the box is not in use, and its name stays empty
		$this->assertSame('Not in use', $status['service']);
		$this->assertSame('', $status['name']);
	}

	public function testAStoppedOwnedOnBoxWithNoAnswerIsUnavailable(): void
	{
		// Given a moved Resolver with pfB-DNS on, expected to run, and no gateway running
		$this->moved();
		$this->clearProxyFiles();

		// When the status is read
		$status = pfb_dns_status();

		// Then the gateway is stopped, and what it applies is unavailable rather than absent
		$this->assertTrue($status['active']);
		$this->assertSame('Stopped', $status['service']);
		$this->assertNull($status['name']);
	}

	public function testAnOwnedOnBoxWhoseChildIsAliveButNeverServesIsUnavailable(): void
	{
		// Given a moved Resolver with pfB-DNS on, and a gateway process alive that never serves
		$this->moved();
		$this->proxyLivesButNeverServes();

		// When the status is read
		$status = pfb_dns_status();

		// Then the process is running, its applied snapshot cannot be read, and the name is unavailable
		$this->assertSame('Starting', $status['service']);
		$this->assertNull($status['name']);
	}
}
