<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The gateway's actual status wires, captured from the built binary and kept byte for byte (support/real-status-*.wire); Core reports
 * their status line as the applied status (GetDNSStatus, #4459). Only the pid is replaced. A canonical numeric upstream is in the wire; a
 * hostname or scoped-IPv6 upstream is absent from the wire, and the snapshot still serves its DNS Name, listeners and DDR.
 */
#[CoversFunction('pfb_dns_proxy_applied_status')]
#[CoversFunction('pfb_dns_status')]
final class PfbDnsAppliedStatusRealWireConsumerTest extends TestCase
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
		$this->dir = sys_get_temp_dir() . '/pfb_real_wire_' . getmypid() . '_' . uniqid();
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir' => $this->dir,
			'log' => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'pfb_dns' => PfbToggle::On,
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

	/** A box where pfB-DNS serves in Unbound mode (issue #4303): pfBlockerNG, pfB-DNS and a Resolver that listens on lan enabled. */
	private function setProxyMode(): void
	{
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::On;
		config_set_path('unbound/active_interface', 'lan');
		$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1'];
		$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
	}

	/** Core reports the captured status, with only its pid replaced. */
	private function serve(string $file): void
	{
		$body = json_decode(substr((string) file_get_contents(__DIR__ . '/support/' . $file), 0, -4), TRUE, 16, JSON_THROW_ON_ERROR);
		$body['pid'] = 4242;
		pfb_test_dns_set(['raw' => $body]);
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

	public function testCanonicalBracketedIpv4UpstreamIsAcceptedAndReadyWhenUnboundRuns(): void
	{
		// Given the gateway's actual wire for --upstream '[127.0.0.1]:5353', and Unbound running
		$this->proxyServes();
		$this->serve('real-status-bracketed-ipv4.wire');

		// When the applied status is read
		$status = pfb_dns_proxy_applied_status();

		// Then the snapshot is accepted with its canonical upstream, and the gateway is ready
		$this->assertNotNull($status, 'a valid snapshot is accepted');
		$this->assertSame('127.0.0.1:5353', $status['upstream']);
		$this->assertTrue(pfb_dns_proxy_serving_ready());
	}

	public static function absentUpstreamWires(): array
	{
		return [
			'hostname' => ['real-status-hostname.wire'],
			'scoped IPv6' => ['real-status-scoped-ipv6.wire'],
		];
	}

	#[DataProvider('absentUpstreamWires')]
	public function testAnAbsentUpstreamIsAValidSnapshotThatStillServesNameListenersAndDdr(string $file): void
	{
		// Given the gateway's actual wire for a spelling it does not canonicalise (no upstream field), and Unbound running
		$this->proxyServes();
		$this->serve($file);

		// When the applied status is read
		$status = pfb_dns_proxy_applied_status();

		// Then the snapshot is accepted without an upstream, and its name and listeners are kept
		$this->assertNotNull($status, 'an absent upstream is a valid snapshot');
		$this->assertArrayNotHasKey('upstream', $status);
		$this->assertSame('', $status['dns_name'], 'the applied DNS Name is present (empty), not unavailable');
		$this->assertCount(1, $status['listeners']);
		$this->assertSame('listening', $status['listeners'][0]['state']);

		// And the status page keeps the listener and the DDR row, with the name it applied
		$page = pfb_dns_status();
		$this->assertSame('', $page['name']);
		$listener = $status['listeners'][0]['address'];
		// Core's script also names the loopback addresses (#4303), which this captured wire does not report: only its own row is judged
		$this->assertSame(['state' => 'listening', 'reason' => ''], self::rowsOf($page, 'plain')[$listener] ?? NULL);
		$this->assertSame([$listener], array_column($page['ddr']['rows'], 'address'));
	}
}
