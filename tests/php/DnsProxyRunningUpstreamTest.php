<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyReadySeedTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3560 -- an orphaned Resolver (our block, no snapshot) must not override what the running gateway does: the Service line reads what
 * the proxy and its Unbound backend really do (issue #4352: Unbound running is the backend), while the mode says recovery is required.
 */
#[CoversFunction('pfb_dns_status')]
final class DnsProxyRunningUpstreamTest extends TestCase
{
	use DnsProxyReadySeedTrait;

	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';
	private const ORPHAN_RC = "#!/bin/sh\n# refused: the Resolver carries our block and its snapshot is gone\n";

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_interface_ip', 'pfb_test_rcfile_dir'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_rcfile_dir'] = dirname(PFB_DNS_PROXY_RCFILE);
		$this->clearProxyFiles();
		$this->setUpUpstreamFixture();
	}

	protected function tearDown(): void
	{
		$this->tearDownUpstreamFixture();
		$this->clearProxyFiles();
		@unlink(PFB_DNS_PROXY_RCFILE);
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
	}

	/** The rc script an apply writes: the desired state, whether or not the running gateway was started from it. */
	private function desiredRc(string $upstream): void
	{
		// Core's rc script, which hosts the gateway (#4303)
		file_put_contents(PFB_DNS_PROXY_RCFILE, "#!/bin/sh\n/usr/sbin/daemon -p /var/run/pfb_core.pid " . PFB_CORE_DIR
			. "/bin/freebsd-amd64/pfb-core --socket api.sock --listen 127.0.0.1 --port 53 --upstream {$upstream}\n");
	}

	/** A live gateway (child pid 4242, marker published) with the applied upstream (NULL: malformed missing endpoint). */
	private function runningGateway(?string $upstream = '127.0.0.1:5353'): void
	{
		$this->proxyServes();
		$this->seedRunningGateway('4242', $upstream);
	}

	/** Our block in the Resolver with no snapshot to put back, and pfB-DNS on: the orphaned state the status reads as recovery. */
	private function orphanedResolver(): void
	{
		$GLOBALS['config']['unbound'] = [
			'active_interface' => 'lo0',
			'custom_options'   => base64_encode("server:\n# pfBlockerNG DNS proxy\nport: 5354\n# end pfBlockerNG DNS proxy"),
		];
		config_set_path(self::SAVED, '');
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
	}

	public function testAnOrphanedResolverWithAHealthyRunningGatewayReadsRunningInRecoveryMode(): void
	{
		$this->orphanedResolver();
		$this->runningGateway('127.0.0.1:5353');
		file_put_contents(PFB_DNS_PROXY_RCFILE, self::ORPHAN_RC);
		$this->seedUnbound();

		$status = pfb_dns_status();

		$this->assertSame('Running', $status['service'], 'the service is what the proxy really does');
		$this->assertStringStartsWith('Recovery required', $status['mode']);
	}

	public function testAnOrphanedResolverWithADeadBackendNamesTheBackendNotRunning(): void
	{
		$this->orphanedResolver();
		config_set_path('unbound/enable', '');
		$this->runningGateway('127.0.0.1:5353');
		file_put_contents(PFB_DNS_PROXY_RCFILE, self::ORPHAN_RC);
		$this->seedUnbound('127.0.0.1:5353', '5151', FALSE);

		$this->assertSame('Resolver backend not answering: Unbound does not answer on 127.0.0.1:5353', pfb_dns_status()['service']);
	}

	public function testAGatewayStatusWithNoUpstreamFailsClosedEvenWhenTheRcNamesAHealthyOne(): void
	{
		$this->runningGateway(NULL);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'applied status names no upstream, so there is no endpoint to confirm');
	}

	public function testAGatewayStatusWithTwoUpstreamsFailsClosed(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['upstream' => ['127.0.0.1:5353', '127.0.0.1:5353']]);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'an ambiguous applied endpoint is not a single upstream');
	}

	public function testAnUnparsableRunningUpstreamFailsClosed(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['upstream' => 'not-an-endpoint']);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'the strict endpoint validation rejects it');
	}

	public function testAProcessThatIsNotTheInstalledGatewayFailsClosed(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['executable' => '/usr/bin/someone-else']);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'the child pidfile names a process that is not the installed gateway');
	}

	public function testAnotherBinaryUnderTheSameDirectoryFailsClosed(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['executable' => PFB_CORE_DIR . '/bin/freebsd-amd64/pfb-core-debug']);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'a binary that only shares the name prefix is not the gateway the wrapper execs');
	}

	public function testAGatewayPidTheProcessTableDoesNotShowFailsClosed(): void
	{
		$this->proxyServes();
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'no running command for the child pid: nothing to confirm the upstream against');
	}

	public function testAGatewayStatusForAnotherPidFailsClosed(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['pid' => 4243]);
		$this->desiredRc('127.0.0.1:5353');
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'status names another PID, not the child in the pidfile');
	}

	public function testTheBinaryOfTheOtherArchitectureTheWrapperExecsIsTheSameGateway(): void
	{
		$this->proxyServes();
		$this->appliedIdentity(['executable' => PFB_CORE_DIR . '/bin/freebsd-arm64/pfb-core']);
		$this->seedUnbound('127.0.0.1:5353');

		$this->assertTrue(pfb_dns_proxy_serving_ready(), 'pfb_dns.sh execs bin/<target>/pfb-dns for the machine it runs on');
	}

	public function testALiteralQuotedUpstreamFailsClosed(): void
	{
		// Literal quotes are not part of a canonical applied endpoint.
		$this->proxyServes();
		$this->appliedIdentity(['upstream' => "'127.0.0.1:5353'"]);
		$this->seedUnbound('127.0.0.1:5353');

		// Then nothing is confirmed: a quoted argv is not a command line the gateway was started with
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'a literal quote is not part of the endpoint the gateway forwards to');
	}

	public function testABracketedIPv4UpstreamIsJudgedByTheEndpointItNames(): void
	{
		// Given a gateway whose applied upstream is what the Go emitter writes for the config input [127.0.0.1]:5353 (canonical 127.0.0.1:5353),
		// and Unbound owning that endpoint. A noncanonical status wire is rejected elsewhere; this row pins the canonical endpoint's owner check.
		$this->proxyServes();
		$this->appliedIdentity(['upstream' => '127.0.0.1:5353']);
		$this->seedUnbound('127.0.0.1:5353');

		// Then the proxy serves: the applied endpoint is the one Unbound owns over TCP and UDP
		$this->assertTrue(pfb_dns_proxy_serving_ready(), 'the applied endpoint 127.0.0.1:5353 is owned by Unbound');
	}

	public static function upstreamOwnershipRows(): array
	{
		$own = "unbound unbound 5151 3 tcp4 127.0.0.1:5353 *:*\nunbound unbound 5151 4 udp4 127.0.0.1:5353 *:*\n";
		$foreign = "root nc 6161 3 tcp4 127.0.0.1:5353 *:*\nroot nc 6161 4 udp4 127.0.0.1:5353 *:*\n";
		return [
			'owned' => ['127.0.0.1:5353', TRUE, $own, 'ready'],
			'foreign command' => ['127.0.0.1:5353', TRUE, str_replace('nc 6161', 'nc 5151', $foreign), 'foreign'],
			'foreign pid' => ['127.0.0.1:5353', TRUE, str_replace('nc', 'unbound', $foreign), 'foreign'],
			'foreign tcp' => ['127.0.0.1:5353', TRUE, "root nc 6161 3 tcp4 127.0.0.1:5353 *:*\n", 'foreign'],
			'foreign udp' => ['127.0.0.1:5353', TRUE, "root nc 6161 4 udp4 127.0.0.1:5353 *:*\n", 'foreign'],
			'mixed holders' => ['127.0.0.1:5353', TRUE, $own . $foreign, 'foreign'],
			'other port' => ['127.0.0.1:5353', TRUE, str_replace(':5353', ':5354', $foreign), 'unknown'],
			'other address' => ['127.0.0.1:5353', TRUE, str_replace('127.0.0.1', '127.0.0.2', $foreign), 'unknown'],
			'dead Unbound' => ['127.0.0.1:5353', FALSE, $foreign, 'unknown'],
			'malformed inventory' => ['127.0.0.1:5353', TRUE, "root nc 6161\n", 'unknown'],
			'malformed pid' => ['127.0.0.1:5353', TRUE, str_replace('6161', 'invalid', $foreign), 'unknown'],
			'foreign IPv6' => ['[::1]:5353', TRUE, str_replace(['tcp4', 'udp4', '127.0.0.1'], ['tcp6', 'udp6', '[::1]'], $foreign), 'foreign'],
		];
	}

	#[DataProvider('upstreamOwnershipRows')]
	public function testOnlyPositiveForeignOwnershipIsReported(string $endpoint, bool $alive, string $rows, string $expected): void
	{
		$this->runningGateway($endpoint);
		$this->seedUnbound($endpoint, '5151', $alive);
		file_put_contents($GLOBALS['pfb_test_sockstat_output'], $rows);

		$this->assertSame($expected, pfb_dns_proxy_upstream_state());
		$this->assertSame($expected === 'ready', pfb_dns_proxy_upstream_ready());
	}

	public function testEachOwnershipClassificationUsesOnlyItsCurrentEvidence(): void
	{
		$this->runningGateway();
		file_put_contents($GLOBALS['pfb_test_sockstat_output'], "root nc 6161 3 tcp4 127.0.0.1:5353 *:*\n");
		$this->assertSame('foreign', pfb_dns_proxy_upstream_state());
		unlink($this->unboundPidfile());
		$this->assertSame('unknown', pfb_dns_proxy_upstream_state(), 'a missing pidfile is not positive evidence of a foreign owner');

		$this->seedUnbound(alive: FALSE);

		$this->assertSame('Resolver backend not answering: Unbound is not running, so pfB-DNS answers SERVFAIL', pfb_dns_status()['service']);
	}
}
