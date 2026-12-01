<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- the PROXYv2 port P of Unbound's loopback backend pair has one source, the `proxy-protocol-port:` line of pfBlockerNG's clause in the
 * Resolver's Custom Options. pfSense's Resolver sync copies Custom Options from the primary, so a secondary's clause can name another pair than its
 * running gateway forwards to: the Service line says so, the adapter hands Core the clause's port, and the tick tells Core to read it (issue #4303:
 * Core configures pfB-DNS). Nothing is restored, and Unbound is not touched (issue #4352: nothing checks who holds the pair).
 */
#[CoversFunction('pfb_dns_proxy_backend_problem')]
#[CoversFunction('pfb_dns_proxy_upstream_stale')]
#[CoversFunction('pfb_core_dns_platform')]
#[CoversFunction('pfblockerng_tick')]
final class DnsProxyBackendSyncedClauseTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** A secondary whose gateway serves, forwarding to 5353. */
	private function secondaryServing(): void
	{
		$this->activate(TRUE);
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	/** The Resolver sync copies the primary's clause (P = 5355) into Custom Options. */
	private function primaryClauseSynced(): void
	{
		$synced = preg_replace(['/@5353\b/', '/proxy-protocol-port: 5353/', '/^port: 5354$/m'], ['@5355', 'proxy-protocol-port: 5355', 'port: 5356'], $this->customText());
		config_set_path('unbound/custom_options', base64_encode((string) $synced));
	}

	public function testAClauseTheResolverSyncCopiedFromThePrimaryIsHandedToCoreAndTheTickTellsCoreToReadIt(): void
	{
		// Given a secondary whose gateway serves, forwarding to 5353, and the Resolver sync that copied the primary's clause (P = 5355)
		$this->secondaryServing();
		$snapshot = (string) config_get_path(self::SAVED, '');
		$this->assertSame('5353', pfb_core_dns_platform()['resolver']['backendPort'], 'before: Core is handed the pair the gateway forwards to');
		$this->primaryClauseSynced();
		$this->assertSame('5355', pfb_dns_proxy_backend_port(), 'before: the clause names the primary\'s pair');

		// Then the Service line names the pair the gateway forwards to and the one the clause names, and Core is handed the clause's
		$this->assertSame('Resolver backend not answering: the gateway forwards to 127.0.0.1:5353, but the clause in the Resolver names ' .
			"Unbound's backend on 127.0.0.1:5355; pfB-DNS follows it at the next tick", pfb_dns_status()['service']);
		$this->assertSame('5355', pfb_core_dns_platform()['resolver']['backendPort']);

		// When one tick runs
		$this->tick();

		// Then it told Core to read the platform data again; Unbound was not touched, nothing was restarted from PHP and nothing was restored
		$this->assertContains('InterfacesChanged', $this->tickCoreCalls);
		$this->assertSame([], $this->proxyCalls);
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound was not regenerated');
		$this->assertSame($snapshot, (string) config_get_path(self::SAVED, ''), 'the snapshot is kept byte for byte');
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'the Resolver stays moved');
	}

	public function testAGatewayForwardingToTheOtherLoopbackFamilyIsNamedAsSuchAndNeverAsAStoppedUnbound(): void
	{
		// Given a running Unbound and a gateway whose applied upstream is ::1 on the clause's port while the clause's address is 127.0.0.1
		$this->secondaryServing();
		$this->assertNull(pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']), 'before: the clause\'s own pair is no problem');

		// Then the reason names the two endpoints, never an Unbound that is not running
		$this->assertSame("the gateway forwards to [::1]:5353, but the clause in the Resolver names Unbound's backend on 127.0.0.1:5353; " .
			'pfB-DNS follows it at the next tick', pfb_dns_proxy_backend_problem(['upstream' => '[::1]:5353']));
	}
}
