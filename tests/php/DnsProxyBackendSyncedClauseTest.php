<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- the PROXYv2 port P of Unbound's loopback backend pair has one source, the `proxy-protocol-port:` line of pfBlockerNG's clause in the
 * Resolver's Custom Options. pfSense's Resolver sync copies Custom Options from the primary, so a secondary's clause can name another pair than its
 * running gateway forwards to: the Service line says so, and the next tick restarts the gateway onto the clause's pair. Nothing is restored, and
 * Unbound is not touched (issue #4352: nothing checks who holds the pair).
 */
#[CoversFunction('pfb_dns_proxy_backend_problem')]
#[CoversFunction('pfb_dns_proxy_upstream_stale')]
#[CoversFunction('pfb_dns_proxy_serving_ready')]
#[CoversFunction('pfblockerng_tick')]
final class DnsProxyBackendSyncedClauseTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** @var list<string> the gateway's starts and restarts, in order */
	private array $events = [];
	/** @var list<?string> the --upstream the rc script carried at each start or restart of the gateway */
	private array $upstreamAtStart = [];

	/** The --upstream of the rc script the gateway would start with. */
	private function rcUpstream(): ?string
	{
		return preg_match("/ --upstream '([^']+)'/", (string) @file_get_contents(PFB_DNS_PROXY_RCFILE), $match) === 1 ? $match[1] : NULL;
	}

	/** A secondary whose gateway serves, forwarding to 5353, with a gateway start that serves what its rc script names. */
	private function secondaryServing(): void
	{
		$this->activate(TRUE);
		$this->behaviour = 'serves';
		$fixture = $GLOBALS['pfb_test_service_hook'];
		$GLOBALS['pfb_test_service_hook'] = function (string $fn, string $service) use ($fixture): void {
			if ($service !== 'pfb_dns_proxy' || !in_array($fn, ['start_service', 'restart_service'], TRUE)) {
				$fixture($fn, $service);
				return;
			}
			$this->events[] = $fn;
			$this->upstreamAtStart[] = $this->rcUpstream();
			$this->proxyServes();
			$this->standInsStop();
			$this->seedRunningGateway('4242', $this->rcUpstream());
		};
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	/** The Resolver sync copies the primary's clause (P = 5355) into Custom Options. */
	private function primaryClauseSynced(): void
	{
		$synced = preg_replace(['/@5353\b/', '/proxy-protocol-port: 5353/', '/^port: 5354$/m'], ['@5355', 'proxy-protocol-port: 5355', 'port: 5356'], $this->customText());
		config_set_path('unbound/custom_options', base64_encode((string) $synced));
	}

	public function testAClauseTheResolverSyncCopiedFromThePrimaryMakesTheNextTickFollowItWithoutRestoringAnything(): void
	{
		// Given a secondary whose gateway serves, forwarding to 5353, and the Resolver sync that copied the primary's clause (P = 5355)
		$this->secondaryServing();
		$snapshot = (string) config_get_path(self::SAVED, '');
		$this->primaryClauseSynced();
		$this->assertSame('5355', pfb_dns_proxy_backend_port(), 'before: the clause names the primary\'s pair');
		$this->assertSame('127.0.0.1:5353', $this->rcUpstream(), 'before: the gateway\'s script still says 5353');
		$this->assertFalse(pfb_dns_proxy_serving_ready(), 'before: a gateway forwarding to another pair than the clause names does not serve');
		$this->assertSame('Resolver backend not answering: the gateway forwards to 127.0.0.1:5353, but the clause in the Resolver names ' .
			"Unbound's backend on 127.0.0.1:5355; the next update restarts the gateway", pfb_dns_status()['service'],
			'before: the Service line names the pair the gateway forwards to and the one the clause names');

		// When one tick runs
		$this->tick();

		// Then the gateway was restarted onto 5355 with a script that says so; Unbound was not touched and nothing was restored
		$this->assertSame(['restart_service'], $this->events);
		$this->assertSame(['127.0.0.1:5355'], $this->upstreamAtStart);
		$this->assertSame('127.0.0.1:5355', $this->rcUpstream());
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound was not regenerated');
		$this->assertSame('Running', pfb_dns_status()['service']);
		$this->assertSame($snapshot, (string) config_get_path(self::SAVED, ''), 'the snapshot is kept byte for byte');
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'the Resolver stays moved');

		// ... and a second tick has nothing to do
		$this->tick();
		$this->assertSame(['restart_service'], $this->events);
	}

	public function testAGatewayForwardingToTheOtherLoopbackFamilyIsNamedAsSuchAndNeverAsAStoppedUnbound(): void
	{
		// Given a running Unbound and a gateway whose applied upstream is ::1 on the clause's port while the clause's address is 127.0.0.1
		$this->secondaryServing();
		$this->assertNull(pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']), 'before: the clause\'s own pair is no problem');

		// Then the reason names the two endpoints, never an Unbound that is not running
		$this->assertSame("the gateway forwards to [::1]:5353, but the clause in the Resolver names Unbound's backend on 127.0.0.1:5353; " .
			'the next update restarts the gateway', pfb_dns_proxy_backend_problem(['upstream' => '[::1]:5353']));
	}

	public function testATickDoesNotRestartTheGatewayOntoASyncedPairWhileTheListenPortKeepsItsRcScript(): void
	{
		// Given a secondary whose synced clause names 5355, and a Listen Port on 5356, the plain port of that pair: the rc script is kept as it is
		$this->secondaryServing();
		$this->primaryClauseSynced();
		config_set_path('unbound/port', '5356');
		$this->assertNotNull(pfb_dns_proxy_listen_port_conflict(), 'before: the Listen Port is on the clause\'s pair');

		// When two ticks run
		$this->tick();
		$this->tick();

		// Then nothing was restarted: a restart would start the same kept --upstream again, every tick
		$this->assertSame([], $this->events);
		$this->assertSame('127.0.0.1:5353', $this->rcUpstream());

		// ... and the Service line names the Listen Port as what keeps the gateway behind, not an update that will not come
		$this->assertSame('Resolver backend not answering: the gateway forwards to 127.0.0.1:5353, but the clause in the Resolver names ' .
			"Unbound's backend on 127.0.0.1:5355; the gateway follows once the DNS Resolver's Listen Port (5356) is off that pair",
			pfb_dns_status()['service']);
	}
}
