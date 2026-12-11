<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3848 -- the gateway's applied upstream is compared with the backend pair of pfBlockerNG's clause (127.0.0.1 or ::1 on its port P):
 * a gateway forwarding elsewhere is named with both endpoints, never as an Unbound that is not running.
 */
#[CoversFunction('pfb_dns_proxy_backend_problem')]
final class DnsProxyBackendSyncedClauseTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** A box whose gateway serves, forwarding to 5353. */
	private function secondaryServing(): void
	{
		$this->activate(TRUE);
		$this->proxyServes();
		$this->seedRunningGateway();
	}

	public function testAGatewayForwardingToTheOtherLoopbackFamilyIsNamedAsSuchAndNeverAsAStoppedUnbound(): void
	{
		// Given a running Unbound and a gateway whose applied upstream is ::1 on the clause's port while the clause's address is 127.0.0.1
		$this->secondaryServing();
		$this->assertNull(pfb_dns_proxy_backend_problem(['upstream' => '127.0.0.1:5353']), 'before: the clause\'s own pair is no problem');

		// Then the reason names the two endpoints, never an Unbound that is not running
		$this->assertSame("the gateway forwards to [::1]:5353, but the clause in the Resolver names Unbound's backend on 127.0.0.1:5353; " .
			'pfB-DNS follows it within five minutes', pfb_dns_proxy_backend_problem(['upstream' => '[::1]:5353']));
	}
}
