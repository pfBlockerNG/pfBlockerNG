<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- the apply's wait for its reconfigure generation holds the feed pass lock, so its 20 s bound is hard: a gateway whose
 * control socket accepts and then never answers costs no status call past it.
 */
#[CoversFunction('pfb_dns_proxy_await_applied')]
final class DnsProxyAppliedGenerationCapTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testAControlSocketThatNeverAnswersCostsNoMoreThanTheBound(): void
	{
		// Given a serving gateway whose control socket takes connections and never answers
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		@unlink($this->controlSocket());
		$server = stream_socket_server('unix://' . $this->controlSocket());
		$this->assertNotFalse($server);

		// When the apply waits for a generation that gateway never reports
		$started = hrtime(TRUE);
		try {
			pfb_dns_proxy_await_applied(5, (string) file_get_contents($GLOBALS['pfb']['dns_proxy_pidfile']), pfb_dns_proxy_log_size());
		} finally {
			fclose($server);
		}

		// Then the wait ends within its bound
		$this->assertLessThan(PFB_DNS_PROXY_APPLIED_WAIT + 0.5, (hrtime(TRUE) - $started) / 1e9);
	}
}
