<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- a gateway that Core stopped after it answered SettingsChanged (the settings it then read serve no DNS: Core keeps its
 * pid and logs no start error) reports no generation at all, so the apply's wait for it ends once the stop is logged rather than holding
 * the feed pass lock. A restart is not a stop: it logs `starting pid` and its generation comes.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationStoppedTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testTheWaitEndsWhenTheGatewayStoppedAfterCoreAnswered(): void
	{
		// Given a serving gateway, and a Core that answers generation 5 and then stops its gateway: same Core, its ready file gone
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 4]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		$GLOBALS['pfb_test_core_call'] = function (string $method): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			$this->proxyLivesButNeverServes();
			file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "stopped: pfB-DNS serves nothing\n", FILE_APPEND);
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};

		// When the apply tells Core and waits for that generation
		$started = hrtime(TRUE);
		pfb_dns_proxy_ensure_running();

		// Then it does not wait out its budget for a generation a stopped gateway cannot report
		$this->assertLessThan(5.0, (hrtime(TRUE) - $started) / 1e9);
	}
}
