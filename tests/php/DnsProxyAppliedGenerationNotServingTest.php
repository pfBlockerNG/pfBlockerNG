<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- the apply waits for its reconfigure generation only so that it does not judge the gateway the change replaces. A
 * gateway that did not serve when Core was told (Core stopped it earlier, for settings that served no DNS) is nothing to replace: the
 * apply does not wait for a generation that a stopped gateway never reports, holding the feed pass lock.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationNotServingTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testTheApplyDoesNotWaitWhenNoGatewayServedAtTheTell(): void
	{
		// Given a Core whose gateway already stopped (it runs, its ready file is gone, it reports no generation), and which answers
		// generation 5 and keeps its gateway stopped
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyLivesButNeverServes();
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		$GLOBALS['pfb_test_core_call'] = static function (string $method): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};

		// When the apply tells Core
		$started = hrtime(TRUE);
		pfb_dns_proxy_ensure_running();

		// Then it does not wait out its budget for that generation
		$this->assertLessThan(5.0, (hrtime(TRUE) - $started) / 1e9);
	}
}
