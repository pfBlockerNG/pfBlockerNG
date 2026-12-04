<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- the apply's wait for the reconfigure generation SettingsChanged named holds the feed pass lock, so it ends as soon as
 * that generation can no longer come: Core restarted after it answered (a new Core counts from 0 and serves the settings it read at
 * its start), or the gateway's start failed (no status until its retry).
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationEndTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** A gateway that serves, its certificate pushed, and a Core whose SettingsChanged answers generation 5 and then does $after. */
	private function servingAndTold(Closure $after): void
	{
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 4]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use ($after): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			$after();
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};
	}

	/** Seconds pfb_dns_proxy_ensure_running() takes. */
	private static function timedApply(): float
	{
		$started = hrtime(TRUE);
		pfb_dns_proxy_ensure_running();
		return (hrtime(TRUE) - $started) / 1e9;
	}

	public function testTheWaitEndsWhenCoreRestartedAfterItAnswered(): void
	{
		// Given a Core that answers generation 5 and is then replaced by a new Core, whose gateway serves and counts from 0
		$this->servingAndTold(function (): void {
			$this->proxyServes('4343');
			$this->gatewayStatus(['pid' => 4343, 'generation' => 0]);
		});

		// Then the apply does not wait out its budget for a generation the new Core never reaches
		$this->assertLessThan(5.0, self::timedApply());
	}

	public function testTheWaitEndsWhenTheGatewayStartFailed(): void
	{
		// Given a Core that answers generation 5 and whose gateway restart then fails: no status, and the failure logged
		$this->servingAndTold(function (): void {
			$this->proxyLivesButNeverServes();
			file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "starting pid 4242\npfb_dns_gateway: no address could be bound\n", FILE_APPEND);
		});

		// Then the apply does not wait out its budget for a generation that only the start's retry could apply
		$this->assertLessThan(5.0, self::timedApply());
	}
}
