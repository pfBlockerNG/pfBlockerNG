<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- what ends the apply's wait for its reconfigure generation early: only a stop or start error logged after Core was
 * told. A restart in progress is no such end (its gateway serves again with the generation), and neither is a line an earlier
 * start logged before the tell.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationWindowTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	private const DEGRADED = 'the restarted gateway reports this';

	/** A gateway serving generation 4, whose status after the first names generation 5 and a degraded DNSBL. */
	private function servingThenGeneration5(): void
	{
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$later = self::appliedStatusFixture(['generation' => 5, 'listeners' => [], 'degraded' => [['part' => 'dnsbl', 'reason' => self::DEGRADED]]]);
		$this->standIn($this->controlSocket(), [], ['listening' => $this->commandListeners(),
			'status_later' => json_encode($later, JSON_THROW_ON_ERROR) . "\nok\n"]);
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 4]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
	}

	private function assertGeneration5Judged(): void
	{
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, self::DEGRADED)), 'notices: ' . json_encode($texts));
	}

	public function testARestartInProgressIsWaitedFor(): void
	{
		// Given a Core that answers generation 5 and restarts its gateway: the ready file goes, the restart logs its start, and the
		// gateway serves again a second later
		$this->servingThenGeneration5();
		$marker = $this->proxyMarker();
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use ($marker): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			@unlink($marker);
			file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "starting pid 4242\n", FILE_APPEND);
			exec('(sleep 1; printf "4242\n" > ' . escapeshellarg($marker) . ') > /dev/null 2>&1 &');
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then it judged the restarted gateway
		$this->assertGeneration5Judged();
	}

	public function testAStopOrStartErrorLoggedBeforeTheTellDoesNotEndTheWait(): void
	{
		// Given a log that already holds an earlier stop and an earlier start error, a gateway serving generation 4, and a Core that
		// answers generation 5 and applies it a second later (its status then names a degraded DNSBL)
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 4]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "stopped: pfB-DNS serves nothing\npfb_dns_gateway: an earlier start failed\n", FILE_APPEND);
		$status = $this->controlSocket() . '.status';
		file_put_contents("{$status}.next", json_encode(self::appliedStatusFixture(['pid' => 4242, 'generation' => 5,
			'degraded' => [['part' => 'dnsbl', 'reason' => self::DEGRADED]]]), JSON_THROW_ON_ERROR));
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use ($status): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			exec('(sleep 1; mv ' . escapeshellarg("{$status}.next") . ' ' . escapeshellarg($status) . ') > /dev/null 2>&1 &');
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then the earlier lines did not end its wait: it judged generation 5's gateway
		$this->assertGeneration5Judged();
	}
}
