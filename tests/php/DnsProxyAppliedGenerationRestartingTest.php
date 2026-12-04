<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- a gateway that is not ready when Core is told because a restart Core began earlier is still booting (its start is
 * logged, its ready file is not back yet) is the gateway the change replaces: the apply waits for its reconfigure generation rather
 * than judge that restart.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationRestartingTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	private const DEGRADED = 'the generation the apply asked for reports this';

	public function testARestartBegunBeforeTheTellIsNoReasonToSkipTheWait(): void
	{
		// Given a gateway in a restart Core began earlier (its start logged, its ready file gone and back 0.3 s after the tell, serving
		// generation 4), and a Core that answers generation 5, whose status (a degraded DNSBL) comes after
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$later = self::appliedStatusFixture(['generation' => 5, 'listeners' => [], 'degraded' => [['part' => 'dnsbl', 'reason' => self::DEGRADED]]]);
		$this->standIn($this->controlSocket(), [], ['listening' => $this->commandListeners(),
			'status_later' => json_encode($later, JSON_THROW_ON_ERROR) . "\nok\n"]);
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 4]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		$marker = $this->proxyMarker();
		@unlink($marker);
		file_put_contents($GLOBALS['pfb']['dns_proxy_log'], "starting pid 4242\n", FILE_APPEND);
		$GLOBALS['pfb_test_core_call'] = static function (string $method) use ($marker): array {
			if ($method !== 'SettingsChanged') {
				return ['status' => 0, 'body' => NULL, 'error' => 'no Core'];
			}
			// the restart becomes ready only after the tell: the apply cannot see it ready before it told Core
			exec('(sleep 0.3; printf "4242\n" > ' . escapeshellarg($marker) . ') > /dev/null 2>&1 &');
			return ['status' => 200, 'body' => ['dnsGeneration' => 5], 'error' => NULL];
		};

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then it judged the gateway of generation 5
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, self::DEGRADED)), 'notices: ' . json_encode($texts));
	}
}
