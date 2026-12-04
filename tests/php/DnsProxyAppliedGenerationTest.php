<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4303 -- Core reconfigures pfB-DNS after SettingsChanged has answered, and a listener change restarts its gateway then. The
 * apply judges the gateway only once Core reports the reconfigure generation that SettingsChanged named as applied.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
final class DnsProxyAppliedGenerationTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testTheApplyJudgesTheGatewayOfTheGenerationItAskedForNotTheOneThatStillServes(): void
	{
		// Given a gateway that serves generation 1, and a Core whose SettingsChanged answers generation 2: until Core applies it,
		// the gateway that answers is the old one; the one that serves generation 2 reports a degraded DNSBL
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$degraded = ['part' => 'dnsbl', 'reason' => 'the restarted gateway reports this'];
		$later = self::appliedStatusFixture(['generation' => 2, 'listeners' => [], 'degraded' => [$degraded]]);
		$this->standIn($this->controlSocket(), [], ['listening' => $this->commandListeners(),
			'status_later' => json_encode($later, JSON_THROW_ON_ERROR) . "\nok\n"]);
		$this->seedRunningGateway();
		$this->gatewayStatus(['generation' => 1]);
		file_put_contents(pfb_dns_proxy_certificate_pushed_path(), hash('sha256', (string) file_get_contents($GLOBALS['pfb']['dns_proxy_cert'])));
		$GLOBALS['pfb_test_core_call'] = static fn(string $method): array => $method === 'SettingsChanged'
			? ['status' => 200, 'body' => ['dnsGeneration' => 2], 'error' => NULL] : ['status' => 0, 'body' => NULL, 'error' => 'no Core'];

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then it judged generation 2's gateway: its degraded DNSBL is reported
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, 'the restarted gateway reports this')),
			'notices: ' . json_encode($texts));
	}
}
