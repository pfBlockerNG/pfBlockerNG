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
		$this->seedRunningGateway();
		pfb_test_dns_set(['generation' => 1]);
		$degraded = ['part' => 'dnsbl', 'reason' => 'the restarted gateway reports this'];
		$polls = 0;
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$polls, $degraded): array {
			if ($method === 'SettingsChanged') {
				return ['status' => 200, 'body' => ['dnsGeneration' => 2, 'dnsInstance' => str_repeat('a', 32)], 'error' => NULL];
			}
			// Core applies generation 2 only while the apply waits for it, at its second status read: an apply that judged
			// without waiting would find generation 1's gateway
			$waiting = in_array('pfb_dns_proxy_await_applied', array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function'), TRUE);
			if ($method === 'GetDNSStatus' && $waiting && ++$polls === 2) {
				pfb_test_dns_set(['generation' => 2, 'status' => ['degraded' => [$degraded]] + $GLOBALS['pfb_test_dns']['status']]);
			}
			return pfb_test_core_default_call($method, $params);
		};

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then it judged generation 2's gateway: its degraded DNSBL is reported
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, 'the restarted gateway reports this')),
			'notices: ' . json_encode($texts));
	}
}
