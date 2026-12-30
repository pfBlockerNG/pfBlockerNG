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
#[CoversFunction('pfb_dns_hold_release')]
final class DnsProxyAppliedGenerationTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	/** Issue #6100: also when an Update gives pfB-DNS the Mode and DNS Interfaces that waited for it. */
	public function testTheApplyJudgesTheGatewayThatServesTheInterfacesWhichWaitedForIt(): void
	{
		$this->judgesTheNewGateway(static function (): void {
			$marker = $GLOBALS['pfb']['pending_marker'] ?? NULL;
			$GLOBALS['pfb']['pending_marker'] = sys_get_temp_dir() . '/pfb_dns_release_' . bin2hex(random_bytes(6));
			try {
				pfb_dns_hold(['pfb_dns_interface' => 'opt9'] + pfb_dns_stored());
				pfb_dns_hold_release();
				self::assertFileDoesNotExist(pfb_dns_held_file());
			} finally {
				unlink_if_exists(pfb_dns_held_file());
				$GLOBALS['pfb']['pending_marker'] = $marker;
			}
		});
	}

	public function testTheApplyJudgesTheGatewayOfTheGenerationItAskedForNotTheOneThatStillServes(): void
	{
		$this->judgesTheNewGateway(pfb_dns_proxy_ensure_running(...));
	}

	private function judgesTheNewGateway(callable $apply): void
	{
		// Given a gateway that serves generation 1, and a Core whose SettingsChanged answers generation 2: until Core applies it,
		// the gateway that answers is the old one; the one that serves generation 2 reports degraded statistics
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		pfb_test_dns_set(['generation' => 1]);
		$degraded = ['part' => 'statistics', 'reason' => 'the restarted gateway reports this'];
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
		$apply();

		// Then it judged generation 2's gateway: its degraded statistics are reported
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, 'the restarted gateway reports this')),
			'notices: ' . json_encode($texts));
	}
}
