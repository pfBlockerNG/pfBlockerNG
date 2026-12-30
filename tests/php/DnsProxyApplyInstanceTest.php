<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyMovedResolverFixtureTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4459 (review): the apply waits on the Core instance and the generation that one SettingsChanged answer names, so a
 * status read that fails before Core is told cannot end the wait early.
 */
#[CoversFunction('pfb_dns_proxy_ensure_running')]
#[CoversFunction('pfb_core_settings_changed')]
final class DnsProxyApplyInstanceTest extends TestCase
{
	use DnsProxyMovedResolverFixtureTrait;

	public function testAStatusThatDidNotAnswerBeforeCoreWasToldDoesNotEndTheWait(): void
	{
		// Given a gateway serving generation 1, a Core whose GetDNSStatus does not answer until it is told, and whose
		// SettingsChanged answers generation 2 of its instance; the gateway that serves generation 2 reports degraded statistics
		$this->activate(TRUE);
		pfb_core_service();
		$this->proxyServes();
		$this->seedRunningGateway();
		pfb_test_dns_set(['generation' => 1, 'instance' => str_repeat('a', 32)]);
		$degraded = ['part' => 'statistics', 'reason' => 'the restarted gateway reports this'];
		$told = FALSE;
		$polls = 0;
		$GLOBALS['pfb_test_core_call'] = static function (string $method, array $params) use (&$told, &$polls, $degraded): array {
			if ($method === 'SettingsChanged') {
				$told = TRUE;
				return ['status' => 200, 'body' => ['dnsGeneration' => 2, 'dnsInstance' => str_repeat('a', 32)], 'error' => NULL];
			}
			if ($method === 'GetDNSStatus' && !$told) {
				return ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
			}
			// Core applies generation 2 only while the apply waits for it, at the wait's second status read
			$waiting = in_array('pfb_dns_proxy_await_applied', array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function'), TRUE);
			if ($method === 'GetDNSStatus' && $waiting && ++$polls === 2) {
				pfb_test_dns_set(['generation' => 2, 'status' => ['degraded' => [$degraded]] + $GLOBALS['pfb_test_dns']['status']]);
			}
			return pfb_test_core_default_call($method, $params);
		};

		// When the apply tells Core and judges what serves
		pfb_dns_proxy_ensure_running();

		// Then it waited for generation 2 and judged its gateway: the degraded statistics are reported
		$texts = array_column($this->notices(), 'notice');
		$this->assertNotEmpty(array_filter($texts, static fn(string $t): bool => str_contains($t, 'the restarted gateway reports this')),
			'notices: ' . json_encode($texts));
	}

	public function testSettingsChangedNamesTheGenerationOnlyWithItsInstance(): void
	{
		$GLOBALS['pfb']['core_settings_failed'] = sys_get_temp_dir() . '/pfb_apply_instance_' . bin2hex(random_bytes(6));
		$answer = static fn(array $body): callable => static fn(): array => ['status' => 200, 'body' => $body, 'error' => NULL];

		$this->assertNull(pfb_core_settings_changed($answer(['dnsGeneration' => 7, 'dnsInstance' => 'abc']), TRUE, $generation, $instance));
		$this->assertSame([7, 'abc'], [$generation, $instance], 'the pair one answer names');

		pfb_core_settings_changed($answer(['dnsGeneration' => 7]), TRUE, $generation, $instance);
		$this->assertSame([NULL, NULL], [$generation, $instance], 'a generation without its instance cannot be waited on');
	}
}
