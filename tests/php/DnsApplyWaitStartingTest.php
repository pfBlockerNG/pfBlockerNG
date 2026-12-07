<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4459 (review): a start still running for the generation the apply waits for does not end the wait; only that generation
 * served, stopped or failed does.
 */
#[CoversFunction('pfb_dns_proxy_await_applied')]
final class DnsApplyWaitStartingTest extends TestCase
{
	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
	}

	public function testAStartForTheWaitedGenerationDoesNotEndTheWait(): void
	{
		$instance = str_repeat('a', 32);
		$reply = static fn(string $state, int $generation): array => ['status' => 200, 'error' => NULL, 'body' => [
		    'instance' => $instance, 'generation' => $state === 'serving' ? $generation : 1,
		    'outcome' => ['state' => $state, 'generation' => $generation], 'status' => NULL, 'dnsbl' => NULL]];
		$replies = [$reply('starting', 2), $reply('starting', 2), $reply('serving', 2)];
		$calls = 0;
		$GLOBALS['pfb_test_core_call'] = static function () use (&$replies, &$calls): array {
			$calls++;
			return count($replies) > 1 ? array_shift($replies) : $replies[0];
		};
		pfb_dns_proxy_await_applied(2, $instance);
		$this->assertSame(3, $calls, 'the wait reads on through the start of generation 2 until it serves');
	}
}
