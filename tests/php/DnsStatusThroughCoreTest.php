<?php

declare(strict_types=1);

use PHPUnit\Framework\Assert;
use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #4459: pfB-DNS's status, counts and DNSBL control come from Core's API (GetDNSStatus, DNSBLDisable, DNSBLEnable,
 * AddBypass, RemoveBypass), never from files the gateway writes or its control socket. Core is answered in this process through
 * pfb_core_call()'s test seam.
 */
#[CoversFunction('pfb_dns_proxy_ready')]
#[CoversFunction('pfb_dns_proxy_applied_status')]
#[CoversFunction('pfb_dns_proxy_await_applied')]
#[CoversFunction('pfb_dnsbl_control')]
#[CoversFunction('pfb_outpost_dnsbl_builtin_rows')]
final class DnsStatusThroughCoreTest extends TestCase
{
	private const INSTANCE = '0123456789abcdef0123456789abcdef';

	/** @var list<array{0: string, 1: array<string, mixed>}> the calls Core was asked, in order */
	private array $calls = [];

	/** @var array<string, array{0: bool, 1: mixed}> */
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (['dnsbl_idn', 'dnsbl_tld_allow', 'dnsbl_regex', 'dnsbl_regex_list', 'log', 'errlog'] as $key) {
			$this->saved[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$GLOBALS['pfb']['log'] = $GLOBALS['pfb']['errlog'] = '/dev/null';
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		foreach ($this->saved as $key => [$existed, $value]) {
			if ($existed) {
				$GLOBALS['pfb'][$key] = $value;
			} else {
				unset($GLOBALS['pfb'][$key]);
			}
		}
	}

	/** The smallest applied status a serving gateway reports. */
	private static function applied(): array
	{
		return ['version' => 1, 'pid' => 4242, 'ready' => TRUE, 'no_module' => FALSE, 'reply_log' => FALSE, 'dns_name' => '',
		    'listeners' => [['kind' => 'udp+tcp', 'address' => '127.0.0.1:53', 'state' => 'listening', 'reason' => '']],
		    'name_answers' => [], 'ddr' => FALSE, 'advertisements' => ['127.0.0.1' => ['records' => [], 'additional' => []]], 'degraded' => []];
	}

	/** A GetDNSStatus reply: $state for $generation, from $instance. */
	private static function reply(string $state, int $generation, string $instance = self::INSTANCE, ?array $dnsbl = NULL): array
	{
		$serving = $state === 'serving';
		return ['status' => 200, 'error' => NULL, 'body' => ['instance' => $instance, 'generation' => $serving ? $generation : 0,
		    'outcome' => ['state' => $state, 'generation' => $generation] + ($state === 'failed' ? ['error' => 'no address could be bound'] : []),
		    'status' => $serving ? self::applied() : NULL, 'dnsbl' => $dnsbl]];
	}

	private const DOWN = ['status' => 503, 'error' => NULL, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'Core not connected']]];

	/** Core answers each call with the next of $replies (the last one again once they run out), and records the call. */
	private function core(array ...$replies): void
	{
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params) use (&$replies): array {
			$this->calls[] = [$method, $params];
			return count($replies) > 1 ? array_shift($replies) : $replies[0];
		};
	}

	public function testTheGatewayIsReadyWhileCoreReportsItServing(): void
	{
		$this->core(self::reply('serving', 3));
		$this->assertTrue(pfb_dns_proxy_ready(), 'Core reports pfB-DNS serving');
		$this->assertSame('GetDNSStatus', $this->calls[0][0]);

		$this->core(self::reply('starting', 3));
		$this->assertFalse(pfb_dns_proxy_ready(), 'a gateway still starting is not ready');

		$this->core(self::DOWN);
		$this->assertFalse(pfb_dns_proxy_ready(), 'no Core, no gateway');
	}

	public function testTheAppliedStatusIsTheOneGetDNSStatusCarries(): void
	{
		$this->core(self::reply('serving', 3));
		$applied = pfb_dns_proxy_applied_status();
		$this->assertIsArray($applied, 'a serving gateway has an applied status, with no executable path in it');
		$this->assertSame('127.0.0.1:53', $applied['listeners'][0]['address']);
		$this->assertSame([], $applied['degraded']);

		$this->core(self::reply('stopped', 4));
		$this->assertNull(pfb_dns_proxy_applied_status(), 'a stopped gateway applies nothing');
	}

	public function testTheApplyWaitEndsOnceTheSameCoreReportsTheGenerationServed(): void
	{
		$this->core(self::reply('serving', 1), self::reply('starting', 1), self::reply('serving', 2));
		pfb_dns_proxy_await_applied(2, self::INSTANCE);
		$this->assertCount(3, $this->calls, 'the wait reads the status until generation 2 is applied, and no longer');
	}

	public function testTheApplyWaitEndsOnceAnotherCoreAnswers(): void
	{
		$this->core(self::DOWN, self::reply('starting', 0, 'fedcba9876543210fedcba9876543210'));
		pfb_dns_proxy_await_applied(5, self::INSTANCE);
		$this->assertCount(2, $this->calls, 'a Core that was down is waited for, and a new one ends the wait: it serves the settings it read');
	}

	public function testTheApplyWaitEndsOnAStopOrAFailureOfTheGenerationOrANewerOne(): void
	{
		$this->core(self::reply('failed', 1), self::reply('failed', 2));
		pfb_dns_proxy_await_applied(2, self::INSTANCE);
		$this->assertCount(2, $this->calls, 'a failure of an older generation does not end the wait; one of generation 2 does');

		$this->calls = [];
		$this->core(self::reply('stopped', 3));
		pfb_dns_proxy_await_applied(2, self::INSTANCE);
		$this->assertCount(1, $this->calls, 'a stop for a newer generation ends it');

		$this->calls = [];
		pfb_dns_proxy_await_applied(NULL, self::INSTANCE);
		$this->assertSame([], $this->calls, 'no generation asked, nothing waited for');
	}

	public function testDnsblControlAsksCoreAndAnswersWhatTheDeciderApplied(): void
	{
		$applied = ['status' => 200, 'error' => NULL, 'body' => ['applied' => TRUE, 'message' => 'Python_control: DNSBL disabled for 30 second(s)']];
		$this->core($applied);
		$this->assertSame(['ok' => TRUE, 'message' => 'Python_control: DNSBL disabled for 30 second(s)'], pfb_dnsbl_control('disable', '', '30'));
		pfb_dnsbl_control('enable');
		pfb_dnsbl_control('addbypass', '192.0.2.7', '60');
		pfb_dnsbl_control('removebypass', '192.0.2.7');
		$sent = array_map(static function (array $call): array {
			[$method, $params] = $call;
			Assert::assertMatchesRegularExpression('/\A[0-9a-f]{32}\z/', $params['requestId'] ?? '', "{$method} carries a requestId of its own");
			unset($params['requestId']);
			return [$method, $params];
		}, $this->calls);
		$this->assertSame([['DNSBLDisable', ['seconds' => 30]], ['DNSBLEnable', []], ['AddBypass', ['ip' => '192.0.2.7', 'seconds' => 60]],
		    ['RemoveBypass', ['ip' => '192.0.2.7']]], $sent);
		$this->assertNotSame($this->calls[0][1]['requestId'], $this->calls[1][1]['requestId']);
	}

	public function testDnsblControlSaysWhenCoreHoldsTheChangeUntilPfbDnsStarts(): void
	{
		$reply = static fn (bool $live): array => ['status' => 200, 'error' => NULL,
		    'body' => ['applied' => TRUE, 'live' => $live, 'message' => 'Python_control: DNSBL disabled']];
		$this->core($reply(FALSE), $reply(TRUE));
		$this->assertSame(['ok' => TRUE, 'message' => 'Python_control: DNSBL disabled (held until pfB-DNS starts)'], pfb_dnsbl_control('disable'));
		$this->assertSame(['ok' => TRUE, 'message' => 'Python_control: DNSBL disabled'], pfb_dnsbl_control('disable'));
	}

	public function testDnsblControlRefusesWhatItCannotValidateAndReportsWhatCoreRefused(): void
	{
		$this->core(['status' => 409, 'error' => NULL, 'body' => ['error' => ['code' => 'conflict', 'message' => 'DNSBL Control is off in the DNSBL settings']]]);
		foreach ([['reboot', '', ''], ['addbypass', 'not-an-ip', ''], ['disable', '', '3601'], ['disable', '', 'soon']] as [$cmd, $ip, $seconds]) {
			$this->assertFalse(pfb_dnsbl_control($cmd, $ip, $seconds)['ok'], "{$cmd} {$ip} {$seconds} is refused");
		}
		$this->assertSame([], $this->calls, 'nothing refused here reaches Core');

		$this->assertSame(['ok' => FALSE, 'message' => 'DNSBL Control is off in the DNSBL settings'], pfb_dnsbl_control('enable'));
	}

	public function testTheRegexAliasCountsWhatTheDeciderLoaded(): void
	{
		$GLOBALS['pfb']['dnsbl_idn'] = PfbIdnMode::Off;
		$GLOBALS['pfb']['dnsbl_tld_allow'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_regex'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_regex_list'] = '';
		$this->core(self::reply('serving', 1, self::INSTANCE, ['entries' => 10, 'regex' => 4, 'rejects' => [], 'ledger' => []]));
		$this->assertSame(['DNSBL_Regex' => 4], pfb_outpost_dnsbl_builtin_rows(), 'the feeds\' regex patterns the decider loaded');

		$this->core(self::DOWN);
		$this->assertSame([], pfb_outpost_dnsbl_builtin_rows(), 'no count from Core, and the user regex list off: no row');
	}
}
