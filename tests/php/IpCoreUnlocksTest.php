<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #1508 (owner, 2026-12-14, and its amendment): Core holds the temporary IP unlocks, each an address, the table it is
 * unlocked from and its expiry, and is their only writer: it has the Outpost punch or restore the live table and the alias
 * file. The Alerts page reads Core's set (GetTemporaryIPUnlocks) to show the unlocked addresses, and each Unlock, Lock,
 * Suppress and Whitelist sends Core the whole set with the one address added or removed (SetTemporaryIPUnlocks); a Suppress or
 * Whitelist names the address as exempt, so its end puts nothing back. PHP keeps no store of its own: /tmp/ip_unlock is gone.
 */
#[CoversFunction('pfb_ip_unlocks')]
#[CoversFunction('pfb_ip_unlock_toggle')]
final class IpCoreUnlocksTest extends TestCase
{
	/**
	 * A fake pfb_core_call(): answers each method from $answers and records the calls.
	 *
	 * @param array<string, array{status: int, body: ?array, error: ?string}> $answers
	 * @return array{0: callable, 1: ArrayObject<int, array{string, array}>}
	 */
	/** An expiry no test outlives. */
	private const LIVE = PHP_INT_MAX;

	private static function core(array $answers): array
	{
		$calls = new ArrayObject();
		$call = function (string $method, array $params) use ($answers, $calls): array {
			$calls[] = [$method, $params];
			return $answers[$method] ?? ['status' => 200, 'body' => [], 'error' => NULL];
		};
		return [$call, $calls];
	}

	private static function held(array $unlocks, bool $queued = FALSE): array
	{
		return ['GetTemporaryIPUnlocks' => ['status' => 200, 'body' => ['unlocks' => $unlocks] + ($queued ? ['queued' => TRUE] : []), 'error' => NULL]];
	}

	public function testTheSetIsReadFromCoreAsAddressToTableAndExpiry(): void
	{
		[$call] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE],
			['address' => '2001:db8::1', 'table' => 'pfB_Deny_v6', 'expires' => 1900000060]]));
		$error = 'unset';
		$queued = NULL;
		$this->assertSame(['198.51.100.1' => ['table' => 'pfB_Deny_v4', 'expires' => self::LIVE],
			'2001:db8::1' => ['table' => 'pfB_Deny_v6', 'expires' => 1900000060]], pfb_ip_unlocks($call, $error, $queued));
		$this->assertNull($error);
		$this->assertFalse($queued);
	}

	public function testASetQueuedBehindAnUpdateIsSaidSo(): void
	{
		[$call] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE]], TRUE));
		$queued = NULL;
		pfb_ip_unlocks($call, $error, $queued);
		$this->assertTrue($queued);
	}

	public function testACoreThatDoesNotAnswerGivesNoUnlocksAndSaysWhy(): void
	{
		[$call] = self::core(['GetTemporaryIPUnlocks' => ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']]);
		$error = NULL;
		$this->assertSame([], pfb_ip_unlocks($call, $error));
		$this->assertSame('the Core API is not running', $error);
	}

	public function testAnEntryThatIsNoAddressOrNoTableOrHasNoLiveExpiryIsLeftOut(): void
	{
		[$call] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE],
			['address' => '198.51.100.0/24', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE],
			['address' => '<b>', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE],
			['address' => '198.51.100.2', 'table' => 'pfB Deny', 'expires' => self::LIVE],
			['address' => '198.51.100.3', 'table' => 'pfB_Deny_v4'],
			['address' => '198.51.100.4', 'table' => 'pfB_Deny_v4', 'expires' => '1900000000'],
			['address' => '198.51.100.5', 'table' => 'pfB_Deny_v4', 'expires' => time() - 1], 'junk']));
		$error = NULL;
		$this->assertSame(['198.51.100.1' => ['table' => 'pfB_Deny_v4', 'expires' => self::LIVE]], pfb_ip_unlocks($call, $error));
	}

	public function testAnUnlockAddsTheAddressToCoresSetUntilTheChosenExpiry(): void
	{
		[$call, $calls] = self::core(self::held([['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => self::LIVE]]));
		$this->assertSame(['error' => NULL, 'sent' => TRUE, 'queued' => FALSE], pfb_ip_unlock_toggle($call, 'unlock', '198.51.100.1', 'pfB_Deny_v4', 1900000300));
		$this->assertSame('SetTemporaryIPUnlocks', $calls[1][0]);
		$this->assertSame([['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => self::LIVE],
			['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => 1900000300]], $calls[1][1]['unlocks']);
		$this->assertArrayNotHasKey('exempt', $calls[1][1]);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $calls[1][1]['requestId']);
	}

	public function testAnUnlockCoreQueuesBehindAnUpdateIsSaidSo(): void
	{
		[$call] = self::core(self::held([]) + ['SetTemporaryIPUnlocks' => ['status' => 200, 'body' => ['queued' => TRUE], 'error' => NULL]]);
		$this->assertSame(['error' => NULL, 'sent' => TRUE, 'queued' => TRUE], pfb_ip_unlock_toggle($call, 'unlock', '198.51.100.1', 'pfB_Deny_v4', 1900000300));
	}

	public function testAnUnlockOfAnAddressUnlockedFromAnotherTableIsRefusedAndSendsNothing(): void
	{
		// issue #1508: Core holds one unlock per address; replacing it would end the other table's unlock before its expiry
		[$call, $calls] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Other_v4', 'expires' => self::LIVE]]));
		$r = pfb_ip_unlock_toggle($call, 'unlock', '198.51.100.1', 'pfB_Deny_v4', 1900000300);
		$this->assertIsString($r['error']);
		$this->assertStringContainsString('pfB_Other_v4', $r['error']);
		$this->assertFalse($r['sent']);
		$this->assertCount(1, $calls, 'only the read');
	}

	public function testALockRemovesTheAddressFromCoresSet(): void
	{
		[$call, $calls] = self::core(self::held([['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => self::LIVE],
			['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE]]));
		$this->assertSame(['error' => NULL, 'sent' => TRUE, 'queued' => FALSE], pfb_ip_unlock_toggle($call, 'lock', '198.51.100.1', 'pfB_Deny_v4'));
		$this->assertSame([['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => self::LIVE]], $calls[1][1]['unlocks']);
		$this->assertArrayNotHasKey('exempt', $calls[1][1], 'a Lock puts the address back');
	}

	public function testAnExemptionRemovesTheAddressAndNamesItExempt(): void
	{
		[$call, $calls] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE]]));
		$this->assertSame(['error' => NULL, 'sent' => TRUE, 'queued' => FALSE], pfb_ip_unlock_toggle($call, 'exempt', '198.51.100.1', 'pfB_Permit_v4'));
		$this->assertSame([], $calls[1][1]['unlocks']);
		$this->assertSame(['198.51.100.1'], $calls[1][1]['exempt'], 'a durable exemption keeps the address out');
	}

	public function testALockFindsAnAddressCoreHoldsInItsShortestSpelling(): void
	{
		// issue #1508: Core holds an address as pf logs it, whatever spelling the page sends
		[$call, $calls] = self::core(self::held([['address' => '2001:db8::1', 'table' => 'pfB_Deny_v6', 'expires' => self::LIVE]]));
		$this->assertTrue(pfb_ip_unlock_toggle($call, 'lock', '2001:DB8:0::0001', 'pfB_Deny_v6')['sent']);
		$this->assertSame([], $calls[1][1]['unlocks'] ?? NULL);
	}

	public function testALockFromAnotherTableThanTheUnlocksSendsNothing(): void
	{
		// review of #4702: a Lock ends only the unlock of its own table
		[$call, $calls] = self::core(self::held([['address' => '198.51.100.1', 'table' => 'pfB_Deny_v4', 'expires' => self::LIVE]]));
		$this->assertSame(['error' => NULL, 'sent' => FALSE, 'queued' => FALSE], pfb_ip_unlock_toggle($call, 'lock', '198.51.100.1', 'pfB_Other_v4'));
		$this->assertCount(1, $calls, 'only the read');
	}

	public function testALockOfAnAddressCoreHoldsNoUnlockOfSendsNothing(): void
	{
		[$call, $calls] = self::core(self::held([['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => self::LIVE]]));
		$this->assertSame(['error' => NULL, 'sent' => FALSE, 'queued' => FALSE], pfb_ip_unlock_toggle($call, 'lock', '198.51.100.1', 'pfB_Deny_v4'));
		$this->assertCount(1, $calls);
	}

	public function testARefusalIsSaidAndAChangeOfASetCoreCouldNotGiveSendsNothing(): void
	{
		[$call] = self::core(self::held([]) + ['SetTemporaryIPUnlocks' => ['status' => 503,
			'body' => ['error' => ['code' => 'unavailable', 'message' => 'the Outpost\'s punch failed']], 'error' => NULL]]);
		$this->assertSame("unavailable: the Outpost's punch failed", pfb_ip_unlock_toggle($call, 'unlock', '198.51.100.1', 'pfB_Deny_v4', 1900000300)['error']);

		[$call, $calls] = self::core(['GetTemporaryIPUnlocks' => ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']]);
		$this->assertSame('the Core API is not running', pfb_ip_unlock_toggle($call, 'unlock', '198.51.100.1', 'pfB_Deny_v4', 1900000300)['error']);
		$this->assertCount(1, $calls);
	}
}
