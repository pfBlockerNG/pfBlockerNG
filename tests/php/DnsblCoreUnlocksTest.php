<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-27): Core's set of temporary DNSBL unlocks is the Alerts page's source of truth. The page reads it
 * (GetTemporaryUnlocks) to show the unlocked domains, and each Lock and Unlock sends Core the whole set with the one domain
 * added or removed (SetTemporaryUnlocks). PHP keeps no store of its own (/tmp/dnsbl_unlock is gone), and a Core that does
 * not take the change, an Update's `conflict` included, is said to the person. Each unlock carries its expiry (issue #1508): the
 * page reads it back and sends it unchanged, and a new unlock gets the one the person chose.
 */
#[CoversFunction('pfb_dnsbl_unlocks')]
#[CoversFunction('pfb_dnsbl_unlocks_set')]
#[CoversFunction('pfb_dnsbl_unlock_toggle')]
#[CoversFunction('pfb_unlock_duration')]
final class DnsblCoreUnlocksTest extends TestCase
{
	private bool $hadSession = false;
	private mixed $savedSession = NULL;
	private bool $hadConfig = false;
	private mixed $savedConfig = NULL;

	protected function setUp(): void
	{
		$this->hadSession = isset($_SESSION);
		$this->savedSession = $_SESSION ?? NULL;
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
	}

	protected function tearDown(): void
	{
		if ($this->hadSession) {
			$_SESSION = $this->savedSession;
		} else {
			unset($_SESSION);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
	}

	/** Log a session user in, the way the webConfigurator session holds it. */
	private static function loginAs(string $name, array $privs): void
	{
		$GLOBALS['config']['system']['user'] = [['name' => $name, 'priv' => $privs]];
		$_SESSION['Username'] = $name;
	}

	/**
	 * A fake pfb_core_call(): answers each method from $answers and records the calls.
	 *
	 * @param array<string, array{status: int, body: ?array, error: ?string}> $answers
	 * @return array{0: callable, 1: ArrayObject<int, array{string, array}>}
	 */
	private static function core(array $answers): array
	{
		$calls = new ArrayObject();
		$call = function (string $method, array $params) use ($answers, $calls): array {
			$calls[] = [$method, $params];
			return $answers[$method] ?? ['status' => 200, 'body' => [], 'error' => NULL];
		};
		return [$call, $calls];
	}

	private static function ok(array $body): array
	{
		return ['status' => 200, 'body' => $body, 'error' => NULL];
	}

	public function testTheSetIsReadFromCoreAsDomainToTypeAndExpiry(): void
	{
		[$call] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [
			['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000], ['domain' => 'b.example', 'type' => 'Python', 'expires' => 4100000000]]])]);
		$error = 'unset';
		$this->assertSame(['a.example' => ['type' => 'DNSBL', 'expires' => 4100000000], 'b.example' => ['type' => 'Python', 'expires' => 4100000000]],
			pfb_dnsbl_unlocks($call, $error));
		$this->assertNull($error);
	}

	public function testACoreThatDoesNotAnswerGivesNoUnlocksAndSaysWhy(): void
	{
		[$call] = self::core(['GetTemporaryUnlocks' => ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']]);
		$error = NULL;
		$this->assertSame([], pfb_dnsbl_unlocks($call, $error));
		$this->assertSame('the Core API is not running', $error);
	}

	public function testAnEntryThatIsNoDomainOrNoWordOrHasNoExpiryIsLeftOut(): void
	{
		[$call] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [
			['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000], ['domain' => '<b>', 'type' => 'DNSBL', 'expires' => 4100000000],
			['domain' => 'c.example', 'type' => 'x y', 'expires' => 4100000000], ['domain' => 'd.example', 'type' => 'DNSBL'],
			['domain' => 'e.example', 'type' => 'DNSBL', 'expires' => '4100000000'], 'junk']])]);
		$error = NULL;
		$this->assertSame(['a.example' => ['type' => 'DNSBL', 'expires' => 4100000000]], pfb_dnsbl_unlocks($call, $error));
	}

	public function testTheWholeSetIsSentWithItsTypesAndExpiries(): void
	{
		[$call, $calls] = self::core([]);
		$this->assertNull(pfb_dnsbl_unlocks_set($call, ['a.example' => ['type' => 'DNSBL', 'expires' => 4100000000],
			'b.example' => ['type' => 'Python', 'expires' => 4100000000]]));
		$this->assertSame('SetTemporaryUnlocks', $calls[0][0]);
		$this->assertSame([['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000], ['domain' => 'b.example', 'type' => 'Python', 'expires' => 4100000000]],
			$calls[0][1]['unlocks']);
		$this->assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $calls[0][1]['requestId']);
	}

	public function testAnUnlockAddsTheDomainToCoresSetUntilTheChosenExpiry(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'unlock', 'b.example', 'Python', 4100000300));
		$this->assertSame([['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000], ['domain' => 'b.example', 'type' => 'Python', 'expires' => 4100000300]],
			$calls[1][1]['unlocks']);
	}

	public function testALockRemovesTheDomainFromCoresSet(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [
			['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000], ['domain' => 'b.example', 'type' => 'Python', 'expires' => 4100000000]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'lock', 'a.example', 'DNSBL'));
		$this->assertSame([['domain' => 'b.example', 'type' => 'Python', 'expires' => 4100000000]], $calls[1][1]['unlocks']);
	}

	public function testAConflictIsSaidToThePersonAndNothingElseIsWritten(): void
	{
		[$call, $calls] = self::core([
			'GetTemporaryUnlocks' => self::ok(['unlocks' => []]),
			'SetTemporaryUnlocks' => ['status' => 409, 'body' => ['error' => ['code' => 'conflict',
				'message' => 'an Update is running; ask again after it']], 'error' => NULL],
		]);
		$error = pfb_dnsbl_unlock_toggle($call, 'unlock', 'a.example', 'DNSBL', 4100000300);
		$this->assertStringContainsString('an Update is running', (string) $error);
		$this->assertCount(2, $calls);
	}

	public function testATogglePerformedOnASetCoreCouldNotGiveSendsNothing(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']]);
		$this->assertSame('the Core API is not running', pfb_dnsbl_unlock_toggle($call, 'unlock', 'a.example', 'DNSBL', 4100000300));
		$this->assertCount(1, $calls, 'a set sent without the current one would drop every other unlock');
	}

	public function testALockOfALockedDomainSendsNothing(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'lock', 'z.example', 'DNSBL'));
		$this->assertCount(1, $calls, 'a lock of a locked domain sends nothing');
	}

	/**
	 * issue #1508: an Unlock lasts as long as the person chose last, so an Unlock of a domain already unlocked (from another
	 * tab, or one whose unlock ends while the request runs) is sent with the newly chosen expiry, and the page says that one.
	 */
	public function testAnUnlockOfAnUnlockedDomainSendsTheNewlyChosenExpiry(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [
			['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100086400], ['domain' => 'b.example', 'type' => 'DNSBL', 'expires' => 4100000000]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'unlock', 'a.example', 'DNSBL', 4100000060));
		$this->assertCount(2, $calls, 'the unlock must be sent with the newly chosen expiry');
		$this->assertSame([['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000060], ['domain' => 'b.example', 'type' => 'DNSBL', 'expires' => 4100000000]],
			$calls[1][1]['unlocks']);
	}

	/** issue #1508: a row past its expiry has ended, so an Unlock of that domain is sent with the new expiry. */
	public function testAnUnlockOfADomainWhoseUnlockExpiredSendsTheNewExpiry(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 1]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'unlock', 'a.example', 'DNSBL', 4100000300));
		$this->assertCount(2, $calls, 'the ended unlock must not count as current');
		$this->assertSame([['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000300]], $calls[1][1]['unlocks']);
	}

	/** issue #1508: a Relock of a whitelisted domain adds a temporary lock of it, until the chosen expiry, to Core's set. */
	public function testARelockAddsATemporaryLockOfTheDomainUntilTheChosenExpiry(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 1900000000]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'relock', 'w.example', 'DNSBL', 1900000060));
		$this->assertSame([['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 1900000000],
			['domain' => 'w.example', 'type' => 'DNSBL', 'expires' => 1900000060, 'lock' => TRUE]], $calls[1][1]['unlocks']);
	}

	/** issue #1508: a Relock replaces an unlock of the domain with a lock, and gives a locked domain the newly chosen expiry. */
	public function testARelockReplacesAnUnlockOfTheDomainAndRenewsALock(): void
	{
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'w.example', 'type' => 'DNSBL', 'expires' => 1900000000],
			['domain' => 'l.example', 'type' => 'DNSBL', 'expires' => 1900000000, 'lock' => TRUE]]])]);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'relock', 'w.example', 'DNSBL', 1900000060));
		$this->assertSame([['domain' => 'w.example', 'type' => 'DNSBL', 'expires' => 1900000060, 'lock' => TRUE],
			['domain' => 'l.example', 'type' => 'DNSBL', 'expires' => 1900000000, 'lock' => TRUE]], $calls[1][1]['unlocks']);
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'relock', 'l.example', 'DNSBL', 1900000060));
		$this->assertSame([['domain' => 'w.example', 'type' => 'DNSBL', 'expires' => 1900000000],
			['domain' => 'l.example', 'type' => 'DNSBL', 'expires' => 1900000060, 'lock' => TRUE]], $calls[3][1]['unlocks']);
	}

	/** issue #1508: a temporary lock is read back as one and sent back unchanged with the next change of the set. */
	public function testATemporaryLockIsReadBackAndSentUnchanged(): void
	{
		$lock = ['domain' => 'w.example', 'type' => 'DNSBL', 'expires' => 1900000000, 'lock' => TRUE];
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [$lock]])]);
		$error = NULL;
		$this->assertSame(['w.example' => ['type' => 'DNSBL', 'expires' => 1900000000, 'lock' => TRUE]], pfb_dnsbl_unlocks($call, $error));
		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'unlock', 'b.example', 'DNSBL', 1900000300));
		$this->assertSame([$lock, ['domain' => 'b.example', 'type' => 'DNSBL', 'expires' => 1900000300]], $calls[2][1]['unlocks']);
	}

	/** issue #1508: a posted Unlock duration is one of the presets, otherwise the 5-minute default. */
	public function testTheUnlockDurationIsAPresetOrTheDefault(): void
	{
		foreach ([60, 300, 900, 3600, 86400] as $seconds) {
			$this->assertSame($seconds, pfb_unlock_duration((string) $seconds));
		}
		foreach (['0', '120', '999999', '5m', '', NULL, ['300'], 300] as $posted) {
			$this->assertSame(300, pfb_unlock_duration($posted), var_export($posted, TRUE));
		}
	}

	/** @return array<string, array{string}> */
	public static function toggleModes(): array
	{
		return ['unlock' => ['unlock'], 'lock' => ['lock'], 'relock' => ['relock']];
	}

	/**
	 * A domain's Unlock, Lock and Relock write no config.xml, so write_config() never refuses them: a user with
	 * "User - Config: Deny Config Write" is refused each before Core is asked, and told why.
	 */
	#[DataProvider('toggleModes')]
	public function testADenyConfigWriteUserIsRefusedEveryToggleAndCoreIsNotAsked(string $mode): void
	{
		self::loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000]]])]);

		$error = pfb_dnsbl_unlock_toggle($call, $mode, 'a.example', 'DNSBL', 4100000300);

		$this->assertIsString($error);
		$this->assertStringContainsString("'Deny Config Write', so it cannot change a temporary unlock or a temporary block.", $error);
		$this->assertSame([], $calls->getArrayCopy(), 'Core is not asked for, nor sent, its set');
	}

	public function testAUserWithConfigWriteAccessStillUnlocksADomain(): void
	{
		self::loginAs('operator', ['page-firewall-pfblockerng']);
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => []])]);

		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'unlock', 'b.example', 'DNSBL', 4100000300));
		$this->assertSame([['domain' => 'b.example', 'type' => 'DNSBL', 'expires' => 4100000300]], $calls[1][1]['unlocks']);
	}

	/** The admin account is never held to Deny Config Write, the same as in pfSense's write_config(). */
	public function testTheAdminAccountStillLocksADomain(): void
	{
		self::loginAs('admin', ['user-config-readonly']);
		[$call, $calls] = self::core(['GetTemporaryUnlocks' => self::ok(['unlocks' => [['domain' => 'a.example', 'type' => 'DNSBL', 'expires' => 4100000000]]])]);

		$this->assertNull(pfb_dnsbl_unlock_toggle($call, 'lock', 'a.example', 'DNSBL'));
		$this->assertSame([], $calls[1][1]['unlocks']);
	}
}
