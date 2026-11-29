<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * issue #3977 -- the pfSense notification driver: Core's `notify` request on the settings adapter files one pfSense notice that
 * names every stored setting Core leaves out, files nothing again while the same faults stand, and closes the notice once none
 * does (owner, 2026-11-29: Core notifies the user through its platform's notification driver).
 */
#[CoversFunction('pfb_core_settings_backend')]
final class CoreSettingsNotifyTest extends TestCase
{
	private const ID = 'pfBlockerNG Core settings';

	private array $savedPfb = [];

	protected function setUp(): void
	{
		$this->savedPfb = $GLOBALS['pfb'] ?? [];
		$tmp = sys_get_temp_dir() . '/pfb_core_notify_' . uniqid('', TRUE);
		mkdir($tmp, 0777, TRUE);
		$GLOBALS['pfb'] = ['logdir' => $tmp, 'log' => "{$tmp}/pfb.log", 'errlog' => "{$tmp}/pfb.err"] + $this->savedPfb;
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->savedPfb;
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	/** @param list<mixed> $faults */
	private static function notify(array $faults): array
	{
		return pfb_core_settings_backend(['version' => 1, 'op' => 'notify', 'faults' => $faults], sys_get_temp_dir(), static fn(): array => []);
	}

	/** @return list<string> the text of each notice of Core's id, as filed */
	private static function filed(): array
	{
		return array_values(array_map(static fn(array $n): string => $n['notice'],
			array_filter($GLOBALS['pfb_test_file_notices'] ?? [], static fn(array $n): bool => $n['id'] === self::ID)));
	}

	public function testANotifyFilesOneNoticeNamingEveryFaultAndFilesNothingAgainWhileTheyStand(): void
	{
		$faults = ['feeds/ipv4: the name "!!!" is left out: nothing is left of it', 'feeds/ipv4: the header "DNSBL IP" is left out'];

		$this->assertSame(['version' => 1], self::notify($faults));
		$filed = self::filed();
		$this->assertCount(1, $filed, 'one notice for the faults');
		foreach ($faults as $fault) {
			$this->assertStringContainsString($fault, $filed[0], 'the notice names each fault');
		}

		$this->assertSame(['version' => 1], self::notify($faults));
		$this->assertCount(1, self::filed(), 'the same faults file nothing again');
	}

	public function testANotifyWithNoFaultClosesCoresNoticeAndLeavesTheOthers(): void
	{
		file_notice('another', 'unrelated', 'pfBlockerNG');
		self::notify(['feeds/ipv4: the name "!!!" is left out']);
		$this->assertCount(1, self::filed(), 'before-state: Core\'s notice stands');

		$this->assertSame(['version' => 1], self::notify([]));

		$this->assertSame([], self::filed(), 'Core\'s notice is closed');
		$this->assertSame(['another'], array_values(array_column($GLOBALS['pfb_test_file_notices'], 'id')), 'another notice stays');
	}

	public function testANotifyWhoseFaultsAreNotAListOfStringsIsRefusedAndFilesNothing(): void
	{
		$reply = self::notify([1]);
		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame([], self::filed());
	}
}
