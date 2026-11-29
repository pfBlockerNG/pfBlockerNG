<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-23): the reuse switch (gen/pfb_reuse, "reuse existing downloads" for the next PHP pass) is retired with
 * the PHP pass: Core's Updater decides from its own change detection. An upgrade removes the stored key and keeps every other
 * General setting, and a repeated upgrade does not bring it back.
 */
#[CoversFunction('pfb_run_migrations')]
#[CoversFunction('pfb_install_registry_writeback')]
final class ReuseSwitchRetirementTest extends TestCase
{
	private const GEN = 'installedpackages/pfblockerng/config/0';
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $GLOBALS)) {
				$this->savedGlobals[$key] = $GLOBALS[$key];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		foreach (['config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $this->savedGlobals)) {
				$GLOBALS[$key] = $this->savedGlobals[$key];
			} else {
				unset($GLOBALS[$key]);
			}
		}
	}

	/** @return array<string, array{string}> */
	public static function storedSwitch(): array
	{
		return ['on' => ['on'], 'off' => ['']];
	}

	#[DataProvider('storedSwitch')]
	public function testUpgradeRetiresTheReuseSwitchAndKeepsTheRest(string $stored): void
	{
		config_set_path(self::GEN, ['pfb_reuse' => $stored, 'enable_cb' => 'on', 'unrelated' => 'preserve-me']);
		pfb_run_migrations();
		pfb_install_registry_writeback([self::GEN => config_get_path(self::GEN)]);
		$first = config_get_path(self::GEN);
		$this->assertArrayNotHasKey('pfb_reuse', $first, 'the retired reuse switch survives upgrade');
		$this->assertSame('on', $first['enable_cb']);
		$this->assertSame('preserve-me', $first['unrelated']);

		pfb_run_migrations();
		pfb_install_registry_writeback([self::GEN => config_get_path(self::GEN)]);
		$this->assertSame($first, config_get_path(self::GEN), 'a repeated upgrade must not recreate the retired switch');
	}
}
