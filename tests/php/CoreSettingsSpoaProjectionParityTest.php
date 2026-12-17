<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: Core's SPOA listener answers from the lists, and the aliases, its read-only `spoa` projection names, which the settings
 * adapter answers from the IP page's settings: tests/core/fixtures/settings_spoa_parity.json, which go/pfb_core/settings passes too.
 * A case is the stored IP keys (`ip`); `spoa`, over the fixture's defaults, is what the adapter's read answers.
 */
#[CoversFunction('pfb_core_spoa_settings')]
final class CoreSettingsSpoaProjectionParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_spoa_parity.json';

	private array $priorConfig;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
	}

	/** @return array<string, mixed> */
	private static function fixture(): array
	{
		return json_decode((string) file_get_contents(self::FIXTURE), TRUE, 512, JSON_THROW_ON_ERROR);
	}

	/** @return array<string, array{0: array<string, mixed>}> */
	public static function cases(): array
	{
		$cases = [];
		foreach (self::fixture()['cases'] as $case) {
			$cases[$case['id']] = [$case];
		}
		return $cases;
	}

	/** @param array<string, mixed> $case */
	#[DataProvider('cases')]
	public function testTheAdapterReadsTheFixturesSpoaSettings(array $case): void
	{
		foreach ($case['ip'] as $key => $value) {
			config_set_path(PFB_SECTIONS['ip'] . "/{$key}", $value);
		}

		$this->assertSame(array_replace(self::fixture()['defaults'], $case['spoa']), pfb_core_spoa_settings(), $case['description']);
	}
}
