<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4724: what Core makes its event logs by is its read-only `events` projection, which the settings adapter answers from the
 * General, IP and Reputation pages' settings: tests/core/fixtures/settings_events_parity.json, which go/pfb_core/settings passes too.
 * A case is the stored keys (`config`), each `<section>/<key>`; `events`, over the fixture's defaults, is what the adapter's read answers.
 */
#[CoversFunction('pfb_core_events_settings')]
final class CoreSettingsEventsParityTest extends TestCase
{
	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_events_parity.json';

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
	public function testTheAdapterReadsTheFixturesEventsSettings(array $case): void
	{
		foreach ($case['config'] as $key => $value) {
			[$section, $name] = explode('/', $key);
			config_set_path(PFB_SECTIONS[$section] . "/{$name}", $value);
		}

		$this->assertSame(array_replace(self::fixture()['defaults'], $case['events']), pfb_core_events_settings(), $case['description']);
	}
}
