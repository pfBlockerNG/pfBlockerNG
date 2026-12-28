<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\BackupGlobals;
use PHPUnit\Framework\Attributes\DataProvider;

/** Issue #2309: feed-group schedule controls and config-authoritative save. */
#[BackupGlobals(true)]
final class CategoryScheduleUiTest extends TestCase
{
	private function general(): array
	{
		return [
			'pfb_schedule_weekday' => '4',
			'pfb_schedule_hour' => '6',
			'pfb_schedule_minute' => '30',
		];
	}

	private function stored(): array
	{
		return [
			'schedule_override' => 'on',
			'schedule_weekday' => '2',
			'schedule_hour' => '9',
			'schedule_minute' => '15',
		];
	}

	public function testOverrideOffPreservesStoredValuesAndDoesNotUseSubmittedValues(): void
	{
		$result = pfb_category_schedule_validate([
			'schedule_override' => '',
			'schedule_weekday' => '7',
			'schedule_hour' => '23',
			'schedule_minute' => '45',
		], $this->stored(), $this->general(), 'EveryDay');

		$this->assertSame([], $result['errors']);
		$this->assertSame([
			'schedule_override' => '',
			'schedule_weekday' => '2',
			'schedule_hour' => '9',
			'schedule_minute' => '15',
		], $result['values']);
	}

	public function testMissingOrInvalidStoredValuesSeedCurrentGeneralDefaults(): void
	{
		$result = pfb_category_schedule_validate(
			['schedule_override' => ''],
			['schedule_override' => '', 'schedule_weekday' => ['bad'], 'schedule_hour' => '99', 'schedule_minute' => '5'],
			$this->general(), 'Never'
		);

		$this->assertSame([], $result['errors']);
		$this->assertSame(['schedule_override' => '', 'schedule_weekday' => '4', 'schedule_hour' => '6', 'schedule_minute' => '30'], $result['values']);
	}

	public function testWeeklyRequiresAllCanonicalComponents(): void
	{
		$result = pfb_category_schedule_validate(
			['schedule_override' => 'on', 'schedule_weekday' => '7', 'schedule_hour' => '23', 'schedule_minute' => '45'],
			$this->stored(), $this->general(), 'Weekly'
		);

		$this->assertSame([], $result['errors']);
		$this->assertSame(['schedule_override' => 'on', 'schedule_weekday' => '7', 'schedule_hour' => '23', 'schedule_minute' => '45'], $result['values']);
	}

	public function testActiveNonWeeklyRequiresHourMinuteAndPreservesDormantWeekday(): void
	{
		$result = pfb_category_schedule_validate(
			['schedule_override' => 'on', 'schedule_hour' => '12', 'schedule_minute' => '0'],
			$this->stored(), $this->general(), '02hours'
		);

		$this->assertSame([], $result['errors']);
		$this->assertSame(['schedule_override' => 'on', 'schedule_weekday' => '2', 'schedule_hour' => '12', 'schedule_minute' => '0'], $result['values']);
	}

	public static function cadenceMatrix(): array
	{
		return [
			'01hour uses minute and submitted dormant weekday' => ['01hour', '22', '45', '9', '45', '6'],
			'02hours uses hour and submitted dormant weekday' => ['02hours', '12', '0', '12', '0', '6'],
			'EveryDay uses hour and submitted dormant weekday' => ['EveryDay', '18', '30', '18', '30', '6'],
			'Never stages submitted components' => ['Never', '18', '30', '18', '30', '6'],
		];
	}

	#[DataProvider('cadenceMatrix')]
	public function testCadenceMatrixPreservesDormantAndActiveComponents(
		string $cadence,
		string $submitted_hour,
		string $submitted_minute,
		string $expected_hour,
		string $expected_minute,
		string $expected_weekday
	): void {
		$result = pfb_category_schedule_validate(
			[
				'schedule_override' => 'on',
				'schedule_weekday' => '6',
				'schedule_hour' => $submitted_hour,
				'schedule_minute' => $submitted_minute,
			],
			$this->stored(),
			$this->general(),
			$cadence
		);

		$this->assertSame([], $result['errors']);
		$this->assertSame([
			'schedule_override' => 'on',
			'schedule_weekday' => $expected_weekday,
			'schedule_hour' => $expected_hour,
			'schedule_minute' => $expected_minute,
		], $result['values']);
	}

	public static function dormantWeekdayMatrix(): array
	{
		return [
			'01hour missing weekday uses stored' => ['01hour', '22', '45', NULL, '2', '2', '9', TRUE],
			'02hours missing weekday uses stored' => ['02hours', '12', '0', NULL, '2', '2', '12', TRUE],
			'EveryDay invalid weekday rejects direct POST' => ['EveryDay', '18', '30', '8', '2', '2', '18', FALSE],
		];
	}

	#[DataProvider('dormantWeekdayMatrix')]
	public function testActiveNonWeeklyInvalidOrMissingWeekdaySeedsGeneralDefault(
		string $cadence,
		string $hour,
		string $minute,
		?string $weekday,
		string $stored_weekday,
		string $expected_weekday,
		string $expected_hour,
		bool $valid,
		): void {
		$stored = $this->stored();
		$stored['schedule_weekday'] = $stored_weekday;
		$post = ['schedule_override' => 'on', 'schedule_hour' => $hour, 'schedule_minute' => $minute];
		if ($weekday !== NULL) {
			$post['schedule_weekday'] = $weekday;
		}
		$result = pfb_category_schedule_validate(
			$post,
			$stored,
			$this->general(),
			$cadence
		);

		if (!$valid) {
			$this->assertNotEmpty($result['errors']);
			return;
		}
		$this->assertSame([], $result['errors']);
		$this->assertSame([
			'schedule_override' => 'on',
			'schedule_weekday' => $expected_weekday,
			'schedule_hour' => $expected_hour,
			'schedule_minute' => $minute,
		], $result['values']);
	}

	public function testArrayAndNonCanonicalScheduleInputsRejectSave(): void
	{
		$result = pfb_category_schedule_validate(
			['schedule_override' => ['on'], 'schedule_weekday' => '8', 'schedule_hour' => '24', 'schedule_minute' => '5'],
			$this->stored(), $this->general(), 'Weekly'
		);

		$this->assertCount(4, $result['errors']);
		$this->assertSame([], $result['values']);
	}

	public static function hourlyDormantHourMatrix(): array
	{
		return [
			'missing dormant hour preserves stored value' => [NULL, TRUE],
			'out of range dormant hour rejects direct POST' => ['24', FALSE],
			'non-numeric dormant hour rejects direct POST' => ['bad', FALSE],
			'array dormant hour rejects direct POST' => [['24'], FALSE],
		];
	}

	#[DataProvider('hourlyDormantHourMatrix')]
	public function testActiveHourlyDormantHourMissingOrInvalid(mixed $hour, bool $valid): void
	{
		$post = ['schedule_override' => 'on', 'schedule_minute' => '45'];
		if ($hour !== NULL) {
			$post['schedule_hour'] = $hour;
		}
		$result = pfb_category_schedule_validate(
			$post,
			$this->stored(),
			$this->general(),
			'01hour'
		);
		if (!$valid) {
			$this->assertNotEmpty($result['errors']);
			return;
		}
		$this->assertSame([], $result['errors']);
		$this->assertSame('9', $result['values']['schedule_hour']);
	}
}
