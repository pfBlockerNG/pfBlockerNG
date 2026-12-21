<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** issue #5290: how pf's table entries limit follows the tables and the memory; OutpostApplyTest pins what an apply does with it. */
#[CoversFunction('pfb_table_limit_plan')]
final class TableLimitPlanTest extends TestCase
{
	private const GIB = 1073741824;

	/** @return array<string, array{int, int}> memory => ceiling, the table of issue #5290 */
	public static function ceilings(): array
	{
		return [
			'unknown' => [0, 2000000],
			'512 MiB' => [self::GIB / 2, 2000000],
			'1 GiB'   => [self::GIB, 2618882],
			'2 GiB'   => [2 * self::GIB, 5237764],
			'4 GiB'   => [4 * self::GIB, 10475529],
			'8 GiB'   => [8 * self::GIB, 20951059],
		];
	}

	#[DataProvider('ceilings')]
	public function testTheCeilingIsWhatFitsInFortyPercentOfTheMemoryAndAtLeastTheDefault(int $physmem, int $ceiling): void
	{
		$this->assertSame($ceiling, pfb_table_limit_plan(2000000, 0, 0, $physmem)['ceiling']);
		$this->assertSame($ceiling, pfb_table_limit_plan(2000000, 0, 1000000000, $physmem)['limit'], 'the raise stops there');
	}

	/** @return array<string, array{int, int, int, int}> setting, own number, entries needed, limit; on 4 GiB */
	public static function limits(): array
	{
		return [
			'pf\'s own limit, the setting is empty'   => [200000, 200000, 1000000, 2000000],
			'the same, no room'                      => [200000, 200000, 1000001, 3000003],
			'the same, above the default'            => [3000000, 3000000, 1000, 3000000],
			'pfSense\'s default'                     => [400000, 0, 1000000, 2000000],
			'pfSense\'s default, no room'            => [400000, 0, 1000001, 3000003],
			'half of the default'                    => [2000000, 0, 1000000, 2000000],
			'more than half of the default'          => [2000000, 0, 1000001, 3000003],
			'its own number, room'                   => [3000003, 3000003, 1500001, 3000003],
			'its own number, no room'                => [3000003, 3000003, 1500002, 4500006],
			'its own number above the ceiling'       => [30000000, 30000000, 29000000, 30000000],
			'its own number, once typed over'        => [3000004, 3000003, 9000000, 3000004],
			'an administrator\'s number below the default' => [100000, 0, 9000000, 100000],
			'an administrator\'s highest number'     => [4294967295, 0, 9000000, 4294967295],
		];
	}

	#[DataProvider('limits')]
	public function testOnlyTheDefaultsAndItsOwnNumberAreRaised(int $setting, int $own, int $needed, int $limit): void
	{
		$this->assertSame($limit, pfb_table_limit_plan($setting, $own, $needed, 4 * self::GIB)['limit']);
	}
}
