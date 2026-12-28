<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Switching pfBlockerNG off, or removing it, when no group makes a rule (issue #6260).
 * The user's rules stay in the order they have. A box that still has automatic rules keeps the Rule Order.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class SwitchOffRuleOrderTest extends TestCase
{
	use UpdatePassTrait;

	/** Rule Order order_1 would move the pass ahead of the block. */
	private const USER_RULES = [
		['type' => 'block', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['address' => '198.51.100.7'],
			'descr' => 'user block', 'tracker' => '1700000101'],
		['type' => 'block', 'interface' => 'wan', 'ipprotocol' => 'inet', 'source' => ['address' => 'pfB_Watch_v4'], 'destination' => ['any' => ''],
			'descr' => 'pfB_Watch_v4 auto rule', 'tracker' => '1770000001'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'pfB_ by hand', 'tracker' => '1700000102'],
		['type' => 'pass', 'interface' => 'lan', 'ipprotocol' => 'inet', 'source' => ['any' => ''], 'destination' => ['any' => ''],
			'descr' => 'user pass', 'tracker' => '1700000103'],
	];

	/** @return array<string, array{string}> */
	public static function switchedOff(): array
	{
		return [
			'switched off' => ['off'],
			'removed'      => ['uninstall'],
		];
	}

	#[DataProvider('switchedOff')]
	public function testAliasActionsLeaveTheUsersRulesWhereTheyAre(string $how): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', 'order_1');
		$group = self::group('Watch', 'Alias_Deny');
		$this->updatePass(TRUE, $group);
		config_set_path('filter/rule', self::USER_RULES);

		$this->turnOff($how);
		try {
			$this->updatePass(TRUE, $group);
		} finally {
			if ($how === 'uninstall' && ob_get_level() > 0) {
				ob_end_clean();
			}
		}

		$this->assertSame(['user block', 'user pass'], array_column(config_get_path('filter/rule', []), 'descr'));
	}

	public function testAGroupThatMakesRulesStillUsesTheRuleOrderWhenSwitchedOff(): void
	{
		config_set_path('installedpackages/pfblockerngipsettings/config/0/pass_order', 'order_1');
		$group = self::group('Watch', 'Deny_Both');
		$this->updatePass(TRUE, $group);
		config_set_path('filter/rule', self::USER_RULES);

		$this->turnOff('off');
		$this->updatePass(TRUE, $group);

		$this->assertSame(['user pass', 'user block'], array_column(config_get_path('filter/rule', []), 'descr'));
	}

	private function turnOff(string $how): void
	{
		if ($how === 'uninstall') {
			$GLOBALS['pfb']['save'] = $GLOBALS['pfb']['install'] = TRUE;
			$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
			ob_start();
			return;
		}
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');
	}
}
