<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/** Issue #5991: the Automatic Apply Window is gone, and the upgrade removes one an earlier version stored. */
#[CoversFunction('pfb_apply_window_migrate')]
#[CoversFunction('pfb_run_migrations')]
final class ApplyWindowRemovedTest extends TestCase
{
	private const GENERAL = 'installedpackages/pfblockerng/config/0';

	protected function setUp(): void
	{
		$GLOBALS['config']                      = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices']       = [];
		config_set_path(self::GENERAL, ['enable_cb' => 'on', 'skipfeed' => '3', 'pfb_quiet_hours' => '02:00-06:00']);
	}

	public function testTheUpgradeRemovesAStoredWindowAndNoOtherSetting(): void
	{
		pfb_run_migrations();

		$general = config_get_path(self::GENERAL);
		$this->assertArrayNotHasKey('pfb_quiet_hours', $general);
		$this->assertSame(['on', '3'], [$general['enable_cb'], $general['skipfeed']]);
	}
}
