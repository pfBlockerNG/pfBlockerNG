<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #5991: the Automatic Apply Window is gone. A window an earlier version stored, or an HA peer still sends, reaches neither Core nor
 * the General page, and the upgrade removes it.
 */
#[CoversFunction('pfb_apply_window_migrate')]
#[CoversFunction('pfb_core_ingest_settings')]
#[CoversFunction('pfb_general_schedule_validate')]
#[CoversFunction('pfb_run_migrations')]
final class ApplyWindowRemovedTest extends TestCase
{
	private const GENERAL = 'installedpackages/pfblockerng/config/0';
	private const WWW = __DIR__ . '/../../src/usr/local/www/pfblockerng';
	private const PKG = __DIR__ . '/../../src/usr/local/pkg/pfblockerng';

	protected function setUp(): void
	{
		$GLOBALS['config']                      = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices']       = [];
		config_set_path(self::GENERAL, ['enable_cb' => 'on', 'skipfeed' => '3', 'pfb_quiet_hours' => '02:00-06:00']);
	}

	public function testAStoredWindowIsNotSentToCore(): void
	{
		$this->assertArrayNotHasKey('applyWindow', pfb_core_ingest_settings());
	}

	public function testTheUpgradeRemovesAStoredWindowAndNoOtherSetting(): void
	{
		pfb_run_migrations();

		$general = config_get_path(self::GENERAL);
		$this->assertArrayNotHasKey('pfb_quiet_hours', $general);
		$this->assertSame(['on', '3'], [$general['enable_cb'], $general['skipfeed']]);
	}

	public function testTheGeneralPageTakesNoWindow(): void
	{
		$checked = pfb_general_schedule_validate(['pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '7', 'pfb_schedule_hour' => '23',
			'pfb_schedule_minute' => '45', 'pfb_quiet_hours_enabled' => 'on', 'pfb_quiet_hours_start' => 'junk', 'pfb_quiet_hours_end' => '06:45']);

		$this->assertSame(['errors' => [], 'values' => ['pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '7',
			'pfb_schedule_hour' => '23', 'pfb_schedule_minute' => '45']], $checked);
	}

	public function testNoPageNamesTheWindow(): void
	{
		$files = array_merge(glob(self::WWW . '/*.php') ?: [], glob(self::PKG . '/*.inc') ?: [], glob(self::PKG . '/i18n/*.json') ?: []);
		$this->assertGreaterThan(20, count($files), 'fixture: the pages were found');
		foreach ($files as $file) {
			$this->assertDoesNotMatchRegularExpression('/apply window/i', (string) file_get_contents($file), basename($file));
		}
	}
}
