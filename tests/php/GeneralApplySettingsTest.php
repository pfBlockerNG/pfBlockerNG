<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4800: the General fields the Update's Outpost apply reads, so a save that changes one starts that Update: the master enable
 * (the apply adds or removes everything), Keep Settings (with pfBlockerNG off, the apply's Resolver step keeps or deletes the DNSBL
 * lists) and the metrics export (the apply sets up or tears down the export). Every other General field takes effect without an
 * Update: Core reads it through the settings notice, a schedule or maintenance run reads it when it runs, or only the page uses it.
 */
final class GeneralApplySettingsTest extends TestCase
{
	private const APPLY_KEYS = ['gen/enable_cb', 'gen/pfb_keep', 'gen/pfb_metrics_export'];

	/** The other fields the General page saves. */
	private const OTHER_KEYS = ['gen/pfb_feed_internal_filter', 'gen/pfb_feed_internal_allowlist', 'gen/pfb_scheduled_feed_updates',
		'gen/pfb_schedule_weekday', 'gen/pfb_schedule_hour', 'gen/pfb_schedule_minute', 'gen/pfb_quiet_hours', 'gen/skipfeed',
		'gen/log_max_log', 'gen/log_max_days_log', 'gen/pfb_log_trim_margin_pct', 'gen/pfb_reentry_timeout', 'gen/log_syslog',
		'gen/pfb_syntax_highlight', 'gen/pfb_metrics_client_ip'];

	public function testEachFieldTheApplyReadsAndNoOtherChangesTheApplySettings(): void
	{
		$values = array_fill_keys([...self::APPLY_KEYS, ...self::OTHER_KEYS], 'a');
		$read = static function (array $values): callable {
			return static fn (string $key): mixed => $values[$key] ?? NULL;
		};
		$before = pfb_general_apply_settings($read($values));
		foreach (self::APPLY_KEYS as $key) {
			$this->assertNotSame($before, pfb_general_apply_settings($read([$key => 'b'] + $values)), "{$key} is read by the apply");
		}
		foreach (self::OTHER_KEYS as $key) {
			$this->assertSame($before, pfb_general_apply_settings($read([$key => 'b'] + $values)), "{$key} needs no Update");
		}
	}
}
