<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issues #4800, #6100: the General fields the Update's Outpost apply reads. A save that changes one waits for that Update, or starts it
 * when it is the master enable (the apply adds or removes everything). The others are Keep Settings (with pfBlockerNG off, the apply's
 * Resolver step keeps or deletes the DNSBL lists) and the metrics export (the apply sets up or tears down the export). Every other
 * General field takes effect without an Update: Core reads it through the settings notice, a schedule or maintenance run reads it when
 * it runs, or only the page uses it. The policy-synced fields count too while the apply sends them to the HA peers (owner, 2026-12-17).
 */
final class GeneralApplySettingsTest extends TestCase
{
	private const APPLY_KEYS = ['gen/enable_cb', 'gen/pfb_keep', 'gen/pfb_metrics_export'];

	/** The policy-synced fields the General page saves that the apply only sends to the HA peers. */
	private const SYNCED_KEYS = ['gen/pfb_feed_internal_filter', 'gen/pfb_feed_internal_allowlist', 'gen/pfb_scheduled_feed_updates',
		'gen/pfb_schedule_weekday', 'gen/pfb_schedule_hour', 'gen/pfb_schedule_minute', 'gen/skipfeed',
		'gen/pfb_require_converter_scripts'];

	/** The other fields the General page saves. */
	private const OTHER_KEYS = ['gen/log_max_log', 'gen/log_max_days_log', 'gen/pfb_log_trim_margin_pct', 'gen/pfb_reentry_timeout',
		'gen/log_syslog', 'gen/pfb_syntax_highlight', 'gen/pfb_metrics_client_ip'];

	private mixed $config;

	protected function setUp(): void
	{
		$this->config = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->config;
	}

	public function testWithHaSyncOffOnlyTheFieldsTheApplyReadsChangeTheApplySettings(): void
	{
		$this->assertChangedBy(self::APPLY_KEYS, [...self::SYNCED_KEYS, ...self::OTHER_KEYS]);
	}

	public function testWhileTheApplySendsThemToThePeersThePolicySyncedFieldsChangeTheApplySettingsToo(): void
	{
		$GLOBALS['config']['installedpackages']['pfblockerngsync']['config'][0] = ['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY];
		$this->assertChangedBy([...self::APPLY_KEYS, ...self::SYNCED_KEYS], self::OTHER_KEYS);
	}

	/**
	 * @param list<string> $counted the fields a change of which must change the apply settings
	 * @param list<string> $ignored the fields a change of which must not
	 */
	private function assertChangedBy(array $counted, array $ignored): void
	{
		$values = array_fill_keys([...$counted, ...$ignored], 'a');
		$read = static function (array $values): callable {
			return static fn (string $key): mixed => $values[$key] ?? NULL;
		};
		$before = pfb_general_apply_settings($read($values));
		foreach ($counted as $key) {
			$this->assertNotSame($before, pfb_general_apply_settings($read([$key => 'b'] + $values)), "{$key} needs the Update");
		}
		foreach ($ignored as $key) {
			$this->assertSame($before, pfb_general_apply_settings($read([$key => 'b'] + $values)), "{$key} needs no Update");
		}
	}
}
