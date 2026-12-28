<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/** Issue #2316: post-migration group producers emit only canonical schedule fields. */
final class ScheduleProducerCanonicalizationTest extends TestCase
{
	private const GENERAL = [
		'pfb_scheduled_feed_updates' => 'on',
		'pfb_schedule_weekday' => '7',
		'pfb_schedule_hour' => '2',
		'pfb_schedule_minute' => '30',
	];

	private array $priorPfb;

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'];
		$GLOBALS['pfb']['feeds'] = sys_get_temp_dir() . '/pfb_easylist_' . bin2hex(random_bytes(8));
		file_put_contents($GLOBALS['pfb']['feeds'], pfb_test_feeds_bundle(['ipv4' => [], 'ipv6' => [], 'dnsbl' => ['EasyList' => ['description' => ['i18n' => 'e'], 'info' => [['i18n' => 'e']],
			'action' => 'unbound', 'feeds' => [['header' => 'On', 'url' => 'https://on.example/'], ['header' => 'Off', 'url' => 'https://off.example/']]]]], ['en' => ['e' => 'E']]));
	}

	protected function tearDown(): void
	{
		unlink($GLOBALS['pfb']['feeds']);
		$GLOBALS['pfb'] = $this->priorPfb;
	}

	private function easyListGroup(string $cron, mixed $dow, array $general = self::GENERAL): array
	{
		$migrated = pfb_easylist_group_migrate(['installedpackages/pfblockerng/config/0' => $general, 'installedpackages/pfblockerngdnsbl/config' => [],
			'installedpackages/pfblockerngdnsbleasylist' => ['config' => [['row' => [['header' => 'On', 'state' => 'Enabled'], ['header' => 'Off', 'state' => 'Disabled']],
				'action' => 'unbound', 'cron' => $cron, 'dow' => $dow, 'logging' => 'enabled', 'order' => 'default']]]]);
		return $migrated['installedpackages/pfblockerngdnsbl/config'][0];
	}

	/** The feeds are those of the catalog whose list was on (the former page once met only plain texts there), and without one there is no group. */
	public function testTheEasyListUpgradeTakesTheSourcesFromTheCatalog(): void
	{
		$group = $this->easyListGroup('EveryDay', '1');
		$this->assertSame(['EasyList', [['format' => 'auto', 'state' => 'Enabled', 'url' => 'https://on.example/', 'header' => 'On']]], [$group['aliasname'], $group['row']]);
		$page = 'installedpackages/pfblockerngdnsbleasylist';
		$this->assertNull(pfb_easylist_group_migrate([$page => [], 'installedpackages/pfblockerngdnsbl/config' => []]));
		$this->assertSame([$page => NULL], pfb_easylist_group_migrate([$page => ['config' => [['row' => [['header' => 'Off', 'state' => 'Disabled']]]]]]));
	}

	private function schedule(array $group): array
	{
		return array_intersect_key($group, array_flip([
			'schedule_override', 'schedule_weekday', 'schedule_hour', 'schedule_minute',
		]));
	}

	public function testEasyListWeeklyConversionPreservesLegacyWeekdayAsCompleteOverride(): void
	{
		$group = $this->easyListGroup('Weekly', '3');

		$this->assertSame([
			'schedule_override' => 'on', 'schedule_weekday' => '3',
			'schedule_hour' => '2', 'schedule_minute' => '30',
		], $this->schedule($group));
		$this->assertArrayNotHasKey('dow', $group);
		$this->assertSame(['unbound', 'Weekly'], [$group['action'] ?? NULL, $group['cron'] ?? NULL],
			'the converted group keeps the action and cadence its schedule entry is built from');
	}

	public function testEasyListNonWeeklyOrInvalidWeekdayInheritsDefault(): void
	{
		$daily = $this->easyListGroup('EveryDay', '5');
		$invalid = $this->easyListGroup('Weekly', ['bad']);

		$this->assertSame([
			'schedule_override' => '', 'schedule_weekday' => '5',
			'schedule_hour' => '2', 'schedule_minute' => '30',
		], $this->schedule($daily));
		$this->assertSame([
			'schedule_override' => '', 'schedule_weekday' => '7',
			'schedule_hour' => '2', 'schedule_minute' => '30',
		], $this->schedule($invalid));
		$this->assertArrayNotHasKey('dow', $daily);
		$this->assertArrayNotHasKey('dow', $invalid);
	}

	public function testProducerFallbacksCanonicalizeInvalidGeneralTokens(): void
	{
		$invalid = [
			'pfb_schedule_weekday' => ['bad'],
			'pfb_schedule_hour' => '24',
			'pfb_schedule_minute' => '14',
		];
		$expected = [
			'schedule_override' => '', 'schedule_weekday' => '7',
			'schedule_hour' => '0', 'schedule_minute' => '0',
		];

		$this->assertSame($expected, $this->schedule($this->easyListGroup('EveryDay', ['bad'], $invalid)));
	}
}
