<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4607: the DNSBL decision-cache maximum has no "unlimited". An upgrade turns a saved 0 or any other value
 * outside 1000 to 5000000 into the 10000 default. The page's range is pinned by tests/core/fixtures/settings_dns_parity.json.
 */
#[CoversFunction('pfb_run_migrations')]
final class DnsblDecisionCacheMaxTest extends TestCase
{
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';

	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $GLOBALS)) {
				$this->savedGlobals[$key] = $GLOBALS[$key];
			}
		}
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
	}

	protected function tearDown(): void
	{
		foreach (['config', 'pfb_test_write_config_calls', 'pfb_test_file_notices'] as $key) {
			if (array_key_exists($key, $this->savedGlobals)) {
				$GLOBALS[$key] = $this->savedGlobals[$key];
			} else {
				unset($GLOBALS[$key]);
			}
		}
	}

	/** @return array<string, array{?string, ?string}> saved value => value after the upgrade (NULL: absent) */
	public static function savedMaxima(): array
	{
		return [
			'0, formerly unlimited, becomes the default' => ['0', '10000'],
			'00 becomes the default' => ['00', '10000'],
			'1, from the old form, becomes the default' => ['1', '10000'],
			'999 becomes the default' => ['999', '10000'],
			'above the maximum becomes the default' => ['5000001', '10000'],
			'a huge digit string becomes the default' => ['99999999999999999999', '10000'],
			'negative becomes the default' => ['-5', '10000'],
			'text becomes the default' => ['abc', '10000'],
			'decimal becomes the default' => ['1.5', '10000'],
			'the minimum is kept' => ['1000', '1000'],
			'an in-range value is kept' => ['250000', '250000'],
			'the maximum is kept' => ['5000000', '5000000'],
			'blank (the default) is kept' => ['', ''],
			'absent stays absent' => [NULL, NULL],
		];
	}

	#[DataProvider('savedMaxima')]
	public function testUpgradeTurnsAnOutOfRangeSavedMaximumIntoTheDefault(?string $saved, ?string $expected): void
	{
		$section = ['pfb_dnsbl' => 'on', 'unrelated' => 'preserve-me'];
		if ($saved !== NULL) {
			$section['pfb_py_cache_max'] = $saved;
		}
		config_set_path(self::DNSBL, $section);

		pfb_run_migrations();
		$first = config_get_path(self::DNSBL);
		$this->assertSame($expected, $first['pfb_py_cache_max'] ?? NULL, 'saved ' . var_export($saved, TRUE) . ' after the upgrade');
		$this->assertSame('preserve-me', $first['unrelated'], 'the upgrade must leave other DNSBL settings alone');

		pfb_run_migrations();
		$this->assertSame($first, config_get_path(self::DNSBL), 'a repeated upgrade must change nothing more');
	}
}
