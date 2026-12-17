<?php

declare(strict_types=1);

require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: Core's SPOA listener answers from the lists, and the aliases, its read-only `spoa` projection names, which the settings
 * adapter answers from the IP page's settings: tests/core/fixtures/settings_spoa_parity.json, which go/pfb_core/settings passes too.
 * A case is the stored IP keys (`ip`); `spoa`, over the fixture's defaults, is what the adapter's read answers.
 */
#[CoversFunction('pfb_core_spoa_settings')]
final class CoreSettingsSpoaProjectionParityTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const FIXTURE = __DIR__ . '/../core/fixtures/settings_spoa_parity.json';

	private array $priorConfig;
	private array $priorPfb;
	private string $dir;

	protected function setUp(): void
	{
		$this->priorConfig = $GLOBALS['config'] ?? [];
		$this->priorPfb = $GLOBALS['pfb'];
		$this->dir = sys_get_temp_dir() . '/pfb_core_spoa_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pending";
		$GLOBALS['pfb']['metrics_lock'] = "{$this->dir}/metrics.lock";
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['errlog'] = "{$this->dir}/error.log";
		$GLOBALS['pfb']['runlog'] = '';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_lock_events'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->priorConfig;
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (['write_config_calls', 'write_config_args', 'write_config_result', 'write_config_hook', 'config_read_hook', 'config_read_calls',
			'config_read_lock_held', 'lock_events', 'lock_held', 'try_lock_fail'] as $global) {
			unset($GLOBALS["pfb_test_{$global}"]);
		}
		rmdir_recursive($this->dir);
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
	public function testTheAdapterReadsTheFixturesSpoaSettings(array $case): void
	{
		foreach ($case['ip'] as $key => $value) {
			config_set_path(PFB_SECTIONS['ip'] . "/{$key}", $value);
		}

		$this->assertSame(array_replace(self::fixture()['defaults'], $case['spoa']), pfb_core_spoa_settings(), $case['description']);
	}

	/** The projection is read-only: a write that changes it is refused naming it, and nothing is written. */
	public function testAWriteThatChangesSpoaIsRefusedNamingItAndWritesNothing(): void
	{
		config_set_path(PFB_SECTIONS['ip'] . '/spoa_enable', 'on');
		$this->configXmlOnDisk();
		$before = $GLOBALS['config'];
		$backend = fn(array $request): array => pfb_core_settings_backend($request, "{$this->dir}/node_exporter", static fn(): array => []);
		$read = $backend(['version' => 1, 'op' => 'read']);
		$this->assertTrue($read['settings']['spoa']['enabled'] ?? NULL, 'before-state: the lists project on: ' . json_encode($read));
		$settings = $read['settings'];
		$settings['spoa']['enabled'] = FALSE;

		$reply = $backend(['version' => 1, 'op' => 'write', 'expectedRevision' => $read['revision'], 'settings' => $settings]);

		$this->assertSame('invalid_argument', $reply['error']['code'] ?? NULL, json_encode($reply));
		$this->assertSame(['spoa.enabled'], array_column($reply['error']['fieldErrors'] ?? [], 'field'), json_encode($reply));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'write_config() was called');
		$this->assertSame($before, $GLOBALS['config'], 'config.xml changed');
	}
}
