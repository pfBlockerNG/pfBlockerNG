<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4450: the driver's own files (ledgers, cursors, locks, markers, caches) live in the driver's folder,
 * $pfb['outpostdir'] (/var/db/pfb_outpost), never in Core's database folder $pfb['dbdir']. Once Core runs as its own user,
 * root writing a path in Core's folder follows whatever link Core put there.
 */
final class DriverFilesInOutpostFolderTest extends TestCase
{
	private const OUTPOST = '/var/db/pfb_outpost';

	/** The $pfb values as the package defines them, before any test of this class points them elsewhere. */
	private static array $loaded = [];

	private string $core = '';

	private string $driver = '';

	private array $saved = [];

	public static function setUpBeforeClass(): void
	{
		global $pfb;
		foreach (['outpostdir', 'core_settings_failed', 'core_revision_key', 'ip_cache', 'asn_cache'] as $key) {
			self::$loaded[$key] = $pfb[$key] ?? NULL;
		}
	}

	protected function setUp(): void
	{
		global $pfb;
		foreach (['dbdir', 'outpostdir'] as $key) {
			$this->saved[$key] = $pfb[$key] ?? NULL;
		}
		$base = sys_get_temp_dir() . '/pfbdriver' . bin2hex(random_bytes(4));
		$this->core = "{$base}/core";
		$this->driver = "{$base}/driver";
		$this->assertTrue(mkdir($this->core, 0700, TRUE) && mkdir($this->driver, 0700, TRUE));
		$pfb['dbdir'] = $this->core;
		$pfb['outpostdir'] = $this->driver;
	}

	protected function tearDown(): void
	{
		global $pfb;
		pfb_feed_pass_release();
		foreach ($this->saved as $key => $value) {
			if ($value === NULL) {
				unset($pfb[$key]);
			} else {
				$pfb[$key] = $value;
			}
		}
		rmdir_recursive(dirname($this->core));
	}

	/** pfb_outpost in pfSense's database folder, $g['vardb_path']: /var/db on the appliance, a temporary folder here. */
	public function testTheDriversFolderIsVarDbPfbOutpost(): void
	{
		$this->assertSame("{$GLOBALS['g']['vardb_path']}/pfb_outpost", self::$loaded['outpostdir']);
	}

	/** @return array<string, array{string}> */
	public static function namedAtLoad(): array
	{
		return [
			'why Core was not told of a settings change' => ['core_settings_failed'],
			"the settings revision's key"                => ['core_revision_key'],
			"the filterlog's attribution cache"          => ['ip_cache'],
			"the filterlog's ASN cache"                  => ['asn_cache'],
		];
	}

	#[DataProvider('namedAtLoad')]
	public function testAFileThePackageNamesAtLoadIsInTheDriversFolder(string $key): void
	{
		$this->assertSame("{$GLOBALS['g']['vardb_path']}/pfb_outpost", dirname((string) self::$loaded[$key]), "\$pfb['{$key}'] is " . var_export(self::$loaded[$key], TRUE));
	}

	public function testTheMarkersAnAdminOrTheCrowdSecApplySetAreInTheDriversFolder(): void
	{
		$this->assertSame(self::OUTPOST . '/crowdsec_rules.on', PFB_CROWDSEC_RULES_MARK);
		$this->assertSame(self::OUTPOST . '/.pfb_software_panel', PFB_SOFTWARE_PANEL_OVERRIDE);
	}

	/** @return array<string, array{callable(): string, string}> */
	public static function pathHelpers(): array
	{
		return [
			"the apply's cursor file"           => [static fn (): string => pfb_outpost_cursor_path(NULL), 'pfb_apply_cursors.json'],
			'the install lifecycle for Core'    => [static fn (): string => pfb_resync_lifecycle_file(), 'pfb_resync_lifecycle.json'],
			'the software-update cache'         => [static fn (): string => pfb_software_cache_file(), 'software_update.json'],
			"the admin's scheduled-work switch" => [static fn (): string => pfb_cron_disable_path(), '.pfb_cron_disable'],
		];
	}

	#[DataProvider('pathHelpers')]
	public function testEachDriverFileIsNamedInTheDriversFolder(callable $path, string $name): void
	{
		$this->assertSame("{$this->driver}/{$name}", $path());
	}

	public function testTheApplyLockIsCreatedInTheDriversFolderAndNothingInCores(): void
	{
		$this->assertTrue(pfb_feed_pass_acquire(), 'the apply lock could not be taken');

		$this->assertFileExists("{$this->driver}/pfb_feed_pass.lock");
		$this->assertSame([], array_values(array_diff(scandir($this->core), ['.', '..'])), "the lock left a file in Core's folder");
	}

	public function testASettingsFamilySnapshotIsWrittenInTheDriversFolderAndNothingInCores(): void
	{
		$had = array_key_exists('config', $GLOBALS);
		$saved = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = ['installedpackages' => ['pfblockerng' => ['config' => ['0' => ['pfb_keep' => 'on']]]]];
		try {
			$this->assertTrue(pfb_settings_family_save('4.1'));
		} finally {
			if ($had) {
				$GLOBALS['config'] = $saved;
			} else {
				unset($GLOBALS['config']);
			}
		}

		$this->assertFileExists("{$this->driver}/settings-4.1.xml");
		$this->assertSame([], array_values(array_diff(scandir($this->core), ['.', '..'])), "the snapshot left a file in Core's folder");
	}
}
