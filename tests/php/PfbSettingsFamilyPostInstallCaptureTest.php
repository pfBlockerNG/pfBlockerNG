<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class PfbSettingsFamilyPostInstallCaptureTest extends TestCase
{
	private const INSTALL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';

	private string $root;

	private mixed $savedOutpostdir = NULL;

	protected function setUp(): void
	{
		$this->root = sys_get_temp_dir() . '/pfb_cap_' . bin2hex(random_bytes(5));
		mkdir($this->root, 0700, TRUE);
		$GLOBALS['pfb']['dbdir'] = $this->root;
		$this->savedOutpostdir = $GLOBALS['pfb']['outpostdir'] ?? NULL;
		$GLOBALS['pfb']['outpostdir'] = $this->root;
		$GLOBALS['config'] = [
			'installedpackages' => [
				'pfblockerng' => ['config' => ['0' => ['pfb_keep' => 'off']]],
			],
		];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb']['outpostdir'] = $this->savedOutpostdir;
		unset($GLOBALS['config'], $GLOBALS['pfb']['dbdir']);
		if (!is_dir($this->root)) {
			return;
		}
		foreach (scandir($this->root) ?: [] as $entry) {
			if ($entry === '.' || $entry === '..') {
				continue;
			}
			@unlink($this->root . '/' . $entry);
		}
		@rmdir($this->root);
	}

	public function testPostInstallCapturesSourceBeforeTargetRestoreAndRecordsTarget(): void
	{
		$order = [];
		$installed = pfb_install_settings_family_capture_restore(
			static function () use (&$order): string {
				$order[] = 'current';
				return '3.3';
			},
			static function (string $family) use (&$order): bool {
				$order[] = "save:{$family}";
				return TRUE;
			},
			static function () use (&$order): string {
				$order[] = 'version';
				return '4.0.0';
			},
			static function (string $version) use (&$order): string {
				$order[] = "from:{$version}";
				return '4.0';
			},
			static function (string $family) use (&$order): bool {
				$order[] = "replace:{$family}";
				return TRUE;
			},
			static function (string $family) use (&$order): bool {
				$order[] = "record:{$family}";
				return TRUE;
			}
		);

		$this->assertSame('4.0', $installed);
		$this->assertSame(
			['current', 'version', 'from:4.0.0', 'save:3.3', 'replace:4.0', 'record:4.0'],
			$order
		);
	}

	public function testFirstInstallWithNoOwnedSectionsAllowsFourX(): void
	{
		$GLOBALS['config'] = ['installedpackages' => []];
		$this->assertSame('3.3', pfb_settings_family_current());
		$order = [];
		$installed = pfb_install_settings_family_capture_restore(
			NULL,
			static function (string $family) use (&$order): bool {
				$order[] = "save:{$family}";
				return TRUE;
			},
			static function () use (&$order): string {
				$order[] = 'version';
				return '4.0.0.a1';
			},
			static function (string $version) use (&$order): string {
				$order[] = "from:{$version}";
				return '4.0';
			},
			static function (string $family) use (&$order): bool {
				$order[] = "replace:{$family}";
				return TRUE;
			},
			static function (string $family) use (&$order): bool {
				$order[] = "record:{$family}";
				return TRUE;
			}
		);
		$this->assertSame('4.0', $installed);
		$this->assertSame(['version', 'from:4.0.0.a1', 'save:3.3', 'replace:4.0', 'record:4.0'], $order);
	}

	public function testFirstInstallWithNoOwnedSectionsAndUnmappedVersionShapesDoNotThrow(): void
	{
		// issue #3296: rc.packages POST-INSTALL sees a missing package entry, a
		// dev-checkout git SHA, or a shallow-clone marker before any owned config exists.
		$hostileShapes = [
			'missing package entry (v??)' => [],
			'raw git-describe SHA'        => [['name' => 'pfSense-pkg-pfBlockerNG', 'version' => 'b66a25e98']],
			'shallow-clone dev marker'    => [['name' => 'pfSense-pkg-pfBlockerNG', 'version' => '0.0.0-dev']],
		];
		foreach ($hostileShapes as $why => $packages) {
			$GLOBALS['config'] = ['installedpackages' => ['package' => $packages]];
			$this->assertSame([], pfb_settings_family_owned_sections(), "owned sections must be empty for {$why}");
			$this->assertNull(pfb_settings_family_from_version(pfb_pkg_ver()), "from_version must reject {$why}");
			$installed = pfb_install_settings_family_capture_restore();
			$this->assertSame(PFB_NIGHTLY_SETTINGS_FAMILY, $installed, "first install must not throw for {$why}");
		}
	}

	public function testUpgradeWithOwnedSectionsAndUnmappedVersionStillFailsClosed(): void
	{
		// setUp() seeds a non-empty owned 'pfblockerng' section -- real config is at
		// risk here, unlike the empty-owned case above, so the throw must survive #3296.
		$GLOBALS['config']['installedpackages']['package'] = [
			['name' => 'pfSense-pkg-pfBlockerNG', 'version' => 'b66a25e98'],
		];
		$this->assertNotSame([], pfb_settings_family_owned_sections());
		$this->expectException(RuntimeException::class);
		$this->expectExceptionMessage('pfBlockerNG: unable to restore settings family');
		pfb_install_settings_family_capture_restore();
	}

	public function testFirstInstallRecordsNightlyCeiling(): void
	{
		// issue #3296 follow-up: an unmapped dev version records the nightly ceiling, not the legacy default.
		$GLOBALS['config'] = ['installedpackages' => ['package' => []]];
		$installed = pfb_install_settings_family_capture_restore();
		$this->assertSame(PFB_NIGHTLY_SETTINGS_FAMILY, $installed);
		$this->assertSame(PFB_NIGHTLY_SETTINGS_FAMILY, pfb_settings_family_current());

		$GLOBALS['config']['installedpackages']['pfblockerng']['config']['0']['pfb_keep'] = 'off';
		$GLOBALS['config']['installedpackages']['package'] = [
			['name' => 'pfSense-pkg-pfBlockerNG', 'version' => '4.0.0'],
		];
		$this->assertSame('4.0', pfb_install_settings_family_capture_restore());
	}

	public function testInsecureLeftoverSourceSlotFailsClosedInsteadOfSilentReturn(): void
	{
		// issue #3296 follow-up: the empty-owned/unmapped-version branch's best-effort
		// restore of the recorded source family must still fail closed, not swallow errors.
		$GLOBALS['config'] = ['installedpackages' => ['package' => []]];
		file_put_contents($this->root . '/settings-3.3.xml', 'stale');
		chmod($this->root . '/settings-3.3.xml', 0644);
		$this->expectException(RuntimeException::class);
		$this->expectExceptionMessage('pfBlockerNG: unable to restore settings family');
		pfb_install_settings_family_capture_restore();
	}

	public function testCaptureAndRestoreFailuresStopBeforeLaterEffects(): void
	{
		$order = [];
		try {
			pfb_install_settings_family_capture_restore(
			static function () use (&$order): string { $order[] = 'current'; return '3.3'; },
			static function () use (&$order): bool { $order[] = 'save'; return FALSE; },
			static fn (): string => '4.0.0',
			static fn (string $version): string => '4.0',
			static function () use (&$order): bool { $order[] = 'replace'; return TRUE; }
			);
			$this->fail('capture/restore must fail closed when source snapshot save fails');
		} catch (RuntimeException $error) {
			$this->assertSame('pfBlockerNG: unable to save source settings family', $error->getMessage());
		}
		$this->assertSame(['current', 'save'], $order);
	}

	public function testTargetResolutionAndRestoreFailuresRollBackToSource(): void
	{
		foreach ([NULL, '4.1'] as $target) {
			$order = [];
			try {
				pfb_install_settings_family_capture_restore(
					static function () use (&$order): string { $order[] = 'current'; return '3.3'; },
					static function (string $family) use (&$order): bool { $order[] = "save:{$family}"; return TRUE; },
					static function () use (&$order): string { $order[] = 'version'; return 'nightly'; },
					static function () use (&$order, $target): ?string { $order[] = 'from-version'; return $target; },
					static function (string $family) use (&$order): bool {
						$order[] = "replace:{$family}";
						return $family === '3.3';
					},
					static function (string $family) use (&$order): bool {
						$order[] = "record:{$family}";
						return TRUE;
					}
				);
				$this->fail('target failure must restore the saved source and fail closed');
			} catch (RuntimeException $error) {
				$this->assertSame('pfBlockerNG: unable to restore settings family', $error->getMessage());
			}
			$targetRestore = $target === NULL ? [] : ['replace:4.1'];
			$this->assertSame(
				['current', 'version', 'from-version', 'save:3.3', ...$targetRestore, 'replace:3.3'],
				$order
			);
		}
	}

	public function testRecordFailureThrowsAfterReplaceAndBeforeReturningTheFamily(): void
	{
		$order = [];
		try {
			pfb_install_settings_family_capture_restore(
				static function () use (&$order): string { $order[] = 'current'; return '3.3'; },
				static function (string $family) use (&$order): bool { $order[] = "save:{$family}"; return TRUE; },
				static function () use (&$order): string { $order[] = 'version'; return '4.0.0'; },
				static function (string $version) use (&$order): string { $order[] = "from:{$version}"; return '4.0'; },
				static function (string $family) use (&$order): bool { $order[] = "replace:{$family}"; return TRUE; },
				static function (string $family) use (&$order): bool { $order[] = "record:{$family}"; return FALSE; }
			);
			$this->fail('a failed record must stop capture before the family is returned');
		} catch (RuntimeException $error) {
			$this->assertSame('pfBlockerNG: unable to record settings family', $error->getMessage());
		}
		$this->assertSame(['current', 'version', 'from:4.0.0', 'save:3.3', 'replace:4.0', 'record:4.0'], $order);
	}

	/**
	 * The installer performs appliance-only migrations and service changes, so a direct include
	 * is destructive/off-appliance. php_strip_whitespace keeps this pin executable-code-only.
	 */
	public function testInstallerUsesCaptureRestoreThenMigrations(): void
	{
		$source = php_strip_whitespace(self::INSTALL);
		$this->assertNotSame('', $source, 'installer source must be readable');
		$capture = strpos($source, 'pfb_install_settings_family_capture_restore();');
		$modes = strpos($source, '$pfb_registry_modes = pfb_registry_section_modes( $pfb_registry_sections,');
		$migrations = strpos($source, 'pfb_run_migrations();');
		$this->assertNotFalse($capture, 'installer must capture and restore settings before migrations');
		$this->assertNotFalse($modes, 'installer must capture registry modes from the restored settings family');
		$this->assertNotFalse($migrations, 'installer must run migrations after the settings family is recorded');
		$this->assertLessThan($modes, $capture, 'target settings must be restored before registry modes are captured');
		$this->assertLessThan($migrations, $modes, 'registry modes must be captured before migrations mutate sections');
	}
}
