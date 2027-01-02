<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class InstallPrePassWriteOrderTest extends TestCase
{
	private const INSTALL = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';

	/**
	 * install.inc performs appliance-only migrations and service changes, so it cannot be included
	 * safely in the off-appliance PHPUnit process. php_strip_whitespace gives an executable-code
	 * pin without allowing comments/docblocks to satisfy the ordering contract.
	 */
	public function testRegistryPassWritebackRunsBeforeFinalConfigFlush(): void
	{
		$source = php_strip_whitespace(self::INSTALL);
		$this->assertNotSame('', $source, 'installer source must be readable');
		$capture = strpos($source, '$pfb_registry_modes = pfb_registry_section_modes( $pfb_registry_sections,');
		$this->assertNotFalse($capture, 'installer must capture registry modes before migrations');
		$restore = strpos($source, 'pfb_install_settings_family_capture_restore();');
		$this->assertNotFalse($restore, 'installer must restore the target settings family');
		$this->assertLessThan($capture, $restore, 'registry modes must describe the restored target settings family');
		$migrations = strpos($source, 'pfb_run_migrations();');
		$this->assertNotFalse($migrations, 'installer must run the migration registry directly');
		$this->assertLessThan($migrations, $capture, 'registry modes must be captured before migrations mutate sections');

		$call = strpos($source, 'pfb_install_registry_writeback($pfb_registry_sections, $pfb_registry_modes);');
		$this->assertNotFalse($call, 'installer must dispatch its registry pass through the writeback seam');
		$this->assertSame(1, substr_count($source,
			'pfb_install_registry_writeback($pfb_registry_sections, $pfb_registry_modes);'));
		$prepass = substr($source, 0, $call);
		$this->assertFalse(str_contains($prepass, 'PfbConfig::writeSectionSystem('), 'system writes must not precede registry pass');
		$this->assertLessThan(strrpos($source, 'return TRUE;'), $call, 'registry writeback must complete before installer return');
	}

	/** Issue #6119: every step that changes groups of an earlier version comes first, and Core starts on the shared feeds. */
	public function testTheConversionIsAfterTheFormerUpgradeStepsAndBeforeCoreStarts(): void
	{
		$source = php_strip_whitespace(self::INSTALL);
		$at = static fn(string $text): int => strpos($source, $text) ?: throw new LogicException("not in the installer: {$text}");
		$convert = $at('pfb_feeds_convert_stored()');
		foreach (['pfb_run_migrations();'] as $before) {
			$this->assertLessThan($convert, $at($before), $before);
		}
		foreach (['pfb_core_safe_mode_reset(FALSE);', 'pfb_install_registry_writeback('] as $after) {
			$this->assertGreaterThan($convert, $at($after), $after);
		}
	}

	public function testFailedSnapshotPreparationLeavesTheServingCoreRunning(): void
	{
		$source = php_strip_whitespace(self::INSTALL);
		$guard = strpos($source, 'if ($pfb_core_serving && !pfb_core_prepare_dnsbl_upgrade()) {');
		$this->assertNotFalse($guard, 'prepare the local snapshot before deciding whether to stop the serving Core');
		$restart = strpos($source, "mwexec(PFB_DNS_PROXY_RCFILE . ' restart')");
		$this->assertNotFalse($restart, 'the installer must still restart Core on a successful preparation');
		$failure = substr($source, $guard, $restart - $guard);
		$this->assertMatchesRegularExpression(
			"~!pfb_core_prepare_dnsbl_upgrade\(\)\) \{ update_status\(pfb_text\('dnsbl\.upgrade\.prepare_failed'\)\); \} else \{~",
			$failure,
			'only the success branch can proceed to the service restart'
		);
	}

	public function testFailedSnapshotPreparationDefersTheInstallUpdate(): void
	{
		$source = file_get_contents(__DIR__ . '/../../src/usr/local/pkg/pfblockerng.xml');
		$this->assertIsString($source);
		$guard = strpos($source, "if (!empty(\$pfb['dnsbl_upgrade_prepare_failed']))");
		$this->assertNotFalse($guard, 'resync must inspect the installer handoff before sending an Update');
		$update = strpos($source, '$pfb_resync_error = pfb_resync_update_start(');
		$this->assertNotFalse($update);
		$this->assertLessThan($update, $guard);
		$rerun = strpos($source, 'if (pfb_install_step_rerun())');
		$this->assertNotFalse($rerun);
		$this->assertLessThan($rerun, $guard);
		$defer = substr($source, $guard, $update - $guard);
		$this->assertMatchesRegularExpression(
			"~dnsbl_upgrade_prepare_failed'\]\)\) \{\s+pfb_feed_pass_release\(\);\s+return;~",
			$defer,
			'finish resync without rerunning the installer or handing the old Core an Update'
		);
		$installer = php_strip_whitespace(self::INSTALL);
		$this->assertStringContainsString(
			"if (!\$pfb['dnsbl_upgrade_prepare_failed']) { pfb_install_step_mark(); }",
			$installer,
			'the unfinished install step must remain eligible to run again'
		);
	}

	public function testRegistryWritebackSeamFlushesAfterReturnedSectionWrites(): void
	{
		$order = [];
		$modes = ['installedpackages/pfblockerng' => 'NEWCFG'];
		pfb_install_registry_writeback(
			['installedpackages/pfblockerng' => ['raw' => 'value']],
			$modes,
			static function (array $sections, ?array $registry, ?array $received_modes) use (&$order): array {
				$order[] = 'registry-pass:' . $received_modes['installedpackages/pfblockerng'];
				return $sections;
			},
			static function (string $path, array $blob) use (&$order): void {
				$order[] = "write-section:{$path}";
			},
			static function (string $message) use (&$order): void {
				$order[] = "write-config:{$message}";
			}
		);
		$this->assertSame(
			['registry-pass:NEWCFG', 'write-section:installedpackages/pfblockerng', 'write-config:[pfBlockerNG] Save installation settings'],
			$order
		);
	}
}
