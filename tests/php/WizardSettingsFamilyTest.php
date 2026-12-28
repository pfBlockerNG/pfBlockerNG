<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The wizard's Finish step rebuilds the package's settings with the installed package, so it records that package's
 * settings family, as the installer does. Without the record the settings count as 3.3 ones, and the next upgrade puts the
 * snapshot of an earlier upgrade over them.
 *
 * Finish runs up to its configuration write; the upgrade is the real pre-uninstall snapshot and install restore.
 */
#[CoversFunction('step4_submitphpaction')]
#[CoversFunction('pfb_install_settings_family_capture_restore')]
final class WizardSettingsFamilyTest extends TestCase
{
	private const GLOBALS = ['pfb', 'config', 'input_errors', 'stepid', 'pfb_test_write_config_hook', 'pfb_test_write_config_calls',
		'pfb_test_write_config_result', 'pfb_test_config_read_hook', 'pfb_test_config_read_fails', 'pfb_test_config_read_fails_for',
		'pfb_test_lock_held', 'pfb_test_try_lock_fail', 'pfb_test_dns_config_lock'];
	private const RESET_WRITE = 'pfBlockerNG: Default Wizard configuration saved';
	private const FAMILY = 'installedpackages/pfblockerng/config/0/settings_family';

	private string $dir = '';

	/** @var array<string, array{bool, mixed}> */
	private array $saved = [];

	protected function setUp(): void
	{
		foreach (self::GLOBALS as $name) {
			$this->saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
			unset($GLOBALS[$name]);	// no hook or fault another test left
		}
		$this->dir = sys_get_temp_dir() . '/pfb_wizard_family_' . getmypid() . '_' . bin2hex(random_bytes(5));
		mkdir("{$this->dir}/db", 0700, TRUE);
		file_put_contents("{$this->dir}/feeds.json", (string) json_encode([
			'ipv4'  => ['PRI1' => ['description' => 'Primary', 'feeds' => []]],
			'dnsbl' => ['ADs_Basic' => ['description' => 'Ads', 'feeds' => []]],
		]));
		$GLOBALS['pfb'] = [
			'feeds'  => "{$this->dir}/feeds.json",
			'dbdir'  => "{$this->dir}/db",
			'logdir' => $this->dir,
			'log'    => "{$this->dir}/pfb.log",
			'errlog' => "{$this->dir}/pfb.err",
			'php'    => PHP_BINARY,
			'downgrade_context_path' => "{$this->dir}/no-downgrade.json",
		];
		$GLOBALS['config'] = ['unbound' => ['active_interface' => 'lan']];
		$GLOBALS['input_errors'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		rmdir_recursive($this->dir);
	}

	private function package(string $version): void
	{
		config_set_path('installedpackages/package', [['name' => 'pfSense-pkg-pfBlockerNG', 'version' => $version]]);
	}

	/** Upgrade the package: the old one's snapshot of the settings, then the new one's restore. */
	private function upgrade(string $to): void
	{
		pfb_settings_family_pre_uninstall();
		$this->package($to);
		pfb_install_settings_family_capture_restore();
	}

	/** The wizard's Finish step, up to and including the write of its configuration. */
	private function finishWizard(): void
	{
		$GLOBALS['pfb_test_write_config_hook'] = static function (string $description): void {
			if ($description === self::RESET_WRITE) {
				throw new RuntimeException(self::RESET_WRITE);
			}
		};
		try {
			step4_submitphpaction();
			$this->fail('Finish must reach its configuration write: ' . json_encode($GLOBALS['input_errors']));
		} catch (RuntimeException $stop) {
			$this->assertSame(self::RESET_WRITE, $stop->getMessage());
		} finally {
			unset($GLOBALS['pfb_test_write_config_hook']);
		}
	}

	/** @return list<string> the names of the stored IPv4 lists */
	private static function lists(): array
	{
		return array_column(config_get_path('installedpackages/pfblockernglistsv4/config', []), 'aliasname');
	}

	/**
	 * Given  a box set up on 4.0 and upgraded once, so an earlier upgrade left a 4.0 snapshot
	 * When   the wizard is run again, and the package is upgraded after it
	 * Then   the wizard's lists are still there and the package is still enabled
	 */
	public function testAnUpgradeAfterTheWizardKeepsTheWizardsSettings(): void
	{
		$this->package('4.0.0');
		config_set_path(self::FAMILY, '4.0');
		config_set_path('installedpackages/pfblockerng/config/0/enable_cb', '');
		config_set_path('installedpackages/pfblockernglistsv4/config', [['aliasname' => 'Partners', 'action' => 'Permit_Both']]);
		$this->upgrade('4.0.1');
		$this->assertSame(['Partners'], self::lists(), 'before: the first upgrade keeps the lists');
		$this->assertFileExists("{$this->dir}/db/settings-4.0.xml", 'before: and leaves a snapshot');

		$this->finishWizard();
		$this->assertSame(['PRI1'], self::lists(), 'before: the wizard replaced the lists');

		$this->upgrade('4.0.2');

		$this->assertSame(['PRI1'], self::lists(), 'the upgrade must not put the lists from before the wizard back');
		$this->assertSame('on', config_get_path('installedpackages/pfblockerng/config/0/enable_cb'));
		$this->assertSame('4.0', config_get_path(self::FAMILY));
		$this->assertFileDoesNotExist("{$this->dir}/db/settings-3.3.xml", 'the settings are not saved as 3.3 ones');
	}

	/** @return array<string, array{string, ?string, ?string}> package version, stored family before, family after */
	public static function families(): array
	{
		return [
			'recorded by the installer'                         => ['4.0.1', '4.0', '4.0'],
			'dropped by an earlier wizard run'                  => ['4.0.1', NULL, '4.0'],
			'of another package, from a restored configuration' => ['4.0.1', '4.1', '4.0'],
			'package version not readable, family recorded'     => ['unknown', '4.0', '4.0'],
			'package version not readable, no family recorded'  => ['unknown', NULL, NULL],
		];
	}

	/** Given the installed package and the stored family, When Finish runs, Then its settings carry the package's family. */
	#[DataProvider('families')]
	public function testFinishRecordsTheFamilyOfTheInstalledPackage(string $version, ?string $before, ?string $after): void
	{
		$this->package($version);
		if ($before !== NULL) {
			config_set_path(self::FAMILY, $before);
		}

		$this->finishWizard();

		$this->assertSame($after, config_get_path(self::FAMILY));
	}
}
