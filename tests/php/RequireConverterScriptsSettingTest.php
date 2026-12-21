<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * Issue #5136: General's Require Converter Scripts. A config.xml without the key reads as off wherever it is read (an upgrade, a
 * restored backup, a sync from an older version); only a fresh install and the setup wizard write it on.
 *
 * pfblockerng_install.inc cannot be included off the appliance: install() repeats its order with the real functions, and
 * testTheInstallerSeedsAfterTheRegistryWriteback pins the order of the file.
 */
#[CoversFunction('pfb_install_converter_scripts_seed')]
final class RequireConverterScriptsSettingTest extends TestCase
{
	private const GEN  = 'installedpackages/pfblockerng/config/0';
	private const KEY  = 'pfb_require_converter_scripts';
	private const PAGE = 'src/usr/local/www/pfblockerng/pfblockerng_general.php';

	private mixed $config;

	protected function setUp(): void
	{
		$this->config = $GLOBALS['config'] ?? NULL;
		$GLOBALS['config'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->config;
		$_POST = [];
	}

	/** @return array<string, mixed> the General section after the installer's order: modes, migrations, registry pass, seed */
	private function install(): array
	{
		$read = static fn(): array => array_combine(PFB_SECTIONS, array_map(PfbConfig::readSection(...), PFB_SECTIONS));
		$modes = pfb_registry_section_modes($read());
		pfb_run_migrations();
		foreach (pfb_registry_pass($read(), NULL, $modes) as $section => $blob) {
			PfbConfig::writeSectionRawSystem($section, $blob);
		}
		pfb_install_converter_scripts_seed($modes);
		return PfbConfig::readSection(self::GEN);
	}

	public function testAConfigurationWithoutTheKeyReadsAsOff(): void
	{
		config_set_path(self::GEN, ['pfb_keep' => 'on']);

		$this->assertSame(PfbToggle::Off, PfbConfig::read('gen/' . self::KEY));
		$this->assertFalse(pfb_core_ingest_settings()['requireConverterScripts'], 'Core, which takes a missing field as on, is told so');
	}

	/** @return array<string, array{array<string, string>, string}> the General section before the install, the value after it */
	public static function installs(): array
	{
		return [
			'fresh'                                  => [[], 'on'],
			'fresh, with the installer\'s marker'    => [['settings_family' => '4.0'], 'on'],
			'an upgrade'                             => [['pfb_keep' => 'on'], ''],
			'an upgrade of a box that switched it on'  => [['pfb_keep' => 'on', self::KEY => 'on'], 'on'],
			'an upgrade of a box that switched it off' => [['pfb_keep' => 'on', self::KEY => ''], ''],
		];
	}

	/** @param array<string, string> $stored */
	#[DataProvider('installs')]
	public function testOnlyAFreshInstallStoresItOn(array $stored, string $expected): void
	{
		config_set_path(self::GEN, $stored);

		$this->assertSame($expected, $this->install()[self::KEY] ?? NULL);
		$this->assertSame($expected, $this->install()[self::KEY] ?? NULL, 'a second install changes nothing');
	}

	public function testAReinstallKeepsItOffAfterAFreshInstall(): void
	{
		$this->install();
		config_set_path(self::GEN . '/' . self::KEY, '');

		$this->assertSame('', $this->install()[self::KEY] ?? NULL);
	}

	public function testTheInstallerSeedsAfterTheRegistryWriteback(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');

		$order = '/pfb_install_registry_writeback\(\$pfb_registry_sections, \$pfb_registry_modes\);'
			. '.*pfb_install_converter_scripts_seed\(\$pfb_registry_modes\);.*unset\([^)]*\$pfb_registry_modes\)/s';
		$this->assertSame(1, preg_match($order, $source), 'the seed follows the registry pass and reads its section modes');
	}

	/** The wizard rebuilds the General section from nothing, after the installer seeded it. */
	public function testTheSetupWizardStoresItOn(): void
	{
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/wizards/pfblockerng_wizard.inc');
		preg_match_all("/^\t\\\$new_config\\['pfblockerng'\\]\\['config'\\]\\[0\\].*\$/m", $source, $lines);

		$new_config = pfb_test_page_eval(implode("\n", $lines[0]), ['pfb_general_schedule' => []])['new_config'];

		$this->assertSame('on', $new_config['pfblockerng']['config'][0]['enable_cb'], 'the wizard\'s General section was built');
		$this->assertSame('on', $new_config['pfblockerng']['config'][0][self::KEY] ?? NULL);
	}

	/** @return array<string, array{string, string, string}> the stored value, the posted one, the value after the save */
	public static function saves(): array
	{
		return [
			'switched on'                  => ['', 'on', 'on'],
			'switched off'                 => ['on', '', ''],
			'a value the page never posts' => ['', '<b>on</b>', ''],
		];
	}

	#[DataProvider('saves')]
	public function testTheGeneralPageStoresTheCheckedValue(string $stored, string $posted, string $expected): void
	{
		$region = pfb_test_page_region(self::PAGE, PFB_TEST_GENERAL_SAVE_FROM, '} elseif (!$pfb_core_errors) {');
		$this->assertSame(1, preg_match('/^.*\$pfb\[\'gconfig\'\]\[\'' . self::KEY . '\'\]\s*=.*$/m', $region, $line), 'the save region stores the field once');
		$_POST = [self::KEY => $posted];

		$scope = pfb_test_page_eval($line[0], ['pfb' => ['gconfig' => [self::KEY => $stored]]]);

		$this->assertSame($expected, $scope['pfb']['gconfig'][self::KEY]);
	}

	#[DataProvider('storedValues')]
	public function testTheGeneralPageShowsTheStoredValue(?string $stored, bool $checked): void
	{
		config_set_path(self::GEN, $stored === NULL ? [] : [self::KEY => $stored]);
		$source = pfb_test_page_source(self::PAGE);
		$this->assertSame(1, preg_match('/^\$pconfig\[\'' . self::KEY . '\'\]\s*=.*$/m', $source, $read));
		$this->assertSame(1, preg_match('/new Form_Checkbox\(\s*(\'' . self::KEY . '\',.*?)\n\)\)->setHelp/s', $source, $box));

		$scope = pfb_test_page_eval("{$read[0]}\n\$box = [{$box[1]}];", []);

		$this->assertSame([self::KEY, 'Require Converter Scripts', 'Enable', $checked, 'on'], $scope['box']);
	}

	/** @return array<string, array{?string, bool}> */
	public static function storedValues(): array
	{
		return ['on' => ['on', TRUE], 'off' => ['', FALSE], 'never stored' => [NULL, FALSE]];
	}
}
