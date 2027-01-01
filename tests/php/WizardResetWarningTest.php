<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/** Issue #6106: the setup wizard deletes all settings, so it warns whenever more is stored than the installer writes. */
final class WizardResetWarningTest extends TestCase
{
	private mixed $config;

	protected function setUp(): void
	{
		$this->config = $GLOBALS['config'] ?? NULL;
		// What the installer writes on a new machine, by its own steps in its order (pfblockerng_install.inc)
		$GLOBALS['config'] = [];
		pfb_settings_family_record('4.1');
		$modes = pfb_registry_section_modes([]);
		pfb_run_migrations();
		$seed = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_install.inc', '$pfb_rdns_seed = ', '// Read the pfBlockerNGSuppress alias');
		$modes = pfb_test_page_eval($seed, ['pfb_registry_modes' => $modes])['pfb_registry_modes'];
		pfb_install_registry_writeback(array_combine(PFB_SECTIONS, array_map(static fn(string $path): array => PfbConfig::readSection($path), PFB_SECTIONS)), $modes);
		pfb_install_suppression_cidr_seed($modes);
		pfb_install_converter_scripts_seed($modes);
		pfb_install_psl_feed_policy_seed(TRUE);
	}

	protected function tearDown(): void
	{
		$GLOBALS['config'] = $this->config;
	}

	public function testANewInstallationHasNothingToLose(): void
	{
		$this->assertGreaterThan(9, count(config_get_path('installedpackages')));
		$this->assertFalse(pfb_wizard_settings_stored());
		config_set_path('installedpackages/pfblockerng/pfb_wizard_skip', 'on');	// "Do Not Show This Again" is no setting to lose
		$this->assertFalse(pfb_wizard_settings_stored());
		config_set_path('installedpackages/pfblockerng/config/0/pfb_schedule_hour', '4');	// the installer draws the time, and Finish keeps it (#6620)
		config_set_path('installedpackages/pfblockerng/config/0/pfb_schedule_minute', '45');
		$this->assertFalse(pfb_wizard_settings_stored());
		$GLOBALS['config'] = [];
		$this->assertFalse(pfb_wizard_settings_stored());
	}

	#[TestWith(['pfblockernggroupsv4/config', [['aliasname' => 'Mine']]])]
	#[TestWith(['pfblockerngcrowdsec/config/0/lapi_url', 'http://192.0.2.1:8080'])]
	#[TestWith(['pfblockerngsync/config/0/varsynconchanges', 'auto'])]
	#[TestWith(['pfblockerngipsettings/config/0/maxmind_key', 'key'])]
	#[TestWith(['pfblockerngcredentials/config', [['name' => 'mine']]])]
	#[TestWith(['pfblockerng/config/0/enable_cb', 'on'])]
	#[TestWith(['pfblockerng/config/0/pfb_keep', ''])]
	#[TestWith(['pfblockerngdns/config/0/pfb_dns_cache_max', '60'])]
	#[TestWith(['pfblockerngsomethingnew/value', 'x'])]
	#[TestWith(['pfblockerngipsettings/config/0/suppression_cidr', 'Disabled'])]
	#[TestWith(['pfblockerng/config/0/pfb_require_converter_scripts', ''])]
	public function testAnySettingIsWarnedAbout(string $path, mixed $value): void
	{
		config_set_path("installedpackages/{$path}", $value);
		$this->assertTrue(pfb_wizard_settings_stored());
		$steps = array_fill(0, 4, ['fields' => ['field' => []]]);
		$warning = Dom\HTMLDocument::createFromString('<!DOCTYPE html>' . pfb_wizard_texts($steps)[0]['description'], LIBXML_NOERROR)->querySelector('.alert-danger');
		$this->assertSame('Warning: this wizard deletes all your pfBlockerNG settings, the downloaded lists and the DNS statistics. To keep them, click Skip.', trim($warning?->textContent ?? ''));
	}
}
