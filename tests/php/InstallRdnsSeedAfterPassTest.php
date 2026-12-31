<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/PageStatementLoader.php';

/**
 * issue #2123 review finding — the enable_rdns seed must be APPLIED after the registry
 * pass, not before it.
 *
 * `pfb_rdns_seed_value()` preserves the historical always-on reverse-DNS behaviour for an
 * install that predates the setting: General section non-empty, `enable_rdns` absent from
 * the IP section. Its predicate is cross-section, so it must be EVALUATED before the pass
 * (which seeds every registered key and would erase the "absent" evidence).
 *
 * Registering `ip/enable_rdns` made the WRITE order load-bearing too. The installer
 * captures each section's mode before migrations (`pfblockerng_install.inc:42`), and an
 * install whose General section is configured but whose IP section was never saved
 * captures IP as NEWCFG. `pfb_registry_pass()`'s NEWCFG branch assigns the registered
 * default unconditionally — so a seed written BEFORE the pass is overwritten with `''`,
 * silently turning reverse-DNS lookups off for exactly the install the seed exists to
 * protect. Before registration the pass ignored the key and the order did not matter.
 *
 * Same shape as `pfb_install_psl_feed_policy_seed()` (issue #2371), which captures its
 * predicate early and applies its seed after `pfb_install_registry_writeback()` for the
 * same reason.
 */
final class InstallRdnsSeedAfterPassTest extends TestCase
{
	private const INSTALLER = __DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfblockerng_install.inc';
	/** General and IP settings as an installation of 4.0 before #6617 stored them. */
	private const GENERAL_4_0 = ['enable_cb' => 'on', 'pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '7', 'pfb_schedule_hour' => '3', 'pfb_schedule_minute' => '15'];
	private const IP_4_0 = ['enable_rdns' => 'on', 'suppression_cidr' => 'Disabled', 'suppression_cidr_v6' => 'Disabled', 'autorule_suffix' => 'standard'];

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
	}

	/**
	 * Why the order matters, as behaviour rather than as an assertion about source.
	 *
	 * Scenario:
	 *   Given an install whose IP section was empty when the installer captured modes,
	 *     so its captured mode is NEWCFG.
	 *   And the cross-section rDNS seed has since written 'on' into that section.
	 *   When pfb_registry_pass() runs with the captured modes.
	 *   Then it returns '' for ip/enable_rdns — the registered default — which is why the
	 *     seed cannot be written before the pass.
	 */
	public function testTheNewcfgBranchOverwritesASeedWrittenBeforeThePass(): void
	{
		$ip      = PFB_SECTIONS['ip'];
		$modes   = pfb_registry_section_modes([]);
		$this->assertSame('NEWCFG', $modes[$ip], 'before: an empty IP section captures NEWCFG');

		$sections = [];
		foreach (PFB_SECTIONS as $section) {
			$sections[$section] = [];
		}
		// The pre-pass seed the installer used to write here.
		$sections[$ip] = ['enable_rdns' => 'on'];

		$changed = pfb_registry_pass($sections, NULL, $modes);
		$after   = $changed[$ip] ?? $sections[$ip];

		$this->assertSame('', $after['enable_rdns'] ?? NULL,
			'a pre-pass enable_rdns seed is overwritten by the NEWCFG branch, so the '
			. 'installer must apply that seed AFTER pfb_install_registry_writeback()');
	}

	/**
	 * OLDCFG preserves what NEWCFG erases -- the other half of the pair, so green proves
	 * the mode is the discriminator rather than that the pass happens to be gentle.
	 */
	public function testTheOldcfgBranchPreservesAPrePassSeedAndAMigratedValue(): void
	{
		$ip       = PFB_SECTIONS['ip'];
		$sections = [];
		foreach (PFB_SECTIONS as $section) {
			$sections[$section] = [];
		}
		$sections[$ip] = ['enable_rdns' => 'on', 'enable_dup' => 'on', 'killstates' => 'on'];

		$modes      = pfb_registry_section_modes([]);
		$modes[$ip] = 'OLDCFG';

		$changed = pfb_registry_pass($sections, NULL, $modes);
		$after   = $changed[$ip] ?? $sections[$ip];

		foreach (['enable_rdns', 'enable_dup', 'killstates'] as $key) {
			$this->assertSame('on', $after[$key] ?? NULL,
				"OLDCFG must leave a populated {$key} alone");
		}
	}

	/**
	 * And the installer forces that mode wherever it plants operator data into the IP
	 * section before the pass runs.
	 *
	 * Three such places, all of which fire when the captured mode is NEWCFG: the
	 * General -> IP settings reshape (guarded by its own `empty($pfb_ip_section)`),
	 * the cross-section rDNS preservation seed and the import of the pfBlockerNGSuppress
	 * alias. A section that has just received migrated
	 * operator data, or a seed whose whole purpose is preserving historical behaviour, IS
	 * an existing install -- so the captured mode must be corrected, not trusted.
	 */
	public function testTheInstallerForcesOldcfgWhereverItPlantsIpDataBeforeThePass(): void
	{
		$src = file_get_contents(self::INSTALLER);
		$this->assertIsString($src, 'installer source must be readable');

		$pattern = '/\\$pfb_registry_modes\\[PFB_SECTIONS\\[.ip.\\]\\]\\s*=\\s*.OLDCFG./';
		$this->assertSame(3, preg_match_all($pattern, $src),
			'the pre-pass IP writers -- the General -> IP reshape, the rDNS seed and the alias import -- must '
			. "correct the captured mode to OLDCFG, or the pass's NEWCFG branch overwrites "
			. 'what they just planted');

		$pass = strpos($src, 'pfb_install_registry_writeback(');
		$this->assertNotFalse($pass, 'pfb_install_registry_writeback() call not found');
		$this->assertSame(1, preg_match($pattern, $src, $m, PREG_OFFSET_CAPTURE));
		$this->assertLessThan($pass, $m[0][1],
			'the mode correction must happen before the pass consumes the mode map');
	}

	/**
	 * Issue #6617: the installer's steps in its order, from the modes it takes before the migrations to the limits it stores after the
	 * pass. The migrations write schedule keys into General, also on a box that never had pfBlockerNG. An upgrade keeps what is stored,
	 * and the behaviour of the version before for what is not.
	 *
	 * @param array<string, mixed> $general the General section before the installation
	 * @param array<string, string> $ip_before the IP section before the installation
	 * @param list<string> $stored Reverse DNS, the two CIDR limits and the suffix of auto rules
	 */
	#[TestWith([[], [], ['', '8', '32', 'autorule']], 'new installation')]
	#[TestWith([['enable_cb' => 'on'], [], ['on', 'Disabled', 'Disabled', 'standard']], 'upgrade of a version without these settings')]
	#[TestWith([self::GENERAL_4_0, self::IP_4_0, ['on', 'Disabled', 'Disabled', 'standard']], 'upgrade of 4.0 with the values of an upgrade')]
	#[TestWith([self::GENERAL_4_0, ['enable_rdns' => '', 'suppression_cidr' => '16', 'suppression_cidr_v6' => '48', 'autorule_suffix' => 'ar'],
		['', '16', '48', 'ar']], 'upgrade of 4.0 with values of the user')]
	public function testANewInstallationGetsItsOwnIpSettingsAndAnUpgradeKeepsIts(array $general, array $ip_before, array $stored): void
	{
		config_set_path('installedpackages/pfblockerng/config/0', $general);
		config_set_path('installedpackages/pfblockerngipsettings/config/0', $ip_before);
		$ip = self::ipSettingsAfterTheInstaller();
		$this->assertSame($stored, [$ip['enable_rdns'], $ip['suppression_cidr'], $ip['suppression_cidr_v6'], $ip['autorule_suffix']]);
	}

	/** Issue #6617: the alias of 2.x stays in the firewall when the settings are deleted. Its import is the user's, so the pass keeps it. */
	public function testTheSuppressionListOfTheOldAliasOutlivesAnInstallationWithoutSettings(): void
	{
		config_set_path('aliases/alias', [['name' => 'pfBlockerNGSuppress', 'address' => '192.0.2.7/32', 'detail' => 'mail']]);
		$ip = self::ipSettingsAfterTheInstaller();
		$this->assertSame(['', "192.0.2.7/32 # mail\n"], [$ip['enable_rdns'], base64_decode($ip['v4suppression'])]);
	}

	/** @return array<string, string> */
	private static function ipSettingsAfterTheInstaller(): array
	{
		pfb_settings_family_record('4.0');
		$sections = static fn(): array => array_combine(PFB_SECTIONS, array_map(static fn(string $path): array => PfbConfig::readSection($path), PFB_SECTIONS));
		$modes = pfb_registry_section_modes($sections());
		pfb_run_migrations();
		$seed = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_install.inc', '$pfb_rdns_seed = ', '// Convert dnsbl_info CSV');
		$modes = pfb_test_page_eval($seed, ['pfb_registry_modes' => $modes])['pfb_registry_modes'];
		pfb_install_registry_writeback($sections(), $modes);
		pfb_install_suppression_cidr_seed($modes);
		return PfbConfig::readSection(PFB_SECTIONS['ip']);
	}
}
