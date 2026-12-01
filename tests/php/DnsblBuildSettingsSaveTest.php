<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #4303 slice B-c: Core's pfB-DNS serves the snapshot the Update worker builds, so a DNSBL setting the build reads (Regex List, the PSL
 * feed policies and include-private, TLD Wildcard, TLD Allow, regexCap) reaches the decider only through an Update's new snapshot: the
 * DNSBL page's save of one starts an `apply` Update. A save that changes none of them starts nothing beyond what it did before (the
 * pending mark and the settings notice, which swaps the query-time settings in at once).
 *
 * The page dispatch is top-level with no callable seam, so the wiring is pinned on php_strip_whitespace() output; what counts as a
 * build setting is pinned on the helper over the config doubles.
 */
final class DnsblBuildSettingsSaveTest extends TestCase
{
	private const BUILD_KEYS = ['dnsbl/pfb_regex', 'dnsbl/pfb_regex_list', 'dnsbl/pfb_psl_include_private', 'dnsbl/pfb_psl_feed_private_policy',
		'dnsbl/pfb_psl_feed_icann_policy', 'dnsbl/tld_wildcard', 'dnsbl/tld_allow', 'dnsbl/pfb_regex_cap'];

	private static function savedBranch(): string
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$start = strpos($source, "pfb_core_settings_changed(NULL, TRUE);");
		$end = strpos($source, "header('Location: /pfblockerng/pfblockerng_dnsbl.php');", $start === FALSE ? 0 : $start);
		self::assertNotFalse($start, 'the DNSBL save notifies Core');
		self::assertNotFalse($end, 'and redirects after it');
		return substr($source, $start, $end - $start);
	}

	public function testASaveThatChangesABuildSettingStartsAnApplyUpdate(): void
	{
		$branch = self::savedBranch();
		$this->assertStringContainsString("pfb_apply_update_start('pfb_core_call')", $branch, 'the save starts the Update that rebuilds the snapshot');
		$this->assertStringContainsString('pfb_dnsbl_build_settings() !== $pfb_build_before', $branch, 'only when a build setting changed');
	}

	public function testTheBuildSettingsAreReadBeforeTheSaveWritesThem(): void
	{
		$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_dnsbl.php');
		$before = strpos($source, '$pfb_build_before = pfb_dnsbl_build_settings();');
		$write = strpos($source, "PfbConfig::writeSection('installedpackages/pfblockerngdnsblsettings/config/0', \$pfb['dconfig']);");
		$this->assertNotFalse($before, 'the build settings are taken before the save');
		$this->assertNotFalse($write);
		$this->assertLessThan($write, $before, 'taken before the section write');
	}

	public function testEachBuildSettingAndNoOtherChangesTheBuild(): void
	{
		$values = array_fill_keys([...self::BUILD_KEYS, 'dnsbl/pfb_psl_allow_private', 'dnsbl/pfb_dnsbl'], 'a');
		$read = static function (array $values): callable {
			return static fn (string $key): mixed => $values[$key] ?? NULL;
		};
		$before = pfb_dnsbl_build_settings($read($values));
		foreach (self::BUILD_KEYS as $key) {
			$this->assertNotSame($before, pfb_dnsbl_build_settings($read([$key => 'b'] + $values)), "{$key} changes the build");
		}
		// query-time, or not the decider's: the settings notice swaps them in, or they reach the build through the Update's set as before
		foreach (['dnsbl/pfb_psl_allow_private', 'dnsbl/pfb_dnsbl'] as $key) {
			$this->assertSame($before, pfb_dnsbl_build_settings($read([$key => 'b'] + $values)), "{$key} is no build setting");
		}
	}
}
