<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issues #4261, #4453 -- the package install removes PHP's ISO list and the staged copies an interrupted publication left:
 * Core keeps its own inside the country folder's generation, and the category editor asks Core for it (GetGeoISOs).
 * pfblockerng_install.inc runs as a script, so its removal is pinned by source.
 */
final class GeoipInstallRetireTest extends TestCase
{
	public function testTheInstallRemovesPhpsIsoListWhetherOrNotMaxMindIsConfigured(): void
	{
		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$maxmind = strpos($install, 'if (empty($pfb[\'maxmind_key\']))');
		foreach (['unlink_if_exists("{$pfb[\'dbdir\']}/geoip.txt");', 'unlink_if_exists("{$pfb[\'dbdir\']}/geoip.txt.new.*");'] as $call) {
			$at = strpos($install, $call);
			$this->assertIsInt($at, "the install runs {$call}");
			$this->assertLessThan($maxmind, $at, "{$call} runs whether or not MaxMind is configured");
		}
	}

	/** No package code reads an ISO list itself: the apply's MaxMind check and the category editor ask Core. */
	public function testNoPackageCodeReadsAnIsoList(): void
	{
		$src = dirname(__DIR__, 2) . '/src/usr/local/';
		foreach (['pkg/pfblockerng/pfblockerng.inc', 'pkg/pfblockerng/pfblockerng_apply.inc', 'www/pfblockerng/pfblockerng_category_edit.php'] as $file) {
			$code = php_strip_whitespace($src . $file);
			$this->assertStringNotContainsString('geoip.txt', $code, $file);
			$this->assertStringNotContainsString('.geoip_isos', $code, $file);
		}
	}
}
