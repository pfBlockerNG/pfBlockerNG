<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issues #4261, #4453 -- Core keeps its ISO list inside the country folder's generation, and the category editor asks Core
 * for it (GetGeoISOs). issue #4450: the install no longer removes the list 4.0 left in Core's folder (root writes nothing
 * there; nothing reads it), CoreFolderDeadWritersTest.
 */
final class GeoipInstallRetireTest extends TestCase
{
	/** No package code reads PHP's former ISO list (CoreFolderReadsTest covers Core's). */
	public function testNoPackageCodeReadsPhpsFormerIsoList(): void
	{
		$src = dirname(__DIR__, 2) . '/src/usr/local/';
		foreach (['pkg/pfblockerng/pfblockerng.inc', 'pkg/pfblockerng/pfblockerng_apply.inc', 'www/pfblockerng/pfblockerng_category_edit.php'] as $file) {
			$code = php_strip_whitespace($src . $file);
			$this->assertStringNotContainsString('geoip.txt', $code, $file);
		}
	}
}
