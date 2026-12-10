<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * issue #4450: root writes nothing under Core's folders. pfb_global() makes the folders of $pfb['folder_array'] on every page
 * load, so that list holds the driver's folders only: Core's database, log, GeoIP and state folders and every folder in them
 * are Core's to make (rc start makes the database and log folders Core starts in).
 */
final class DriverFoldersTest extends TestCase
{
	public function testTheDriverMakesNoFolderOfCores(): void
	{
		$pfb = $GLOBALS['pfb'];
		$core = [$pfb['dbdir'], $pfb['corelogdir'], $pfb['geoipshare'], $pfb['ccdir'], dirname($pfb['geoipshare'])];
		foreach ($pfb['folder_array'] as $folder) {
			foreach ($core as $root) {
				$this->assertFalse($folder === $root || str_starts_with($folder, rtrim($root, '/') . '/'),
					"pfb_global() makes {$folder}, in Core's {$root}");
			}
		}
		$this->assertContains($pfb['outpostdir'], $pfb['folder_array'], "the driver's own folder is still made");
	}
}
