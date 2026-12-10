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
		$this->assertEqualsCanonicalizing([$pfb['logdir'], $pfb['aliasdir'], $pfb['outpostdir']], $pfb['folder_array']);
	}
}
