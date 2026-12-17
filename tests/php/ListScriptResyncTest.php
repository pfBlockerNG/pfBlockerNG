<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: where the driver moves 4.0's list scripts into Core, and when it waits for Core.
 */
final class ListScriptResyncTest extends TestCase
{
	/** The body of function $name as written. */
	private static function body(string $name): string
	{
		$fn = new ReflectionFunction($name);
		$lines = file((string) $fn->getFileName());
		return implode('', array_slice($lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1));
	}

	/**
	 * A Core that answered after the resync's wait (its first start after the upgrade from 4.0 moves the earlier data) still
	 * gets the scripts: the quarter-hour maintenance sends what is left, through its own Core seam.
	 */
	public function testTheQuarterHourMaintenanceSendsWhatTheResyncCouldNot(): void
	{
		$this->assertStringContainsString('pfb_list_scripts_import($core_call)', self::body('pfblockerng_maintenance'));
	}

	/** The boot's resync never waits for Core to answer whether a shell pre-script exists: Core is not up yet then. */
	public function testTheBootResyncDoesNotWaitForCore(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$this->assertStringContainsString("pfb_list_scripts_star_retire('pfb_core_call', platform_booting() ? NULL : \$pfb_resync_tick);", $m[1]);
	}
}
