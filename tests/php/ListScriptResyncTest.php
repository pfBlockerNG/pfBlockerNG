<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * Issue #4454: where the driver moves 4.0's list scripts into Core.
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
}
