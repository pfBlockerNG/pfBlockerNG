<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Scenario: an IPv4 group is saved with a changed Custom List while an Update runs that has already read the configuration.
 * The group editor flags the list for a new parse. That Update leaves the flag, and the next one builds the new list and
 * uses the flag up. AlertsDnsblAddNextUpdateTest covers the DNSBL Custom Lists.
 */
#[CoversFunction('sync_package_pfblockerng')]
final class IpCustomListSavedDuringUpdateTest extends TestCase
{
	use UpdatePassTrait {
		tearDown as private updatePassTearDown;
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_config_read_hook']);
		$this->updatePassTearDown();
	}

	/** @return array<string, array{string, string, bool}> the action, the folder of its lists, is the list flagged before the Update */
	public static function lists(): array
	{
		$lists = [];
		foreach (['Deny_Inbound' => 'denydir', 'Permit_Inbound' => 'permitdir', 'Match_Inbound' => 'matchdir', 'Alias_Native' => 'nativedir'] as $action => $dir) {
			$lists["{$action}, not flagged before"] = [$action, $dir, FALSE];
			$lists["{$action}, flagged by an earlier save"] = [$action, $dir, TRUE];
		}
		return $lists;
	}

	#[DataProvider('lists')]
	public function testTheNextUpdateBuildsTheListThatWasSaved(string $action, string $dir, bool $flagged): void
	{
		$flag = "{$GLOBALS['pfb'][$dir]}/Probe_custom_v4.update";
		$list = "{$GLOBALS['pfb'][$dir]}/Probe_custom_v4.txt";
		$old = self::group('Probe', $action, '198.51.100.1');
		$new = self::group('Probe', $action, '198.51.100.2');
		$this->updatePass(TRUE, $old);
		$this->assertStringContainsString('198.51.100.1', (string) @file_get_contents($list), 'given: the list is built');
		if ($flagged) {
			touch($flag, time() - 60);
		}
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($flag): void {
			unset($GLOBALS['pfb_test_config_read_hook']);
			touch($flag);	// the group editor, after the Update read the old list
		};
		$this->updatePass(TRUE, $old);
		$this->assertArrayNotHasKey('pfb_test_config_read_hook', $GLOBALS, 'given: the save was made during the Update');

		$this->updatePass(TRUE, $new);

		$this->assertStringContainsString('198.51.100.2', (string) file_get_contents($list), (string) file_get_contents($GLOBALS['pfb']['log']));
		$this->assertFileDoesNotExist($flag, 'the flag is used up');
	}
}
