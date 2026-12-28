<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Issue #4093: the pass of an uninstall is a disable pass to its end. pfb_unbound_python() reads config.xml again in the middle of it,
 * and there pfBlockerNG is still on: from there on the pass kept every alias, its table file and the cron job.
 *
 * Real update passes on a temp tree (UpdatePassTrait), with the flags pfblockerng_php_pre_deinstall_command() sets.
 */
#[CoversFunction('pfb_global')]
#[CoversFunction('sync_package_pfblockerng')]
final class UninstallDisablePassTest extends TestCase
{
	use UpdatePassTrait;

	/** @return array{list<string>, list<string>, list<string>} pfB aliases, table files and pfBlockerNG's cron jobs */
	private function left(): array
	{
		$jobs = array_filter(array_column(config_get_path('cron/item', []), 'command'), static fn (string $command): bool => str_contains($command, 'pfblockerng'));
		return [array_column(config_get_path('aliases/alias', []), 'name'), array_map('basename', glob("{$this->dir}/aliastables/*") ?: []), array_values($jobs)];
	}

	public function testTheUninstallPassLeavesWhatTurningPfBlockerngOffLeaves(): void
	{
		$groups = [self::group('Block', 'Deny_Both'), self::group('Partners', 'Alias_Permit', '198.51.100.1')];
		$this->updatePass(TRUE, ...$groups);
		[$aliases, $files, $jobs] = $this->left();
		$this->assertSame(['pfB_Block_v4', 'pfB_Partners_v4'], $aliases, 'given: two aliases');
		$this->assertContains('pfB_Block_v4.txt', $files, 'given: a table file');
		$this->assertNotSame([], $jobs, 'given: the cron job');

		$GLOBALS['pfb']['save'] = $GLOBALS['pfb']['install'] = TRUE;
		$GLOBALS['pfb']['hook_lifecycle'] = 'uninstall';
		ob_start();		// a package operation shows the progress of its pass
		$this->updatePass(TRUE, ...$groups);
		ob_end_clean();

		$this->assertSame([[], [], []], $this->left());
		$this->assertSame('on', config_get_path('installedpackages/pfblockerng/config/0/enable_cb'), 'the stored setting stays for a later installation');
	}

	public function testOnlyAnUninstallKeepsPfBlockerngOffWhenTheSettingsAreReadAgain(): void
	{
		foreach (['uninstall' => PfbToggle::Off, 'install' => PfbToggle::On, '' => PfbToggle::On] as $lifecycle => $second) {
			$GLOBALS['pfb']['install'] = TRUE;
			$GLOBALS['pfb']['hook_lifecycle'] = $lifecycle;
			pfb_global();
			$this->assertSame(PfbToggle::Off, $GLOBALS['pfb']['enable'], "{$lifecycle}: first read");
			pfb_global();
			$this->assertSame($second, $GLOBALS['pfb']['enable'], "{$lifecycle}: second read");
		}
	}
}
