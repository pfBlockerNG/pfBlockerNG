<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4365: the AWS region pre-scripts 3.3 and 4.0 shipped (ip_pre_AWS_EU.sh) are Starlark now, under the reserved name
 * (ip_pre_pfB_AWS_EU.star, #5137). Issue #5173 (owner, 2026-12-21): those 25 names are ours, so an install or upgrade points a
 * list that names one at its .star script and removes the shell file 4.0 left, even one the administrator edited, as it replaces
 * any file it ships. Any other name is the administrator's. The move needs no answer from Core, and it runs at every install or
 * upgrade and at no other time: not at boot, a resync or an HA receive.
 */
#[CoversFunction('pfb_list_scripts_star_migrate')]
#[CoversFunction('pfb_list_scripts_star_retire')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv_done')]
final class ListScriptStarMigrateTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	// What 3.3.20 and 4.0.0.b10 shipped (git ls-tree of both tags), frozen: the retired names never change.
	private const SHIPPED = ['AF', 'ALL_REGIONS', 'AP', 'AP_EAST', 'AP_NORTHEAST', 'AP_SOUTH', 'AP_SOUTHEAST', 'CA', 'CN', 'CN_NORTH',
		'CN_NORTHWEST', 'EU', 'EU_CENTRAL', 'EU_NORTH', 'EU_SOUTH', 'EU_WEST', 'IL', 'ME', 'ME_CENTRAL', 'ME_SOUTH', 'SA', 'US', 'US_EAST',
		'US_GOV', 'US_WEST'];

	private string $dir = '';

	protected function setUp(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_star_retire_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir("{$this->dir}/list_scripts", 0755, TRUE));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_core_call'] = static function (): never {
			throw new LogicException('the move asks Core nothing');
		};
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_core_call']);
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	private function retire(): void
	{
		pfb_list_scripts_star_retire(["{$this->dir}/list_scripts", $this->dir]);
	}

	public function testEveryShippedNameMovesToItsStarlarkScriptAndNoOtherNameMoves(): void
	{
		$shipped = array_map(static fn (string $r): array => ['aliasname' => $r, 'script_pre' => "ip_pre_AWS_{$r}.sh"], self::SHIPPED);
		$sections = [
			self::V4 => [...$shipped,
				['aliasname' => 'mine', 'script_pre' => 'ip_pre_AWS_Mine.sh'],	// the administrator's own AWS script: kept
				['aliasname' => 'case', 'script_pre' => 'ip_pre_aws_eu.sh'],	// not a name we shipped: kept
				['aliasname' => 'prefix_case', 'script_pre' => 'ip_pre_aws_EU.sh'],	// a shipped region under another prefix case: kept
				['aliasname' => 'custom', 'script_pre' => 'ip_pre_custom.sh'],
				['aliasname' => 'none', 'script_pre' => ''],
			],
			self::V6 => [['aliasname' => 'aws_us', 'script_pre' => 'ip_pre_AWS_US.py']],	// no shipped .py was replaced: kept
			self::DNSBL => [['aliasname' => 'dns', 'script_pre' => 'dnsbl_pre_AWS_EU.sh']],	// no DNSBL script was ever shipped: kept
		];

		$migrated = pfb_list_scripts_star_migrate($sections);

		$this->assertNotNull($migrated);
		$share = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/core/share/list_scripts';
		foreach (self::SHIPPED as $i => $region) {
			$this->assertSame("ip_pre_pfB_AWS_{$region}.star", $migrated[self::V4][$i]['script_pre']);
			$this->assertFileExists("{$share}/ip_pre_pfB_AWS_{$region}.star", 'the package ships the script it points the list at');
		}
		$this->assertSame(['ip_pre_AWS_Mine.sh', 'ip_pre_aws_eu.sh', 'ip_pre_aws_EU.sh', 'ip_pre_custom.sh', ''],
			array_column(array_slice($migrated[self::V4], count(self::SHIPPED)), 'script_pre'));
		$this->assertSame('ip_pre_AWS_US.py', $migrated[self::V6][0]['script_pre']);
		$this->assertSame('dnsbl_pre_AWS_EU.sh', $migrated[self::DNSBL][0]['script_pre']);
		$this->assertSame('EU', $migrated[self::V4][11]['aliasname'], 'the rest of the row is untouched');

		// A second run finds nothing left to move.
		$this->assertNull(pfb_list_scripts_star_migrate($migrated));
	}

	/**
	 * Scenario: an upgrade from 4.0 while Core is down, with an edited shipped script.
	 * Given a list naming ip_pre_AWS_EU.sh, the edited file in list_scripts/, a stale copy in the package folder and an
	 * administrator's ip_pre_AWS_Mine.sh,
	 * When the install's step runs and Core does not answer,
	 * Then the list names the .star script, both shipped copies are gone, the administrator's file stays, and Core was not asked.
	 */
	public function testAnUpgradeReplacesTheShippedScriptsWithoutCore(): void
	{
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		config_set_path(self::V6, [['aliasname' => 'aws_us', 'script_pre' => 'ip_pre_AWS_US.sh']]);
		file_put_contents("{$this->dir}/list_scripts/ip_pre_AWS_EU.sh", "#!/bin/sh\n# edited by the administrator\n");
		file_put_contents("{$this->dir}/ip_pre_AWS_EU.sh", "#!/bin/sh\n");
		file_put_contents("{$this->dir}/list_scripts/ip_pre_AWS_Mine.sh", "#!/bin/sh\n");

		$this->retire();

		$this->assertSame('ip_pre_pfB_AWS_EU.star', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertSame('ip_pre_pfB_AWS_US.star', config_get_path(self::V6 . '/0/script_pre'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertNull(config_get_path(self::DNSBL), 'a section the box never had is not created');
		$this->assertFileDoesNotExist("{$this->dir}/list_scripts/ip_pre_AWS_EU.sh");
		$this->assertFileDoesNotExist("{$this->dir}/ip_pre_AWS_EU.sh");
		$this->assertFileExists("{$this->dir}/list_scripts/ip_pre_AWS_Mine.sh", 'the import sends it to Core');

		$GLOBALS['pfb_test_lock_events'] = [];
		$this->retire();
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'nothing left to move: no write');
		$this->assertSame([], $GLOBALS['pfb_test_lock_events'], 'and no wait on the config lock');
	}

	// The rewrite reads config.xml afresh under the config lock the package's other writers hold (#3945), so a save that
	// landed after this process read its copy is kept, and the lock is released.
	public function testTheRewriteKeepsASaveThatLandedAfterThisProcessReadItsConfig(): void
	{
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		$disk = $GLOBALS['config'];
		$disk['installedpackages']['pfblockerngdnsbl']['config'] = [['aliasname' => 'saved_meanwhile']];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($disk): void {
			$GLOBALS['config'] = $disk;
		};
		try {
			$this->retire();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame('ip_pre_pfB_AWS_EU.star', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertSame('saved_meanwhile', config_get_path(self::DNSBL . '/0/aliasname'), 'the other save is kept');
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertEmpty($GLOBALS['pfb_test_lock_held'] ?? FALSE, 'the lock is released');
	}

	/** @return array<string, array{string, mixed}> */
	public static function rewritesThatFail(): array
	{
		return ['the config lock is busy' => ['pfb_test_try_lock_fail', TRUE], 'config.xml cannot be written' => ['pfb_test_write_config_result', FALSE],
			'config.xml cannot be written, -1' => ['pfb_test_write_config_result', -1]];
	}

	/**
	 * WHEN the lists cannot be rewritten THEN the shipped files stay: the import sends them to Core, so a list that still names one
	 * runs it, and is not left on a script that exists nowhere.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('rewritesThatFail')]
	public function testTheShellFilesStayWhenTheListsCannotBeRewritten(string $fault, mixed $value): void
	{
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		file_put_contents("{$this->dir}/list_scripts/ip_pre_AWS_EU.sh", "#!/bin/sh\n");
		$disk = $GLOBALS['config'];	// what config.xml holds: a re-read gets it back
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($disk): void {
			$GLOBALS['config'] = $disk;
		};
		$GLOBALS[$fault] = $value;
		try {
			$this->retire();
		} finally {
			unset($GLOBALS[$fault], $GLOBALS['pfb_test_config_read_hook']);
		}
		$this->assertFileExists("{$this->dir}/list_scripts/ip_pre_AWS_EU.sh");
		$this->assertSame('ip_pre_AWS_EU.sh', config_get_path(self::V4 . '/0/script_pre'), 'this process keeps what config.xml holds');
	}

	// Only an install or upgrade runs the step, and before the import, so the import never sends a shipped file to Core and
	// the install's Update already names the .star scripts.
	public function testOnlyAnInstallRunsTheStepAndBeforeTheImport(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$this->assertSame(1, preg_match('~if \(\$pfb_install\) \{\s*pfb_list_scripts_star_retire\(\);\s*\}~', $m[1], $step, PREG_OFFSET_CAPTURE),
			'the step runs only at an install or upgrade');
		$this->assertSame(1, substr_count($m[1], 'pfb_list_scripts_star_retire('));
		$this->assertLessThan((int) strpos($m[1], 'pfb_list_scripts_import('), $step[0][1], 'before the import');
	}

	// An HA receive is no install: a list naming a retired name keeps it there.
	public function testAnHaReceiveMovesNothing(): void
	{
		$fn = new ReflectionFunction('pfblockerng_plugin_xmlrpc_recv_done');
		$lines = file((string) $fn->getFileName());
		$body = implode('', array_slice($lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1));
		$this->assertStringNotContainsString('pfb_list_scripts_star_retire(', $body);
	}
}
