<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4365: the shipped AWS region pre-scripts are Starlark now (ip_pre_pfB_AWS_*.star). A list that still names a shell
 * pre-script which no longer exists, while its .star script ships under the reserved name (ip_pre_pfB_*, #5137), is pointed at that one; a
 * script that still exists, or one with no .star counterpart, is left as it is. Issue #4454: Core keeps the scripts, so whether
 * one exists is what Core lists (FakeListScriptCore stands in for it).
 */
#[CoversFunction('pfb_list_scripts_star_migrate')]
#[CoversFunction('pfb_list_scripts_star_retire')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv_done')]
final class ListScriptStarMigrateTest extends TestCase
{
	private const V4 = 'installedpackages/pfblockernglistsv4/config';
	private const V6 = 'installedpackages/pfblockernglistsv6/config';
	private const DNSBL = 'installedpackages/pfblockerngdnsbl/config';

	private FakeListScriptCore $core;

	protected function setUp(): void
	{
		require_once __DIR__ . '/FakeListScriptCore.php';
		$this->core = new FakeListScriptCore();
		foreach (['ip_pre_pfB_AWS_EU.star' => TRUE, 'ip_pre_pfB_AWS_US.star' => TRUE, 'ip_pre_custom.sh' => FALSE, 'ip_pre_pfB_gone.star' => TRUE, 'dnsbl_pre_pfB_AWS_EU.star' => TRUE] as $name => $builtin) {
			$this->core->scripts[$name] = ["x\n", $builtin];
		}
	}

	/** Whether Core lists a script of that name. */
	private function exists(): callable
	{
		return fn (string $name): bool => isset($this->core->scripts[$name]);
	}

	public function testRetiredShellPreScriptsMoveToTheirStarlarkScripts(): void
	{
		$sections = [
			self::V4 => [
				['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh'],
				['aliasname' => 'custom', 'script_pre' => 'ip_pre_custom.sh'],	// still exists: kept
				['aliasname' => 'gone', 'script_pre' => 'ip_pre_gone.sh'],	// the admin's, no retired AWS script: a shipped script of that name is another one: kept
				['aliasname' => 'no_star', 'script_pre' => 'ip_pre_AWS_MINE.sh'],	// no .star script replaced it: kept
				['aliasname' => 'none', 'script_pre' => ''],
			],
			self::V6 => [['aliasname' => 'aws_us', 'script_pre' => 'ip_pre_AWS_US.py']],	// no shipped .py was replaced: kept
			self::DNSBL => [['aliasname' => 'dns', 'script_pre' => 'dnsbl_pre_AWS_EU.sh']],	// no DNSBL script was ever shipped: kept
		];

		$migrated = pfb_list_scripts_star_migrate($sections, $this->exists());

		$this->assertNotNull($migrated);
		$this->assertSame(['ip_pre_pfB_AWS_EU.star', 'ip_pre_custom.sh', 'ip_pre_gone.sh', 'ip_pre_AWS_MINE.sh', ''], array_column($migrated[self::V4], 'script_pre'));
		$this->assertSame('ip_pre_AWS_US.py', $migrated[self::V6][0]['script_pre']);
		$this->assertSame('dnsbl_pre_AWS_EU.sh', $migrated[self::DNSBL][0]['script_pre']);
		$this->assertSame('aws_eu', $migrated[self::V4][0]['aliasname'], 'the rest of the row is untouched');

		// A second run finds nothing left to move.
		$this->assertNull(pfb_list_scripts_star_migrate($migrated, $this->exists()));
	}

	public function testAShellScriptThatStillExistsIsKeptBesideItsStarlarkTwin(): void
	{
		$this->core->scripts['ip_pre_AWS_EU.sh'] = ["x\n", FALSE];
		$sections = [self::V4 => [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]];
		$this->assertNull(pfb_list_scripts_star_migrate($sections, $this->exists()));
	}

	// Every apply rewrites the stored lists, so a restored backup or an HA sync from a primary that still names the shell
	// scripts is moved too, not only an install; one config write, and none when nothing changes.
	public function testEveryApplyRewritesTheStoredLists(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		config_set_path(self::V6, [['aliasname' => 'aws_us', 'script_pre' => 'ip_pre_AWS_US.sh']]);

		pfb_list_scripts_star_retire($this->core);

		$this->assertSame('ip_pre_pfB_AWS_EU.star', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertSame('ip_pre_pfB_AWS_US.star', config_get_path(self::V6 . '/0/script_pre'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertNull(config_get_path(self::DNSBL), 'a section the box never had is not created');
		$this->assertSame(['ListListScripts'], $this->core->methods(), 'Core is asked once');

		$GLOBALS['pfb_test_lock_events'] = [];
		$this->core->calls = [];
		pfb_list_scripts_star_retire($this->core);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'nothing left to move: no write');
		$this->assertSame([], $GLOBALS['pfb_test_lock_events'], 'and no wait on the config lock');
		$this->assertSame([], $this->core->calls, 'and no list names a shell script: Core is not asked');
	}

	// The rewrite reads config.xml afresh under the config lock the package's other writers hold (#3945), so a save that
	// landed after this process read its copy is kept, and the lock is released.
	public function testTheRewriteKeepsASaveThatLandedAfterThisProcessReadItsConfig(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		$disk = $GLOBALS['config'];
		$disk['installedpackages']['pfblockerngdnsbl']['config'] = [['aliasname' => 'saved_meanwhile']];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($disk): void {
			$GLOBALS['config'] = $disk;
		};
		try {
			pfb_list_scripts_star_retire($this->core);
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame('ip_pre_pfB_AWS_EU.star', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertSame('saved_meanwhile', config_get_path(self::DNSBL . '/0/aliasname'), 'the other save is kept');
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		$this->assertEmpty($GLOBALS['pfb_test_lock_held'] ?? FALSE, 'the lock is released');
	}

	// The package resync, at boot and on every save (an upgrade, a restored backup, an HA sync), rewrites the lists before
	// either branch runs, so the Update it starts already names the .star scripts.
	public function testThePackageResyncRewritesTheListsBeforeEitherBranch(): void
	{
		$xml = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng.xml');
		$this->assertSame(1, preg_match('~<custom_php_resync_config_command>(.*?)</custom_php_resync_config_command>~s', $xml, $m));
		$retire = strpos($m[1], 'pfb_list_scripts_star_retire(');
		$this->assertNotFalse($retire, 'the resync rewrites the lists');
		$this->assertLessThan((int) strpos($m[1], 'pfb_resync_at_boot()'), $retire, 'before the boot and the Update branch');
	}

	// An HA receive has Core start its Update, not the package resync, so it rewrites the received lists itself first: a
	// secondary upgraded before its primary gets lists naming the shell scripts. A legacy receive marks no change and tells
	// Core nothing, and its lists are rewritten too.
	public function testAnHaReceiveRewritesTheListsBeforeItTellsCore(): void
	{
		$fn = new ReflectionFunction('pfblockerng_plugin_xmlrpc_recv_done');
		$lines = file((string) $fn->getFileName());
		$body = implode('', array_slice($lines, $fn->getStartLine() - 1, $fn->getEndLine() - $fn->getStartLine() + 1));
		$retire = strpos($body, 'pfb_list_scripts_star_retire();');
		$this->assertNotFalse($retire, 'the receive rewrites the lists');
		$this->assertLessThan((int) strpos($body, 'pfb_core_settings_changed('), $retire, 'before Core is told and starts the Update');
		$this->assertLessThan((int) strpos($body, 'if (!pfb_sync_receive_changed())'), $retire, 'whether or not the receive marked a change');
	}

	/** WHEN Core does not answer, even after the resync's wait THEN no list is rewritten: the next resync or receive moves it. */
	public function testNothingIsRewrittenWhileCoreDoesNotAnswer(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		config_set_path(self::V4, [['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh']]);
		$this->core->down = TRUE;
		$sleeps = 0;
		pfb_list_scripts_star_retire($this->core, static function () use (&$sleeps): void {
			$sleeps++;
		});
		$this->assertSame('ip_pre_AWS_EU.sh', config_get_path(self::V4 . '/0/script_pre'));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertGreaterThan(0, $sleeps, 'the resync waits for a Core that is still starting');
	}
}
