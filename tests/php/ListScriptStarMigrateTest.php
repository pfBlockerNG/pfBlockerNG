<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4365: the shipped AWS region pre-scripts are Starlark now (ip_pre_AWS_*.star). A list that still names a shell
 * or Python pre-script which no longer exists, while a .star script of the same name ships, is pointed at the .star
 * script; a script that still exists, or one with no .star counterpart, is left as it is.
 */
#[CoversFunction('pfb_list_scripts_star_migrate')]
final class ListScriptStarMigrateTest extends TestCase
{
	private string $dir = '';

	protected function setUp(): void
	{
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$this->dir = sys_get_temp_dir() . '/pfb_star_migrate_' . getmypid() . '_' . bin2hex(random_bytes(4));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		foreach (['ip_pre_AWS_EU.star', 'ip_pre_AWS_US.star', 'ip_pre_custom.sh', 'dnsbl_pre_AWS_EU.star'] as $file) {
			$this->assertNotFalse(file_put_contents("{$this->dir}/{$file}", "x\n"));
		}
	}

	protected function tearDown(): void
	{
		exec('rm -rf ' . escapeshellarg($this->dir));
	}

	public function testRetiredShellPreScriptsMoveToTheirStarlarkScripts(): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config', [
			['aliasname' => 'aws_eu', 'script_pre' => 'ip_pre_AWS_EU.sh'],
			['aliasname' => 'custom', 'script_pre' => 'ip_pre_custom.sh'],	// still exists: kept
			['aliasname' => 'gone', 'script_pre' => 'ip_pre_gone.sh'],	// no .star counterpart: kept
			['aliasname' => 'none', 'script_pre' => ''],
		]);
		config_set_path('installedpackages/pfblockernglistsv6/config', [
			['aliasname' => 'aws_us', 'script_pre' => 'ip_pre_AWS_US.py'],
		]);
		config_set_path('installedpackages/pfblockerngdnsbl/config', [
			['aliasname' => 'dns', 'script_pre' => 'dnsbl_pre_AWS_EU.sh'],
		]);

		$this->assertTrue(pfb_list_scripts_star_migrate([$this->dir]));

		$v4 = array_column(config_get_path('installedpackages/pfblockernglistsv4/config'), 'script_pre');
		$this->assertSame(['ip_pre_AWS_EU.star', 'ip_pre_custom.sh', 'ip_pre_gone.sh', ''], $v4);
		$this->assertSame('ip_pre_AWS_US.star', config_get_path('installedpackages/pfblockernglistsv6/config/0/script_pre'));
		$this->assertSame('dnsbl_pre_AWS_EU.star', config_get_path('installedpackages/pfblockerngdnsbl/config/0/script_pre'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'one config write for the whole rewrite');

		// A second run finds nothing left to move and writes nothing.
		$this->assertFalse(pfb_list_scripts_star_migrate([$this->dir]));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
	}
}
