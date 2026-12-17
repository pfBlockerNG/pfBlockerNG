<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4725: the filterlog daemon of an earlier install ends at the upgrade, and its service, rc script, program links and cache
 * files go with it. Nothing else does, and a box that never had it is left alone.
 */
#[CoversFunction('pfb_filter_service_retire')]
final class FilterServiceRetireTest extends TestCase
{
	private string $root;
	private mixed $pfb;
	private mixed $config;

	protected function setUp(): void
	{
		$this->pfb = $GLOBALS['pfb'] ?? NULL;
		$this->config = $GLOBALS['config'] ?? NULL;
		$this->root = sys_get_temp_dir() . '/pfb_filter_retire_' . bin2hex(random_bytes(6));
		foreach (['usr/local/etc/rc.d', 'usr/local/bin', 'usr/local/sbin', 'usr/bin', 'outpost'] as $dir) {
			mkdir("{$this->root}/{$dir}", 0777, TRUE);
		}
		$GLOBALS['config'] = ['installedpackages' => []];
		$GLOBALS['pfb_test_mwexec_hook'] = static function (string $command): int {
			exec($command, $output, $status);
			return $status;
		};
		$GLOBALS['pfb']['outpostdir'] = "{$this->root}/outpost";
		touch("{$this->root}/outpost/pfb_due_ledger.json");
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_mwexec_hook']);
		$GLOBALS['pfb'] = $this->pfb;
		$GLOBALS['config'] = $this->config;
		rmdir_recursive($this->root);
	}

	/** @return list<string> */
	private function files(): array
	{
		return array_values(array_filter(explode("\n", trim((string) shell_exec('cd ' . escapeshellarg($this->root) . ' && find . -type f | sort')))));
	}

	public function testTheOldServiceStopsAndGoesWithItsFiles(): void
	{
		$rc = "{$this->root}/usr/local/etc/rc.d/pfb_filter.sh";
		// the script proves it ran, and that the program it stops was still there then
		file_put_contents($rc, "#!/bin/sh\n[ -e '{$this->root}/usr/bin/tail_pfb' ] && echo \"\$1\" > '{$this->root}/stopped'\n");
		chmod($rc, 0755);
		foreach (['usr/local/bin/php_pfb', 'usr/local/sbin/clog_pfb', 'usr/bin/tail_pfb', 'usr/bin/tail', 'outpost/ip_cache.sqlite',
		    'outpost/ip_cache.sqlite-wal', 'outpost/ip_cache.sqlite.invalid', 'outpost/ip_cache.sqlite-shm', 'outpost/asn_cache.sqlite'] as $file) {
			touch("{$this->root}/{$file}");
		}
		config_set_path('installedpackages/service', [['name' => 'pfb_core'], ['name' => 'pfb_filter'], ['name' => 'other']]);

		pfb_filter_service_retire($this->root);

		$this->assertSame(['./outpost/pfb_due_ledger.json', './stopped', './usr/bin/tail'], $this->files());
		$this->assertSame("stop\n", file_get_contents("{$this->root}/stopped"));
		$this->assertSame(['pfb_core', 'other'], array_column(config_get_path('installedpackages/service', []), 'name'));
	}

	public function testABoxWithoutItIsLeftAlone(): void
	{
		$services = [['name' => 'pfb_core']];
		config_set_path('installedpackages/service', $services);
		pfb_filter_service_retire($this->root);
		$this->assertSame(['./outpost/pfb_due_ledger.json'], $this->files());
		$this->assertSame($services, config_get_path('installedpackages/service', []));
	}
}
