<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Full Updates (sync_package_pfblockerng()) after the lists went to a folder with a free name, because the folder with the
 * usual name was not a plain one: the next Update without a change writes no list and no manifest, and loads nothing.
 */
#[CoversFunction('sync_package_pfblockerng')]
#[CoversFunction('pfb_unbound_python_sources')]
final class DnsblRawFolderUpdatePassTest extends TestCase
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
	}

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist' => '', 'tld_wildcard' => '', 'tld_wildcard_blacklist' => '', 'tld_wildcard_exclusion' => ''] as $key => $value) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", $value);
		}
		foreach ([$GLOBALS['pfb']['dnsdir'], $GLOBALS['pfb']['dnsorigdir']] as $folder) {
			if (!is_dir($folder)) {
				mkdir($folder, 0755, TRUE);
			}
		}
		$db = new SQLite3($GLOBALS['pfb']['dnsbl_info']);
		$db->exec('CREATE TABLE dnsbl (groupname TEXT, timestamp TEXT, entries INTEGER, counter INTEGER)');
		$db->close();
		file_put_contents($GLOBALS['pfb']['unbound_py_sources'], "{}\n");
		file_put_contents("{$GLOBALS['pfb']['dnsorigdir']}/Once.orig", "fresh.example\n");
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'Probe', 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
			'order' => 'default', 'filter_top1m' => '', 'custom' => '',
			'row' => [['format' => 'auto', 'state' => 'Hold', 'url' => "{$this->dir}/once-source.txt", 'header' => 'Once']],
		]]);
		file_put_contents("{$this->dir}/once-source.txt", "fresh.example\n");
	}

	private function pass(): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng();
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	private function folder(): string
	{
		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		$this->assertCount(1, $manifest['feeds'] ?? []);
		return "{$this->dir}/" . dirname($manifest['feeds'][0]['raw']);
	}

	/** The same list is built and published once more. */
	private function buildAgain(): void
	{
		$this->assertTrue(unlink("{$GLOBALS['pfb']['dnsorigdir']}/Once.rules"));
		$log = $this->pass();
		$this->assertStringContainsString('Assembling DNSBL database', $log, 'before-state: a publication');
	}

	/** @return array<string,array{int,int,int}> what the module reads, and what tells it to load */
	private function moduleFiles(): array
	{
		clearstatcache();
		$files = [];
		foreach (array_merge(glob("{$this->dir}/pfb_py_*") ?: [], glob("{$this->folder()}/*") ?: [], glob("{$this->dir}/pfb_unbound*") ?: []) as $path) {
			// Statistics are not lists, and a lock is opened by each Update.
			if (!str_contains($path, '.sqlite') && !str_ends_with($path, '.lock')) {
				$stat = lstat($path);
				$files[substr($path, strlen($this->dir))] = [$stat['ino'], $stat['mtime'], $stat['size']];
			}
		}
		ksort($files);
		return $files;
	}

	public function testTheNextUpdateWithoutAChangeWritesAndLoadsNothing(): void
	{
		$this->pass();
		$usual = $this->folder();
		$this->pass();
		$GLOBALS['pfb_test_service_calls'] = [];
		$quiet = $this->pass();
		$calls = $GLOBALS['pfb_test_service_calls'];
		$this->assertStringNotContainsString('Assembling DNSBL database', $quiet, 'before-state: an Update without a change publishes nothing');

		mkdir("{$this->dir}/outside");
		rename($usual, "{$this->dir}/outside/lists");
		symlink("{$this->dir}/outside/lists", $usual);
		$this->buildAgain();
		$free = $this->folder();
		$this->assertNotSame($usual, $free);
		$this->assertSame("fresh.example\n", file_get_contents("{$free}/Once.raw"));

		$before = $this->moduleFiles();
		$errors = (string) @file_get_contents($GLOBALS['pfb']['errlog']);
		for ($i = 0; $i < 2; $i++) {
			$GLOBALS['pfb_test_service_calls'] = [];
			$log = $this->pass();
			$this->assertStringNotContainsString('Assembling DNSBL database', $log);
			$this->assertSame(self::steps($quiet), self::steps($log), 'the Update does what it does without a change');
			$this->assertSame($before, $this->moduleFiles());
			$this->assertSame($calls, $GLOBALS['pfb_test_service_calls'], 'no service call but those of an Update without a change');
			$this->assertSame($errors, (string) @file_get_contents($GLOBALS['pfb']['errlog']), 'nothing is reported');
		}
	}

	/** The log without its times. */
	private static function steps(string $log): string
	{
		return (string) preg_replace('/\d{4}-\d\d-\d\d|\d\d:\d\d:\d\d|\d+(\.\d+)? ?s(ec)?\b/', '#', $log);
	}
}
