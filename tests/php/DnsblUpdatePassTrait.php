<?php

declare(strict_types=1);

require_once __DIR__ . '/UpdatePassTrait.php';

/**
 * Runs real Updates (sync_package_pfblockerng()) with DNSBL on, on a temp tree: every file of the Resolver's folder is in
 * "{$this->dir}", and the Resolver itself does not run. A feed is a group of its own with one local source file.
 */
trait DnsblUpdatePassTrait
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private const PARSE = ['scope' => 'both', 'force' => TRUE, 'trigger' => 'force'];

	private const UPDATE = ['scope' => 'both', 'force' => FALSE, 'trigger' => 'manual'];

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb'] = array_replace($GLOBALS['pfb'], [
			'dnsbl_info'            => "{$this->dir}/pfb_py_dnsbl.sqlite",
			'dnsbl_resolver'        => "{$this->dir}/pfb_py_resolver.sqlite",
			'dnsbl_file'            => "{$this->dir}/pfb_dnsbl",
			'dnsbl_unlock'          => "{$this->dir}/dnsbl_unlock",
			'dnsorigdir'            => "{$this->dir}/dnsblorig",
			'snapdir'               => "{$this->dir}/snap",
			'dnsbldir'              => $this->dir,
			'dnsbl_python_unmount'  => FALSE,
			'reuse'                 => '',
			'reuse_dnsbl'           => '',
			'filter_configure_sync' => "{$this->dir}/bin/reload.sh",
		]);
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*|{$this->dir}/lib) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
		chmod($grep, 0755);
		$GLOBALS['pfb']['grep'] = $grep;
		mkdir($GLOBALS['pfb']['dnsorigdir'], 0755, TRUE);
		mkdir($GLOBALS['pfb']['snapdir'], 0755, TRUE);
		PfbConfig::write('dnsbl/pfb_dnsbl', 'on');
		PfbConfig::write('dnsbl/pfb_dnsvip_auto', 'on');
		config_set_path('unbound/enable', '');
		foreach (['whitelist', 'tld_wildcard', 'tld_wildcard_blacklist', 'tld_wildcard_exclusion'] as $key) {
			config_set_path("installedpackages/pfblockerngdnsblsettings/config/0/{$key}", '');
		}
	}

	protected function tearDown(): void
	{
		$this->updatePassTearDown();
	}

	/** One Update. @param array<string, mixed> $request @return string its log */
	private function pass(array $request = self::UPDATE): string
	{
		@unlink($GLOBALS['pfb']['log']);
		pfb_mark_pending_changes();
		sync_package_pfblockerng($request);
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	/** Configure one group per feed, each with the source "{$name}.source" holding "old.<name>.example", and load them. */
	private function loadFeeds(string ...$names): void
	{
		$groups = [];
		foreach ($names as $name) {
			$this->source($name, 'old');
			$groups[] = [
				'aliasname' => "Group{$name}", 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
				'order' => 'default', 'filter_top1m' => '', 'custom' => '',
				'row' => [['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/{$name}.source", 'header' => $name]],
			];
		}
		config_set_path('installedpackages/pfblockerngdnsbl/config', $groups);
		$this->pass();
		$this->pass();
		foreach ($names as $name) {
			$this->assertSame('old.' . strtolower($name) . '.example', $this->published($name), "given: {$name} is published");
		}
	}

	private function source(string $name, string $age): void
	{
		file_put_contents("{$this->dir}/{$name}.source", "{$age}." . strtolower($name) . ".example\n");
	}

	/** @return array<string, mixed> what the module reads */
	private function manifest(): array
	{
		return (array) json_decode((string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
	}

	/** The list file of the feed that the manifest names, or ''. */
	private function listFile(string $name): string
	{
		foreach ($this->manifest()['feeds'] ?? [] as $feed) {
			if (($feed['feed'] ?? '') === $name) {
				return "{$this->dir}/{$feed['raw']}";
			}
		}
		return '';
	}

	/** The names of the feed in the list the module reads. */
	private function published(string $name): string
	{
		$file = $this->listFile($name);
		return $file === '' ? 'not in the manifest' : implode(',', file($file, FILE_IGNORE_NEW_LINES) ?: []);
	}
}
