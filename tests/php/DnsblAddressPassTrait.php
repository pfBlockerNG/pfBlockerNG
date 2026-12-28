<?php

declare(strict_types=1);

require_once __DIR__ . '/UpdatePassTrait.php';

/** Real Update passes with DNSBL on, on the temp tree of UpdatePassTrait; feeds are read from local files. */
trait DnsblAddressPassTrait
{
	use UpdatePassTrait {
		setUp as private updatePassSetUp;
		tearDown as private updatePassTearDown;
	}

	private mixed $savedRun;

	protected function setUp(): void
	{
		$this->updatePassSetUp();
		$this->savedRun = $GLOBALS['g']['varrun_path'] ?? NULL;
		foreach ($GLOBALS['pfb'] as $key => $value) {
			if (is_string($value) && str_starts_with($value, '/var/unbound/')) {
				$GLOBALS['pfb'][$key] = "{$this->dir}/" . basename($value);
			}
		}
		$GLOBALS['pfb']['dnsbl_info'] = "{$this->dir}/pfb_py_dnsbl.sqlite";
		$GLOBALS['pfb']['dnsbl_resolver'] = "{$this->dir}/pfb_py_resolver.sqlite";
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->dir}/pfb_dnsbl";
		$GLOBALS['pfb']['unbound_py_sources'] = "{$this->dir}/pfb_py_sources.json";
		$GLOBALS['pfb']['dnsorigdir'] = "{$this->dir}/dnsblorig";
		$GLOBALS['pfb']['snapdir'] = "{$this->dir}/snap";
		$GLOBALS['pfb']['dnsbldir'] = $this->dir;
		$GLOBALS['pfb']['dnsbl_python_unmount'] = FALSE;
		$GLOBALS['pfb']['filter_configure_sync'] = "{$this->dir}/bin/reload.sh";
		$GLOBALS['g']['varrun_path'] = $this->dir;
		$GLOBALS['g']['unbound_chroot_path'] = $this->dir;
		$grep = "{$this->dir}/bin/mounted-grep.sh";	// the library folders read as mounted
		file_put_contents($grep, "#!/bin/sh\ncase \"\$1\" in {$this->dir}/usr/local/*) echo \"\$1\"; exit 0 ;; esac\nexec {$GLOBALS['pfb']['grep']} \"\$@\"\n");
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
		$GLOBALS['g']['varrun_path'] = $this->savedRun;
		$this->updatePassTearDown();
	}

	/** One Update. @param array<string, mixed>|string $request @return string its log */
	private function pass(array|string $request = ['scope' => 'both', 'force' => FALSE, 'trigger' => 'manual']): string
	{
		@unlink($GLOBALS['pfb']['log']);
		@unlink("{$this->dir}/pfctl.log");
		@unlink("{$this->dir}/reload.log");
		sync_package_pfblockerng($request);
		$log = (string) @file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('UPDATE PROCESS ENDED', $log, "the Update ran to its end\n{$log}");
		return $log;
	}

	/** A DNSBL group of one feed, read from "{$name}.source". @param array<string, mixed> $row @return array<string, mixed> */
	private function feedGroup(string $name, array $row = []): array
	{
		return [
			'aliasname' => "Group{$name}", 'action' => 'unbound', 'cron' => 'EveryDay', 'logging' => 'disabled_log',
			'order' => 'default', 'filter_top1m' => '', 'custom' => '',
			'row' => [$row + ['format' => 'auto', 'state' => 'Enabled', 'url' => "{$this->dir}/{$name}.source", 'header' => $name]],
		];
	}
}
