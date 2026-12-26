<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A publication refused because the new lists cannot fit in RAM keeps the previous publication. The
 * same apply pass then runs pfb_unbound_python(), which must not apply the refused inputs behind the
 * refusal's back: the whitelist it charged stays out of the published manifest and the module ini
 * stays as it was. The hold lasts for that pass only: a later pass that publishes applies them, and
 * so does a later pass with no feed update, which runs no check.
 */
#[CoversFunction('pfb_unbound_python')]
#[CoversFunction('pfb_unbound_python_sources')]
final class DnsblPublishRefusalHoldsInputsTest extends TestCase
{
	private const BYTES_PER_ENTRY = 320;
	private const HEADROOM = 64 * 1024 * 1024;

	private string $tmp;
	private bool $hadPfb = FALSE;
	private bool $hadConfig = FALSE;
	private bool $hadG = FALSE;
	/** @var array<string, mixed> */
	private array $originalPfb = [];
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;
	/** @var array{0: bool, 1: mixed} */
	private array $savedUsermem = [FALSE, NULL];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->hadG = array_key_exists('g', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG = $GLOBALS['g'] ?? NULL;
		$this->savedUsermem = [
			array_key_exists('hw.usermem', $GLOBALS['pfb_test_sysctl'] ?? []),
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] ?? NULL,
		];
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->tmp = sys_get_temp_dir() . '/pfb_refusal_holds_' . getmypid() . '_' . uniqid();
		mkdir($this->tmp, 0755, TRUE);	// the log folder: one open to another account is moved aside
		mkdir("{$this->tmp}/dnsbl", 0777, TRUE);
		mkdir("{$this->tmp}/db", 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir'             => $this->tmp,
			'log'                => "{$this->tmp}/pfblockerng.log",
			'errlog'             => "{$this->tmp}/error.log",
			'dnsbldir'           => $this->tmp,
			'unbound_py_rawdir'  => "{$this->tmp}/pfb_py_raw",
			'dnsdir'             => "{$this->tmp}/dnsbl",
			'dbdir'              => "{$this->tmp}/db",
			'unbound_py_sources' => "{$this->tmp}/pfb_py_sources.json",
			'unbound_py_top1m'   => "{$this->tmp}/pfb_py_top1m.txt",
			'unbound_py_conf'    => "{$this->tmp}/pfb_unbound.ini",
			'unbound_py_wh'      => "{$this->tmp}/pfb_py_whitelist.txt",
			'unbound_py_hsts'    => "{$this->tmp}/pfb_py_hsts.txt",
			'unbound_py_psl'     => "{$this->tmp}/dnsbl_psl",
			'unbound_py_hsts_src' => "{$this->tmp}/pkg/pfb_py_hsts.txt",
			'unbound_py_psl_src' => "{$this->tmp}/pkg/dnsbl_psl",
			'dnsbl_unlock'       => "{$this->tmp}/dnsbl_unlock",
			'unbound_py_module_src' => ["{$this->tmp}/pfb_unbound.py", "{$this->tmp}/pfb_dnsbl_regex_rules.py"],
			'unbound_py_module_applied' => "{$this->tmp}/pfb_py_module.applied",
		]);
		// The mount check in pfb_unbound_python() is appliance runtime (nullfs): answer "already mounted".
		file_put_contents("{$this->tmp}/mounted_grep", "#!/bin/sh\nprintf '%s\\n' mounted\n");
		chmod("{$this->tmp}/mounted_grep", 0755);
		$GLOBALS['pfb']['grep'] = "{$this->tmp}/mounted_grep";
		$this->seedConfig();
		unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
	}

	protected function tearDown(): void
	{
		foreach (['pfb' => [$this->hadPfb, $this->originalPfb], 'config' => [$this->hadConfig, $this->originalConfig],
		    'g' => [$this->hadG, $this->originalG]] as $name => [$had, $value]) {
			if ($had) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		[$existed, $usermem] = $this->savedUsermem;
		if ($existed) {
			$GLOBALS['pfb_test_sysctl']['hw.usermem'] = $usermem;
		} else {
			unset($GLOBALS['pfb_test_sysctl']['hw.usermem']);
		}
		unset($GLOBALS['pfb_test_file_notices']);
		rmdir_recursive($this->tmp);
	}

	private function seedConfig(): void
	{
		PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0',
			['pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0']);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
			'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngdnsblsettings/config/0', [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'tld_wildcard' => '', 'pfb_hsts' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '',
			'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
	}

	private function ramFor(int $entries): void
	{
		$GLOBALS['pfb_test_sysctl']['hw.usermem'] = (string) (self::HEADROOM + $entries * self::BYTES_PER_ENTRY);
	}

	/** Write one Custom List of $count names (a feed would wait alone, issue #6019) and publish it, as the apply pass's update step does. */
	private function publish(int $count): array|false
	{
		$ndjson = '';
		for ($i = 0; $i < $count; $i++) {
			$ndjson .= pfb_dnsbl_ndjson_emit_row(PfbDnsblRowKind::Domain, "n{$i}.example.com");
		}
		file_put_contents("{$this->tmp}/dnsbl/a.txt", $ndjson);
		$owned = static fn(): bool => TRUE;
		return pfb_unbound_python_sources([['header' => 'a', 'group' => 'Group', 'log' => '1', 'provenance' => 'user']],
			['top1m_atomic' => ['chown' => $owned, 'chgrp' => $owned, 'chmod' => $owned]]);
	}

	/** @return array{manifest: string, ini: string, whitelist: string} */
	private function inputsOnDisk(): array
	{
		return [
			'manifest'  => (string) @file_get_contents($GLOBALS['pfb']['unbound_py_sources']),
			'ini'       => (string) @file_get_contents($GLOBALS['pfb']['unbound_py_conf']),
			'whitelist' => (string) @file_get_contents($GLOBALS['pfb']['unbound_py_wh']),
		];
	}

	/** @return list<string> */
	private function publishedWhitelist(): array
	{
		$manifest = json_decode((string) file_get_contents($GLOBALS['pfb']['unbound_py_sources']), TRUE);
		return $manifest['config']['user_whitelist'] ?? [];
	}

	public function testARefusedUpdateLeavesTheWhitelistAndTheModuleIniAsPublishedForThatPass(): void
	{
		// Given a published set, applied with no whitelist and HSTS off
		pfb_global();
		$this->ramFor(1000000);
		$this->assertIsArray($this->publish(3), 'before-state: the previous set publishes');
		pfb_unbound_python('enabled');
		$applied = $this->inputsOnDisk();
		$this->assertStringContainsString("python_hsts\t= off", $applied['ini'], 'before-state: the ini is written with HSTS off');
		$this->assertSame([], $this->publishedWhitelist(), 'before-state: no whitelist is published');

		// When the admin adds two whitelist entries and turns HSTS on, and the next update does not fit
		PfbConfig::writeSystem('dnsbl/whitelist', base64_encode("w0.example.org\r\nw1.example.org"));
		PfbConfig::writeSystem('dnsbl/pfb_hsts', PfbToggle::On);
		pfb_global();
		$this->ramFor(1001);
		$this->assertFalse($this->publish(1000), '1000 names and two whitelist entries do not fit RAM for 1001');
		pfb_unbound_python('enabled');

		// Then the manifest, the module ini and the applied whitelist are the ones of the published set
		$this->assertSame($applied, $this->inputsOnDisk(), 'nothing of the refused pass is written');

		// And a folder where the settings belong is replaced also then: without the file the module would load no list
		$settings = $GLOBALS['pfb']['unbound_py_conf'];
		unlink($settings);
		mkdir("{$settings}/in", 0755, TRUE);
		pfb_unbound_python('enabled');
		$this->assertTrue(pfb_own_file($settings));

		// And a later update that fits applies them
		pfb_global();
		$this->ramFor(1000000);
		$this->assertIsArray($this->publish(1000), 'with RAM for them, the update publishes');
		pfb_unbound_python('enabled');
		$this->assertSame(['w0.example.org', 'w1.example.org'], $this->publishedWhitelist(), 'the whitelist is published');
		$this->assertStringContainsString("python_hsts\t= on", $this->inputsOnDisk()['ini'], 'and the ini turns HSTS on');
	}
}
