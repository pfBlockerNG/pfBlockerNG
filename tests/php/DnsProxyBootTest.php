<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- on a RAM-disk /var the DNSBL cache's boot earlyshellcmd follows pfB-DNS as well as DNSBL. (The boot hook
 * pfB-DNS started from inside rc.bootup went with the upstream observer in #4303: Core's rc script starts pfB-DNS.)
 */
final class DnsProxyBootTest extends TestCase
{
	private const EARLY = '/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache restore';

	private string $dir = '';
	private array $savedGlobals = [];

	protected function setUp(): void
	{
		foreach (['pfb', 'config', 'pfb_test_write_config_calls'] as $name) {
			$this->savedGlobals[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		$this->dir = sys_get_temp_dir() . '/pfb_dns_proxy_boot_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0777, TRUE);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb'] = array_merge($this->savedGlobals['pfb'][1] ?? [], [
			'logdir'       => $this->dir,
			'log'          => "{$this->dir}/pfb.log",
			'errlog'       => "{$this->dir}/pfb.err",
			'dnsblarchive' => "{$this->dir}/pfb_dnsbl_cache.tar",
			'enable'       => PfbToggle::On,
			'dnsbl'        => PfbToggle::Off,
			'pfb_dns'      => PfbToggle::Off,
			'unbound_state' => PfbToggle::On,
		]);
	}

	protected function tearDown(): void
	{
		foreach ($this->savedGlobals as $name => [$existed, $value]) {
			if ($existed) {
				$GLOBALS[$name] = $value;
			} else {
				unset($GLOBALS[$name]);
			}
		}
		$this->savedGlobals = [];
		rmdir_recursive($this->dir);
	}

	// -----------------------------------------------------------------------
	// The RAM-disk /var restore follows pfB-DNS as well as DNSBL
	// -----------------------------------------------------------------------

	private function earlyshellcmds(): array
	{
		return array_values((array) config_get_path('system/earlyshellcmd', []));
	}

	/** @return array<string,array{bool,bool,bool,bool}> pfB-DNS on, DNSBL on, RAM-disk /var, registered */
	public static function conditionRows(): array
	{
		return [
			'pfB-DNS only, RAM-disk /var'   => [TRUE, FALSE, TRUE, TRUE],
			'DNSBL only, RAM-disk /var'     => [FALSE, TRUE, TRUE, TRUE],
			'both off, RAM-disk /var'       => [FALSE, FALSE, TRUE, FALSE],
			'pfB-DNS only, disk /var'       => [TRUE, FALSE, FALSE, FALSE],
		];
	}

	#[DataProvider('conditionRows')]
	public function testTheRestoreIsRegisteredWhilePfbDnsOrDnsblIsOnAndVarIsARamDisk(bool $pfbDns, bool $dnsbl, bool $ram, bool $registered): void
	{
		$GLOBALS['pfb']['pfb_dns'] = $pfbDns ? PfbToggle::On : PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl'] = $dnsbl ? PfbToggle::On : PfbToggle::Off;
		if ($ram) {
			config_set_path('system/use_mfs_tmpvar', '');
		}
		// An earlier registration (DNSBL was on before) that the conf pass must drop when nothing needs it
		config_set_path('system/earlyshellcmd', ['/usr/local/bin/other', self::EARLY]);

		pfb_dnsbl_cache('conf');

		$this->assertSame($registered, in_array(self::EARLY, $this->earlyshellcmds(), TRUE));
		$this->assertContains('/usr/local/bin/other', $this->earlyshellcmds(), 'the admin\'s own commands are never touched');
	}

	public function testTheRestoreIsNotRegisteredForPfbDnsWhenTheResolverOrPfBlockerNgIsOff(): void
	{
		$GLOBALS['pfb']['pfb_dns'] = PfbToggle::On;
		$GLOBALS['pfb']['unbound_state'] = PfbToggle::Off;
		config_set_path('system/use_mfs_tmpvar', '');
		config_set_path('system/earlyshellcmd', ['/usr/local/bin/other']);

		pfb_dnsbl_cache('conf');

		$this->assertNotContains(self::EARLY, $this->earlyshellcmds(), 'pfB-DNS is not wanted with the Resolver disabled');
	}
}
