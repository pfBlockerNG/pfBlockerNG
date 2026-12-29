<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/ConfigXmlDiskTrait.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- while the experimental DNS proxy is on, the proxy hosts pfb_unbound.py and
 * Unbound must NOT load it; every path that turns the proxy off (toggle, DNSBL disabled, the
 * setup wizard's reset, the package's own uninstall pass) hands the Resolver and the module
 * back exactly as they were.
 *
 * Seams under test: pfb_unbound_python() (config.xml python keys + the Resolver move),
 * pfb_unbound_dnsbl() (the unbound.conf patch), the wizard's reset step and the apply pass's
 * mode computation. The moved state is seeded by hand in the restore rows, so they pin the
 * documented snapshot format and not just the writer's own round trip.
 *
 * Both seams follow the EFFECTIVE takeover (a valid moved-Resolver snapshot), never the requested toggle: while the
 * snapshot exists the proxy hosts the module and Unbound runs the observer; a takeover that does not happen (move
 * refused, config.xml locked or unreadable) leaves the DNSBL module in Unbound exactly as before, with a notice that
 * says so, and DNSBL off gives Unbound nothing.
 */
final class DnsProxyModuleGatingTest extends TestCase
{
	use ConfigXmlDiskTrait;

	private const BLOCK = "server:\n# pfBlockerNG DNS proxy\nport: 5354\ninterface: 127.0.0.1@5353\ninterface: ::1@5353\n"
		. "proxy-protocol-port: 5353\nedns-buffer-size: 1432\n# end pfBlockerNG DNS proxy";
	private const SAVED = 'installedpackages/pfblockerngdns/config/0/pfb_dns_saved';
	private const DNSBL = 'installedpackages/pfblockerngdnsblsettings/config/0';
	private const PFB_DNS = 'installedpackages/pfblockerngdns/config/0';

	private string $tmp;
	private bool $hadPfb = FALSE;
	private bool $hadConfig = FALSE;
	private bool $hadG = FALSE;
	private array $originalPfb = [];
	private array $originalConfig = [];
	private array $originalG = [];

	protected function setUp(): void
	{
		$this->hadPfb = array_key_exists('pfb', $GLOBALS);
		$this->hadConfig = array_key_exists('config', $GLOBALS);
		$this->hadG = array_key_exists('g', $GLOBALS);
		$this->originalPfb = $GLOBALS['pfb'] ?? [];
		$this->originalConfig = $GLOBALS['config'] ?? [];
		$this->originalG = $GLOBALS['g'] ?? [];
		$GLOBALS['config'] = [];
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_resolver'] = [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$this->tmp = sys_get_temp_dir() . '/pfb_dns_proxy_gate_' . uniqid('', TRUE);
		mkdir($this->tmp, 0755, TRUE);	// the log folder: one open to another account is moved aside
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir'          => $this->tmp,
			'log'             => "{$this->tmp}/pfb.log",
			'errlog'          => "{$this->tmp}/pfb.err",
			'dnsbldir'        => $this->tmp,
			'dbdir'           => "{$this->tmp}/db",
			'unbound_py_conf' => "{$this->tmp}/pfb_unbound.ini",
			'unbound_py_wh'   => "{$this->tmp}/pfb_whitelist.txt",
			'unbound_py_sources' => "{$this->tmp}/pfb_sources.json",
			'unbound_py_module_src' => ["{$this->tmp}/absent_a.py", "{$this->tmp}/absent_b.py"],
			'unbound_py_module_applied' => "{$this->tmp}/pfb_py_module.applied",
		]);
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);
		$this->useMountState(TRUE);
		$this->seedPackageConfig(FALSE);
		DnsProxyCertificateFixtures::seedResolver($this->tmp);
	}

	protected function tearDown(): void
	{
		if ($this->hadPfb) {
			$GLOBALS['pfb'] = $this->originalPfb;
		} else {
			unset($GLOBALS['pfb']);
		}
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->originalConfig;
		} else {
			unset($GLOBALS['config']);
		}
		if ($this->hadG) {
			$GLOBALS['g'] = $this->originalG;
		} else {
			unset($GLOBALS['g']);
		}
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_resolver'],
			$GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_try_lock_fail'], $GLOBALS['pfb_test_lock_held'],
			$GLOBALS['pfb_test_config_read_fails'], $GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result'],
			$GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_config_read_calls'], $GLOBALS['pfb_test_config_read_lock_held']);
		rmdir_recursive($this->tmp);
	}

	/** Answers the mount probe pfb_unbound_python() runs: "already mounted", or "nothing mounted". */
	private function useMountState(bool $mounted): void
	{
		$out = $mounted ? "printf '%s\\n' mounted" : 'exit 0';
		@mkdir("{$this->tmp}/bin", 0777, TRUE);	// not in the log folder: the doubles are no log
		file_put_contents("{$this->tmp}/bin/grep_double", "#!/bin/sh\n{$out}\n");
		chmod("{$this->tmp}/bin/grep_double", 0755);
		$GLOBALS['pfb']['grep'] = "{$this->tmp}/bin/grep_double";
	}

	private function seedPackageConfig(bool $proxy): void
	{
		PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0', [
			'pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0', 'enable_cb' => 'on',
		]);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
			'suppression' => '', 'database_cc' => '', 'asn_token' => '', 'maxmind_account' => '',
			'maxmind_key' => '', 'maxmind_locale' => 'en', 'asn_reporting' => 'disabled',
		]);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		PfbConfig::writeSectionSystem(self::DNSBL, [
			'pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443',
			'top1m_enable' => '', 'pfb_py_reply' => '', 'pfb_regex' => '', 'pfb_regex_list' => '',
			'pfb_cname' => '', 'tld_allow' => '', 'tld_wildcard' => '',
			'pfb_gp' => '', 'pfb_gp_bypass_list' => '', 'whitelist' => '', 'pfb_py_nolog' => '', 'pfb_noaaaa' => '', 'pfb_noaaaa_list' => '',
			'pfb_dnsbl' => '', 'pfb_dnsvip_auto' => '', 'dnsbl_interface' => 'lo0',
		]);
		PfbConfig::writeSectionSystem(self::PFB_DNS, ['pfb_dns' => $proxy ? 'on' : '']);
		$GLOBALS['pfb']['dnsbl_tld_wildcard'] = '';
		$GLOBALS['pfb']['dnsbl_control'] = PfbToggle::Off;
		$GLOBALS['pfb']['dnsbl_control_legacy'] = PfbToggle::Off;
	}

	private function setProxy(bool $on): void
	{
		PfbConfig::writeSystem('dns/pfb_dns', $on ? PfbToggle::On : PfbToggle::Off);
	}

	/** The user's Resolver before the proxy touched it: DoT on, two LAN interfaces, own options. */
	private static function originalResolver(): array
	{
		return [
			'enable'           => '',
			'dnssec'           => '',
			'sslcertref'       => 'cert123',
			'tlsport'          => '853',
			'port'             => '53',
			'active_interface' => 'lan,opt1',
			'enablessl'        => '',
			'custom_options'   => base64_encode("do-ip6: no\nprefetch: yes"),
		];
	}

	/** The same Resolver as the proxy leaves it: still on port 53, on loopback, our block appended. */
	private static function movedResolver(): array
	{
		$moved = self::originalResolver();
		$moved['active_interface'] = 'lo0';
		unset($moved['enablessl']);
		$moved['custom_options'] = base64_encode("do-ip6: no\nprefetch: yes\n" . self::BLOCK);
		return $moved;
	}

	private static function snapshotOfOriginal(): string
	{
		$original = self::originalResolver();
		$keys = [];
		foreach (['active_interface', 'enablessl', 'custom_options'] as $key) {
			$keys[$key] = ['present' => TRUE, 'value' => $original[$key]];
		}
		return base64_encode((string) json_encode($keys));
	}

	/** Seed config.xml exactly as a proxy-On apply leaves it: moved Resolver, marker, no python keys. */
	private function seedMovedResolver(): void
	{
		$GLOBALS['config']['unbound'] = self::movedResolver();
		config_set_path(self::SAVED, self::snapshotOfOriginal());
	}

	/** The marker as stored (raw leaf: the on-disk location is part of the contract), '' when absent. */
	private function savedRaw(): string
	{
		return (string) config_get_path(self::SAVED, '');
	}

	private static function sorted(array $unbound): array
	{
		ksort($unbound);
		return $unbound;
	}

	/** @param array<string,string> $extra keys the restored Resolver legitimately gains on top of the original */
	private function assertResolverRestored(string $why, array $extra = []): void
	{
		$this->assertSame(self::sorted(self::originalResolver() + $extra), self::sorted(config_get_path('unbound')), $why);
		$this->assertSame('', $this->savedRaw(), "{$why}: marker cleared");
	}

	private function pythonModuleKeysSet(): bool
	{
		return config_path_enabled('unbound', 'python')
			&& config_get_path('unbound/python_script') === 'pfb_unbound'
			&& config_get_path('unbound/python_order') === 'pre_validator';
	}

	private function configureCalls(): array
	{
		return $GLOBALS['pfb_test_unbound_configure_calls'] ?? [];
	}

	/** The `unbound` section as config.xml held it when services_unbound_configure() ran (exactly once). */
	private function resolverWhenConfigured(): array
	{
		$seen = $GLOBALS['pfb_test_unbound_configure_resolver'] ?? [];
		$this->assertCount(1, $seen, 'unbound.conf regenerated exactly once');
		return $seen[0];
	}

	private function pfbLog(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	// -----------------------------------------------------------------------
	// G1 -- proxy off: exactly today's behaviour
	// -----------------------------------------------------------------------

	public function testProxyOffPutsTheModuleIntoUnboundAndLeavesTheResolverAlone(): void
	{
		// Given the proxy off and a Resolver without the module.
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFalse($this->pythonModuleKeysSet(), 'before: no module keys');

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then the module keys are set, the Resolver is untouched and nothing regenerated unbound.conf.
		$this->assertTrue($this->pythonModuleKeysSet());
		$unbound = config_get_path('unbound');
		unset($unbound['python'], $unbound['python_order'], $unbound['python_script']);
		$this->assertSame(self::sorted(self::originalResolver()), self::sorted($unbound));
		$this->assertSame('', $this->savedRaw());
		$this->assertSame([], $this->configureCalls());
	}

	// -----------------------------------------------------------------------
	// G2 -- proxy on: module out of Unbound, Resolver moved
	// -----------------------------------------------------------------------

	public function testProxyOnKeepsTheModuleOutOfUnboundMovesTheResolverAndRegeneratesOnce(): void
	{
		// Given the proxy on and a Resolver that still loads the module.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver() + [
			'python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound',
		];
		$this->assertTrue($this->pythonModuleKeysSet(), 'before: the module is in Unbound');
		$this->assertNotSame('lo0', config_get_path('unbound/active_interface'), 'before: the Resolver is not moved');

		// When DNSBL is applied.
		$changed = pfb_unbound_python('enabled');

		// Then a restart is signalled, the module keys are gone and the Resolver is moved ...
		$this->assertTrue($changed);
		$this->assertFalse($this->pythonModuleKeysSet(), 'Unbound does not load the module the proxy hosts');
		$this->assertSame('pfb_upstream_observer', config_get_path('unbound/python_script'), 'it runs the inert observer instead');
		$this->assertSame('53', config_get_path('unbound/port'), 'the listen port stays: the firewall resolves through it');
		$this->assertSame('lo0', config_get_path('unbound/active_interface'));
		$this->assertNotSame('', $this->savedRaw());

		// ... unbound.conf is regenerated from config.xml exactly once, without restarting DHCP ...
		$this->assertSame([FALSE], $this->configureCalls());
		$this->assertSame('lo0', $this->resolverWhenConfigured()['active_interface'], 'unbound.conf is rendered from the moved Resolver');
		$this->assertSame('pfb_upstream_observer', $this->resolverWhenConfigured()['python_script'], 'with the module keys already out');

		// ... and the module's own inputs are still produced, because the proxy loads the module from them.
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_conf']);
		$this->assertFileExists($GLOBALS['pfb']['unbound_py_wh']);
	}

	public function testProxyOnTakesUnboundsPythonSlotForTheObserverAsTheModuleDoes(): void
	{
		// Given the proxy on and a Resolver running the admin's own python module.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver() + [
			'python' => '', 'python_order' => 'pre_validator', 'python_script' => 'mymodule',
		];

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then Unbound's one python slot goes to the observer, exactly as it goes to pfb_unbound.py with the toggle
		// off: pfSense's Unbound start hook (the boot-time DNS) is looked up from that one script name.
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
	}

	public function testProxyOnAppliedAgainRegeneratesNothingAndSignalsNoRestart(): void
	{
		// Given the proxy on and one pass already applied.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertTrue(pfb_unbound_python('enabled'), 'first pass moves the Resolver and writes the ini');
		$this->assertCount(1, $this->configureCalls());

		// When the next pass finds everything already in place.
		$changed = pfb_unbound_python('enabled');

		// Then it is a steady state: no restart signal and no further regeneration.
		$this->assertFalse($changed);
		$this->assertCount(1, $this->configureCalls());
	}

	public function testMountsHappenOnlyWhenAPythonScriptGoesIntoUnbound(): void
	{
		// Given nothing mounted; the proxy off first, to prove this harness reaches the mount code.
		$this->useMountState(FALSE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		pfb_unbound_python('enabled');
		$this->assertStringContainsString('Mounting: /usr/local/bin', $this->pfbLog(), 'before: proxy off mounts');

		// When the proxy is on but its move is refused (Listen Port 5353) and DNSBL is off: no snapshot, no module, so no
		// python script at all
		@unlink($GLOBALS['pfb']['log']);
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = ['port' => '5353'] + self::originalResolver();
		pfb_unbound_python('disabled');

		// Then Unbound is not given python's mounts ...
		$this->assertStringNotContainsString('Mounting:', $this->pfbLog());

		// ... but with DNSBL on the same refused move leaves the module in Unbound, which needs them
		@unlink($GLOBALS['pfb']['log']);
		pfb_unbound_python('enabled');
		$this->assertStringContainsString('Mounting: /usr/local/bin', $this->pfbLog(), 'the DNSBL module goes into Unbound');
	}

	public function testProxyOnDoesNotFlagThePythonMountsForUnmounting(): void
	{
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();

		pfb_unbound_python('enabled');

		$this->assertArrayNotHasKey('dnsbl_python_unmount', $GLOBALS['pfb'], 'only a DNSBL-disabled pass unmounts');
	}

	// -----------------------------------------------------------------------
	// G3 -- every way out restores the Resolver and gives the module back
	// -----------------------------------------------------------------------

	public function testDnsblDisabledWhilePfbDnsIsOnKeepsTheResolverMovedAndTheInertObserverInUnbound(): void
	{
		// Given pfB-DNS on and a moved Resolver whose Unbound runs the observer, and DNSBL gets disabled.
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$snapshot = $this->savedRaw();

		// When the disabled pass runs.
		$changed = pfb_unbound_python('disabled');

		// Then pfB-DNS keeps serving: nothing is restored or regenerated, the observer stays in Unbound
		// (it is what lets pfSense's Unbound start hook bring pfB-DNS up at boot) and its mounts are not unmounted.
		$this->assertFalse($changed);
		$this->assertSame('lo0', config_get_path('unbound/active_interface'));
		$this->assertSame($snapshot, $this->savedRaw());
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$this->assertSame([], $this->configureCalls());
		$this->assertArrayNotHasKey('dnsbl_python_unmount', $GLOBALS['pfb'], 'the observer still needs the python mounts');
	}

	public function testPfbDnsOnWithDnsblOffMovesTheResolverAndGivesUnboundTheInertObserver(): void
	{
		// Given nothing mounted, pfB-DNS on and an untouched Resolver, and DNSBL off.
		$this->useMountState(FALSE);
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();

		// When the disabled pass runs (DNSBL is off: the pass that used to only tear DNSBL down).
		$changed = pfb_unbound_python('disabled');

		// Then the Resolver is moved, Unbound gets the observer and its mounts, and no DNSBL input is produced.
		$this->assertTrue($changed);
		$this->assertSame('lo0', config_get_path('unbound/active_interface'));
		$this->assertNotSame('', $this->savedRaw());
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$this->assertSame([FALSE], $this->configureCalls());
		$this->assertSame('pfb_upstream_observer', $this->resolverWhenConfigured()['python_script']);
		$this->assertStringContainsString('Mounting: /usr/local/bin', $this->pfbLog());
		$this->assertStringContainsString('Mounting: /usr/local/lib', $this->pfbLog());
		$this->assertArrayNotHasKey('dnsbl_python_unmount', $GLOBALS['pfb']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['unbound_py_conf'], 'DNSBL off: the module ini is not produced');
	}

	public function testPfbDnsOnWithDnsblOffAppliedAgainSignalsNothing(): void
	{
		// Given pfB-DNS on, DNSBL off and one pass already applied.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertTrue(pfb_unbound_python('disabled'));

		// When the next pass finds everything in place.
		$changed = pfb_unbound_python('disabled');

		// Then it is a steady state.
		$this->assertFalse($changed);
		$this->assertCount(1, $this->configureCalls());
	}

	public function testPfbDnsOnWithTheResolverDisabledPutsItBack(): void
	{
		// Given pfB-DNS on and a moved Resolver, and the admin disables the Resolver itself (nothing left to front).
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		config_del_path('unbound/enable');

		// When the pass runs with no mode (DNSBL on, Resolver disabled).
		$changed = pfb_unbound_python('');

		// Then the Resolver is back as the user had it (its own enable flag stays absent) and the snapshot is cleared.
		$expected = self::originalResolver();
		unset($expected['enable']);
		$this->assertTrue($changed);
		$this->assertSame(self::sorted($expected), self::sorted(config_get_path('unbound')));
		$this->assertSame('', $this->savedRaw());
		$this->assertSame([FALSE], $this->configureCalls());
	}

	public function testPfBlockerNgDisabledPutsTheResolverBackWhateverPfbDnsSays(): void
	{
		// Given a moved Resolver, the toggle on, and pfBlockerNG itself disabled.
		$this->setProxy(TRUE);
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::Off);
		$this->seedMovedResolver();
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'before: moved');

		// When the disabled pass runs.
		pfb_unbound_python('disabled');

		// Then the Resolver is back, the observer is not given to Unbound, unbound.conf was regenerated once.
		$this->assertResolverRestored('pfBlockerNG disabled');
		$this->assertFalse($this->pythonModuleKeysSet());
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertSame([FALSE], $this->configureCalls());
		$this->assertSame('lan,opt1', $this->resolverWhenConfigured()['active_interface'], 'unbound.conf is rendered from the restored Resolver');
		$this->assertTrue($GLOBALS['pfb']['dnsbl_python_unmount'], 'the disabled pass schedules the unmount');
	}

	public function testPfbDnsOffAndDnsblDisabledPutsTheResolverBackAndSchedulesTheUnmount(): void
	{
		// Given a moved Resolver and the admin turned pfB-DNS off while DNSBL is off.
		$this->seedMovedResolver();
		$this->setProxy(FALSE);

		// When the disabled pass runs.
		pfb_unbound_python('disabled');

		// Then the Resolver is back, no python keys remain, and the python mounts are scheduled for unmounting.
		$this->assertResolverRestored('toggle off, DNSBL off');
		$this->assertFalse($this->pythonModuleKeysSet());
		$this->assertSame([FALSE], $this->configureCalls());
		$this->assertTrue($GLOBALS['pfb']['dnsbl_python_unmount']);
	}

	public function testRestoringTheResolverAloneSignalsAnUnboundRestart(): void
	{
		// Given a disabled pass on an untouched Resolver: nothing to change, no restart signal.
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFalse(pfb_unbound_python('disabled'), 'before: a plain disabled pass signals nothing');

		// When the same pass has to hand a moved Resolver back.
		$this->seedMovedResolver();
		$changed = pfb_unbound_python('disabled');

		// Then the restore itself is the restart signal (no python keys or mounts were involved).
		$this->assertTrue($changed);
		$this->assertResolverRestored('restore signal');
	}

	public function testProxyTurnedOffRestoresTheResolverAndPutsTheModuleBack(): void
	{
		// Given a moved Resolver, then the admin unticks the toggle.
		$this->seedMovedResolver();
		$this->setProxy(FALSE);
		$this->assertFalse($this->pythonModuleKeysSet(), 'before: the module is out of Unbound');

		// When DNSBL is applied.
		$changed = pfb_unbound_python('enabled');

		// Then the Resolver is back, the module keys are set again and unbound.conf was regenerated once.
		$this->assertTrue($changed);
		$this->assertResolverRestored('toggle off', ['python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound']);
		$this->assertTrue($this->pythonModuleKeysSet());
		$this->assertSame([FALSE], $this->configureCalls());
		$this->assertSame('lan,opt1', $this->resolverWhenConfigured()['active_interface'], 'unbound.conf is rendered from the restored Resolver');
		$this->assertSame('pfb_unbound', $this->resolverWhenConfigured()['python_script'], 'with the module keys back');
	}

	public function testAnAbandonedRestoreKeepsTheModuleOutOfUnboundWhileTheProxyStillHostsIt(): void
	{
		// Given the admin unticked the toggle, but the proxy outlived its stop so the restore is abandoned
		$this->seedMovedResolver();
		$this->setProxy(FALSE);
		$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => TRUE];
		$this->assertFalse($this->pythonModuleKeysSet(), 'before: the module is out of Unbound');

		// When DNSBL is applied
		pfb_unbound_python('enabled');

		// Then the Resolver is still moved and Unbound is not given the module the proxy still hosts
		$this->assertSame('lo0', config_get_path('unbound/active_interface'));
		$this->assertNotSame('', $this->savedRaw(), 'the snapshot is kept for the retry');
		$this->assertFalse($this->pythonModuleKeysSet(), 'no module keys in Unbound while the proxy hosts the module');
		$this->assertSame([], $this->configureCalls());
		$this->assertStringNotContainsString('Mounting:', $this->pfbLog());
	}

	// -----------------------------------------------------------------------
	// G4 -- pfb_unbound_dnsbl() patches unbound.conf by the snapshot, not by the mode alone
	// -----------------------------------------------------------------------

	private function writeUnboundConf(string $conf): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", $conf);
		@unlink("{$this->tmp}/db/resolver/unbound.tmp");
	}

	private function patchedConf(): string
	{
		return (string) @file_get_contents("{$this->tmp}/db/resolver/unbound.tmp");
	}

	private const CONF_WITH_MODULE = "server:\n\tinterface: 127.0.0.1\n\tmodule-config: \"python validator iterator\"\n\npython:\npython-script: pfb_unbound.py\n";
	private const CONF_WITHOUT_MODULE = "server:\n\tinterface: 127.0.0.1\n\tmodule-config: \"validator iterator\"\n";

	/** The patch waits in the package's own folder, not beside the live file. */
	public function testTheConfPatchWaitsInThePackagesFolder(): void
	{
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		file_put_contents("{$this->tmp}/target", 'UNTOUCHED');
		symlink("{$this->tmp}/target", "{$this->tmp}/unbound.tmp");

		$this->assertTrue(pfb_unbound_dnsbl('enabled'));

		$this->assertSame('UNTOUCHED', file_get_contents("{$this->tmp}/target"));
		$this->assertStringContainsString('python-script: pfb_unbound.py', $this->patchedConf());
		$this->assertSame(0700, fileperms("{$this->tmp}/db/resolver") & 07777);
		$this->assertSame(posix_geteuid(), fileowner("{$this->tmp}/db/resolver/unbound.tmp"));
	}

	/** The package's folder cannot be made, as on a full disk: the pass has no patch, and the log says so. */
	public function testAPatchThatCannotBeSavedIsLogged(): void
	{
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		mkdir("{$this->tmp}/db", 0700, TRUE);
		file_put_contents("{$this->tmp}/db/resolver", 'OTHER');

		$this->assertFalse(@pfb_unbound_dnsbl('enabled'));

		$this->assertStringContainsString('The DNS Resolver configuration could not be saved; the next Update tries again', $this->pfbLog());
		$this->assertSame(self::CONF_WITHOUT_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
	}

	/** @return array<string, array{callable(string, string): bool}> how unbound.conf is made in a folder that has a file "other" */
	public static function unusableConfs(): array
	{
		return [
			'a FIFO'        => [static fn (string $other, string $conf): bool => posix_mkfifo($conf, 0600)],
			'a link'        => [static fn (string $other, string $conf): bool => symlink($other, $conf)],
			'a second name' => [static fn (string $other, string $conf): bool => link($other, $conf)],
		];
	}

	/**
	 * Only the regular file pfSense wrote is read and patched.
	 *
	 * @param callable(string, string): bool $make
	 */
	#[DataProvider('unusableConfs')]
	public function testOnlyAFileOfPfSensesIsPatched(callable $make): void
	{
		file_put_contents("{$this->tmp}/other", self::CONF_WITHOUT_MODULE);
		$make("{$this->tmp}/other", "{$this->tmp}/unbound.conf");

		$this->assertFalse(pfb_unbound_dnsbl('enabled'));

		$this->assertStringContainsString('Unbound.conf file missing', $this->pfbLog());
		$this->assertSame('', $this->patchedConf());
	}

	/** @return array<string, array{string}> */
	public static function noConfigurations(): array
	{
		return ['an empty file' => [''], 'the file that keeps the name' => ["include: /nonexistent/unbound.conf\n"]];
	}

	/** The pass asks pfSense for its files and patches the new one. */
	#[DataProvider('noConfigurations')]
	public function testAConfThatIsNoConfigurationIsWrittenAgainByPfSenseAndThenPatched(string $content): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->writeUnboundConf($content);
		$GLOBALS['pfb_test_unbound_configure_hook'] = fn () => file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITHOUT_MODULE);

		try {
			$this->assertTrue(pfb_unbound_dnsbl('enabled'));
		} finally {
			unset($GLOBALS['pfb_test_unbound_configure_hook']);
		}

		$this->assertCount(1, $this->configureCalls());
		$this->assertStringContainsString('interface: 127.0.0.1', $this->patchedConf());
		$this->assertStringContainsString('python-script: pfb_unbound.py', $this->patchedConf());
	}

	/** @return array<string, array{bool}> */
	public static function resolverStates(): array
	{
		return ['the Resolver is off' => [FALSE], 'pfSense wrote nothing' => [TRUE]];
	}

	/** A configuration of the Python lines alone would start Unbound without the Resolver's settings. */
	#[DataProvider('resolverStates')]
	public function testAnEmptyConfIsNotPatched(bool $enabled): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver();
		if (!$enabled) {
			unset($GLOBALS['config']['unbound']['enable']);
		}
		$this->writeUnboundConf('');

		$this->assertFalse(pfb_unbound_dnsbl('enabled'));

		$this->assertCount($enabled ? 1 : 0, $this->configureCalls());
		$this->assertSame('', $this->patchedConf());
		$this->assertSame('', file_get_contents("{$this->tmp}/unbound.conf"));
	}

	/** A patch from an earlier pass is not used when this pass finds nothing to change. */
	public function testAnOlderPatchIsDroppedWhenTheConfNeedsNoChange(): void
	{
		$this->writeUnboundConf(self::CONF_WITH_MODULE);
		mkdir("{$this->tmp}/db/resolver", 0700, TRUE);
		file_put_contents("{$this->tmp}/db/resolver/unbound.tmp", 'OLDER');

		$this->assertFalse(pfb_unbound_dnsbl('enabled'));

		$this->assertSame('', $this->patchedConf());
	}

	/** @return array<string,array{string,string,string}> the list before and after, and the scripts in the file */
	public static function confsWithAnAdminsScript(): array
	{
		$other = "python:\npython-script: other.py\n";
		return [
			'before the validator' => ['python validator iterator', 'python python validator iterator', $other],
			'after the validator'  => ['validator python iterator', 'python validator python iterator', $other],
			'the admin\'s script has no python either' => ['validator iterator', 'python python validator iterator', $other],
			'an Update added our script without a python' => ['python validator iterator', 'python python validator iterator', "{$other}\npython:\npython-script: pfb_unbound.py\n"],
		];
	}

	/** Unbound gives each python in the list the next script, so ours needs one beside that of an admin's own script (issue #6275). */
	#[DataProvider('confsWithAnAdminsScript')]
	public function testTheModuleGetsItsOwnPythonBesideAnAdminsScript(string $before, string $after, string $scripts): void
	{
		$this->writeUnboundConf("server:\nmodule-config: \"{$before}\"\n{$scripts}");

		$this->assertTrue(pfb_unbound_dnsbl('enabled'));

		$patched = $this->patchedConf();
		$this->assertSame("server:\nmodule-config: \"{$after}\"\npython:\npython-script: other.py\n\npython:\npython-script: pfb_unbound.py\n", $patched);

		// The next Update changes nothing, and DNSBL off leaves the admin's script with its python.
		$this->writeUnboundConf($patched);
		$this->assertFalse(pfb_unbound_dnsbl('enabled'));
		$this->assertTrue(pfb_unbound_dnsbl('disabled'));
		$this->assertSame("server:\nmodule-config: \"" . preg_replace('/python /', '', $after, 1) . "\"\npython:\npython-script: other.py\n\n", $this->patchedConf());
	}

	/** The one python in the list belongs to the admin's script, which comes first (issue #6275). */
	public function testDnsblOffLeavesTheOnlyPythonToAnAdminsScript(): void
	{
		$conf = "server:\nmodule-config: \"python validator iterator\"\npython:\npython-script: other.py\n";
		$this->writeUnboundConf("{$conf}\npython:\npython-script: pfb_unbound.py\n");

		$this->assertTrue(pfb_unbound_dnsbl('disabled'));

		$this->assertSame("{$conf}\n", $this->patchedConf());
	}

	/** @return array<string,array{string,bool}> the scripts in unbound.conf, and whether the Python folders stay */
	public static function scriptsAfterDnsblOff(): array
	{
		return ["an admin's script" => ["python:\npython-script: other.py\n", TRUE], 'no script' => ['', FALSE]];
	}

	/** Unbound does not start with a script and without the Python folders (issue #6275). */
	#[DataProvider('scriptsAfterDnsblOff')]
	public function testThePythonFoldersStayWhileUnboundLoadsAScript(string $scripts, bool $stay): void
	{
		$this->writeUnboundConf("server:\n{$scripts}");
		mkdir("{$this->tmp}/usr/local/lib", 0755, TRUE);

		pfb_unbound_python_unmount();

		$this->assertSame($stay, is_dir("{$this->tmp}/usr/local/lib"));
	}

	/** @return array<string,array{string}> */
	public static function confsThatLoadTheModule(): array
	{
		return [
			'a comment without a quoted value' => ["# module-config: use the default\n" . self::CONF_WITH_MODULE],
			'Python Module Order: Post Validator' => [str_replace('python validator iterator', 'validator python iterator', self::CONF_WITH_MODULE)],
		];
	}

	/** Each patch restarts Unbound (issue #6236), and Unbound needs a script for each python in the list. */
	#[DataProvider('confsThatLoadTheModule')]
	public function testAConfThatLoadsTheModuleAlreadyMakesNoPatch(string $conf): void
	{
		$this->writeUnboundConf($conf);

		$this->assertFalse(pfb_unbound_dnsbl('enabled'));

		$this->assertSame('', $this->patchedConf());
	}

	public function testUnboundConfSwapsTheModuleForTheObserverWhileASnapshotExists(): void
	{
		// Given a conf that loads the module and a snapshot (the proxy owns the module).
		$this->seedMovedResolver();
		$this->writeUnboundConf(self::CONF_WITH_MODULE);
		$this->assertStringContainsString('python-script: pfb_unbound.py', self::CONF_WITH_MODULE);

		// When the enabled pass patches it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the module is out and the inert observer is the one python script, forwarding or not.
		$this->assertTrue($changed);
		$patched = $this->patchedConf();
		$this->assertSame(1, substr_count($patched, 'python-script:'));
		$this->assertStringContainsString('python-script: pfb_upstream_observer.py', $patched);
		$this->assertStringNotContainsString('pfb_unbound.py', $patched);
		$this->assertStringContainsString('interface: 127.0.0.1', $patched, 'unrelated lines survive');
	}

	public function testUnboundConfGainsTheModuleWithoutASnapshot(): void
	{
		// Given a conf without the module and no snapshot (proxy off).
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		$this->assertStringNotContainsString('python', self::CONF_WITHOUT_MODULE);

		// When the enabled pass patches it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the module and its script block are added.
		$this->assertTrue($changed);
		$patched = $this->patchedConf();
		$this->assertStringContainsString('module-config: "python validator iterator"', $patched);
		$this->assertStringContainsString("python:\npython-script: pfb_unbound.py", $patched);
	}

	public function testToggleOnWithALostMarkerOnAMovedResolverGivesUnboundTheObserverNotTheModule(): void
	{
		// Given pfB-DNS on and DNSBL on, a Resolver that still carries our block, the marker lost, and the module loaded:
		// pfb_dns_proxy_resolver() refuses (it will not snapshot moved values as the previous ones), the block marks it as ours.
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::movedResolver() + [
			'python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound',
		];
		$this->assertSame('', $this->savedRaw(), 'before: no snapshot');
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		// When both seams run.
		pfb_unbound_python('enabled');
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the refusal stored no snapshot, and Unbound runs the inert observer: the matcher is not loaded beside our block
		$this->assertSame('', $this->savedRaw(), 'the refusal stored no snapshot');
		$this->assertSame('pfb_upstream_observer', config_get_path('unbound/python_script'), 'config.xml runs the observer');
		$this->assertTrue($changed, 'unbound.conf is patched from the module to the observer');
		$this->assertStringContainsString('pfb_upstream_observer', $this->patchedConf(), 'unbound.conf observer');
		$this->assertStringNotContainsString('pfb_unbound.py', $this->patchedConf(), 'unbound.conf no matcher');
	}

	/** @return array<string,array{string}> a stored marker that is no snapshot */
	public static function unconfirmedMarkers(): array
	{
		return [
			'the single character 0'           => ['0'],
			'the text of an interrupted write' => ['!!!truncated-snapshot!!!'],
			'base64 of text that is not JSON'  => [base64_encode('not json')],
		];
	}

	#[DataProvider('unconfirmedMarkers')]
	public function testToggleOnWithAMarkerThatIsNoSnapshotAndNoBlockStillGivesUnboundTheDnsblModule(string $marker): void
	{
		// Given pfB-DNS on and DNSBL on, an ordinary Resolver (no block of ours) and a stored marker that is no snapshot: a
		// corrupted value is no evidence that the proxy owns the Resolver, so the DNSBL that runs in Unbound must keep running
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::originalResolver();
		config_set_path(self::SAVED, $marker);
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);

		// When both seams run
		pfb_unbound_python('enabled');
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the move was refused, the marker is kept, and Unbound is given the module, not the observer
		$this->assertSame($marker, $this->savedRaw(), 'the marker is kept verbatim');
		$this->assertSame('lan,opt1', config_get_path('unbound/active_interface'), 'the Resolver was not moved');
		$this->assertSame('pfb_unbound', config_get_path('unbound/python_script'), 'config.xml runs the DNSBL module');
		$this->assertTrue($changed, 'unbound.conf is patched to load the module');
		$this->assertStringContainsString('pfb_unbound.py', $this->patchedConf());
		$this->assertStringNotContainsString('pfb_upstream_observer', $this->patchedConf());
		$this->assertFalse(pfb_dns_proxy_hosts_module(), 'the proxy hosts no module for a Resolver it was never shown to own');
	}

	public function testDisabledPassStillRemovesTheModuleWithoutASnapshot(): void
	{
		// Today's behaviour: mode 'disabled' strips the module whether or not a snapshot exists.
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		$changed = pfb_unbound_dnsbl('disabled');

		$this->assertTrue($changed);
		$this->assertStringNotContainsString('python', $this->patchedConf());
	}

	public function testDnsblVipStaysInUnboundForAnEnabledPassEvenWithASnapshot(): void
	{
		// Given a conf listening on the DNSBL VIP, and a snapshot.
		config_set_path('virtualip/vip', [['uniqid' => 'abc', 'subnet' => '10.10.10.1']]);
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip4', '_vipabc');
		$this->seedMovedResolver();
		$conf = "server:\n\tinterface: 127.0.0.1\n\tinterface: 10.10.10.1\n\tmodule-config: \"validator iterator\"\n";

		// Before-state: a DISABLED pass removes that VIP line.
		$this->writeUnboundConf($conf);
		$this->assertTrue(pfb_unbound_dnsbl('disabled'));
		$this->assertStringNotContainsString('10.10.10.1', $this->patchedConf(), 'before: disabled removes the VIP');

		// When an ENABLED pass patches the same conf.
		$this->writeUnboundConf($conf . "python:\npython-script: pfb_unbound.py\n");
		pfb_unbound_dnsbl('enabled');

		// Then the VIP line stays: only the module decision follows the snapshot.
		$this->assertStringContainsString('interface: 10.10.10.1', $this->patchedConf());
	}

	/** Issue #6272: with Python Module Order at Post Validator, python is not the first module. Unbound does not start with a python that has no script. */
	#[TestWith(['pfb_unbound'])]
	#[TestWith(['pfb_upstream_observer'])]
	public function testOurScriptTakesItsPythonAlongWhereverItIsInTheList(string $script): void
	{
		$plain = "server:\nmodule-config: \"respip validator iterator\"\n";
		$this->writeUnboundConf(str_replace('validator ', 'validator python ', $plain) . "python:\npython-script: {$script}.py\n");

		$this->assertTrue(pfb_unbound_dnsbl('disabled'));

		$this->assertSame($plain, $this->patchedConf());
	}

	public function testModuleFilesAreStagedWhileTheModuleOrAnyPythonScriptIsInUnbound(): void
	{
		// The proxy imports the staged module, and Unbound's boot hook (pfb_upstream_observer_include.inc) must stay
		// staged while the observer is in Unbound.
		$GLOBALS['pfb']['script'] = "{$this->tmp}/stage.sh";
		file_put_contents($GLOBALS['pfb']['script'], "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("{$this->tmp}/stage.log") . "\n");
		chmod($GLOBALS['pfb']['script'], 0755);
		$asked = function (string $mode): string {
			@unlink("{$this->tmp}/stage.log");
			pfb_unbound_dnsbl($mode);
			return trim((string) @file_get_contents("{$this->tmp}/stage.log"));
		};
		$plain = "server:\nmodule-config: \"validator iterator\"\n";

		$this->writeUnboundConf($plain);
		$this->assertSame('dnsbl_cache stage', $asked('enabled'));
		$this->assertSame('dnsbl_cache teardown', $asked('disabled'), 'nothing names a script');

		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);
		$this->assertSame('dnsbl_cache stage', $asked('disabled'), 'the conf in use names one');

		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		$this->writeUnboundConf($plain);
		$this->assertSame('dnsbl_cache stage', $asked('disabled'), 'pfB-DNS owns the Resolver');
	}

	/** config.xml names the observer, so its file stays when unbound.conf could not be saved with it: pfSense starts Unbound with what config.xml names. */
	public function testTheObserverStaysWhenTheConfThatNamesItCannotBeSaved(): void
	{
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'script' => "{$this->tmp}/stage.sh", 'dnsbl_file' => "{$this->tmp}/pfb_dnsbl", 'dnsbl_unlock' => "{$this->tmp}/dnsbl_unlock",
			'dnsbl_cache' => "{$this->tmp}/pfb_py_cache.sqlite", 'dnsbl_python_unmount' => FALSE, 'reuse_dnsbl' => '', 'save' => TRUE,
			'install' => FALSE, 'dnsbl' => PfbToggle::Off, 'errlog' => "{$this->tmp}/error.log",
		]);
		file_put_contents($GLOBALS['pfb']['script'], "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("{$this->tmp}/stage.log") . "\n");
		chmod($GLOBALS['pfb']['script'], 0755);
		$plain = "server:\nmodule-config: \"validator iterator\"\n";
		$this->writeUnboundConf($plain);
		mkdir("{$GLOBALS['pfb']['dbdir']}/resolver/unbound.bk/in", 0700, TRUE);	// no file can be renamed over it; root too

		$changed = pfb_unbound_dnsbl('disabled');
		$this->assertTrue($changed, 'the pass wants the observer in unbound.conf');
		$GLOBALS['pfb']['dnsbl'] = PfbToggle::Off;
		pfb_update_unbound('disabled', $changed, FALSE);

		$this->assertSame($plain, file_get_contents("{$GLOBALS['pfb']['dnsbldir']}/unbound.conf"), 'it could not be saved');
		$this->assertSame(PFB_DNS_PROXY_OBSERVER, config_get_path('unbound/python_script'));
		$this->assertSame("dnsbl_cache stage\n", file_get_contents("{$this->tmp}/stage.log"), 'staged, and not removed again');
	}

	/** With pfB-DNS on, both unbound.conf and config.xml name the observer. That is no conf that could not be saved: DNSBL goes off as usual. */
	public function testDnsblGoesOffWhileTheResolverRunsTheObserver(): void
	{
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);
		pfb_global();
		$GLOBALS['pfb'] = array_merge($GLOBALS['pfb'], [
			'script' => '/bin/true', 'dnsbl_file' => "{$this->tmp}/pfb_dnsbl", 'dnsbl_unlock' => "{$this->tmp}/dnsbl_unlock",
			'dnsbl_cache' => "{$this->tmp}/pfb_py_cache.sqlite", 'dnsbl_python_unmount' => TRUE, 'reuse_dnsbl' => '', 'save' => TRUE,
			'install' => FALSE, 'dnsbl' => PfbToggle::Off,
		]);
		// Up, except while the pass restarts it
		$GLOBALS['pfb_test_process_running']['unbound'] = static fn (): bool
			=> !in_array('pfb_stop_start_unbound', array_column(debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS), 'function'), TRUE);

		try {
			pfb_update_unbound('disabled', TRUE, FALSE);
		} finally {
			unset($GLOBALS['pfb_test_process_running']['unbound']);
		}

		$log = (string) file_get_contents($GLOBALS['pfb']['log']);
		$this->assertStringContainsString('Starting Unbound Resolver', $log, 'the Resolver is restarted');
		$this->assertStringContainsString('DNSBL is disabled', $log);
		$this->assertStringNotContainsString('not switched off yet', $log . @file_get_contents($GLOBALS['pfb']['errlog']));
		$this->assertArrayNotHasKey('dnsbl_python_unmount', $GLOBALS['pfb'], 'an unmount that was asked for is done');
	}

	/** With pfB-DNS on, a patch that cannot be written asks for no restart: that would stop a running Resolver at every Update. */
	public function testAPatchForTheObserverThatCannotBeWrittenIsNoChange(): void
	{
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		$this->writeUnboundConf("server:\nmodule-config: \"python validator iterator\"\npython:\npython-script: pfb_unbound.py\n");
		@mkdir($GLOBALS['pfb']['dbdir'], 0755, TRUE);
		touch("{$GLOBALS['pfb']['dbdir']}/resolver");	// no folder can be made there

		$this->assertFalse(pfb_unbound_dnsbl('disabled'));
		$this->assertFalse(pfb_unbound_dnsbl('enabled'));
	}

	/** @return array<string,array{string,bool,bool}> */
	public static function unwritablePatchRows(): array
	{
		return [
			'DNSBL off, the conf names the module' => ['disabled', TRUE, TRUE],
			'DNSBL off, only another line to remove' => ['disabled', FALSE, FALSE],
			'DNSBL on with the Resolver off, the conf names the module' => ['', TRUE, FALSE],
		];
	}

	/** A patch that cannot be written is a change only while DNSBL is off and the conf still names our script. Else every Update would restart the Resolver. */
	#[DataProvider('unwritablePatchRows')]
	public function testAPatchThatCannotBeWrittenIsAChangeOnlyToSwitchDnsblOff(string $mode, bool $named, bool $change): void
	{
		$this->writeUnboundConf("server:\ninclude: /var/unbound/pfb_dnsbl.*conf\n"
			. ($named ? "module-config: \"python validator iterator\"\npython:\npython-script: pfb_unbound.py\n" : "module-config: \"validator iterator\"\n"));
		@mkdir($GLOBALS['pfb']['dbdir'], 0755, TRUE);
		touch("{$GLOBALS['pfb']['dbdir']}/resolver");	// no folder can be made there

		$this->assertSame($change, pfb_unbound_dnsbl($mode));
		$this->assertStringContainsString('could not be saved', (string) file_get_contents($GLOBALS['pfb']['errlog']), 'there was a patch to write');
	}

	// -----------------------------------------------------------------------
	// F1 -- forwarding mode: Unbound runs the upstream-block observer, never pfb_unbound.py
	// -----------------------------------------------------------------------

	private const CONF_WITH_OBSERVER = "server:\n\tinterface: 127.0.0.1\n\tmodule-config: \"python validator iterator\"\n\npython:\npython-script: pfb_upstream_observer.py\n";
	private const OBSERVER_KEYS = ['python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_upstream_observer'];
	private const MODULE_KEYS = ['python' => '', 'python_order' => 'pre_validator', 'python_script' => 'pfb_unbound'];

	/** The python keys Unbound's config.xml carries, as [enabled, order, script]. */
	private function pythonKeys(): array
	{
		return [config_path_enabled('unbound', 'python'), config_get_path('unbound/python_order', ''), config_get_path('unbound/python_script', '')];
	}

	private function setForwarding(bool $on): void
	{
		if ($on) {
			config_set_path('unbound/forwarding', '');
		} else {
			config_del_path('unbound/forwarding');
		}
	}

	public function testProxyOnWithForwardingGivesUnboundTheObserverInPlaceOfTheModule(): void
	{
		// Given the proxy on, the Resolver forwarding, and Unbound still loading the module.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver() + self::MODULE_KEYS;
		$this->setForwarding(TRUE);
		$this->assertTrue($this->pythonModuleKeysSet(), 'before: the module is in Unbound');

		// When DNSBL is applied.
		$changed = pfb_unbound_python('enabled');

		// Then Unbound's python keys name the observer (the proxy hosts the module) and unbound.conf is rendered from them.
		$this->assertTrue($changed);
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$this->assertFalse($this->pythonModuleKeysSet(), 'pfb_unbound is not the python script');
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'the Resolver is moved');
		$this->assertSame('pfb_upstream_observer', $this->resolverWhenConfigured()['python_script'], 'unbound.conf is rendered with the observer');
	}

	public function testProxyOnWithoutForwardingStillGivesUnboundTheInertObserver(): void
	{
		// Given pfB-DNS on, a moved Resolver that is recursing (not forwarding), and no python keys yet.
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		$this->setForwarding(FALSE);
		$this->assertFalse(config_path_enabled('unbound', 'python'));

		// When DNSBL is applied.
		$changed = pfb_unbound_python('enabled');

		// Then Unbound is given the observer anyway: it stays inert without a report socket, and it is what
		// lets pfSense's Unbound start hook bring pfB-DNS up at boot, forwarding or not.
		$this->assertTrue($changed);
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'the Resolver stays moved');
	}

	public function testTurningTheProxyOffReplacesTheObserverKeysWithTheModule(): void
	{
		// Given a moved Resolver running the observer, then the admin unticks the toggle.
		$this->seedMovedResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$this->setForwarding(TRUE);
		$this->setProxy(FALSE);

		// When DNSBL is applied.
		$this->assertTrue(pfb_unbound_python('enabled'));

		// Then the Resolver is back and Unbound loads pfb_unbound.py again.
		$this->assertResolverRestored('toggle off', self::MODULE_KEYS + ['forwarding' => '']);
		$this->assertTrue($this->pythonModuleKeysSet());
	}

	public function testPfbDnsOffAndDnsblDisabledTakesTheObserverKeysOut(): void
	{
		// Given the observer keys and a moved Resolver, the toggle off and DNSBL disabled.
		$this->setProxy(FALSE);
		$this->seedMovedResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$this->setForwarding(TRUE);

		// When the disabled pass runs.
		pfb_unbound_python('disabled');

		// Then the Resolver is restored and neither the module nor the observer remains in Unbound.
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertSame('', config_get_path('unbound/python_script'));
		$this->assertSame('', $this->savedRaw());
	}

	public function testAnAbandonedRestoreKeepsTheObserverWhileTheProxyStillHostsTheModule(): void
	{
		// Given the admin unticked the toggle, but the proxy outlived its stop so the restore is abandoned.
		$this->seedMovedResolver();
		$this->setProxy(FALSE);
		$this->setForwarding(TRUE);
		$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => TRUE];

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then the Resolver is still moved and Unbound runs the observer, not the module the proxy hosts.
		$this->assertNotSame('', $this->savedRaw(), 'the snapshot is kept for the retry');
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
	}

	public function testAMoveTheResolverRefusedKeepsTheExistingDnsblModuleInUnboundNotTheObserver(): void
	{
		// Given pfB-DNS on and DNSBL on with the Resolver forwarding, a Resolver whose Listen Port the proxy cannot work with
		// (the move is refused), still loading the DNSBL module.
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = ['port' => '5353'] + self::originalResolver() + self::MODULE_KEYS;
		$this->setForwarding(TRUE);

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then nothing was moved, so nothing fronts the Resolver: the module the admin had stays in Unbound, never the observer.
		$this->assertSame('', $this->savedRaw());
		$this->assertSame([TRUE, 'pre_validator', 'pfb_unbound'], $this->pythonKeys());
	}

	// -----------------------------------------------------------------------
	// G6 -- a pfB-DNS takeover that does not happen leaves the DNSBL integration exactly as it was
	// -----------------------------------------------------------------------

	/** DNSBL on as the apply pass sees it (the auto-created VIP keeps pfb_global() from force-disabling it). */
	private function enableDnsbl(): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip_auto', PfbToggle::On);
	}

	/** @return array<string,array{string}> why pfB-DNS could not take the Resolver over, with the toggle on */
	public static function takeoverFailures(): array
	{
		return [
			'Listen Port 5353'                          => ['port5353'],
			'Listen Port 5354'                          => ['port5354'],
			'own loopback interface line in Custom Options' => ['interface'],
			'own port: line in Custom Options'          => ['port'],
			'Resolver value that cannot be stored'      => ['unstorable'],
			'config.xml locked by another save'         => ['lock'],
			'config.xml cannot be re-read'              => ['read'],
		];
	}

	/** Seed the Resolver the cause needs: still on its own interfaces and loading the module, unless the cause is a moved look. */
	private function seedTakeoverFailure(string $cause): void
	{
		$resolver = self::originalResolver() + self::MODULE_KEYS;
		switch ($cause) {
			case 'port5353':
				$resolver['port'] = '5353';
				break;
			case 'port5354':
				$resolver['port'] = '5354';
				break;
			case 'interface':
				$resolver['custom_options'] = base64_encode("do-ip6: no\ninterface: 127.0.0.1@5353");
				break;
			case 'port':
				$resolver['custom_options'] = base64_encode("server:\nport: 5300");
				break;
			case 'unstorable':
				$resolver['enablessl'] = ['not', 'a', 'scalar'];
				break;
			case 'lock':
				$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
				break;
			case 'read':
				$GLOBALS['pfb_test_config_read_fails'] = TRUE;
				break;
		}
		$GLOBALS['config']['unbound'] = $resolver;
		$this->setForwarding(TRUE);
	}

	/** @return list<string> */
	private function notices(): array
	{
		return array_column($GLOBALS['pfb_test_file_notices'] ?? [], 'notice');
	}

	#[DataProvider('takeoverFailures')]
	public function testATakeoverThatDoesNotHappenKeepsTheExistingDnsblModuleInBothSeams(string $cause): void
	{
		// Given pfB-DNS on and DNSBL on, Unbound loading the module, and a takeover that cannot happen
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$this->seedTakeoverFailure($cause);
		$before = config_get_path('unbound');
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		// When both seams run
		pfb_unbound_python('enabled');
		$changed = pfb_unbound_dnsbl('enabled');

		// Then nothing was moved or snapshotted, and the module stays: no observer, no double or missing module
		$this->assertSame('', $this->savedRaw(), 'no snapshot');
		$this->assertSame($before['active_interface'], config_get_path('unbound/active_interface'), 'the Resolver was not touched');
		$this->assertSame([TRUE, 'pre_validator', 'pfb_unbound'], $this->pythonKeys(), 'config.xml keeps the module');
		$this->assertSame([], $this->configureCalls(), 'nothing changed the Resolver, so nothing regenerated unbound.conf');
		$this->assertFalse($changed, 'unbound.conf already loads the module: nothing to patch');
		$this->assertStringNotContainsString('pfb_upstream_observer', $this->patchedConf());

		// ... and the operator is told that pfB-DNS is not active and that DNSBL remains where it was
		$notices = $this->notices();
		$this->assertCount(1, $notices, 'one notice');
		$this->assertStringContainsString('pfB-DNS is not active', $notices[0]);
		$this->assertStringContainsString('DNSBL keeps running in the DNS Resolver as before', $notices[0]);
		$this->assertStringNotContainsString('DNSBL blocks nothing', $notices[0]);
	}

	#[DataProvider('takeoverFailures')]
	public function testATakeoverThatDoesNotHappenLoadsTheDnsblModuleIntoAnUnboundThatLacksIt(string $cause): void
	{
		// Given the same failure, but Unbound does not load the module yet (a first apply with pfB-DNS on)
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$this->seedTakeoverFailure($cause);
		foreach (['python', 'python_order', 'python_script'] as $key) {
			config_del_path("unbound/{$key}");
		}
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		$this->assertFalse($this->pythonModuleKeysSet(), 'before: no module keys');

		// When both seams run
		pfb_unbound_python('enabled');
		$changed = pfb_unbound_dnsbl('enabled');

		// Then DNSBL is not left off: the module goes in, in config.xml and in unbound.conf, never the observer
		$this->assertTrue($this->pythonModuleKeysSet(), 'config.xml gains the module');
		$this->assertTrue($changed);
		$patched = $this->patchedConf();
		$this->assertStringContainsString('module-config: "python validator iterator"', $patched);
		$this->assertStringContainsString("python:\npython-script: pfb_unbound.py", $patched);
		$this->assertStringNotContainsString('pfb_upstream_observer', $patched);
		$this->assertSame('', $this->savedRaw());
	}

	/** @return array<string,array{string}> */
	public static function takeoverFailuresWithDnsblOff(): array
	{
		return ['Listen Port' => ['port5353'], 'config.xml locked' => ['lock']];
	}

	#[DataProvider('takeoverFailuresWithDnsblOff')]
	public function testATakeoverThatDoesNotHappenWithDnsblOffGivesUnboundNothingAndSaysSo(string $cause): void
	{
		// Given pfB-DNS on and DNSBL off, a failed takeover and a Resolver carrying no python keys
		$this->setProxy(TRUE);
		$this->seedTakeoverFailure($cause);
		foreach (['python', 'python_order', 'python_script'] as $key) {
			config_del_path("unbound/{$key}");
		}

		// When the disabled-DNSBL pass runs
		pfb_unbound_python('disabled');

		// Then nothing is injected, and the notice claims no DNSBL
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertSame('', $this->savedRaw());
		$notices = $this->notices();
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('pfB-DNS is not active', $notices[0]);
		$this->assertStringNotContainsString('DNSBL keeps running', $notices[0]);
	}

	#[DataProvider('takeoverFailures')]
	public function testATakeoverThatDoesNotHappenGivesTheDnsblModuleThePythonSlotAnAdminModuleHeld(string $cause): void
	{
		// Given pfB-DNS on, DNSBL on, a failed takeover, and a Resolver that has the python slot taken by the admin's own module
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$this->seedTakeoverFailure($cause);
		config_set_path('unbound/python_script', 'mymodule');

		// When DNSBL is applied
		pfb_unbound_python('enabled');

		// Then the one python slot goes to the DNSBL module, as it does with the toggle off
		$this->assertSame([TRUE, 'pre_validator', 'pfb_unbound'], $this->pythonKeys());
	}

	public function testAStableTakeoverWhoseReassertionCannotTakeTheLockKeepsTheObserverAndNoSecondModule(): void
	{
		// Given pfB-DNS on and DNSBL on, the Resolver already moved (a snapshot), and another save holding the config lock
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$this->seedMovedResolver();
		$this->setForwarding(TRUE);
		$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		$snapshot = $this->savedRaw();
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		// When both seams run
		pfb_unbound_python('enabled');
		pfb_unbound_dnsbl('enabled');

		// Then the proxy keeps the Resolver and the module: Unbound runs the observer, never the module as well
		$this->assertSame($snapshot, $this->savedRaw(), 'the snapshot is untouched');
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$patched = $this->patchedConf();
		$this->assertSame(1, substr_count($patched, 'python-script:'));
		$this->assertStringContainsString('python-script: pfb_upstream_observer.py', $patched);
		$this->assertStringNotContainsString('pfb_unbound.py', $patched);
		$notices = $this->notices();
		$this->assertCount(1, $notices);
		$this->assertStringContainsString('The DNS proxy keeps serving the DNS Resolver as it was moved', $notices[0]);
		$this->assertStringNotContainsString('DNSBL keeps running in the DNS Resolver', $notices[0], 'the proxy hosts the module');
	}

	public function testAnAcceptedTakeoverStillGivesUnboundTheObserverNotTheModuleAndRaisesNoNotice(): void
	{
		// Given pfB-DNS on and DNSBL on, and a Resolver the proxy can take over
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::originalResolver() + self::MODULE_KEYS;
		$this->setForwarding(TRUE);
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		// When both seams run
		pfb_unbound_python('enabled');
		pfb_unbound_dnsbl('enabled');

		// Then the effective takeover (the snapshot) decides: observer in both seams, module in neither, no notice
		$this->assertNotSame('', $this->savedRaw(), 'before: the takeover happened');
		$this->assertSame([TRUE, 'pre_validator', 'pfb_upstream_observer'], $this->pythonKeys());
		$this->assertStringNotContainsString('pfb_unbound.py', $this->patchedConf());
		$this->assertSame([], $this->notices());
	}

	public function testTheObserverGetsTheModuleMountsOnlyWhenItGoesIntoUnbound(): void
	{
		// Given nothing mounted, the proxy on and the Resolver forwarding.
		$this->useMountState(FALSE);
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->setForwarding(TRUE);

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then Unbound is given the python bin and lib mounts the observer needs inside its chroot.
		$this->assertStringContainsString('Mounting: /usr/local/bin', $this->pfbLog());
		$this->assertStringContainsString('Mounting: /usr/local/lib', $this->pfbLog());
	}

	public function testUnboundConfGainsTheObserverWhileASnapshotExistsAndForwardingIsOn(): void
	{
		// Given a conf without any python module, a snapshot (the proxy owns the module) and forwarding.
		$this->seedMovedResolver();
		$this->setForwarding(TRUE);
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);

		// When the enabled pass patches it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the python module and the observer script block are added, and pfb_unbound.py is not.
		$this->assertTrue($changed);
		$patched = $this->patchedConf();
		$this->assertStringContainsString('module-config: "python validator iterator"', $patched);
		$this->assertStringContainsString("python:\npython-script: pfb_upstream_observer.py", $patched);
		$this->assertStringNotContainsString('pfb_unbound.py', $patched);
	}

	public function testUnboundConfSwapsTheModuleForTheObserverWhenTheProxyTakesOver(): void
	{
		// Given a conf that loads pfb_unbound.py, then a snapshot appears with forwarding on.
		$this->seedMovedResolver();
		$this->setForwarding(TRUE);
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		// When the enabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('enabled'));

		// Then exactly the observer is the python script and the python module stays in the chain.
		$patched = $this->patchedConf();
		$this->assertSame(1, substr_count($patched, 'python-script:'));
		$this->assertStringContainsString('python-script: pfb_upstream_observer.py', $patched);
		$this->assertStringNotContainsString('pfb_unbound.py', $patched);
		$this->assertStringContainsString('module-config: "python validator iterator"', $patched);
	}

	public function testUnboundConfSwapsTheObserverForTheModuleWhenTheProxyIsGone(): void
	{
		// Given a conf that loads the observer and no snapshot (the proxy is off, the Resolver restored).
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the enabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('enabled'));

		// Then exactly pfb_unbound.py is the python script.
		$patched = $this->patchedConf();
		$this->assertSame(1, substr_count($patched, 'python-script:'));
		$this->assertStringContainsString('python-script: pfb_unbound.py', $patched);
		$this->assertStringNotContainsString('pfb_upstream_observer', $patched);
	}

	public function testUnboundConfKeepsTheObserverWhenForwardingIsOff(): void
	{
		// Given a conf that loads the observer, a snapshot, and a Resolver that does not forward.
		$this->seedMovedResolver();
		$this->setForwarding(FALSE);
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the enabled pass looks at it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then the inert observer stays: nothing is rewritten.
		$this->assertFalse($changed);
		$this->assertSame('', $this->patchedConf());
	}

	public function testUnboundConfWithTheObserverAlreadyInPlaceIsLeftAlone(): void
	{
		// Given the steady state: snapshot, forwarding, the observer already wired.
		$this->seedMovedResolver();
		$this->setForwarding(TRUE);
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the enabled pass looks at it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then nothing is rewritten.
		$this->assertFalse($changed);
		$this->assertSame('', $this->patchedConf());
	}

	public function testDisabledPassKeepsTheObserverInUnboundConfWhileASnapshotExists(): void
	{
		// Given a conf that loads the observer and a snapshot (pfB-DNS on, DNSBL off).
		$this->seedMovedResolver();
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the disabled pass looks at it.
		$changed = pfb_unbound_dnsbl('disabled');

		// Then nothing is rewritten: pfB-DNS still needs the observer's boot hook.
		$this->assertFalse($changed);
		$this->assertSame('', $this->patchedConf());
	}

	public function testDisabledPassGivesUnboundTheObserverWhilePfbDnsIsOn(): void
	{
		// Given a snapshot and a conf with no python module at all (DNSBL was off when pfB-DNS moved the Resolver).
		$this->seedMovedResolver();
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);

		// When the disabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('disabled'));

		// Then the observer is added as the one python script.
		$patched = $this->patchedConf();
		$this->assertStringContainsString('module-config: "python validator iterator"', $patched);
		$this->assertStringContainsString("python:\npython-script: pfb_upstream_observer.py", $patched);
	}

	public function testDisabledPassStripsTheObserverFromUnboundConfWithoutASnapshot(): void
	{
		// Given a conf that still loads the observer and no snapshot (pfB-DNS is gone).
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the disabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('disabled'));

		// Then no python module remains.
		$this->assertStringNotContainsString('python', $this->patchedConf());
	}

	// -----------------------------------------------------------------------
	// W1 -- the setup wizard's reset
	// -----------------------------------------------------------------------

	public function testWizardResetRestoresTheResolverBeforeItSweepsThePackageConfig(): void
	{
		// Given a moved Resolver whose snapshot lives in the package config the wizard is about to sweep.
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'before: moved');
		$this->assertNotSame('', $this->savedRaw(), 'before: snapshot present');

		// When the wizard runs its capture-and-sweep step (the region ends at the sweep itself).
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/wizards/pfblockerng_wizard.inc');
		$start = strpos($source, "\t\$pfb_general_schedule = PfbConfig::readSection('installedpackages/pfblockerng/config/0');");
		$sweep = "\n\tpfb_remove_config_settings();";
		$end = $start === FALSE ? FALSE : strpos($source, $sweep, $start);
		$this->assertTrue($start !== FALSE && $end !== FALSE, 'test bootstrap: wizard capture/sweep region found');
		eval(substr($source, (int) $start, (int) $end + strlen($sweep) - (int) $start));

		// Then the Resolver is back as the user had it, and the package config really was swept.
		$this->assertSame(self::sorted(self::originalResolver()), self::sorted(config_get_path('unbound')));
		$this->assertSame([], config_get_path('installedpackages', []));
	}

	/** Runs the wizard's capture-and-sweep step of step4_submitphpaction() (a `return` ends it early); returns its $input_errors. */
	private function runWizardReset(): array
	{
		$input_errors = [];
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/wizards/pfblockerng_wizard.inc');
		$start = strpos($source, "\t\$pfb_general_schedule = PfbConfig::readSection('installedpackages/pfblockerng/config/0');");
		$sweep = "\n\tpfb_remove_config_settings();";
		$end = $start === FALSE ? FALSE : strpos($source, $sweep, $start);
		$this->assertTrue($start !== FALSE && $end !== FALSE, 'test bootstrap: wizard capture/sweep region found');
		eval(substr($source, (int) $start, (int) $end + strlen($sweep) - (int) $start));
		return $input_errors;
	}

	/** @return array<string,array{string}> why the Resolver could not be put back */
	public static function failedRestores(): array
	{
		return [
			'the proxy outlives its stop'       => ['proxy alive'],
			'another save holds the config lock' => ['config locked'],
		];
	}

	#[DataProvider('failedRestores')]
	public function testWizardResetStopsBeforeTheSweepAndKeepsTheSnapshotWhenTheResolverCannotBePutBack(string $why): void
	{
		// Given a moved Resolver whose restore cannot complete
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		if ($why === 'proxy alive') {
			$GLOBALS['pfb_test_valid_pids'] = [PFB_DNS_PROXY_PIDFILE => TRUE];
		} else {
			$GLOBALS['pfb_test_try_lock_fail'] = TRUE;
		}
		$moved = self::sorted(config_get_path('unbound'));
		$snapshot = $this->savedRaw();
		$this->assertNotSame('', $snapshot, 'before: snapshot present');

		// When the wizard runs its reset
		$errors = $this->runWizardReset();

		// Then it reports the failure and stops: the Resolver, the snapshot and the package config are all untouched
		$this->assertCount(1, $errors, 'one input error');
		$this->assertStringContainsString('DNS proxy', $errors[0]);
		$this->assertStringContainsString('Resolver', $errors[0]);
		$this->assertSame($snapshot, $this->savedRaw(), 'the snapshot is kept for the next attempt');
		$this->assertSame($moved, self::sorted(config_get_path('unbound')), 'the Resolver is left as it is');
		$this->assertNotSame([], config_get_path('installedpackages', []), 'the package config was not swept');
	}

	public function testWizardResetSweepsWhenThereIsNoMovedResolverToPutBack(): void
	{
		// Given an untouched Resolver: pfb_dns_proxy_resolver(FALSE) returns FALSE because there is nothing to do
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertSame('', $this->savedRaw(), 'before: no snapshot');
		$this->assertNotSame([], config_get_path('installedpackages', []), 'before: the package config exists');

		// When the wizard runs its reset
		$errors = $this->runWizardReset();

		// Then a FALSE that means "nothing to restore" is not a failure: the sweep ran
		$this->assertSame([], $errors);
		$this->assertSame([], config_get_path('installedpackages', []));
		$this->assertSame(self::sorted(self::originalResolver()), self::sorted(config_get_path('unbound')));
	}

	// -----------------------------------------------------------------------
	// U1 -- the package's own uninstall pass
	// -----------------------------------------------------------------------

	/**
	 * The apply pass's own mode and pfB-DNS decisions (pfblockerng_apply.inc), run against the real pfb_global().
	 *
	 * @return array{string,bool} $mode, and what the apply hands pfb_unbound_python() as $dns_wanted
	 */
	private function applyDecisionsFor(bool $install): array
	{
		$GLOBALS['pfb']['install'] = $install;
		pfb_global();
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$from = "\t\$pfbupdate = \$pfbpython = FALSE;\n\t// \$mode must be a defined string";
		$until = "\n\n\t// [ ADR-13 ] Provision (or remove)";
		$start = strpos($source, $from);
		$end = $start === FALSE ? FALSE : strpos($source, $until, $start);
		$this->assertTrue($start !== FALSE && $end !== FALSE, 'test bootstrap: apply mode region found');
		$mode = NULL;
		$pfb_dns_wanted = NULL;
		$pfb = &$GLOBALS['pfb'];
		eval(substr($source, (int) $start, (int) $end - (int) $start));
		return [(string) $mode, (bool) $pfb_dns_wanted];
	}

	public function testUninstallDisablePassRestoresTheResolver(): void
	{
		// Given pfBlockerNG fully on with a moved Resolver: on its own, the apply pass runs 'enabled' and wants pfB-DNS.
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsvip_auto', PfbToggle::On);
		$this->setProxy(TRUE);
		$this->seedMovedResolver();
		$this->assertSame(['enabled', TRUE], $this->applyDecisionsFor(FALSE), 'before: a normal pass is enabled');
		$this->assertSame('lo0', config_get_path('unbound/active_interface'), 'before: moved');

		// When pfblockerng_php_pre_deinstall_command()'s flag turns the pass into a disable pass.
		[$mode, $wanted] = $this->applyDecisionsFor(TRUE);

		// Then the pass is 'disabled' and pfB-DNS is not wanted, although config.xml (which pfb_unbound_python() re-reads
		// and which still has pfBlockerNG on) says otherwise: its Unbound step hands the Resolver back.
		$this->assertSame(['disabled', FALSE], [$mode, $wanted]);
		pfb_unbound_python($mode, $wanted);
		$this->assertResolverRestored('uninstall disable pass');
		$this->assertFalse(config_path_enabled('unbound', 'python'));
	}

	/** @return array<string,array{string}> the DNSBL mode the apply runs with */
	public static function dnsblModes(): array
	{
		return ['DNSBL on' => ['enabled'], 'DNSBL off' => ['disabled']];
	}

	/**
	 * Our block with no snapshot still marks the Resolver as the proxy's: Unbound neither loads the DNSBL matcher, which would
	 * filter for a proxy that cannot serve and double-filter once it can, nor drops the inert observer.
	 */
	#[DataProvider('dnsblModes')]
	public function testAnOrphanedResolverKeepsTheMatcherOutOfUnboundAndTheObserverIn(string $mode): void
	{
		// Given pfB-DNS is on, the Resolver carries our block and no snapshot survives
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::movedResolver();
		config_set_path(self::SAVED, '');

		// When the module is applied
		pfb_unbound_python($mode);

		// Then Unbound runs the observer, never the matcher
		$this->assertSame('pfb_upstream_observer', config_get_path('unbound/python_script'));
	}

	// -----------------------------------------------------------------------
	// The write that removes Unbound's python settings: refused is not removed
	// -----------------------------------------------------------------------

	/** The observer's python keys as the proxy-On apply gave them to Unbound, beside the moved Resolver. */
	private function seedObserverInUnbound(): void
	{
		$this->seedMovedResolver();
		config_set_path('unbound/python', '');
		config_set_path('unbound/python_order', 'pre_validator');
		config_set_path('unbound/python_script', 'pfb_upstream_observer');
	}

	private function pfbLogs(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']) . (string) @file_get_contents($GLOBALS['pfb']['errlog']);
	}

	public function testTheDisabledPassRemovesTheObserverAndSchedulesTheUnmountWhenConfigXmlTakesTheWrite(): void
	{
		// Given the observer in Unbound beside a moved Resolver, pfB-DNS off and DNSBL disabled
		$this->seedObserverInUnbound();
		$this->setProxy(FALSE);
		$this->configXmlOnDisk();
		$this->assertSame('pfb_upstream_observer', $this->onDisk('unbound/python_script'), 'before: config.xml names the observer');

		// When the disabled pass runs and config.xml takes every write
		pfb_unbound_python('disabled');

		// Then the settings are gone from config.xml, and the python mounts are scheduled for unmounting
		$this->assertNull($this->onDisk('unbound/python'), 'no python key remains in config.xml');
		$this->assertSame('', $this->onDisk('unbound/python_script'));
		$this->assertTrue($GLOBALS['pfb']['dnsbl_python_unmount']);
	}

	#[DataProvider('refusedWrites')]
	public function testTheDisabledPassWhoseRemovalOfTheObserverConfigXmlRefusesKeepsItStoredAndUnmountsNothing(mixed $answer): void
	{
		// Given the same state, and a config.xml that refuses the write that removes the python settings (it takes the Resolver's restore)
		$this->seedObserverInUnbound();
		$this->setProxy(FALSE);
		$this->configXmlOnDisk($answer, 'Removing DNSBL Unbound python');
		$this->assertSame('pfb_upstream_observer', $this->onDisk('unbound/python_script'), 'before: config.xml names the observer');

		// When the disabled pass runs
		pfb_unbound_python('disabled');

		// Then the Resolver is back, and the settings are still stored, here and in config.xml: Unbound keeps its script
		$this->assertSame('lan,opt1', $this->onDisk('unbound/active_interface'), 'the restore was written');
		$this->assertSame('pfb_upstream_observer', $this->onDisk('unbound/python_script'), 'config.xml still names the observer');
		$this->assertSame('pfb_upstream_observer', config_get_path('unbound/python_script'), 'and this process holds the stored settings');
		$this->assertTrue(config_path_enabled('unbound', 'python'));

		// ... the python mounts the observer needs are not scheduled for unmounting ...
		$this->assertEmpty($GLOBALS['pfb']['dnsbl_python_unmount'] ?? NULL, 'Unbound still loads the script, so its libraries stay mounted');

		// ... and the log says the settings were not removed, not that they were
		$this->assertStringContainsString('could not be written', $this->pfbLogs());
	}

	// -----------------------------------------------------------------------
	// A removal of Unbound's python settings that config.xml refused: unbound.conf and the staged scripts follow config.xml
	// -----------------------------------------------------------------------

	/** The Resolver back on its own interfaces, with the python settings config.xml still stores for $script (the removal's write was refused). */
	private function seedStoredPython(string $script): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver() + ['python' => '', 'python_order' => 'pre_validator', 'python_script' => $script];
		$this->setProxy(FALSE);
	}

	/** @return array<string,array{string,string,string}> stored script, the unbound.conf that loads it, and the line that names it there */
	public static function storedScripts(): array
	{
		return [
			'the proxy\'s observer' => ['pfb_upstream_observer', self::CONF_WITH_OBSERVER, 'python-script: pfb_upstream_observer.py'],
			'the DNSBL module'      => ['pfb_unbound', self::CONF_WITH_MODULE, 'python-script: pfb_unbound.py'],
		];
	}

	#[DataProvider('storedScripts')]
	public function testARemovalPassKeepsInUnboundConfTheScriptConfigXmlStillNamesWhenItCouldNotRemoveIt(string $script, string $conf, string $line): void
	{
		// Given Unbound loading a script and the Resolver back on its own interfaces; the removal pass runs with no DNSBL mode
		$this->seedStoredPython($script);
		$this->writeUnboundConf($conf);

		// Before: when config.xml took the removal of the python settings, the pass takes the script out of unbound.conf
		$GLOBALS['pfb']['python_removal_failed'] = FALSE;
		$this->assertTrue(pfb_unbound_dnsbl(''), 'before: the script is patched out');
		$this->assertStringNotContainsString($line, $this->patchedConf(), 'before: the patch removes it');

		// When config.xml refused that removal: it still names the script, so unbound.conf and the staged scripts must too
		$this->writeUnboundConf($conf);
		$GLOBALS['pfb']['python_removal_failed'] = TRUE;
		$changed = pfb_unbound_dnsbl('');

		// Then nothing is patched out of unbound.conf (the staged files follow the script Unbound is given: no teardown)
		$this->assertFalse($changed, 'unbound.conf is left as it is');
		$this->assertSame('', $this->patchedConf(), 'no patched copy is written');
		$this->assertStringContainsString($line, (string) file_get_contents("{$this->tmp}/unbound.conf"), 'it still loads the script');
	}

	public function testAFailedRemovalDoesNotKeepAScriptThatIsNotOurs(): void
	{
		// Given a stored python script of another package, our observer lines in unbound.conf, and the failed-removal flag set
		$this->seedStoredPython('someone_elses_script');
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);
		$GLOBALS['pfb']['python_removal_failed'] = TRUE;

		// When the pass patches unbound.conf
		$changed = pfb_unbound_dnsbl('');

		// Then only what config.xml names is kept: our observer is patched out as for any removal
		$this->assertTrue($changed);
		$this->assertStringNotContainsString('pfb_upstream_observer.py', $this->patchedConf());
		$this->assertStringNotContainsString('someone_elses_script', $this->patchedConf(), 'a python script that is not pfBlockerNG\'s is never kept or added to unbound.conf, whatever config.xml stores');
	}
}
