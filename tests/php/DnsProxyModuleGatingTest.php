<?php

declare(strict_types=1);

require_once __DIR__ . '/DnsProxyCertificateFixtures.php';
require_once __DIR__ . '/CutShortWrite.php';
require_once __DIR__ . '/ConfigXmlDiskTrait.php';
require_once __DIR__ . '/PageStatementLoader.php';

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #3515 -- the DNS proxy hosts pfb_unbound.py. issue #3770 -- the proxy is the only host: Unbound never loads pfb_unbound.py,
 * proxy on or off (UnboundNeverHostsDnsblModuleTest holds the every-mode matrix). issue #4303 -- pfB-DNS moves the Resolver at runtime,
 * never in config.xml: the apply's Unbound step only takes out the python settings an earlier version stored, and signals no restart.
 *
 * Seams under test: pfb_unbound_python() (config.xml python keys), pfb_unbound_dnsbl() (the unbound.conf patch), the wizard's reset
 * step and the apply pass's mode computation.
 */
final class DnsProxyModuleGatingTest extends TestCase
{
	use ConfigXmlDiskTrait;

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
		mkdir("{$this->tmp}/pfb", 0777, TRUE);
		$GLOBALS['pfb'] = array_merge($this->originalPfb, [
			'logdir'          => $this->tmp,
			'log'             => "{$this->tmp}/pfb.log",
			'errlog'          => "{$this->tmp}/pfb.err",
			'dnsbldir'        => $this->tmp,
			'unbound_py_sources' => "{$this->tmp}/pfb_sources.json",
		]);
		unset($GLOBALS['pfb']['dnsbl_python_unmount']);
		$this->useMountState(TRUE);
		$this->seedPackageConfig(FALSE);
		DnsProxyCertificateFixtures::seedResolver($this->tmp);
	}

	protected function tearDown(): void
	{
		@unlink(PFB_DNS_PROXY_RCFILE);
		unset($GLOBALS['pfb_test_mwexec_hook'], $GLOBALS['pfb_test_mwexec']);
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
			$GLOBALS['pfb_test_valid_pids'], $GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result'],
			$GLOBALS['pfb_test_config_read_hook'], $GLOBALS['pfb_test_config_read_calls']);
		rmdir_recursive($this->tmp);
	}

	/** Answers the mount probe pfb_unbound_python() runs: "already mounted", or "nothing mounted". */
	private function useMountState(bool $mounted): void
	{
		$out = $mounted ? "printf '%s\\n' mounted" : 'exit 0';
		file_put_contents("{$this->tmp}/grep_double", "#!/bin/sh\n{$out}\n");
		chmod("{$this->tmp}/grep_double", 0755);
		$GLOBALS['pfb']['grep'] = "{$this->tmp}/grep_double";
	}

	private function seedPackageConfig(bool $proxy): void
	{
		PfbConfig::writeSectionSystem('installedpackages/pfblockerng/config/0', [
			'pfb_min' => '0', 'pfb_hour' => '0', 'pfb_dailystart' => '0', 'skipfeed' => '0', 'enable_cb' => 'on',
		]);
		PfbConfig::writeSectionSystem('installedpackages/pfblockerngipsettings/config/0', [
			'suppression' => '', 'asn_token' => '', 'maxmind_account' => '',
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

	private static function sorted(array $unbound): array
	{
		ksort($unbound);
		return $unbound;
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

	private function pfbLog(): string
	{
		return (string) @file_get_contents($GLOBALS['pfb']['log']);
	}

	// -----------------------------------------------------------------------
	// G1 -- pfB-DNS off: Unbound is given no python and the Resolver is left alone
	// -----------------------------------------------------------------------

	public function testPfbDnsOffGivesUnboundNoPythonAndLeavesTheResolverAlone(): void
	{
		// Given pfB-DNS off and a Resolver without python.
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFalse(config_path_enabled('unbound', 'python'), 'before: no python keys');

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then Unbound is not given the DNSBL module (the proxy is its only host), the Resolver is untouched and nothing regenerated unbound.conf.
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertFalse($this->pythonModuleKeysSet());
		$this->assertSame(self::sorted(self::originalResolver()), self::sorted(config_get_path('unbound')));
		$this->assertSame([], $this->configureCalls());
	}

	// -----------------------------------------------------------------------
	// G2 -- proxy on: module out of Unbound; config.xml keeps the Resolver as the admin set it (issue #4303)
	// -----------------------------------------------------------------------

	public function testProxyOnLeavesTheGatewaysLogsToCore(): void
	{
		// Given the proxy on and a log directory holding none of the gateway's logs: the decider runs inside Core and creates them in
		// Core's own log folder (O_CREATE), so root no longer pre-creates them in the driver's folder (issue #4450; #3895 was the old fix)
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$logs = ['dnsbl.log', 'dns_reply.log', 'py_error.log'];

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then the driver created none of them.
		foreach ($logs as $log) {
			$this->assertFileDoesNotExist("{$this->tmp}/{$log}", "root created {$log} in the driver's log folder");
		}
	}

	public function testProxyOnAppliedAgainRegeneratesNothingAndSignalsNoRestart(): void
	{
		// Given the proxy on and one pass already applied: it moved nothing in config.xml (issue #4303: the Outpost moves the Resolver at
		// runtime), so it signalled no restart and regenerated nothing.
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFalse(pfb_unbound_python('enabled'), 'before: the first pass signals no restart');
		$this->assertSame([], $this->configureCalls(), 'before: the first pass regenerates nothing');

		// When the next pass runs.
		$changed = pfb_unbound_python('enabled');

		// Then it is a steady state: no restart signal, no regeneration, and the Resolver as the admin set it with Core's hook named.
		$this->assertFalse($changed);
		$this->assertSame([], $this->configureCalls());
		$this->assertSame(self::sorted(self::originalResolver() + ['python_script' => 'pfb_core']), self::sorted(config_get_path('unbound')));
	}

	public function testProxyOnDoesNotFlagThePythonMountsForUnmounting(): void
	{
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();

		pfb_unbound_python('enabled');

		$this->assertArrayNotHasKey('dnsbl_python_unmount', $GLOBALS['pfb'], 'only a DNSBL-disabled pass unmounts');
	}

	// -----------------------------------------------------------------------
	// G3 -- pfB-DNS on with DNSBL off
	// -----------------------------------------------------------------------

	public function testPfbDnsOnWithDnsblOffAppliedAgainSignalsNothing(): void
	{
		// Given pfB-DNS on, DNSBL off and one pass already applied, which moved nothing in config.xml (issue #4303).
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFalse(pfb_unbound_python('disabled'), 'before: the first pass signals no restart');
		$this->assertSame([], $this->configureCalls(), 'before: the first pass regenerates nothing');

		// When the next pass runs.
		$changed = pfb_unbound_python('disabled');

		// Then it is a steady state.
		$this->assertFalse($changed);
		$this->assertSame([], $this->configureCalls());
	}

	// -----------------------------------------------------------------------
	// G4 -- pfb_unbound_dnsbl() patches unbound.conf
	// -----------------------------------------------------------------------

	private function writeUnboundConf(string $conf): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", $conf);
		@unlink("{$this->tmp}/pfb/unbound.tmp");
	}

	private function patchedConf(): string
	{
		return (string) @file_get_contents("{$this->tmp}/pfb/unbound.tmp");
	}

	private const CONF_WITH_MODULE = "server:\n\tinterface: 127.0.0.1\n\tmodule-config: \"python validator iterator\"\n\npython:\npython-script: pfb_unbound.py\n";
	private const CONF_WITHOUT_MODULE = "server:\n\tinterface: 127.0.0.1\n\tmodule-config: \"validator iterator\"\n";

	/** Issue #4201: a patch of unbound.conf whose write is cut short leaves no unbound.tmp, which the pass would rename over unbound.conf. */
	public function testAnUnboundConfPatchCutShortLeavesNoUnboundTmp(): void
	{
		if (!CutShortWrite::available()) {
			$this->markTestSkipped('pcntl and posix are required to cut a write short.');
		}
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		$this->assertSame('false', CutShortWrite::run(16, static fn (): bool => pfb_unbound_dnsbl('enabled')), 'a patch that could not be staged signals no change');

		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.tmp", 'no part of a patch may be left to publish');
		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
	}

	/** Issue #4201: an unbound.tmp an earlier pass left (killed before its rename) is not published by a pass that patches nothing. */
	public function testAnUnboundTmpAnEarlierPassLeftIsDroppedByAPassThatPatchesNothing(): void
	{
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		file_put_contents("{$this->tmp}/pfb/unbound.tmp", self::CONF_WITH_MODULE);

		$changed = pfb_unbound_dnsbl('enabled');

		$this->assertFalse($changed, 'this pass has nothing to patch');
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.tmp", 'the rename after the pass must find no stale patch');
	}

	/** Issue #4201: the patch goes live with the conf it replaces kept whole as unbound.bk, a file of its own, for the rollback. */
	public function testUnboundConfPublishKeepsTheReplacedConfAsAWholeBackup(): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITH_MODULE);
		file_put_contents("{$this->tmp}/pfb/unbound.tmp", self::CONF_WITHOUT_MODULE);

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));

		$this->assertSame(self::CONF_WITHOUT_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/pfb/unbound.bk"));
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.tmp");
		$this->assertNotSame(fileinode("{$this->tmp}/unbound.conf"), fileinode("{$this->tmp}/pfb/unbound.bk"));
	}

	/** Issue #4201: with no patch staged there is nothing to publish, which is no failure, and no backup is made. */
	public function testUnboundConfPublishWithoutAPatchChangesNothing(): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITH_MODULE);
		@unlink("{$this->tmp}/pfb/unbound.tmp");

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));
		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.bk");
	}

	/** Issue #6235: the backup an interrupted Update left is not this pass's: a failed start would put it over the current conf. */
	public function testUnboundConfPublishWithoutAPatchDropsTheBackupOfAnEarlierPass(): void
	{
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		file_put_contents("{$this->tmp}/pfb/unbound.bk", self::CONF_WITH_MODULE);

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));

		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.bk");
		$this->assertSame(self::CONF_WITHOUT_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
	}

	/** An unbound.tmp that is not root's own file was put there by Unbound's user: root starts Unbound from no such conf. */
	public function testUnboundConfPublishDropsAPatchThisProcessDidNotWrite(): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITH_MODULE);
		file_put_contents("{$this->tmp}/planted", self::CONF_WITHOUT_MODULE);
		symlink("{$this->tmp}/planted", "{$this->tmp}/pfb/unbound.tmp");

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));

		$this->assertFalse(is_link("{$this->tmp}/unbound.conf"));
		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
		$this->assertFalse(is_link("{$this->tmp}/pfb/unbound.tmp"), 'the planted patch is dropped');
	}

	/**
	 * Root's own regular file only: a link, a folder, another user's file and a missing one are not, nor is a second name of a
	 * file of root's, which Unbound's user can make.
	 */
	public function testOnlyThisProcesssOwnRegularFileIsRoots(): void
	{
		file_put_contents("{$this->tmp}/own", 'x');
		symlink("{$this->tmp}/own", "{$this->tmp}/link");

		$this->assertTrue(pfb_own_file("{$this->tmp}/own"));
		$this->assertFalse(pfb_own_file("{$this->tmp}/link"));
		$this->assertFalse(pfb_own_file($this->tmp));
		$this->assertFalse(pfb_own_file("{$this->tmp}/missing"));
		link("{$this->tmp}/own", "{$this->tmp}/second");
		$this->assertFalse(pfb_own_file("{$this->tmp}/second"));
		if (posix_geteuid() !== 0) {
			$this->assertFalse(pfb_own_file('/etc/passwd'), "another user's file");
		}
	}

	/**
	 * Issue #4201: a backup cut short by a full disk is never kept, and the patch then stays out: a rollback must never put a
	 * truncated unbound.conf in place. The patch is dropped with any backup, so a failed start cannot roll an old backup over
	 * the unchanged conf; the next pass builds the patch again from it.
	 */
	public function testUnboundConfPublishWhoseBackupIsCutShortKeepsTheConf(): void
	{
		if (!CutShortWrite::available()) {
			$this->markTestSkipped('pcntl and posix are required to cut a write short.');
		}
		file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITH_MODULE);
		file_put_contents("{$this->tmp}/pfb/unbound.tmp", self::CONF_WITHOUT_MODULE);
		file_put_contents("{$this->tmp}/pfb/unbound.bk", "previous backup\n");
		$dir = $this->tmp;

		$this->assertSame('false', CutShortWrite::run(16, static fn (): bool => pfb_unbound_conf_publish($dir)));

		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/unbound.conf"), 'the patch is not published without its backup');
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.bk", 'a failed start would roll an earlier pass\'s backup over a conf this pass left alone');
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.tmp", 'the next pass builds the patch again');
	}

	/**
	 * Issue #4201: a patch that removes the module but did not go live keeps the python folders mounted: the conf Unbound
	 * starts from still loads the module.
	 */
	public function testAnUnpublishedPatchKeepsThePythonFoldersMounted(): void
	{
		file_put_contents("{$this->tmp}/pfb/unbound.tmp", self::CONF_WITHOUT_MODULE);	// with no unbound.conf, its backup fails

		$scope = pfb_test_page_eval(
			pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', 'if (!pfb_unbound_conf_publish($pfb[\'dnsbldir\'])) {', '// When pfBlockerNG is disabled'),
			['pfb' => ['dnsbldir' => $this->tmp, 'dnsbl_python_unmount' => TRUE] + $GLOBALS['pfb']]
		);

		$this->assertEmpty($scope['pfb']['dnsbl_python_unmount'] ?? NULL, 'Unbound would start a python conf without its python folders');
		$this->assertFileDoesNotExist("{$this->tmp}/pfb/unbound.tmp");
	}

	public function testUnboundConfGainsNoModuleWithoutASnapshot(): void
	{
		// Given a conf without the module (pfB-DNS off).
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		$this->assertStringNotContainsString('python', self::CONF_WITHOUT_MODULE);

		// When the enabled pass looks at it.
		$changed = pfb_unbound_dnsbl('enabled');

		// Then nothing is patched in: Unbound never loads the module.
		$this->assertFalse($changed);
		$this->assertSame('', $this->patchedConf());
	}

	public function testDisabledPassStillRemovesTheModuleWithoutASnapshot(): void
	{
		// Mode 'disabled' strips the module from unbound.conf.
		$this->writeUnboundConf(self::CONF_WITH_MODULE);

		$changed = pfb_unbound_dnsbl('disabled');

		$this->assertTrue($changed);
		$this->assertStringNotContainsString('python', $this->patchedConf());
	}

	public function testModuleFilesAreStagedWhileTheModuleOrAnyPythonScriptIsInUnbound(): void
	{
		// The staging exec targets an absolute appliance path with no test seam, so the decision
		// is pinned in the source: the proxy imports the staged module.
		$ref = new ReflectionFunction('pfb_unbound_dnsbl');
		$body = implode('', array_slice(
			(array) file((string) $ref->getFileName()),
			$ref->getStartLine() - 1,
			$ref->getEndLine() - $ref->getStartLine() + 1
		));

		$this->assertMatchesRegularExpression(
			"/if \\(\\\$mode == 'enabled' \\|\\| \\\$script !== NULL\\) \\{\\s*(?:\\/\\/[^\\n]*\\n\\s*)*exec\\('[^']*dnsbl_cache stage/",
			$body,
			'staging must follow the mode or the script Unbound is given'
		);
	}

	// -----------------------------------------------------------------------
	// F1 -- forwarding mode: Unbound runs the upstream-block observer, never pfb_unbound.py
	// -----------------------------------------------------------------------

	/** @return array<string,array{string,string}> the script and the pass */
	public static function scriptsOfEarlierVersions(): array
	{
		return [
			'the DNSBL module, DNSBL on'  => ['pfb_unbound', 'enabled'],
			'the DNSBL module, DNSBL off' => ['pfb_unbound', 'disabled'],
			'the observer, DNSBL on'      => ['pfb_upstream_observer', 'enabled'],
		];
	}

	/** Issue #6272: with Python Module Order at Post Validator, python is not the first module. Unbound does not start with a python that has no script. */
	#[DataProvider('scriptsOfEarlierVersions')]
	public function testOurScriptTakesItsPythonAlongWhereverItIsInTheList(string $script, string $mode): void
	{
		$plain = "server:\nmodule-config: \"respip validator iterator\"\n";
		$this->writeUnboundConf(str_replace('validator ', 'validator python ', $plain) . "python:\npython-script: {$script}.py\n");

		$this->assertTrue(pfb_unbound_dnsbl($mode));

		$this->assertSame($plain, $this->patchedConf());
	}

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

	public function testTurningTheProxyOffTakesTheObserverKeysOutAndPutsNothingInTheirPlace(): void
	{
		// Given a Resolver running the observer an earlier version stored, then the admin unticks the toggle.
		$GLOBALS['config']['unbound'] = self::originalResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$this->setForwarding(TRUE);
		$this->setProxy(FALSE);

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then the Resolver is as the admin set it and Unbound loads no python script: not the observer, and not pfb_unbound.py in its place.
		$this->assertSame(self::sorted(self::originalResolver() + ['forwarding' => '', 'python_order' => '', 'python_script' => '']),
			self::sorted(config_get_path('unbound')));
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertFalse($this->pythonModuleKeysSet());
	}

	public function testPfbDnsOffAndDnsblDisabledTakesTheObserverKeysOut(): void
	{
		// Given the observer keys an earlier version stored, the toggle off and DNSBL disabled.
		$this->setProxy(FALSE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		foreach (self::OBSERVER_KEYS as $key => $value) {
			config_set_path("unbound/{$key}", $value);
		}
		$this->setForwarding(TRUE);

		// When the disabled pass runs.
		pfb_unbound_python('disabled');

		// Then neither the module nor the observer remains in Unbound.
		$this->assertFalse(config_path_enabled('unbound', 'python'));
		$this->assertSame('', config_get_path('unbound/python_script'));
	}

	public function testProxyOnTakesTheLegacyDnsblModuleOutOfUnboundAndGivesItNoObserver(): void
	{
		// Given pfB-DNS on and DNSBL on with the Resolver forwarding, still loading the DNSBL module an older version put in.
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::originalResolver() + self::MODULE_KEYS;
		$this->setForwarding(TRUE);
		$this->assertSame([TRUE, 'pre_validator', 'pfb_unbound'], $this->pythonKeys(), 'before: Unbound loads the module');

		// When DNSBL is applied.
		pfb_unbound_python('enabled');

		// Then the module is out of Unbound and the observer is not given instead: python is off, and the slot names Core's hook.
		$this->assertSame([FALSE, '', 'pfb_core'], $this->pythonKeys());
	}

	// -----------------------------------------------------------------------
	// G6 -- pfB-DNS on gives Unbound no pfBlockerNG python and leaves an admin's own module alone
	// -----------------------------------------------------------------------

	/** DNSBL on as the apply pass sees it (the auto-created VIP keeps pfb_global() from force-disabling it). */
	private function enableDnsbl(): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
	}

	public function testProxyOnLeavesAnUnboundThatLacksPythonWithoutIt(): void
	{
		// Given pfB-DNS on and DNSBL on, and Unbound loading no python (a first apply with pfB-DNS on)
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->setForwarding(TRUE);
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		$this->assertFalse($this->pythonModuleKeysSet(), 'before: no module keys');

		// When both seams run
		pfb_unbound_python('enabled');
		$changed = pfb_unbound_dnsbl('enabled');

		// Then DNSBL does not put the module into Unbound, in config.xml or unbound.conf, and gives it no observer either: python stays
		// off, and the script slot names Core's hook
		$this->assertSame([FALSE, '', 'pfb_core'], $this->pythonKeys(), 'config.xml gains no python script');
		$this->assertFalse($changed);
		$this->assertSame('', $this->patchedConf());
	}

	public function testProxyOnLeavesThePythonSlotAnAdminModuleHeldAlone(): void
	{
		// Given pfB-DNS on, DNSBL on, and a Resolver that has the python slot taken by the admin's own module
		$this->setProxy(TRUE);
		$this->enableDnsbl();
		$GLOBALS['config']['unbound'] = self::originalResolver() + self::MODULE_KEYS;
		$this->setForwarding(TRUE);
		config_set_path('unbound/python_script', 'mymodule');

		// When DNSBL is applied
		pfb_unbound_python('enabled');

		// Then the admin's module keeps the one python slot: the DNSBL module never takes it, and neither does the observer
		$this->assertSame([TRUE, 'pre_validator', 'mymodule'], $this->pythonKeys());
	}

	public function testRemovedPythonMountsAreLoggedWithoutCallingDnsblPython(): void
	{
		// Given Unbound's python bin and lib folders mounted (issue #3850)
		$this->useMountState(TRUE);

		// When they are unmounted
		pfb_unbound_python_unmount();

		// Then the log names Unbound's python mounts, not DNSBL
		$this->assertStringContainsString('Unmounting: /usr/local/bin', $this->pfbLog(), 'before: the unmount ran');
		$this->assertStringContainsString('Removing Unbound python mounts:', $this->pfbLog());
		$this->assertStringNotContainsString('DNSBL Unbound python', $this->pfbLog());
	}

	public function testUnboundConfDropsTheObserverWhenTheProxyIsGone(): void
	{
		// Given a conf that loads the observer (the proxy is off).
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the enabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('enabled'));

		// Then no python script remains: pfb_unbound.py is not put in the observer's place.
		$patched = $this->patchedConf();
		$this->assertStringNotContainsString('python-script', $patched);
		$this->assertStringNotContainsString('pfb_unbound.py', $patched);
		$this->assertStringNotContainsString('pfb_upstream_observer', $patched);
	}

	public function testRemovingTheObserverFromUnboundConfIsLoggedAsUnboundsPythonModuleAndScript(): void
	{
		// Given a conf that loads the observer (issue #3850)
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the enabled pass takes it out
		$this->assertTrue(pfb_unbound_dnsbl('enabled'), 'before: unbound.conf was changed');

		// Then the modifications name Unbound's python module and script, not DNSBL
		$this->assertStringContainsString("  Removed Unbound python module\n  Removed Unbound python script\n", $this->pfbLog());
		$this->assertStringNotContainsString('DNSBL Unbound Python', $this->pfbLog());
	}

	public function testDisabledPassStripsTheObserverFromUnboundConfWithoutASnapshot(): void
	{
		// Given a conf that still loads the observer (pfB-DNS is gone).
		$this->writeUnboundConf(self::CONF_WITH_OBSERVER);

		// When the disabled pass patches it.
		$this->assertTrue(pfb_unbound_dnsbl('disabled'));

		// Then no python module remains.
		$this->assertStringNotContainsString('python', $this->patchedConf());
	}

	// -----------------------------------------------------------------------
	// W1 -- the setup wizard's reset
	// -----------------------------------------------------------------------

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

	public function testWizardResetSweepsWhenThereIsNoMovedResolverToPutBack(): void
	{
		// Given a Resolver as the admin set it (issue #4303: config.xml never records it moved)
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertNotSame([], config_get_path('installedpackages', []), 'before: the package config exists');

		// When the wizard runs its reset
		$errors = $this->runWizardReset();

		// Then the sweep ran, and the Resolver is untouched
		$this->assertSame([], $errors);
		$this->assertSame([], config_get_path('installedpackages', []));
		$this->assertSame(self::sorted(self::originalResolver()), self::sorted(config_get_path('unbound')));
	}

	// -----------------------------------------------------------------------
	// U1 -- the package's own uninstall pass
	// -----------------------------------------------------------------------

	/**
	 * The apply pass's own mode decision (pfblockerng_apply.inc), run against the real pfb_global(), and whether pfB-DNS is wanted in
	 * the runtime view that decision leaves.
	 *
	 * @return array{string,bool} $mode, and pfb_dns_wanted() after it
	 */
	private function applyDecisionsFor(bool $install): array
	{
		$GLOBALS['pfb']['install'] = $install;
		pfb_global();
		$source = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
		$from = "\t\$pfbupdate = \$pfbpython = FALSE;\n\t// \$mode must be a defined string";
		$until = "\n\n\t// Remove Unbound's python settings";
		$start = strpos($source, $from);
		$end = $start === FALSE ? FALSE : strpos($source, $until, $start);
		$this->assertTrue($start !== FALSE && $end !== FALSE, 'test bootstrap: apply mode region found');
		$mode = NULL;
		$pfb = &$GLOBALS['pfb'];
		eval(substr($source, (int) $start, (int) $end - (int) $start));
		return [(string) $mode, pfb_dns_wanted()];
	}

	public function testTheUninstallDisablePassRunsDisabledAndNoLongerWantsPfbDns(): void
	{
		// Given pfBlockerNG fully on with pfB-DNS on: on its own, the apply pass runs 'enabled' and wants pfB-DNS.
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertSame(['enabled', TRUE], $this->applyDecisionsFor(FALSE), 'before: a normal pass is enabled');

		// When pfblockerng_php_pre_deinstall_command()'s flag turns the pass into a disable pass.
		[$mode, $wanted] = $this->applyDecisionsFor(TRUE);

		// Then the pass is 'disabled' and pfB-DNS is not wanted, although config.xml still has pfBlockerNG on.
		$this->assertSame(['disabled', FALSE], [$mode, $wanted]);
	}

	/** @return array<string,array{PfbToggle,PfbToggle,string,bool}> the pfBlockerNG enable, the pfB-DNS enable, the apply's $mode, and whether it wants pfB-DNS */
	public static function parentSwitchStates(): array
	{
		return [
			'pfBlockerNG on, pfB-DNS on' => [PfbToggle::On, PfbToggle::On, 'enabled', TRUE],
			'pfBlockerNG off, pfB-DNS on' => [PfbToggle::Off, PfbToggle::On, 'disabled', FALSE],
			'pfBlockerNG on, pfB-DNS off' => [PfbToggle::On, PfbToggle::Off, 'disabled', FALSE],
		];
	}

	/**
	 * issue #3770: pfB-DNS is a parent switch of DNSBL, as the pfBlockerNG enable is: DNSBL stored On with either one off runs the
	 * apply exactly as DNSBL off does, so the DNSBL pipeline is torn down (and pfB-DNS is wanted only while both are on).
	 */
	#[DataProvider('parentSwitchStates')]
	public function testTheApplyRunsDisabledForDnsblStoredOnWheneverAParentSwitchOfItIsOff(PfbToggle $enable, PfbToggle $pfbDns, string $mode, bool $wanted): void
	{
		// Given DNSBL stored On, the Resolver enabled, and the parent switches as the row says
		PfbConfig::writeSystem('gen/enable_cb', $enable);
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		$this->setProxy($pfbDns === PfbToggle::On);
		$GLOBALS['config']['unbound'] = self::originalResolver();

		// When the apply decides its mode, then it is DNSBL's pipeline that is on, or off, exactly as the switches say
		$this->assertSame([$mode, $wanted], $this->applyDecisionsFor(FALSE));
	}

	/** @return array<string,array{string}> the DNSBL mode the apply runs with */
	public static function dnsblModes(): array
	{
		return ['DNSBL on' => ['enabled'], 'DNSBL off' => ['disabled']];
	}

	// -----------------------------------------------------------------------
	// The write that removes Unbound's python settings: refused is not removed
	// -----------------------------------------------------------------------

	/** The observer's python keys as an earlier version's proxy-On apply gave them to Unbound. */
	private function seedObserverInUnbound(): void
	{
		$GLOBALS['config']['unbound'] = self::originalResolver();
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
		// Given the observer in Unbound, pfB-DNS off and DNSBL disabled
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

	public function testTheDisabledPassLogsTheRemovalAsUnboundsScriptNotDnsblPython(): void
	{
		// Given the observer in Unbound, pfB-DNS off and DNSBL disabled (issue #3850)
		$this->seedObserverInUnbound();
		$this->setProxy(FALSE);
		$this->configXmlOnDisk();

		// When the disabled pass removes Unbound's python settings
		pfb_unbound_python('disabled');

		// Then the log names pfBlockerNG's Unbound python script, not DNSBL
		$this->assertSame('', $this->onDisk('unbound/python_script'), 'before: the settings were removed');
		$this->assertStringContainsString('Removing pfBlockerNG Unbound python script settings', $this->pfbLogs());
		$this->assertStringNotContainsString('DNSBL Unbound python', $this->pfbLogs());
	}

	#[DataProvider('refusedWrites')]
	public function testTheDisabledPassWhoseRemovalOfTheObserverConfigXmlRefusesKeepsItStoredAndUnmountsNothing(mixed $answer): void
	{
		// Given the same state, and a config.xml that refuses the write that removes the python settings
		$this->seedObserverInUnbound();
		$this->setProxy(FALSE);
		$this->configXmlOnDisk($answer, 'Removing pfBlockerNG Unbound python');
		$this->assertSame('pfb_upstream_observer', $this->onDisk('unbound/python_script'), 'before: config.xml names the observer');

		// When the disabled pass runs
		pfb_unbound_python('disabled');

		// Then the settings are still stored, here and in config.xml: Unbound keeps its script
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

	/** The Resolver on its own interfaces, with the python settings config.xml still stores for $script (the removal's write was refused). */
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
		touch("{$this->tmp}/{$script}.py"); // the script is in the chroot, as staged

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

	public function testARefusedRemovalDoesNotKeepInUnboundConfAScriptThatIsGoneFromTheChroot(): void
	{
		// Given config.xml still naming the DNSBL module after a refused removal and unbound.conf loading it, with the script gone from
		// the chroot (a RAM-disk reboot: no package stages pfb_unbound.py any more)
		$this->seedStoredPython('pfb_unbound');
		$this->writeUnboundConf(self::CONF_WITH_MODULE);
		$GLOBALS['pfb']['python_removal_failed'] = TRUE;
		$this->assertFileDoesNotExist("{$this->tmp}/pfb_unbound.py", 'before: the script is not in the chroot');

		// When the pass patches unbound.conf
		$changed = pfb_unbound_dnsbl('');

		// Then the script is patched out: Unbound does not start from a conf whose python-script is missing, and DNS would be down
		$this->assertTrue($changed, 'unbound.conf is patched');
		$this->assertStringNotContainsString('python-script', $this->patchedConf());
		$this->assertStringNotContainsString('module-config: "python', $this->patchedConf());
		$this->assertStringContainsString('module-config: "validator iterator"', $this->patchedConf(), 'the rest of the conf stays');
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

	// -----------------------------------------------------------------------
	// issue #3899: the write that gives Unbound the observer, refused by config.xml
	// -----------------------------------------------------------------------

	#[DataProvider('refusedWrites')]
	public function testAnObserverWriteConfigXmlRefusesKeepsTheObserverOutOfThePatchedUnboundConf(mixed $answer): void
	{
		// Given a conf without python, pfB-DNS on, an untouched Resolver and a config.xml that refuses the write that adds the observer
		$this->writeUnboundConf(self::CONF_WITHOUT_MODULE);
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->configXmlOnDisk($answer, 'Added DNSBL Unbound upstream observer');
		pfb_unbound_python('enabled');
		$this->assertNotSame('pfb_upstream_observer', $this->onDisk('unbound/python_script'), 'before: config.xml does not name the observer');

		// When the apply patches unbound.conf, as it does right after
		pfb_unbound_dnsbl('enabled');

		// Then the patched conf loads no python either: Unbound is not started with a script config.xml lacks and nothing mounted for
		$this->assertStringNotContainsString('python-script', $this->patchedConf());
		$this->assertStringNotContainsString('module-config: "python', $this->patchedConf());
	}
	// -----------------------------------------------------------------------
	// G7 -- Core's Resolver hook (issue #4303, owner 2026-12-05): pfSense's regeneration keeps a live takeover
	// -----------------------------------------------------------------------

	public function testUnboundModeNamesCoresHookAsTheResolversScriptWithPythonOff(): void
	{
		// Given pfB-DNS on in Unbound mode and a Resolver that loads no python
		$this->setProxy(TRUE);
		$GLOBALS['config']['unbound'] = self::originalResolver();

		// When the apply runs
		pfb_unbound_python('enabled');

		// Then pfSense's regeneration runs Core's hook (/var/unbound/pfb_core_include.inc), and Unbound still loads no python
		$this->assertTrue(pfb_dns_proxy_unbound_serves(), 'premise: pfB-DNS serves in Unbound mode');
		$this->assertSame([FALSE, '', 'pfb_core'], $this->pythonKeys());
		$this->assertNotSame([], $GLOBALS['pfb_test_write_config_calls'], 'config.xml stores the name');
	}

	public function testStandaloneNamesTheHookTooSoThatItIsStagedForPfsensesBoot(): void
	{
		// Given pfB-DNS on in Standalone mode (#4672: pfSense starts Unbound at every boot, before any Outpost runs)
		$this->setProxy(TRUE);
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		config_set_path('system/dnsserver', ['192.0.2.53']);
		$GLOBALS['config']['unbound'] = self::originalResolver();
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['dnsbldir']}/pfb_core_include.inc", 'before: nothing staged');

		// When the apply runs
		pfb_unbound_python('enabled');

		// Then the slot names the hook, and the package's copy is where pfSense loads it from
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'premise: pfB-DNS serves Standalone');
		$this->assertSame([FALSE, '', 'pfb_core'], $this->pythonKeys());
		$this->assertFileEquals(__DIR__ . '/../../src/usr/local/pkg/pfblockerng/pfb_core_include.inc', "{$GLOBALS['pfb']['dnsbldir']}/pfb_core_include.inc");
	}

	public function testPfbDnsOffTakesCoresHookOut(): void
	{
		// Given Core's hook named and pfB-DNS then turned off
		$GLOBALS['config']['unbound'] = self::originalResolver() + ['python_script' => 'pfb_core'];
		$this->setProxy(FALSE);

		// When the apply runs
		pfb_unbound_python('enabled');

		// Then no regeneration runs the hook any more
		$this->assertSame([FALSE, '', ''], $this->pythonKeys());
	}

	/**
	 * Unbound's user can put things at a free name of its folder, a file root wrote elsewhere included: moved there, it is still root's.
	 * Neither one is published, and neither holds up the pass's own patch, which waits in the folder only root writes in.
	 */
	public function testNothingBesideUnboundConfIsPublishedOrHoldsThePatchUp(): void
	{
		file_put_contents("{$this->tmp}/unbound.conf", self::CONF_WITH_MODULE);
		file_put_contents("{$this->tmp}/unbound.tmp", "server:\n\tusername: root\n");
		$this->assertTrue(pfb_own_file("{$this->tmp}/unbound.tmp"), "premise: the file is this process's own");

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));
		$this->assertSame(self::CONF_WITH_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));

		unlink("{$this->tmp}/unbound.tmp");
		mkdir("{$this->tmp}/unbound.tmp");
		mkdir("{$this->tmp}/unbound.bk");
		file_put_contents("{$this->tmp}/pfb/unbound.tmp", self::CONF_WITHOUT_MODULE);

		$this->assertTrue(pfb_unbound_conf_publish($this->tmp));
		$this->assertSame(self::CONF_WITHOUT_MODULE, file_get_contents("{$this->tmp}/unbound.conf"));
	}

	/** The names root staged in Unbound's own folder before leave it with the upgrade. */
	public function testTheInstallRemovesRootsOldNamesFromUnboundsFolder(): void
	{
		$old = ['unbound.tmp', 'unbound.bk', 'pfb_dnsbl.reload'];
		mkdir("{$this->tmp}/root/unbound", 0700, TRUE);
		foreach ([...$old, 'unbound.conf'] as $name) {
			touch("{$this->tmp}/root/unbound/{$name}");
		}

		pfb_test_page_eval(strtr(pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng_install.inc',
			"foreach (['/var/run/pfb_dns_proxy_rc.kept'", "pfb_remove_nofollow('/var/unbound/pfb_dns')"),
			["'/var/" => "'{$this->tmp}/root/", "'/usr/" => "'{$this->tmp}/root/"]), []);

		$this->assertSame(['unbound.conf'], array_values(array_diff(scandir("{$this->tmp}/root/unbound"), ['.', '..'])));
	}

	/** pfBlockerNG turned off without Keep Settings leaves no retry marker, whatever it holds; with them it stays. */
	public function testTurningPfBlockerOffWithoutItsSettingsRemovesTheRetryMarker(): void
	{
		$region = pfb_test_page_region('src/usr/local/pkg/pfblockerng/pfblockerng.inc', "// When pfBlockerNG is disabled and 'keep blocklists'", '// Disable DNSBL');
		foreach (['kept' => [PfbToggle::On, TRUE], 'not kept' => [PfbToggle::Off, FALSE]] as $row => [$keep, $stays]) {
			$retry = "{$this->tmp}/pfb/pfb_dnsbl.reload";
			file_put_contents($retry, 'accounting');

			pfb_test_page_eval($region, ['mode' => 'disabled', 'ext' => '.*', 'retry' => $retry,
				'pfb' => ['enable' => PfbToggle::Off, 'keep' => $keep, 'install' => FALSE, 'dnsbl_file' => "{$this->tmp}/pfb_dnsbl"]]);

			$this->assertSame($stays, file_exists($retry), $row);
			@unlink($retry);
		}
	}

	/** A pipe Unbound's user puts at the name an earlier version read the retry marker from is not read: the read would not return. */
	public function testTheRetryMarkerIsReadFromRootsFolderAlone(): void
	{
		$GLOBALS['pfb']['dnsbldir'] = $this->tmp;
		$GLOBALS['pfb']['dnsbl_file'] = "{$this->tmp}/pfb_dnsbl";

		pfb_dnsbl_accounting_failure();

		$this->assertSame('accounting', @file_get_contents("{$this->tmp}/pfb/pfb_dnsbl.reload"));
		$this->assertFileDoesNotExist("{$this->tmp}/pfb_dnsbl.reload");
		foreach (['pfblockerng.inc', 'pfblockerng_extra.inc', 'pfblockerng_apply.inc'] as $file) {
			$this->assertStringNotContainsString("{\$pfb['dnsbl_file']}.reload",
				(string) file_get_contents(dirname(__DIR__, 2) . "/src/usr/local/pkg/pfblockerng/{$file}"), $file);
		}
	}
}
