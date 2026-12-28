<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * issue #4672: while pfB-DNS is on, Unbound stays off port 53 from rc.bootup on, whether or not the Outpost runs. The package decides it
 * for the Resolver hook (`pfblockerng.inc resolver_takeover`) at every regeneration and for the Outpost's requests: what the Resolver is
 * moved with, or why it keeps its port, which a notice tells the admin. A service the admin stops leaves port 53 unanswered, with a
 * notice, until it starts again or pfB-DNS is turned off.
 */
#[CoversFunction('pfb_dns_resolver_takeover')]
#[CoversFunction('pfb_dns_resolver_takeover_answer')]
#[CoversFunction('pfb_dns_resolver_hook_set')]
#[CoversFunction('pfb_dns_resolver_hook_keep')]
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_core_stopped')]
#[CoversFunction('pfb_core_settings_changed')]
final class DnsResolverTakeoverTest extends TestCase
{
	private const MARKER = '# pfBlockerNG DNS proxy';
	/** An unbound.conf the hook moved: only it writes the takeover line. */
	private const MOVED = "server:\n" . self::MARKER . "\n# takeover {\"interfaces\":[\"lan\"],\"port\":\"5353\",\"loopback\":\"127.0.0.1\"}\n";

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interface_ip'] ?? NULL,
			$GLOBALS['pfb_test_service_running'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_takeover_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir("{$this->dir}/pfb", 0700, TRUE));
		// the hook's and the settings job's process: paths only, none of the toggles pfb_global() reads
		$GLOBALS['pfb'] = array_diff_key(array_merge($GLOBALS['pfb'] ?? [], ['dnsbldir' => $this->dir, 'logdir' => $this->dir,
			'log' => "{$this->dir}/pfb.log", 'errlog' => "{$this->dir}/pfb.err", 'core_settings_failed' => "{$this->dir}/core_settings_failed"]),
			array_flip(['enable', 'pfb_dns', 'unbound_state', 'dnsbl']));
		$GLOBALS['pfb_test_interface_ip'] = ['lo0' => '127.0.0.1'];
		$GLOBALS['pfb_test_service_running'] = ['unbound' => TRUE];
		$GLOBALS['config'] = ['unbound' => ['enable' => '', 'port' => '53', 'active_interface' => 'lan,opt1', 'python_script' => 'pfb_core']];
		PfbConfig::write('dns/pfb_dns_interface', 'lan,opt2');
		PfbConfig::writeSystem('gen/enable_cb', PfbToggle::On);
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::On);
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_unbound_configure_calls'] = [];
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_unbound_configure_hook'] = function (): void {
			file_put_contents("{$this->dir}/unbound.conf", pfb_dns_resolver_takeover() === NULL ? "server:\n" : self::MOVED);
		};
	}

	/** A Standalone pfB-DNS with a server of its own and the Resolver disabled: it serves port 53 with no Unbound at all. */
	private function standaloneWithoutTheResolver(): void
	{
		PfbConfig::write('dns/pfb_dns_mode', 'standalone');
		PfbConfig::write('dns/pfb_dns_servers', 'custom');
		PfbConfig::write('dns/pfb_dns_custom_servers', pfb_dns_custom_rows_stored([['transport' => 'normal', 'host' => '', 'address' => '192.0.2.53', 'descr' => '']]));
		config_del_path('unbound/enable');
		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->assertTrue(pfb_dns_proxy_standalone_serves(), 'premise: pfB-DNS serves');
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_service_running']] = $this->saved;
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_hook'], $GLOBALS['pfb_test_booting']);
		rmdir_recursive($this->dir);
	}

	/** @return list<string> */
	private function notices(string $key = 'id'): array
	{
		return array_values(array_column($GLOBALS['pfb_test_file_notices'], $key));
	}

	public function testTheTakeoverNamesEveryInterfacePfbDnsServesAndUnboundsBackend(): void
	{
		// Given DoT on for OPT3 and DoQ for OPT5 beside plain DNS on LAN and OPT2, and DoH off with a list of its own
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot', 'on');
		PfbConfig::write('dns/pfb_dns_dot_interface', 'lan,opt3');
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_doq', 'on');
		PfbConfig::write('dns/pfb_dns_doq_interface', 'opt5');
		PfbConfig::write('dns/pfb_dns_doh_interface', 'opt4');

		// Then the hook is told each interface once, for pfSense's grants, and the loopback pair
		$this->assertSame(['wanted' => TRUE, 'takeover' => ['interfaces' => ['lan', 'opt2', 'opt3', 'opt5'], 'port' => '5353', 'loopback' => '127.0.0.1']],
			json_decode(pfb_dns_resolver_takeover_answer(), TRUE));
		$this->assertSame([], $this->notices());
	}

	/** @return array<string, array{0: callable(): mixed}> */
	public static function offs(): array
	{
		return ['pfB-DNS off' => [static fn() => PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off)],
			'pfBlockerNG off' => [static fn() => PfbConfig::writeSystem('gen/enable_cb', PfbToggle::Off)],
			'the Resolver disabled' => [static fn() => config_del_path('unbound/enable')]];
	}

	#[DataProvider('offs')]
	public function testNothingIsMovedOrSaidWhilePfbDnsIsNotWanted(callable $off): void
	{
		$off();

		$this->assertSame(['wanted' => FALSE, 'takeover' => NULL], json_decode(pfb_dns_resolver_takeover_answer(), TRUE));
		$this->assertSame([], $this->notices());
	}

	public function testTheHookIsNamedWhilePfbDnsIsWantedAndItsFileStaysUntilTheRemoval(): void
	{
		// Given pfB-DNS on and DNSBL off
		config_set_path('unbound/python_script', '');
		$hook = "{$this->dir}/pfb_core_include.inc";

		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame('pfb_core', config_get_path('unbound/python_script'));
		$this->assertFileEquals(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfb_core_include.inc', $hook);

		// When pfB-DNS is turned off, then the name goes; the file stays, so that no other user's file waits there for the next turn
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame('', config_get_path('unbound/python_script'));
		$this->assertFileExists($hook);

		// And the package's removal takes it away
		$GLOBALS['pfb']['dns_proxy_cert'] = "{$this->dir}/tls.pem";
		$this->assertTrue(pfb_dns_proxy_deinstall());
		$this->assertFileDoesNotExist($hook);
	}

	/** pfSense runs the staged hook as root: one with the right content that is not root's own file could change afterwards. */
	public function testAHookThatIsNotRootsOwnFileIsReplacedEvenWithTheRightContent(): void
	{
		$source = dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfb_core_include.inc';
		$hook = "{$this->dir}/pfb_core_include.inc";
		copy($source, "{$this->dir}/planted");
		symlink("{$this->dir}/planted", $hook);

		pfb_dns_resolver_hook_stage();

		$this->assertFalse(is_link($hook));
		$this->assertFileEquals($source, $hook);
	}

	public function testARefusalAtBootKeepsUnboundOnItsPortAndTellsTheAdminWithoutWaitingForAMailServer(): void
	{
		// Given the boot's first regeneration, with no Outpost yet, and the admin's own port: line
		$GLOBALS['pfb_test_booting'] = TRUE;
		config_set_path('unbound/custom_options', base64_encode('port: 5300'));

		$this->assertSame(['wanted' => TRUE, 'takeover' => NULL], json_decode(pfb_dns_resolver_takeover_answer(), TRUE));

		// Then the notice names the reason, and no remote notification holds the boot up (DNS answers nothing yet)
		$this->assertSame([PFB_DNS_MOVE_NOTICE], $this->notices());
		$this->assertStringContainsString('"port:"', $this->notices('notice')[0]);
		$this->assertSame([TRUE], $this->notices('local_only'));

		// And a regeneration after the Resolver is corrected closes it
		config_set_path('unbound/custom_options', '');
		$this->assertNotNull(pfb_dns_resolver_takeover());
		$this->assertSame([], $this->notices());
	}

	public function testAHookNotNamedYetMovesNothingAndIsNoFaultOfTheAdmins(): void
	{
		// Given pfB-DNS on and the slot empty: a removal cleared it, or no apply named it yet
		config_set_path('unbound/python_script', '');

		$this->assertNull(pfb_dns_resolver_takeover($why));
		$this->assertNotNull($why);
		$this->assertSame([], $this->notices());
	}

	/** @return array<string, array{0: string, 1: bool}> */
	public static function pythonScripts(): array
	{
		return ['the DNSBL module of an earlier version' => ['pfb_unbound', TRUE], 'its upstream observer' => [PFB_DNS_PROXY_OBSERVER, TRUE],
			'a script of the admin' => ['my_script', FALSE]];
	}

	/**
	 * issue #6181: right after an upgrade the package's own script is still in the Resolver, and the next Update removes it. The notice
	 * says so, and what to do should that Update not come; it does not send the admin to the Resolver to turn off what may still block.
	 */
	#[DataProvider('pythonScripts')]
	public function testAPythonModuleKeepsTheResolverOnItsPortAndTheNoticeSaysWhoTurnsItOff(string $script, bool $ours): void
	{
		PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
		config_set_path('unbound/python', '');
		config_set_path('unbound/python_script', $script);

		$why = (string) pfb_core_unbound('move');

		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'the Resolver is not regenerated');
		$this->assertSame([PFB_DNS_MOVE_NOTICE], $this->notices());
		$notice = $this->notices('notice')[0];
		$this->assertStringContainsString($why, $notice);
		// Each upgrade files the package's own, for as long as its Update runs: that one is not mailed
		$this->assertSame([$ours], $this->notices('local_only'));
		$this->assertSame([$ours ? '/pfblockerng/pfblockerng_update.php' : '/services_unbound.php'], $this->notices('url'));
		foreach (['the next Update removes' => $ours, 'pfB-DNS may not serve and DNSBL may not block' => $ours,
		    'If this notice stays, run an Update with Run Scope DNSBL or Both in Firewall > pfBlockerNG > Update' => $ours, 'turn the Python Module off' => !$ours,
		    'Services > DNS Resolver' => !$ours] as $text => $said) {
			$this->assertSame($said, str_contains($notice, $text), "{$text}: {$notice}");
		}
	}

	public function testAServiceTheAdminStoppedLeavesANoticeUntilItServesAgain(): void
	{
		// Given pfB-DNS on and Unbound moved
		$this->assertNull(pfb_core_unbound('move'));

		// When the admin stops the service
		pfb_core_stopped();

		// Then Unbound is still off port 53, and a local notice says that nothing answers, and what to do
		$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame([PFB_DNS_STOPPED_NOTICE], $this->notices());
		$this->assertStringContainsString('Status > Services', $this->notices('notice')[0]);
		$this->assertSame([TRUE], $this->notices('local_only'));

		// And it closes once pfB-DNS serves again, in either mode
		$this->assertNull(pfb_core_unbound('move'));
		$this->assertSame([], $this->notices());
		pfb_core_stopped();
		$this->assertCount(1, $this->notices(), 'premise: stopped again');
		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;
		$this->assertNull(pfb_core_unbound('stop'));
		$this->assertSame([], $this->notices());
	}

	public function testAStopWithPfbDnsOffSaysNothing(): void
	{
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);

		pfb_core_stopped();

		$this->assertSame([], $this->notices());
	}

	public function testTurningPfbDnsOffWhileTheServiceIsStoppedGivesUnboundItsPortBack(): void
	{
		// Given the service stopped, with Unbound held aside and the notice standing
		pfb_core_unbound('move');
		pfb_core_stopped();
		$this->assertCount(1, $this->notices(), 'premise: the notice stands');

		// When pfB-DNS is turned off and Core cannot be told
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		config_set_path('unbound/python_script', '');
		$this->assertNotNull(pfb_core_settings_changed(static fn(): array => ['status' => 0, 'body' => NULL, 'error' => 'no socket'], TRUE));

		// Then this process gives Unbound back, and the notice closes
		$this->assertStringNotContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame([], $this->notices());
	}

	public function testACoreThatCannotBeToldLeavesUnboundAsideWhilePfbDnsIsOn(): void
	{
		pfb_core_unbound('move');

		pfb_core_settings_changed(static fn(): array => ['status' => 0, 'body' => NULL, 'error' => 'no socket'], TRUE);

		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls'], 'the move alone');
		$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
	}

	public function testADisabledResolverKeepsTheHookForWhenItIsEnabledAgain(): void
	{
		// Given pfB-DNS on and an apply while the Resolver is disabled
		config_del_path('unbound/enable');
		config_set_path('unbound/python_script', '');
		pfb_dns_resolver_hook_set();
		$this->assertNull(pfb_dns_resolver_takeover(), 'nothing is moved while the Resolver is disabled');

		// When the admin enables it in Services > DNS Resolver, which runs no code of pfBlockerNG's but the hook
		config_set_path('unbound/enable', '');

		// Then that regeneration moves it
		$this->assertFileExists("{$this->dir}/pfb_core_include.inc");
		$this->assertNotNull(pfb_dns_resolver_takeover());
	}

	public function testEveryBootPutsTheHookBackBeforeUnboundStartsWhilePfbDnsIsOn(): void
	{
		// Given /var on disk, as a RAM disk turned on later empties /var/unbound at the very next boot, and the admin's own command
		$restore = '/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache restore';
		config_set_path('system/earlyshellcmd', ['/usr/local/bin/other']);

		// When the hook is named, as each save that turns pfB-DNS on does
		$this->assertTrue(pfb_dns_resolver_hook_set());

		// Then the boot restores it, registered once, and a second call has nothing to write
		$this->assertSame(['/usr/local/bin/other', $restore], config_get_path('system/earlyshellcmd'));
		$this->assertSame([$restore], array_column(config_get_path('installedpackages/shellcmdsettings/config'), 'cmd'));
		$this->assertFalse(pfb_dns_resolver_hook_set());

		// And it goes with pfB-DNS
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame(['/usr/local/bin/other'], config_get_path('system/earlyshellcmd'));
		$this->assertSame([], config_get_path('installedpackages/shellcmdsettings/config'));
	}

	public function testAStoppedStandaloneWithTheResolverDisabledLeavesTheNoticeToo(): void
	{
		$this->standaloneWithoutTheResolver();

		pfb_core_stopped();
		$this->assertSame([PFB_DNS_STOPPED_NOTICE], $this->notices());

		// And a save while it is stopped changes nothing about that; turning pfB-DNS off closes it
		$down = static fn(): array => ['status' => 0, 'body' => NULL, 'error' => 'no socket'];
		pfb_core_settings_changed($down, TRUE);
		$this->assertSame([PFB_DNS_STOPPED_NOTICE], $this->notices());
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		pfb_core_settings_changed($down, TRUE);
		$this->assertSame([], $this->notices());
	}

	public function testAnUnmovedConfIsRegeneratedAlsoWhileUnboundIsNotUpYet(): void
	{
		// Given a later regeneration of one PHP process, which the hook did not see, with its Unbound about to start
		file_put_contents("{$this->dir}/unbound.conf", "server:\n");
		$GLOBALS['pfb_test_service_running']['unbound'] = FALSE;

		$this->assertNull(pfb_core_unbound('start', $held));

		$this->assertTrue($held);
		$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
	}

	public function testRemovingThePackageGivesUnboundItsPortBack(): void
	{
		// Given pfSense's removal, which stops the service while pfB-DNS is still on, and then the disable pass with DNSBL off, which
		// regenerates nothing
		pfb_core_unbound('move');
		pfb_core_stopped();
		$this->assertCount(1, $this->notices(), 'premise: the service stopped with pfB-DNS on');
		$GLOBALS['pfb']['dns_proxy_cert'] = "{$this->dir}/tls.pem";
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		pfb_dns_resolver_hook_set();

		$this->assertTrue(pfb_dns_proxy_deinstall());

		$this->assertStringNotContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertSame([], $this->notices());
	}

	public function testARemovalWhoseDisablePassGotNoLockStillGivesUnboundItsPortBack(): void
	{
		// Given the pass that turned pfBlockerNG off in this process alone, then ran into a lock an Update holds: config.xml keeps the hook
		pfb_core_unbound('move');
		$GLOBALS['pfb']['dns_proxy_cert'] = "{$this->dir}/tls.pem";
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		// and pfSense's regeneration, which asks in a process that reads config.xml
		$GLOBALS['pfb_test_unbound_configure_hook'] = function (): void {
			$moved = config_get_path('unbound/python_script') === 'pfb_core';
			file_put_contents("{$this->dir}/unbound.conf", $moved ? self::MOVED : "server:\n");
		};

		$this->assertTrue(pfb_dns_proxy_deinstall());

		$this->assertStringNotContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
		$this->assertNotSame([], $GLOBALS['pfb_test_write_config_calls'], 'the hook is gone from config.xml, not from this process alone');
	}

	public function testTheBootCommandGoesWithPfbDnsAlsoBesideTheAdminsOwnScript(): void
	{
		// Given pfB-DNS on, then the admin's own script in the hook's slot
		pfb_dns_resolver_hook_set();
		$this->assertCount(1, config_get_path('system/earlyshellcmd'), 'premise: registered');
		config_set_path('unbound/python_script', 'mine');

		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);

		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame([], config_get_path('system/earlyshellcmd'));
		$this->assertSame('mine', config_get_path('unbound/python_script'));
	}

	/** @return array<string, array{0: callable(): mixed}> */
	public static function staleBootCommands(): array
	{
		return ['pfB-DNS off' => [static fn() => PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off)],
			'pfBlockerNG off' => [static fn() => PfbConfig::writeSystem('gen/enable_cb', PfbToggle::Off)],
			'DNSBL on alone, as an earlier version registered it' => [static function (): void {
				PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
				PfbConfig::writeSystem('dnsbl/pfb_dnsbl', PfbToggle::On);
			}]];
	}

	#[DataProvider('staleBootCommands')]
	public function testTheBootCommandOfAnEarlierVersionGoesWhilePfbDnsIsOff(callable $off): void
	{
		config_set_path('system/use_mfs_tmpvar', '');
		config_set_path('system/earlyshellcmd', ['/usr/local/bin/other', '/usr/local/pkg/pfblockerng/pfblockerng.sh dnsbl_cache restore']);
		$off();

		$this->assertTrue(pfb_dns_resolver_hook_set());

		$this->assertSame(['/usr/local/bin/other'], config_get_path('system/earlyshellcmd'));
	}

	public function testTheInstallNamesTheHookBeforeItStartsCore(): void
	{
		// An upgrade's removal pass may have cleared the name; the new Core asks for the move at once, and the next boot needs it
		$install = (string) file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_install.inc');
		$named = strpos($install, "\npfb_dns_resolver_hook_write();");
		$this->assertNotFalse($named);
		$this->assertGreaterThan($named, strpos($install, "mwexec(PFB_DNS_PROXY_RCFILE . ' restart')"));
		$this->assertGreaterThan($named, strpos($install, "restart_service('pfb_core')"));
	}

	/** @return array<string, array{0: string}> */
	public static function requests(): array
	{
		return ['serving in Unbound mode' => ['move'], 'serving in Standalone' => ['stop'], 'not serving' => ['start']];
	}

	/** pfSense's Resolver page deletes python_script at every save with its Python Module off, and its Apply then regenerates without the hook. */
	#[DataProvider('requests')]
	public function testTheOutpostsNextRequestNamesTheHookAgainAfterASaveOfTheResolverPage(string $action): void
	{
		config_del_path('unbound/python_script');
		file_put_contents("{$this->dir}/unbound.conf", "server:\n");
		$GLOBALS['pfb_test_service_running']['unbound'] = $action !== 'stop'; // Standalone has it stopped already

		$this->assertNull(pfb_core_unbound($action));

		$this->assertSame('pfb_core', config_get_path('unbound/python_script'));
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'stored, for the next boot');
		$this->assertFileExists("{$this->dir}/pfb_core_include.inc");
		$this->assertSame([], $this->notices());
		if ($action !== 'stop') {
			$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"), 'and Unbound is moved at once');
		}
		pfb_core_unbound($action);
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'], 'written once');
	}

	public function testAClauseTheAdminPastedIntoCustomOptionsRefusesTheMoveWithAReason(): void
	{
		// Given our marker in the admin's Custom Options, copied from a moved unbound.conf: the hook leaves such a Resolver alone, and the
		// marker is in unbound.conf although nothing moved it
		config_set_path('unbound/custom_options', base64_encode("server:\n" . self::MARKER . "\nverbosity: 1\n"));
		file_put_contents("{$this->dir}/unbound.conf", "server:\n" . self::MARKER . "\n");

		$this->assertStringContainsString('Custom Options', (string) pfb_core_unbound('move'));

		$this->assertSame([PFB_DNS_MOVE_NOTICE], $this->notices());
		$this->assertStringContainsString(self::MARKER, $this->notices('notice')[0]);

		// And the return that follows each refused move does not take it for a moved Resolver: it would restart Unbound every time
		$this->assertNull(pfb_core_unbound('start'));
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls']);
	}

	/** @return array<string, array{0: callable(): mixed}> */
	public static function beforeTheApply(): array
	{
		return ['pfB-DNS on' => [static fn() => NULL], 'then pfB-DNS off' => [static fn() => PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off)]];
	}

	#[DataProvider('beforeTheApply')]
	public function testAMarkerSavedButNotAppliedStillGivesAMovedUnboundItsPortBack(callable $then): void
	{
		// Given Unbound moved by the hook, and a save of the Resolver page with our marker in Custom Options that was not applied
		file_put_contents("{$this->dir}/unbound.conf", self::MOVED);
		config_set_path('unbound/custom_options', base64_encode("server:\n" . self::MARKER . "\n"));
		$then();

		// When the move is refused and the Outpost gives Unbound back, then it returns to its port: pfB-DNS no longer serves
		$this->assertNotNull(pfb_core_unbound('move'));
		$this->assertNull(pfb_core_unbound('start', $held));
		$this->assertFalse($held);
		$this->assertCount(1, $GLOBALS['pfb_test_unbound_configure_calls']);
		$this->assertSame("server:\n", file_get_contents("{$this->dir}/unbound.conf"));
	}

	/** write_config() refuses the write that names the hook, and the read after it finds config.xml as it was: no hook named. */
	private function failTheHookWrite(): void
	{
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
			config_del_path('unbound/python_script');
		};
	}

	public function testAMoveThatCouldNotNameTheHookSaysNothingToTheAdmin(): void
	{
		config_del_path('unbound/python_script');
		$this->failTheHookWrite();
		try {
			$this->assertStringContainsString('not named yet', (string) pfb_core_unbound('move'));
		} finally {
			unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame([], $this->notices(), 'the Outpost asks again: nothing for the admin to do');
	}

	public function testAReturnThatCouldNotNameTheHookIsRefusedSoThatTheOutpostAsksAgain(): void
	{
		// Given the page's save and Apply with Core down, and config.xml that refuses the write naming the hook
		config_del_path('unbound/python_script');
		file_put_contents("{$this->dir}/unbound.conf", "server:\n");
		$this->failTheHookWrite();
		try {
			$this->assertStringContainsString('not named yet', (string) pfb_core_unbound('start'));
		} finally {
			unset($GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_hook']);
		}
		$this->assertSame([], $GLOBALS['pfb_test_unbound_configure_calls'], 'Unbound is not given port 53 meanwhile');

		// When the Outpost asks again
		$this->assertNull(pfb_core_unbound('start', $held));

		$this->assertTrue($held);
		$this->assertStringContainsString(self::MARKER, (string) file_get_contents("{$this->dir}/unbound.conf"));
	}

	public function testTheHookIsNotNamedWhilePfbDnsIsOffOrOverTheAdminsScript(): void
	{
		config_set_path('unbound/python_script', 'mine');
		pfb_dns_resolver_hook_keep();
		$this->assertSame('mine', config_get_path('unbound/python_script'));

		config_del_path('unbound/python_script');
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		pfb_dns_resolver_hook_keep();
		$this->assertSame('', (string) config_get_path('unbound/python_script', ''));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	public function testTheMaintenanceNamesTheHookAfterAResolverSaveThatWasNotApplied(): void
	{
		// Given a save whose Apply never came: nothing regenerated, so nothing asked about Unbound, and the next boot would run no hook
		config_del_path('unbound/python_script');
		$run = static function (bool $updateRuns): void {
			try { // ends at the notice to Core: the rest of the maintenance is not this test's
				pfblockerng_maintenance([], static fn() => throw new LogicException('told'),
					static fn(): array => ['status' => 200, 'body' => ['running' => $updateRuns], 'error' => NULL]);
			} catch (LogicException) {
			}
		};

		// When an Update runs, which names it itself, then not here; at the next run without one it is named
		$run(TRUE);
		$this->assertNull(config_get_path('unbound/python_script'));
		$run(FALSE);
		$this->assertSame('pfb_core', config_get_path('unbound/python_script'));
	}

	/**
	 * config.xml still names the hook when its write failed: pfSense would run what Unbound's user puts at a free name of it. The hook itself
	 * may not stay: config.xml still has pfB-DNS on, so the regeneration that gives Unbound its port back would move it aside again.
	 */
	public function testARemovalThatCannotUnnameTheHookLeavesAnEmptyFileThere(): void
	{
		$GLOBALS['pfb']['dns_proxy_cert'] = "{$this->dir}/tls.pem";
		pfb_dns_resolver_hook_set();
		$hook = "{$this->dir}/pfb_core_include.inc";
		$this->assertFileExists($hook);
		$GLOBALS['pfb']['enable'] = PfbToggle::Off;
		$GLOBALS['pfb_test_write_config_result'] = FALSE;

		$this->assertTrue(pfb_dns_proxy_deinstall());

		$this->assertSame('', @file_get_contents($hook));
	}
}
