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
#[CoversFunction('pfb_core_unbound')]
#[CoversFunction('pfb_core_stopped')]
#[CoversFunction('pfb_core_settings_changed')]
final class DnsResolverTakeoverTest extends TestCase
{
	private const MARKER = '# pfBlockerNG DNS proxy';

	private array $saved = [];
	private string $dir;

	protected function setUp(): void
	{
		$this->saved = [$GLOBALS['config'] ?? NULL, $GLOBALS['pfb'] ?? NULL, $GLOBALS['pfb_test_interface_ip'] ?? NULL,
			$GLOBALS['pfb_test_service_running'] ?? NULL];
		$this->dir = sys_get_temp_dir() . '/pfb_takeover_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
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
		$GLOBALS['pfb_test_unbound_configure_hook'] = function (): void {
			file_put_contents("{$this->dir}/unbound.conf", pfb_dns_resolver_takeover() === NULL ? "server:\n" : "server:\n" . self::MARKER . "\n");
		};
	}

	protected function tearDown(): void
	{
		[$GLOBALS['config'], $GLOBALS['pfb'], $GLOBALS['pfb_test_interface_ip'], $GLOBALS['pfb_test_service_running']] = $this->saved;
		unset($GLOBALS['pfb_test_file_notices'], $GLOBALS['pfb_test_unbound_configure_calls'], $GLOBALS['pfb_test_unbound_configure_hook'], $GLOBALS['pfb_test_booting']);
		rmdir_recursive($this->dir);
	}

	/** @return list<string> */
	private function notices(string $key = 'id'): array
	{
		return array_values(array_column($GLOBALS['pfb_test_file_notices'], $key));
	}

	public function testTheTakeoverNamesEveryInterfacePfbDnsServesAndUnboundsBackend(): void
	{
		// Given DoT on for OPT3 beside plain DNS on LAN and OPT2, and DoH off with a list of its own
		config_set_path('installedpackages/pfblockerngdnssettings/config/0/pfb_dns_dot', 'on');
		PfbConfig::write('dns/pfb_dns_dot_interface', 'lan,opt3');
		PfbConfig::write('dns/pfb_dns_doh_interface', 'opt4');

		// Then the hook is told each interface once, for pfSense's grants, and the loopback pair
		$this->assertSame(['wanted' => TRUE, 'takeover' => ['interfaces' => ['lan', 'opt2', 'opt3'], 'port' => '5353', 'loopback' => '127.0.0.1']],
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

	public function testTheHookIsStagedWhilePfbDnsIsWantedAndGoesWithIt(): void
	{
		// Given pfB-DNS on and DNSBL off
		config_set_path('unbound/python_script', '');
		$hook = "{$this->dir}/pfb_core_include.inc";

		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame('pfb_core', config_get_path('unbound/python_script'));
		$this->assertFileEquals(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfb_core_include.inc', $hook);

		// When pfB-DNS is turned off, then neither the name nor the file is left
		PfbConfig::writeSystem('dns/pfb_dns', PfbToggle::Off);
		$this->assertTrue(pfb_dns_resolver_hook_set());
		$this->assertSame('', config_get_path('unbound/python_script'));
		$this->assertFileDoesNotExist($hook);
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
}
