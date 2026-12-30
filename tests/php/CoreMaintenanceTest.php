<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4599: Core's quarter-hour maintenance lane runs the Outpost's own duties and nothing that decides an Update. Core's
 * scheduler starts the apply of a pending change and the retry of a failed feed, and its apply carries a recorded install
 * lifecycle; the maintenance only tells Core that the settings moved, renews the gateway's certificate file, reads the DNSBL
 * apply entry and trims the logs while no Update runs.
 */
#[CoversFunction('pfblockerng_maintenance')]
final class CoreMaintenanceTest extends TestCase
{
	private string $dir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	private mixed $originalG = NULL;
	/** @var list<string> the methods the maintenance called on Core, in order */
	private array $calls = [];

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->originalG = $GLOBALS['g'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_maintenance_' . getmypid() . '_' . bin2hex(random_bytes(6));
		foreach (['state', 'deny', 'match', 'permit', 'native', 'original', 'dnsbl'] as $sub) {
			mkdir("{$this->dir}/{$sub}", 0755, TRUE);
		}
		$pfb = &$GLOBALS['pfb'];
		$pfb['dbdir'] = $this->dir;
		$pfb['outpostdir'] = $this->dir;
		$pfb['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$pfb['schedule_state_dir'] = "{$this->dir}/state";
		$pfb['runlog'] = "{$this->dir}/run.log";
		$pfb['extraslog'] = "{$this->dir}/extras.log";
		$pfb['log'] = "{$this->dir}/pfb.log";
		$pfb['logdir'] = $this->dir;
		$pfb['errlog'] = "{$this->dir}/error.log";
		$pfb['denydir'] = "{$this->dir}/deny";
		$pfb['matchdir'] = "{$this->dir}/match";
		$pfb['permitdir'] = "{$this->dir}/permit";
		$pfb['nativedir'] = "{$this->dir}/native";
		$pfb['origdir'] = "{$this->dir}/original";
		$pfb['dnsdir'] = "{$this->dir}/dnsbl";
		$pfb['dns_proxy_cert'] = "{$this->dir}/tls.pem";	// the maintenance's certificate refresh removes the host's otherwise
		$pfb['dns_proxy_cert_legacy'] = "{$this->dir}/pfb_dns_cert.pem";
		$pfb['enable'] = PfbToggle::On;
		$pfb['unbound_py_sources'] = '';
		unset($pfb);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		config_set_path('installedpackages/pfblockerng/config/0', [
			'skipfeed' => '0', 'pfb_scheduled_feed_updates' => 'on', 'pfb_schedule_weekday' => '7',
			'pfb_schedule_hour' => '0', 'pfb_schedule_minute' => '0',
		]);
		config_set_path('installedpackages/pfblockernglistsv4/config', [[
			'aliasname' => 'Test', 'action' => 'Deny_Inbound', 'cron' => 'EveryDay', 'schedule_override' => '',
			'row' => [['header' => 'feed', 'url' => 'https://example.test/feed', 'state' => 'Enabled']],
		]]);
		config_set_path('installedpackages/pfblockernglistsv6/config', []);
		config_set_path('installedpackages/pfblockerngdnsbl/config', []);
		config_set_path('installedpackages/pfblockerngdnsblsettings/config/0', ['pfb_dnsvip4' => '', 'pfb_dnsvip6' => '', 'pfb_dnsport' => '8081', 'pfb_dnsport_ssl' => '8443']);
		config_set_path('installedpackages/pfblockerngglobal/pfbextdns', '8.8.8.8');
		$GLOBALS['g']['unbound_chroot_path'] = '/var/unbound';
		$this->calls = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		$GLOBALS['g'] = $this->originalG;
		unset($GLOBALS['pfb_test_logger_calls']);
		rmdir_recursive($this->dir);
	}

	/** A maintenance run against a stand-in for Core that records its calls; $running is whether GetUpdate answers that an Update runs. */
	private function maintain(bool $running = FALSE): void
	{
		pfblockerng_maintenance(
			ps_lines: [],
			core_settings: static fn (): ?string => NULL,
			core_call: function (string $method, array $params = []) use ($running): array {
				$this->calls[] = $method;
				return ['status' => 200, 'body' => ['running' => $running, 'update' => NULL, 'log' => '', 'next' => 0], 'error' => NULL];
			}
		);
	}

	/** Issue #6430: the setting New version check promises a check in the background, and the maintenance is what runs in the background. */
	public function testTheMaintenanceAsksForTheVersionCheckOnceAndLast(): void
	{
		$steps = [];
		pfblockerng_maintenance(
			ps_lines: [],
			core_settings: static fn (): ?string => NULL,
			core_call: static function (string $method, array $params = []) use (&$steps): array {
				$steps[] = $method;
				return ['status' => 200, 'body' => [], 'error' => NULL];
			},
			software_check: static function () use (&$steps): void {
				$steps[] = 'version check';
			}
		);
		$this->assertSame(['version check'], array_keys($steps, 'version check') === [count($steps) - 1] ? ['version check'] : $steps,
			'once, and after every call to Core: a repository that does not answer holds the check for minutes');
	}

	/** Its text goes to the log too, and is filed again when it changes, so a change of the UI's language must not change it. */
	public function testTheNoticeAboutTheCountryDataIsInEnglish(): void
	{
		$english = [];
		pfblockerng_maintenance(
			ps_lines: [],
			core_settings: static fn (): ?string => NULL,
			core_call: static function (string $method, array $params = []) use (&$english): array {
				$english[$method] = isset($GLOBALS['pfb_text_english']);
				return ['status' => 200, 'body' => [], 'error' => NULL];
			}
		);
		$this->assertTrue($english['GetUpdateFailures'], 'what the notice is made of');
		$this->assertFalse(isset($GLOBALS['pfb_text_english']), 'the maintenance leaves the language as it was');
	}

	/** @return array<string, array{bool, list<string>}> whether Core reports an Update running, the VIP rows the run leaves */
	public static function vipUpkeeps(): array
	{
		return ['no Update runs' => [FALSE, ['pfB_DNS_LISTEN_VIP_v4']], 'an Update runs: its write_config() is not raced' => [TRUE, []]];
	}

	#[DataProvider('vipUpkeeps')]
	public function testTheMaintenanceKeepsTheResolverVipsAsTheSettingsSayWithNoUpdate(bool $running, array $vips): void
	{
		// Given Resolver addresses on with an automatic IPv4 VIP that no VIP row backs yet (an HA receive, a save whose VIP write
		// failed, a DHCP server added since): issue #4798, the Update no longer applies them
		$doubles = ['pfb_test_vip_list', 'pfb_test_configured_subnets', 'pfb_test_interface_ip', 'pfb_test_configured_ipv6', 'pfb_test_interfaces',
			'pfb_test_interface_info', 'pfb_test_write_config_calls', 'pfb_test_unbound_configure_calls', 'pfb_test_dhcpd_configure_calls'];
		$saved = [];
		foreach ($doubles as $name) {
			$saved[$name] = [array_key_exists($name, $GLOBALS), $GLOBALS[$name] ?? NULL];
		}
		try {
			$GLOBALS['pfb_test_vip_list'] = $GLOBALS['pfb_test_configured_subnets'] = $GLOBALS['pfb_test_write_config_calls'] = [];
			$GLOBALS['pfb_test_interface_ip'] = ['lan' => '192.0.2.1', 'lo0' => '127.0.0.1'];
			$GLOBALS['pfb_test_configured_ipv6'] = ['lan' => '2001:db8::1', 'lo0' => '::1'];
			$GLOBALS['pfb_test_interfaces'] = ['lan' => 'LAN'];
			$GLOBALS['pfb_test_interface_info'] = ['lan' => ['status' => 'up', 'enable' => TRUE]];
			PfbConfig::write('gen/pfb_dns_listen_vip', 'on');
			PfbConfig::write('gen/pfb_dns_listen_vip4', 'auto');
			$this->assertSame([], config_get_path('virtualip/vip', []), 'before: no VIP row');

			// When the quarter-hour maintenance runs
			$this->maintain($running);

			// Then the automatic VIP exists, recorded as the package's, unless an Update runs: the next run makes it then
			$this->assertSame($vips, array_column(config_get_path('virtualip/vip', []), 'descr'));
			$this->assertSame(config_get_path('virtualip/vip/0/subnet'), json_decode((string) PfbConfig::read('gen/pfb_dns_listen_added'), TRUE)['vip4'][0] ?? NULL,
			    'what the package records is what exists');
		} finally {
			foreach ($saved as $name => [$existed, $value]) {
				if ($existed) {
					$GLOBALS[$name] = $value;
				} else {
					unset($GLOBALS[$name]);
				}
			}
		}
	}

	public function testAnUpdateThatStartsDuringTheMaintenanceDefersTheLogTrim(): void
	{
		// Given no Update as the run starts, and a log over its line cap
		PfbConfig::writeSystem('gen/log_max_log', '3');
		$this->assertNotFalse(file_put_contents("{$this->dir}/pfb.log", "l1\nl2\nl3\nl4\nl5\n"));
		$running = FALSE;

		// When Core starts an Update while the run tells it that the settings moved
		pfblockerng_maintenance(
			ps_lines: [],
			core_settings: static function () use (&$running): ?string {
				$running = TRUE;
				return NULL;
			},
			core_call: static function () use (&$running): array {
				return ['status' => 200, 'body' => ['running' => $running], 'error' => NULL];
			}
		);

		// Then the log that Update writes is left alone
		$this->assertSame("l1\nl2\nl3\nl4\nl5\n", file_get_contents("{$this->dir}/pfb.log"));
	}

	public function testAPendingChangeAndAFailedFeedAskCoreForNoUpdate(): void
	{
		pfb_mark_pending_changes();
		pfb_due_ledger_set_pending('cron', $this->dir);
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));
		$this->assertTrue(touch("{$this->dir}/tls.pem"));

		$this->maintain();

		$this->assertFileDoesNotExist("{$this->dir}/tls.pem", 'the certificate refresh works on the test\'s file, never the host\'s');

		$this->assertSame(['GetFeedCatalog', 'GetUpdateFailures', 'GetUpdate'], $this->calls, 'Core starts the apply and the retry itself');
		$this->assertTrue(pfb_core_update_pending_apply(), 'the change still waits for the apply Core starts');
		$this->assertFileExists("{$this->dir}/original/feed_v4.fail");
	}

	public function testARecordedInstallLifecycleIsLeftForCoresApply(): void
	{
		$conflict = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'upgrade'));
		$this->assertFileExists($record, 'before: the resync left its lifecycle for the next apply');

		$this->maintain();

		$this->assertSame(['GetFeedCatalog', 'GetUpdateFailures', 'GetUpdate'], $this->calls);
		$this->assertFileExists($record, 'the apply Core starts carries it, and the apply drops it');
	}

	public function testAPendingChangeLeavesTheApplyRecordAsItIs(): void
	{
		pfb_mark_pending_changes();
		pfb_sync_apply_record('failed', 'an earlier apply', $this->dir, TRUE);

		$this->maintain();

		$this->assertSame('failed', pfb_sync_receive_state_read($this->dir)['apply']['outcome']);
	}
}
