<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4599: Core's quarter-hour maintenance lane runs the Outpost's own duties and nothing that decides an Update. Core's
 * scheduler starts the apply of a pending change and the retry of a failed feed, and its apply carries a recorded install
 * lifecycle; the maintenance only tells Core that the settings moved, renews the gateway's certificate file, reads the DNSBL
 * apply entry, records an apply that waits for the window and trims the logs while no Update runs.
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
			'pfb_schedule_hour' => '0', 'pfb_schedule_minute' => '0', 'pfb_quiet_hours' => '',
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

	/** A maintenance run against a stand-in for Core that records its calls; GetUpdate answers that no Update runs. */
	private function maintain(): void
	{
		pfblockerng_maintenance(
			ps_lines: [],
			core_settings: static fn (): ?string => NULL,
			core_call: function (string $method, array $params = []): array {
				$this->calls[] = $method;
				return ['status' => 200, 'body' => ['running' => FALSE, 'update' => NULL, 'log' => '', 'next' => 0], 'error' => NULL];
			}
		);
	}

	private function windowShut(): void
	{
		$start = ((int) date('G') + 12) % 24;
		PfbConfig::writeSystem('gen/pfb_quiet_hours', sprintf('%02d:00-%02d:01', $start, $start));
		$this->assertFalse(pfb_quiet_hours_in_window(time(), (string) PfbConfig::read('gen/pfb_quiet_hours')), 'fixture: now is outside the window');
	}

	public function testAPendingChangeAndAFailedFeedAskCoreForNoUpdate(): void
	{
		pfb_mark_pending_changes();
		pfb_due_ledger_set_pending('cron', $this->dir);
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));
		$this->assertTrue(touch("{$this->dir}/tls.pem"));

		$this->maintain();

		$this->assertFileDoesNotExist("{$this->dir}/tls.pem", 'the certificate refresh works on the test\'s file, never the host\'s');

		$this->assertSame(['GetUpdate'], $this->calls, 'Core starts the apply and the retry itself');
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

		$this->assertSame(['GetUpdate'], $this->calls);
		$this->assertFileExists($record, 'the apply Core starts carries it, and the apply drops it');
	}

	public function testAPendingChangeOutsideTheWindowIsRecordedAsWaiting(): void
	{
		$this->windowShut();
		pfb_mark_pending_changes();
		pfb_sync_apply_record('failed', 'an earlier apply', $this->dir, TRUE);

		$this->maintain();

		$apply = pfb_sync_receive_state_read($this->dir)['apply'];
		$this->assertSame(['waiting', 'outside the apply window'], [$apply['outcome'], $apply['reason']]);
	}

	public function testInsideTheWindowNoWaitingIsRecorded(): void
	{
		pfb_mark_pending_changes();
		pfb_sync_apply_record('failed', 'an earlier apply', $this->dir, TRUE);

		$this->maintain();

		$this->assertSame('failed', pfb_sync_receive_state_read($this->dir)['apply']['outcome']);
	}
}
