<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3941: the tick keeps the Outpost's duties and asks Core to run what only the Outpost can tell is due
 * (docs/misc/core-api-protocol.md, StartUpdate):
 *   - a pending change inside the apply window is one `StartUpdate` of trigger `apply`; outside it the tick only says it is
 *     deferred, and the apply record says waiting;
 *   - a `*.fail` marker of an enabled feed is one trigger `retry`;
 *   - nothing pending, nothing failed: no call; Core refusing (`conflict`) is a logged skip, Core unreachable a logged notice,
 *     and nothing is ever run in this process instead;
 *   - the tick no longer reads or writes the schedule state or the schedule cache.
 */
#[CoversFunction('pfblockerng_tick')]
final class TickCoreUpdateTest extends TestCase
{
	private string $dir = '';
	private mixed $originalPfb = NULL;
	private mixed $originalConfig = NULL;
	/** @var list<array{0: string, 1: array}> every call the tick made to Core */
	private array $calls = [];
	/** @var array{status: int, body: ?array, error: ?string} what StartUpdate answers */
	private array $answer = ['status' => 200, 'body' => [], 'error' => NULL];
	private int $reconciles = 0;
	/** @var ?Closure(): void what happens on the box while Core is asked for an Update */
	private ?Closure $whileAsked = NULL;

	protected function setUp(): void
	{
		$this->originalPfb = $GLOBALS['pfb'];
		$this->originalConfig = $GLOBALS['config'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_tick_core_' . getmypid() . '_' . bin2hex(random_bytes(6));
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
		$this->answer = ['status' => 200, 'body' => [], 'error' => NULL];
		$this->reconciles = 0;
		$this->whileAsked = NULL;
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->originalPfb;
		$GLOBALS['config'] = $this->originalConfig;
		unset($GLOBALS['pfb_test_logger_calls']);
		rmdir_recursive($this->dir);
	}

	/** A tick against a stand-in for Core that records its calls; only the Update requests are answered with $this->answer. */
	private function tick(): void
	{
		pfblockerng_tick(
			ps_lines: [],
			ss_refresh: static fn (): bool => TRUE,
			apply_reconcile: function (): void {
				$this->reconciles++;
			},
			core_settings: static fn (): ?string => NULL,
			core_call: function (string $method, array $params = []): array {
				$this->calls[] = [$method, $params];
				if ($method === 'StartUpdate' && $this->whileAsked !== NULL) {
					($this->whileAsked)();
				}
				return $method === 'StartUpdate' ? $this->answer
					: ['status' => 200, 'body' => ['running' => FALSE, 'update' => NULL, 'log' => '', 'next' => 0], 'error' => NULL];
			}
		);
	}

	/** @return list<string> the triggers the tick asked Core for, in order */
	private function started(): array
	{
		$out = [];
		foreach ($this->calls as [$method, $params]) {
			if ($method === 'StartUpdate') {
				$out[] = $params['trigger'];
			}
		}
		return $out;
	}

	/** @return list<string> */
	private function logged(): array
	{
		return array_column($GLOBALS['pfb_test_logger_calls'] ?? [], 'message');
	}

	private function windowShut(): void
	{
		$start = ((int) date('G') + 12) % 24;
		PfbConfig::writeSystem('gen/pfb_quiet_hours', sprintf('%02d:00-%02d:01', $start, $start));
		$this->assertFalse(pfb_quiet_hours_in_window(time(), (string) PfbConfig::read('gen/pfb_quiet_hours')), 'fixture: now is outside the window');
	}

	public function testTheProductionPhpIsWhatTheNestedVerbsRun(): void
	{
		$this->assertSame('/usr/local/bin/php', $GLOBALS['pfb']['php']);
	}

	public function testAPendingChangeInsideTheWindowAsksCoreForOneApplyWithARequestId(): void
	{
		pfb_mark_pending_changes();

		$this->tick();

		$this->assertSame(['apply'], $this->started());
		$params = array_values(array_filter($this->calls, static fn (array $c): bool => $c[0] === 'StartUpdate'))[0][1];
		$this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/D', $params['requestId']);
		$this->assertSame(['requestId', 'trigger'], array_keys($params), 'an apply names no scope and no force');
	}

	public function testALedgerPendingApplyAloneAsksCoreForAnApplyAndEachTickMakesItsOwnRequestId(): void
	{
		$this->assertFalse(pfb_pending_changes(), 'before-state: no marker');
		$this->assertTrue(pfb_due_ledger_set_pending('cron', $this->dir));

		$this->tick();
		$this->tick();

		$ids = [];
		foreach ($this->calls as [$method, $params]) {
			if ($method === 'StartUpdate') {
				$ids[] = $params['requestId'];
			}
		}
		$this->assertCount(2, $ids);
		$this->assertNotSame($ids[0], $ids[1], 'a repeat of one request would replay the first answer');
	}

	public function testAPendingChangeOutsideTheWindowIsDeferredAndRecordedAsWaitingWithNoCall(): void
	{
		$this->windowShut();
		pfb_mark_pending_changes();
		pfb_sync_apply_record('failed', 'an earlier apply', $this->dir, TRUE);

		$this->tick();

		$this->assertSame([], $this->started());
		$this->assertContains('Tick: feed cron deferred (outside apply window).', $this->logged());
		$apply = pfb_sync_receive_state_read($this->dir)['apply'];
		$this->assertSame('waiting', $apply['outcome']);
		$this->assertSame('outside the apply window', $apply['reason']);
	}

	public function testAFailMarkerOfAnEnabledFeedAsksCoreForARetry(): void
	{
		$this->tick();
		$this->assertSame([], $this->started(), 'before-state: nothing failed, nothing pending, no call');

		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));
		$this->tick();

		$this->assertSame(['retry'], $this->started());
	}

	public function testAFailMarkerOfAnEnabledDnsblFeedAsksCoreForARetry(): void
	{
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'TestDnsbl', 'action' => 'unbound', 'cron' => 'EveryDay', 'schedule_override' => '',
			'row' => [['header' => 'dfeed', 'url' => 'https://example.test/dfeed', 'state' => 'Enabled']],
		]]);
		$this->tick();
		$this->assertSame([], $this->started(), 'before-state: nothing failed, nothing pending, no call');

		$this->assertTrue(touch("{$this->dir}/dnsbl/dfeed.fail"));
		$this->tick();

		$this->assertSame(['retry'], $this->started());
	}

	public function testAnIpMarkerNamedLikeAnEnabledDnsblFeedAsksNothing(): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config/0/action', 'Disabled');
		config_set_path('installedpackages/pfblockerngdnsbl/config', [[
			'aliasname' => 'TestDnsbl', 'action' => 'unbound', 'cron' => 'EveryDay', 'schedule_override' => '',
			'row' => [['header' => 'feed_v4', 'url' => 'https://example.test/dfeed', 'state' => 'Enabled']],
		]]);
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));
		$this->tick();

		$this->assertSame([], $this->started(), "the IP feed's marker is not the DNSBL feed feed_v4's");
	}

	public function testAFailMarkerTheFeedStageDoesNotKeepAsksNothing(): void
	{
		// The PHP pass kept an IP feed's marker in its action's folder; Core's feed stage never reads or removes one there, so
		// a retry for it would be asked on every tick and run nothing.
		$this->assertTrue(touch("{$this->dir}/deny/feed_v4.fail"));

		$this->tick();

		$this->assertSame([], $this->started());
	}

	public function testAFailMarkerOfADisabledFeedStaysDormant(): void
	{
		config_set_path('installedpackages/pfblockernglistsv4/config/0/action', 'Disabled');
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));

		$this->tick();

		$this->assertSame([], $this->started());
	}

	public function testAPendingChangeInsideTheWindowIsOneApplyEvenWithAFailMarker(): void
	{
		pfb_mark_pending_changes();
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));

		$this->tick();

		$this->assertSame(['apply'], $this->started(), 'Core runs one Update at a time: the retry waits for the next tick');
	}

	public function testAPendingChangeOutsideTheWindowDoesNotHoldBackARetry(): void
	{
		$this->windowShut();
		pfb_mark_pending_changes();
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));

		$this->tick();

		$this->assertSame(['retry'], $this->started());
		$this->assertContains('Tick: feed cron deferred (outside apply window).', $this->logged());
	}

	/** @return array<string, mixed> the parameters of the tick's StartUpdate calls, the requestId left out */
	private function startParams(): array
	{
		$out = [];
		foreach ($this->calls as [$method, $params]) {
			if ($method === 'StartUpdate') {
				unset($params['requestId']);
				$out[] = $params;
			}
		}
		return $out;
	}

	/**
	 * #3977: a package resync that Core keeps answering `conflict` (its own Update runs longer than the resync's short retry)
	 * records the install lifecycle; the tick's next pending apply carries it, and the record goes once Core admits that apply.
	 */
	public function testAResyncCoreKeptRefusingHandsItsInstallLifecycleToTheNextApply(): void
	{
		$conflict = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'upgrade'));
		$this->assertFileExists($record, 'the resync left its lifecycle for the next apply');

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'upgrade']], $this->startParams());
		$this->assertFileDoesNotExist($record, 'admitted: the hooks fire once, in that Update');
	}

	public function testARecordedLifecycleStaysWhileCoreDoesNotAdmitTheApply(): void
	{
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->answer = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$this->assertNotNull(pfb_resync_update_start(fn (): array => $this->answer, static function (): void {}, 'install', 'install'));
		$this->answer = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'install']], $this->startParams());
		$this->assertFileExists($record, 'not admitted: the next apply carries it');
	}

	/** A record Core would refuse must not hold back every apply: it is read as none, and goes with the admitted apply. */
	public function testARecordThatIsNotALifecycleIsReadAsNone(): void
	{
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		pfb_mark_pending_changes();
		foreach (['not json', '{"lifecycle":"uninstall"}', '{"lifecycle":"install","pkgOp":"bogus"}', '["install"]'] as $content) {
			file_put_contents($record, $content);
			$this->calls = [];

			$this->tick();

			$this->assertSame([['trigger' => 'apply']], $this->startParams(), $content);
			$this->assertFileDoesNotExist($record, $content);
		}
	}

	/**
	 * #3977: the record waits for an Update that carries it. Another Update that settles the resync's pending change does not
	 * consume it: the next tick still starts an apply carrying the install lifecycle, and the record goes only once Core
	 * admits that apply.
	 */
	public function testARecordWhoseChangeAnotherUpdateSettledStillReachesTheNextApply(): void
	{
		$conflict = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'upgrade'));
		pfb_settle_pending_changes(pfb_pending_changes_token());	// another Update applied the resync's change
		$this->assertFalse(pfb_pending_changes(), 'before-state: nothing is pending once it settled');
		$whileAsked = [];
		$this->whileAsked = function () use ($record, &$whileAsked): void {
			$whileAsked[] = is_file($record);
		};

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'upgrade']], $this->startParams());
		$this->assertSame([TRUE], $whileAsked, 'the record is still there while Core is asked');
		$this->assertFileDoesNotExist($record, 'admitted: the hooks fire once, in that Update');
	}

	/** #3977: a recorded lifecycle alone, with nothing pending, starts the apply that carries it. */
	public function testARecordWithNothingPendingStartsTheApply(): void
	{
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		file_put_contents($record, '{"lifecycle":"install","pkgOp":"install"}');
		$this->assertFalse(pfb_pending_changes(), 'fixture: nothing is pending');

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'install']], $this->startParams());
		$this->assertFileDoesNotExist($record, 'admitted: the hooks fire once, in that Update');
	}

	/**
	 * #3977: a save after the resync re-marks the change, but no Update has applied it yet: the record still waits for the
	 * apply, which carries it.
	 */
	public function testASaveAfterTheResyncKeepsItsLifecycleForTheApply(): void
	{
		$conflict = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'upgrade'));
		pfb_mark_pending_changes();	// a save before the tick: the marker holds another token now

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'upgrade']], $this->startParams());
		$this->assertFileDoesNotExist($record, 'admitted: the hooks fire once, in that Update');
	}

	/**
	 * #3977: a resync that records its lifecycle while the tick asks Core for the apply (between the tick's read and its
	 * removal) keeps that record: the admitted apply carried the earlier one only.
	 */
	public function testARecordWrittenWhileTheTickAsksForTheApplySurvivesItsAdmission(): void
	{
		$conflict = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'upgrade'));
		$this->whileAsked = function () use ($conflict): void {
			$this->whileAsked = NULL;
			$this->assertNotNull(pfb_resync_update_start(static fn (): array => $conflict, static function (): void {}, 'install', 'reinstall'));
		};

		$this->tick();

		$this->assertSame([['trigger' => 'apply', 'lifecycle' => 'install', 'pkgOp' => 'upgrade']], $this->startParams());
		$this->assertFileExists($record, 'the record written while Core was asked is not the one the apply carried');
		$this->assertSame('reinstall', json_decode((string) file_get_contents($record), TRUE)['pkgOp'] ?? NULL);
	}

	/** #3977: a record that cannot be read is discarded, and the log says so. */
	public function testAnUnreadableRecordIsDiscardedWithALogLine(): void
	{
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		file_put_contents($record, 'not json');
		pfb_mark_pending_changes();

		$this->tick();

		$this->assertSame([['trigger' => 'apply']], $this->startParams());
		$this->assertFileDoesNotExist($record);
		$this->assertNotEmpty(array_filter($this->logged(), static fn (string $m): bool => str_contains($m, 'install lifecycle') && str_contains($m, 'unreadable')),
			'the discarded record is logged: ' . implode(' | ', $this->logged()));
	}

	/** #3977: outside the apply window the recorded lifecycle waits for the apply; the retry the tick asks for carries none. */
	public function testARetryCarriesNoRecordedLifecycle(): void
	{
		$record = "{$this->dir}/pfb_resync_lifecycle.json";
		file_put_contents($record, '{"lifecycle":"install","pkgOp":"install"}');
		$this->windowShut();
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));

		$this->tick();

		$this->assertSame([['trigger' => 'retry']], $this->startParams());
		$this->assertFileExists($record, 'the lifecycle waits for the apply of the resync\'s pending change');
	}

	public function testACoreThatRefusesBecauseAnUpdateRunsIsALoggedSkipAndNothingRunsHere(): void
	{
		pfb_mark_pending_changes();
		$this->answer = ['status' => 409, 'body' => ['error' => ['code' => 'conflict', 'message' => 'an Update is running']], 'error' => NULL];

		$this->tick();

		$this->assertSame(['apply'], $this->started());
		$this->assertTrue(pfb_pending_changes(), 'the marker stays for the next tick');
		$logged = array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'an Update is running'));
		$this->assertCount(1, $logged);
		$this->assertSame(LOG_INFO, array_values($logged)[0]['priority'], 'a skip is information, not a problem');
		$this->assertFileDoesNotExist("{$this->dir}/spawns");
	}

	public function testACoreThatDoesNotAnswerIsALoggedNoticeAndNothingRunsHere(): void
	{
		pfb_mark_pending_changes();
		$this->answer = ['status' => 0, 'body' => NULL, 'error' => 'could not connect to the Core API socket'];

		$this->tick();

		$this->assertSame(['apply'], $this->started());
		$logged = array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'could not connect'));
		$this->assertCount(1, $logged, 'the reason is logged once');
		$this->assertSame(LOG_NOTICE, array_values($logged)[0]['priority']);
		$this->assertTrue(pfb_pending_changes(), 'nothing was applied locally');
		$this->assertFileDoesNotExist("{$this->dir}/spawns");
	}

	/**
	 * The tick judges Core's answer by the same rule as the Update page (pfb_update_core_failure()): only a 200 with a reply object
	 * started the Update. An HTTP 200 whose body is no JSON object is Core's answer gone wrong, not an Update that started.
	 */
	public function testAReplyThatIsNoJsonObjectIsALoggedNoticeNotAnUpdateThatStarted(): void
	{
		pfb_mark_pending_changes();
		$this->answer = ['status' => 200, 'body' => NULL, 'error' => 'the Core API reply is not a JSON object'];

		$this->tick();

		$this->assertSame(['apply'], $this->started());
		$logged = array_values(array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'the Core API reply is not a JSON object')));
		$this->assertCount(1, $logged, 'the reason is logged once');
		$this->assertSame(LOG_NOTICE, $logged[0]['priority']);
		$this->assertStringContainsString('nothing was run', $logged[0]['message']);
		$this->assertNotContains('Tick: asked Core to start the apply Update.', $this->logged(), 'an answer that is no answer started nothing');
	}

	public function testARefusalWithNoMessageNamesTheHttpStatus(): void
	{
		pfb_mark_pending_changes();
		$this->answer = ['status' => 500, 'body' => [], 'error' => NULL];

		$this->tick();

		$logged = array_values(array_filter($GLOBALS['pfb_test_logger_calls'], static fn (array $c): bool => str_contains($c['message'], 'the Core API answered 500')));
		$this->assertCount(1, $logged);
		$this->assertSame(LOG_NOTICE, $logged[0]['priority']);
	}

	public function testTheTickTouchesNeitherTheScheduleStateNorTheScheduleCacheAndStillRunsItsOwnDuties(): void
	{
		// Given a group a scheduler would plan, and no state and no cache anywhere
		$this->assertSame([], glob("{$this->dir}/state/*") ?: []);

		// When the tick runs with a marker, a failure and every Outpost job due
		pfb_mark_pending_changes();
		$this->assertTrue(touch("{$this->dir}/original/feed_v4.fail"));
		$this->tick();

		// Then it wrote no schedule state, no cache entry for the schedule, and ran apply reconciliation
		$this->assertSame([], glob("{$this->dir}/state/pfb_schedule_state.json*") ?: [], 'no schedule state');
		$ledger = is_file("{$this->dir}/pfb_due_ledger.json") ? json_decode((string) file_get_contents("{$this->dir}/pfb_due_ledger.json"), TRUE) : [];
		$this->assertSame([], array_values(array_filter(array_keys($ledger), static fn (string $k): bool => $k === 'cron' || str_starts_with($k, 'extra:') || $k === '_meta')), 'no schedule entry in the ledger');
		$this->assertSame(1, $this->reconciles, 'apply reconciliation is the Outpost\'s and still runs');
		$this->assertFileDoesNotExist("{$this->dir}/state/pfb_schedule_dispatch.lock", 'the tick takes no dispatcher lock: it runs no pass');
	}
}
