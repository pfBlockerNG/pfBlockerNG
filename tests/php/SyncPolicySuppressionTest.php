<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Issue #3452 — received-digest suppression of the automatic send, and its end by a Sync-page
 * save (docs/specs/xmlrpc-per-field-sync.md, "Apply on receive and authority", acceptance 11).
 * Issue #3674 — in a legacy scope the suppression holds only while the legacy payload is as accepted.
 *
 * The accepted digest is produced by a real policy receive through pfblockerng_plugin_xmlrpc_recv()
 * applied the way core's xmlrpc.php applies it. The Sync page cannot be require()d off-appliance,
 * so its real save branch is eval-extracted from the source; exit/header are the only edits.
 */
#[CoversFunction('pfblockerng_plugin_xmlrpc_send')]
#[CoversFunction('pfblockerng_sync_on_changes')]
#[CoversFunction('pfb_sync_receive_suppressed')]
#[CoversFunction('pfb_sync_receive_accepted_clear')]
final class SyncPolicySuppressionTest extends TestCase
{
	private string $dir;
	private mixed $savedConfig;
	private mixed $savedPfb;
	private mixed $savedPost;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb    = $GLOBALS['pfb'] ?? NULL;
		$this->savedPost   = $_POST;

		$this->dir = sys_get_temp_dir() . '/pfb_sync_suppress_' . bin2hex(random_bytes(6));
		mkdir($this->dir, 0700);
		$GLOBALS['pfb']['dbdir']          = $this->dir;
		$GLOBALS['pfb']['outpostdir']          = $this->dir;
		$GLOBALS['pfb']['log']            = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['pending_marker'] = "{$this->dir}/pfb_pending_changes";
		$GLOBALS['pfb_test_logger_calls'] = [];
		unset($GLOBALS['pfb_test_xmlrpc_connection'], $GLOBALS['pfb_test_xmlrpc_connections'], $GLOBALS['pfb_test_xmlrpc_calls']);
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		foreach (glob("{$this->dir}/*") ?: [] as $file) {
			unlink($file);
		}
		rmdir($this->dir);

		$GLOBALS['config'] = $this->savedConfig;
		if ($this->savedConfig === NULL) {
			unset($GLOBALS['config']);
		}
		$GLOBALS['pfb'] = $this->savedPfb;
		if ($this->savedPfb === NULL) {
			unset($GLOBALS['pfb']);
		}
		$_POST = $this->savedPost;
		unset($GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_xmlrpc_connection'], $GLOBALS['pfb_test_xmlrpc_connections'], $GLOBALS['pfb_test_xmlrpc_calls']);
		pfb_sync_receive_changed(FALSE);
	}

	// ---- fixtures ----------------------------------------------------------------------

	/** @return array<string,mixed> */
	private static function alpha(string $action): array
	{
		return [
			'aliasname' => 'Alpha', 'action' => $action, 'cron' => 'EveryDay', 'agateway_in' => 'LOCAL-SENTINEL-gw',
			'item' => [0 => ['kind' => 'country', 'state' => 'Enabled', 'code' => 'NL']],
		];
	}

	/** The node stores its own Sync section, $mode and $scope, plus a Deny_Inbound list. */
	private function seedNode(string $scope, string $mode = 'auto'): void
	{
		$GLOBALS['config'] = ['installedpackages' => [
			'pfblockernggroupsv4' => ['config' => [0 => self::alpha('Deny_Inbound')]],
			'pfblockerngsync'    => ['config' => [0 => [
				'varsynconchanges' => $mode, 'varsynctimeout' => '5', 'syncscope' => $scope,
				'row' => [0 => [
					'varsyncdestinenable' => 'on', 'varsyncipaddress' => '192.0.2.10', 'varsyncport' => '443',
					'varsyncpassword' => 'target-pass', 'varsyncprotocol' => 'https', 'varsyncusername' => 'admin',
				]],
			]]],
		]];
	}

	/** A real accepted policy receive (action Deny_Inbound -> Alias_Native), applied as core does. */
	private function acceptPolicyReceive(): void
	{
		$sections = [
			'pfblockernggroupsv4' => ['config' => [0 => self::alpha('Alias_Native')]],
			'pfblockerngsync'    => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]],
		];
		$result = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
		foreach ($result as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		$this->assertNotNull($this->state()['accepted_digest'], 'before-state: the receive recorded an accepted digest');
	}

	private function state(): array
	{
		return pfb_sync_receive_state_read($this->dir);
	}

	private function stateFile(): string
	{
		return "{$this->dir}/pfb_sync_receive.json";
	}

	/** @return array<string,array{string}> */
	public static function scopes(): array
	{
		return ['policy' => [PFB_SYNC_POLICY], 'all' => ['all'], 'lists' => ['lists']];
	}

	// ---- automatic send ----------------------------------------------------------------

	#[DataProvider('scopes')]
	public function testAcceptedDigestSuppressesTheAutomaticSendInEveryScope(string $scope): void
	{
		$this->seedNode($scope);
		$this->acceptPolicyReceive();
		$this->assertTrue(pfb_sync_receive_suppressed());

		$suppressed = pfblockerng_plugin_xmlrpc_send();

		unlink($this->stateFile());
		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send(), 'before-state: without the state file the same node sends');
		$this->assertSame([], $suppressed, 'the node must not echo a received policy back');
	}

	#[DataProvider('scopes')]
	public function testLocalPolicyEditLiftsTheSuppression(string $scope): void
	{
		$this->seedNode($scope);
		$this->acceptPolicyReceive();
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'before-state: suppressed');

		config_set_path('installedpackages/pfblockernggroupsv4/config/0/action', 'Deny_Both');

		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send());
	}

	#[DataProvider('scopes')]
	public function testClearingTheAcceptedDigestLiftsTheSuppression(string $scope): void
	{
		$this->seedNode($scope);
		$this->acceptPolicyReceive();
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'before-state: suppressed');

		pfb_sync_receive_accepted_clear($this->dir);

		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send());
	}

	public function testWithoutAStateFileTheAutomaticSendIsUnchanged(): void
	{
		$this->seedNode(PFB_SYNC_POLICY);

		$paths = pfblockerng_plugin_xmlrpc_send();

		$this->assertContains('installedpackages/pfblockernggroupsv4/config/0/action', $paths);
		$this->assertContains('installedpackages/pfblockerngsync/config/0/syncscope', $paths);
	}

	// ---- issue #3674: a legacy send carries more than the policy --------------------------

	private const DNS_PORT = 'installedpackages/pfblockerngdnssettings/config/0/dnsport';

	/** @return array<string,array{string,string,bool}> scope, edited non-policy leaf, whether that scope's payload carries it */
	public static function legacyEdits(): array
	{
		return [
			'all, local list leaf'   => ['all', 'installedpackages/pfblockernggroupsv4/config/0/agateway_in', TRUE],
			'lists, local list leaf' => ['lists', 'installedpackages/pfblockernggroupsv4/config/0/agateway_in', TRUE],
			'all, pfB-DNS setting'   => ['all', self::DNS_PORT, TRUE],
			'lists, pfB-DNS setting' => ['lists', self::DNS_PORT, FALSE],
		];
	}

	/**
	 * Given a node that accepted a policy and sends in a legacy scope, and nothing edited since,
	 * When one of its leaves outside the policy is edited,
	 * Then its own scope's send goes out exactly when that scope's payload carries the leaf.
	 */
	private function acceptThenEditOutsideThePolicy(string $scope, string $mode, string $path, callable $sends): bool
	{
		$this->seedNode($scope, $mode);
		config_set_path(self::DNS_PORT, '53');
		$this->acceptPolicyReceive();
		$this->assertFalse($sends(), 'before-state: nothing edited, so the received policy is not echoed');
		$policy = pfb_sync_policy_current_digest();

		config_set_path($path, 'edited-after-receive');

		$this->assertSame($policy, pfb_sync_policy_current_digest(), "before-state: {$path} is outside the policy, so the policy digest did not move");
		return $sends();
	}

	#[DataProvider('legacyEdits')]
	public function testAutomaticLegacySendCarriesANonPolicyEditAfterAReceive(string $scope, string $path, bool $carried): void
	{
		$sent = $this->acceptThenEditOutsideThePolicy($scope, 'auto', $path, static fn (): bool => pfblockerng_plugin_xmlrpc_send() !== []);

		$this->assertSame($carried, $sent, $carried ? "the {$scope} payload carries {$path}, so the edit must be sent" : "the {$scope} payload does not carry {$path}, so it is still as accepted");
	}

	#[DataProvider('legacyEdits')]
	public function testManualLegacySendCarriesANonPolicyEditAfterAReceive(string $scope, string $path, bool $carried): void
	{
		$sent = $this->acceptThenEditOutsideThePolicy($scope, 'manual', $path, static function (): bool {
			unset($GLOBALS['pfb_test_xmlrpc_connection']);
			pfblockerng_sync_on_changes();
			return isset($GLOBALS['pfb_test_xmlrpc_connection']);
		});

		$this->assertSame($carried, $sent, $carried ? "the {$scope} payload carries {$path}, so the edit must be sent" : "the {$scope} payload does not carry {$path}, so it is still as accepted");
	}

	/**
	 * A receive state written before the legacy digests existed holds only the policy digest. The legacy
	 * scopes read it as no record of their payload and send, as after a lost state file; policy still suppresses.
	 */
	#[DataProvider('scopes')]
	public function testStateWithoutLegacyDigestsSuppressesOnlyThePolicyScope(string $scope): void
	{
		$this->seedNode($scope);
		$this->acceptPolicyReceive();
		$state = json_decode((string) file_get_contents($this->stateFile()), TRUE);
		unset($state['legacy_digests']);
		file_put_contents($this->stateFile(), json_encode($state));
		$this->assertNotNull($this->state()['accepted_digest'], 'before-state: the older state still holds the accepted digest');

		$paths = pfblockerng_plugin_xmlrpc_send();

		$this->assertSame($scope !== PFB_SYNC_POLICY, $paths !== [], "scope {$scope}: " . json_encode($paths));
	}

	public function testRefusedReceiveKeepsTheLegacySuppression(): void
	{
		$this->seedNode('all');
		$this->acceptPolicyReceive();
		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'before-state: suppressed');

		pfb_sync_receive_record('refused', NULL, 'syncscope is not policy', $this->dir);

		$this->assertSame([], pfblockerng_plugin_xmlrpc_send(), 'a refused receive changes nothing this node holds, so it still does not echo');
	}

	/**
	 * Issue #6428: a Sync save during the last steps of an Update stores the mode, then drops the received policy. The Update
	 * holds the settings it read before the save, so it reads the record first and the settings again after it.
	 */
	public function testAnUpdateSendsNothingAfterASyncSaveThatTurnedSyncOffDuringIt(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->acceptPolicyReceive();
		$GLOBALS['pfb_test_config_read_hook'] = static fn () => config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'disabled');
		pfb_sync_receive_accepted_clear($this->dir);	// the save, whose stored mode the hook holds
		unset($GLOBALS['pfb_test_xmlrpc_connection']);

		try {
			pfb_sync_on_update();
			$sent = isset($GLOBALS['pfb_test_xmlrpc_connection']);
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'manual');
		pfblockerng_sync_on_changes();
		$this->assertTrue(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'before-state: with the settings the Update held, the cleared record sends');
		$this->assertFalse($sent, 'sync is off, so nothing is sent');
	}

	/** The save that stores another setting and keeps sync on: its record goes while the Update reads the settings again. */
	public function testAnUpdateReadsTheRecordOfTheReceivedPolicyBeforeItReadsTheSettingsAgain(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->acceptPolicyReceive();
		$GLOBALS['pfb_test_config_read_hook'] = fn () => pfb_sync_receive_accepted_clear($this->dir);
		unset($GLOBALS['pfb_test_xmlrpc_connection']);

		try {
			pfb_sync_on_update();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertFalse(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'the record stood when the Update read it, so the received policy is not sent back');
	}

	public function testAnUpdateStillSendsAnEditOfThisNodeAndStillSendsNoReceivedPolicyBack(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->acceptPolicyReceive();
		unset($GLOBALS['pfb_test_xmlrpc_connection']);

		pfb_sync_on_update();
		$this->assertFalse(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'the received policy is not sent back');

		config_set_path('installedpackages/pfblockernggroupsv4/config/0/action', 'Deny_Both');
		pfb_sync_on_update();
		$this->assertTrue(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'an edit of this node is sent');
	}

	/** Issue #6553: a call can wait for minutes for its answer. A Sync save that turns sync off, or changes the scope, during it stops the calls to the later targets. */
	#[TestWith(['varsynconchanges', 'disabled'])]
	#[TestWith(['syncscope', 'all'])]
	public function testASendCallsNoLaterTargetAfterASyncSaveThatEndedItDuringACall(string $field, string $saved): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$first = config_get_path('installedpackages/pfblockerngsync/config/0/row/0');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/1', ['varsyncipaddress' => '192.0.2.11'] + $first);
		$GLOBALS['pfb_test_xmlrpc_connections'] = [];
		pfblockerng_sync_on_changes();
		$this->assertSame(['192.0.2.10', '192.0.2.11'], array_column($GLOBALS['pfb_test_xmlrpc_connections'], 'ip'), 'before-state: both targets are called');

		// the file on disk has the save once the first target was called
		$GLOBALS['pfb_test_xmlrpc_connections'] = [];
		$GLOBALS['pfb_test_config_read_hook'] = static function () use ($field, $saved): void {
			if ($GLOBALS['pfb_test_xmlrpc_connections'] !== []) {
				config_set_path("installedpackages/pfblockerngsync/config/0/{$field}", $saved);
			}
		};
		try {
			pfblockerng_sync_on_changes();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame(['192.0.2.10'], array_column($GLOBALS['pfb_test_xmlrpc_connections'], 'ip'));
		$this->assertSame(['192.0.2.10:443'], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'target'), 'the record has the call that was made');
	}

	/** The calls of one send go to the targets, with the settings, that the send started with: a save of a target during a call ends it. */
	public function testASendCallsNoLaterTargetAfterASaveOfItsTargetsDuringACall(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$first = config_get_path('installedpackages/pfblockerngsync/config/0/row/0');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/1', ['varsyncipaddress' => '192.0.2.11'] + $first);
		$GLOBALS['pfb_test_xmlrpc_connections'] = [];
		$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
			if ($GLOBALS['pfb_test_xmlrpc_connections'] !== []) {
				config_set_path('installedpackages/pfblockerngsync/config/0/row/1/varsyncipaddress', '192.0.2.99');
			}
		};
		try {
			pfblockerng_sync_on_changes();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame(['192.0.2.10'], array_column($GLOBALS['pfb_test_xmlrpc_connections'], 'ip'));
	}

	/** A policy that this node receives during a call is not sent on to the later targets. */
	public function testASendCallsNoLaterTargetAfterAPolicyReceiveDuringACall(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$first = config_get_path('installedpackages/pfblockerngsync/config/0/row/0');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/1', ['varsyncipaddress' => '192.0.2.11'] + $first);
		$GLOBALS['pfb_test_xmlrpc_connections'] = [];
		$received = FALSE;
		$GLOBALS['pfb_test_config_read_hook'] = function () use (&$received): void {
			if ($GLOBALS['pfb_test_xmlrpc_connections'] !== [] && !$received) {
				$received = TRUE;
				$this->acceptPolicyReceive();
			}
		};
		try {
			pfblockerng_sync_on_changes();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertTrue($received, 'before-state: the receive landed during the send');
		$this->assertSame(['192.0.2.10'], array_column($GLOBALS['pfb_test_xmlrpc_connections'], 'ip'));
	}

	/** Each call sends the settings as they are stored at its time, so its record carries the digest of that payload. */
	public function testACallAfterAPolicySaveIsRecordedWithTheDigestOfWhatItSent(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$first = config_get_path('installedpackages/pfblockerngsync/config/0/row/0');
		config_set_path('installedpackages/pfblockerngsync/config/0/row/1', ['varsyncipaddress' => '192.0.2.11'] + $first);
		$before = pfb_sync_policy_current_digest();
		$GLOBALS['pfb_test_xmlrpc_connections'] = $GLOBALS['pfb_test_xmlrpc_calls'] = [];
		$GLOBALS['pfb_test_config_read_hook'] = static function (): void {
			if ($GLOBALS['pfb_test_xmlrpc_connections'] !== []) {
				config_set_path('installedpackages/pfblockernggroupsv4/config/0/action', 'Deny_Both');
			}
		};
		try {
			pfblockerng_sync_on_changes();
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame(['Deny_Inbound', 'Deny_Both'], array_map(static fn (array $call): string => $call[1]['installedpackages']['pfblockernggroupsv4']['config'][0]['action'],
			$GLOBALS['pfb_test_xmlrpc_calls']), 'the second call sends the saved action');
		$this->assertSame([$before, pfb_sync_policy_current_digest()], array_column(pfb_sync_send_state_read($this->dir)['attempts'], 'digest'));
	}

	// ---- a receive that pfSense has not written yet (issue #6555) ---------------------------

	/** A changed policy receive as it stands between its record and pfSense's write of the returned paths. */
	private function receiveNotWrittenYet(): array
	{
		$sections = ['pfblockernggroupsv4' => ['config' => [0 => self::alpha('Alias_Native')]], 'pfblockerngsync' => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]]];
		$paths = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => $sections]);
		unset($paths['xmlrpc_recv_result'], $GLOBALS['pfb_test_xmlrpc_connection']);
		$this->assertNotSame([], $paths, 'before-state: the receive changes this node');
		return $paths;
	}

	/** pfSense writes the paths, reloads the filter and calls the hook that ends the receive. */
	private function write(array $paths): void
	{
		foreach ($paths as $path => $value) {
			config_set_path($path, $value);
		}
		pfblockerng_plugin_xmlrpc_recv_done(NULL);
	}

	public function testAnUpdateSendsNothingForAReceiveThatIsNotWrittenYet(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->receiveNotWrittenYet();
		$this->assertFalse(pfb_sync_receive_suppressed(), 'before-state: the record is of the received policy, the configuration of the one before');

		pfb_sync_on_update();
		$this->assertFalse(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'the policy of before the receive is not sent');

		config_set_path('installedpackages/pfblockernggroupsv4/config/0/action', 'Deny_Both');
		pfb_sync_on_update();
		$this->assertTrue(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'a write that never came does not hold an edit of this node back');
	}

	#[TestWith(['all'])]
	#[TestWith(['lists'])]
	public function testAnUpdateKeepsTheLegacyDigestsOfAReceiveThatIsNotWrittenYet(string $scope): void
	{
		$this->seedNode($scope, 'manual');
		$paths = $this->receiveNotWrittenYet();
		$recorded = $this->state()['legacy_digests'];

		pfb_sync_receive_legacy_absorb($this->dir);
		$this->assertSame($recorded, $this->state()['legacy_digests']);

		$this->write($paths);
		$this->assertTrue(pfb_sync_receive_suppressed(), 'so the node does not send the received policy on');
	}

	public function testAnUpdateStoresNoFindingsForAReceiveThatIsNotWrittenYet(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$paths = $this->receiveNotWrittenYet();

		pfb_apply_findings_refresh();
		$this->assertFileDoesNotExist("{$this->dir}/pfb_sync_findings.json");

		$this->write($paths);
		pfb_apply_findings_refresh();
		$this->assertFileExists("{$this->dir}/pfb_sync_findings.json");
	}

	/** A receive that died before pfSense wrote it leaves its mark; the mark counts for five minutes, a write takes seconds. */
	public function testAReceiveThatWasNeverWrittenHoldsNoUpdateBackAfterFiveMinutes(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->receiveNotWrittenYet();
		$age = function (int $seconds): void {
			pfb_sync_receive_state_update($this->dir, static function (array $state) use ($seconds): array {
				$state['last']['time'] -= $seconds;
				return $state;
			});
			pfb_sync_on_update();
		};

		$age(299);
		$this->assertFalse(isset($GLOBALS['pfb_test_xmlrpc_connection']), 'before-state: the mark still counts');

		$age(2);
		$this->assertTrue(isset($GLOBALS['pfb_test_xmlrpc_connection']));
	}

	/** The mark of a receive ends with the receive: a node that is set back by hand to the policy of before sends that edit. */
	public function testAnEditBackToThePolicyOfBeforeTheReceiveIsSent(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$this->write($this->receiveNotWrittenYet());
		unset($GLOBALS['pfb_test_xmlrpc_connection']);

		config_set_path('installedpackages/pfblockernggroupsv4/config/0/action', 'Deny_Inbound');
		pfb_sync_on_update();

		$this->assertTrue(isset($GLOBALS['pfb_test_xmlrpc_connection']));
	}

	// ---- Sync page save ----------------------------------------------------------------

	/**
	 * Runs the page's real POST/save branch with $post; exit/header are the only edits.
	 * @param array<string,mixed> $post
	 * @return array{bool,array<int,string>} [saved, input errors]
	 */
	private function submitSyncPage(array $post): array
	{
		static $branch = NULL;
		if ($branch === NULL) {
			$src = file_get_contents(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_sync.php');
			$this->assertNotFalse($src);
			$this->assertSame(1, preg_match('/^(\$pfb\[\'sconfig\'\] = .*?)^\$pgtitle = /ms', $src, $m), 'the save branch must be extractable');
			$branch = $m[1];
			$this->assertSame(1, substr_count($branch, "\texit;\n"), 'one exit in the save branch');
			$this->assertSame(1, substr_count($branch, "\t\t\theader('Location: /pfblockerng/pfblockerng_sync.php');\n"));
			$branch = str_replace(["\t\t\theader('Location: /pfblockerng/pfblockerng_sync.php');\n", "exit;"], ['', 'return [TRUE, []];'], $branch);
			eval('function pfb_test_sync_page_submit(): array { global $pfb; ' . $branch . ' return [FALSE, $input_errors]; }');
		}

		$_POST = $post;
		return pfb_test_sync_page_submit();
	}

	/** @return array<string,string> */
	private static function validPost(string $scope): array
	{
		return [
			'save' => 'Save', 'varsynconchanges' => 'auto', 'varsynctimeout' => '150', 'syncscope' => $scope,
			'varsyncprotocol-0' => 'https', 'varsyncipaddress-0' => '192.0.2.10', 'varsyncport-0' => '443',
			'varsyncusername-0' => 'admin', 'varsyncpassword-0' => 'target-pass', 'varsyncdestinenable-0' => 'on',
		];
	}

	public function testValidSyncPageSaveClearsTheAcceptedDigest(): void
	{
		$this->seedNode(PFB_SYNC_POLICY);
		$this->acceptPolicyReceive();

		[$saved, $errors] = $this->submitSyncPage(self::validPost('all'));

		$this->assertSame([TRUE, []], [$saved, $errors], 'the save must be written');
		$this->assertNull($this->state()['accepted_digest']);
		$this->assertSame('all', config_get_path('installedpackages/pfblockerngsync/config/0/syncscope'));
		$this->assertNotSame([], pfblockerng_plugin_xmlrpc_send(), 'the role flip lets the node send again');
	}

	public function testInvalidSyncPageSaveLeavesTheAcceptedDigest(): void
	{
		$this->seedNode(PFB_SYNC_POLICY);
		$this->acceptPolicyReceive();
		$digest = $this->state()['accepted_digest'];

		[$saved, $errors] = $this->submitSyncPage(self::validPost('bogus'));

		$this->assertFalse($saved);
		$this->assertSame(['The Sync scope is invalid.', 'Type the password again for Target #1. This page never shows a password.'], $errors);
		$this->assertSame($digest, $this->state()['accepted_digest']);
	}

	/**
	 * Issue #6556: pfSense's client repeats a call that got no answer in time, up to four attempts, and the peer may have
	 * completed the one before. A policy receive handed over twice leaves what one leaves. (In the scopes `all` and `lists` pfSense
	 * merges the sections itself, and the same sections merged twice are the same sections.)
	 */
	public function testAPolicyReceiveHandedOverTwiceLeavesWhatOneLeaves(): void
	{
		$this->seedNode(PFB_SYNC_POLICY, 'manual');
		$receive = function (): array {
			$paths = pfblockerng_plugin_xmlrpc_recv(['installedpackages' => [
				'pfblockernggroupsv4' => ['config' => [0 => self::alpha('Alias_Native')]],
				'pfblockerngsync'     => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]],
			]]);
			unset($paths['xmlrpc_recv_result']);
			foreach ($paths as $path => $value) {
				config_set_path($path, $value);
			}
			pfblockerng_plugin_xmlrpc_recv_done(NULL);
			return [$GLOBALS['config'], array_diff_key($this->state(), ['last' => TRUE]), pfb_sync_receive_suppressed()];
		};

		$once = $receive();
		$this->assertSame('changed', $this->state()['last']['outcome'], 'before-state: the first one changes this node');
		$this->assertSame('Alias_Native', config_get_path('installedpackages/pfblockernggroupsv4/config/0/action'));

		$this->assertSame($once, $receive());
		$this->assertSame('unchanged', $this->state()['last']['outcome']);
	}
}
