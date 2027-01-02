<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Issue #4139 -- what starts, stops and reconfigures the CrowdSec bouncer (docs/specs/crowdsec-integration.md, D4 and its #4139
 * amendment).
 *
 * Only these apply the "should run" decision, each at the moment it happens:
 *   - the CrowdSec Settings save (pfb_crowdsec_save());
 *   - the General save of pfBlockerNG's master enable, and the wizard, which resets every setting;
 *   - an XMLRPC receive that changed the CrowdSec section or the master enable, in the receive request itself
 *     (plugin_xmlrpc_recv_done), in the policy scope and in the legacy `all` scope that carries the master enable;
 *   - the installer;
 *   - boot, through Core's own start alone (#4303: it runs the bouncer from its settings).
 * pfBlockerNG's update pass, in save mode or any other, never starts, stops or restarts the bouncer and never writes the rule hook's
 * registration. Each trigger but boot also writes that registration (pfSense's install loses it) and reloads the filter when it wrote
 * it while the bouncer should run.
 *
 * A CrowdSec save starts no Update and marks no pending changes (issue #6100): it sends the change to the peers of a manual XMLRPC sync
 * itself, and its write_config() has pfSense's HA sync carry it in the automatic mode.
 *
 * The pass, the pages, the wizard and the installer cannot run off-appliance, so their wiring is read from source. The receive and
 * pfb_crowdsec_resync() run for real; the bouncer's state is its rules mark, which exists exactly while the bouncer is applied on, and
 * Core is the pfb_core_call() test seam, which records each method it is asked for.
 */
#[CoversFunction('pfb_crowdsec_resync')]
#[CoversFunction('pfb_crowdsec_save')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv')]
#[CoversFunction('pfblockerng_plugin_xmlrpc_recv_done')]
final class CrowdsecTriggersTest extends TestCase
{
	private const SRC = __DIR__ . '/../../src/usr/local';
	private const CROWDSEC = 'installedpackages/pfblockerngcrowdsec/config/0';
	private const GENERAL = 'installedpackages/pfblockerng/config/0';
	private const KEY = 'RECEIVER-bouncer-KEY-0123456789';

	private string $dir = '';
	/** @var list<string> the Core methods called */
	private array $core = [];
	/** How often Core was told of a pending change, which has it start an Update. */
	private int $updates = 0;
	private mixed $savedConfig;
	private mixed $savedPfb;

	protected function setUp(): void
	{
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->savedPfb = $GLOBALS['pfb'] ?? NULL;
		$this->dir = sys_get_temp_dir() . '/pfb_crowdsec_triggers_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['config'] = [];
		$GLOBALS['pfb'] = [
			'dbdir'           => $this->dir, 'outpostdir' => $this->dir, 'dnsbldir' => $this->dir,
			'log'             => "{$this->dir}/pfblockerng.log", 'errlog' => "{$this->dir}/error.log", 'runlog' => "{$this->dir}/run.log",
			'pending_marker'  => "{$this->dir}/pfb_pending_changes",
			'crowdsec_rules_mark'  => "{$this->dir}/crowdsec_rules.on",
			'core_settings_failed' => "{$this->dir}/core_settings_failed",
		];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			if ($params !== ['pendingApply' => TRUE]) {	// issue #4599: a changed receive tells Core of its pending change, bouncer or not
				$this->core[] = $method;
			} else {
				$this->updates++;
			}
			return ['status' => 200, 'body' => ['initialized' => TRUE, 'revision' => 1, 'projections' => []], 'error' => NULL];
		};
		$GLOBALS['pfb_test_filter_configure_calls'] = 0;
		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['pfb_test_mwexec_bg'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		pfb_sync_receive_changed(FALSE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->dir);
		$GLOBALS['config'] = $this->savedConfig;
		$GLOBALS['pfb'] = $this->savedPfb;
		unset($GLOBALS['pfb_test_core_call'], $GLOBALS['pfb_test_filter_configure_calls'], $GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_mwexec_bg'],
			$GLOBALS['pfb_test_logger_calls'], $GLOBALS['pfb_test_xmlrpc_calls']);
		pfb_sync_receive_changed(FALSE);
	}

	private static function source(string $path): string
	{
		$text = file_get_contents(self::SRC . "/{$path}");
		self::assertIsString($text, "cannot read {$path}");
		return $text;
	}

	/** @return array<string,string> a CrowdSec section; $key is this node's own bouncer key */
	private static function crowdsec(string $enable, string $key = self::KEY): array
	{
		return ['enable' => $enable, 'lapi_url' => 'https://lapi.example.net:8080', 'api_key' => $key, 'log_level' => 'info',
			'rules_all_interfaces' => 'on', 'rules_interfaces' => '', 'rules_log' => '', 'rules_tag' => '', 'rule_v4' => 'on', 'rule_v6' => 'on'];
	}

	/** @return array<string,mixed> a node's whole config: master enable, CrowdSec section, sync settings */
	private static function node(string $master, string $crowdsec, string $scope = PFB_SYNC_POLICY): array
	{
		return ['installedpackages' => [
			'pfblockerng'              => ['config' => [0 => ['enable_cb' => $master]]],
			'pfblockerngdnsblsettings' => ['config' => [0 => ['pfb_dnsbl' => 'on']]],
			'pfblockerngsync'          => ['config' => [0 => ['syncscope' => $scope, 'varsynconchanges' => 'auto']]],
			'pfblockerngcrowdsec'      => ['config' => [0 => self::crowdsec($crowdsec)]],
		]];
	}

	/** The receiver at $before takes what a sender at $after sends in $scope, as core's xmlrpc.php does, then core's recv_done runs. */
	private function receive(array $before, array $after, string $scope = PFB_SYNC_POLICY): void
	{
		$GLOBALS['config'] = $after;
		$payload = [];
		foreach (pfblockerng_plugin_xmlrpc_send() as $path) {
			array_set_path($payload, $path, array_get_path($GLOBALS['config'], $path, []));
		}
		$this->assertNotSame([], $payload, "the sender sends something in scope {$scope}");

		$GLOBALS['config'] = $before;
		if ($scope !== PFB_SYNC_POLICY) {
			// The legacy receive takes a payload only from a sender in the automatic mode, and writes what changed
			array_set_path($payload, 'installedpackages/pfblockerngsync/config/0/varsynconchanges', 'auto');
		}
		foreach (pfblockerng_plugin_xmlrpc_recv($payload) as $path => $value) {
			if ($path !== 'xmlrpc_recv_result') {
				config_set_path($path, $value);
			}
		}
		pfblockerng_plugin_xmlrpc_recv_done(NULL);
	}

	private function bouncerApplied(): bool
	{
		clearstatcache();
		return is_file($GLOBALS['pfb']['crowdsec_rules_mark']);
	}

	/** Apply the receiver's own state first, so that the receive is what changes it. */
	private function settle(array $config): void
	{
		$GLOBALS['config'] = $config;
		pfb_crowdsec_apply();
		$this->core = [];
	}

	// ---- the update pass never touches the bouncer ------------------------------------------------

	/** Read from source: the pass cannot run off-appliance. It covers pfblockerng_apply.inc, not every function the pass calls. */
	public function testTheUpdatePassNeverStartsStopsOrRestartsTheBouncerNorWritesItsRuleHook(): void
	{
		$pass = self::source('pkg/pfblockerng/pfblockerng_apply.inc');

		foreach (['pfb_crowdsec_apply(', 'pfb_crowdsec_resync(', 'pfb_crowdsec_register_rule_hook('] as $call) {
			$this->assertStringNotContainsString($call, $pass, "the update pass calls {$call}");
		}
	}

	// ---- each trigger applies it, at once -----------------------------------------------------------

	/** @return iterable<string, array{string, string, string}> source file, the call that ends its save, a call it must follow */
	public static function sourceTriggers(): iterable
	{
		yield 'General save (master enable)' => ['www/pfblockerng/pfblockerng_general.php', 'pfb_crowdsec_resync();', "pfb_apply_update_start('pfb_core_call');"];
		yield 'wizard (every setting reset)' => ['www/wizards/pfblockerng_wizard.inc', 'pfb_crowdsec_resync();', "write_config('pfBlockerNG: Default Wizard configuration saved')"];
		yield 'installer'                    => ['pkg/pfblockerng/pfblockerng_install.inc', 'pfb_crowdsec_resync(tellCore: FALSE);', 'update_status("\nApplying the CrowdSec bouncer service...");'];
	}

	#[DataProvider('sourceTriggers')]
	public function testEachTriggerOutsideTheSettingsAppliesTheBouncerOnceItsSettingsAreStored(string $file, string $call, string $after): void
	{
		$text = self::source($file);

		$this->assertSame(1, substr_count($text, $call), "{$file} calls {$call} once");
		$this->assertNotFalse(strpos($text, $after), "{$file} has {$after}");
		$this->assertGreaterThan(strpos($text, $after), strpos($text, $call), "{$file}: {$call} comes after {$after}");
	}

	/** @return iterable<string, array{array<string, string>, bool}> what else of the General settings is received, whether it needs an Update */
	public static function crowdsecReceives(): iterable
	{
		yield 'the CrowdSec settings alone' => [[], FALSE];
		yield 'the CrowdSec settings and another one' => [['skipfeed' => '5'], TRUE];
	}

	/** Issue #6100: a received CrowdSec change is applied in the receive, and only another change beside it starts an Update. */
	#[DataProvider('crowdsecReceives')]
	public function testAReceivedCrowdsecChangeAloneStartsNoUpdate(array $general, bool $update): void
	{
		$this->settle(self::node('on', ''));
		$after = self::node('on', 'on');
		$after['installedpackages']['pfblockerng']['config'][0] += $general;

		$this->receive(self::node('on', ''), $after);

		$this->assertTrue($this->bouncerApplied(), 'the receive applies the CrowdSec settings');
		$this->assertSame($update, pfb_pending_changes());
		$this->assertSame((int) $update, $this->updates);
		$this->assertSame($update ? 'waiting' : NULL, pfb_sync_receive_state_read($this->dir)['apply']['outcome'] ?? NULL);
	}

	/** @return iterable<string, array{array<string, string>, bool}> the Sync section, whether the save sends to the peer */
	public static function syncs(): iterable
	{
		yield 'manual, with the settings of the policy sync' => [['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY], TRUE];
		yield 'manual, scope all, which carries no CrowdSec setting'   => [['varsynconchanges' => 'manual', 'syncscope' => 'all'], FALSE];
		yield 'manual, scope lists, which carries none either' => [['varsynconchanges' => 'manual', 'syncscope' => 'lists'], FALSE];
		yield 'auto, which pfSense sends itself' => [['varsynconchanges' => 'auto', 'syncscope' => 'policy'], FALSE];
		yield 'off'                  => [['varsynconchanges' => 'disabled', 'syncscope' => 'policy'], FALSE];
	}

	/** Issue #6100: no Update carries the CrowdSec settings to the peers of a manual sync, so the save sends them. */
	#[DataProvider('syncs')]
	public function testTheCrowdsecSaveSendsItsSettingsToThePeersOfAManualSync(array $sync, bool $sent): void
	{
		$GLOBALS['config'] = self::node('on', 'on');
		config_set_path('installedpackages/pfblockerngsync/config/0', $sync + ['row' => [['varsyncdestinenable' => 'on', 'varsyncprotocol' => 'https',
			'varsyncipaddress' => '192.0.2.2', 'varsyncport' => '443', 'varsyncusername' => 'admin', 'varsyncpassword' => 'password']]]);
		$GLOBALS['pfb_test_xmlrpc_calls'] = [];

		$this->assertTrue(pfb_crowdsec_save(['lapi_url' => 'http://192.0.2.7:8080'] + self::crowdsec('on')));

		$this->assertCount($sent ? 1 : 0, $GLOBALS['pfb_test_xmlrpc_calls']);
		if ($sent) {
			$payload = $GLOBALS['pfb_test_xmlrpc_calls'][0][1];
			$this->assertSame('http://192.0.2.7:8080', $payload['installedpackages']['pfblockerngcrowdsec']['config'][0]['lapi_url']);

			$GLOBALS['config'] = self::node('on', 'on');
			$this->assertSame(['installedpackages/pfblockerngcrowdsec'], array_keys(pfblockerng_plugin_xmlrpc_recv($payload)),
				'a peer keeps the rest of its policy: a section that the payload does not have would be emptied there');
		}
	}

	/** Issue #6554: the save applies the bouncer before it sends, and a Sync save can turn sync off in that time. */
	public function testTheCrowdsecSaveSendsNothingAfterASyncSaveThatTurnedSyncOffDuringItsResync(): void
	{
		$GLOBALS['config'] = self::node('on', 'on');
		config_set_path('installedpackages/pfblockerngsync/config/0', ['varsynconchanges' => 'manual', 'syncscope' => PFB_SYNC_POLICY, 'row' => [['varsyncdestinenable' => 'on',
			'varsyncprotocol' => 'https', 'varsyncipaddress' => '192.0.2.2', 'varsyncport' => '443', 'varsyncusername' => 'admin', 'varsyncpassword' => 'password']]]);
		$GLOBALS['pfb_test_xmlrpc_calls'] = [];
		$GLOBALS['pfb_test_config_read_hook'] = static fn () => config_set_path('installedpackages/pfblockerngsync/config/0/varsynconchanges', 'disabled');

		try {
			$this->assertTrue(pfb_crowdsec_save(['lapi_url' => 'http://192.0.2.7:8080'] + self::crowdsec('on')));
		} finally {
			unset($GLOBALS['pfb_test_config_read_hook']);
		}

		$this->assertSame([], $GLOBALS['pfb_test_xmlrpc_calls']);
	}

	public function testTheCrowdsecSaveMarksNoPendingChangesForAPolicySetting(): void
	{
		config_set_path(self::GENERAL . '/enable_cb', 'on');
		config_set_path(self::CROWDSEC, self::crowdsec('on'));
		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'before-state: nothing is pending');

		pfb_crowdsec_save(array_replace(self::crowdsec('on'), ['lapi_url' => 'http://192.0.2.7:8080']));

		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'the save syncs at once: nothing waits for the next Update');
	}

	// ---- an XMLRPC receive applies it in the receive request --------------------------------------

	/** @return iterable<string, array{string, string, string, string, bool}> receiver master/CrowdSec, sender master/CrowdSec, applied after */
	public static function receives(): iterable
	{
		yield 'CrowdSec turned on'         => ['on', '', 'on', 'on', TRUE];
		yield 'CrowdSec turned off'        => ['on', 'on', 'on', '', FALSE];
		yield 'pfBlockerNG turned off'     => ['on', 'on', '', 'on', FALSE];
		yield 'pfBlockerNG turned on'      => ['', 'on', 'on', 'on', TRUE];
	}

	#[DataProvider('receives')]
	public function testAPolicyReceiveAppliesTheBouncerInTheReceiveRequest(string $rm, string $rc, string $sm, string $sc, bool $on): void
	{
		$this->settle(self::node($rm, $rc));
		$this->assertSame(!$on, $this->bouncerApplied(), 'before-state: the receiver is the other way round');

		$this->receive(self::node($rm, $rc), self::node($sm, $sc));

		$this->assertSame($on, $this->bouncerApplied(), 'applied by the receive itself, not by a later Update');
	}

	public function testALegacyReceiveOfTheMasterEnableAppliesTheBouncer(): void
	{
		// Given a receiver whose bouncer runs, in scope `all` (which never carries the CrowdSec section)
		$this->settle(self::node('on', 'on', 'all'));
		$this->assertTrue($this->bouncerApplied(), 'before-state: the bouncer runs');

		// When the sender turns pfBlockerNG off
		$this->receive(self::node('on', 'on', 'all'), self::node('', 'on', 'all'), 'all');

		// Then the bouncer is off at once
		$this->assertFalse($this->bouncerApplied());
	}

	public function testAReceiveThatChangesNeitherTheMasterEnableNorTheCrowdsecSectionLeavesTheBouncerAlone(): void
	{
		// Given a receiver whose bouncer should run but was never applied (no rules mark)
		$GLOBALS['config'] = self::node('on', 'on');
		$sender = self::node('on', 'on');
		$sender['installedpackages']['pfblockerngdnsblsettings']['config'][0]['pfb_dnsbl'] = '';
		$this->assertFalse($this->bouncerApplied(), 'before-state: not applied');

		// When a receive changes another section only
		$this->receive(self::node('on', 'on'), $sender);

		// Then the receive did not apply the bouncer
		$this->assertFalse($this->bouncerApplied(), 'only a change of the master enable or the CrowdSec section applies it');
		$this->assertSame([], $this->core, 'Core is not told');
	}

	public function testALegacyListsReceiveThatCarriesNoMasterEnableLeavesTheBouncerAlone(): void
	{
		// Given a receiver whose bouncer should run but was never applied, in scope `lists` (whose payload has no pfblockerng section)
		$GLOBALS['config'] = self::node('on', 'on', 'lists');
		$this->assertFalse($this->bouncerApplied(), 'before-state: not applied');

		// When a lists-scope receive arrives
		$this->receive(self::node('on', 'on', 'lists'), self::node('on', 'on', 'lists'), 'lists');

		// Then the section the payload never carried is not taken for a changed master enable
		$this->assertFalse($this->bouncerApplied(), 'only a received change of the master enable or the CrowdSec section applies it');
	}

	// ---- pfb_crowdsec_resync(): what each trigger outside the Settings runs ---------------------------

	public function testTheResyncRegistersTheRuleHookAndReloadsTheFilterWhileTheBouncerShouldRun(): void
	{
		$GLOBALS['config'] = self::node('on', 'on');
		$GLOBALS['config']['installedpackages']['package'] = [['configurationfile' => 'pfblockerng.xml']];
		$this->assertFalse($this->bouncerApplied(), 'before-state: not applied');

		pfb_crowdsec_resync();

		$this->assertSame('pfb_crowdsec_rules', config_get_path('installedpackages/package/0/filter_rule_function'));
		$this->assertTrue($this->bouncerApplied());
		$this->assertSame(1, $GLOBALS['pfb_test_filter_configure_calls'], 'one reload for the new rules');
	}

	/** #4386: the installer runs this right after it restarted Core, which reads the settings as it starts and does not listen yet. */
	public function testTheInstallersResyncAppliesTheRulesWithoutANoticeToTheStartingCore(): void
	{
		$GLOBALS['config'] = self::node('on', 'on');
		$GLOBALS['config']['installedpackages']['package'] = [['configurationfile' => 'pfblockerng.xml']];
		$GLOBALS['pfb_test_core_call'] = function (string $method, array $params): array {
			$this->core[] = $method;
			return ['status' => 0, 'body' => NULL, 'error' => 'the Core API did not answer'];
		};

		pfb_crowdsec_resync(tellCore: FALSE);

		$this->assertSame([], $this->core, 'no call to a Core that does not listen yet');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['core_settings_failed'], 'DNS > General has no failure to show');
		$this->assertTrue($this->bouncerApplied());
		$this->assertSame(1, $GLOBALS['pfb_test_filter_configure_calls'], 'its rules are loaded all the same');
	}

	public function testTheResyncOfAnUnchangedBouncerNeitherReloadsNorWrites(): void
	{
		$GLOBALS['config'] = self::node('on', 'on');
		$GLOBALS['config']['installedpackages']['package'] = [['configurationfile' => 'pfblockerng.xml', 'filter_rule_function' => 'pfb_crowdsec_rules']];
		$this->settle($GLOBALS['config']);
		$GLOBALS['pfb_test_write_config_calls'] = [];

		pfb_crowdsec_resync();

		$this->assertSame(0, $GLOBALS['pfb_test_filter_configure_calls']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** A node whose pfBlockerNG package entry lost the hook's registration (pfSense's install drops it). */
	private static function unregistered(string $master, string $crowdsec): array
	{
		$config = self::node($master, $crowdsec);
		$config['installedpackages']['package'] = [['configurationfile' => 'pfblockerng.xml']];
		return $config;
	}

	public function testTheResyncOfAnAppliedBouncerReloadsTheFilterWhenItHadToWriteTheRegistration(): void
	{
		// Given a bouncer already applied (so nothing turns on or off), whose registration is missing
		$this->settle(self::unregistered('on', 'on'));
		$this->assertTrue($this->bouncerApplied(), 'before-state: applied');
		$this->assertNull(config_get_path('installedpackages/package/0/filter_rule_function'), 'before-state: not registered');

		pfb_crowdsec_resync();

		$this->assertSame('pfb_crowdsec_rules', config_get_path('installedpackages/package/0/filter_rule_function'));
		$this->assertSame(1, $GLOBALS['pfb_test_filter_configure_calls'], 'its rules need a reload with the hook registered');
	}

	public function testTheResyncOfABouncerThatShouldNotRunWritesTheRegistrationAndReloadsNothing(): void
	{
		$this->settle(self::unregistered('on', ''));
		$this->assertFalse($this->bouncerApplied(), 'before-state: off');

		pfb_crowdsec_resync();

		$this->assertSame('pfb_crowdsec_rules', config_get_path('installedpackages/package/0/filter_rule_function'));
		$this->assertSame(0, $GLOBALS['pfb_test_filter_configure_calls'], 'no rules to load');
	}

	public function testTheSaveWritesAMissingRegistrationAndReloadsWhileTheBouncerShouldRun(): void
	{
		// Given an applied bouncer whose registration is missing, and a save that changes no rule setting
		$this->settle(self::unregistered('on', 'on'));

		pfb_crowdsec_save(array_replace(self::crowdsec('on'), ['log_level' => 'debug']));

		$this->assertSame('pfb_crowdsec_rules', config_get_path('installedpackages/package/0/filter_rule_function'));
		$this->assertSame(1, $GLOBALS['pfb_test_filter_configure_calls']);
	}
}
