<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

require_once __DIR__ . '/SyncPolicyFixtureTrait.php';

/**
 * Pre-change copy of pfblockerng_plugin_xmlrpc_send() (pfblockerng.inc at the parent of
 * issue #3452), renamed. The only edit: the removed `sync/syncinterfaces` toggle arrives as a
 * parameter, mapped from the scope under test (`lists` = the old checked box, `all` = unchecked).
 */
function pfb_test_prechange_plugin_xmlrpc_send(PfbToggle $syncinterfaces) {
	if (config_get_path('installedpackages/pfblockerngsync/config/0/varsynconchanges') != 'auto') {
		return [];
	}

	$section_paths_temp = [
		'installedpackages/pfblockerngsync/config/0/varsynconchanges'
	];
	// If User Disabled, remove 'General/IP/DNSBL Tab Customizations' from Sync (#2123).
	$sections = pfblockerng_sync_sections($syncinterfaces !== PfbToggle::On);
	foreach ($sections as $section) {
		$section_paths_temp[] = "installedpackages/{$section}";
	}

	$section_paths = [];
	foreach ($section_paths_temp as $path) {
		$section_config = config_get_path($path);
		if (!isset($section_config)) {
			continue;
		}
		$section_paths[] = $path;
	}

	return $section_paths;
}

/**
 * Pre-change copy of pfblockerng_do_xmlrpc_sync() (parent of issue #3452), renamed, with the
 * same single edit as pfb_test_prechange_plugin_xmlrpc_send().
 */
function pfb_test_prechange_do_xmlrpc_sync($sync_to_ip, $port, $protocol, $username, $password, $synctimeout, PfbToggle $syncinterfaces) {
	global $g;
	$success = TRUE;

	// Take care of IPv6 literal address
	if (is_ipaddrv6($sync_to_ip)) {
		$sync_to_ip = "[{$sync_to_ip}]";
	}

	// If User Disabled, remove 'General/IP/DNSBL Tab Customizations' from Sync.
	// issue #2123: read through the gateway, so the registered default and the
	// case-insensitive toggle vocabulary apply here as on the Sync page.
	$sections = pfblockerng_sync_sections($syncinterfaces !== PfbToggle::On);

	/* xml will hold the sections to sync */
	$xml = array();

	foreach ($sections as $section) {
		$section_config = config_get_path("installedpackages/{$section}");
		if (!isset($section_config)) {
			continue;
		}
		$xml[$section] = $section_config;
	}

	require_once('xmlrpc_client.inc');

	// xmlrpc cannot encode NULL objects/arrays
	foreach ($xml as $xmlkey => $xmlvalue) {
		if (gettype($xmlvalue) == 'NULL') {
			$xml[$xmlkey] = array();
		}
	}

	$synctimeout = intval($synctimeout);
	$rpc_client = new pfsense_xmlrpc_client();
	$rpc_client->setConnectionData($sync_to_ip, $port, $username, $password, $protocol);
	$resp = $rpc_client->xmlrpc_method('merge_installedpackages_section', $xml, $synctimeout);

	if (!isset($resp)) {
		return FALSE;
	} else {
		return TRUE;
	}
}

/**
 * Released pfblockerng_plugin_xmlrpc_recv() (identical on origin/main and tag v3.3.10; the
 * `varsynconchanges` gate is shared by every release from v3.2.15), renamed.
 */
function pfb_test_released_plugin_xmlrpc_recv($new_sections) {
	if (array_get_path($new_sections, 'installedpackages/pfblockerngsync/config/0/varsynconchanges') != 'auto') {
		return [];
	}

	$section_paths = [
		'installedpackages/pfblockerng',
		'installedpackages/pfblockerngipsettings',
		'installedpackages/pfblockerngdnsblsettings',
		'installedpackages/pfblockerngfeedsv4',
		'installedpackages/pfblockernggroupsv4',
		'installedpackages/pfblockerngfeedsv6',
		'installedpackages/pfblockernggroupsv6',
		'installedpackages/pfblockerngreputation',
		'installedpackages/pfblockerngtopspammers',
		'installedpackages/pfblockerngafrica',
		'installedpackages/pfblockerngantarctica',
		'installedpackages/pfblockerngasia',
		'installedpackages/pfblockerngeurope',
		'installedpackages/pfblockerngnorthamerica',
		'installedpackages/pfblockerngoceania',
		'installedpackages/pfblockerngsouthamerica',
		'installedpackages/pfblockerngproxyandsatellite',
		'installedpackages/pfblockerngfeedsdnsbl',
		'installedpackages/pfblockernggroupsdnsbl',
		'installedpackages/pfblockerngblacklist',
		'installedpackages/pfblockerngglobal',
		'installedpackages/pfblockerngsafesearch'
	];

	$ret = [
		'xmlrpc_recv_result' => false
	];
	foreach ($section_paths as $path) {
		$old_section = config_get_path($path, []);
		$new_section = array_get_path($new_sections, $path, []);

		// Don't save empty configuration sections.
		if (empty($old_section) && empty($new_section)) {
			continue;
		}
		// Ignore unchanged configuration sections.
		if ($old_section === $new_section) {
			continue;
		}

		$ret[$path] = array_merge($old_section, $new_section);
		$ret['xmlrpc_recv_result'] = true;
	}

	return $ret;
}

/**
 * Issue #3452 -- both send transports honour the stored `sync/syncscope`
 * (docs/specs/xmlrpc-per-field-sync.md, "Wire contract and transports").
 *
 * `all` and `lists` reproduce the pre-change transports byte for byte; `policy` sends the gate
 * leaf plus the policy projection (automatic: the path list; manual: one
 * `restore_config_section` call per enabled target carrying the `installedpackages` subtree);
 * any other stored value, including an unstored leaf, sends no pfBlockerNG content. The
 * registry default alone never sends: only the stored leaf counts.
 *
 * The real pfblockerng_sync_on_changes() drives the manual path through the recording
 * XML_RPC2_Client double (issue #6625), so the assertions compare what a real client would be asked to
 * send with the expected method, payload and timeout.
 */
#[CoversFunction('pfblockerng_plugin_xmlrpc_send')]
#[CoversFunction('pfblockerng_do_xmlrpc_sync')]
#[CoversFunction('pfblockerng_sync_on_changes')]
final class SyncPolicyTransportTest extends TestCase
{
	use SyncPolicyFixtureTrait;

	private const SYNC_ROOT    = 'installedpackages/pfblockerngsync/config/0';
	private const GATE         = self::SYNC_ROOT . '/syncscope';
	private const GLOBAL_ROOT  = 'installedpackages/pfblockerngglobal';
	private const EMPTY_LEAF   = self::GLOBAL_ROOT . '/feed_Empty';
	private const ABSENT_LEAF  = self::GLOBAL_ROOT . '/feed_Absent';
	private const TIMEOUT      = '37';
	private const UNSTORED     = "\0unstored";
	private const ENABLED_IPS  = ['192.0.2.10', '192.0.2.11'];
	private const DISABLED_IP  = '192.0.2.12';

	private mixed $savedConfig = NULL;
	private bool $hadConfig    = FALSE;

	protected function setUp(): void
	{
		global $pfb;
		// The sync run logs through pfb_logger(); a missing log dir would raise a diagnostic.
		@mkdir($pfb['logdir'], 0777, TRUE);
		// The pass records its attempts under outpostdir; a missing dir would raise a diagnostic.
		@mkdir($pfb['outpostdir'], 0777, TRUE);
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;
		$this->resetClientRecords();
	}

	protected function tearDown(): void
	{
		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		$this->resetClientRecords();
	}

	private function resetClientRecords(): void
	{
		unset(
			$GLOBALS['pfb_test_xmlrpc_connection'],
			$GLOBALS['pfb_test_xmlrpc_connections'],
			$GLOBALS['pfb_test_xmlrpc_calls'],
			$GLOBALS['pfb_test_xmlrpc_fail'],
			$GLOBALS['pfb_test_xmlrpc_fail_times'],
			$GLOBALS['pfb_test_xmlrpc_attempts'],
			$GLOBALS['pfb_test_sleeps'],
			$GLOBALS['pfb_test_xmlrpc_request_uris'],
			$GLOBALS['pfb_test_file_notices']
		);
	}

	/** @return list<array{0:string,1:mixed,2:mixed}> every xmlrpc_method() call, in order */
	private function calls(): array
	{
		return $GLOBALS['pfb_test_xmlrpc_calls'] ?? [];
	}

	/** @return list<string> every peer address the client was pointed at, in order */
	private function dialled(): array
	{
		return array_column($GLOBALS['pfb_test_xmlrpc_connections'] ?? [], 'ip');
	}

	/** @return array<int,array<string,string>> two enabled targets and one disabled */
	private static function targets(): array
	{
		return [
			0 => [
				'varsyncdestinenable' => 'on',
				'varsyncipaddress'    => self::ENABLED_IPS[0],
				'varsyncport'         => '443',
				'varsyncprotocol'     => 'https',
				'varsyncusername'     => 'admin',
				'varsyncpassword'     => 'secret-a',
			],
			1 => [
				'varsyncdestinenable' => 'on',
				'varsyncipaddress'    => self::ENABLED_IPS[1],
				'varsyncport'         => '8443',
				'varsyncprotocol'     => 'http',
				'varsyncusername'     => 'syncuser',
				'varsyncpassword'     => 'secret-b',
			],
			2 => [
				'varsyncdestinenable' => '',
				'varsyncipaddress'    => self::DISABLED_IP,
				'varsyncport'         => '443',
				'varsyncprotocol'     => 'https',
				'varsyncusername'     => 'admin',
				'varsyncpassword'     => 'secret-c',
			],
		];
	}

	/**
	 * Installs $sections as the node's config with a Sync section carrying $scope (omitted for
	 * UNSTORED) and sync mode $mode.
	 *
	 * @param array<string,mixed> $sections
	 */
	private function seed(array $sections, mixed $scope, string $mode): void
	{
		$sync = ['varsynconchanges' => $mode, 'varsynctimeout' => self::TIMEOUT, 'row' => self::targets()];
		if ($scope !== self::UNSTORED) {
			$sync = ['syncscope' => $scope] + $sync;
		}
		$sections['pfblockerngsync'] = ['config' => [0 => $sync]];
		$GLOBALS['config']           = ['installedpackages' => $sections];
		$this->resetClientRecords();
	}

	/**
	 * The disk-shaped fixture (every leaf a string) plus one stored '' policy leaf.
	 *
	 * @return array{sections: array<string,mixed>, policy: array<string,string>, nonpolicy: array<string,string>}
	 */
	private static function node(): array
	{
		$fx = self::diskFixture();
		self::setPath($fx['sections'], ['pfblockerngglobal', 'feed_Empty'], '');
		$policy = [];
		foreach ($fx['policy'] as $path => $value) {
			$policy[$path] = $value;
			if ($path === self::GLOBAL_ROOT . '/feed_alt_Foo') {
				$policy[self::EMPTY_LEAF] = '';
			}
		}
		$fx['policy'] = $policy;
		// The Sync section is replaced by seed(); its fixture leaves never reach the config.
		foreach (array_keys($fx['nonpolicy']) as $path) {
			if (str_starts_with($path, 'installedpackages/pfblockerngsync/')) {
				unset($fx['nonpolicy'][$path]);
			}
		}

		return $fx;
	}

	/** Independent oracle: the payload core ends up with for path => stored-leaf, '' arriving as []. */
	private static function expectedPayload(array $leaves): array
	{
		$payload = [];
		foreach ($leaves as $path => $value) {
			self::setPath($payload, explode('/', $path), $value === '' ? [] : $value);
		}

		return $payload;
	}

	/** @return list<string> */
	private function autoPaths(): array
	{
		return $this->assertNoDiagnostics(static fn (): array => pfblockerng_plugin_xmlrpc_send());
	}

	private function runManual(): void
	{
		$this->assertNoDiagnostics(static function (): void {
			pfblockerng_sync_on_changes();
		});
	}

	/** @return list<array{0:string,1:mixed,2:mixed}> the calls one manual run made */
	private function manualCalls(): array
	{
		$this->runManual();

		return $this->calls();
	}

	/** @return iterable<string,array{0:mixed}> */
	public static function nonSendingScopeProvider(): iterable
	{
		yield 'unstored leaf (registry default alone never sends)' => [self::UNSTORED];
		yield "empty string"                                    => [''];
		yield 'case variant Policy'                              => ['Policy'];
		yield 'trailing space'                                   => ['policy '];
		yield 'unknown token'                                    => ['bogus'];
		yield 'array'                                            => [['policy']];
	}

	/** @return iterable<string,array{0:string}> */
	public static function legacyScopeProvider(): iterable
	{
		yield 'all' => ['all'];
		yield 'lists' => ['lists'];
	}

	// --- automatic transport ---------------------------------------------------

	public function testAutoPolicyReturnsTheGateThenTheProjectionAndMakesNoClientCall(): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'auto');

		$paths = $this->autoPaths();

		$this->assertSame([self::GATE, ...array_keys($fx['policy'])], $paths, 'gate first, then the projection in order');
		$this->assertSame(1, array_count_values($paths)[self::GATE], 'the gate leaf is listed once');
		$this->assertSame([], array_filter($paths, static fn (string $p): bool => str_ends_with($p, '/varsynconchanges')), 'varsynconchanges never travels');
		$this->assertSame([], $this->calls(), 'the automatic hook hands pfSense a path list and never calls a client');
	}

	#[DataProvider('legacyScopeProvider')]
	public function testAutoLegacyScopesEqualThePreChangePaths(string $scope): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], $scope, 'auto');

		$paths = $this->autoPaths();

		// #3770: scope 'all' also hands pfSense the pfB-DNS enable, the one leaf of pfblockerngdns that is not node-local.
		$expected = pfb_test_prechange_plugin_xmlrpc_send($scope === 'lists' ? PfbToggle::On : PfbToggle::Off);
		if ($scope === 'all') {
			$expected[] = 'installedpackages/pfblockerngdns/config/0/pfb_dns';
		}
		$this->assertSame($expected, $paths);
		$this->assertCount($scope === 'lists' ? 20 : 24, $paths, 'varsynconchanges plus the 19 or 22 whole sections, plus the pfB-DNS enable for all');
		$this->assertSame(self::SYNC_ROOT . '/varsynconchanges', $paths[0]);
		$this->assertSame($scope === 'all', in_array('installedpackages/pfblockerng', $paths, TRUE), 'only all carries the General section');
		$this->assertNotContains(self::GATE, $paths, 'legacy scopes never carry the gate leaf');
		$this->assertNotContains('installedpackages/pfblockerngdns', $paths, 'the whole pfB-DNS section never travels');
	}

	#[DataProvider('nonSendingScopeProvider')]
	public function testAutoSendsNothingForAnyOtherStoredScope(mixed $scope): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], $scope, 'auto');

		$this->assertSame([], $this->autoPaths());
		$this->assertSame([], $this->calls());
	}

	public function testAutoStaysSilentUnlessChangeSyncIsAuto(): void
	{
		$fx = self::node();
		foreach (['manual', 'disabled', ''] as $mode) {
			$this->seed($fx['sections'], PFB_SYNC_POLICY, $mode);
			$this->assertSame([], $this->autoPaths(), "varsynconchanges '{$mode}' must not return paths");
		}
	}

	// --- manual transport ------------------------------------------------------

	public function testManualPolicySendsRestoreConfigSectionOncePerEnabledTarget(): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'manual');

		$calls = $this->manualCalls();

		$payload = self::expectedPayload([self::GATE => PFB_SYNC_POLICY] + $fx['policy']);
		$this->assertSame(
			[['restore_config_section', $payload, 37, 37000], ['restore_config_section', $payload, 37, 37000]],
			$calls,
			'one restore_config_section per enabled target, the payload itself, the configured limit: seconds for the peer, milliseconds for the client (issue #6625)'
		);
		$this->assertSame(self::ENABLED_IPS, $this->dialled(), 'the disabled target is never dialled');
		$this->assertSame(['installedpackages'], array_keys($calls[0][1]), 'core strips the installedpackages key itself; the payload is never wrapped again');
		$this->assertArrayNotHasKey('installedpackages', $calls[0][1]['installedpackages']);
		$this->assertSame(1, substr_count(serialize($calls[0][1]), '"syncscope"'), 'the gate leaf travels once');
		$this->assertSame(PFB_SYNC_POLICY, array_get_path($calls[0][1], self::GATE));
		$this->assertSame('MISSING', array_get_path($calls[0][1], self::SYNC_ROOT . '/varsynconchanges', 'MISSING'));
		$this->assertSame([], array_diff(array_column($calls, 0), ['restore_config_section']), 'no probe, no exec, no merge');
	}

	#[DataProvider('legacyScopeProvider')]
	public function testManualLegacyScopesEqualThePreChangeCalls(string $scope): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], $scope, 'manual');

		$actual = $this->manualCalls();
		$this->assertCount(2, $actual, 'one merge per enabled target');
		$actualDialled = $this->dialled();

		$this->seed($fx['sections'], $scope, 'manual');
		foreach (array_slice(self::targets(), 0, 2) as $t) {
			pfb_test_prechange_do_xmlrpc_sync(
				$t['varsyncipaddress'],
				$t['varsyncport'],
				$t['varsyncprotocol'],
				$t['varsyncusername'],
				$t['varsyncpassword'],
				(int) self::TIMEOUT,
				$scope === 'lists' ? PfbToggle::On : PfbToggle::Off
			);
		}

		$this->assertSame($this->calls(), array_map(static fn(array $call): array => array_slice($call, 0, 3), $actual), 'identical method, payload and number for the peer per target');
		$this->assertSame($this->dialled(), $actualDialled);
		$this->assertSame('merge_installedpackages_section', $actual[0][0]);
		$this->assertSame([37, 37000], array_slice($actual[0], 2), 'issue #6625: seconds for the peer, milliseconds for the client');
		$this->assertCount($scope === 'lists' ? 19 : 22, $actual[0][1], 'the 19 or 22 whole sections');
		foreach ($actual[0][1] as $section => $blob) {
			$this->assertSame($GLOBALS['config']['installedpackages'][$section], $blob, "{$section} is sent whole");
		}
	}

	#[DataProvider('nonSendingScopeProvider')]
	public function testManualSendsNothingForAnyOtherStoredScope(mixed $scope): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], $scope, 'manual');

		$this->assertSame([], $this->manualCalls());
		$this->assertSame([], $this->dialled(), 'no client is even pointed at a peer');
	}

	/** @return iterable<string,array{0:string,1:string}> scope => the per-target status line format */
	public static function statusLineProvider(): iterable
	{
		yield 'policy: core returns true whatever the peer did' => [PFB_SYNC_POLICY, 'XMLRPC policy sync to [ %s ] sent, acceptance unconfirmed.'];
		yield 'all: the legacy line, byte-exact'                  => ['all', 'XMLRPC sync to [ %s ] completed successfully.'];
		yield 'lists: the legacy line, byte-exact'                => ['lists', 'XMLRPC sync to [ %s ] completed successfully.'];
	}

	#[DataProvider('statusLineProvider')]
	public function testManualSyncStatusLineNeverClaimsPolicyAcceptance(string $scope, string $format): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], $scope, 'manual');
		$GLOBALS['pfb_test_logger_calls'] = [];

		$this->runManual();

		$lines = array_values(array_filter(
			array_column($GLOBALS['pfb_test_logger_calls'], 'message'),
			static fn (string $message): bool => str_contains($message, ' sync to [ ')
		));
		$this->assertSame([sprintf($format, self::ENABLED_IPS[0] . ':443'), sprintf($format, self::ENABLED_IPS[1] . ':8443')], $lines);
	}

	// --- both transports derive from one path list ------------------------------

	public function testCoreDefaultBranchOverTheAutoPathsBuildsTheManualPayload(): void
	{
		$fx = self::node();

		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'auto');
		$paths      = $this->autoPaths();
		$configCopy = $GLOBALS['config'];
		$xml        = [];
		foreach ($paths as $path) {
			array_set_path($xml, $path, array_get_path($configCopy, $path, []));
		}

		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'manual');
		$manual = $this->manualCalls()[0][1];

		$this->assertSame($manual, $xml, 'both transports put the same array on the wire');
		$this->assertContains(self::EMPTY_LEAF, $paths, 'a stored empty string is listed');
		$this->assertSame([], array_get_path($xml, self::EMPTY_LEAF, 'MISSING'), 'and arrives as an empty array');
		$this->assertNotContains(self::ABSENT_LEAF, $paths, 'an absent key has no path');
		$this->assertSame('MISSING', array_get_path($manual, self::ABSENT_LEAF, 'MISSING'));
	}

	public function testManualBuilderNormalizesInMemoryLeavesAsWriteConfigPersistsThem(): void
	{
		$memory = ['pfblockerngglobal' => [
			'feed_True'  => TRUE,
			'feed_False' => FALSE,
			'feed_Int'   => 7,
			'feed_Float' => 1.5,
			'feed_Empty' => '',
			'feed_Arr'   => [],
			'feed_Str'   => 'x',
		]];
		$persisted = ['pfblockerngglobal' => [
			'feed_True'  => '',
			'feed_Int'   => '7',
			'feed_Float' => '1.5',
			'feed_Empty' => '',
			'feed_Arr'   => [],
			'feed_Str'   => 'x',
		]];

		$this->seed($memory, PFB_SYNC_POLICY, 'manual');
		$fromMemory = $this->manualCalls();
		$this->assertSame(FALSE, $GLOBALS['config']['installedpackages']['pfblockerngglobal']['feed_False'], 'the sender\'s own configuration is not rewritten');
		$this->assertSame(TRUE, $GLOBALS['config']['installedpackages']['pfblockerngglobal']['feed_True']);

		$this->seed($persisted, PFB_SYNC_POLICY, 'manual');
		$fromPersisted = $this->manualCalls();

		$this->assertSame($fromPersisted, $fromMemory, 'the in-memory configuration sends what its persisted form would');
		$this->assertSame(
			[
				'pfblockerngsync'   => ['config' => [0 => ['syncscope' => PFB_SYNC_POLICY]]],
				'pfblockerngglobal' => [
					'feed_True'  => [],
					'feed_Int'   => '7',
					'feed_Float' => '1.5',
					'feed_Empty' => [],
					'feed_Arr'   => [],
					'feed_Str'   => 'x',
				],
			],
			$fromMemory[0][1]['installedpackages'],
			'true and the empty string arrive as [], false is omitted, other scalars are strings'
		);
	}

	// --- what never leaves the node ----------------------------------------------

	public function testCredentialsAndLocalLeavesNeverTravelButAFeedUrlKeyDoes(): void
	{
		$fx = self::node();
		$this->assertNotEmpty($fx['nonpolicy'], 'vacuity guard: the fixture holds non-policy leaves');
		$fixtureText = serialize($fx['sections']);

		$sentinels = array_values(self::credentialValues());
		foreach (self::blacklistCredentials() as [$user, $pass]) {
			array_push($sentinels, $user, $pass);
		}
		$this->assertCount(11, $sentinels, 'the seven registry credentials plus two Blacklist rows of username and password');
		foreach (array_merge($sentinels, array_values($fx['nonpolicy'])) as $needle) {
			$this->assertStringContainsString($needle, $fixtureText, "vacuity guard: the fixture holds {$needle}");
		}

		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'auto');
		$paths = $this->autoPaths();
		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'manual');
		$payload = $this->manualCalls()[0][1];
		$wire    = serialize($payload);

		foreach (array_keys($fx['nonpolicy']) as $path) {
			$this->assertNotContains($path, $paths, "{$path} must not be an automatic path");
			$this->assertSame('MISSING', array_get_path($payload, $path, 'MISSING'), "{$path} must not be in the payload");
		}
		foreach (array_merge($sentinels, array_values($fx['nonpolicy'])) as $needle) {
			$this->assertStringNotContainsString($needle, $wire, "{$needle} leaked into the manual payload");
			$this->assertSame([], array_filter($paths, static fn (string $p): bool => str_contains($p, $needle)), "{$needle} leaked into the paths");
		}

		$this->assertContains(self::EMBEDDED_KEY_PATH, $paths, 'a feed URL embedding a key stays list policy');
		$this->assertStringContainsString(self::EMBEDDED_KEY_VALUE, $wire);
	}

	// --- receivers released before this change ----------------------------------------

	public function testReleasedReceiveHookIgnoresThePolicyPayload(): void
	{
		$fx = self::node();
		$this->seed($fx['sections'], PFB_SYNC_POLICY, 'manual');
		$call    = $this->manualCalls()[0];
		$payload = $call[1];
		$this->assertSame('restore_config_section', $call[0], 'vacuity guard: the payload under test is the policy payload');
		$this->assertSame(PFB_SYNC_POLICY, array_get_path($payload, self::GATE), 'vacuity guard: it carries the gate leaf');

		$legacy = ['installedpackages' => [
			'pfblockerngsync'   => ['config' => [0 => ['varsynconchanges' => 'auto']]],
			'pfblockerngglobal' => ['feed_Foo' => 'changed on the sender'],
		]];
		$live = pfb_test_released_plugin_xmlrpc_recv($legacy);
		$this->assertTrue($live['xmlrpc_recv_result'] ?? NULL, 'vacuity guard: the released hook applies a legacy auto payload');

		$this->assertSame([], pfb_test_released_plugin_xmlrpc_recv($payload));
	}

	/**
	 * Issue #6556: the field is in seconds and at most 600; a higher stored value counts as 600 and stays as it is stored. Nothing, 0 and
	 * what is no positive number are the default of 150 seconds: 0 would be no time limit at all. Issue #6625: the peer makes the number it
	 * gets the socket limit of its request, in seconds, so it gets the seconds; the sender's own client takes milliseconds.
	 */
	#[TestWith(['37', 37])]
	#[TestWith(['600', 600])]
	#[TestWith(['5000', 600])]
	#[TestWith(['', 150])]
	#[TestWith(['0', 150])]
	#[TestWith(['00', 150])]
	#[TestWith(['abc', 150])]
	#[TestWith(['-5', 150])]
	public function testThePeerGetsTheLimitInSecondsAndTheSendersClientInMilliseconds(string $stored, int $seconds): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		config_set_path(self::SYNC_ROOT . '/varsynctimeout', $stored);

		$calls = $this->manualCalls();
		$this->assertSame([$seconds, $seconds], array_column($calls, 2), 'what the peer gets');
		$this->assertSame([$seconds * 1000, $seconds * 1000], array_column($calls, 3), "the limit of the sender's client");
		$this->assertSame($stored, config_get_path(self::SYNC_ROOT . '/varsynctimeout'));
	}

	/** As pfSense's client: a request that fails is made four times, a second apart, and the last error is the result. */
	public function testAFailedRequestIsMadeFourTimes(): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		$peer = self::targets()[0]['varsyncipaddress'];
		$GLOBALS['pfb_test_xmlrpc_fail'][$peer] = 'A communications error occurred while attempting to call XMLRPC method restore_config_section: Request timed out after 150 second(s)';
		$GLOBALS['pfb_test_xmlrpc_attempts'] = 0;
		$GLOBALS['pfb_test_sleeps'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];
		$_SERVER['REQUEST_URI'] = '/pfblockerng/pfblockerng_sync.php';

		$sent = pfblockerng_do_xmlrpc_sync($peer, '443', 'https', 'admin', 'secret', '150', $error);
		$uri = $_SERVER['REQUEST_URI'] ?? NULL;
		unset($_SERVER['REQUEST_URI']);

		$this->assertFalse($sent);
		$this->assertSame('timeout', $error);
		$this->assertSame(4, $GLOBALS['pfb_test_xmlrpc_attempts']);
		$this->assertSame([1, 1, 1], $GLOBALS['pfb_test_sleeps'], 'a second between the attempts, none after the last');
		$text = 'A communications error occurred while attempting to call XMLRPC method restore_config_section: Request timed out after 150 second(s)';
		$this->assertSame([...array_fill(0, 3, [LOG_NOTICE, "Retrying XMLRPC Request due to error: {$text}"]), [LOG_ERR, $text]],
			array_map(static fn(array $call): array => [$call['priority'], $call['message']], $GLOBALS['pfb_test_logger_calls']), 'the system log has each retry and the last error');
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'] ?? [], 'one notice, as from pfSense\'s client');
		$this->assertSame('A communications error occurred while attempting to call XMLRPC method restore_config_section: Request timed out after 150 second(s)',
			$GLOBALS['pfb_test_file_notices'][0]['notice'], 'the message of the failed connection without its file and line');
		$this->assertSame(['sync_settings', 'XMLRPC Error'], [$GLOBALS['pfb_test_file_notices'][0]['id'], $GLOBALS['pfb_test_file_notices'][0]['category']]);
		$this->assertSame([NULL, NULL, NULL, NULL], $GLOBALS['pfb_test_xmlrpc_request_uris'], "as pfSense's client: no REQUEST_URI during a call");
		$this->assertSame('/pfblockerng/pfblockerng_sync.php', $uri, 'and the page has it back');
	}

	/** @return array<string, array{string}> ports that pfSense's is_port() takes and PHP's parse_url() refuses */
	public static function unparsablePorts(): array
	{
		return ['a service name' => ['https'], 'more than five digits' => ['000443']];
	}

	/** Issue #6665: a target whose address PHP cannot parse is a failed send of that target, and its text has no password. */
	#[DataProvider('unparsablePorts')]
	public function testATargetWhoseAddressCannotBeParsedIsAFailedSendWithoutThePassword(string $port): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		$GLOBALS['pfb_test_xmlrpc_attempts'] = 0;
		$GLOBALS['pfb_test_sleeps'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];

		$sent = pfblockerng_do_xmlrpc_sync('192.0.2.7', $port, 'https', 'admin', 'Thr0w@way', '150', $error);

		$this->assertFalse($sent);
		$this->assertSame('transport error', $error);
		$text = "The XMLRPC target https://192.0.2.7:{$port}/xmlrpc.php is not a valid address.";
		$this->assertSame([[LOG_ERR, $text]], array_map(static fn(array $call): array => [$call['priority'], $call['message']], $GLOBALS['pfb_test_logger_calls']),
			'one line in the system log, without the login');
		$this->assertSame([$text], array_column($GLOBALS['pfb_test_file_notices'] ?? [], 'notice'), 'one notice, without the login');
		$this->assertSame([0, []], [$GLOBALS['pfb_test_xmlrpc_attempts'], $GLOBALS['pfb_test_sleeps']], 'no request is made and none is waited for');
	}

	/** Issue #6665: a first target whose address cannot be parsed does not end the send; the target after it gets its request. */
	public function testATargetWhoseAddressCannotBeParsedDoesNotStopTheTargetsAfterIt(): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		config_set_path(self::SYNC_ROOT . '/row/0/varsyncport', 'https');

		$calls = $this->manualCalls();

		$this->assertSame([self::ENABLED_IPS[1]], $this->dialled(), 'no client for the first target, one for the second');
		$this->assertCount(1, $calls);
	}

	/** The request goes to the stored address, port and protocol with the stored login, as a call of pfSense's XMLRPC methods to a peer whose certificate is its own. */
	public function testTheRequestGoesToTheStoredTargetWithItsLoginAndTheOptionsOfPfSensesClient(): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		config_set_path('system/webgui/protocol', 'http');

		$this->assertTrue(pfblockerng_do_xmlrpc_sync('192.0.2.7', '8443', 'https', 'ad min', 'p@ss/w:rd', '150'));

		$this->assertSame(['ip' => '192.0.2.7', 'port' => '8443', 'username' => 'ad min', 'password' => 'p@ss/w:rd', 'protocol' => 'https'], $GLOBALS['pfb_test_xmlrpc_connection'],
			'the stored protocol, not the one the port and the GUI would give');
		$this->assertSame(['prefix' => 'pfsense.', 'sslverify' => FALSE, 'connectionTimeout' => 150000], $GLOBALS['pfb_test_xmlrpc_options']);
	}

	/** A request that fails once and then works is a send. */
	public function testARequestThatWorksAtTheSecondAttemptIsSent(): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		$peer = self::targets()[0]['varsyncipaddress'];
		$GLOBALS['pfb_test_xmlrpc_fail'][$peer] = 'Exception calling XMLRPC method restore_config_section # reset by peer';
		$GLOBALS['pfb_test_xmlrpc_fail_times'][$peer] = 1;
		$GLOBALS['pfb_test_xmlrpc_attempts'] = 0;

		$this->assertTrue(pfblockerng_do_xmlrpc_sync($peer, '443', 'https', 'admin', 'secret', '150', $error));
		$this->assertSame(2, $GLOBALS['pfb_test_xmlrpc_attempts']);
	}

	/** As pfSense's client: a target without a stored protocol is https on port 443 or when this node's GUI is https, else http. */
	#[TestWith(['443', 'http', 'https'])]
	#[TestWith(['8443', 'https', 'https'])]
	#[TestWith(['8080', 'http', 'http'])]
	public function testATargetWithoutAProtocolTakesTheOneOfPfSense(string $port, string $gui, string $scheme): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		config_set_path('system/webgui/protocol', $gui);

		$this->assertTrue(pfblockerng_do_xmlrpc_sync(self::targets()[0]['varsyncipaddress'], $port, '', 'admin', 'secret', '150'));
		$this->assertSame($scheme, $GLOBALS['pfb_test_xmlrpc_connection']['protocol']);
	}

	/**
	 * Issue #6661: a wrong password is not tried again. Three more attempts made the peer's sshguard block the sender, and the time-out
	 * of the last one was then the recorded error. Any other fault of the peer is still tried four times.
	 */
	#[TestWith(['Exception calling XMLRPC method restore_config_section #-1 : Authentication failed: Invalid username or password', 1, 'authentication failed'])]
	#[TestWith(['Exception calling XMLRPC method restore_config_section #-2 : Authentication failed: not enough privileges', 1, 'authentication failed'])]
	#[TestWith(['An authentication failure occurred while trying to access https://h:443/xmlrpc.php (restore_config_section).', 1, 'authentication failed'])]
	#[TestWith(['Exception calling XMLRPC method restore_config_section #-1 : Unable to merge: Authentication failed is not it', 4, 'authentication failed'])]
	#[TestWith(['Exception calling XMLRPC method restore_config_section #-1 : boom', 4, 'the peer returned an XMLRPC fault'])]
	public function testAnAuthenticationFailureIsNotTriedAgain(string $text, int $attempts, string $class): void
	{
		$this->seed(self::node()['sections'], PFB_SYNC_POLICY, 'manual');
		$peer = self::targets()[0]['varsyncipaddress'];
		$GLOBALS['pfb_test_xmlrpc_fail'][$peer] = $text;
		$GLOBALS['pfb_test_xmlrpc_attempts'] = 0;
		$GLOBALS['pfb_test_sleeps'] = [];
		$GLOBALS['pfb_test_logger_calls'] = [];

		$this->assertFalse(pfblockerng_do_xmlrpc_sync($peer, '443', 'https', 'admin', 'secret', '150', $error));
		$this->assertSame($class, $error);
		$this->assertSame([...array_fill(0, $attempts - 1, LOG_NOTICE), LOG_ERR], array_column($GLOBALS['pfb_test_logger_calls'], 'priority'),
			'the system log has a line for each further attempt and one for the error');
		$this->assertSame($attempts, $GLOBALS['pfb_test_xmlrpc_attempts']);
		$this->assertCount($attempts - 1, $GLOBALS['pfb_test_sleeps']);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'the notice is filed all the same');
	}
}
