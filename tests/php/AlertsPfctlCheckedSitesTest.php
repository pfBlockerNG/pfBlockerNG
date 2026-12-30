<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;

/**
 * The Alerts page's IP actions run no pfctl. An Exempt entry or a Permit entry
 * is a setting (issue #4706, #4770): adding or removing one stores its
 * Custom Source for the next Update. An Unlock or a Lock asks Core (issue
 * #1508), which has the Outpost change the table.
 *
 * delete_ip/delete_ipwhitelist remain top-level page code and keep their
 * source-evaluated oracle coverage. Alerts IP mutations use the package seam
 * directly so store/config ordering and explicit redirect results are tested
 * without executing page headers or exits.
 *
 * $pfb['pfctl'] is a shim that logs each call to PFB_TEST_LOG (the same shape
 * as AlertsLivePunchApplyTest::writeShim()), so a test proves no pfctl ran.
 */
final class AlertsPfctlCheckedSitesTest extends TestCase
{
	private string $tmp;
	private string $shim;
	private string $logPath;

	/**
	 * issue #1666: setUp() below overrides every $pfb['pfctl']/['aliasdir']/
	 * ['dbdir']/['permitdir']/['supptxt']/['supptxt_v6']/
	 * ['ipconfig']/['logdir']/['log']/['errlog'] key (10 total) to point inside
	 * $this->tmp, and tearDown() deletes $this->tmp -- without a restore, every
	 * LATER test class inherits those keys pointing at an already-deleted
	 * directory (mirrors the DnsblVipInterfaceValidationTest save/restore idiom
	 * used elsewhere in this suite). $GLOBALS['config'] is likewise replaced and
	 * must be restored (mirrors CollectLocalIpAliasTest's hadConfig/savedConfig).
	 */
	private array $savedPfb = [];
	private array $hadPfb   = [];
	private bool $hadConfig   = false;
	private mixed $savedConfig = null;
	private bool $hadSession   = false;
	private mixed $savedSession = null;

	public static function setUpBeforeClass(): void
	{
		$src = php_strip_whitespace(
			dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php'
		);
		if ($src === '') {
			throw new RuntimeException('test bootstrap: failed to read comment-free pfblockerng_alerts.php');
		}

		// Region 1: the delete_ip case body (own trailing break;) -- wrapped in a
		// throwaway switch so `break;` has a valid target.
		if (!function_exists('pfb_alerts_oracle_delete_ip')) {
			$start = strpos($src, "case 'delete_ip':");
			$end = strpos($src, "case 'delete_ipwhitelist':", $start === FALSE ? 0 : $start);
			if ($start === FALSE || $end === FALSE || $end <= $start) {
				throw new RuntimeException('test bootstrap: delete_ip region not found');
			}
			$region = substr($src, $start + strlen("case 'delete_ip':"), $end - $start - strlen("case 'delete_ip':"));
			eval(
				'function pfb_alerts_oracle_delete_ip(string $entry, string $table, array &$clists): array {'
				. ' global $pfb; $pfb_found = TRUE; $savemsg = \'\'; $type = \'\'; $config_flushed = FALSE;'
				. ' switch (1) { case 1:'
				. $region
				. ' }'
				. ' if ($pfb_found && !$config_flushed) { write_config("pfBlockerNG: Deleted [ {$entry} ] from {$type} customlist", FALSE); }'
				. ' return [\'pfb_found\' => $pfb_found, \'savemsg\' => $savemsg]; }'
			);
		}

		// Region 2: the delete_ipwhitelist case body (own trailing break;).
		if (!function_exists('pfb_alerts_oracle_delete_ipwhitelist')) {
			$start = strpos($src, "case 'delete_ipwhitelist':");
			$end = strpos($src, 'default:', $start === FALSE ? 0 : $start);
			if ($start === FALSE || $end === FALSE || $end <= $start) {
				throw new RuntimeException('test bootstrap: delete_ipwhitelist region not found');
			}
			$region = substr($src, $start + strlen("case 'delete_ipwhitelist':"), $end - $start - strlen("case 'delete_ipwhitelist':"));
			eval(
				'function pfb_alerts_oracle_delete_ipwhitelist(string $entry, string $table, array &$clists): array {'
				. ' global $pfb; $pfb_found = TRUE; $savemsg = \'\'; $type = \'\'; $config_flushed = FALSE;'
				. ' switch (1) { case 1:'
				. $region
				. ' }'
				. ' if ($pfb_found && !$config_flushed) { write_config("pfBlockerNG: Deleted [ {$entry} ] from {$type} customlist", FALSE); }'
				. ' return [\'pfb_found\' => $pfb_found, \'savemsg\' => $savemsg]; }'
			);
		}

	}

	protected function setUp(): void
	{
		global $pfb;

		$this->tmp       = sys_get_temp_dir() . '/pfb_alerts_checked_sites_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir($this->tmp, 0777, TRUE);
		mkdir("{$this->tmp}/alias", 0777, TRUE);
		mkdir("{$this->tmp}/permit", 0777, TRUE);
		mkdir("{$this->tmp}/db", 0777, TRUE);

		$this->logPath   = "{$this->tmp}/calls.log";
		putenv("PFB_TEST_LOG={$this->logPath}");
		$this->shim = $this->writeShim();

		// issue #1666: save every $pfb key this test overrides below, before
		// overriding them, so tearDown() can restore them once $this->tmp (which
		// most of them point inside) is deleted.
		foreach (['pfctl', 'aliasdir', 'dbdir', 'outpostdir', 'permitdir', 'dnsbl_unlock', 'supptxt',
			  'supptxt_v6', 'ipconfig', 'logdir', 'log', 'errlog', 'pending_marker', 'core_settings_failed'] as $k) {
			$this->hadPfb[$k]   = array_key_exists($k, $GLOBALS['pfb'] ?? []);
			$this->savedPfb[$k] = $GLOBALS['pfb'][$k] ?? NULL;
		}
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		$pfb['pfctl']     = $this->shim;
		$pfb['aliasdir']  = "{$this->tmp}/alias";
		$pfb['dbdir']     = "{$this->tmp}/db";
		$pfb['outpostdir']     = "{$this->tmp}/db";
		$pfb['permitdir'] = "{$this->tmp}/permit";
		$pfb['dnsbl_unlock'] = "{$this->tmp}/dnsbl_unlock.txt";
		$pfb['supptxt']    = "{$this->tmp}/pfbsuppression.txt";
		$pfb['supptxt_v6'] = "{$this->tmp}/pfbsuppression_v6.txt";
		$pfb['ipconfig']   = [];
		$pfb['pending_marker']       = "{$this->tmp}/pending";
		$pfb['core_settings_failed'] = "{$this->tmp}/core_settings_failed";

		// pfb_logger() (called on a scripted pfctl failure) needs a writable log dir --
		// same seeding as AlertsLivePunchApplyTest/AliasDeltaApplyTest.
		$pfb['logdir'] = "{$this->tmp}/log";
		$pfb['log']    = "{$pfb['logdir']}/pfblockerng.log";
		$pfb['errlog'] = "{$pfb['logdir']}/pfblockerng_error.log";
		@mkdir($pfb['logdir'], 0777, TRUE);
		@file_put_contents($pfb['log'], '');
		@file_put_contents($pfb['errlog'], '');

		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['config'] = [];
		$this->hadSession   = isset($_SESSION);
		$this->savedSession = $_SESSION ?? NULL;
		$_SESSION = [];
	}

	protected function tearDown(): void
	{
		putenv('PFB_TEST_LOG');
		putenv('PFB_TEST_SHOW_ENTRY');
		rmdir_recursive($this->tmp);
		unset($GLOBALS['pfb_test_write_config_calls']);
		unset($GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result'], $GLOBALS['pfb_test_config_read_calls']);
		unset($GLOBALS['pfb_test_core_call']);

		// issue #1666: restore every $pfb key overridden in setUp() -- otherwise
		// every later test class inherits $pfb['log'] etc. pointing at the tree
		// just deleted above.
		foreach ($this->savedPfb as $k => $value) {
			if ($this->hadPfb[$k]) {
				$GLOBALS['pfb'][$k] = $value;
			} else {
				unset($GLOBALS['pfb'][$k]);
			}
		}
		$this->savedPfb = [];
		$this->hadPfb   = [];

		if ($this->hadConfig) {
			$GLOBALS['config'] = $this->savedConfig;
		} else {
			unset($GLOBALS['config']);
		}
		$this->savedConfig = null;

		if ($this->hadSession) {
			$_SESSION = $this->savedSession;
		} else {
			unset($_SESSION);
		}
		$this->savedSession = null;
	}

	/** Same shim shape as AlertsLivePunchApplyTest::writeShim(). */
	private function writeShim(): string
	{
		$shim = "{$this->tmp}/pfctl_shim.sh";
		file_put_contents($shim, <<<'SH'
#!/bin/sh
table=""
op=""
entry=""
while [ "$#" -gt 0 ]; do
	case "$1" in
		-t) table="$2"; shift 2 ;;
		-T) op="$2"; shift 2 ;;
		*) entry="$1"; shift ;;
	esac
done
printf '%s|%s|%s\n' "$op" "$table" "$entry" >> "$PFB_TEST_LOG"
if [ "$op" != "show" ] && [ -z "$entry" ]; then
	printf 'pfctl: no address specified\n' >&2
	exit 1
fi
if [ "$op" = "show" ] && [ -n "$PFB_TEST_SHOW_ENTRY" ]; then
	printf '%s\n' "$PFB_TEST_SHOW_ENTRY"
fi
if [ "$op" = "add" ]; then
	printf '1/1 addresses added.\n'
else
	printf '1/1 addresses deleted.\n'
fi
exit 0
SH
		);
		chmod($shim, 0755);
		return $shim;
	}

	/** Seed table's aliasdir mirror with $content. @return string its path */
	private function seedMirror(string $table, string $content): string
	{
		$mirror = "{$GLOBALS['pfb']['aliasdir']}/{$table}.txt";
		$this->assertNotFalse(file_put_contents($mirror, $content), 'test setup: failed to seed the mirror');
		return $mirror;
	}

	private function withFeedPassContention(callable $action): mixed
	{
		$holder = fopen("{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock", 'c');
		$this->assertNotFalse($holder, 'test setup: failed to open the feed-pass lock');
		$this->assertTrue(flock($holder, LOCK_EX | LOCK_NB), 'test setup: failed to hold the feed-pass lock');
		try {
			return $action();
		} finally {
			flock($holder, LOCK_UN);
			fclose($holder);
		}
	}

	// =====================================================================
	// delete_ipwhitelist
	// =====================================================================

	public function testDeleteIpWhitelistV4NotFoundSkipsWrite(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['group' => 0, 'data' => []]]];

		$GLOBALS['pfb_test_core_call'] = $this->core();

		$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

		$this->assertEmpty(
			$GLOBALS['pfb_test_write_config_calls'] ?? [],
			'a missing Permit entry must NOT call write_config()'
		);
		$this->assertFalse(pfb_pending_changes(), 'a missing Permit entry changes no setting, so nothing is pending');
		$this->assertSame([], $this->coreCalls, 'a missing Permit entry tells Core nothing');
		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('not found', $result['savemsg']);
	}

	// =====================================================================
	// ip_remove == 'unlock' | 'lock' -- issue #1508: Core holds the temporary
	// IP unlocks and has the Outpost punch or restore the table; the page
	// only asks Core and never runs pfctl or writes the mirror itself.
	// =====================================================================

	/** @var list<array{string, array}> the calls core() answered */
	private array $coreCalls = [];

	/** @var list<bool> whether a written change was pending when each SettingsChanged reached the fake Core */
	private array $pendingAtNotice = [];

	/**
	 * A fake pfb_core_call() whose Core holds $held and answers a Set with $set (default: taken); calls are recorded in coreCalls.
	 *
	 * @param list<array{address: string, table: string, expires: int}> $held
	 */
	private function core(array $held = [], ?array $set = NULL): callable
	{
		return function (string $method, array $params) use ($held, $set): array {
			$this->coreCalls[] = [$method, $params];
			if ($method === 'SettingsChanged') {	// Core reads config.xml then: it must hold the change, and the change be pending
				$this->pendingAtNotice[] = pfb_pending_changes() && ($GLOBALS['pfb_test_write_config_calls'] ?? []) !== [];
			}
			if ($method === 'GetTemporaryIPUnlocks') {
				return ['status' => 200, 'body' => ['unlocks' => $held], 'error' => NULL];
			}
			return $set ?? ['status' => 200, 'body' => [], 'error' => NULL];
		};
	}

	/** @return list<array> the params of each SetTemporaryIPUnlocks the fake Core took */
	private function sets(): array
	{
		return array_values(array_map(static fn (array $c): array => $c[1],
			array_filter($this->coreCalls, static fn (array $c): bool => $c[0] === 'SetTemporaryIPUnlocks')));
	}

	public function testIpRemoveUnlockAsksCoreUntilTheChosenExpiryAndRunsNoPfctl(): void
	{
		$result = pfb_alerts_ip_action('unlock', '198.51.100.22', 'pfB_Deny_v4', '', [], $this->core(), 1900000300);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame([['address' => '198.51.100.22', 'table' => 'pfB_Deny_v4', 'expires' => 1900000300]], $this->sets()[0]['unlocks'] ?? NULL);
		$this->assertFileDoesNotExist($this->logPath, 'the page runs no pfctl: Core has the Outpost punch the table');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Deny_v4.txt", 'the page writes no mirror');
	}

	public function testIpRemoveUnlockSaysWhenItEnds(): void
	{
		$result = pfb_alerts_ip_action('unlock', '198.51.100.22', 'pfB_Deny_v4', '', [], $this->core(), 1900000300);

		$this->assertStringContainsString('until ' . date('Y-m-d H:i', 1900000300), $result['savemsg']);
	}

	public function testIpRemoveUnlockIsAskedOfCoreWhileAnotherPassHoldsTheFeedPassLock(): void
	{
		$result = $this->withFeedPassContention(fn (): array =>
			pfb_alerts_ip_action('unlock', '198.51.100.22', 'pfB_Deny_v4', '', [], $this->core(), 1900000300));

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertCount(1, $this->sets(), 'Core, not the page, waits for the table');
	}

	public function testIpRemoveUnlockQueuedBehindAnUpdateSaysSo(): void
	{
		$result = pfb_alerts_ip_action('unlock', '2001:db8::22', 'pfB_Deny_v6', '', [],
			$this->core([], ['status' => 200, 'body' => ['queued' => TRUE], 'error' => NULL]), 1900000300);

		$this->assertStringContainsString('queued', $result['savemsg']);
		$this->assertStringContainsString('Update', $result['savemsg']);
		$this->assertFileDoesNotExist($this->logPath);
	}

	public function testIpRemoveUnlockCoreRefusesSaysWhy(): void
	{
		$result = pfb_alerts_ip_action('unlock', '198.51.100.24', 'pfB_Deny_v4', '', [], $this->core([],
			['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'pfctl: Table does not exist.']], 'error' => NULL]), 1900000300);

		$this->assertStringContainsString('was not unlocked', $result['savemsg']);
		$this->assertStringContainsString('Table does not exist', $result['savemsg']);
		$this->assertFileDoesNotExist($this->logPath);
	}

	public function testIpRemoveLockAsksCoreAndRunsNoPfctl(): void
	{
		$held = [['address' => '198.51.100.20', 'table' => 'pfB_Deny_v4', 'expires' => 1900000000],
			['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => 1900000000]];
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', [], $this->core($held));

		$this->assertStringContainsString('is blocked again in every firewall table', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame([$held[1]], $this->sets()[0]['unlocks'] ?? NULL);
		$this->assertArrayNotHasKey('exempt', $this->sets()[0], 'a Lock puts the address back');
		$this->assertFileDoesNotExist($this->logPath, 'the page runs no pfctl: Core has the Outpost restore the table');
	}

	public function testIpRemoveLockQueuedBehindAnUpdateSaysSo(): void
	{
		$held = [['address' => '198.51.100.20', 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]];
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', [],
			$this->core($held, ['status' => 200, 'body' => ['queued' => TRUE], 'error' => NULL]));

		$this->assertStringContainsString('queued', $result['savemsg']);
	}

	public function testIpRemoveLockOfAnAddressCoreHoldsNoUnlockOfSaysSoAndSendsNothing(): void
	{
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', [], $this->core());

		$this->assertStringContainsString('not temporarily unlocked', $result['savemsg']);
		$this->assertSame([], $this->sets());
		$this->assertFileDoesNotExist($this->logPath);
	}

	public function testIpRemoveLockCoreRefusesSaysWhy(): void
	{
		$held = [['address' => '198.51.100.20', 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]];
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', [], $this->core($held,
			['status' => 503, 'body' => ['error' => ['code' => 'unavailable', 'message' => 'pfctl: busy']], 'error' => NULL]));

		$this->assertStringContainsString('was not blocked again', $result['savemsg']);
		$this->assertStringContainsString('pfctl: busy', $result['savemsg']);
	}

	#[DataProvider('invalidActionProvider')]
	public function testUnexpectedAlertActionIsInert(mixed $action): void
	{
		$result = pfb_alerts_ip_action($action, '198.51.100.21', 'pfB_Deny_v4', '', [], $this->core());

		$this->assertTrue($result['redirect']);
		$this->assertSame('Cannot block or allow - Invalid action.', $result['savemsg']);
		$this->assertSame([], $this->coreCalls);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Deny_v4.txt");
	}

	public static function invalidActionProvider(): array
	{
		return [['bogus'], [''], [[]]];
	}

	// =====================================================================
	// ip_white
	// =====================================================================

	public function testIpWhiteDescriptionRejectsMissingNestedDataShape(): void
	{
		$table = 'pfB_Hostile_v4';
		$alias_path = "{$GLOBALS['pfb']['aliasdir']}/{$table}.txt";
		$update_path = "{$GLOBALS['pfb']['permitdir']}/Hostile_custom_v4.update";

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.33', $table, 'memo', [], $this->core());

		$this->assertStringContainsString('metadata missing', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($this->logPath, 'missing alias metadata must not call pfctl');
		$this->assertFileDoesNotExist($alias_path, 'missing alias metadata must not write the alias file');
		$this->assertArrayNotHasKey('installedpackages', $GLOBALS['config'] ?? [], 'missing alias metadata must not call config_set_path()');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'missing alias metadata must not call write_config()');
		$this->assertFileDoesNotExist($update_path, 'missing alias metadata must not touch the update flag');
	}

	/** Store the group at 0 with the Custom Sources $texts, the first named Mine. */
	private static function permitGroup(string $gtype, string ...$texts): void
	{
		$feeds = array_map(static fn(int $n, string $text): array => ['id' => "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa{$n}", 'name' => $n === 0 ? 'Mine' : "Mine_{$n}", 'text' => base64_encode($text)],
			array_keys($texts), $texts);
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', $feeds);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', [['aliasname' => 'Whitelist', 'action' => 'Permit_Both',
			'item' => array_map(static fn(array $f): array => ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $f['id']], $feeds)]]);
	}

	/** Of a group with several Custom Sources, the page says which one gets the address. */
	public function testIpWhiteAddsToTheSourceThatWasSelected(): void
	{
		self::permitGroup('ipv4', '192.0.2.1', '192.0.2.2');
		$clists = ['ipwhitelist4' => pfb_custom_sources('ipv4')];
		$white = fn(string $source): string => pfb_alerts_ip_action('ip_white', '198.51.100.34', 'pfB_Whitelist_v4', 'memo', $clists, $this->core(), 0, $source)['savemsg'];

		$this->assertStringContainsString('was not added', $white(''));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertStringContainsString('Custom Source [ Mine_1 ]', $white('Mine_1'));
		$this->assertSame(['192.0.2.1', "192.0.2.2\r\n198.51.100.34 # memo\r\n"],
			array_map(static fn(array $f): string => (string) base64_decode($f['text']), pfb_shared_feeds_stored('feeds/ipv4', 0)));
	}

	public function testIpWhiteAddsToANewSourceWhenTheUserAsks(): void
	{
		self::permitGroup('ipv4', '192.0.2.1');
		$clists = ['ipwhitelist4' => pfb_custom_sources('ipv4')];
		$message = pfb_alerts_ip_action('ip_white', '198.51.100.34', 'pfB_Whitelist_v4', 'memo', $clists, $this->core(), 0, '+')['savemsg'];

		$this->assertStringContainsString('Custom Source [ Whitelist_custom ]', $message);
		$this->assertSame(['192.0.2.1', "198.51.100.34 # memo\r\n"],
			array_map(static fn(array $f): string => (string) base64_decode($f['text']), pfb_shared_feeds_stored('feeds/ipv4', 0)));
	}

	public function testIpWhiteDuplicateSkipsPfctlAndRedirect(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['group' => 0, 'data' => ['198.51.100.32' => "198.51.100.32\r\n"]]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.32', 'pfB_Whitelist_v4', '', $clists, $this->core());

		$this->assertFalse($result['redirect']);
		$this->assertSame('', $result['savemsg']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt");
		$this->assertSame('', (string) @file_get_contents($this->logPath));
	}

	/** Exempt groups of $gtype: `[<group> => [<Custom Source> => <text>]]`. */
	private static function exemptGroups(string $gtype, array $groups): void
	{
		$feeds = $stored = [];
		foreach ($groups as $name => $sources) {
			$items = [];
			foreach ($sources as $source => $text) {
				$id = sprintf('bbbbbbbb-bbbb-4bbb-8bbb-%012d', count($feeds));
				$feeds[] = ['id' => $id, 'name' => $source, 'text' => base64_encode($text), 'state' => 'Enabled', 'cron' => 'Weekly'];
				$items[] = ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $id];
			}
			$stored[] = ['aliasname' => $name, 'action' => 'Exempt', 'item' => $items];
		}
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS[$gtype] . '/config', $feeds);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS[$gtype] . '/config', $stored);
	}

	/** @return array<string, mixed> what the page collects of the Exempt groups */
	private static function exemptLists(): array
	{
		return ['ipexempt4' => pfb_own_lists('ipv4', 'Exempt'), 'ipexempt6' => pfb_own_lists('ipv6', 'Exempt')];
	}

	/** @return array<string, string> the stored text of each Custom Source of $gtype */
	private static function storedTexts(string $gtype): array
	{
		return array_map(base64_decode(...), array_column(pfb_shared_feeds_stored("feeds/{$gtype}", 0), 'text', 'name'));
	}

	private function exempt(string $ip, string $option = '', string $descr = '', array $held = [], ?array $set = NULL): array
	{
		return pfb_alerts_ip_action('addexempt', $ip, str_contains($ip, ':') ? 'pfB_Deny_v6' : 'pfB_Deny_v4', $descr, self::exemptLists(), $this->core($held, $set), 0, $option);
	}

	/** @return array<string, array{string, string, string}> address, the entry that has it, as its line is */
	public static function exemptedProvider(): array
	{
		return ['the address itself' => ['198.51.100.41', '198.51.100.41 # Bob'], 'as a network of one' => ['198.51.100.41', '198.51.100.41/32'],
			'a network around it' => ['198.51.100.41', '198.51.100.0/24'], 'IPv6' => ['2001:db8::41', '2001:db8::/64'], 'a range' => ['198.51.100.41', '198.51.100.40-198.51.100.49 # Bob']];
	}

	#[DataProvider('exemptedProvider')]
	public function testAnAddressThatIsExemptAlreadyIsNotAddedAgain(string $ip, string $line): void
	{
		$gtype = str_contains($ip, ':') ? 'ipv6' : 'ipv4';
		self::exemptGroups($gtype, ['Mine' => ['Typed' => $line]]);
		$stored = config_get_path('installedpackages');

		$result = $this->exempt($ip);

		$this->assertSame("The IP [ {$ip} ] is exempt already: [ {$line} ].", $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertSame($stored, config_get_path('installedpackages'));
	}

	/** Issue #6162: "+" makes the user's own list when it is missing, whatever other Exempt groups there are. */
	public function testExemptMakesTheUsersListWhenItIsMissing(): void
	{
		foreach (['ipv4' => '192.0.2.7', 'ipv6' => '2001:db8::7'] as $gtype => $ip) {
			$name = PFB_EXEMPT_NAMES[$gtype];
			self::exemptGroups($gtype, ['Office' => []]);

			$this->assertStringContainsString("added to the Exempt Custom Source [ {$name} ], for every group that uses it.", $this->exempt($ip, '', 'Bob')['savemsg']);
			$this->assertSame([$name => "{$ip} # Bob\r\n"], array_map(static fn(string $t): string => rtrim($t) . "\r\n", self::storedTexts($gtype)));
			$group = pfb_shared_feeds_stored("feeds/{$gtype}", 1)[1];
			$this->assertSame([$name, 'Exempt', 'Enabled'], [$group['aliasname'], $group['action'], $group['item'][0]['state']]);
		}
	}

	/** A list that a user has by that name stays theirs: the new one gets a number, and "+" uses that one from then on. */
	public function testExemptLeavesATakenNameAlone(): void
	{
		self::exemptGroups('ipv4', ['User_IPv4_Whitelist' => ['Theirs' => '192.0.2.1']]);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['ipv4'] . '/config/0/action', 'Deny_Both');

		$this->exempt('192.0.2.7');
		$this->exempt('192.0.2.8');

		$this->assertSame(['Theirs' => ['192.0.2.1'], 'User_IPv4_Whitelist_2' => ['192.0.2.7', '192.0.2.8']],
			array_map(static fn(string $t): array => preg_split('/\R/', rtrim($t)), self::storedTexts('ipv4')));
	}

	/** The page asks only when several Exempt Custom Sources fit, the one that is missing included. */
	public function testThePageAsksWhichSourceWhenSeveralFit(): void
	{
		$options = static fn(): array => pfb_own_lists('ipv4', 'Exempt')['options'];
		$this->assertSame([], $options(), 'none yet: the missing list');
		self::exemptGroups('ipv4', ['Office' => []]);
		$this->assertSame([], $options(), 'a group without a Custom Source does not compete');
		self::exemptGroups('ipv4', ['User_IPv4_Whitelist' => ['User_IPv4_Whitelist' => '192.0.2.1']]);
		$this->assertSame([], $options(), 'one');
		self::exemptGroups('ipv4', ['Office' => ['Typed' => '192.0.2.1']]);
		$this->assertSame(['Exempt_User_IPv4_Whitelist:+', 'Exempt_Office:Typed', 'Exempt_Office:+'], $options(), 'one of another group, and the missing list');
		self::exemptGroups('ipv4', ['Office' => ['Typed' => '192.0.2.1'], 'User_IPv4_Whitelist' => ['User_IPv4_Whitelist' => '192.0.2.2']]);
		$this->assertSame(['Exempt_Office:Typed', 'Exempt_Office:+', 'Exempt_User_IPv4_Whitelist:User_IPv4_Whitelist', 'Exempt_User_IPv4_Whitelist:+'], $options());
	}

	/** What the page keeps beside the groups does not take the name of one. */
	#[TestWith(['default'])]
	#[TestWith(['options'])]
	#[TestWith(['7'])]
	public function testAnyNameOfAnExemptGroupWorks(string $name): void
	{
		self::exemptGroups('ipv4', [$name => ['Typed' => '192.0.2.1']]);
		$this->assertStringContainsString('is exempt already', $this->exempt('192.0.2.1')['savemsg']);
		$this->assertSame(1, pfb_exempt_count());
		$options = pfb_own_lists('ipv4', 'Exempt')['options'];
		$this->assertCount(3, $options);
		$this->assertStringContainsString('[ Typed ]', $this->exempt('192.0.2.7', $options[1])['savemsg']);
		$this->assertStringContainsString('[ User_IPv4_Whitelist ]', $this->exempt('192.0.2.8')['savemsg']);
		$this->assertStringContainsString('192.0.2.7', self::storedTexts('ipv4')['Typed']);
	}

	/** @return array<string, array{string, array<string, string>}> the option, and the source that then has the address */
	public static function exemptOptions(): array
	{
		return ['a source of another group' => ['Exempt_Office:Typed', 'Typed'], 'a new source' => ['Exempt_Office:+', 'Office_custom'], 'the missing list' => ['Exempt_User_IPv4_Whitelist:+', 'User_IPv4_Whitelist']];
	}

	#[DataProvider('exemptOptions')]
	public function testExemptAddsToTheSourceThatWasSelected(string $option, string $source): void
	{
		self::exemptGroups('ipv4', ['Office' => ['Typed' => '192.0.2.1']]);

		$this->assertStringContainsString("[ {$source} ]", $this->exempt('192.0.2.7', $option)['savemsg']);
		$this->assertStringContainsString('192.0.2.7', self::storedTexts('ipv4')[$source] ?? '');
	}

	/** A posted source that is not there, as from an old page, or none of several: nothing is guessed. */
	public function testExemptToASourceThatIsNotThereSavesNothing(): void
	{
		self::exemptGroups('ipv4', ['User_IPv4_Whitelist' => ['One' => '192.0.2.1', 'Two' => '192.0.2.2']]);
		foreach (['', 'Exempt_Gone:Typed', 'Exempt_User_IPv4_Whitelist:Gone', '../etc'] as $option) {
			$this->assertStringContainsString('was not added', $this->exempt('192.0.2.7', $option)['savemsg'], $option);
			$this->assertSame(['One' => '192.0.2.1', 'Two' => '192.0.2.2'], self::storedTexts('ipv4'), $option);
		}
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	// =====================================================================
	// issue #2670, #1508: an Exempt entry or a permit whitelist ends Core's
	// temporary unlock of the address as exempt: its end puts nothing back
	// =====================================================================

	public function testExemptEndsCoresUnlockAndKeepsOthers(): void
	{
		$ip = '198.51.100.40';
		$held = [['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000],
			['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => 1900000000]];

		$this->exempt($ip, '', 'note', $held);

		$this->assertSame([$held[1]], $this->sets()[0]['unlocks'] ?? NULL);
		$this->assertSame([$ip], $this->sets()[0]['exempt'] ?? NULL);
	}

	public function testExemptOfAnAddressThatIsExemptAlreadyStillEndsCoresUnlock(): void
	{
		$ip = '198.51.100.41';
		self::exemptGroups('ipv4', ['Mine' => ['Typed' => '198.51.100.0/24']]);

		$result = $this->exempt($ip, '', '', [['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]);

		$this->assertStringContainsString('is exempt already', $result['savemsg']);
		$this->assertSame([$ip], $this->sets()[0]['exempt'] ?? NULL);
	}

	public function testExemptWhoseUnlockCoreDoesNotEndSaysSo(): void
	{
		$ip = '198.51.100.40';
		$result = $this->exempt($ip, '', '', [['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]],
			['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']);

		$this->assertStringContainsString('the Core API is not running', $result['savemsg']);
		$this->assertStringContainsString('stays listed until it ends', $result['savemsg']);
	}

	public function testExemptWhenCoreCannotGiveItsUnlocksClaimsNoUnlock(): void
	{
		// review of #4702: Core could not say whether the address is unlocked, so the page claims no unlock of it
		$result = pfb_alerts_ip_action('addexempt', '198.51.100.40', 'pfB_Deny_v4', '', self::exemptLists(),
			fn (string $method): array => ['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']);

		$this->assertStringNotContainsString('temporary unlock', $result['savemsg']);
	}

	public function testIpWhiteDuplicateWhoseUnlockCoreDoesNotEndSaysSo(): void
	{
		$ip = '198.51.100.32';
		$table = 'pfB_Whitelist_v4';
		$result = pfb_alerts_ip_action('ip_white', $ip, $table, '',
			['ipwhitelist4' => [$table => ['group' => 0, 'data' => [$ip => "{$ip}\r\n"]]]],
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]],
				['status' => 0, 'body' => NULL, 'error' => 'the Core API is not running']));

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('stays listed until it ends', $result['savemsg']);
	}

	public function testIpWhiteSuccessEndsCoresUnlockAsExempt(): void
	{
		$ip = '198.51.100.31';
		$table = 'pfB_Whitelist_v4';
		$held = [['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000],
			['address' => '192.0.2.9', 'table' => 'pfB_Keep_v4', 'expires' => 1900000000]];

		$result = pfb_alerts_ip_action('ip_white', $ip, $table, '', ['ipwhitelist4' => [$table => ['group' => 0, 'data' => []]]],
			$this->core($held));

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertSame([$held[1]], $this->sets()[0]['unlocks'] ?? NULL);
		$this->assertSame([$ip], $this->sets()[0]['exempt'] ?? NULL);
	}

	public function testIpWhiteDuplicateStillEndsCoresUnlock(): void
	{
		$ip = '198.51.100.32';
		$table = 'pfB_Whitelist_v4';
		$result = pfb_alerts_ip_action('ip_white', $ip, $table, '',
			['ipwhitelist4' => [$table => ['group' => 0, 'data' => [$ip => "{$ip}\r\n"]]]],
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]));

		$this->assertFalse($result['redirect']);
		$this->assertSame([$ip], $this->sets()[0]['exempt'] ?? NULL);
	}

	public function testAlertsPageDispatchKeepsFiltersNavigationAndStrictIpActions(): void
	{
		// Top-level POST dispatch has no off-appliance callable seam; this retained
		// pin uses comment-free PHP tokens so nearby production prose is irrelevant.
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$this->assertNotSame('', $src, 'comment-free Alerts source must be readable');

		$this->assertStringContainsString("pfb_filter(\$_POST['ip'], PFB_FILTER_IP, 'alerts addexempt')", $src);
		$this->assertStringContainsString("pfb_filter(\$_POST['table'], PFB_FILTER_WORD, 'alerts addexempt')", $src);
		$this->assertStringContainsString("pfb_filter(\$_POST['descr'], PFB_FILTER_HTML, 'alerts ip_white')", $src);
		$this->assertStringContainsString("str_starts_with(\$table, 'NEW_')", $src);
		$this->assertStringContainsString("pfb_alerts_ip_action('ip_white'", $src);
		$this->assertStringContainsString("pfb_filter(\$_POST['ip'], PFB_FILTER_IP, 'alerts ip_remove')", $src);
		$this->assertStringContainsString("pfb_filter(\$_POST['table'], PFB_FILTER_WORD, 'alerts ip_remove')", $src);
		$this->assertStringContainsString('header("Location: /pfblockerng/pfblockerng_category_edit.php?type=ipv{$vtype}&act=addgroup', $src);

		$remove_start = strpos($src, "} elseif (isset(\$_POST['ip_remove'])");
		$remove_end = strpos($src, "} elseif (isset(\$_POST['ip_white'])", $remove_start === FALSE ? 0 : $remove_start);
		$this->assertNotFalse($remove_start);
		$this->assertNotFalse($remove_end);
		$remove = substr($src, $remove_start, $remove_end - $remove_start);
		$this->assertStringNotContainsString("pfb_alerts_ip_action(\$_POST['ip_remove']", $remove);
		$this->assertStringContainsString("is_string(\$_POST['ip_remove'])", $remove);
		$this->assertStringContainsString("=== 'unlock'", $remove);
		$this->assertStringContainsString("=== 'lock'", $remove);
		$this->assertStringNotContainsString('pfb_live_punch_run(', $remove);
		$this->assertStringNotContainsString('pfb_pfctl_checked_op(', $remove);
		$this->assertStringNotContainsString('pfb_unlock(', $remove);
		$this->assertStringContainsString('header(', $remove);
		$this->assertStringContainsString('exit;', $remove);
	}

	// =====================================================================
	// issue #4706, #4770 (owner, 2026-12-17): an Exempt entry and a Permit entry
	// are settings. Adding or removing one from the Alerts page stores the
	// Custom Source, marks the change pending and tells Core, as every settings
	// page does; the next Update applies it. The page changes no pf table and
	// takes no feed-pass lock, so another pass holding it changes nothing.
	// =====================================================================

	/** @return array<string, array{string, bool}> family address, and whether another pass holds the feed-pass lock */
	public static function settingsChangeProvider(): array
	{
		return ['IPv4, the feed-pass lock free' => ['198.51.100.5', FALSE], 'IPv6, another pass holds the feed-pass lock' => ['2001:db8::5', TRUE]];
	}

	/** Runs $action, under another pass's feed-pass lock when $busy. */
	private function maybeBusy(bool $busy, callable $action): mixed
	{
		return $busy ? $this->withFeedPassContention($action) : $action();
	}

	/** The change is pending, Core heard of it once it was, no pfctl ran, and the message says the next Update applies it. */
	private function assertStoredForTheNextUpdate(string $savemsg): void
	{
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? [], 'the change must be written to config.xml');
		$this->assertTrue(pfb_pending_changes(), 'the change must be marked pending, as a settings page marks it');
		$this->assertSame([TRUE], $this->pendingAtNotice, 'Core must be told once, after the change is written and marked pending');
		$this->assertFileDoesNotExist($this->logPath, 'the page must run no pfctl: the next Update changes the table');
		$this->assertStringContainsString('the next Update', $savemsg, 'the message must say when the change takes effect');
	}

	/** Issues #4706, #4092: only the entry that covers the address goes, and no table gets anything back before the next Update. */
	#[DataProvider('settingsChangeProvider')]
	public function testRemovingAnExemptEntryStoresTheChangeForTheNextUpdateAndChangesNoTable(string $ip, bool $busy): void
	{
		[$gtype, $covering, $wider, $other] = str_contains($ip, ':') ? ['ipv6', '2001:db8::/64 # Lab', '2001:db8::/48', '2001:db8:1::1']
			: ['ipv4', '198.51.100.0/28 # Lab', '198.51.100.0/24', '192.0.2.1'];
		self::exemptGroups($gtype, ['Mine' => ['Typed' => "# Note\r\n{$wider}\r\n{$covering}\r\n"], 'User' => ['Second' => "{$covering}\r\n{$other}\r\n"]]);
		$clists = self::exemptLists();
		$GLOBALS['pfb_test_core_call'] = $this->core();
		$this->assertFalse(pfb_pending_changes(), 'test setup: nothing pending before the removal');

		$result = $this->maybeBusy($busy, function () use ($ip, &$clists): array {
			return pfb_alerts_oracle_delete_ip("'{$ip}'", str_contains($ip, ':') ? "'pfB_Deny_v6'" : "'pfB_Deny_v4'", $clists);
		});

		$this->assertTrue($result['pfb_found'], $result['savemsg']);
		$this->assertSame(['Typed' => "# Note\r\n{$wider}\r\n", 'Second' => "{$other}\r\n"], self::storedTexts($gtype),
			'the covering entry must leave each Custom Source, and the other entries stay');
		$this->assertStringContainsString("[ {$covering} ]", $result['savemsg']);
		$this->assertStringContainsString('Typed, Second', $result['savemsg']);
		$this->assertStoredForTheNextUpdate($result['savemsg']);
	}

	public function testRemovingAnAddressThatNoExemptEntryHasSaysSo(): void
	{
		self::exemptGroups('ipv4', ['Mine' => ['Typed' => '198.51.100.0/28']]);
		$clists = self::exemptLists();

		$result = pfb_alerts_oracle_delete_ip("'198.51.100.99'", "'pfB_Deny_v4'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('was not found', $result['savemsg']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	#[DataProvider('settingsChangeProvider')]
	public function testRemovingAPermitEntryStoresTheChangeForTheNextUpdateAndChangesNoTable(string $ip, bool $busy): void
	{
		$v = str_contains($ip, ':') ? '6' : '4';
		$table = "pfB_Permit_v{$v}";
		$other = $v === '6' ? '2001:db8:1::1' : '192.0.2.1';
		$clists = ["ipwhitelist{$v}" => [$table => ['group' => 0, 'data' => [$ip => "{$ip}\r\n", $other => "{$other}\r\n"]]]];
		self::permitGroup("ipv{$v}", "{$ip}\r\n{$other}\r\n");
		$mirror = $this->seedMirror($table, "{$ip}\n{$other}\n");
		$GLOBALS['pfb_test_core_call'] = $this->core();

		$result = $this->maybeBusy($busy, function () use ($ip, $table, &$clists): array {
			return pfb_alerts_oracle_delete_ipwhitelist("'{$ip}'", "'{$table}'", $clists);
		});

		$this->assertTrue($result['pfb_found'], $result['savemsg']);
		$this->assertSame(base64_encode("{$other}\r\n"), pfb_shared_feeds_stored("feeds/ipv{$v}", 0)[0]['text'],
			'the entry must leave the stored Custom Source, and the other entry stay');
		$this->assertSame("{$ip}\n{$other}\n", file_get_contents($mirror), 'the alias file is the next Update\'s to change');
		$this->assertStoredForTheNextUpdate($result['savemsg']);
	}

	#[DataProvider('settingsChangeProvider')]
	public function testExemptingAnAddressStoresTheEntryForTheNextUpdateAndChangesNoTable(string $ip, bool $busy): void
	{
		$gtype = str_contains($ip, ':') ? 'ipv6' : 'ipv4';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");	// the live table blocks it: only the next Update may carve it out
		self::exemptGroups($gtype, [PFB_EXEMPT_NAMES[$gtype] => [PFB_EXEMPT_NAMES[$gtype] => "# My Notes\r\n"]]);

		$result = $this->maybeBusy($busy, fn (): array => $this->exempt($ip, '', 'note'));

		$this->assertTrue($result['redirect']);
		$this->assertSame([PFB_EXEMPT_NAMES[$gtype] => "# My Notes\r\n{$ip} # note\r\n"], self::storedTexts($gtype));
		$this->assertStoredForTheNextUpdate($result['savemsg']);
	}

	#[DataProvider('settingsChangeProvider')]
	public function testPermittingAnAddressStoresTheEntryForTheNextUpdateAndChangesNoTable(string $ip, bool $busy): void
	{
		$v = str_contains($ip, ':') ? '6' : '4';
		$table = "pfB_Whitelist_v{$v}";
		$other = $v === '6' ? '2001:db8:1::1' : '192.0.2.1';
		$mirror = $this->seedMirror($table, "{$other}\n");
		self::permitGroup("ipv{$v}", $other);
		$clists = ["ipwhitelist{$v}" => [$table => ['group' => 0, 'data' => []]]];

		$result = $this->maybeBusy($busy, fn (): array => pfb_alerts_ip_action('ip_white', $ip, $table, '', $clists, $this->core()));

		$this->assertTrue($result['redirect']);
		$this->assertSame(base64_encode("{$other}\r\n{$ip}\r\n"), pfb_shared_feeds_stored("feeds/ipv{$v}", 0)[0]['text']);
		$this->assertStringContainsString('Custom Source [ Mine ]', $result['savemsg']);
		$this->assertSame("{$other}\n", file_get_contents($mirror), 'the alias file is the next Update\'s to change');
		$this->assertStoredForTheNextUpdate($result['savemsg']);
	}

	// =====================================================================
	// A change config.xml does not take is not reported as saved: the page
	// says nothing was saved, marks nothing pending, tells Core nothing and
	// ends no temporary unlock, and drops the change from this process's
	// copy of config.xml.
	// =====================================================================

	/** @return array<string, array{0: mixed}> write_config()'s two refusals */
	public static function refusedWrites(): array
	{
		return ['refused by a rule' => [FALSE], 'config.xml not written' => [-1]];
	}

	/** The write was tried once, refused, read back, and nothing after it ran. */
	private function assertNothingSaved(string $savemsg): void
	{
		$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls'] ?? [], 'the change is written once, and not again after the refusal');
		$this->assertContains([FALSE, FALSE], $GLOBALS['pfb_test_config_read_calls'] ?? [], 'the unwritten change is dropped by re-reading config.xml');
		$this->assertStringContainsString('nothing was saved', $savemsg, 'the page says the change was not saved');
		$this->assertStringNotContainsString('the next Update', $savemsg, 'a refused change is not announced for the next Update');
		$this->assertFalse(pfb_pending_changes(), 'a refused change is not marked pending');
		$this->assertSame([], $this->coreCalls, 'Core is not told of a change config.xml refused, and no temporary unlock is ended');
		$this->assertFileDoesNotExist($this->logPath, 'the page runs no pfctl');
	}

	#[DataProvider('refusedWrites')]
	public function testExemptingAnAddressWhoseWriteIsRefusedSavesNothing(mixed $refused): void
	{
		$ip = '198.51.100.46';
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$GLOBALS['pfb_test_config_read_calls'] = [];

		$result = $this->exempt($ip, '', '', [['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]);

		$this->assertTrue($result['redirect']);
		$this->assertNothingSaved($result['savemsg']);
	}

	#[DataProvider('refusedWrites')]
	public function testPermittingAnAddressWhoseWriteIsRefusedSavesNothing(mixed $refused): void
	{
		$ip = '198.51.100.35';
		$table = 'pfB_Whitelist_v4';
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$GLOBALS['pfb_test_config_read_calls'] = [];

		$result = pfb_alerts_ip_action('ip_white', $ip, $table, '', ['ipwhitelist4' => [$table => ['group' => 0, 'data' => []]]],
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]));

		$this->assertTrue($result['redirect']);
		$this->assertNothingSaved($result['savemsg']);
	}

	#[DataProvider('refusedWrites')]
	public function testRemovingAnExemptEntryWhoseWriteIsRefusedSavesNothing(mixed $refused): void
	{
		self::exemptGroups('ipv4', ['Mine' => ['Typed' => '198.51.100.0/28']]);
		$clists = self::exemptLists();
		$GLOBALS['pfb_test_core_call'] = $this->core();
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$GLOBALS['pfb_test_config_read_calls'] = [];

		$result = pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);

		$this->assertFalse($result['pfb_found'], 'a refused removal is not reported done');
		$this->assertNothingSaved($result['savemsg']);
	}

	#[DataProvider('refusedWrites')]
	public function testRemovingAPermitEntryWhoseWriteIsRefusedSavesNothing(mixed $refused): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['group' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];
		self::permitGroup('ipv4', '198.51.100.9');
		$GLOBALS['pfb_test_core_call'] = $this->core();
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$GLOBALS['pfb_test_config_read_calls'] = [];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

		$this->assertFalse($result['pfb_found'], 'a refused removal is not reported done');
		$this->assertNothingSaved($result['savemsg']);
	}

	// =====================================================================
	// Unlock and Lock write no config.xml, so write_config() never refuses
	// them: a user with "User - Config: Deny Config Write" is refused them
	// before Core is asked.
	// =====================================================================

	/** Log a session user in, the way the webConfigurator session holds it. */
	private function loginAs(string $name, array $privs): void
	{
		$GLOBALS['config']['system']['user'] = [['name' => $name, 'priv' => $privs]];
		$_SESSION['Username'] = $name;
	}

	/** @return array<string, array{string}> */
	public static function liveOnlyActions(): array
	{
		return ['unlock' => ['unlock'], 'lock' => ['lock']];
	}

	#[DataProvider('liveOnlyActions')]
	public function testADenyConfigWriteUserIsRefusedUnlockAndLockAndCoreIsNotAsked(string $action): void
	{
		$ip = '198.51.100.72';
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);

		$result = pfb_alerts_ip_action($action, $ip, 'pfB_Deny_v4', '', [],
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]), 1900000300);

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('Deny Config Write', $result['savemsg']);
		$this->assertStringContainsString($ip, $result['savemsg']);
		$this->assertSame([], $this->coreCalls, 'Core is not asked to change an unlock for this user');
		$this->assertFileDoesNotExist($this->logPath, 'the page runs no pfctl');
	}

	public function testAUserWithConfigWriteAccessStillUnlocks(): void
	{
		$ip = '198.51.100.73';
		$this->loginAs('operator', ['page-firewall-pfblockerng']);

		$result = pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], $this->core(), 1900000300);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertSame([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000300]], $this->sets()[0]['unlocks'] ?? NULL);
	}

	/** The admin account is never held to Deny Config Write, the same as in pfSense's write_config(). */
	public function testTheAdminAccountStillLocks(): void
	{
		$ip = '198.51.100.74';
		$this->loginAs('admin', ['user-config-readonly']);

		$result = pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [],
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]));

		$this->assertStringContainsString('is blocked again in every firewall table', $result['savemsg']);
		$this->assertSame([], $this->sets()[0]['unlocks'] ?? NULL, 'the unlock is ended');
	}

	/** @return array<string, array{string, string, array}> action, address, the page's lists already holding the address */
	public static function alreadyStoredActions(): array
	{
		$ip = '198.51.100.75';
		return [
			'Exempt, a range covers it'    => ['addexempt', $ip, ['ipexempt4' => ['Mine' => ['group' => 0, 'data' => ['198.51.100.0/24' => "198.51.100.0/24\r\n"]]]]],
			'Whitelist, entry exists'      => ['ip_white', $ip, ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['group' => 0, 'data' => [$ip => "{$ip}\r\n"]]]]],
		];
	}

	/**
	 * Exempt or Whitelist of an address the list already holds writes nothing, so write_config() cannot refuse it: a
	 * Deny Config Write user still has Core end no temporary unlock of it.
	 */
	#[DataProvider('alreadyStoredActions')]
	public function testADenyConfigWriteUserEndsNoUnlockForAnAddressAlreadyStored(string $action, string $ip, array $clists): void
	{
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		$table = $action === 'ip_white' ? 'pfB_Whitelist_v4' : 'pfB_Deny_v4';

		$result = pfb_alerts_ip_action($action, $ip, $table, '', $clists,
			$this->core([['address' => $ip, 'table' => 'pfB_Deny_v4', 'expires' => 1900000000]]));

		$this->assertSame([], $this->coreCalls, 'Core is not asked to end the unlock for this user');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'nothing is written');
		$this->assertStringNotContainsString('temporary unlock', $result['savemsg']);
	}

	/** Deny Config Write held through a group, as pfSense grants it, refuses the same. */
	public function testADenyConfigWriteGrantedByAGroupIsRefusedUnlock(): void
	{
		$ip = '198.51.100.76';
		$GLOBALS['config']['system']['user'] = [['name' => 'auditor', 'uid' => '2001', 'priv' => ['page-firewall-pfblockerng']]];
		$GLOBALS['config']['system']['group'] = [['name' => 'readers', 'member' => ['2001'], 'priv' => ['user-config-readonly']]];
		$_SESSION['Username'] = 'auditor';

		$result = pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], $this->core(), 1900000300);

		$this->assertStringContainsString('Deny Config Write', $result['savemsg']);
		$this->assertSame([], $this->coreCalls);
	}

	/** A member of the admins group is never held to Deny Config Write, as in pfSense's userHasPrivilege(). */
	public function testAnAdminsGroupMemberWithDenyConfigWriteStillUnlocks(): void
	{
		$ip = '198.51.100.77';
		$GLOBALS['config']['system']['user'] = [['name' => 'ops', 'uid' => '2002', 'priv' => ['user-config-readonly']]];
		$GLOBALS['config']['system']['group'] = [['name' => 'admins', 'member' => ['2002'], 'priv' => ['page-all']]];
		$_SESSION['Username'] = 'ops';

		$result = pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], $this->core(), 1900000300);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertNotSame([], $this->sets());
	}

}
