<?php

declare(strict_types=1);

require_once __DIR__ . '/support/FailingFlockStream.php';

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * issue #1505: four `pfctl -T add/delete` exec() calls in
 * pfblockerng_alerts.php ignored the exec status outright -- a failed
 * mutation still got the config/store write and a success savemsg (fail-open
 * unblocking, or store/table drift): delete_ip's re-add, delete_ipwhitelist's
 * delete, ip_remove=lock's re-add, and ip_white's add. The fix routes each
 * through pfb_pfctl_checked_op() (pfblockerng_extra.inc, built on the
 * fail-closed pfb_live_punch_apply()) and gates every store write + the
 * success savemsg on the outcome.
 *
 * delete_ip/delete_ipwhitelist remain top-level page code and keep their
 * source-evaluated oracle coverage. Alerts IP mutations use the package seam
 * directly so store/config ordering and explicit redirect results are tested
 * without executing page headers or exits.
 *
 * Uses the same injectable pfctl shim pattern as AlertsLivePunchApplyTest
 * (writeShim() + PFB_TEST_LOG argv log + PFB_TEST_RULES scripted per-op
 * failures) since pfb_pfctl_checked_op() ultimately execs through the same
 * `pfctl -t <table> -T <op> <entry>` shape.
 */
final class AlertsFeedPassLockProbeStream
{
	/** @var resource|null */
	public $context;
	/** @var list<bool> */
	public static array $lockHeldDuringWrite = [];

	public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
	{
		return TRUE;
	}

	public function stream_write(string $data): int
	{
		$probe = fopen("{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock", 'c');
		if ($probe === FALSE) {
			throw new RuntimeException('test probe: failed to open the feed-pass lock');
		}
		$acquired = flock($probe, LOCK_EX | LOCK_NB);
		if ($acquired) {
			flock($probe, LOCK_UN);
		}
		fclose($probe);
		self::$lockHeldDuringWrite[] = !$acquired;
		return strlen($data);
	}

	/** @return array<string, int> */
	public function stream_stat(): array
	{
		return [];
	}

	public function stream_close(): void
	{
	}
}

final class AlertsPfctlCheckedSitesTest extends TestCase
{
	private string $tmp;
	private string $shim;
	private string $logPath;
	private string $rulesPath;

	/**
	 * issue #1666: setUp() below overrides every $pfb['pfctl']/['aliasdir']/
	 * ['dbdir']/['permitdir']/['ip_unlock']/['supptxt']/['supptxt_v6']/
	 * ['ipconfig']/['logdir']/['log']/['errlog'] key (11 total) to point inside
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
		$this->rulesPath = "{$this->tmp}/rules.tsv";
		putenv("PFB_TEST_LOG={$this->logPath}");
		putenv("PFB_TEST_RULES={$this->rulesPath}");
		$this->shim = $this->writeShim();

		// issue #1666: save every $pfb key this test overrides below, before
		// overriding them, so tearDown() can restore them once $this->tmp (which
		// most of them point inside) is deleted.
		foreach (['pfctl', 'aliasdir', 'dbdir', 'permitdir', 'ip_unlock', 'dnsbl_unlock', 'supptxt',
			  'supptxt_v6', 'ipconfig', 'logdir', 'log', 'errlog', 'pending_marker'] as $k) {
			$this->hadPfb[$k]   = array_key_exists($k, $GLOBALS['pfb'] ?? []);
			$this->savedPfb[$k] = $GLOBALS['pfb'][$k] ?? NULL;
		}
		$this->hadConfig   = array_key_exists('config', $GLOBALS);
		$this->savedConfig = $GLOBALS['config'] ?? NULL;

		$pfb['pfctl']     = $this->shim;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$pfb['aliasdir']  = "{$this->tmp}/alias";
		$pfb['dbdir']     = "{$this->tmp}/db";
		$pfb['permitdir'] = "{$this->tmp}/permit";
		$pfb['ip_unlock'] = "{$this->tmp}/ip_unlock.txt";
		$pfb['dnsbl_unlock'] = "{$this->tmp}/dnsbl_unlock.txt";
		$pfb['supptxt']    = "{$this->tmp}/pfbsuppression.txt";
		$pfb['supptxt_v6'] = "{$this->tmp}/pfbsuppression_v6.txt";
		$pfb['ipconfig']   = ['v4suppression' => '', 'v6suppression' => ''];

		// pfb_logger() (called on a scripted pfctl failure) needs a writable log dir --
		// same seeding as AlertsLivePunchApplyTest/AliasDeltaApplyTest.
		$pfb['logdir'] = "{$this->tmp}/log";
		$pfb['log']    = "{$pfb['logdir']}/pfblockerng.log";
		$pfb['errlog'] = "{$pfb['logdir']}/pfblockerng_error.log";
		@mkdir($pfb['logdir'], 0777, TRUE);
		@file_put_contents($pfb['log'], '');
		@file_put_contents($pfb['errlog'], '');

		$GLOBALS['pfb_test_write_config_calls'] = [];
		// The Alerts actions act only on pfBlockerNG feed alias tables: register every one these cases
		// post, plus an admin alias without the prefix and pfBlockerNG's own non-feed aliases (the DNSBL
		// VIP host alias and port alias), which must still be refused.
		$GLOBALS['config'] = ['aliases' => ['alias' => array_merge(array_map(
			static fn (string $name): array => ['name' => $name, 'type' => 'urltable'],
			['pfB_Deny_v4', 'pfB_Deny_v6', 'pfB_Hostile_v4', 'pfB_Permit_v4', 'pfB_Permit_v6',
			 'pfB_Whitelist_v4', 'pfB_Whitelist_v6', 'Admin_hosts']
		), [
			['name' => 'pfB_DNSBL_VIPs', 'type' => 'host'],
			['name' => 'pfB_DNSBL_Ports', 'type' => 'port'],
		])]];
		$this->hadSession   = isset($_SESSION);
		$this->savedSession = $_SESSION ?? NULL;
		$_SESSION = [];
	}

	protected function tearDown(): void
	{
		putenv('PFB_TEST_LOG');
		putenv('PFB_TEST_RULES');
		putenv('PFB_TEST_SHOW_ENTRY');
		rmdir_recursive($this->tmp);
		unset($GLOBALS['pfb_test_write_config_calls']);
		unset($GLOBALS['pfb_test_write_config_hook'], $GLOBALS['pfb_test_write_config_result']);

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
if [ -f "$PFB_TEST_RULES" ]; then
	while IFS='|' read -r r_op r_entry r_rc r_err; do
		if [ "$r_op" = "$op" ] && [ "$r_entry" = "$entry" ]; then
			if [ -n "$r_err" ]; then
				printf '%s\n' "$r_err" >&2
			fi
			exit "$r_rc"
		fi
	done < "$PFB_TEST_RULES"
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

	/** Script the shim to fail a specific op+entry call. */
	private function scriptFailure(string $op, string $entry, int $rc = 1, string $err = 'pfctl: forced failure'): void
	{
		file_put_contents($this->rulesPath, "{$op}|{$entry}|{$rc}|{$err}\n", FILE_APPEND);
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

	/**
	 * The non-contended sibling of withFeedPassContention(): the lock cannot be
	 * ACQUIRED at all rather than being held by someone else. Issue #3012 -- the
	 * two states must not produce the same operator message, so every row that
	 * asserts 'mid-update' needs a partner asserting it is absent.
	 */
	private function withFeedPassLockError(callable $action): mixed
	{
		$this->assertTrue(stream_wrapper_register('pfbalertslockerr', PfbFailingFlockStream::class));
		$dbdir = $GLOBALS['pfb']['dbdir'];
		try {
			$GLOBALS['pfb']['dbdir'] = 'pfbalertslockerr://state';
			return $action();
		} finally {
			$GLOBALS['pfb']['dbdir'] = $dbdir;
			stream_wrapper_unregister('pfbalertslockerr');
		}
	}

	private function feedPassLockIsHeld(): bool
	{
		$probe = fopen("{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock", 'c');
		$this->assertNotFalse($probe, 'test probe: failed to open the feed-pass lock');
		$acquired = flock($probe, LOCK_EX | LOCK_NB);
		if ($acquired) {
			flock($probe, LOCK_UN);
		}
		fclose($probe);
		return !$acquired;
	}

	private function withWriteConfigLockProbe(callable $action): mixed
	{
		$writeSeen = FALSE;
		$GLOBALS['pfb_test_write_config_hook'] = function () use (&$writeSeen): void {
			$writeSeen = TRUE;
			$this->assertTrue(
				$this->feedPassLockIsHeld(),
				'the feed-pass lock must still be held when write_config() commits the durable change'
			);
		};
		try {
			$result = $action();
		} finally {
			unset($GLOBALS['pfb_test_write_config_hook']);
		}
		$this->assertTrue($writeSeen, 'the successful mutation must reach write_config()');
		$this->assertFalse($this->feedPassLockIsHeld(), 'the mutation must release its feed-pass lock after the commit');
		return $result;
	}

	// =====================================================================
	// delete_ip
	// =====================================================================

	public function testDeleteIpV4FailureKeepsSuppressionEntryAndSkipsWrite(): void
	{
		$this->scriptFailure('add', '198.51.100.5');
		$clists = ['ipsuppression' => ['data' => ['198.51.100.5' => "198.51.100.5\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);

		$this->assertFalse($result['pfb_found'], 'a failed re-add must not report success ($pfb_found)');
		$this->assertStringContainsString('failed', $result['savemsg'], 'savemsg must name the failure');
		$this->assertArrayHasKey(
			'198.51.100.5',
			$clists['ipsuppression']['data'],
			'a failed re-add must KEEP the suppression customlist entry'
		);
	}

	/**
	 * Issue #3012: the www/ half. This row is the non-contended partner of the
	 * 'busy' row below -- same dispatch, same oracle, opposite lock state. It is
	 * the hermetic half testing.md requires alongside the live tier, and it fails
	 * if either message is wrong or if the two states collapse to one wording.
	 */
	public function testDeleteIpLockErrorSaysSoRatherThanClaimingMidUpdate(): void
	{
		$clists = ['ipsuppression' => ['data' => ['198.51.100.5' => "198.51.100.5\r\n"]]];

		$result = $this->withFeedPassLockError(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);
			}
		);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('could not be acquired', $result['savemsg'],
			'an acquisition error must say the lock could not be acquired');
		$this->assertStringNotContainsString('mid-update', $result['savemsg'],
			'an acquisition error must NOT tell the operator to wait for a run that is not happening');
		$this->assertArrayHasKey('198.51.100.5', $clists['ipsuppression']['data'],
			'a refused mutation must keep the customlist entry');
		$this->assertFileDoesNotExist($this->logPath, 'a refused mutation must not call pfctl');
	}

	public function testDeleteIpBusyKeepsSuppressionEntryAndSkipsPfctlAndWrites(): void
	{
		$clists = ['ipsuppression' => ['data' => ['198.51.100.5' => "198.51.100.5\r\n"]]];

		$result = $this->withFeedPassContention(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);
			}
		);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('mid-update', $result['savemsg']);
		$this->assertArrayHasKey('198.51.100.5', $clists['ipsuppression']['data']);
		$this->assertFileDoesNotExist($this->logPath, 'a busy mutation must not call pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a busy mutation must not persist config');
	}

	public function testDeleteIpV4SuccessRemovesEntryAndWrites(): void
	{
		$clists = ['ipsuppression' => ['data' => ['198.51.100.5' => "198.51.100.5\r\n"]]];

		$result = $this->withWriteConfigLockProbe(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);
			}
		);

		$this->assertTrue($result['pfb_found']);
		$this->assertStringContainsString('Removed', $result['savemsg']);
		$this->assertArrayNotHasKey('198.51.100.5', $clists['ipsuppression']['data']);
		$this->assertSame(
			['add', 'pfB_Deny_v4', '198.51.100.5'],
			$this->lastLogRow(),
			'the re-add must reach pfctl as -t pfB_Deny_v4 -T add 198.51.100.5'
		);
	}

	/** @return array<string, array{string, string, string, string}> list, table, Suppression entry, clicked host */
	public static function suppressionEntriesWiderThanAHost(): array
	{
		return [
			'IPv4 /16' => ['ipsuppression', 'pfB_Deny_v4', '198.51.0.0/16', '198.51.100.5'],
			'IPv6 /48' => ['ipsuppression_v6', 'pfB_Deny_v6', '2001:db8:aa::/48', '2001:db8:aa::5'],
		];
	}

	/**
	 * Given a Suppression entry wider than one host, When the trash icon of a row for a host inside it is clicked, Then the
	 * entry is deleted and the table gets that host alone: no list need hold the rest of the range. Listed addresses the
	 * entry had kept out come back with the next Update, so the change is pending, as after a delete on the IP page.
	 */
	#[DataProvider('suppressionEntriesWiderThanAHost')]
	public function testDeleteIpOfAWiderEntryBlocksOnlyTheClickedHost(string $list, string $table, string $entry, string $host): void
	{
		$clists = [$list => ['data' => [$entry => "{$entry}\r\n"]]];
		$this->assertFalse(pfb_pending_changes(), 'before: nothing is pending');

		$result = pfb_alerts_oracle_delete_ip("'{$host}'", "'{$table}'", $clists);

		$this->assertTrue($result['pfb_found'], $result['savemsg']);
		$this->assertSame([], $clists[$list]['data'], 'the entry is deleted');
		$this->assertSame([['add', $table, $host]], $this->logRows(), 'only the clicked host goes into the table');
		$this->assertStringContainsString("Removed [ {$entry} ]", $result['savemsg']);
		$this->assertStringContainsString("[ {$host} ]", $result['savemsg'], 'the page names the address it blocked again');
		$this->assertTrue(pfb_pending_changes(), 'the deleted entry waits for the next Update');
	}

	/** Given a wider entry, When the clicked host cannot be added to the table, Then the page names that host and the entry stays. */
	#[DataProvider('suppressionEntriesWiderThanAHost')]
	public function testDeleteIpOfAWiderEntryWhoseHostCannotBeAddedNamesTheHost(string $list, string $table, string $entry, string $host): void
	{
		$this->scriptFailure('add', $host);
		$clists = [$list => ['data' => [$entry => "{$entry}\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'{$host}'", "'{$table}'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString("The re-add of [ {$host} ] into aliastable", $result['savemsg']);
		$this->assertSame([$entry], array_keys($clists[$list]['data']), 'the entry is kept');
	}

	/** Given a wider entry between two others, When it is deleted, Then config.xml holds the two others with their comments, and not the entry. */
	#[DataProvider('suppressionEntriesWiderThanAHost')]
	public function testDeleteIpOfAWiderEntryStoresTheOtherEntries(string $list, string $table, string $entry, string $host): void
	{
		$v6 = $list === 'ipsuppression_v6';
		$key = $v6 ? 'ip/v6suppression' : 'ip/v4suppression';
		[$first, $last] = $v6 ? ['2001:db8:bb::1/128', '2001:db8:cc::/64'] : ['203.0.113.7/32', '192.0.2.0/24'];
		$data = [$first => "{$first} # printer\r\n", $entry => "{$entry}\r\n", $last => "{$last}\r\n"];
		PfbConfig::write($key, pfb_text_area_encode(implode('', $data)));
		$this->assertStringContainsString($entry, (string) base64_decode(PfbConfig::read($key)), 'before: the entry is stored');
		$clists = [$list => ['data' => $data]];

		$result = pfb_alerts_oracle_delete_ip("'{$host}'", "'{$table}'", $clists);

		$this->assertTrue($result['pfb_found'], $result['savemsg']);
		$this->assertSame(["{$first} # printer", $last],
			preg_split('/\R/', (string) base64_decode(PfbConfig::read($key)), -1, PREG_SPLIT_NO_EMPTY));
	}

	/** @return array<string, array{string, string, string, string, bool}> list, table, Suppression entry, clicked host, entry is wider */
	public static function suppressionEntriesOfEveryWidth(): array
	{
		return array_map(static fn (array $row): array => [...$row, TRUE], self::suppressionEntriesWiderThanAHost()) + [
			'IPv4 /31'       => ['ipsuppression', 'pfB_Deny_v4', '198.51.100.4/31', '198.51.100.5', TRUE],
			'IPv4 /32'       => ['ipsuppression', 'pfB_Deny_v4', '198.51.100.5/32', '198.51.100.5', FALSE],
			'IPv4, no mask'  => ['ipsuppression', 'pfB_Deny_v4', '198.51.100.5', '198.51.100.5', FALSE],
			'IPv6 /127'      => ['ipsuppression_v6', 'pfB_Deny_v6', '2001:db8::4/127', '2001:db8::5', TRUE],
			'IPv6 /32'       => ['ipsuppression_v6', 'pfB_Deny_v6', '2001:db8::/32', '2001:db8::5', TRUE],
			'IPv6 /128'      => ['ipsuppression_v6', 'pfB_Deny_v6', '2001:db8::5/128', '2001:db8::5', FALSE],
			'IPv6, no mask'  => ['ipsuppression_v6', 'pfB_Deny_v6', '2001:db8::5', '2001:db8::5', FALSE],
		];
	}

	/**
	 * When a Suppression entry is deleted with the trash icon, Then the page says that the other addresses it kept out wait
	 * for the next Update, but only when the entry covers more than the clicked address.
	 */
	#[DataProvider('suppressionEntriesOfEveryWidth')]
	public function testDeleteIpSaysWhenOtherAddressesWaitForTheNextUpdate(string $list, string $table, string $entry, string $host, bool $wider): void
	{
		$clists = [$list => ['data' => [$entry => "{$entry}\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'{$host}'", "'{$table}'", $clists);

		$this->assertTrue($result['pfb_found'], $result['savemsg']);
		$this->assertSame($wider, str_contains($result['savemsg'], "Other listed addresses in [ {$entry} ] are blocked again by the next Update."),
			"the message was: {$result['savemsg']}");
	}

	/** Given a wider entry, When config.xml refuses its delete, Then only the clicked host's add is undone and nothing is pending. */
	#[DataProvider('suppressionEntriesWiderThanAHost')]
	public function testDeleteIpOfAWiderEntryNotSavedTakesTheHostOutAgain(string $list, string $table, string $entry, string $host): void
	{
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$clists = [$list => ['data' => [$entry => "{$entry}\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'{$host}'", "'{$table}'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertSame([$entry], array_keys($clists[$list]['data']), 'the entry is kept');
		$this->assertSame([['add', $table, $host], ['delete', $table, $host]], $this->logRows());
		$this->assertFalse(pfb_pending_changes());
	}

	public function testDeleteIpV6FailureKeepsSuppressionEntryAndSkipsWrite(): void
	{
		$this->scriptFailure('add', '2001:db8::5');
		$clists = ['ipsuppression_v6' => ['data' => ['2001:db8::5' => "2001:db8::5\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'2001:db8::5'", "'pfB_Deny_v6'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertArrayHasKey('2001:db8::5', $clists['ipsuppression_v6']['data']);
	}

	public function testDeleteIpV6SuccessRemovesEntryAndWrites(): void
	{
		$clists = ['ipsuppression_v6' => ['data' => ['2001:db8::5' => "2001:db8::5\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip("'2001:db8::5'", "'pfB_Deny_v6'", $clists);

		$this->assertTrue($result['pfb_found']);
		$this->assertArrayNotHasKey('2001:db8::5', $clists['ipsuppression_v6']['data']);
	}

	// =====================================================================
	// delete_ipwhitelist
	// =====================================================================

	public function testDeleteIpWhitelistV4NotFoundSkipsWrite(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

		$this->assertEmpty(
			$GLOBALS['pfb_test_write_config_calls'] ?? [],
			'a missing Permit entry must NOT call write_config()'
		);
		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('not found', $result['savemsg']);
	}

	public function testDeleteIpWhitelistV4FailureKeepsEntryAndSkipsWrite(): void
	{
		$this->scriptFailure('delete', '198.51.100.9');
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

		$this->assertFalse($result['pfb_found'], 'a failed delete must not report success ($pfb_found)');
		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertArrayHasKey(
			'198.51.100.9',
			$clists['ipwhitelist4']['pfB_Permit_v4']['data'],
			'a failed delete must KEEP the Permit customlist entry'
		);
	}

	public function testDeleteIpWhitelistLockErrorKeepsEntryAndSkipsPfctlAndWrites(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		$result = $this->withFeedPassLockError(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);
			}
		);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('feed-pass lock could not be acquired', $result['savemsg']);
		$this->assertStringNotContainsString('mid-update', $result['savemsg']);
		$this->assertArrayHasKey('198.51.100.9', $clists['ipwhitelist4']['pfB_Permit_v4']['data']);
		$this->assertFileDoesNotExist($this->logPath, 'an acquisition error must not call pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [],
			'an acquisition error must not persist config');
	}

	public function testDeleteIpWhitelistBusyKeepsEntryAndSkipsPfctlAndWrites(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		$result = $this->withFeedPassContention(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);
			}
		);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('mid-update', $result['savemsg']);
		$this->assertArrayHasKey('198.51.100.9', $clists['ipwhitelist4']['pfB_Permit_v4']['data']);
		$this->assertFileDoesNotExist($this->logPath, 'a busy mutation must not call pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'a busy mutation must not persist config');
	}

	public function testDeleteIpWhitelistV4SuccessRemovesEntryAndWrites(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		$result = $this->withWriteConfigLockProbe(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);
			}
		);

		$this->assertTrue($result['pfb_found']);
		$this->assertStringContainsString('deleted', $result['savemsg']);
		$this->assertArrayNotHasKey('198.51.100.9', $clists['ipwhitelist4']['pfB_Permit_v4']['data']);
		$this->assertSame(
			['delete', 'pfB_Permit_v4', '198.51.100.9'],
			$this->lastLogRow(),
			'the delete must reach pfctl as -t pfB_Permit_v4 -T delete 198.51.100.9'
		);
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	/**
	 * The alias file is the table's last-applied mirror, which a filter reload loads the table from. A Permit entry deleted
	 * from the table must leave the mirror too, or the next filter reload permits it again, and the change must stay
	 * pending until an update pass rebuilds the alias from the edited Custom List.
	 */
	public function testDeleteIpWhitelistSuccessDropsTheIpFromTheMirrorAndMarksPending(): void
	{
		global $pfb;
		$hadMarker = array_key_exists('pending_marker', $pfb);
		$savedMarker = $pfb['pending_marker'] ?? NULL;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$mirror = "{$pfb['aliasdir']}/pfB_Permit_v4.txt";
		file_put_contents($mirror, "198.51.100.1\n198.51.100.9\n198.51.100.20\n");
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		try {
			$result = $this->withWriteConfigLockProbe(
				function () use (&$clists): array {
					return pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);
				}
			);

			$this->assertTrue($result['pfb_found']);
			$this->assertSame("198.51.100.1\n198.51.100.20\n", file_get_contents($mirror), 'the mirror must lose the IP and keep the rest');
			$this->assertTrue(pfb_pending_changes(), 'the deleted entry must stay pending until an update pass rebuilds the alias');
		} finally {
			if ($hadMarker) {
				$pfb['pending_marker'] = $savedMarker;
			} else {
				unset($pfb['pending_marker']);
			}
		}
	}

	public function testDeleteIpWhitelistFailureLeavesTheMirrorAndNothingPending(): void
	{
		global $pfb;
		$hadMarker = array_key_exists('pending_marker', $pfb);
		$savedMarker = $pfb['pending_marker'] ?? NULL;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$mirror = "{$pfb['aliasdir']}/pfB_Permit_v4.txt";
		file_put_contents($mirror, "198.51.100.1\n198.51.100.9\n");
		$this->scriptFailure('delete', '198.51.100.9');
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		try {
			$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

			$this->assertFalse($result['pfb_found']);
			$this->assertSame("198.51.100.1\n198.51.100.9\n", file_get_contents($mirror), 'a failed delete leaves the table and its mirror alone');
			$this->assertFalse(pfb_pending_changes(), 'a failed delete marks nothing pending');
		} finally {
			if ($hadMarker) {
				$pfb['pending_marker'] = $savedMarker;
			} else {
				unset($pfb['pending_marker']);
			}
		}
	}

	/**
	 * A Permit delete whose alias file cannot be updated still deletes the entry, but the next filter reload would permit
	 * the IP again until an update pass rebuilds the alias: the message says so, as the Permit add does.
	 *
	 * @return array<string, array{string}>
	 */
	public static function unwritablePermitMirrorProvider(): array
	{
		return [
			'a folder in the alias file\'s place' => ['folder'],
			'the alias file cannot be read'      => ['unreadable'],
			'the alias file cannot be written'   => ['read-only folder'],
		];
	}

	#[DataProvider('unwritablePermitMirrorProvider')]
	public function testDeleteIpWhitelistWhoseMirrorCannotBeUpdatedSaysSo(string $how): void
	{
		global $pfb;
		if ($how !== 'folder' && function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root reads a file of mode 0000 and writes into a folder of mode 0555; the ci image runs as root');
		}
		$hadMarker = array_key_exists('pending_marker', $pfb);
		$savedMarker = $pfb['pending_marker'] ?? NULL;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$mirror = "{$pfb['aliasdir']}/pfB_Permit_v4.txt";
		if ($how === 'folder') {
			$this->assertTrue(mkdir($mirror), 'setup: a folder in the alias file\'s place cannot be read');
		} elseif ($how === 'unreadable') {
			file_put_contents($mirror, "198.51.100.1\n198.51.100.9\n");
			$this->assertTrue(chmod($mirror, 0000), 'setup: an alias file with no read permission');
		} else {
			file_put_contents($mirror, "198.51.100.1\n198.51.100.9\n");
			$this->assertTrue(chmod($pfb['aliasdir'], 0555), 'setup: a read-only folder takes no new alias file');
		}
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		try {
			$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

			$this->assertTrue($result['pfb_found'], 'the delete itself succeeded');
			$this->assertStringContainsString('has been deleted', $result['savemsg']);
			$this->assertStringContainsString('alias file [ pfB_Permit_v4.txt ] could not be updated', $result['savemsg']);
			$this->assertTrue(pfb_pending_changes(), 'the change stays pending, so an update pass rebuilds the alias');
			if ($how !== 'folder') {
				chmod($mirror, 0644);
				$this->assertSame("198.51.100.1\n198.51.100.9\n", file_get_contents($mirror), 'an alias file not updated is left as it was');
			}
		} finally {
			chmod($pfb['aliasdir'], 0777);
			if ($hadMarker) {
				$pfb['pending_marker'] = $savedMarker;
			} else {
				unset($pfb['pending_marker']);
			}
		}
	}

	/** Control: the success message of a Permit delete whose alias file was updated carries no warning. */
	public function testDeleteIpWhitelistWithAWrittenMirrorRaisesNoWarning(): void
	{
		global $pfb;
		$hadMarker = array_key_exists('pending_marker', $pfb);
		$savedMarker = $pfb['pending_marker'] ?? NULL;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		file_put_contents("{$pfb['aliasdir']}/pfB_Permit_v4.txt", "198.51.100.1\n198.51.100.9\n");
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		try {
			$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

			$this->assertTrue($result['pfb_found']);
			$this->assertStringNotContainsString('could not be updated', $result['savemsg']);
		} finally {
			if ($hadMarker) {
				$pfb['pending_marker'] = $savedMarker;
			} else {
				unset($pfb['pending_marker']);
			}
		}
	}

	public function testDeleteIpWhitelistV6FailureKeepsEntryAndSkipsWrite(): void
	{
		$this->scriptFailure('delete', '2001:db8::9');
		$clists = ['ipwhitelist6' => ['pfB_Permit_v6' => ['base64_idx' => 0, 'data' => ['2001:db8::9' => "2001:db8::9\r\n"]]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'2001:db8::9'", "'pfB_Permit_v6'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertArrayHasKey('2001:db8::9', $clists['ipwhitelist6']['pfB_Permit_v6']['data']);
	}

	public function testDeleteIpWhitelistV6SuccessRemovesEntryAndWrites(): void
	{
		$clists = ['ipwhitelist6' => ['pfB_Permit_v6' => ['base64_idx' => 0, 'data' => ['2001:db8::9' => "2001:db8::9\r\n"]]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'2001:db8::9'", "'pfB_Permit_v6'", $clists);

		$this->assertTrue($result['pfb_found']);
		$this->assertArrayNotHasKey('2001:db8::9', $clists['ipwhitelist6']['pfB_Permit_v6']['data']);
	}

	// =====================================================================
	// ip_remove == 'lock'
	// =====================================================================

	// Seeding a non-empty $ip_unlock (with a leftover 'keepme' entry) matters:
	// pfb_unlock('lock', ...) always fopen()s the store file and, when the
	// resulting set is empty, unlinks it right back -- an empty seed would make
	// "no write happened" and "wrote then self-deleted" indistinguishable. With
	// a leftover entry, a genuine write leaves an observable file.

	public function testIpRemoveLockFailureSkipsUnlockStoreWrite(): void
	{
		$this->scriptFailure('add', '198.51.100.20');
		$ip_unlock = ['198.51.100.20' => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		$before = "198.51.100.20,pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n";
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$clists = [];
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', $clists, $ip_unlock);
		$savemsg = $result['savemsg'];

		$this->assertStringContainsString('failed', $savemsg);
		$this->assertTrue($result['redirect']);
		$this->assertFileExists($GLOBALS['pfb']['ip_unlock']);
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	public function testIpRemoveLockErrorKeepsUnlockStoreAndSkipsPfctl(): void
	{
		$ip = '198.51.100.20';
		$before = "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n";
		$ip_unlock = [$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = $this->withFeedPassLockError(
			static fn (): array => pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [], $ip_unlock)
		);

		$this->assertStringContainsString('feed-pass lock could not be acquired', $result['savemsg']);
		$this->assertStringNotContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
		$this->assertFileDoesNotExist($this->logPath, 'an acquisition error must not call pfctl');
	}

	public function testIpRemoveLockBusyKeepsUnlockStoreAndSkipsPfctl(): void
	{
		$ip = '198.51.100.20';
		$before = "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n";
		$ip_unlock = [$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = $this->withFeedPassContention(
			static fn (): array => pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [], $ip_unlock)
		);

		$this->assertStringContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
		$this->assertFileDoesNotExist($this->logPath, 'a busy re-lock must not call pfctl');
	}

	public function testIpRemoveLockSuccessAppliesUnlockStoreWrite(): void
	{
		$ip_unlock = ['198.51.100.20' => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];

		$clists = [];
		$result = pfb_alerts_ip_action('lock', '198.51.100.20', 'pfB_Deny_v4', '', $clists, $ip_unlock);
		$savemsg = $result['savemsg'];

		$this->assertStringContainsString('re-locked', $savemsg);
		$this->assertTrue($result['redirect']);
		$this->assertFileExists($GLOBALS['pfb']['ip_unlock'], 'a successful re-lock must apply the unlock store write');
		$content = file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content, 'the untouched leftover entry must survive the rewrite');
		$this->assertStringNotContainsString('198.51.100.20', $content, 'the re-locked IP must be removed from the unlock store');
	}

	public function testIpRemoveLockHoldsFeedPassLockThroughUnlockStoreWrite(): void
	{
		$scheme = 'pfbalertslockprobe';
		$this->assertTrue(stream_wrapper_register($scheme, AlertsFeedPassLockProbeStream::class));
		try {
			AlertsFeedPassLockProbeStream::$lockHeldDuringWrite = [];
			$GLOBALS['pfb']['ip_unlock'] = "{$scheme}://store";
			$result = pfb_alerts_ip_action(
				'lock',
				'198.51.100.20',
				'pfB_Deny_v4',
				'',
				[],
				['198.51.100.20' => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4']
			);

			$this->assertStringContainsString('re-locked', $result['savemsg']);
			$this->assertNotEmpty(AlertsFeedPassLockProbeStream::$lockHeldDuringWrite);
			$this->assertNotContains(
				FALSE,
				AlertsFeedPassLockProbeStream::$lockHeldDuringWrite,
				'the feed-pass lock must remain held through every unlock-store write'
			);
			$this->assertFalse($this->feedPassLockIsHeld(), 'the re-lock must release its feed-pass lock after the store write');
		} finally {
			stream_wrapper_unregister($scheme);
		}
	}

	public function testIpRemoveLockV6SuccessRemovesExactHostOnly(): void
	{
		$ip_unlock = ['2001:db8::20' => 'pfB_Deny_v6', 'keepme.example' => 'pfB_Keep_v4'];
		$clists = [];

		$result = pfb_alerts_ip_action('lock', '2001:db8::20', 'pfB_Deny_v6', '', $clists, $ip_unlock);

		$this->assertStringContainsString('re-locked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$content = file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString('2001:db8::20', $content);
	}

	public function testIpRemoveLockZoneIdHostileEntryFailureSkipsStoreWrite(): void
	{
		// PFB_FILTER_IP passes zone-id IPv6 shapes (fe80::1%em0) -- a zone-id host
		// recorded in the unlock store, then fed back into the lock re-add.
		$this->scriptFailure('add', 'fe80::1%em0');
		$ip_unlock = ['fe80::1%em0' => 'pfB_Deny_v6', 'keepme.example' => 'pfB_Keep_v4'];

		$clists = [];
		$result = pfb_alerts_ip_action('lock', 'fe80::1%em0', 'pfB_Deny_v6', '', $clists, $ip_unlock);
		$savemsg = $result['savemsg'];

		$this->assertStringContainsString('failed', $savemsg);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
	}

	/**
	 * The unlock rows a Lock of 198.51.100.22 in pfB_Deny_v4 must not take as its own.
	 *
	 * @return array<string, array{array<string, string>}>
	 */
	public static function lockWithoutMatchingUnlockRow(): array
	{
		return [
			'no unlock row'              => [[]],
			'a row for another table'    => [['198.51.100.22' => 'pfB_Other_v4']],
			'a row for another address'  => [['198.51.100.23' => 'pfB_Deny_v4']],
		];
	}

	/**
	 * Given no temporary unlock of this address in this table, When Lock is posted for it, Then pf is not asked to add
	 * it and the unlock list is left as it was: Lock only undoes an Unlock, it never adds an address the feed did not list.
	 *
	 * @param array<string, string> $rows
	 */
	#[DataProvider('lockWithoutMatchingUnlockRow')]
	public function testIpRemoveLockWithoutAMatchingUnlockRowChangesNothing(array $rows): void
	{
		$ip_unlock = $rows + ['keepme.example' => 'pfB_Keep_v4'];
		$before = '';
		foreach ($ip_unlock as $entry => $table) {
			$before .= "{$entry},{$table}\n";
		}
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = pfb_alerts_ip_action('lock', '198.51.100.22', 'pfB_Deny_v4', '', [], $ip_unlock);

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('no temporary unlock', $result['savemsg']);
		$this->assertStringContainsString('198.51.100.22', $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a Lock with no matching unlock row must not reach pfctl');
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	#[DataProvider('invalidActionProvider')]
	public function testUnexpectedAlertActionIsInert(mixed $action): void
	{
		$clists = [];
		$result = pfb_alerts_ip_action($action, '198.51.100.21', 'pfB_Deny_v4', '', $clists, []);

		$this->assertTrue($result['redirect']);
		$this->assertSame('Cannot Lock/Unlock - Invalid action.', $result['savemsg']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Deny_v4.txt");
	}

	public static function invalidActionProvider(): array
	{
		return [['bogus'], [''], [[]]];
	}

	public function testIpRemoveUnlockAppliedRecordsV4Host(): void
	{
		putenv('PFB_TEST_SHOW_ENTRY=198.51.100.22');
		$clists = [];
		$result = pfb_alerts_ip_action('unlock', '198.51.100.22', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileExists($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('198.51.100.22,pfB_Deny_v4', file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	public function testIpRemoveUnlockAppliedRecordsV6Host(): void
	{
		putenv('PFB_TEST_SHOW_ENTRY=2001:db8::22');
		$clists = [];
		$result = pfb_alerts_ip_action('unlock', '2001:db8::22', 'pfB_Deny_v6', '', $clists, []);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('2001:db8::22,pfB_Deny_v6', file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	public function testIpRemoveUnlockStorePersistenceFailureKeepsLivePunchAndSuccessMessage(): void
	{
		putenv('PFB_TEST_SHOW_ENTRY=198.51.100.26');
		$store = $GLOBALS['pfb']['ip_unlock'];
		$this->assertTrue(mkdir($store), 'setup: unlock-store failure target must be a directory');

		$result = pfb_alerts_ip_action('unlock', '198.51.100.26', 'pfB_Deny_v4', '', [], []);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame(['delete', 'pfB_Deny_v4', '198.51.100.26'], $this->lastLogRow());
		$this->assertDirectoryExists($store, 'unlock-store persistence failure must leave the target directory untouched');
	}

	public function testIpRemoveUnlockNotBlockedRecordsNothing(): void
	{
		$clists = [];
		$result = pfb_alerts_ip_action('unlock', '198.51.100.23', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('not currently blocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
	}

	public function testIpRemoveUnlockFailedRecordsNothing(): void
	{
		$this->scriptFailure('show', '');
		$clists = [];
		$result = pfb_alerts_ip_action('unlock', '198.51.100.24', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('live unlock', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
	}

	public function testIpRemoveUnlockLockErrorRecordsNothingAndSkipsPfctl(): void
	{
		$result = $this->withFeedPassLockError(
			static fn (): array => pfb_alerts_ip_action(
				'unlock', '198.51.100.25', 'pfB_Deny_v4', '', [], []
			)
		);

		$this->assertStringContainsString('feed-pass lock could not be acquired', $result['savemsg']);
		$this->assertStringNotContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
		$this->assertFileDoesNotExist($this->logPath, 'an acquisition error must not call pfctl');
	}

	public function testIpRemoveUnlockBusyRecordsNothing(): void
	{
		$lock = fopen("{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock", 'c');
		$this->assertNotFalse($lock);
		$this->assertTrue(flock($lock, LOCK_EX | LOCK_NB));
		try {
			$clists = [];
			$result = pfb_alerts_ip_action('unlock', '198.51.100.25', 'pfB_Deny_v4', '', $clists, []);
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}

		$this->assertStringContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock']);
	}

	// =====================================================================
	// ip_white
	// =====================================================================

	public function testIpWhiteV4FailureSkipsAllWrites(): void
	{
		$this->scriptFailure('add', '198.51.100.30');
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.30', 'pfB_Whitelist_v4', '', $clists, []);

		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist(
			"{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt",
			'a failed add must NOT append to the aliasdir .txt file'
		);
		$this->assertArrayNotHasKey(
			'installedpackages',
			$GLOBALS['config'] ?? [],
			'a failed add must NOT call config_set_path()'
		);
		$this->assertEmpty(
			$GLOBALS['pfb_test_write_config_calls'] ?? [],
			'a failed add must NOT call write_config()'
		);
		$this->assertFileDoesNotExist(
			"{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v4.update",
			'a failed add must NOT touch the cron/update flag file'
		);
	}

	public function testIpWhiteLockErrorSkipsPfctlAndAllDurableWrites(): void
	{
		$table = 'pfB_Whitelist_v4';
		$clists = ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]];

		$result = $this->withFeedPassLockError(
			static fn (): array => pfb_alerts_ip_action('ip_white', '198.51.100.30', $table, '', $clists, [])
		);

		$this->assertStringContainsString('feed-pass lock could not be acquired', $result['savemsg']);
		$this->assertStringNotContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($this->logPath, 'an acquisition error must not call pfctl');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt");
		$this->assertArrayNotHasKey('installedpackages', $GLOBALS['config'] ?? []);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v4.update");
	}

	public function testIpWhiteBusySkipsPfctlAndAllDurableWrites(): void
	{
		$table = 'pfB_Whitelist_v4';
		$clists = ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]];

		$result = $this->withFeedPassContention(
			static fn (): array => pfb_alerts_ip_action('ip_white', '198.51.100.30', $table, '', $clists, [])
		);

		$this->assertStringContainsString('mid-update', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($this->logPath, 'a busy whitelist add must not call pfctl');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt");
		$this->assertArrayNotHasKey('installedpackages', $GLOBALS['config'] ?? []);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v4.update");
	}

	/**
	 * Issue #4200: the alias file is the table's last-applied mirror, which pfSense reloads the table from and ADR-40 diffs
	 * against. A successful add must keep every entry already there and add the new one, in canonical form, never replace
	 * the file with the one address.
	 */
	public function testIpWhiteV4SuccessAddsTheIpToTheMirrorAndKeepsItsEntries(): void
	{
		$mirror = "{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt";
		file_put_contents($mirror, "198.51.100.3\n198.51.100.1\n198.51.100.2\n");
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = $this->withWriteConfigLockProbe(
			function () use (&$clists): array {
				return pfb_alerts_ip_action('ip_white', '198.51.100.31', 'pfB_Whitelist_v4', '', $clists, []);
			}
		);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame(
			"198.51.100.1\n198.51.100.2\n198.51.100.3\n198.51.100.31\n",
			file_get_contents($mirror),
			'the mirror must keep its entries and gain the added IP, sorted and deduplicated'
		);
		$this->assertStringNotContainsString('could not be updated', $result['savemsg'], 'a written mirror raises no warning');
		// config_set_path() persistence is observable through the global config on success.
		$this->assertArrayHasKey('installedpackages', $GLOBALS['config'] ?? [], 'the success path must persist via config_set_path()');
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileExists("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v4.update");
	}

	/** Issue #4200: an IP the mirror already holds is not written twice. */
	public function testIpWhiteOfAnIpTheMirrorAlreadyHoldsKeepsOneCopy(): void
	{
		$mirror = "{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt";
		file_put_contents($mirror, "198.51.100.1\n198.51.100.31\n");
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.31', 'pfB_Whitelist_v4', '', $clists, []);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertSame("198.51.100.1\n198.51.100.31\n", file_get_contents($mirror));
	}

	/**
	 * Issue #4200: the alias URL serves the mirror itself (pfblockerng.php), so a missing mirror is an empty set. The add
	 * writes a mirror holding the IP, so that a filter reload before the next update pass keeps it in the table.
	 */
	public function testIpWhiteWithoutAMirrorWritesOneHoldingTheIp(): void
	{
		$mirror = "{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt";
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];
		$this->assertFileDoesNotExist($mirror, 'test setup: no mirror before the add');

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.31', 'pfB_Whitelist_v4', '', $clists, []);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertSame("198.51.100.31\n", file_get_contents($mirror));
	}

	public function testIpWhiteV6FailureSkipsAllWrites(): void
	{
		$this->scriptFailure('add', '2001:db8::30');
		$clists = ['ipwhitelist6' => ['pfB_Whitelist_v6' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '2001:db8::30', 'pfB_Whitelist_v6', '', $clists, []);

		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v6.txt");
		$this->assertEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	public function testIpWhiteV6SuccessAddsTheIpToTheMirrorAndWrites(): void
	{
		$mirror = "{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v6.txt";
		file_put_contents($mirror, "2001:db8::1\n");
		$clists = ['ipwhitelist6' => ['pfB_Whitelist_v6' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '2001:db8::31', 'pfB_Whitelist_v6', '', $clists, []);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame("2001:db8::1\n2001:db8::31\n", file_get_contents($mirror), 'issue #4200: the v6 mirror keeps its entry');
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame(
			base64_encode("2001:db8::31\n"),
			$GLOBALS['config']['installedpackages']['pfblockernglistsv6']['config'][0]['custom']
		);
		$this->assertFileExists("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v6.update");
	}

	/**
	 * Store the IPv$vtype groups: the Permit group 'Whitelist' at row 0, with no Custom List, then the groups $others.
	 *
	 * @param list<array{string, list<string>}> $others name and Headers of each further group of the same type
	 * @param list<string> $own_headers the Headers of the group 'Whitelist'
	 */
	private function storeIpGroups(string $vtype, array $others, array $own_headers = []): void
	{
		$group = static fn (string $name, array $headers): array => ['aliasname' => $name, 'action' => 'Permit_Outbound',
			'custom' => '', 'row' => array_map(static fn (string $h): array => ['header' => $h, 'url' => '/x'], $headers)];
		$groups = [$group('Whitelist', $own_headers)];
		foreach ($others as [$name, $headers]) {
			$groups[] = $group($name, $headers);
		}
		$GLOBALS['config']['installedpackages']["pfblockernglistsv{$vtype}"]['config'] = $groups;
	}

	/** @return array<string, array{string, string, list<array{string, list<string>}>, list<string>, string}> */
	public static function permitHeadersInTheWay(): array
	{
		return [
			'IPv4, a source of another group' => ['4', '198.51.100.40', [['Partners', ['Whitelist_custom']]], [], 'Partners'],
			'IPv4, a source of the same group' => ['4', '198.51.100.40', [], ['Whitelist_custom'], 'Whitelist'],
			'IPv6, a source of another group' => ['6', '2001:db8::40', [['Partners', ['Whitelist_custom']]], [], 'Partners'],
		];
	}

	/**
	 * Issue #5519. Given a Permit group with no Custom List, and a source whose Header is that Custom List's name
	 * When  an IP is added to the group's Permit alias from the Alerts page
	 * Then  it is refused before pfctl runs, the message names the Header and its group, and nothing is written
	 *
	 * @param list<array{string, list<string>}> $others
	 * @param list<string> $own_headers
	 */
	#[DataProvider('permitHeadersInTheWay')]
	public function testIpWhiteFirstEntryIsRefusedWhenASourceHasTheCustomListsName(string $vtype, string $ip, array $others,
		array $own_headers, string $source): void
	{
		$table = "pfB_Whitelist_v{$vtype}";
		$this->storeIpGroups($vtype, $others, $own_headers);
		$before = $GLOBALS['config']['installedpackages'];
		$clists = ["ipwhitelist{$vtype}" => [$table => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', $ip, $table, '', $clists, []);

		$this->assertStringContainsString("The IP [ {$ip} ] was not added to the [ {$table} ] Permit Alias customlist", $result['savemsg']);
		$this->assertStringContainsString("The Header 'Whitelist_custom' of the group '{$source}' and the Custom List of the group 'Whitelist'",
			$result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($this->logPath, 'a refused entry must not call pfctl');
		$this->assertSame($before, $GLOBALS['config']['installedpackages'], 'a refused entry stores no Custom List');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt");
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v{$vtype}.update");
	}

	/**
	 * Issue #5519. Given a Permit group with no Custom List, a source whose Header is that Custom List's name, and a user
	 * whose account denies config writes
	 * When  that user adds an IP to the group's Permit alias
	 * Then  the account's refusal answers first: it names neither the Header nor its group, and nothing is written
	 */
	public function testIpWhiteFirstEntryOfADenyConfigWriteUserGetsTheAccountRefusalFirst(): void
	{
		$table = 'pfB_Whitelist_v4';
		$this->storeIpGroups('4', [['Partners', ['Whitelist_custom']]]);
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		$before = $GLOBALS['config']['installedpackages'];
		$clists = ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.41', $table, '', $clists, []);

		$this->assertStringContainsString('Deny Config Write', $result['savemsg']);
		$this->assertStringNotContainsString('Whitelist_custom', $result['savemsg'], 'the account refusal names no Header');
		$this->assertStringNotContainsString('Partners', $result['savemsg'], 'the account refusal names no other group');
		$this->assertFileDoesNotExist($this->logPath, 'a refused entry must not call pfctl');
		$this->assertSame($before, $GLOBALS['config']['installedpackages'], 'a refused entry stores no Custom List');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	/**
	 * Issue #5519. Given a Permit group with no Custom List, beside sources whose Headers are other names, a group of the
	 * other IP type, or the name in another case
	 * When  an IP is added to its Permit alias
	 * Then  it is added as before
	 */
	public function testIpWhiteFirstEntryIsAddedWhenNoSourceOfTheTypeHasTheCustomListsName(): void
	{
		$this->storeIpGroups('4', [['Partners', ['Others_custom', 'whitelist_custom', 'Feed']]]);
		$this->storeIpGroups('6', [['Partners', ['Whitelist_custom']]]);
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.41', 'pfB_Whitelist_v4', '', $clists, []);

		$this->assertSame('The IP [ 198.51.100.41 ] has been added to the [ pfB_Whitelist_v4 ] Permit Alias customlist.', $result['savemsg']);
		$this->assertSame(base64_encode("198.51.100.41\n"),
			$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][0]['custom']);
	}

	public function testIpWhiteDescriptionRejectsMissingNestedDataShape(): void
	{
		$table = 'pfB_Hostile_v4';
		$alias_path = "{$GLOBALS['pfb']['aliasdir']}/{$table}.txt";
		$update_path = "{$GLOBALS['pfb']['permitdir']}/Hostile_custom_v4.update";

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.33', $table, 'memo', [], []);

		$this->assertStringContainsString('metadata missing', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertFileDoesNotExist($this->logPath, 'missing alias metadata must not call pfctl');
		$this->assertFileDoesNotExist($alias_path, 'missing alias metadata must not write the alias file');
		$this->assertArrayNotHasKey('installedpackages', $GLOBALS['config'] ?? [], 'missing alias metadata must not call config_set_path()');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? [], 'missing alias metadata must not call write_config()');
		$this->assertFileDoesNotExist($update_path, 'missing alias metadata must not touch the update flag');
	}

	public function testIpWhiteAliasPersistenceFailureKeepsConfigWriteAndSuccessMessage(): void
	{
		$table = 'pfB_Whitelist_v4';
		$alias_path = "{$GLOBALS['pfb']['aliasdir']}/{$table}.txt";
		$this->assertTrue(mkdir($alias_path), 'setup: alias-file failure target must be a directory');

		$result = pfb_alerts_ip_action(
			'ip_white',
			'198.51.100.34',
			$table,
			'',
			['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]],
			[]
		);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame(['add', $table, '198.51.100.34'], $this->lastLogRow());
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame(
			base64_encode("198.51.100.34\n"),
			$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][0]['custom']
		);
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertDirectoryExists($alias_path, 'alias-file persistence failure must leave the target directory untouched');
	}

	/**
	 * Issue #4200: when the mirror cannot be written, the kernel table holds the IP and the mirror does not, so a filter reload
	 * before the next update pass would drop it. The add still succeeds, and the message says the mirror was not updated.
	 */
	public function testIpWhiteWhoseMirrorCannotBeWrittenSaysSo(): void
	{
		$table = 'pfB_Whitelist_v4';
		$this->assertTrue(mkdir("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt"), 'setup: a folder in the mirror\'s place makes its write fail');

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.34', $table, '', ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]], []);

		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertStringContainsString("alias file [ {$table}.txt ] could not be updated", $result['savemsg']);
	}

	public function testIpWhiteDuplicateSkipsPfctlAndRedirect(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.32' => "198.51.100.32\r\n"]]]];

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.32', 'pfB_Whitelist_v4', '', $clists, []);

		$this->assertFalse($result['redirect']);
		$this->assertSame('', $result['savemsg']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/pfB_Whitelist_v4.txt");
		$this->assertSame('', (string) @file_get_contents($this->logPath));
	}

	public function testAddSuppressNotBlockedPersistsExactV4Host(): void
	{
		$clists = ['ipsuppression' => ['data' => []]];

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.40', 'pfB_Deny_v4', 'note', $clists, []);

		$this->assertStringContainsString('Not currently blocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("198.51.100.40/32 # note\n", base64_decode(PfbConfig::read('ip/v4suppression')));
		$this->assertFileExists($GLOBALS['pfb']['supptxt']);
	}

	public function testAddSuppressSuppressionFilePersistenceFailureKeepsConfigAndSuccessMessage(): void
	{
		$suppression_file = $GLOBALS['pfb']['supptxt'];
		$this->assertTrue(mkdir($suppression_file), 'setup: suppression-file failure target must be a directory');

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.45', 'pfB_Deny_v4', '', ['ipsuppression' => ['data' => []]], []);

		$this->assertStringContainsString('Not currently blocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("198.51.100.45/32\n", base64_decode(PfbConfig::read('ip/v4suppression')));
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertDirectoryExists($suppression_file, 'suppression-file persistence failure must leave the target directory untouched');
	}

	public function testAddSuppressNotBlockedPersistsExactV6Host(): void
	{
		$clists = ['ipsuppression_v6' => ['data' => []]];

		$result = pfb_alerts_ip_action('addsuppress', '2001:db8::40', 'pfB_Deny_v6', '', $clists, []);

		$this->assertStringContainsString('Not currently blocked', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("2001:db8::40/128\n", base64_decode(PfbConfig::read('ip/v6suppression')));
		$this->assertFileExists($GLOBALS['pfb']['supptxt_v6']);
	}

	public function testAddSuppressAppliedPersistsAfterLivePunch(): void
	{
		putenv('PFB_TEST_SHOW_ENTRY=198.51.100.42');
		$clists = ['ipsuppression' => ['data' => []]];

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.42', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('Removed 1 entry, added 0 covering CIDRs', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("198.51.100.42/32\n", base64_decode(PfbConfig::read('ip/v4suppression')));
	}

	public function testAddSuppressFailedStillPersistsStandingSuppression(): void
	{
		$this->scriptFailure('show', '');
		$clists = ['ipsuppression' => ['data' => []]];

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.43', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('Live punch failed', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("198.51.100.43/32\n", base64_decode(PfbConfig::read('ip/v4suppression')));
	}

	public function testAddSuppressLockErrorPersistsDurableSuppressionAndExplainsDeferredLiveWork(): void
	{
		$result = $this->withFeedPassLockError(
			static fn (): array => pfb_alerts_ip_action(
				'addsuppress',
				'198.51.100.44',
				'pfB_Deny_v4',
				'',
				['ipsuppression' => ['data' => []]],
				[]
			)
		);

		$this->assertSame(
			'Host IP address 198.51.100.44 was added to the IPv4 Suppression customlist, '
			. 'but live suppression was deferred because the feed-pass lock could not be acquired; '
			. 'see the pfBlockerNG log. It will apply at the next reload.',
			$result['savemsg']
		);
		$this->assertStringNotContainsString('mid-update', $result['savemsg']);
		$this->assertSame("198.51.100.44/32\n", base64_decode(PfbConfig::read('ip/v4suppression')),
			'the durable suppression-list add must succeed even though the live punch was refused');
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['supptxt'],
			'the shared suppression file waits for the Update that holds the lock');
		$this->assertFileDoesNotExist($this->logPath, 'an acquisition error must not call pfctl');
	}

	public function testAddSuppressBusyStillPersistsStandingSuppression(): void
	{
		$lock = fopen("{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock", 'c');
		$this->assertNotFalse($lock);
		$this->assertTrue(flock($lock, LOCK_EX | LOCK_NB));
		try {
			$clists = ['ipsuppression' => ['data' => []]];
			$result = pfb_alerts_ip_action('addsuppress', '198.51.100.44', 'pfB_Deny_v4', '', $clists, []);
		} finally {
			flock($lock, LOCK_UN);
			fclose($lock);
		}

		$this->assertStringContainsString('update/reload pass', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		// issue #1723: pfb_text_area_encode() normalizes the trailing CRLF to LF.
		$this->assertSame("198.51.100.44/32\n", base64_decode(PfbConfig::read('ip/v4suppression')));
	}

	public function testAddSuppressExactDuplicateSkipsConfigRefresh(): void
	{
		$clists = ['ipsuppression' => ['data' => ['198.51.100.41/32' => "198.51.100.41/32\r\n"], 'base64' => base64_encode("198.51.100.41/32\r\n")]];

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.41', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('already exists', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertSame('', (string) @file_get_contents($GLOBALS['pfb']['supptxt']));
	}

	public function testAddSuppressV6ExactDuplicateSkipsConfigRefresh(): void
	{
		$clists = ['ipsuppression_v6' => ['data' => ['2001:db8::41/128' => "2001:db8::41/128\r\n"], 'base64' => base64_encode("2001:db8::41/128\r\n")]];

		$result = pfb_alerts_ip_action('addsuppress', '2001:db8::41', 'pfB_Deny_v6', '', $clists, []);

		$this->assertSame('Host IP address 2001:db8::41 already exists in the IPv6 Suppression customlist.', $result['savemsg']);
		$this->assertTrue($result['redirect']);
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['supptxt_v6']);
	}

	public function testAddSuppressBroaderEntryRefreshesSuppressionFileWithoutAppend(): void
	{
		$line = "198.51.100.0/24\r\n";
		$clists = ['ipsuppression' => ['data' => ['198.51.100.0/24' => $line], 'base64' => base64_encode($line)]];

		$result = pfb_alerts_ip_action('addsuppress', '198.51.100.41', 'pfB_Deny_v4', '', $clists, []);

		$this->assertStringContainsString('already covered', $result['savemsg']);
		$this->assertSame("198.51.100.0/24\n", file_get_contents($GLOBALS['pfb']['supptxt']));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'] ?? []);
	}

	// =====================================================================
	// issue #2670: successful suppress / whitelist must drop the unlock store
	// =====================================================================

	public function testAddSuppressNotBlockedClearsMatchingUnlockStoreKeepsOthers(): void
	{
		$ip = '198.51.100.40';
		$table = 'pfB_Deny_v4';
		$ip_unlock = [$ip => $table, 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},{$table}\nkeepme.example,pfB_Keep_v4\n");

		$result = pfb_alerts_ip_action('addsuppress', $ip, $table, 'note', ['ipsuppression' => ['data' => []]], $ip_unlock);

		$this->assertStringContainsString('Not currently blocked', $result['savemsg']);
		$content = (string) file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content, 'unrelated unlock entries must survive suppress');
		$this->assertStringNotContainsString($ip, $content, 'issue #2670: suppress must drop the matching unlock-store row');
	}

	public function testAddSuppressAlreadyExistsStillClearsUnlockStore(): void
	{
		$ip = '198.51.100.41';
		$table = 'pfB_Deny_v4';
		$host_line = "{$ip}/32";
		$ip_unlock = [$ip => $table, 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},{$table}\nkeepme.example,pfB_Keep_v4\n");

		$result = pfb_alerts_ip_action(
			'addsuppress',
			$ip,
			$table,
			'',
			['ipsuppression' => ['data' => [$host_line => "{$host_line}\r\n"], 'base64' => base64_encode("{$host_line}\r\n")]],
			$ip_unlock
		);

		$this->assertStringContainsString('already exists', $result['savemsg']);
		$content = (string) file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString($ip, $content, 'issue #2670: already-suppressed still drops the unlock-store row');
	}

	public function testAddSuppressAlreadyCoveredClearsUnlockStore(): void
	{
		$ip = '198.51.100.41';
		$table = 'pfB_Deny_v4';
		$ip_unlock = [$ip => $table, 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},{$table}\nkeepme.example,pfB_Keep_v4\n");
		$line = "198.51.100.0/24\r\n";

		$result = pfb_alerts_ip_action(
			'addsuppress',
			$ip,
			$table,
			'',
			['ipsuppression' => ['data' => ['198.51.100.0/24' => $line], 'base64' => base64_encode($line)]],
			$ip_unlock
		);

		$this->assertStringContainsString('already covered', $result['savemsg']);
		$content = (string) file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString($ip, $content, 'issue #2670: already-covered still drops the unlock-store row');
	}

	public function testIpWhiteSuccessClearsMatchingUnlockStore(): void
	{
		$ip = '198.51.100.31';
		$table = 'pfB_Whitelist_v4';
		$ip_unlock = [$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n");

		$result = pfb_alerts_ip_action(
			'ip_white',
			$ip,
			$table,
			'',
			['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]],
			$ip_unlock
		);

		$this->assertStringContainsString('added', $result['savemsg']);
		$content = (string) file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString($ip, $content, 'issue #2670: permit whitelist must drop the matching unlock-store row');
	}

	public function testIpWhiteDuplicateStillClearsUnlockStore(): void
	{
		$ip = '198.51.100.32';
		$table = 'pfB_Whitelist_v4';
		$ip_unlock = [$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n");

		$result = pfb_alerts_ip_action(
			'ip_white',
			$ip,
			$table,
			'',
			['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => [$ip => "{$ip}\r\n"]]]],
			$ip_unlock
		);

		$this->assertFalse($result['redirect']);
		$content = (string) file_get_contents($GLOBALS['pfb']['ip_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString($ip, $content, 'issue #2670: already-whitelisted still drops the unlock-store row');
	}

	public function testIpWhiteFailureLeavesUnlockStoreUnchanged(): void
	{
		$ip = '198.51.100.30';
		$table = 'pfB_Whitelist_v4';
		$before = "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n";
		$ip_unlock = [$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4'];
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);
		$this->scriptFailure('add', $ip);

		$result = pfb_alerts_ip_action(
			'ip_white',
			$ip,
			$table,
			'',
			['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]],
			$ip_unlock
		);

		$this->assertStringContainsString('failed', $result['savemsg']);
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']), 'a failed permit add must not touch the unlock store');
	}

	public function testAddwhitelistdomDispatchClearsUnlockStore(): void
	{
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$start = strpos($src, "elseif (isset(\$_POST['addwhitelistdom'])");
		$end = strpos($src, "elseif (isset(\$_POST['entry_delete'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, 'addwhitelistdom handler must exist');
		$this->assertNotFalse($end, 'entry_delete must follow addwhitelistdom');
		$region = substr($src, $start, $end - $start);
		$this->assertStringContainsString(
			"pfb_alerts_whitelist_unlock_tokens(\$domain_unlock, \$domain, \$dnsbl_exclude, \$cname_list)",
			$region,
			'issue #2670: addwhitelistdom token list must follow the write-set (www. except on TLD exclusion)'
		);
		$this->assertStringContainsString(
			"pfb_alerts_unlock_drop('dnsbl', \$dnsbl_unlock, \$unlock_drop)",
			$region,
			'issue #2670: addwhitelistdom must drop unlock tokens via \$unlock_drop'
		);
	}

	public function testUnlockDropBareDomainAlsoClearsWwwUnlockRow(): void
	{
		$store = ['www.example.com' => 'TLD', 'keepme.example' => 'python'];
		file_put_contents($GLOBALS['pfb']['dnsbl_unlock'], "www.example.com,TLD\nkeepme.example,python\n");

		$store = pfb_alerts_unlock_drop('dnsbl', $store, ['example.com', 'example.com', 'www.example.com']);

		$content = (string) file_get_contents($GLOBALS['pfb']['dnsbl_unlock']);
		$this->assertStringContainsString('keepme.example', $content, 'unrelated unlock rows must survive');
		$this->assertStringNotContainsString(
			'www.example.com',
			$content,
			'issue #2670: locking the bare domain must also drop the www.<domain> unlock row'
		);
		$this->assertArrayNotHasKey('www.example.com', $store);
		$this->assertArrayNotHasKey('example.com', $store);
	}

	public function testUnlockDropUnsetsBetweenTokensSoTheFirstKeyCannotReturn(): void
	{
		$store = ['example.com' => 'python', 'www.example.com' => 'python'];
		file_put_contents(
			$GLOBALS['pfb']['dnsbl_unlock'],
			"example.com,python\nwww.example.com,python\n"
		);

		$store = pfb_alerts_unlock_drop('dnsbl', $store, ['example.com', 'www.example.com']);

		$content = (string) file_get_contents($GLOBALS['pfb']['dnsbl_unlock']);
		$this->assertSame('', trim($content), 'both tokens must be gone after sequential lock+unset');
		$this->assertSame([], $store);
	}

	public function testUnlockDropClearsWhitelistedCnameAndWwwSibling(): void
	{
		$store = [
			'alias.example.net' => 'python',
			'www.alias.example.net' => 'python',
			'keepme.example' => 'python',
		];
		file_put_contents(
			$GLOBALS['pfb']['dnsbl_unlock'],
			"alias.example.net,python\nwww.alias.example.net,python\nkeepme.example,python\n"
		);

		$store = pfb_alerts_unlock_drop('dnsbl', $store, [
			'example.com', 'www.example.com',
			'alias.example.net', 'www.alias.example.net',
		]);

		$content = (string) file_get_contents($GLOBALS['pfb']['dnsbl_unlock']);
		$this->assertStringContainsString('keepme.example', $content);
		$this->assertStringNotContainsString('alias.example.net', $content, 'issue #2670: a CNAME written to the whitelist must leave the unlock store');
		$this->assertStringNotContainsString('www.alias.example.net', $content);
		$this->assertArrayNotHasKey('alias.example.net', $store);
	}

	public function testWhitelistUnlockTokensNonWildcardIncludesWwwAndCnames(): void
	{
		$tokens = pfb_alerts_whitelist_unlock_tokens(
			'www.example.com',
			'example.com',
			FALSE,
			['alias.example.net', '', 'alias.example.net']
		);
		$this->assertSame(
			['www.example.com', 'example.com', 'alias.example.net', 'www.alias.example.net'],
			array_values(array_unique($tokens)),
			'whitelist matcher www-strips unconditionally, so every token also drops www.<token>'
		);
		$this->assertContains('www.example.com', $tokens);
		$this->assertContains('www.alias.example.net', $tokens);
	}

	public function testWhitelistUnlockTokensWildcardDropsWwwBecauseDotDomainCoversIt(): void
	{
		$tokens = pfb_alerts_whitelist_unlock_tokens('example.com', 'example.com', FALSE, ['alias.example.net']);
		$this->assertContains(
			'www.example.com',
			$tokens,
			'wildcard writes .domain; the matcher covers www.domain, so the unlock row must drop or the Unlocked panel stays stale'
		);
		$this->assertContains('example.com', $tokens);
		$this->assertContains('alias.example.net', $tokens);
		$this->assertContains('www.alias.example.net', $tokens);
	}

	public function testWhitelistUnlockTokensExclusionOmitsWwwKeepsCname(): void
	{
		$tokens = pfb_alerts_whitelist_unlock_tokens('example.com', 'example.com', TRUE, ['alias.example.net']);
		$this->assertNotContains(
			'www.example.com',
			$tokens,
			'TLD exclusion classify is exact-string; dropping www.example.com would re-lock an unlocked name the exclusion does not cover'
		);
		$this->assertNotContains('www.alias.example.net', $tokens);
		$this->assertContains('example.com', $tokens);
		$this->assertContains('alias.example.net', $tokens);
	}

	public function testWhitelistUnlockTokensExclusionPostedWwwDoesNotDropWww(): void
	{
		$tokens = pfb_alerts_whitelist_unlock_tokens(
			'www.example.com',
			'example.com',
			TRUE,
			['alias.example.net']
		);
		$this->assertNotContains(
			'www.example.com',
			$tokens,
			'exclusion writes foo.com only; a www.foo.com POST must not revoke the www. unlock row'
		);
		$this->assertContains('example.com', $tokens);
		$this->assertContains('alias.example.net', $tokens);
		$this->assertNotContains('www.alias.example.net', $tokens);
	}

	public function testAlertsPageDispatchKeepsFiltersNavigationAndStrictIpActions(): void
	{
		// Top-level POST dispatch has no off-appliance callable seam; this retained
		// pin uses comment-free PHP tokens so nearby production prose is irrelevant.
		$src = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
		$this->assertNotSame('', $src, 'comment-free Alerts source must be readable');

		$this->assertStringContainsString("pfb_filter(\$_POST['ip'], PFB_FILTER_IP, 'alerts addsuppress')", $src);
		$this->assertStringContainsString("pfb_filter(\$_POST['table'], PFB_FILTER_WORD, 'alerts addsuppress')", $src);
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
	// A refused or failed config write changes no live table
	// =====================================================================

	/** @return array<string, array{0: mixed}> write_config()'s two refusals */
	public static function refusedWrites(): array
	{
		return ['refused by a rule' => [FALSE], 'config.xml not written' => [-1]];
	}

	/** @return list<array{0: string, 1: string, 2: string}> every [op, table, entry] row the shim logged, in order */
	private function logRows(): array
	{
		$content = trim((string) @file_get_contents($this->logPath));
		return $content === '' ? [] : array_map(static fn (string $line): array => explode('|', $line, 3), explode("\n", $content));
	}

	/**
	 * Given a blocked host and an Unlock row for it, When Suppress is posted but config.xml refuses the
	 * write ("Deny Config Write", or -1), Then the Deny table, the suppression file and the Unlock row
	 * stay as they were, and the page says the host was not suppressed.
	 */
	#[DataProvider('refusedWrites')]
	public function testAddSuppressRefusedWriteLeavesTheTableTheFileAndTheUnlockRowAlone(mixed $refused): void
	{
		$ip = '198.51.100.46';
		$table = 'pfB_Deny_v4';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},{$table}\n");
		$GLOBALS['pfb_test_write_config_result'] = $refused;

		$result = pfb_alerts_ip_action('addsuppress', $ip, $table, '', ['ipsuppression' => ['data' => []]], [$ip => $table]);

		$this->assertStringContainsString('was not suppressed', $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a refused write must not touch the live table');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['supptxt'], 'a refused write must not refresh the suppression file');
		$this->assertSame("{$ip},{$table}\n", file_get_contents($GLOBALS['pfb']['ip_unlock']), 'the Unlock row stays');
	}

	/**
	 * Given a host not in the Permit customlist, When it is whitelisted but config.xml refuses the write,
	 * Then the live add is undone, the alias file and update flag are untouched, and the page says so.
	 */
	#[DataProvider('refusedWrites')]
	public function testIpWhiteRefusedWriteUndoesTheTableAddAndLeavesTheAliasFile(mixed $refused): void
	{
		$table = 'pfB_Whitelist_v4';
		$GLOBALS['pfb_test_write_config_result'] = $refused;

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.35', $table, '', ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]], []);

		$this->assertStringContainsString('was not added', $result['savemsg']);
		$this->assertSame([['add', $table, '198.51.100.35'], ['delete', $table, '198.51.100.35']], $this->logRows(),
			'the live add is put back once config.xml refused to record it');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['aliasdir']}/{$table}.txt", 'the alias file is written only after a successful write');
		$this->assertFileDoesNotExist("{$GLOBALS['pfb']['permitdir']}/Whitelist_custom_v4.update");
	}

	/**
	 * Given a host the Permit table already held (pfctl tallies the add as 0/1), When the write is refused,
	 * Then the undo leaves the table alone -- deleting would drop an entry that was there before.
	 */
	public function testIpWhiteRefusedWriteKeepsAnEntryTheTableAlreadyHeld(): void
	{
		$table = 'pfB_Whitelist_v4';
		$this->scriptFailure('add', '198.51.100.36', 0, '0/1 addresses added.');
		$GLOBALS['pfb_test_write_config_result'] = FALSE;

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.36', $table, '', ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]], []);

		$this->assertStringContainsString('was not added', $result['savemsg']);
		$this->assertSame([['add', $table, '198.51.100.36']], $this->logRows(), 'no delete for an add that changed nothing');
	}

	/**
	 * Given a suppression entry, When it is deleted but config.xml refuses the write, Then the re-add into
	 * the Deny table is undone, the entry and the suppression file stay, and nothing is reported done.
	 */
	#[DataProvider('refusedWrites')]
	public function testDeleteIpRefusedWriteKeepsTheSuppressionAndUndoesTheReAdd(mixed $refused): void
	{
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$clists = ['ipsuppression' => ['data' => ['198.51.100.5' => "198.51.100.5\r\n"]]];
		file_put_contents($GLOBALS['pfb']['supptxt'], "198.51.100.5\n");

		$result = pfb_alerts_oracle_delete_ip("'198.51.100.5'", "'pfB_Deny_v4'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('could not be saved', $result['savemsg']);
		$this->assertArrayHasKey('198.51.100.5', $clists['ipsuppression']['data'], 'the suppression entry is kept');
		$this->assertSame([['add', 'pfB_Deny_v4', '198.51.100.5'], ['delete', 'pfB_Deny_v4', '198.51.100.5']], $this->logRows());
		$this->assertSame("198.51.100.5\n", file_get_contents($GLOBALS['pfb']['supptxt']), 'the suppression file is refreshed only after a successful write');
	}

	/**
	 * Given a Permit customlist entry, When it is deleted but config.xml refuses the write, Then the live
	 * delete is undone, the entry stays, and the update flag, the alias file and the pending mark are untouched.
	 */
	#[DataProvider('refusedWrites')]
	public function testDeleteIpWhitelistRefusedWriteKeepsTheEntryAndUndoesTheDelete(mixed $refused): void
	{
		global $pfb;
		$hadMarker = array_key_exists('pending_marker', $pfb);
		$savedMarker = $pfb['pending_marker'] ?? NULL;
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$mirror = "{$pfb['aliasdir']}/pfB_Permit_v4.txt";
		file_put_contents($mirror, "198.51.100.1\n198.51.100.9\n");
		$GLOBALS['pfb_test_write_config_result'] = $refused;
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		try {
			$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

			$this->assertFalse($result['pfb_found']);
			$this->assertStringContainsString('could not be saved', $result['savemsg']);
			$this->assertArrayHasKey('198.51.100.9', $clists['ipwhitelist4']['pfB_Permit_v4']['data'], 'the Permit entry is kept');
			$this->assertSame([['delete', 'pfB_Permit_v4', '198.51.100.9'], ['add', 'pfB_Permit_v4', '198.51.100.9']], $this->logRows());
			$this->assertFileDoesNotExist("{$pfb['permitdir']}/Permit_custom_v4.update");
			$this->assertSame("198.51.100.1\n198.51.100.9\n", file_get_contents($mirror), 'a refused write leaves the alias file, which still permits the IP');
			$this->assertFalse(pfb_pending_changes(), 'a refused write marks nothing pending');
		} finally {
			if ($hadMarker) {
				$pfb['pending_marker'] = $savedMarker;
			} else {
				unset($pfb['pending_marker']);
			}
		}
	}

	/**
	 * Given a Permit entry the live table no longer held (pfctl tallies the delete as 0/1), When the
	 * write is refused, Then the undo adds nothing: an add would permit a host the table did not permit.
	 */
	public function testDeleteIpWhitelistRefusedWriteAddsNothingForADeleteThatChangedNothing(): void
	{
		$this->scriptFailure('delete', '198.51.100.9', 0, '0/1 addresses deleted.');
		$GLOBALS['pfb_test_write_config_result'] = FALSE;
		$clists = ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.9' => "198.51.100.9\r\n"]]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.9'", "'pfB_Permit_v4'", $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertSame([['delete', 'pfB_Permit_v4', '198.51.100.9']], $this->logRows(), 'no add for a delete that changed nothing');
	}

	/**
	 * Given a refused write whose undo also fails, When the page answers, Then it says the table could
	 * not be put back and names the remedy: an update pass compares the alias file only and would not
	 * see the difference, so only a Force Reload restores the table.
	 */
	public function testIpWhiteRefusedWriteWithAFailedUndoNamesTheForceReload(): void
	{
		$table = 'pfB_Whitelist_v4';
		$this->scriptFailure('delete', '198.51.100.37');
		$GLOBALS['pfb_test_write_config_result'] = FALSE;

		$result = pfb_alerts_ip_action('ip_white', '198.51.100.37', $table, '', ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => []]]], []);

		$this->assertStringContainsString('could not be put back', $result['savemsg']);
		$this->assertStringContainsString('Force Reload', $result['savemsg']);
		$this->assertSame([['add', $table, '198.51.100.37'], ['delete', $table, '198.51.100.37']], $this->logRows());
		$this->assertFalse($this->feedPassLockIsHeld(), 'the lock is released after a failed undo');
	}

	// =====================================================================
	// Only pfBlockerNG alias tables: every handler that takes the posted table
	// =====================================================================

	/**
	 * Tables a hand-made request can name that are not pfBlockerNG feed tables: other subsystems'
	 * tables, an admin alias without the prefix, a prefixed name with no alias behind it, and
	 * pfBlockerNG's own non-feed aliases (the DNSBL VIP pass-rule destination and port alias).
	 *
	 * @return array<string, array{string}>
	 */
	public static function foreignTables(): array
	{
		return [
			'sshguard'               => ['sshguard'],
			'virusprot'              => ['virusprot'],
			'bogons'                 => ['bogons'],
			'admin alias, no prefix' => ['Admin_hosts'],
			'prefix but no alias'    => ['pfB_Unknown_v4'],
			'v6 prefix but no alias' => ['pfB_Unknown_v6'],
			'DNSBL VIP host alias'   => ['pfB_DNSBL_VIPs'],
			'DNSBL port alias'       => ['pfB_DNSBL_Ports'],
		];
	}

	/** @return array<string, array{string, string}> every Alerts IP action crossed with every foreign table. */
	public static function ipActionsOnForeignTables(): array
	{
		$rows = [];
		foreach (['addsuppress', 'unlock', 'lock', 'ip_white'] as $action) {
			foreach (self::foreignTables() as $label => [$table]) {
				$rows["{$action} on {$label}"] = [$action, $table];
			}
		}
		return $rows;
	}

	/**
	 * Given a request naming a table pfBlockerNG does not own, When any Alerts IP action runs, Then it
	 * is refused with a message and changes nothing: no pfctl call, no config write, no unlock row.
	 */
	#[DataProvider('ipActionsOnForeignTables')]
	public function testIpActionRefusesATableThatIsNotAPfBlockerNGAlias(string $action, string $table): void
	{
		$ip = '198.51.100.70';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		// The page offers only its own Permit lists, never the posted foreign name.
		$clists = ['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action($action, $ip, $table, '', $clists, []);

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString("Table [ {$table} ] is not a pfBlockerNG alias table", $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a foreign table must never reach pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls'], 'a refused table must not write config.xml');
		$this->assertArrayNotHasKey('installedpackages', $GLOBALS['config']);
		$this->assertFileDoesNotExist($GLOBALS['pfb']['ip_unlock'], 'a refused table must not record an unlock row');
	}

	/**
	 * Given a suppression entry and a request naming a foreign table, When the entry is deleted from
	 * Alerts, Then nothing is re-added anywhere and the entry stays stored.
	 */
	#[DataProvider('foreignTables')]
	public function testDeleteIpRefusesATableThatIsNotAPfBlockerNGAlias(string $table): void
	{
		$clists = ['ipsuppression' => ['data' => ['198.51.100.71/32' => "198.51.100.71/32\r\n"]]];

		$result = pfb_alerts_oracle_delete_ip('198.51.100.71', $table, $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString("Table [ {$table} ] is not a pfBlockerNG alias table", $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a foreign table must never reach pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertArrayHasKey('198.51.100.71/32', $clists['ipsuppression']['data']);
	}

	/**
	 * Given a Permit entry stored under a foreign table name, When it is deleted from Alerts, Then
	 * nothing is deleted from that table and the entry stays stored.
	 */
	#[DataProvider('foreignTables')]
	public function testDeleteIpWhitelistRefusesATableThatIsNotAPfBlockerNGAlias(string $table): void
	{
		$vtype = str_ends_with($table, '_v6') ? '6' : '4';
		$entry = $vtype === '6' ? '2001:db8::71' : '198.51.100.71';
		// The page offers only its own Permit lists, never the posted foreign name.
		$clists = ["ipwhitelist{$vtype}" => ["pfB_Whitelist_v{$vtype}" => ['base64_idx' => 0, 'data' => [$entry => "{$entry}\r\n"]]]];

		$result = pfb_alerts_oracle_delete_ipwhitelist($entry, $table, $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString("Table [ {$table} ] is not a pfBlockerNG alias table", $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a foreign table must never reach pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertArrayHasKey($entry, $clists["ipwhitelist{$vtype}"]["pfB_Whitelist_v{$vtype}"]['data']);
	}

	// =====================================================================
	// A Permit list the page offers before an update pass registers its alias
	// =====================================================================

	/**
	 * Given a new Permit group the page offers (its own config row) but no update pass has registered
	 * as an alias yet, When an alert IP is whitelisted into it, Then the entry is added and stored:
	 * filling an empty Permit group from Alerts is how it gets its first entry.
	 */
	public function testIpWhiteAddsToAnOfferedPermitListThatHasNoAliasYet(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_NewPermit_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = $this->withWriteConfigLockProbe(
			function () use (&$clists): array {
				return pfb_alerts_ip_action('ip_white', '198.51.100.75', 'pfB_NewPermit_v4', '', $clists, []);
			}
		);

		$this->assertStringNotContainsString('is not a pfBlockerNG alias table', $result['savemsg']);
		$this->assertStringContainsString('added', $result['savemsg']);
		$this->assertSame(['add', 'pfB_NewPermit_v4', '198.51.100.75'], $this->lastLogRow());
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls']);
	}

	/**
	 * Given an entry in an offered Permit list that has no registered alias yet, When it is deleted
	 * from Alerts, Then it is deleted and stored.
	 */
	public function testDeleteIpWhitelistDeletesFromAnOfferedPermitListThatHasNoAliasYet(): void
	{
		$clists = ['ipwhitelist4' => ['pfB_NewPermit_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.76' => "198.51.100.76\r\n"]]]];

		$result = $this->withWriteConfigLockProbe(
			function () use (&$clists): array {
				return pfb_alerts_oracle_delete_ipwhitelist("'198.51.100.76'", "'pfB_NewPermit_v4'", $clists);
			}
		);

		$this->assertTrue($result['pfb_found']);
		$this->assertStringContainsString('deleted', $result['savemsg']);
		$this->assertArrayNotHasKey('198.51.100.76', $clists['ipwhitelist4']['pfB_NewPermit_v4']['data']);
		$this->assertSame(['delete', 'pfB_NewPermit_v4', '198.51.100.76'], $this->lastLogRow());
		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls']);
	}

	/** @return array<string, array{string}> the foreign tables without pfBlockerNG's pfB_ prefix. */
	public static function foreignTablesOutsideThePfBNamespace(): array
	{
		return array_filter(self::foreignTables(), static fn (array $row): bool => !str_starts_with($row[0], 'pfB_'));
	}

	/**
	 * Given a Permit list keyed by a name outside pfBlockerNG's namespace (the page never builds one; a
	 * future source of keys might), When Whitelist or its delete names it, Then it is refused and no
	 * pfctl call or config write follows: an offered list counts only inside the pfB_ namespace.
	 */
	#[DataProvider('foreignTablesOutsideThePfBNamespace')]
	public function testOfferedPermitListOutsideThePfBNamespaceIsStillRefused(string $table): void
	{
		$ip = '198.51.100.79';
		$clists = ['ipwhitelist4' => [$table => ['base64_idx' => 0, 'data' => [$ip => "{$ip}\r\n"]]],
			   'ipwhitelist6' => [$table => ['base64_idx' => 0, 'data' => [$ip => "{$ip}\r\n"]]]];

		$white = pfb_alerts_ip_action('ip_white', '198.51.100.80', $table, '', $clists, []);
		$delete = pfb_alerts_oracle_delete_ipwhitelist($ip, $table, $clists);

		$this->assertStringContainsString("Table [ {$table} ] is not a pfBlockerNG alias table", $white['savemsg']);
		$this->assertFalse($delete['pfb_found']);
		$this->assertStringContainsString("Table [ {$table} ] is not a pfBlockerNG alias table", $delete['savemsg']);
		$this->assertSame([], $this->logRows(), 'a foreign table must never reach pfctl');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** @return array<string, array{string}> the actions whose table comes from the alert row, not the Permit list. */
	public static function alertRowActions(): array
	{
		return ['addsuppress' => ['addsuppress'], 'unlock' => ['unlock'], 'lock' => ['lock']];
	}

	/**
	 * Given an offered Permit list with no registered alias, When Suppress, Unlock or Lock names it,
	 * Then it is still refused: only Whitelist and its delete take the page's Permit list as proof.
	 */
	#[DataProvider('alertRowActions')]
	public function testAlertRowActionsStillRefuseAnOfferedPermitListThatHasNoAlias(string $action): void
	{
		$ip = '198.51.100.77';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		$clists = ['ipwhitelist4' => ['pfB_NewPermit_v4' => ['base64_idx' => 0, 'data' => []]]];

		$result = pfb_alerts_ip_action($action, $ip, 'pfB_NewPermit_v4', '', $clists, []);

		$this->assertStringContainsString('Table [ pfB_NewPermit_v4 ] is not a pfBlockerNG alias table', $result['savemsg']);
		$this->assertSame([], $this->logRows());
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/** Given an offered Permit list with no registered alias, When delete_ip names it, Then it is refused. */
	public function testDeleteIpStillRefusesAnOfferedPermitListThatHasNoAlias(): void
	{
		$clists = [
			'ipsuppression' => ['data' => ['198.51.100.78/32' => "198.51.100.78/32\r\n"]],
			'ipwhitelist4'  => ['pfB_NewPermit_v4' => ['base64_idx' => 0, 'data' => []]],
		];

		$result = pfb_alerts_oracle_delete_ip('198.51.100.78', 'pfB_NewPermit_v4', $clists);

		$this->assertFalse($result['pfb_found']);
		$this->assertStringContainsString('Table [ pfB_NewPermit_v4 ] is not a pfBlockerNG alias table', $result['savemsg']);
		$this->assertSame([], $this->logRows());
	}

	// =====================================================================
	// Unlock/Lock and "User - Config: Deny Config Write"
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

	/**
	 * Given a user whose account denies config writes, When they Unlock or Lock an IP, Then the live
	 * table is not touched and no unlock row changes: these actions never write config.xml, so
	 * write_config() cannot refuse them the way it refuses Suppress and Whitelist.
	 */
	#[DataProvider('liveOnlyActions')]
	public function testDenyConfigWriteUserCannotUnlockOrLock(string $action): void
	{
		$ip = '198.51.100.72';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		$before = "{$ip},pfB_Deny_v4\n";
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = pfb_alerts_ip_action($action, $ip, 'pfB_Deny_v4', '', [], [$ip => 'pfB_Deny_v4']);

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('Deny Config Write', $result['savemsg']);
		$this->assertStringContainsString('pfB_Deny_v4', $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a Deny Config Write user must not change a live table');
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	/**
	 * Given a user with config write access (or the admin account), When they Unlock an IP, Then the
	 * live table changes as before.
	 */
	public function testUserWithConfigWriteAccessStillUnlocks(): void
	{
		$ip = '198.51.100.73';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		$this->loginAs('operator', ['page-firewall-pfblockerng']);

		$result = pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], []);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg']);
		$this->assertSame(['delete', 'pfB_Deny_v4', $ip], $this->lastLogRow());
	}

	/** The admin account is never held to Deny Config Write, the same as in pfSense's write_config(). */
	public function testAdminAccountStillLocks(): void
	{
		$ip = '198.51.100.74';
		$this->loginAs('admin', ['user-config-readonly']);

		$result = pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [], [$ip => 'pfB_Deny_v4']);

		$this->assertStringContainsString('re-locked', $result['savemsg']);
		$this->assertSame(['add', 'pfB_Deny_v4', $ip], $this->lastLogRow());
	}

	/**
	 * Suppress or Whitelist of an address already stored: no config write follows, so write_config()
	 * never refuses the live table change and the unlock-row change that come after it.
	 *
	 * @return array<string, array{string, string, array<string, mixed>, string}>
	 */
	public static function alreadyStoredActions(): array
	{
		$host = "198.51.100.75/32\r\n";
		$range = "198.51.100.0/24\r\n";
		return [
			'suppress, entry already stored' => ['addsuppress', 'pfB_Deny_v4',
				['ipsuppression' => ['data' => ['198.51.100.75/32' => $host], 'base64' => base64_encode($host)]], 'already exists'],
			'suppress, a range already covers it' => ['addsuppress', 'pfB_Deny_v4',
				['ipsuppression' => ['data' => ['198.51.100.0/24' => $range], 'base64' => base64_encode($range)]], 'already covered'],
			'whitelist, already in the Permit list' => ['ip_white', 'pfB_Whitelist_v4',
				['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => ['198.51.100.75' => "198.51.100.75\r\n"]]]], ''],
		];
	}

	/**
	 * Given a user whose account denies config writes and an IP that is already suppressed or
	 * permitted, When they Suppress or Whitelist it again, Then no live table changes and its unlock
	 * row stays, the same as for Unlock and Lock.
	 */
	#[DataProvider('alreadyStoredActions')]
	public function testDenyConfigWriteUserAlreadyStoredLeavesTableAndUnlockRow(string $action, string $table, array $clists, string $msg): void
	{
		$ip = '198.51.100.75';
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		$before = "{$ip},pfB_Deny_v4\n";
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = pfb_alerts_ip_action($action, $ip, $table, '', $clists, [$ip => 'pfB_Deny_v4']);

		$this->assertSame($action === 'addsuppress', $result['redirect']);
		if ($msg === '') {
			$this->assertSame('', $result['savemsg']);
		} else {
			$this->assertStringContainsString($msg, $result['savemsg']);
		}
		$this->assertSame([], $this->logRows(), 'a Deny Config Write user must not change a live table');
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
	}

	/**
	 * The admin account is never held to Deny Config Write: Suppress of an IP already stored still
	 * drops its unlock row.
	 */
	public function testAdminAccountAlreadyStoredSuppressStillDropsUnlockRow(): void
	{
		$ip = '198.51.100.76';
		$this->loginAs('admin', ['user-config-readonly']);
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},pfB_Deny_v4\nkeepme.example,pfB_Keep_v4\n");
		$host = "{$ip}/32\r\n";

		$result = pfb_alerts_ip_action(
			'addsuppress',
			$ip,
			'pfB_Deny_v4',
			'',
			['ipsuppression' => ['data' => ["{$ip}/32" => $host], 'base64' => base64_encode($host)]],
			[$ip => 'pfB_Deny_v4', 'keepme.example' => 'pfB_Keep_v4']
		);

		$this->assertStringContainsString('already exists', $result['savemsg']);
		$this->assertSame("keepme.example,pfB_Keep_v4\n", file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	/**
	 * Given a user whose account denies config writes, When they Whitelist an address the Permit list does not hold yet,
	 * Then the live table is never changed: the refusal comes before the add, not as an undo after pfSense refuses the save.
	 */
	public function testDenyConfigWriteUserWhitelistOfANewAddressChangesNoTable(): void
	{
		$ip = '198.51.100.77';
		$this->loginAs('auditor', ['page-firewall-pfblockerng', 'user-config-readonly']);
		$GLOBALS['pfb_test_write_config_result'] = FALSE;	// what pfSense's write_config() answers this user
		$before = "{$ip},pfB_Deny_v4\n";
		file_put_contents($GLOBALS['pfb']['ip_unlock'], $before);

		$result = pfb_alerts_ip_action('ip_white', $ip, 'pfB_Whitelist_v4', '',
			['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]], [$ip => 'pfB_Deny_v4']);

		$this->assertTrue($result['redirect']);
		$this->assertStringContainsString('Deny Config Write', $result['savemsg']);
		$this->assertStringContainsString('pfB_Whitelist_v4', $result['savemsg']);
		$this->assertSame([], $this->logRows(), 'a Deny Config Write user must not change a live table, not even for an undo');
		$this->assertSame([], $GLOBALS['pfb_test_write_config_calls']);
		$this->assertSame($before, file_get_contents($GLOBALS['pfb']['ip_unlock']));
	}

	/** @return string[] the last [op, table, entry] row the shim logged. */
	private function lastLogRow(): array
	{
		$content = trim((string) @file_get_contents($this->logPath));
		$this->assertNotSame('', $content, 'the shim must have logged at least one call');
		$lines = explode("\n", $content);
		return explode('|', end($lines), 3);
	}
}
