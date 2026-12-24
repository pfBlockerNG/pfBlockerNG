<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * An Alerts Unlock or Re-Lock that changes a live pf table, and a Whitelist that drops the Unlock row of a host whose table
 * is still changed, leave the re-block marker beside the unlock store ("{ip_unlock}.reblock"). The next Update then
 * replaces every alias table from its alias file, so no entry Unlock took out, and no covering prefix it put in, outlives
 * that Update. Without the marker the Unlock row was the only record, and it is lost: Re-Lock and Whitelist drop it while
 * the table is still changed, and an Unlock of a host that already has a row (in another table) writes nothing.
 *
 * Suppress leaves no marker: its change to the table is the one the Suppression entry asks for, and a replace from an
 * alias file that still lists the host would block it again. It marks the change pending, as a Save of the Suppression
 * list on the IP page does.
 *
 * Doubles: pfctl is a script that logs each call and reports the host as held when PFB_TEST_SHOW_ENTRY names it.
 */
#[CoversFunction('pfb_alerts_ip_action')]
final class AlertsIpReblockMarkerTest extends TestCase
{
	private const KEYS = ['pfctl', 'aliasdir', 'dbdir', 'permitdir', 'ip_unlock', 'supptxt', 'supptxt_v6', 'ipconfig', 'logdir',
		'log', 'errlog', 'pending_marker'];

	private string $tmp = '';
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private mixed $savedSession = NULL;

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_reblock_' . getmypid() . '_' . bin2hex(random_bytes(6));
		foreach (['alias', 'permit', 'db', 'log'] as $sub) {
			mkdir("{$this->tmp}/{$sub}", 0755, TRUE);
		}
		foreach (self::KEYS as $key) {
			$this->savedPfb[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$this->savedConfig  = [array_key_exists('config', $GLOBALS), $GLOBALS['config'] ?? NULL];
		$this->savedSession = [isset($_SESSION), $_SESSION ?? NULL];

		$shim = "{$this->tmp}/pfctl.sh";
		file_put_contents($shim, "#!/bin/sh\necho \"\$*\" >> " . escapeshellarg("{$this->tmp}/pfctl.log") . "\n"
			. "case \"\$4\" in show) [ -n \"\$PFB_TEST_SHOW_ENTRY\" ] && echo \"\$PFB_TEST_SHOW_ENTRY\" ;;\n"
			. "add) echo '1/1 addresses added.' ;; delete) echo '1/1 addresses deleted.' ;; esac\nexit 0\n");
		chmod($shim, 0755);

		$pfb = &$GLOBALS['pfb'];
		$pfb['pfctl']          = $shim;
		$pfb['aliasdir']       = "{$this->tmp}/alias";
		$pfb['dbdir']          = "{$this->tmp}/db";
		$pfb['permitdir']      = "{$this->tmp}/permit";
		$pfb['ip_unlock']      = "{$this->tmp}/ip_unlock";
		$pfb['supptxt']        = "{$this->tmp}/pfbsuppression.txt";
		$pfb['supptxt_v6']     = "{$this->tmp}/pfbsuppression_v6.txt";
		$pfb['ipconfig']       = ['v4suppression' => '', 'v6suppression' => ''];
		$pfb['logdir']         = "{$this->tmp}/log";
		$pfb['log']            = "{$this->tmp}/log/pfblockerng.log";
		$pfb['errlog']         = "{$this->tmp}/log/error.log";
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		unset($pfb);

		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['config'] = ['aliases' => ['alias' => array_map(static fn (string $name): array => ['name' => $name, 'type' => 'urltable'],
			['pfB_Deny_v4', 'pfB_Deny_v6', 'pfB_Other_v4', 'pfB_Whitelist_v4'])]];
		$_SESSION = [];
		putenv('PFB_TEST_SHOW_ENTRY');
	}

	protected function tearDown(): void
	{
		putenv('PFB_TEST_SHOW_ENTRY');
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result']);
		foreach ($this->savedPfb as $key => [$had, $value]) {
			if ($had) {
				$GLOBALS['pfb'][$key] = $value;
			} else {
				unset($GLOBALS['pfb'][$key]);
			}
		}
		if ($this->savedConfig[0]) {
			$GLOBALS['config'] = $this->savedConfig[1];
		} else {
			unset($GLOBALS['config']);
		}
		if ($this->savedSession[0]) {
			$_SESSION = $this->savedSession[1];
		} else {
			unset($_SESSION);
		}
		rmdir_recursive($this->tmp);
	}

	private function marker(): string
	{
		return "{$GLOBALS['pfb']['ip_unlock']}.reblock";
	}

	private function blocked(string $ip): void
	{
		putenv("PFB_TEST_SHOW_ENTRY={$ip}");
	}

	private function unlockRow(string $ip, string $table): array
	{
		file_put_contents($GLOBALS['pfb']['ip_unlock'], "{$ip},{$table}\n");
		return [$ip => $table];
	}

	/** @return array<string,array{string,string}> */
	public static function families(): array
	{
		return ['IPv4' => ['198.51.100.60', 'pfB_Deny_v4'], 'IPv6' => ['2001:db8::60', 'pfB_Deny_v6']];
	}

	// Suppress takes the host out of the live table: that is what the saved entry asks for, so the next Update must keep it.
	#[DataProvider('families')]
	public function testSuppressOfABlockedHostMarksThePendingChangeAndLeavesNoMarker(string $ip, string $table): void
	{
		$this->blocked($ip);
		$supp = strpos($ip, ':') === FALSE ? 'ipsuppression' : 'ipsuppression_v6';

		$result = pfb_alerts_ip_action('addsuppress', $ip, $table, '', [$supp => ['data' => []]], []);

		$this->assertStringContainsString('Removed 1 entry', $result['savemsg'], 'given: the live table is changed');
		$this->assertFileExists($GLOBALS['pfb']['pending_marker'], 'the saved Suppression entry waits for the next Update unmarked');
		$this->assertFileDoesNotExist($this->marker(), 'the next Update would block the suppressed host again from its alias file');
	}

	public function testSuppressOfAnUnlockedHostLeavesNoMarker(): void
	{
		$ip = '198.51.100.61';
		$rows = $this->unlockRow($ip, 'pfB_Deny_v4');

		pfb_alerts_ip_action('addsuppress', $ip, 'pfB_Deny_v4', '', ['ipsuppression' => ['data' => []]], $rows);

		$this->assertStringNotContainsString($ip, (string) @file_get_contents($GLOBALS['pfb']['ip_unlock']), 'given: Suppress drops the Unlock row');
		$this->assertFileDoesNotExist($this->marker(), 'the next Update would block the suppressed host again from its alias file');
	}

	public function testSuppressOfAHostAlreadyStoredAndNeverUnlockedLeavesNothing(): void
	{
		$ip = '198.51.100.62';

		pfb_alerts_ip_action('addsuppress', $ip, 'pfB_Deny_v4', '', ['ipsuppression' => ['data' => ["{$ip}/32" => "{$ip}/32\r\n"]]], []);

		$this->assertFileDoesNotExist($this->marker(), 'no table was changed and no row was dropped');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'the Suppression list did not change');
	}

	/** @return array<string,array{mixed}> */
	public static function refusedWrites(): array
	{
		return ['refused' => [FALSE], 'failed' => [-1]];
	}

	#[DataProvider('refusedWrites')]
	public function testSuppressWhoseWriteDidNotTakeLeavesNothing(mixed $refused): void
	{
		$ip = '198.51.100.63';
		$this->blocked($ip);
		$GLOBALS['pfb_test_write_config_result'] = $refused;

		pfb_alerts_ip_action('addsuppress', $ip, 'pfB_Deny_v4', '', ['ipsuppression' => ['data' => []]], []);

		$this->assertFileDoesNotExist($this->marker(), 'the table was left as it was');
		$this->assertFileDoesNotExist($GLOBALS['pfb']['pending_marker'], 'config.xml holds no change');
	}

	// Re-Lock adds back only the host: a network that Unlock split into covering prefixes stays split.
	public function testReLockLeavesTheMarker(): void
	{
		$ip = '198.51.100.64';
		$rows = $this->unlockRow($ip, 'pfB_Deny_v4');

		$result = pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [], $rows);

		$this->assertStringContainsString('re-locked', $result['savemsg'], 'given: the re-lock is applied');
		$this->assertStringNotContainsString($ip, (string) @file_get_contents($GLOBALS['pfb']['ip_unlock']), 'given: Re-Lock drops the Unlock row');
		$this->assertFileExists($this->marker(), 'the next Update would leave the table split as Unlock left it');
	}

	public function testReLockThatFailedLeavesNothing(): void
	{
		$ip = '198.51.100.65';
		$rows = $this->unlockRow($ip, 'pfB_Deny_v4');
		file_put_contents($GLOBALS['pfb']['pfctl'], "#!/bin/sh\necho 'pfctl: forced failure' >&2\nexit 1\n");

		pfb_alerts_ip_action('lock', $ip, 'pfB_Deny_v4', '', [], $rows);

		$this->assertFileDoesNotExist($this->marker(), 'the table was not changed, and the Unlock row stays');
	}

	// Whitelist of an unlocked host drops its row while the Deny table is still changed.
	public function testWhitelistOfAnUnlockedHostLeavesTheMarker(): void
	{
		$ip = '198.51.100.66';
		$rows = $this->unlockRow($ip, 'pfB_Deny_v4');

		$result = pfb_alerts_ip_action('ip_white', $ip, 'pfB_Whitelist_v4', '',
			['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]], $rows);

		$this->assertStringContainsString('added', $result['savemsg'], 'given: the host is whitelisted');
		$this->assertFileExists($this->marker(), 'with the row gone, the next Update would not restore the Deny table');
	}

	public function testWhitelistOfAnUnlockedHostAlreadyPermittedLeavesTheMarker(): void
	{
		$ip = '198.51.100.67';
		$rows = $this->unlockRow($ip, 'pfB_Deny_v4');

		pfb_alerts_ip_action('ip_white', $ip, 'pfB_Whitelist_v4', '',
			['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => [$ip => "{$ip}\r\n"]]]], $rows);

		$this->assertStringNotContainsString($ip, (string) @file_get_contents($GLOBALS['pfb']['ip_unlock']), 'given: the row is dropped');
		$this->assertFileExists($this->marker(), 'with the row gone, the next Update would not restore the Deny table');
	}

	public function testWhitelistOfAHostThatWasNeverUnlockedLeavesNothing(): void
	{
		pfb_alerts_ip_action('ip_white', '198.51.100.68', 'pfB_Whitelist_v4', '',
			['ipwhitelist4' => ['pfB_Whitelist_v4' => ['base64_idx' => 0, 'data' => []]]], []);

		$this->assertFileDoesNotExist($this->marker(), 'the Permit table and its alias file agree, and no Deny table was changed');
	}

	// An Unlock in a second table writes no row: the store is keyed on the address alone.
	public function testUnlockOfAHostUnlockedInAnotherTableLeavesTheMarker(): void
	{
		$ip = '198.51.100.69';
		$rows = $this->unlockRow($ip, 'pfB_Other_v4');
		$this->blocked($ip);

		$result = pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], $rows);

		$this->assertStringContainsString('temporarily Unlocked', $result['savemsg'], 'given: the second table is changed');
		$this->assertFileExists($this->marker(), 'once the first table is re-locked, nothing asks an Update to restore the second');
	}

	public function testUnlockLeavesTheMarker(): void
	{
		$ip = '198.51.100.70';
		$this->blocked($ip);

		pfb_alerts_ip_action('unlock', $ip, 'pfB_Deny_v4', '', [], []);

		$this->assertFileExists($this->marker(), 'the Unlock row alone is lost by a later Re-Lock or Whitelist');
	}

	public function testUnlockOfAHostNotBlockedLeavesNothing(): void
	{
		pfb_alerts_ip_action('unlock', '198.51.100.71', 'pfB_Deny_v4', '', [], []);

		$this->assertFileDoesNotExist($this->marker(), 'the table was not changed');
	}
}
