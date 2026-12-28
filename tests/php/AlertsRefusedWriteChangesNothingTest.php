<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The Alerts page's DNSBL-domain actions and deletes, run through the whole page: what a refused or failed
 * configuration write leaves behind, and what a user with "User - Config: Deny Config Write" can still change.
 *
 * - A write that config.xml does not take (write_config() answers FALSE or -1) stores none of the action's change, so
 *   Unbound's whitelist data, the DNSBL manifest, the temporary unlock list and the resolver are left as they were, and
 *   the page says the change was not saved. An action that changes two lists stores both in one write.
 * - Reports settings that are not stored are reported the same way.
 * - A "Deny Config Write" user is told so before anything changes: no pf table, no unlock row, no Unbound data, no
 *   reload, and no write is tried. DNSBL Unlock and Lock write no config.xml, so nothing else would refuse them.
 *
 * Each case runs pfblockerng_alerts.php in its own PHP process (the page ends with exit) over a configuration the test
 * seeds, with the unlock list, Unbound's files, the log and a pfctl stand-in in a folder the test owns.
 */
final class AlertsRefusedWriteChangesNothingTest extends TestCase
{
	private const ROOT = __DIR__ . '/../..';
	private const PAGE = self::ROOT . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php';
	private const MANIFEST = '{"config":{}}';
	private const RO_USER = ['auditor', ['page-firewall-pfblockerng', 'user-config-readonly']];

	private string $own = '';

	protected function setUp(): void
	{
		$this->own = sys_get_temp_dir() . '/pfb_alerts_refused_' . getmypid() . '_' . bin2hex(random_bytes(6));
		mkdir("{$this->own}/unbound", 0777, TRUE);
	}

	protected function tearDown(): void
	{
		rmdir_recursive($this->own);
	}

	/** @return array<string, array{mixed}> */
	public static function failedWrites(): array
	{
		return ['write refused (FALSE)' => [FALSE], 'config.xml not written (-1)' => [-1]];
	}

	/**
	 * Given example.com in the DNSBL Whitelist, When Add to a DNSBL Group Custom List is not saved, Then one write was
	 * tried for both lists, the Whitelist data Unbound reads is not rewritten, the resolver is not reloaded and the page
	 * says nothing was saved.
	 */
	#[DataProvider('failedWrites')]
	public function testCustomListAddNotSavedChangesNothing(mixed $answer): void
	{
		$run = $this->runPage(['dnsbl_add' => 'true', 'domain' => 'example.com', 'dnsbl_customlist' => 'DNSBL_Test',
			'dnsbl_wildcard' => 'false', 'alert_view' => 'alert'], $this->seed(whitelist: "example.com\r\nwww.example.com\r\n"), $answer);

		$this->assertCount(1, $run['writes'], 'the Whitelist removal and the Custom List add are one change, stored in one write');
		$this->assertNotSaved($run);
	}

	/**
	 * Given example.com in a DNSBL Group Custom List and a temporary unlock, When Whitelist is not saved, Then the
	 * unlock row stays, Unbound's Whitelist data and the manifest are not rewritten, and no reload runs.
	 */
	#[DataProvider('failedWrites')]
	public function testWhitelistNotSavedChangesNothing(mixed $answer): void
	{
		$run = $this->runPage(['addwhitelistdom' => 'true', 'domain' => 'example.com', 'table' => 'DNSBL_Test',
			'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'false'], $this->seed(custom: "example.com\r\n", unlock: "example.com,DNSBL_Test\n"), $answer);

		$this->assertCount(1, $run['writes'], 'the Whitelist add and the Custom List removal are one change, stored in one write');
		$this->assertNotSaved($run);
		$this->assertSame("example.com,DNSBL_Test\n", $run['unlock'], 'the temporary unlock must stay: the Whitelist entry that replaces it was not stored');
	}

	/** Given a temporary unlock, When a TLD Exclusion add is not saved, Then the unlock row stays and the page says so. */
	#[DataProvider('failedWrites')]
	public function testTldExclusionNotSavedKeepsTheUnlock(mixed $answer): void
	{
		$run = $this->runPage(['addwhitelistdom' => 'true', 'domain' => 'example.com', 'table' => 'DNSBL_Test',
			'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'true'], $this->seed(unlock: "example.com,DNSBL_Test\n"), $answer);

		$this->assertCount(1, $run['writes']);
		$this->assertNotSaved($run);
		$this->assertSame("example.com,DNSBL_Test\n", $run['unlock']);
	}

	/** @return array<string, array{string, mixed}> */
	public static function domainDeletesNotSaved(): array
	{
		$cases = [];
		foreach (['delete_domain', 'delete_domainwildcard'] as $delete) {
			foreach (self::failedWrites() as $name => [$answer]) {
				$cases["{$delete}, {$name}"] = [$delete, $answer];
			}
		}
		return $cases;
	}

	/**
	 * Given example.com (and its wildcard) in the DNSBL Whitelist and a temporary unlock, When the Whitelist delete is not
	 * saved, Then the unlock row stays, the Whitelist data Unbound reads is not rewritten and no reload runs.
	 */
	#[DataProvider('domainDeletesNotSaved')]
	public function testWhitelistDeleteNotSavedChangesNothing(string $delete, mixed $answer): void
	{
		$run = $this->runPage(['entry_delete' => $delete, 'domain' => 'example.com'],
			$this->seed(whitelist: "example.com\r\nwww.example.com\r\n.example.com\r\n", unlock: "example.com,DNSBL_Test\n"), $answer);

		$this->assertCount(1, $run['writes']);
		$this->assertNotSaved($run);
		$this->assertSame("example.com,DNSBL_Test\n", $run['unlock'], 'the unlock row goes only with a stored delete');
	}

	/** When a TLD Exclusion delete is not saved, Then the page does not say it was deleted. */
	#[DataProvider('failedWrites')]
	public function testTldExclusionDeleteNotSavedSaysSo(mixed $answer): void
	{
		$run = $this->runPage(['entry_delete' => 'delete_exclusion', 'domain' => 'example.com'],
			$this->seed(exclusion: "example.com\r\n"), $answer);

		$this->assertCount(1, $run['writes']);
		$this->assertNotSaved($run);
	}

	/**
	 * Given a user with "Deny Config Write", When they Unlock a domain, or Lock one that has a temporary unlock, Then the
	 * unlock list and the manifest are unchanged, no reload runs and the page names the account's restriction.
	 *
	 * @return array<string, array{string, string}>
	 */
	public static function dnsblUnlockLock(): array
	{
		return ['unlock' => ['unlock', ''], 'lock' => ['lock', "example.com,DNSBL_Test\n"]];
	}

	#[DataProvider('dnsblUnlockLock')]
	public function testDenyConfigWriteUserDnsblUnlockOrLockChangesNothing(string $action, string $unlock): void
	{
		$run = $this->runPage(['dnsbl_remove' => $action, 'domain' => 'example.com', 'dnsbl_type' => 'DNSBL_Test'],
			$this->seed(unlock: $unlock), FALSE, self::RO_USER);

		$this->assertRefusedForTheAccount($run, 'example.com');
		$this->assertSame($unlock, $run['unlock']);
	}

	/**
	 * Given a user with "Deny Config Write", When they add to a Custom List, Whitelist (also a domain already listed,
	 * which needs no write), add a TLD Exclusion or delete a Whitelist entry, Then nothing changes and no write is tried.
	 *
	 * @return array<string, array{array<string, string>, array<string, string>}>
	 */
	public static function dnsblSettingActions(): array
	{
		$unlock = "example.com,DNSBL_Test\n";
		$listed = "example.com\r\nwww.example.com\r\n";
		return [
			'custom list add' => [['dnsbl_add' => 'true', 'domain' => 'example.com', 'dnsbl_customlist' => 'DNSBL_Test',
				'dnsbl_wildcard' => 'false', 'alert_view' => 'alert'], ['whitelist' => $listed, 'unlock' => $unlock]],
			'whitelist' => [['addwhitelistdom' => 'true', 'domain' => 'example.com', 'table' => 'DNSBL_Test',
				'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'false'], ['custom' => "example.com\r\n", 'unlock' => $unlock]],
			'whitelist, already listed' => [['addwhitelistdom' => 'true', 'domain' => 'example.com', 'table' => 'DNSBL_Test',
				'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'false'], ['whitelist' => $listed, 'unlock' => $unlock]],
			'tld exclusion' => [['addwhitelistdom' => 'true', 'domain' => 'example.com', 'table' => 'DNSBL_Test',
				'dnsbl_wildcard' => 'false', 'dnsbl_exclude' => 'true'], ['unlock' => $unlock]],
			'whitelist delete' => [['entry_delete' => 'delete_domain', 'domain' => 'example.com'],
				['whitelist' => $listed, 'unlock' => $unlock]],
		];
	}

	/**
	 * @param array<string, string> $post
	 * @param array<string, string> $lists
	 */
	#[DataProvider('dnsblSettingActions')]
	public function testDenyConfigWriteUserDnsblSettingActionChangesNothing(array $post, array $lists): void
	{
		$run = $this->runPage($post, $this->seed(...$lists), FALSE, self::RO_USER);

		$this->assertRefusedForTheAccount($run, 'example.com');
		$this->assertSame($lists['unlock'], $run['unlock']);
	}

	/**
	 * Given a user with "Deny Config Write", When they delete an IPv4 Suppression entry or a Permit entry, Then pf is
	 * never asked to change the table, not even for an undo after pfSense refuses the save.
	 *
	 * @return array<string, array{array<string, string>}>
	 */
	public static function ipDeletes(): array
	{
		return [
			'suppression delete' => [['entry_delete' => 'delete_ip', 'domain' => '198.51.100.9', 'table' => 'pfB_Deny_v4']],
			'permit delete' => [['entry_delete' => 'delete_ipwhitelist', 'domain' => '198.51.100.9', 'table' => 'pfB_Permit_v4']],
		];
	}

	/** @param array<string, string> $post */
	#[DataProvider('ipDeletes')]
	public function testDenyConfigWriteUserIpDeleteChangesNoTable(array $post): void
	{
		$run = $this->runPage($post, $this->seed(suppression: "198.51.100.9/32\r\n", permit: "198.51.100.9\r\n"), FALSE, self::RO_USER);

		$this->assertStringContainsString('Deny Config Write', (string) $run['savemsg']);
		$this->assertSame('', $run['pfctl'], 'a Deny Config Write user must not change a live table');
		$this->assertSame([], $run['writes']);
	}

	/**
	 * The change still works when config.xml takes it: Add to a Custom List of a whitelisted domain stores both lists in
	 * one write that names both, then refreshes Unbound's Whitelist data and reloads the resolver.
	 */
	public function testCustomListAddSavedStoresBothListsInOneWriteThenReloads(): void
	{
		$run = $this->runPage(['dnsbl_add' => 'true', 'domain' => 'example.com', 'dnsbl_customlist' => 'DNSBL_Test',
			'dnsbl_wildcard' => 'false', 'alert_view' => 'alert'], $this->seed(whitelist: "example.com\r\nwww.example.com\r\n"), TRUE);

		$this->assertSame(['pfBlockerNG: Removed [ example.com ] from DNSBL Whitelist (added to Custom List); '
			. 'Added [ example.com ] to DNSBL Group [ DNSBL_Test ] customlist'], $run['writes']);
		$this->assertStringContainsString('Added domain [ example.com ]', (string) $run['savemsg']);
		$this->assertTrue($run['whitelist_data'], 'the Whitelist data Unbound reads is rewritten once the change is stored');
		$this->assertTrue($run['reloaded']);
	}

	/** A saved Whitelist delete still drops the temporary unlock and reloads the resolver. */
	public function testWhitelistDeleteSavedDropsTheUnlockAndReloads(): void
	{
		$run = $this->runPage(['entry_delete' => 'delete_domain', 'domain' => 'example.com'],
			$this->seed(whitelist: "example.com\r\nwww.example.com\r\n", unlock: "example.com,DNSBL_Test\nother.example,DNSBL_Test\n"), TRUE);

		$this->assertSame(['pfBlockerNG: Deleted [ example.com ] from DNSBL Whitelist customlist'], $run['writes']);
		$this->assertSame("other.example,DNSBL_Test\n", $run['unlock']);
		$this->assertTrue($run['whitelist_data']);
		$this->assertTrue($run['reloaded']);
	}

	/** When the Reports settings are not saved, Then the page says so. */
	#[DataProvider('failedWrites')]
	public function testReportsSettingsNotSavedSaysSo(mixed $answer): void
	{
		$run = $this->runPage(['save' => 'Save unified', 'pfbmaxtable' => '5000'], $this->seed(), $answer);

		$this->assertSame(['pfBlockerNG: Update ALERT tab settings.'], $run['writes']);
		$this->assertStringContainsString('could not be saved', (string) $run['savemsg'], 'the page must say the settings were not saved');
	}

	/** Saved Reports settings give no message, as before. */
	public function testReportsSettingsSavedGivesNoMessage(): void
	{
		$run = $this->runPage(['save' => 'Save unified', 'pfbmaxtable' => '5000'], $this->seed(), TRUE);

		$this->assertSame(['pfBlockerNG: Update ALERT tab settings.'], $run['writes']);
		$this->assertNull($run['savemsg']);
	}

	/** A user with config write access still Unlocks a domain: the unlock list and the manifest take it and Unbound reloads. */
	public function testUserWithConfigWriteAccessStillUnlocksADomain(): void
	{
		$run = $this->runPage(['dnsbl_remove' => 'unlock', 'domain' => 'example.com', 'dnsbl_type' => 'DNSBL_Test'],
			$this->seed(), TRUE, ['operator', ['page-firewall-pfblockerng']]);

		$this->assertSame("example.com,DNSBL_Test\n", $run['unlock']);
		$this->assertStringContainsString('example.com', $run['manifest']);
		$this->assertTrue($run['reloaded']);
	}

	/** @param array<string, mixed> $run */
	private function assertNotSaved(array $run): void
	{
		$this->assertStringContainsString('could not be saved', (string) $run['savemsg'], 'the page must say the change was not saved');
		$this->assertFalse($run['whitelist_data'], 'the Whitelist data Unbound reads must not be rewritten for a change that was not stored');
		$this->assertSame(self::MANIFEST, $run['manifest'], 'the DNSBL manifest must not change for a change that was not stored');
		$this->assertFalse($run['reloaded'], 'the resolver must not be reloaded for a change that was not stored');
	}

	/** @param array<string, mixed> $run */
	private function assertRefusedForTheAccount(array $run, string $domain): void
	{
		$this->assertStringContainsString('Deny Config Write', (string) $run['savemsg']);
		$this->assertStringContainsString($domain, (string) $run['savemsg']);
		$this->assertSame([], $run['writes'], 'nothing is written for a Deny Config Write user');
		$this->assertFalse($run['whitelist_data']);
		$this->assertSame(self::MANIFEST, $run['manifest']);
		$this->assertFalse($run['reloaded']);
		$this->assertSame('', $run['pfctl']);
	}

	/**
	 * The stored lists a case starts from: the DNSBL Whitelist, TLD Exclusion and IPv4 Suppression lists, the Custom List
	 * of DNSBL Group "Test", the Custom List of Permit group "Permit", and the temporary DNSBL unlock list.
	 *
	 * @return array<string, string>
	 */
	private function seed(string $whitelist = '', string $exclusion = '', string $custom = '', string $suppression = '',
		string $permit = '', string $unlock = ''): array
	{
		return compact('whitelist', 'exclusion', 'custom', 'suppression', 'permit', 'unlock');
	}

	/**
	 * Run the page once for $post.
	 *
	 * @param array<string, string> $post
	 * @param array<string, string> $seed
	 * @param array{string, list<string>}|null $user the logged-in user and the privileges it holds; NULL = admin
	 * @return array{writes: list<string>, savemsg: ?string, unlock: string, whitelist_data: bool, manifest: string,
	 *     reloaded: bool, pfctl: string}
	 */
	private function runPage(array $post, array $seed, mixed $writeAnswer, ?array $user = NULL): array
	{
		$own = $this->own;
		file_put_contents("{$own}/unbound/pfb_py_sources.json", self::MANIFEST);
		if ($seed['unlock'] !== '') {
			file_put_contents("{$own}/dnsbl_unlock", $seed['unlock']);
		}
		file_put_contents("{$own}/pfctl", "#!/bin/sh\nprintf '%s\\n' \"\$*\" >> " . escapeshellarg("{$own}/pfctl.log") . "\necho '1/1 addresses added.'\n");
		file_put_contents("{$own}/drill", "#!/bin/sh\nexit 0\n");	// the Whitelist's CNAME lookup finds no CNAME
		chmod("{$own}/pfctl", 0755);
		chmod("{$own}/drill", 0755);

		$page = (string) preg_replace('/^\s*require_once\(.*\);\s*$/m', '', (string) file_get_contents(self::PAGE));
		file_put_contents("{$own}/page.php", $page);

		$vars = var_export(['root' => self::ROOT, 'own' => $own, 'post' => $post, 'seed' => $seed, 'answer' => $writeAnswer,
			'user' => $user], TRUE);
		$script = <<<'PHP'
$t = VARS;
$argv = [];
require $t['root'] . '/tests/php/bootstrap.php';
$own = $t['own'];
foreach (['dnsbl_unlock' => "{$own}/dnsbl_unlock", 'log' => "{$own}/pfblockerng.log", 'dnsbldir' => "{$own}/unbound",
	'unbound_py_wh' => "{$own}/unbound/pfb_py_whitelist.txt", 'unbound_py_sources' => "{$own}/unbound/pfb_py_sources.json",
	'dnsdir' => "{$own}/unbound", 'pending_marker' => "{$own}/pending", 'pfctl' => "{$own}/pfctl", 'drill' => "{$own}/drill",
	'dnsbl_psl' => $t['root'] . '/src/usr/local/pkg/pfblockerng/dnsbl_psl'] as $key => $path) {
	$GLOBALS['pfb'][$key] = $path;
}
@mkdir($GLOBALS['pfb']['dbdir'], 0777, TRUE);
$s = $t['seed'];
$GLOBALS['config']['aliases']['alias'] = [['name' => 'pfB_Deny_v4', 'type' => 'urltable'], ['name' => 'pfB_Permit_v4', 'type' => 'urltable']];
config_set_path('installedpackages/pfblockerngdnsbl/config/0', ['aliasname' => 'Test', 'action' => 'unbound',
	'custom' => pfb_text_area_encode($s['custom'])]);
config_set_path('installedpackages/pfblockernglistsv4/config/0', ['aliasname' => 'Permit', 'action' => 'Permit_Outbound',
	'custom' => pfb_text_area_encode($s['permit'])]);
PfbConfig::write('dnsbl/whitelist', pfb_text_area_encode($s['whitelist']));
PfbConfig::write('dnsbl/tld_wildcard_exclusion', pfb_text_area_encode($s['exclusion']));
PfbConfig::write('ip/v4suppression', pfb_text_area_encode($s['suppression']));
if ($t['user'] !== NULL) {
	$GLOBALS['config']['system']['user'] = [['name' => $t['user'][0], 'priv' => $t['user'][1]]];
	$_SESSION['Username'] = $t['user'][0];
}
$GLOBALS['pfb_test_write_config_result'] = $t['answer'];
$_POST = $t['post'];
set_error_handler(static function (int $level, string $message): bool {
	return TRUE;
});
register_shutdown_function(static function () use ($own): void {
	file_put_contents("{$own}/state.json", json_encode([
		'writes' => $GLOBALS['pfb_test_write_config_calls'] ?? [],
		'savemsg' => $GLOBALS['savemsg'] ?? NULL,
	]));
});
require "{$own}/page.php";
PHP;
		$script = str_replace('VARS', $vars, $script);
		$process = proc_open([PHP_BINARY, '-r', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
		$this->assertIsResource($process);
		$stdout = (string) stream_get_contents($pipes[1]);
		$stderr = (string) stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);
		proc_close($process);

		$this->assertFileExists("{$own}/state.json", "the page did not run to its end:\n{$stdout}\n{$stderr}");
		$state = json_decode((string) file_get_contents("{$own}/state.json"), TRUE, 512, JSON_THROW_ON_ERROR);
		return [
			'writes' => $state['writes'],
			'savemsg' => $state['savemsg'],
			'unlock' => (string) @file_get_contents("{$own}/dnsbl_unlock"),
			'whitelist_data' => file_exists("{$own}/unbound/pfb_py_whitelist.txt"),
			'manifest' => (string) file_get_contents("{$own}/unbound/pfb_py_sources.json"),
			'reloaded' => str_contains((string) @file_get_contents("{$own}/pfblockerng.log"), 'Unbound'),
			'pfctl' => (string) @file_get_contents("{$own}/pfctl.log"),
		];
	}
}
