<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Suppress on Reports > Alerts takes the host out of a Deny table, and also out of that alias's member lists and its alias
 * file, so the three agree. A filter reload or a reboot loads the table from the alias file, and an Update or a Save on the
 * IP page builds the alias file again from the member lists: a host left in either is blocked again.
 *
 * The alias file and each member list lose only the clicked host, the pieces pfb_live_punch_plan() gives the table. Any
 * other Suppression entry waits for the next Update. A Deny list with Advanced Invert is carved in the folder
 * pfb_determine_list_detail() returns. The alias waits (pfb_ip_unapplied()) until those lists and the alias file agree,
 * so a page that stops part way leaves it to that Update.
 *
 * Doubles: pfctl prints a table's entries from {tmp}/table_<name> and logs every call. The script double strips every
 * host line named in the Suppression file; the click must not use that, or another Suppression entry would leave too.
 *
 * {dbdir}/pfb_supp_maybe is written before a list changes, and only when a member list or the alias file still holds the
 * host. It holds that host's entry, not the rest of the Suppression list. A click that saves nothing, or changes no file,
 * leaves that set as it was.
 */
#[CoversFunction('pfb_alerts_ip_action')]
final class AlertsSuppressAliasFilesTest extends TestCase
{
	private const KEYS = ['pfctl', 'script', 'aliasdir', 'dbdir', 'denydir', 'nativedir', 'permitdir', 'matchdir', 'reuse', 'ip_unlock', 'supptxt',
		'supptxt_v6', 'ipconfig', 'logdir', 'log', 'errlog', 'pending_marker', 'supp', 'dup', 'supp_update'];

	private string $tmp = '';
	private array $savedPfb = [];
	private mixed $savedConfig = NULL;
	private mixed $savedSession = NULL;

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_alerts_supp_files_' . getmypid() . '_' . bin2hex(random_bytes(6));
		foreach (['alias', 'deny', 'native', 'permit', 'match', 'db', 'log'] as $sub) {
			mkdir("{$this->tmp}/{$sub}", 0755, TRUE);
		}
		foreach (self::KEYS as $key) {
			$this->savedPfb[$key] = [array_key_exists($key, $GLOBALS['pfb'] ?? []), $GLOBALS['pfb'][$key] ?? NULL];
		}
		$this->savedConfig  = [array_key_exists('config', $GLOBALS), $GLOBALS['config'] ?? NULL];
		$this->savedSession = [isset($_SESSION), $_SESSION ?? NULL];

		$log = escapeshellarg("{$this->tmp}/calls.log");
		$pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($pfctl, "#!/bin/sh\necho \"pfctl \$*\" >> {$log}\n"
			. "case \"\$4\" in show) cat " . escapeshellarg($this->tmp) . "/table_\"\$2\" 2>/dev/null ;;\n"
			. "add) echo '1/1 addresses added.' ;; delete) echo '1/1 addresses deleted.' ;; esac\nexit 0\n");
		chmod($pfctl, 0755);
		// suppress <header> <folder> on|off: drop each suppressed /32 from the member list, as iprange --except does for a host.
		$script = "{$this->tmp}/script.sh";
		file_put_contents($script, "#!/bin/sh\necho \"script \$*\" >> {$log}\n"
			. "[ \"\$1\" = suppress ] && [ \"\$2\" != suppressheader ] || exit 0\n"
			. "f=\"\$3/\$2.txt\"; sed 's#/32\$##' " . escapeshellarg("{$this->tmp}/pfbsuppression.txt")
			. " | grep -v -x -F -f - \"\$f\" > \"\$f.tmp\"; mv \"\$f.tmp\" \"\$f\"\nexit 0\n");
		chmod($script, 0755);

		$pfb = &$GLOBALS['pfb'];
		$pfb['pfctl']          = $pfctl;
		$pfb['script']         = $script;
		$pfb['aliasdir']       = "{$this->tmp}/alias";
		$pfb['dbdir']          = "{$this->tmp}/db";
		$pfb['denydir']        = "{$this->tmp}/deny";
		$pfb['nativedir']      = "{$this->tmp}/native";
		$pfb['permitdir']      = "{$this->tmp}/permit";
		$pfb['reuse']          = '';
		$pfb['matchdir']       = "{$this->tmp}/match";
		$pfb['ip_unlock']      = "{$this->tmp}/ip_unlock";
		$pfb['supptxt']        = "{$this->tmp}/pfbsuppression.txt";
		$pfb['supptxt_v6']     = "{$this->tmp}/pfbsuppression_v6.txt";
		$pfb['ipconfig']       = ['v4suppression' => '', 'v6suppression' => ''];
		$pfb['logdir']         = "{$this->tmp}/log";
		$pfb['log']            = "{$this->tmp}/log/pfblockerng.log";
		$pfb['errlog']         = "{$this->tmp}/log/error.log";
		$pfb['pending_marker'] = "{$this->tmp}/pfb_pending_changes";
		$pfb['supp']           = PfbToggle::On;
		$pfb['dup']            = PfbToggle::Off;
		$pfb['supp_update']    = FALSE;
		unset($pfb);

		$GLOBALS['pfb_test_write_config_calls'] = [];
		$GLOBALS['config'] = [
			'aliases' => ['alias' => array_map(static fn (string $name): array => ['name' => $name, 'type' => 'urltable'],
				['pfB_Deny_v4', 'pfB_Deny_v6', 'pfB_Other_v4', 'pfB_Match_v4'])],
			'installedpackages' => [
				'pfblockernglistsv4' => ['config' => [
					$this->group('Deny', 'Deny_Inbound', ['FeedA', 'FeedB']),
					$this->group('Other', 'Deny_Both', ['FeedC']),
					$this->group('Match', 'Match_Inbound', ['FeedM']),
				]],
				'pfblockernglistsv6' => ['config' => [$this->group('Deny', 'Deny_Inbound', ['FeedA'])]],
			],
		];
		$_SESSION = [];
	}

	protected function tearDown(): void
	{
		unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['pfb_test_write_config_result']);
		if (isset($GLOBALS['pfb_feed_pass_lock']) && is_resource($GLOBALS['pfb_feed_pass_lock'])) {
			pfb_feed_pass_release();
		}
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

	/** @param list<string> $headers */
	private function group(string $name, string $action, array $headers, array $extra = []): array
	{
		return ['aliasname' => $name, 'action' => $action, 'custom' => '',
			'autoproto_in' => '', 'autoproto_out' => '', 'agateway_in' => '', 'agateway_out' => '',
			'row' => array_map(static fn (string $header): array =>
			['header' => $header, 'state' => 'Enabled', 'url' => "https://lists.example/{$header}"], $headers)] + $extra;
	}

	/**
	 * One Deny alias as the last Update left it: its member lists, the alias file built from them, and the table loaded from it.
	 *
	 * @param array<string,list<string>> $members header => lines
	 */
	private function alias(string $table, array $members, string $folder = 'deny'): void
	{
		$vtype = substr($table, -3);
		$all = [];
		foreach ($members as $header => $lines) {
			file_put_contents("{$this->tmp}/{$folder}/{$header}{$vtype}.txt", implode("\n", $lines) . "\n");
			$all = array_merge($all, $lines);
		}
		$this->assertTrue(pfb_write_canonical_alias("{$this->tmp}/alias/{$table}.txt", pfb_canonical_alias_set(implode("\n", $all))));
		file_put_contents("{$this->tmp}/table_{$table}", implode("\n", $all) . "\n");
	}

	/** @return list<string> */
	private function lines(string $path): array
	{
		$lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		sort($lines);
		return $lines;
	}

	/** @return list<string> */
	private function aliasFile(string $table): array
	{
		return $this->lines("{$this->tmp}/alias/{$table}.txt");
	}

	/** @return list<string> */
	private function set(string ...$entries): array
	{
		$set = pfb_canonical_alias_set(implode("\n", $entries));
		sort($set);
		return $set;
	}

	/** @param list<string> $existing Suppression entries already saved before this click */
	private function suppress(string $ip, string $table = 'pfB_Deny_v4', array $rows = [], array $existing = []): array
	{
		$v6 = str_contains($ip, ':');
		$supp = $v6 ? 'ipsuppression_v6' : 'ipsuppression';
		$mask = $v6 ? '/128' : '/32';
		$data = [];
		foreach ($existing as $entry) {
			$line = str_contains($entry, '/') ? $entry : $entry . $mask;
			$data[$line] = "{$line}\r\n";
		}
		return pfb_alerts_ip_action('addsuppress', $ip, $table, '', [$supp => ['data' => $data]], $rows);
	}

	/** @param list<string> $entries */
	private function covers(string $ip, array $entries): bool
	{
		return pfb_ip_suppressed($ip, $entries);
	}

	public function testSuppressOfAHostTakesItOutOfTheAliasFileAndItsMemberList(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11'], 'FeedB' => ['203.0.113.7']]);

		$result = $this->suppress('198.51.100.10');

		$this->assertStringContainsString('Removed 1 entry', $result['savemsg'], 'given: the table is changed');
		$this->assertSame($this->set('198.51.100.11', '203.0.113.7'), $this->aliasFile('pfB_Deny_v4'),
			'a filter reload or a reboot would load the host into the table again');
		$this->assertSame(['198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'the next Update or a Save on the IP page would build the alias file with the host again');
		$this->assertSame(['203.0.113.7'], $this->lines("{$this->tmp}/deny/FeedB_v4.txt"), 'the other member list is unchanged');
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the table, its lists and its alias file agree: no Update has to replace it');
	}

	// The alias file gets the same pieces as the table: an Update compares them by set, and a set that differs is replaced.
	public function testSuppressOfAHostInsideANetworkGivesTheAliasFileTheTablesPieces(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.0/24'], 'FeedB' => ['203.0.113.7']]);
		$plan = pfb_live_punch_plan('198.51.100.10', ['198.51.100.0/24', '203.0.113.7']);

		$this->suppress('198.51.100.10');

		$this->assertSame($this->set('203.0.113.7', ...$plan['add']), $this->aliasFile('pfB_Deny_v4'),
			'the alias file must hold the pieces the table holds, and nothing else of the network may go');
		$this->assertNotContains('198.51.100.0/24', $this->aliasFile('pfB_Deny_v4'), 'the network still holds the host');
	}

	public function testSuppressOfAnIpv6HostInsideANetworkTakesItOutOfTheAliasFileAndTheMemberList(): void
	{
		$this->alias('pfB_Deny_v6', ['FeedA' => ['2001:db8:1::/64', '2001:db8:2::5']]);
		$plan = pfb_live_punch_plan('2001:db8:1::10', ['2001:db8:1::/64', '2001:db8:2::5']);

		$this->suppress('2001:db8:1::10', 'pfB_Deny_v6');

		$this->assertSame($this->set('2001:db8:2::5', ...$plan['add']), $this->aliasFile('pfB_Deny_v6'),
			'the alias file must hold the pieces the table holds');
		foreach ($this->lines("{$this->tmp}/deny/FeedA_v6.txt") as $line) {
			$this->assertFalse(ip_in_subnet('2001:db8:1::10', str_contains($line, '/') ? $line : "{$line}/128"),
				"the member list still covers the host: {$line}");
		}
	}

	// The Alerts click handles the table it was made on; a host in a second Deny table waits for the next Update there.
	public function testSuppressLeavesAnotherDenyTableThatHoldsTheHostAsItIs(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10']]);
		$this->alias('pfB_Other_v4', ['FeedC' => ['198.51.100.10', '192.0.2.1']]);

		$this->suppress('198.51.100.10');

		$this->assertSame($this->set('198.51.100.10', '192.0.2.1'), $this->aliasFile('pfB_Other_v4'), 'only the clicked table is changed');
		$this->assertSame(['192.0.2.1', '198.51.100.10'], $this->lines("{$this->tmp}/deny/FeedC_v4.txt"));
	}

	// Suppression applies to Deny lists only: a Match table's alias file and lists stay as the Update builds them.
	public function testSuppressOnAMatchTableLeavesItsAliasFileAndListsAsTheyAre(): void
	{
		$this->alias('pfB_Match_v4', ['FeedM' => ['198.51.100.10', '192.0.2.1']], 'match');

		$this->suppress('198.51.100.10', 'pfB_Match_v4');

		$this->assertSame($this->set('198.51.100.10', '192.0.2.1'), $this->aliasFile('pfB_Match_v4'));
		$this->assertSame(['192.0.2.1', '198.51.100.10'], $this->lines("{$this->tmp}/match/FeedM_v4.txt"));
	}

	// While an Update holds the lock, the entry is saved and marked pending, and no file is touched under it.
	public function testSuppressWhileAnUpdateRunsSavesTheEntryAndLeavesTheFiles(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$before = file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt");
		$holder = $this->holdFeedPassLock();

		$result = $this->suppress('198.51.100.10');

		$this->assertNotEmpty($GLOBALS['pfb_test_write_config_calls'], 'the entry is saved');
		$this->assertStringContainsString('in progress', $result['savemsg']);
		$this->assertSame($before, file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt"), 'the running Update owns the alias file');
		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"));
		proc_terminate($holder);
		proc_close($holder);
	}

	public function testSuppressWhoseWriteDidNotTakeLeavesTheFilesAndNoMark(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$GLOBALS['pfb_test_write_config_result'] = FALSE;

		$this->suppress('198.51.100.10');

		$this->assertSame($this->set('198.51.100.10', '198.51.100.11'), $this->aliasFile('pfB_Deny_v4'));
		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"));
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied(), 'nothing was changed, so no Update has to replace the table');
	}

	// An alias file that cannot be written keeps the live change, and the next Update replaces the table from what it builds.
	public function testSuppressWhoseAliasFileCannotBeWrittenLeavesTheAliasForTheNextUpdate(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		chmod("{$this->tmp}/alias", 0555);

		$result = $this->suppress('198.51.100.10');
		chmod("{$this->tmp}/alias", 0755);

		$this->assertStringContainsString('Removed 1 entry', $result['savemsg'], 'the table is still changed');
		$this->assertStringContainsString('filter reload', $result['savemsg'], 'the page says the host can come back before an Update');
		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the next Update must replace the table from the alias file it builds');
	}

	// A member list that still covers the host after the carve leaves the alias for the next Update.
	public function testSuppressWhoseMemberListKeepsTheHostLeavesTheAliasForTheNextUpdate(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		chmod("{$this->tmp}/deny", 0555);

		$this->suppress('198.51.100.10');
		chmod("{$this->tmp}/deny", 0755);

		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'the member list still holds the host');
		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(), 'an Update with De-Duplication on would build the alias file with the host');
	}

	// Another Suppression entry is the next Update's work: this click takes out only the host that was clicked.
	public function testSuppressCarvesOnlyTheClickedHostWhenAnotherSuppressionEntryIsSaved(): void
	{
		$host = '198.51.100.10';
		$other = '203.0.113.5';
		$neighbor = '203.0.113.7';
		$before = ['198.51.100.0/24', $other, $neighbor];
		$this->alias('pfB_Deny_v4', ['FeedA' => $before, 'FeedB' => ['192.0.2.8']]);
		$plan = pfb_live_punch_plan($host, $before);
		$master = "{$this->tmp}/db/masterfile";
		file_put_contents($master, "FeedA_v4 198.51.100.0/24\nFeedB_v4 192.0.2.8\n");
		$master_before = file_get_contents($master);

		$this->suppress($host, 'pfB_Deny_v4', [], [$other]);

		$member = $this->set($other, $neighbor, ...$plan['add']);
		$this->assertSame($member, $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'the other Suppression entry stays in the member list');
		$this->assertSame(['192.0.2.8'], $this->lines("{$this->tmp}/deny/FeedB_v4.txt"));
		$this->assertSame($this->set('192.0.2.8', ...$member), $this->aliasFile('pfB_Deny_v4'),
			'the alias file loses only the clicked host');
		$this->assertFalse($this->covers($host, $this->aliasFile('pfB_Deny_v4')));
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the clicked host is gone from the lists and the alias file');
		$this->assertSame($master_before, file_get_contents($master), 'De-Duplication is off, so the masterfile stays as it was');
		$maybe = (string) file_get_contents("{$this->tmp}/db/pfb_supp_maybe");
		$this->assertStringContainsString("v4 {$host}/32\n", $maybe, "the maybe-set holds the clicked host\n{$maybe}");
		$this->assertStringNotContainsString($other, $maybe, "the maybe-set does not hold the other Suppression entry\n{$maybe}");
	}

	public function testSuppressWithDeDuplicationOnRewritesOnlyThatHeadersMasterfileRows(): void
	{
		$host = '198.51.100.10';
		$other = '203.0.113.5';
		$neighbor = '203.0.113.7';
		$before = ['198.51.100.0/24', $other, $neighbor];
		$this->alias('pfB_Deny_v4', ['FeedA' => $before, 'FeedB' => ['192.0.2.8']]);
		$GLOBALS['pfb']['dup'] = PfbToggle::On;
		$plan = pfb_live_punch_plan($host, $before);
		file_put_contents("{$this->tmp}/db/masterfile", "FeedA_v4 198.51.100.0/24\nFeedA_v4 {$other}\nFeedB_v4 192.0.2.8\n");
		file_put_contents("{$this->tmp}/db/mastercat", "198.51.100.0/24\n{$other}\n192.0.2.8\n");

		$this->suppress($host, 'pfB_Deny_v4', [], [$other]);

		$member = $this->lines("{$this->tmp}/deny/FeedA_v4.txt");
		$this->assertSame($this->set($other, $neighbor, ...$plan['add']), $member,
			'De-Duplication still carves only the clicked host out of the member list');
		$this->assertFalse($this->covers($host, $member));
		$feed_a = [];
		$feed_b = [];
		foreach (file("{$this->tmp}/db/masterfile", FILE_IGNORE_NEW_LINES) ?: [] as $row) {
			if (str_starts_with($row, 'FeedA_v4 ')) {
				$feed_a[] = explode(' ', $row, 3)[1];
			} elseif (str_starts_with($row, 'FeedB_v4 ')) {
				$feed_b[] = $row;
			}
		}
		sort($feed_a);
		$this->assertSame($member, $feed_a, 'this header\'s masterfile rows match the carved member list');
		$this->assertSame(['FeedB_v4 192.0.2.8'], $feed_b, 'another header\'s masterfile rows stay');
		$cat = file("{$this->tmp}/db/mastercat", FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
		sort($cat);
		$this->assertSame($this->set('192.0.2.8', ...$member), $cat, 'mastercat is the second field of the masterfile');
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied());
	}

	public function testSuppressWithDeDuplicationOnDoesNotAddAHeaderTheMasterfileLacks(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.0/24', '203.0.113.7']]);
		$GLOBALS['pfb']['dup'] = PfbToggle::On;
		$master = "Other_v4 192.0.2.9\n";
		file_put_contents("{$this->tmp}/db/masterfile", $master);

		$this->suppress('198.51.100.10');

		$this->assertFalse($this->covers('198.51.100.10', $this->lines("{$this->tmp}/deny/FeedA_v4.txt")));
		$this->assertContains('203.0.113.7', $this->lines("{$this->tmp}/deny/FeedA_v4.txt"));
		$this->assertSame($master, file_get_contents("{$this->tmp}/db/masterfile"),
			'a header the masterfile does not list is not added');
	}

	public function testSuppressOfAnIpv6HostLeavesAnotherSuppressionEntryInTheMemberList(): void
	{
		$host = '2001:db8:1::10';
		$other = '2001:db8:ff::5';
		$network = '2001:db8:1::/64';
		$this->alias('pfB_Deny_v6', ['FeedA' => [$network, $other]]);
		$plan = pfb_live_punch_plan($host, [$network, $other]);

		$this->suppress($host, 'pfB_Deny_v6', [], [$other]);

		$this->assertSame($this->set($other, ...$plan['add']), $this->aliasFile('pfB_Deny_v6'));
		$member = $this->lines("{$this->tmp}/deny/FeedA_v6.txt");
		$this->assertContains($other, $member, 'the other IPv6 Suppression entry stays until the next Update');
		foreach ($member as $line) {
			$this->assertFalse(ip_in_subnet($host, str_contains($line, '/') ? $line : "{$line}/128"),
				"the member list still covers the clicked host: {$line}");
		}
		$this->assertNotContains('pfB_Deny_v6', pfb_ip_unapplied());
		$maybe = (string) file_get_contents("{$this->tmp}/db/pfb_supp_maybe");
		$this->assertStringContainsString("v6 {$host}/128\n", $maybe, "the maybe-set holds the clicked host\n{$maybe}");
		$this->assertStringNotContainsString($other, $maybe, "the maybe-set does not hold the other Suppression entry\n{$maybe}");
	}

	public function testSuppressOfAnInvertedDenyListCarvesTheNativeFolder(): void
	{
		$host = '198.51.100.10';
		$neighbor = '203.0.113.7';
		$before = ['198.51.100.0/24', $neighbor];
		$this->alias('pfB_Deny_v4', ['FeedA' => $before], 'native');
		file_put_contents("{$this->tmp}/deny/FeedA_v4.txt", "198.51.100.10\n192.0.2.1\n");
		$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][0]['autoaddrnot_in'] = 'on';
		$plan = pfb_live_punch_plan($host, $before);

		$this->suppress($host);

		$detail = pfb_determine_list_detail('Deny_Inbound', '', 'pfblockernglistsv4', '0');
		$this->assertSame("{$this->tmp}/native", $detail['folder'], 'given: Advanced Invert keeps the list in the native folder');
		$this->assertFalse($detail['adv']);
		$native = $this->lines("{$this->tmp}/native/FeedA_v4.txt");
		$this->assertSame($this->set($neighbor, ...$plan['add']), $native, 'the native member list loses only the clicked host');
		$this->assertFalse($this->covers($host, $native));
		$this->assertSame(['192.0.2.1', '198.51.100.10'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'the deny folder is not this list\'s folder');
		$this->assertSame($this->set($neighbor, ...$plan['add']), $this->aliasFile('pfB_Deny_v4'));
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied());
		// A quiet De-Duplication Update reads this folder and does not run Suppression, because adv is off.
		$published = pfb_canonical_alias_set((string) file_get_contents("{$this->tmp}/native/FeedA_v4.txt"));
		$this->assertFalse($this->covers($host, $published), 'that Update would publish the host again');
		$this->assertContains($neighbor, $published);
	}

	public function testSuppressOfAnInvertedListWithNoMemberFileKeepsTheMark(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][0]['autoaddrnot_in'] = 'on';

		$this->suppress('198.51.100.10');

		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'the deny folder is not carved when the list lives in the native folder');
		$this->assertFileDoesNotExist("{$this->tmp}/native/FeedA_v4.txt");
		$this->assertFalse($this->covers('198.51.100.10', $this->aliasFile('pfB_Deny_v4')), 'the alias file still loses the host');
		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(),
			'no member file in the native folder: the lists do not agree, so the next Update must replace the table');
	}

	public function testSuppressOfAHostDropsASpacedAliasLineAndClearsTheMarkOnlyWhenTheFileDoesNotCoverIt(): void
	{
		$host = '198.51.100.10';
		$neighbor = '203.0.113.7';
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.0/24', $neighbor]]);
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", "  198.51.100.0/24 \n  {$neighbor} \n");
		$plan = pfb_live_punch_plan($host, ['198.51.100.0/24', $neighbor]);

		$this->suppress($host);

		$alias = $this->aliasFile('pfB_Deny_v4');
		$this->assertSame($this->set($neighbor, ...$plan['add']), $alias, 'blanks around an alias line still match the entry');
		$this->assertFalse($this->covers($host, $alias), 'the written alias file must not still cover the host');
		$this->assertNotContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the mark goes only once the written file no longer covers the host');
	}

	public function testAnAliasAnEarlierUpdateLeftWaitingStaysWaiting(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		pfb_ip_unapplied_mark('pfB_Deny_v4');

		$this->suppress('198.51.100.10');

		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the earlier Update did not load the table: the next one must');
	}

	/** @return array<string,array{list<array{string,string}>}> action, host; A is suppressed, B is unlocked or whitelisted */
	public static function sequences(): array
	{
		$a = ['addsuppress', 'A'];
		return [
			'1 Unlock B; Suppress A'             => [[['unlock', 'B'], $a]],
			'2 Unlock A; Unlock B; Suppress A'   => [[['unlock', 'A'], ['unlock', 'B'], $a]],
			'3 Suppress A; Unlock B'             => [[$a, ['unlock', 'B']]],
			'4 Unlock B; Whitelist B; Suppress A' => [[['unlock', 'B'], ['ip_white', 'B'], $a]],
			'5 Unlock B; Suppress A; Whitelist B' => [[['unlock', 'B'], $a, ['ip_white', 'B']]],
			'6 Unlock B; Suppress A; Re-Lock B'  => [[['unlock', 'B'], $a, ['lock', 'B']]],
			'7 Suppress A; Whitelist B'          => [[$a, ['ip_white', 'B']]],
			'8 Unlock A; Suppress A'             => [[['unlock', 'A'], $a]],
		];
	}

	// Whatever else the page did, an Update that replaces the table from its alias file (an Unlock row, a filter reload) keeps A
	// out and puts nothing else out.
	#[DataProvider('sequences')]
	public function testAReplaceFromTheAliasFileKeepsTheSuppressedHostOut(array $steps): void
	{
		$hosts = ['A' => '198.51.100.20', 'B' => '198.51.100.21'];
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.20', '198.51.100.21', '192.0.2.9']]);
		$GLOBALS['config']['installedpackages']['pfblockernglistsv4']['config'][] = $this->group('Permit', 'Permit_Inbound', []);
		$GLOBALS['config']['aliases']['alias'][] = ['name' => 'pfB_Permit_v4', 'type' => 'urltable'];

		foreach ($steps as [$action, $who]) {
			$ip = $hosts[$who];
			$rows = pfb_unlock('read', 'ip', []);
			$clists = $action === 'addsuppress' ? ['ipsuppression' => ['data' => []]]
				: ['ipwhitelist4' => ['pfB_Permit_v4' => ['base64_idx' => 3, 'data' => []]]];
			pfb_alerts_ip_action($action, $ip, $action === 'ip_white' ? 'pfB_Permit_v4' : 'pfB_Deny_v4', '', $clists, $rows);
			pfb_unlock('read', 'ip', []);
		}

		$this->assertSame($this->set('198.51.100.21', '192.0.2.9'), $this->aliasFile('pfB_Deny_v4'),
			'a replace from the alias file must keep A out and B and the rest listed');
	}

/** The maybe-set is on disk before the click takes the host out of a list. */
	public function testSuppressWritesWhatMayAlreadyBeAppliedBeforeItChangesAList(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$maybe = "{$this->tmp}/db/pfb_supp_maybe";
		$seen = '';
		// The click carves in PHP. The list is still the old one when this runs, which is before the write.
		$GLOBALS['pfb_test_list_stage'] = static function (string $path) use ($maybe, &$seen): void {
			if (!str_ends_with($path, '/FeedA_v4.txt')) {
				return;
			}
			$list = (string) @file_get_contents($path);
			$seen = str_contains($list, '198.51.100.10') ? (string) @file_get_contents($maybe) : 'LIST_ALREADY_CHANGED';
		};
		try {
			$this->suppress('198.51.100.10');
		} finally {
			unset($GLOBALS['pfb_test_list_stage']);
		}

		$this->assertStringContainsString('v4 198.51.100.10/32', $seen, "the maybe-set is written before a list changes\n{$seen}");
		$body = (string) file_get_contents($maybe);
		$this->assertStringStartsWith("setting=on\n", $body, $body);
		$this->assertStringContainsString("v4 198.51.100.10/32\n", $body, $body);
		$this->assertSame(['198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"), 'the list is still changed');
	}

	/** The maybe-set cannot be written. The table is still punched, the lists stay, and the alias keeps its mark. */
	public function testSuppressWhoseMaybeSetCannotBeWrittenStillPunchesTheTableAndKeepsTheMark(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$alias = (string) file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt");
		$maybe = "{$this->tmp}/db/pfb_supp_maybe";
		$this->assertTrue(mkdir($maybe));

		$result = $this->suppress('198.51.100.10');

		$this->assertStringContainsString('Removed 1 entry', $result['savemsg'], $result['savemsg']);
		$this->assertStringNotContainsString('could not be updated', $result['savemsg']);
		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"),
			'no list is carved when the maybe-set cannot be written');
		$this->assertSame($alias, (string) file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt"), 'the alias file is not carved');
		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(), 'the table changed and the lists did not, so the next Update replaces it');
		$this->assertDirectoryExists($maybe);
	}

	/** A comment after an alias entry still covers the host. The click carves the member list and keeps the mark. */
	public function testSuppressOfACommentedAliasLineKeepsTheMark(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$alias = "198.51.100.10 # clicked\n198.51.100.11\n";
		file_put_contents("{$this->tmp}/alias/pfB_Deny_v4.txt", $alias);

		$result = $this->suppress('198.51.100.10');

		$this->assertStringContainsString('Removed 1 entry', $result['savemsg'], $result['savemsg']);
		$this->assertSame(['198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"), 'the member list loses the host');
		$this->assertSame($alias, (string) file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt"),
			'the alias line with its comment is not a punch entry, so the file stays');
		$this->assertContains('pfB_Deny_v4', pfb_ip_unapplied(),
			'the alias file still covers the host, so the next Update replaces the table');
	}

	/** A config write that does not take never records a carve that did not happen. */
	public function testSuppressWhoseWriteDidNotTakeLeavesNoMaybeSet(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$GLOBALS['pfb_test_write_config_result'] = FALSE;

		$this->suppress('198.51.100.10');

		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_supp_maybe");
	}

	/** A host that no list holds is saved, and nothing is marked as already carved. */
	public function testSuppressOfAHostNoListHoldsLeavesNoMaybeSet(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.11']]);

		$this->suppress('192.0.2.9');

		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_supp_maybe");
		$this->assertSame(['198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"));
	}

/** The member list cannot be rewritten, and the alias file does not hold the host: the maybe-set is not left behind. */
	public function testSuppressThatChangesNoFileLeavesNoMaybeSet(): void
	{
		if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
			$this->markTestSkipped('root writes into a folder of mode 0555; the ci image runs as root');
		}
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.11']]);
		file_put_contents("{$this->tmp}/deny/FeedA_v4.txt", "198.51.100.10\n198.51.100.11\n");
		chmod("{$this->tmp}/deny", 0555);
		$alias = file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt");
		try {
			$this->suppress('198.51.100.10');
		} finally {
			chmod("{$this->tmp}/deny", 0755);
		}

		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_supp_maybe", 'a click that changes no file must not make the next Update rebuild');
		$this->assertSame("198.51.100.10\n198.51.100.11\n", file_get_contents("{$this->tmp}/deny/FeedA_v4.txt"));
		$this->assertSame($alias, file_get_contents("{$this->tmp}/alias/pfB_Deny_v4.txt"), 'the alias file did not hold the host');
	}

	/** While an Update holds the lists, the entry is saved and the maybe-set is not written. */
	public function testSuppressWhileAnUpdateRunsLeavesNoMaybeSet(): void
	{
		$this->alias('pfB_Deny_v4', ['FeedA' => ['198.51.100.10', '198.51.100.11']]);
		$holder = $this->holdFeedPassLock();

		$this->suppress('198.51.100.10');

		$this->assertFileDoesNotExist("{$this->tmp}/db/pfb_supp_maybe");
		$this->assertSame(['198.51.100.10', '198.51.100.11'], $this->lines("{$this->tmp}/deny/FeedA_v4.txt"));
		proc_terminate($holder);
		proc_close($holder);
	}

	/** A second process that holds the feed-pass lock until it is ended, as a running Update does. */
	private function holdFeedPassLock()
	{
		$path = "{$GLOBALS['pfb']['dbdir']}/pfb_feed_pass.lock";
		$code = '$h = fopen(' . var_export($path, TRUE) . ', "c"); flock($h, LOCK_EX); echo "held\n"; fflush(STDOUT); sleep(30);';
		$proc = proc_open([PHP_BINARY, '-r', $code], [1 => ['pipe', 'w']], $pipes);
		$this->assertSame("held\n", fgets($pipes[1]), 'given: another process holds the feed-pass lock');
		return $proc;
	}
}
