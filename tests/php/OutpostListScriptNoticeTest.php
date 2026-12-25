<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * Owner decision: an Update that refuses a group's stored list script raises a GUI notice that names the group and the
 * script, and sends it through the box's notification channels, once per Update. Core reports each refused group and
 * script once per Update as a `list_script_refused` issue in the apply request; the apply files the notice from it
 * (pfSense's file_notice() sends a notice that is not local-only through the channels itself), and the issue ledger
 * files no second notice. OutpostApplyTest runs the apply: a deferred apply raises nothing.
 */
#[CoversFunction('pfb_outpost_list_script_notices')]
#[CoversFunction('pfb_outpost_issues')]
final class OutpostListScriptNoticeTest extends TestCase
{
	private array $priorPfb = [];
	private string $dir = '';

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'] ?? [];
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_remote_notifications'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		if ($this->dir !== '') {
			rmdir_recursive($this->dir);
		}
	}

	private static function refused(string $group, string $slot, string $name): array
	{
		return ['resource' => "feed/ipv4:{$group}_v4", 'stage' => 'script', 'code' => 'list_script_refused',
			'message' => "[ {$group} ] {$slot}-script '{$name}' is not a list script of this group type and slot, or its file no longer exists; "
				. ($slot === 'pre' ? "the lists of the feeds that use it are not updated and their last ones stay" : 'it was skipped')];
	}

	/**
	 * Given: one Update's issues, one of them a refused list script.
	 * Then:  one notice and one notification, each naming the group and the script; the other issue raises neither here.
	 */
	public function testARefusedListScriptRaisesOneNoticeAndOneNotification(): void
	{
		pfb_outpost_list_script_notices([
			self::refused('G', 'pre', 'pfblockerng.sh'),
			['resource' => 'feed/ipv4:A_v4', 'stage' => 'download', 'code' => 'feed_failed', 'message' => 'the feed failed'],
		]);
		$notices = $GLOBALS['pfb_test_file_notices'];
		$sent = $GLOBALS['pfb_test_remote_notifications'];
		$this->assertCount(1, $notices);
		$this->assertCount(1, $sent);
		foreach ([$notices[0]['notice'], $sent[0]] as $text) {
			$this->assertStringContainsString('[ G ]', $text);
			$this->assertStringContainsString("pre-script 'pfblockerng.sh'", $text);
		}
		$this->assertSame('pfBlockerNG', $notices[0]['category']);
		$this->assertFalse($notices[0]['local_only'], 'file_notice() sends it through the notification channels');
	}

	/** @return array<string, array{0: string, 1: string}> an issue's resource, and the Groups tab its notice links to */
	public static function resourcesAndTheirTabs(): array
	{
		return [
			'an IPv4 group\'s set'   => ['ip-set/G/ipv4', 'ipv4'],
			'an IPv6 group\'s set'   => ['ip-set/G/ipv6', 'ipv6'],
			'an IPv4 feed'           => ['feed/ipv4:F_v4', 'ipv4'],
			'an IPv6 feed'           => ['feed/ipv6:F_v6', 'ipv6'],
			'an IPv6 custom list'    => ['feed/custom:ipv6:G', 'ipv6'],
			'a DNSBL feed'           => ['feed/dnsbl:D', 'dnsbl'],
			'a DNSBL custom list'    => ['feed/custom:dnsbl:G', 'dnsbl'],
		];
	}

	/**
	 * Given: a refused list script of each resource form Core names a feed by.
	 * Then:  its notice links to the Groups tab of the group's type.
	 */
	#[\PHPUnit\Framework\Attributes\DataProvider('resourcesAndTheirTabs')]
	public function testTheNoticeLinksToTheGroupsTabOfItsType(string $resource, string $tab): void
	{
		pfb_outpost_list_script_notices([['resource' => $resource] + self::refused('G', 'pre', 'x.sh')]);
		$this->assertSame(["/pfblockerng/pfblockerng_category.php?type={$tab}"], array_column($GLOBALS['pfb_test_file_notices'], 'url'));
	}

	/**
	 * Given: two refused scripts in one Update, and an Update with none.
	 * Then:  one notice and one notification each; none for the Update without one.
	 */
	public function testEachRefusedScriptIsNamedAndAnUpdateWithoutOneRaisesNeither(): void
	{
		pfb_outpost_list_script_notices([]);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
		$this->assertSame([], $GLOBALS['pfb_test_remote_notifications']);
		pfb_outpost_list_script_notices([self::refused('G', 'pre', 'a.sh'), self::refused('H', 'post', 'b.sh')]);
		$this->assertCount(2, $GLOBALS['pfb_test_file_notices']);
		$this->assertCount(2, $GLOBALS['pfb_test_remote_notifications']);
	}

	/**
	 * Given: the issue ledger files the refused-script issue.
	 * Then:  it keeps the issue's entry but files no second notice.
	 */
	public function testTheIssueLedgerFilesNoSecondNotice(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_outpost_ls_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
		pfb_outpost_issues([self::refused('G', 'pre', 'pfblockerng.sh')]);
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
		$ledger = json_decode((string) file_get_contents("{$this->dir}/" . PFB_OUTPOST_ISSUES_FILE), TRUE);
		$this->assertArrayHasKey('ip|script|feed/ipv4:G_v4|list_script_refused', $ledger);
	}

	private function ledgerDir(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_outpost_ls_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir($this->dir, 0700, TRUE));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$GLOBALS['pfb']['log'] = "{$this->dir}/pfblockerng.log";
	}

	/** The open status entry of $resource's stage $stage, or NULL. */
	private function openEntry(string $resource, string $stage): ?array
	{
		$ledger = json_decode((string) @file_get_contents("{$this->dir}/pfb_sync_status.json"), TRUE);
		return $ledger['ip'][$resource][$stage] ?? NULL;
	}

	/**
	 * Given: one group's set with a refused list script and a script that failed, both of stage script.
	 * Then:  the failure files its notice (the refusal's comes from the apply), the status entry names both, and a later
	 *        Update that names only the failure keeps the entry open with the failure alone.
	 */
	public function testAnotherIssueOfTheSameStageKeepsItsNoticeAndItsStatus(): void
	{
		$this->ledgerDir();
		$failed = ['resource' => 'ip-set/G/ipv4', 'stage' => 'script', 'code' => 'script_failed', 'message' => 'the pre-script exited 1'];
		$refused = ['resource' => 'ip-set/G/ipv4'] + self::refused('G', 'post', 'pfblockerng.sh');
		pfb_outpost_issues([$refused, $failed]);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices']);
		$this->assertStringContainsString('script_failed: the pre-script exited 1', $GLOBALS['pfb_test_file_notices'][0]['notice']);
		$entry = $this->openEntry('ip-set/G/ipv4', 'script');
		$this->assertNotNull($entry);
		$this->assertStringContainsString('list_script_refused', $entry['message']);
		$this->assertStringContainsString('script_failed', $entry['message']);

		pfb_outpost_issues([$failed]);
		$this->assertCount(1, $GLOBALS['pfb_test_file_notices'], 'an issue that stays open files no second notice');
		$entry = $this->openEntry('ip-set/G/ipv4', 'script');
		$this->assertNotNull($entry, 'the failure still holds the entry open');
		$this->assertStringNotContainsString('list_script_refused', $entry['message']);
	}

	/**
	 * Given: a refused pre-script and a refused post-script on one group's set.
	 * Then:  the status entry names both.
	 */
	public function testTwoIssuesOfOneCodeOnOneResourceAreBothInItsStatus(): void
	{
		$this->ledgerDir();
		pfb_outpost_issues([['resource' => 'ip-set/G/ipv4'] + self::refused('G', 'pre', 'a.sh'),
			['resource' => 'ip-set/G/ipv4'] + self::refused('G', 'post', 'b.sh')]);
		$message = $this->openEntry('ip-set/G/ipv4', 'script')['message'] ?? '';
		$this->assertStringContainsString("pre-script 'a.sh'", $message);
		$this->assertStringContainsString("post-script 'b.sh'", $message);
	}

	/**
	 * Given: an issue ledger an earlier version wrote, keyed without the issue's code, for an issue that is still open.
	 * Then:  the apply keeps its status entry open.
	 */
	public function testAnEntryOfTheEarlierLedgerThatIsStillOpenStaysOpen(): void
	{
		$this->ledgerDir();
		$failed = ['resource' => 'ip-set/G/ipv4', 'stage' => 'script', 'code' => 'script_failed', 'message' => 'the pre-script exited 1'];
		pfb_sync_status_open('ip', 'ip-set/G/ipv4', 'script', 'script_failed: the pre-script exited 1', $this->dir);
		file_put_contents("{$this->dir}/" . PFB_OUTPOST_ISSUES_FILE, json_encode(['ip|script|ip-set/G/ipv4' => ['ip', 'ip-set/G/ipv4', 'script']]));
		pfb_outpost_issues([$failed]);
		$this->assertNotNull($this->openEntry('ip-set/G/ipv4', 'script'));
	}

	/** Core's issue for a feed that waits for its credential set. */
	private static function waiting(string $feed, string $set, array $fields): array
	{
		return ['resource' => "feed/ipv4:{$feed}", 'stage' => 'download', 'code' => 'credential_missing',
			'message' => "Core's English text", 'credential' => ['set' => $set, 'fields' => $fields]];
	}

	/**
	 * Given: the feeds of one Update that wait for a credential set, two of them for the same one.
	 * Then:  each set has one notice, in the page's words and linked to the page that fixes it; the next Update adds none, and a set
	 *        another feed waits for later still has its notice. Every feed has its status entry.
	 */
	public function testACredentialSetAFeedWaitsForRaisesOneNotice(): void
	{
		$this->dir = sys_get_temp_dir() . '/pfb_credential_notice_' . bin2hex(random_bytes(8));
		$this->assertTrue(mkdir($this->dir, 0700));
		$GLOBALS['pfb']['outpostdir'] = $this->dir;
		$issues = [self::waiting('A_v4', 'qfeeds', ['user']), self::waiting('B_v4', 'qfeeds', ['api_token', 'user']), self::waiting('C_v4', 'gone', [])];

		pfb_outpost_issues($issues);
		pfb_outpost_issues($issues);

		$notices = $GLOBALS['pfb_test_file_notices'];
		$this->assertCount(2, $notices, json_encode($notices));
		$this->assertStringContainsString('credential set qfeeds has no usable value for api_token, user', $notices[0]['notice']);
		$this->assertStringContainsString('credential set gone does not exist on this firewall', $notices[1]['notice']);
		foreach ($notices as $notice) {
			$this->assertStringNotContainsString("Core's English text", $notice['notice']);
		}
		$this->assertSame(['/pfblockerng/pfblockerng_credentials.php?act=edit&id=qfeeds', '/pfblockerng/pfblockerng_credentials.php'],
			array_column($notices, 'url'));

		pfb_outpost_issues([...$issues, self::waiting('D_v4', 'other', ['key'])]);
		$this->assertCount(3, $GLOBALS['pfb_test_file_notices']);
		// an Update of fewer feeds names fewer fields, or the same ones again: nothing new to say
		pfb_outpost_issues([self::waiting('A_v4', 'qfeeds', ['user']), self::waiting('C_v4', 'gone', []), self::waiting('D_v4', 'other', ['key'])]);
		pfb_outpost_issues([...$issues, self::waiting('D_v4', 'other', ['key'])]);
		$this->assertCount(3, $GLOBALS['pfb_test_file_notices'], 'a field has one notice while feeds wait for its set');
		pfb_outpost_issues([...$issues, self::waiting('C_v4', 'gone', ['token']), self::waiting('D_v4', 'other', ['key'])]);
		$this->assertStringContainsString('credential set gone has no usable value for token.', $GLOBALS['pfb_test_file_notices'][3]['notice'] ?? '', 'another missing field has its own notice');
		pfb_outpost_issues([]);
		pfb_outpost_issues($issues);
		$this->assertCount(6, $GLOBALS['pfb_test_file_notices'], 'a set feeds wait for again has its notice again');
		pfb_outpost_issues([...$issues, self::waiting('D_v4', 'other', ['key'])]);
		$open = array_column(pfb_sync_status_list_open($this->dir), 'item');
		foreach (['A_v4', 'B_v4', 'C_v4', 'D_v4'] as $feed) {
			$this->assertContains("feed/ipv4:{$feed}", $open);
		}
	}
}
