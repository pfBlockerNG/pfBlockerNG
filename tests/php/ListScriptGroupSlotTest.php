<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * A group's stored pre/post script runs only when the Groups editor's picker lists it for that group's
 * type and slot; a stored name that does not resolve is skipped with one Update-log line, and, once per Update for
 * each group and script, a GUI notice and a notification through the box's notification channels.
 *
 *   - pfb_list_script_path() is the one place the feed loops resolve a group's script (behaviour below);
 *   - sync_package_pfblockerng() drives live downloads, so PHPUnit cannot run its feed loops: the source
 *     pins check that the DNSBL loop asks for dnsbl scripts and the IP loop for ip scripts, each in its own slot,
 *     and that the picker lists each select from the same listing.
 */
#[CoversFunction('pfb_list_script_path')]
final class ListScriptGroupSlotTest extends TestCase
{
	private string $dir;
	private array $priorPfb = [];

	protected function setUp(): void
	{
		$this->priorPfb = $GLOBALS['pfb'] ?? [];
		$this->dir = sys_get_temp_dir() . '/pfb_group_slot_' . getmypid() . '_' . bin2hex(random_bytes(6));
		$this->assertTrue(mkdir("{$this->dir}/list_scripts", 0700, TRUE));
		$GLOBALS['pfb']['log']    = "{$this->dir}/pfblockerng.log";
		$GLOBALS['pfb']['runlog'] = '';
		unset($GLOBALS['pfb']['list_script_refused']);
		$GLOBALS['pfb_test_file_notices'] = [];
		$GLOBALS['pfb_test_remote_notifications'] = [];
	}

	protected function tearDown(): void
	{
		$GLOBALS['pfb'] = $this->priorPfb;
		foreach (array_merge(glob("{$this->dir}/list_scripts/*") ?: [], glob("{$this->dir}/*") ?: []) as $f) {
			if (is_file($f)) {
				unlink($f);
			}
		}
		@rmdir("{$this->dir}/list_scripts");
		@rmdir($this->dir);
	}

	private function script(string $name): string
	{
		$path = "{$this->dir}/list_scripts/{$name}";
		file_put_contents($path, "#!/bin/sh\n");
		return $path;
	}

	private function log(): string
	{
		return (string) @file_get_contents("{$this->dir}/pfblockerng.log");
	}

	private function resolve(array $list, string $prefix, string $when): string|false
	{
		return pfb_list_script_path($list, $prefix, $when, ["{$this->dir}/list_scripts", $this->dir]);
	}

	/**
	 * Given: an IPv4 group whose pre- and post-scripts are picker names for its own slots.
	 * Then:  each resolves to its file, and nothing is logged.
	 */
	public function testAGroupsOwnScriptsResolveSilently(): void
	{
		$pre  = $this->script('ip_pre_t.sh');
		$post = $this->script('ip_post_t.py');
		$list = ['aliasname' => 'pfB_Test', 'script_pre' => 'ip_pre_t.sh', 'script_post' => 'ip_post_t.py'];
		$this->assertSame($pre, $this->resolve($list, 'ip', 'pre'));
		$this->assertSame($post, $this->resolve($list, 'ip', 'post'));
		$this->assertSame('', $this->log(), 'a script that resolves is not reported as skipped');
	}

	/**
	 * Given: a DNSBL group whose stored pre-script is a package file, and whose post-script is an ip script.
	 * Then:  neither resolves, and the Update log names each one, its slot and its group.
	 */
	public function testARefusedNameIsSkippedWithALogLine(): void
	{
		file_put_contents("{$this->dir}/pfb_python.sh", "#!/bin/sh\n");
		$this->script('ip_post_t.sh');
		$list = ['aliasname' => 'DNSBL_Test', 'script_pre' => 'pfb_python.sh', 'script_post' => 'ip_post_t.sh'];
		$this->assertFalse($this->resolve($list, 'dnsbl', 'pre'));
		$this->assertFalse($this->resolve($list, 'dnsbl', 'post'));
		$log = $this->log();
		$this->assertStringContainsString(
			"[ DNSBL_Test ] pre-script 'pfb_python.sh' is not a list script of this group type and slot,"
			. ' or its file no longer exists; skipping', $log);
		$this->assertStringContainsString(
			"[ DNSBL_Test ] post-script 'ip_post_t.sh' is not a list script of this group type and slot,"
			. ' or its file no longer exists; skipping', $log);
	}

	/**
	 * Given: a stored name carrying a line break.
	 * Then:  the log line shows it escaped, so it cannot start a second log line.
	 */
	public function testARefusedNameCannotBreakTheLogLine(): void
	{
		$list = ['aliasname' => 'pfB_Test', 'script_pre' => "x.sh\n[ pfB_Other ] extra"];
		$this->assertFalse($this->resolve($list, 'ip', 'pre'));
		$log = $this->log();
		$this->assertStringContainsString(
			"[ pfB_Test ] pre-script 'x.sh\\n[ pfB_Other ] extra' is not a list script of this group type and slot,"
			. ' or its file no longer exists; skipping', $log);
		$this->assertStringNotContainsString("\n[ pfB_Other ] extra", $log);
	}

	/**
	 * Given: a group with no script set (missing, empty, or the '0' that empty() reads as unset).
	 * Then:  there is no script and nothing is logged.
	 */
	public function testAGroupWithoutAScriptLogsNothing(): void
	{
		foreach ([[], ['script_pre' => ''], ['script_pre' => '0']] as $fields) {
			$this->assertFalse($this->resolve(['aliasname' => 'pfB_Test'] + $fields, 'ip', 'pre'));
		}
		$this->assertSame('', $this->log());
	}

	/**
	 * Given: an IPv4 group whose stored pre-script is refused, resolved twice in one Update.
	 * Then:  one GUI notice and one notification are raised, each naming the group, its type, the slot and the
	 *        script. The notice is not local-only: pfSense's file_notice() sends it through the notification
	 *        channels itself, so one more send would notify twice.
	 */
	public function testARefusedNameRaisesOneNoticeAndOneNotificationPerUpdate(): void
	{
		file_put_contents("{$this->dir}/pfblockerng.sh", "#!/bin/sh\n");
		$list = ['aliasname' => 'pfB_Test', 'vtype' => '_v4', 'script_pre' => 'pfblockerng.sh'];
		$this->assertFalse($this->resolve($list, 'ip', 'pre'));
		$this->assertFalse($this->resolve($list, 'ip', 'pre'));
		$notices = $GLOBALS['pfb_test_file_notices'];
		$sent = $GLOBALS['pfb_test_remote_notifications'];
		$this->assertCount(1, $notices, 'one GUI notice per Update, not one per resolve');
		$this->assertCount(1, $sent, 'one notification per Update, not one per resolve');
		foreach ([$notices[0]['notice'], $sent[0]] as $text) {
			$this->assertStringContainsString('pfB_Test', $text);
			$this->assertStringContainsString("pre-script 'pfblockerng.sh'", $text);
			$this->assertStringContainsString('IPv4 group', $text);
		}
		$this->assertSame('pfBlockerNG', $notices[0]['category']);
		$this->assertFalse($notices[0]['local_only']);
		$this->assertSame('/pfblockerng/pfblockerng_category.php?type=ipv4', $notices[0]['url']);
	}

	/**
	 * Given: an IPv4, an IPv6 and a DNSBL group with the same name, each refusing the same pre-script.
	 * Then:  each raises its own notice and notification, naming its type and linking to its own Groups tab.
	 */
	public function testGroupsOfEachTypeSharingANameAreEachNamed(): void
	{
		$this->assertFalse($this->resolve(['aliasname' => 'PRI1', 'vtype' => '_v4', 'script_pre' => 'bad.sh'], 'ip', 'pre'));
		$this->assertFalse($this->resolve(['aliasname' => 'PRI1', 'vtype' => '_v6', 'script_pre' => 'bad.sh'], 'ip', 'pre'));
		$this->assertFalse($this->resolve(['aliasname' => 'PRI1', 'script_pre' => 'bad.sh'], 'dnsbl', 'pre'));
		$notices = $GLOBALS['pfb_test_file_notices'];
		$this->assertCount(3, $notices);
		$this->assertCount(3, $GLOBALS['pfb_test_remote_notifications']);
		$this->assertSame(['ipv4', 'ipv6', 'dnsbl'], array_map(
			fn(array $n): string => substr($n['url'], strlen('/pfblockerng/pfblockerng_category.php?type=')), $notices));
		foreach (['IPv4', 'IPv6', 'DNSBL'] as $i => $type) {
			$this->assertStringContainsString("{$type} group [ PRI1 ]", $notices[$i]['notice']);
		}
	}

	/**
	 * Given: a DNSBL group with two refused scripts, and a second group refusing the same name.
	 * Then:  each group and script gets its own notice and notification.
	 */
	public function testEachRefusedGroupAndScriptIsNamedOnce(): void
	{
		$this->assertFalse($this->resolve(['aliasname' => 'DNSBL_A', 'script_pre' => 'a.sh'], 'dnsbl', 'pre'));
		$this->assertFalse($this->resolve(['aliasname' => 'DNSBL_A', 'script_post' => 'b.sh'], 'dnsbl', 'post'));
		$this->assertFalse($this->resolve(['aliasname' => 'DNSBL_B', 'script_pre' => 'a.sh'], 'dnsbl', 'pre'));
		$this->assertFalse($this->resolve(['aliasname' => 'DNSBL_A', 'script_pre' => 'a.sh'], 'dnsbl', 'pre'));
		$this->assertCount(3, $GLOBALS['pfb_test_file_notices']);
		$this->assertCount(3, $GLOBALS['pfb_test_remote_notifications']);
	}

	/**
	 * Given: a group whose scripts resolve, and a group with no script set.
	 * Then:  no notice and no notification.
	 */
	public function testAnAcceptedOrUnsetScriptRaisesNeither(): void
	{
		$this->script('ip_pre_t.sh');
		$this->assertNotFalse($this->resolve(['aliasname' => 'pfB_Test', 'script_pre' => 'ip_pre_t.sh'], 'ip', 'pre'));
		$this->assertFalse($this->resolve(['aliasname' => 'pfB_Test'], 'ip', 'post'));
		$this->assertSame([], $GLOBALS['pfb_test_file_notices']);
		$this->assertSame([], $GLOBALS['pfb_test_remote_notifications']);
	}

	private function applySource(): string
	{
		return php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/pkg/pfblockerng/pfblockerng_apply.inc');
	}

	/**
	 * The DNSBL feed loop resolves its group's scripts as dnsbl scripts, each in its own slot.
	 */
	public function testTheDnsblLoopResolvesDnsblScriptsInTheirOwnSlots(): void
	{
		$code = $this->applySource();
		$this->assertSame(1, preg_match_all(
			'/\$pfb_dnsbl_script_pre\s*=\s*pfb_list_script_path\(\$list,\s*\x27dnsbl\x27,\s*\x27pre\x27\);/', $code));
		$this->assertSame(1, preg_match_all(
			'/\$pfb_dnsbl_script_post\s*=\s*pfb_list_script_path\(\$list,\s*\x27dnsbl\x27,\s*\x27post\x27\);/', $code));
	}

	/**
	 * The IP feed loop resolves its group's scripts once per group, as ip scripts (IPv4 and IPv6) in their own
	 * slots, before its row loop (so a refused name is logged once, as in the DNSBL loop).
	 */
	public function testTheIpLoopResolvesIpScriptsOncePerGroupInTheirOwnSlots(): void
	{
		$this->assertSame(1, preg_match_all(
			'/\$pfb_ip_script_pre\s*=\s*pfb_list_script_path\(\$list,\s*\x27ip\x27,\s*\x27pre\x27\);\s*'
			. '\$pfb_ip_script_post\s*=\s*pfb_list_script_path\(\$list,\s*\x27ip\x27,\s*\x27post\x27\);\s*'
			. 'foreach\s*\(\$list\[\x27row\x27\]\s+as\s+\$row\)/', $this->applySource()));
	}

	/**
	 * Each IP feed row starts from its group's scripts; an unscheduled row clears only its own copy.
	 */
	public function testEachIpRowTakesItsGroupsScripts(): void
	{
		$code = $this->applySource();
		$this->assertSame(1, preg_match_all(
			'/\$pfb_script_pre\s*=\s*\$pfb_script_post\s*=\s*FALSE;/', $code), 'the unscheduled-row clear');
		$this->assertSame(1, preg_match_all(
			'/\$pfb_script_pre\s*=\s*\$pfb_ip_script_pre;\s*\$pfb_script_post\s*=\s*\$pfb_ip_script_post;/', $code));
		$this->assertSame(2, preg_match_all('/\$pfb_ip_script_(?:pre|post)\s*=[^=]/', $code),
			'the group scripts are set once, before the rows, and no row clears them');
	}

	/**
	 * Every feed loop resolves a stored script only through pfb_list_script_path(), so each applies the group slot rule.
	 */
	public function testEveryFeedLoopAppliesTheGroupSlotRule(): void
	{
		$this->assertSame(0, preg_match_all('/pfb_resolve_list_script\s*\(/', $this->applySource()));
	}

	/**
	 * The Groups editor lists each select from the same listing the resolver checks.
	 */
	public function testThePickerListsEachSlotFromTheResolversListing(): void
	{
		$code = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_category_edit.php');
		$this->assertSame(1, preg_match_all('/\$options_script_pre\s*=\s*pfb_list_scripts\(\$list_prefix,\s*\x27pre\x27\)/', $code));
		$this->assertSame(1, preg_match_all('/\$options_script_post\s*=\s*pfb_list_scripts\(\$list_prefix,\s*\x27post\x27\)/', $code));
	}
}
