<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-27): after the cutover the Alerts page reaches pfB-DNS through Core alone. Lock and Unlock change
 * Core's set of temporary unlocks (pfb_dnsbl_unlock_toggle()) at once; pfB-DNS takes it on its next poll of Core and clears
 * its own decision cache then; it answers every query before Unbound does, so the page flushes no resolver cache and
 * reloads nothing. Issue #4706 (owner, 2026-12-17): its DNSBL Whitelist, TLD Exclusion and Custom_List edits are settings,
 * so they take the save path of the field's own page (pfb_alerts_setting_saved(): marked pending, Core told) and the next
 * Update applies them; none of those fields is a DNSBL build setting, so no save of them starts an Update.
 * The page dispatch is top-level with no callable seam, so the wiring is pinned on php_strip_whitespace() output.
 */
final class AlertsCoreApplyWiringTest extends TestCase
{
	private static string $source;

	public static function setUpBeforeClass(): void
	{
		self::$source = php_strip_whitespace(dirname(__DIR__, 2) . '/src/usr/local/www/pfblockerng/pfblockerng_alerts.php');
	}

	private function handler(string $post, string $next): string
	{
		$start = strpos(self::$source, "elseif (isset(\$_POST['{$post}'])");
		$end = strpos(self::$source, "elseif (isset(\$_POST['{$next}'])", $start === FALSE ? 0 : $start);
		$this->assertNotFalse($start, "{$post} handler");
		$this->assertNotFalse($end, "{$next} follows {$post}");
		return substr(self::$source, $start, $end - $start);
	}

	public function testNoResolverReloadFlushOrManifestPatchIsLeft(): void
	{
		foreach (['pfb_reload_unbound(', 'pfb_unbound_py_ccache_flush(', 'flush_zone', 'pfb_unbound_python_sources',
			'pfb_unbound_python_whitelist(', "pfb_unlock('lock', 'dnsbl'", "pfb_unlock(\$ua['mode'], 'dnsbl'"] as $gone) {
			$this->assertStringNotContainsString($gone, self::$source, "{$gone} is gone with the cutover");
		}
	}

	/** Issue #4706: each DNSBL settings edit takes its page's save path, says the next Update applies it, and starts no Update. */
	public function testTheDnsblSettingEditsWaitForTheNextUpdate(): void
	{
		foreach ([['dnsbl_add', 'addwhitelistdom'], ['addwhitelistdom', 'entry_delete'], ['entry_delete', 'dnsbl_remove']] as [$post, $next]) {
			$region = $this->handler($post, $next);
			$this->assertStringContainsString("pfb_alerts_setting_saved('pfb_core_call')", $region, $post);
			$this->assertStringContainsString('PFB_ALERTS_NEXT_UPDATE', $region, $post);
		}
	}

	/** A domain that joins no Custom Source stays in the DNSBL Whitelist: the user's choice did not count. */
	public function testADomainThatIsNotAddedStaysWhitelisted(): void
	{
		$region = $this->handler('dnsbl_add', 'addwhitelistdom');
		$start = strpos($region, '$wl_base = $domain;');
		$end = strpos($region, '$return_page =', (int) $start);
		$this->assertNotFalse($start);
		$this->assertNotFalse($end);
		$run = eval('return static function (string $domain, string $list, string $source, string $descr, array $clists): string {' . substr($region, $start, $end - $start) . 'return $savemsg; };');
		$prior = array_intersect_key($GLOBALS, array_flip(['config', 'pfb_test_write_config_calls', '_POST', 'pfb']));
		unset($GLOBALS['pfb_test_write_config_calls']);
		$GLOBALS['config'] = [];
		$GLOBALS['pfb']['pending_marker'] = tempnam(sys_get_temp_dir(), 'pfb_pending');
		$_POST = ['dnsbl_wildcard' => ''];
		$feeds = [['id' => 'a', 'name' => 'One', 'text' => ''], ['id' => 'b', 'name' => 'Two', 'text' => '']];
		config_set_path('installedpackages/' . PFB_FEEDS_SECTIONS['dnsbl'] . '/config', $feeds);
		config_set_path('installedpackages/' . PFB_GROUPS_SECTIONS['dnsbl'] . '/config', [['aliasname' => 'D', 'action' => 'unbound',
			'item' => array_map(static fn(array $f): array => ['kind' => 'feed', 'state' => 'Enabled', 'feed' => $f['id'], 'action' => 'Deny'], $feeds)]]);
		$clists = ['dnsbl' => ['DNSBL_D' => ['group' => 0, 'data' => []]], 'dnsblwhitelist' => ['data' => ['bad.example' => "bad.example\r\n"]]];
		try {
			$says = $run('bad.example', 'DNSBL_D', 'Gone', '', $clists);
			$this->assertStringContainsString('was not added', $says);
			$this->assertStringNotContainsString('Removed', $says);
			$this->assertArrayNotHasKey('pfb_test_write_config_calls', $GLOBALS, 'nothing is stored');
			$this->assertStringContainsString('Removed [ bad.example ] from the DNSBL Whitelist', $run('bad.example', 'DNSBL_D', 'Two', '', $clists));
			$this->assertCount(1, $GLOBALS['pfb_test_write_config_calls']);
		} finally {
			unlink($GLOBALS['pfb']['pending_marker']);
			unset($GLOBALS['pfb_test_write_config_calls'], $GLOBALS['config']);
			foreach ($prior as $name => $value) {
				$GLOBALS[$name] = $value;
			}
		}
	}

	/** Issue #4706: a TLD Exclusion removal is a DNSBL settings change too; it used to be written without being marked pending. */
	public function testATldExclusionRemovalIsMarkedAsAChange(): void
	{
		$region = $this->handler('entry_delete', 'dnsbl_remove');
		$start = strpos($region, "case 'delete_exclusion':");
		$this->assertNotFalse($start, 'the delete_exclusion case');
		$case = substr($region, $start, strpos($region, "case 'delete_ip':", $start) - $start);
		$this->assertStringContainsString('$dnsbl_py_changes = TRUE;', $case, 'a found TLD Exclusion entry marks the change');
	}

	public function testLockAndUnlockChangeCoresSet(): void
	{
		$region = $this->handler('dnsbl_remove', 'ip_remove');
		$this->assertStringContainsString("pfb_dnsbl_unlock_toggle('pfb_core_call', \$ua['mode'], \$domain, \$dnsbl_type, time() + \$unlock_duration)",
			$region, 'issue #1508: an Unlock lasts the chosen duration');
		$this->assertStringContainsString("pfb_unlock_duration(\$_POST['unlock_duration'] ?? NULL)", $region);
		$this->assertStringContainsString("pfb_dnsbl_unlocks('pfb_core_call'", self::$source, 'the page reads Core\'s set');
	}

	/** Issue #1508: Core holds the temporary IP unlocks; the page reads its set and each IP action changes it. */
	public function testIpLockAndUnlockChangeCoresSet(): void
	{
		$this->assertStringContainsString("pfb_ip_unlocks('pfb_core_call'", self::$source, 'the page reads Core\'s set');
		$this->assertStringContainsString("pfb_alerts_ip_action(\$ip_remove_action, \$ip, \$table, '', \$clists, 'pfb_core_call', time() + \$unlock_duration)",
			$this->handler('ip_remove', 'ip_white'), 'an IP Unlock lasts the chosen duration');
		$this->assertStringContainsString("pfb_alerts_ip_action('ip_white', \$ip, \$table, \$descr, \$clists, 'pfb_core_call', 0, \$source)", self::$source);
		$this->assertStringContainsString("pfb_alerts_ip_action('addexempt', \$ip, \$table, \$descr, \$clists, 'pfb_core_call', 0, \$exempt_list)", self::$source);
	}

	/** Review of #4702: the Unlocked panel says when each IP unlock ends and when Core keeps the set queued; no text says a reload ends it. */
	public function testTheUnlockedPanelSaysWhenAnIpUnlockEndsAndWhenItIsQueued(): void
	{
		$this->assertStringContainsString("pfb_ip_unlocks('pfb_core_call', \$ip_unlock_error, \$ip_unlock_queued, \$ip_deny_tables)", self::$source);
		$this->assertStringContainsString('= pfb_ip_unlock_tables($ip_unlocks, $ip_deny_tables);', self::$source, 'an alert of any Deny table offers the Lock (issue #4716)');
		$this->assertStringContainsString("array(\$ip_unlocks, 'IP', 'Table')", self::$source, 'the panel lists Core\'s unlocks with their expiry');
		$this->assertStringContainsString("\$ip_unlock_queued ? ' (queued)' : ''", self::$source);
		$this->assertStringNotContainsString('next IP table reload locks the IP again', self::$source);
		$this->assertStringContainsString('How long a Domain or IP Unlock lasts', self::$source);
	}

	/** Issue #4706: a TLD Exclusion add takes the same save path a whitelist add does, once, after its write. */
	public function testTheTldExclusionAddTakesTheSavePathToo(): void
	{
		$region = $this->handler('addwhitelistdom', 'entry_delete');
		$written = strpos($region, 'to DNSBL TLD Exclusion customlist.');
		$this->assertNotFalse($written, 'the TLD Exclusion write');
		$this->assertSame(1, substr_count($region, "pfb_alerts_setting_saved('pfb_core_call')"), 'one save path for either branch');
		$this->assertGreaterThan($written, strpos($region, "pfb_alerts_setting_saved('pfb_core_call')"), 'the save path follows the TLD Exclusion write too');
	}

	/** A page message rides the redirect's query string: it is encoded, or a '&', '#' or '+' in it cuts or changes it. */
	public function testEveryRedirectEncodesItsMessage(): void
	{
		$this->assertSame(0, preg_match_all('~\?savemsg=\{~', self::$source), 'a message interpolated raw into a redirect');
		$this->assertGreaterThan(10, substr_count(self::$source, '?savemsg=" . urlencode('));
	}
}
