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
			$this->assertStringContainsString("pfb_text('reports.message.next_update')", $region, $post);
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
		$this->assertSame(2, preg_match_all('/pfb_text_english\(static function \(\) use \(&\$(?:dnsbl|ip)_unlock_error/', self::$source), 'the log gets both reasons in English');
		$this->assertStringContainsString("pfb_ip_unlocks('pfb_core_call', \$ip_unlock_error, \$ip_unlock_queued, \$ip_deny_tables)", self::$source);
		$this->assertStringContainsString('= pfb_ip_unlock_tables($ip_unlocks, $ip_deny_tables);', self::$source, 'an alert of any Deny table offers the Lock (issue #4716)');
		$this->assertStringContainsString("array(\$ip_unlocks, pfb_text_html('reports.unlocked.ips'), pfb_text_html('reports.unlocked.table'))", self::$source, 'the panel lists Core\'s unlocks with their expiry');
		$this->assertStringContainsString("\$ip_unlock_queued ? ' ' . pfb_text('reports.unlocked.queued') : ''", self::$source);
		$this->assertStringNotContainsString('next IP table reload locks the IP again', self::$source);
		$this->assertStringContainsString("pfb_text_html('reports.unlock.duration.help')", self::$source);
		$this->assertStringStartsWith('How long an unlock of a Domain or IP lasts', pfb_text('reports.unlock.duration.help'));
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
