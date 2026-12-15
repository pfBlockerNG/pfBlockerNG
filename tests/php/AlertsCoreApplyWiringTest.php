<?php

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

/**
 * #3977 (owner, 2026-11-27): after the cutover the Alerts page reaches pfB-DNS through Core alone. Its whitelist, TLD
 * Exclusion and custom-list edits ask Core for an `apply` Update (pfb_apply_update_start()), and Lock and Unlock change Core's
 * set of temporary unlocks (pfb_dnsbl_unlock_toggle()). pfB-DNS takes either on its next poll of Core and clears its own
 * decision cache then; it answers every query before Unbound does, so the page flushes no resolver cache and reloads nothing.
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

	public function testTheEditsStartAnApplyUpdate(): void
	{
		foreach ([['dnsbl_add', 'addwhitelistdom'], ['addwhitelistdom', 'entry_delete'], ['entry_delete', 'dnsbl_remove']] as [$post, $next]) {
			$this->assertStringContainsString("pfb_apply_update_start('pfb_core_call')", $this->handler($post, $next), $post);
		}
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
		$this->assertStringContainsString("pfb_alerts_ip_action('ip_white', \$ip, \$table, \$descr, \$clists, 'pfb_core_call')", self::$source);
		$this->assertStringContainsString("pfb_alerts_ip_action('addsuppress', \$ip, \$table, \$descr, \$clists, 'pfb_core_call')", self::$source);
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

	/** #3977: a TLD Exclusion add changes the DNSBL data as a whitelist add does, so both reach the one apply Update. */
	public function testTheTldExclusionAddStartsTheApplyUpdateToo(): void
	{
		$region = $this->handler('addwhitelistdom', 'entry_delete');
		$written = strpos($region, 'to DNSBL TLD Exclusion customlist.');
		$this->assertNotFalse($written, 'the TLD Exclusion write');
		$this->assertSame(1, substr_count($region, "pfb_apply_update_start('pfb_core_call')"), 'one apply Update for either branch');
		$this->assertGreaterThan($written, strpos($region, "pfb_apply_update_start('pfb_core_call')"), 'the apply Update is asked for after the TLD Exclusion write too');
	}

	/** A page message rides the redirect's query string: it is encoded, or a '&', '#' or '+' in it cuts or changes it. */
	public function testEveryRedirectEncodesItsMessage(): void
	{
		$this->assertSame(0, preg_match_all('~\?savemsg=\{~', self::$source), 'a message interpolated raw into a redirect');
		$this->assertGreaterThan(10, substr_count(self::$source, '?savemsg=" . urlencode('));
	}
}
